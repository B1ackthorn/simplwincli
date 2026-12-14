from __future__ import annotations

from hashlib import sha256
import base64
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from typing import Any, Callable, Mapping

from .layout import EXTENSION_TARGET, HomeNames, home_names
from .package import DAT_GENERATION, HOME_PACKAGE_SCHEMA, HomePackageError, MAX_PACKAGE_BYTES, inspect_home_pkg


HOME_IMPORT_PLAN_SCHEMA = "simplwin.home-import-plan/v1"
HOME_IMPORT_RECEIPT_SCHEMA = "simplwin.home-import-receipt/v1"
DESTINATION_KIND = "crestron-home-thirdparty-import"
STAGING_DIRECTORY = "/user"
IMPORT_DIRECTORY = "/user/ThirdPartyDrivers/Import"
MAX_RECEIPT_BYTES = 2 * 1024 * 1024
MAX_TRUST_BYTES = 2 * 1024 * 1024
CHUNK_BYTES = 32 * 1024
NOT_PERFORMED = (
    "catalog-import-confirmation",
    "driver-activation",
    "device-update",
    "home-configuration-write",
    "reboot",
    "rollback",
)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,252})\Z")
_SECRET_REF = re.compile(r"env-dev:([A-Za-z_][A-Za-z0-9_]*)\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class HomeImportError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _read_regular(path: str | Path, maximum: int, label: str) -> bytes:
    candidate = Path(path).expanduser().absolute()
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise HomeImportError("input_unavailable", f"{label} is unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise HomeImportError("input_invalid", f"{label} must be a bounded regular non-symlink file")
    fd = os.open(candidate, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise HomeImportError("input_invalid", f"{label} exceeds its size bound")
    return data


def _receipt(data: bytes) -> dict[str, Any]:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise HomeImportError("receipt_invalid", f"build receipt has duplicate key {key}")
            result[key] = value
        return result
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise HomeImportError("receipt_invalid", "build receipt is not JSON") from exc
    if not isinstance(document, dict):
        raise HomeImportError("receipt_invalid", "build receipt must be an object")
    return document


def _target(host: object, port: object, known_hosts: str | Path) -> tuple[dict[str, Any], bytes]:
    if not isinstance(host, str) or not _HOST.fullmatch(host) or ".." in host:
        raise HomeImportError("target_invalid", "host must be a bounded hostname or address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise HomeImportError("target_invalid", "port must be from 1 to 65535")
    trust = _read_regular(known_hosts, MAX_TRUST_BYTES, "known_hosts")
    if not trust.strip():
        raise HomeImportError("target_invalid", "known_hosts pins no host key")
    return {"host": host, "port": port, "known_hosts_sha256": sha256(trust).hexdigest()}, trust


def _bind(package: str | Path, build_receipt: str | Path, host: object, port: object,
          known_hosts: str | Path) -> tuple[dict[str, Any], bytes, bytes]:
    receipt_bytes = _read_regular(build_receipt, MAX_RECEIPT_BYTES, "build receipt")
    receipt = _receipt(receipt_bytes)
    project = receipt.get("project") if isinstance(receipt.get("project"), dict) else {}
    if project.get("target_profile") == EXTENSION_TARGET:
        try:
            layout = HomeNames.extension(Path(package).stem)
        except ValueError as exc:
            raise HomeImportError("package_invalid", str(exc)) from exc
    else:
        layout = home_names()
    package_name = layout.package
    if Path(package).name != package_name:
        raise HomeImportError("package_invalid", f"package file must be named {package_name}")
    data = _read_regular(package, MAX_PACKAGE_BYTES, "package")
    try:
        members, metadata = inspect_home_pkg(data, layout)
    except HomePackageError as exc:
        raise HomeImportError("package_invalid", f"package refused: {exc}") from exc
    digest = sha256(data).hexdigest()
    member_hashes = {name: sha256(payload).hexdigest() for name, payload in members.items()}
    recorded = receipt.get("package")
    if (
        receipt.get("schema_version") != "simplwin.home-project-result/v1"
        or receipt.get("success") is not True
        or not isinstance(recorded, dict)
        or recorded.get("schema_version") != HOME_PACKAGE_SCHEMA
        or recorded.get("dat_generation") not in DAT_GENERATION
    ):
        raise HomeImportError("receipt_invalid", "build receipt is not a successful Home package result")
    if recorded.get("sha256") != digest or recorded.get("bytes") != len(data):
        raise HomeImportError("receipt_mismatch", "package bytes disagree with the build receipt")
    if recorded.get("member_hashes") != member_hashes:
        raise HomeImportError("receipt_mismatch", "package members disagree with the build receipt")
    artifacts = receipt.get("artifacts")
    if not isinstance(artifacts, list) or not all(isinstance(item, dict) for item in artifacts):
        raise HomeImportError("receipt_invalid", "build receipt artifacts are malformed")
    by_path: dict[str, dict] = {}
    for item in artifacts:
        name = item.get("relative_path")
        if not isinstance(name, str) or name in by_path:
            raise HomeImportError("receipt_invalid", "build receipt artifacts are ambiguous")
        by_path[name] = item
    if (by_path.get(package_name) or {}).get("sha256") != digest or by_path[package_name].get("bytes") != len(data):
        raise HomeImportError("receipt_mismatch", "package artifact disagrees with the build receipt")
    driver_dll = layout.driver_dll
    if (by_path.get(driver_dll) or {}).get("sha256") != member_hashes[driver_dll]:
        raise HomeImportError("receipt_mismatch", "packed driver assembly disagrees with the built DLL")
    generated = receipt.get("generated_metadata")
    if generated is not None:
        assembly = generated.get("driver_assembly") if isinstance(generated, dict) else None
        if (
            not isinstance(assembly, dict)
            or assembly.get("version") != metadata.get("driverVersion")
            or assembly.get("class_name") != metadata.get("className")
        ):
            raise HomeImportError("receipt_mismatch", "packed .dat disagrees with the generated metadata receipt")
    communication = metadata.get("communication")
    identity = {
        "driver_id": metadata.get("driverId"),
        "manufacturer": metadata.get("manufacturer"),
        "base_model": metadata.get("baseModel"),
        "communication_type": communication.get("type") if isinstance(communication, dict) else None,
        "driver_version": metadata.get("driverVersion"),
        "class_name": metadata.get("className"),
        "assembly_file_name": metadata.get("assemblyFileName"),
    }
    if any(not isinstance(value, str) or not value or len(value) > 256 for value in identity.values()):
        raise HomeImportError("package_invalid", "packed .dat lacks a bounded driver identity")
    platforms = metadata.get("supportedPlatforms")
    if not isinstance(platforms, list) or not platforms or not all(isinstance(item, str) for item in platforms):
        raise HomeImportError("package_invalid", "packed .dat lacks supported platforms")
    identity["supported_platforms"] = list(platforms)
    target, trust = _target(host, port, known_hosts)
    plan = {
        "schema_version": HOME_IMPORT_PLAN_SCHEMA,
        "operation": "home-driver-package-handoff",
        "package": {"file_name": package_name, "sha256": digest, "bytes": len(data), "member_hashes": member_hashes},
        "build_receipt": {
            "sha256": sha256(receipt_bytes).hexdigest(),
            "project_id": project.get("project_id"),
            "lock_sha256": project.get("lock_sha256"),
            "dat_generation": recorded["dat_generation"],
        },
        "driver": identity,
        "catalog_replacement_key": [identity["manufacturer"], identity["base_model"], identity["communication_type"]],
        "target": target,
        "destination": {
            "kind": DESTINATION_KIND,
            "staging_directory": STAGING_DIRECTORY,
            "import_directory": IMPORT_DIRECTORY,
            "file_name": package_name,
            "existing_destination": "refuse-and-preserve",
            "create_directories": False,
        },
        "procedure": [
            "lease target", "one pinned-key SSH connection", "one SFTP channel",
            "require import directory", "require destination absent",
            "exclusive staging upload", "exact staged readback",
            "require destination absent", "rename staged file into import directory",
            "observe destination once",
        ],
        "not_performed": list(NOT_PERFORMED),
    }
    plan["plan_sha256"] = sha256(_canonical(plan)).hexdigest()
    return plan, data, trust


def plan_home_import(package: str | Path, build_receipt: str | Path, *, host: str, port: int = 22,
                     known_hosts: str | Path) -> dict[str, Any]:
    return _bind(package, build_receipt, host, port, known_hosts)[0]


def _password(reference: object) -> str:
    match = _SECRET_REF.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise HomeImportError("credential_invalid", "credential must be an env-dev:NAME reference")
    value = os.environ.get(match.group(1))
    if not value or len(value) > 4096 or any(char in value for char in "\r\n\x00"):
        raise HomeImportError("credential_invalid", "credential reference is unavailable or malformed")
    return value


def _status_reply(exc: BaseException) -> bool:
    """Paramiko maps SFTP status replies to errno-specific exceptions or a bare OSError without errno."""

    if isinstance(exc, (TimeoutError, ConnectionError, EOFError)):
        return False
    if type(exc) is FileNotFoundError:
        return exc.errno in (None, errno.ENOENT)
    if type(exc) is PermissionError:
        return exc.errno in (None, errno.EACCES)
    return type(exc) is OSError and exc.errno is None


def _lost(exc: BaseException) -> bool:
    return not _status_reply(exc)


class _DeadlineExceeded(Exception):
    """The whole-handoff budget ran out; distinct from a lost SFTP reply."""


class _Deadline:
    def __init__(self, seconds: float, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self) -> float:
        left = self._end - self._clock()
        if left <= 0:
            raise _DeadlineExceeded()
        return left


def _start_watchdog(seconds: float, action: Callable[[], None]) -> Callable[[], None]:
    timer = threading.Timer(seconds, action)
    timer.daemon = True
    timer.start()
    return timer.cancel


class _Stop(Exception):
    def __init__(self, status: str, failure: str) -> None:
        super().__init__(failure)
        self.status = status
        self.failure = failure


def _fatal(exc: BaseException) -> bool:
    return isinstance(exc, (KeyboardInterrupt, SystemExit, GeneratorExit))


def handoff_home_import(
    package: str | Path,
    build_receipt: str | Path,
    *,
    host: str,
    port: int = 22,
    known_hosts: str | Path,
    expected_plan_sha256: str,
    authorize_write: bool,
    username: str | None = None,
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    timeout: float = 20.0,
    deadline_seconds: float = 300.0,
    lease_dir: str | Path | None = None,
    transport_factory: Callable[[], Any] | None = None,
    clock: Callable[[], float] = time.monotonic,
    nonce: str | None = None,
) -> dict[str, Any]:
    """The SFTP transfer cannot establish catalog import on the processor."""

    if authorize_write is not True:
        raise HomeImportError("authorization_required", "Home package handoff requires authorize_write=true")
    if not isinstance(expected_plan_sha256, str) or not _DIGEST.fullmatch(expected_plan_sha256):
        raise HomeImportError("plan_invalid", "expected plan digest must be 64 lowercase hex characters")
    if type(timeout) not in (int, float) or not 1 <= timeout <= 60:
        raise HomeImportError("deadline_invalid", "timeout must be from 1 to 60 seconds")
    if type(deadline_seconds) not in (int, float) or not 10 <= deadline_seconds <= 900:
        raise HomeImportError("deadline_invalid", "deadline must be from 10 to 900 seconds")
    plan, data, trust = _bind(package, build_receipt, host, port, known_hosts)
    if plan["plan_sha256"] != expected_plan_sha256:
        raise HomeImportError("plan_drift", "package, receipt, driver, target or trust pin changed since the plan")
    if (credential_ref is None) == (credential_file is None):
        raise HomeImportError("credential_invalid", "choose exactly one credential reference or file")
    if credential_file is not None:
        from simplwin_session.credentials import CredentialFileError, read_credential_file

        try:
            file_username, password = read_credential_file(credential_file)
        except CredentialFileError as exc:
            raise HomeImportError("credential_invalid", str(exc)) from exc
        username = file_username or username
    else:
        password = _password(credential_ref)
    if not isinstance(username, str) or not username or len(username) > 128:
        raise HomeImportError("credential_invalid", "supply a bounded username in the credential file or --username")
    if nonce is None:
        nonce = secrets.token_hex(4)
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{8}", nonce):
        raise HomeImportError("plan_invalid", "staging nonce must be eight lowercase hex characters")

    from simplwin_session.actor import TargetKey, TwoOwnerRefusal, owned_transport
    from simplwin_session.connection import (
        SessionAuthenticationRefused, SessionConnectionFailed, SessionReconnectBlocked, bounded_factory,
    )

    if transport_factory is None:
        from simplwin_session.transports import validated_sftp_factory

        try:
            transport_factory = validated_sftp_factory(
                host, port, username=username, password=password, known_hosts_snapshot=trust, timeout=timeout,
            )
        except RuntimeError as exc:
            raise HomeImportError("trust_invalid", str(exc)) from exc
    factory = bounded_factory(transport_factory)
    staging = f"{STAGING_DIRECTORY}/simplwin-home-{plan['plan_sha256'][:16]}-{nonce}.partial"
    destination = f"{IMPORT_DIRECTORY}/{plan['destination']['file_name']}"
    receipt: dict[str, Any] = {
        "schema_version": HOME_IMPORT_RECEIPT_SCHEMA,
        "plan_sha256": plan["plan_sha256"],
        "target": {"host": host, "port": port},
        "package": {"sha256": plan["package"]["sha256"], "bytes": len(data)},
        "status": "refused",
        "failure": None,
        "host_key": None,
        "steps": [],
        "remote": {
            "staging_path": staging,
            "destination_path": destination,
            "staging": "not-created",
            "destination": "untouched",
            "destination_observation": "not-observed",
        },
        "upload_bytes_sent": 0,
        "claims": {
            "file_handoff": "not-complete",
            "catalog_import": "not-claimed",
            "driver_activation": "not-performed",
            "running_version": "not-observed",
            "rollback": "not-performed",
        },
        "not_performed": list(NOT_PERFORMED),
        "remaining_gates": [],
        "transport_factory_attempts": 0,
    }
    steps = receipt["steps"]
    remote = receipt["remote"]
    budget: _Deadline | None = None
    wrote = False
    sftp: Any = None

    def step(name: str, outcome: str) -> None:
        steps.append({"step": name, "outcome": outcome})

    def arm() -> None:
        assert budget is not None
        sftp.get_channel().settimeout(min(float(timeout), budget.remaining()))

    def call(name: str, operation: Callable[[], Any]) -> Any:
        try:
            arm()
            return operation()
        except _DeadlineExceeded:
            step(name, "deadline")
            raise _Stop("failed", "deadline_exceeded") from None
        except BaseException as exc:  # noqa: BLE001 - classified, never echoed
            if _fatal(exc) or isinstance(exc, _Stop):
                raise
            if _lost(exc):
                step(name, "reply-lost")
                raise _Stop("failed", "transport_lost") from None
            step(name, "not-found" if isinstance(exc, FileNotFoundError) else "refused-by-server")
            raise

    def require_absent(path: str, name: str) -> bool:
        try:
            call(name, lambda: sftp.lstat(path))
        except FileNotFoundError:
            return True
        except OSError:
            raise _Stop("failed" if wrote else "refused", "remote_state_unreadable") from None
        step(name, "present")
        return False

    def cleanup() -> None:
        if remote["staging"] in {"not-created", "unknown"}:
            return
        try:
            arm()
            sftp.remove(staging)
        except BaseException as exc:  # noqa: BLE001
            if _fatal(exc):
                raise
            step("remove-staging", "deadline" if isinstance(exc, _DeadlineExceeded) else "failed")
            remote["staging"] = "left-behind"
            return
        step("remove-staging", "ok")
        remote["staging"] = "removed"

    def rename_did_not_happen() -> bool:
        try:
            arm()
            staged = sftp.lstat(staging)
            intact = stat.S_ISREG(getattr(staged, "st_mode", 0) or 0) and getattr(staged, "st_size", None) == len(data)
            if intact:
                arm()
                try:
                    sftp.lstat(destination)
                except FileNotFoundError:
                    step("reconcile-rename", "not-renamed")
                    return True
        except BaseException as exc:  # noqa: BLE001 - any doubt stays doubt
            if _fatal(exc):
                raise
        step("reconcile-rename", "inconclusive")
        return False

    def uncertain() -> _Stop:
        remote["staging"] = "unknown"
        remote["destination"] = "unknown"
        receipt["claims"]["file_handoff"] = "uncertain"
        return _Stop("uncertain", "handoff_reply_lost")

    def transfer() -> None:
        nonlocal wrote
        try:
            info = call("stat-import-directory", lambda: sftp.stat(IMPORT_DIRECTORY))
        except FileNotFoundError:
            raise _Stop("refused", "import_directory_absent") from None
        except PermissionError:
            raise _Stop("refused", "import_directory_permission_denied") from None
        except OSError:
            raise _Stop("refused", "import_directory_unavailable") from None
        if not stat.S_ISDIR(getattr(info, "st_mode", 0) or 0):
            step("stat-import-directory", "not-a-directory")
            raise _Stop("refused", "import_directory_not_directory")
        step("stat-import-directory", "directory")
        if not require_absent(destination, "stat-destination"):
            remote["destination"] = "preserved-existing"
            raise _Stop("refused", "destination_occupied")
        if not require_absent(staging, "stat-staging"):
            raise _Stop("refused", "staging_name_occupied")

        wrote = True
        try:
            arm()
            stream = sftp.open(staging, "wx")
            remote["staging"] = "created"
            try:
                for offset in range(0, len(data), CHUNK_BYTES):
                    arm()
                    chunk = data[offset:offset + CHUNK_BYTES]
                    stream.write(chunk)
                    receipt["upload_bytes_sent"] = offset + len(chunk)
                arm()
            finally:
                stream.close()
        except BaseException as exc:  # noqa: BLE001 - classified, never echoed
            if _fatal(exc):
                raise
            deadline = isinstance(exc, _DeadlineExceeded)
            lost = not deadline and _lost(exc)
            step("upload-staging", "deadline" if deadline else "reply-lost" if lost else "refused-by-server")
            if lost:
                remote["staging"] = "unknown"
                raise _Stop("failed", "transport_lost") from None
            cleanup()
            raise _Stop("failed", "deadline_exceeded" if deadline else "upload_refused") from None
        step("upload-staging", "ok")

        try:
            staged = call("stat-staging-size", lambda: sftp.lstat(staging))
            if not stat.S_ISREG(getattr(staged, "st_mode", 0) or 0) or getattr(staged, "st_size", None) != len(data):
                step("stat-staging-size", "size-mismatch")
                raise _Stop("failed", "staging_size_mismatch")
            step("stat-staging-size", "exact")
            digest, total = call("readback-staging", lambda: _readback(sftp, staging, len(data), arm))
            if total != len(data) or digest != plan["package"]["sha256"]:
                step("readback-staging", "mismatch")
                raise _Stop("failed", "readback_mismatch")
            step("readback-staging", "exact")
            remote["staging"] = "verified"
            if not require_absent(destination, "restat-destination"):
                remote["destination"] = "preserved-existing"
                raise _Stop("failed", "destination_occupied")
        except _Stop as stop:
            if stop.failure == "transport_lost":
                remote["staging"] = "unknown"
            else:
                cleanup()
            raise
        except OSError:
            cleanup()
            raise _Stop("failed", "readback_refused") from None

        try:
            arm()
        except _DeadlineExceeded:
            step("rename-into-import", "deadline")
            cleanup()
            raise _Stop("failed", "deadline_exceeded") from None
        try:
            sftp.rename(staging, destination)
        except BaseException as exc:  # noqa: BLE001 - classified, never echoed
            if _fatal(exc):
                raise
            if _lost(exc):
                step("rename-into-import", "reply-lost")
                raise uncertain() from None
            step("rename-into-import", "refused-by-server")
            if not rename_did_not_happen():
                raise uncertain() from None
            cleanup()
            raise _Stop("failed", "rename_refused") from None
        step("rename-into-import", "ok")
        remote["staging"] = "renamed"
        remote["destination"] = "handed-off"
        receipt["status"] = "handed-off"
        receipt["claims"]["file_handoff"] = "complete"
        receipt["remaining_gates"] = ["driver-activation-not-checked"]
        try:
            arm()
            observed = sftp.lstat(destination)
            remote["destination_observation"] = (
                "present-exact-size"
                if stat.S_ISREG(getattr(observed, "st_mode", 0) or 0) and getattr(observed, "st_size", None) == len(data)
                else "present-size-differs"
            )
        except FileNotFoundError:
            remote["destination_observation"] = "absent-possibly-consumed"
        except BaseException as exc:  # noqa: BLE001 - observation only
            if _fatal(exc):
                raise
            remote["destination_observation"] = "not-observed"
        step("observe-destination", remote["destination_observation"])

    def _no_watchdog() -> None:
        return None

    cancel_watchdog: Callable[[], None] = _no_watchdog
    try:
        with owned_transport(
            TargetKey(host, port), factory, operation="home-driver-import",
            purpose="bounded Home package handoff", lease_dir=lease_dir,
        ) as owner:
            handle = owner.handle
            budget = _Deadline(float(deadline_seconds), clock)
            cancel_watchdog = _start_watchdog(float(deadline_seconds), handle.close)
            step("connect", "authenticated")
            try:
                key_type, key_blob = handle.remote_host_key()
                receipt["host_key"] = {
                    "type": str(key_type),
                    "sha256": "SHA256:" + base64.b64encode(sha256(key_blob).digest()).decode().rstrip("="),
                }
            except Exception:  # noqa: BLE001 - identity is recorded when readable
                receipt["host_key"] = None
            try:
                try:
                    sftp = handle.open_sftp(timeout=min(float(timeout), budget.remaining()))
                    arm()
                except BaseException as exc:  # noqa: BLE001
                    if _fatal(exc):
                        raise
                    step("open-sftp", "deadline" if isinstance(exc, _DeadlineExceeded) else "failed")
                    raise _Stop("failed", "deadline_exceeded" if isinstance(exc, _DeadlineExceeded)
                                else "sftp_unavailable") from None
                step("open-sftp", "ok")
                transfer()
            finally:
                cancel_watchdog()
                if sftp is not None:
                    try:
                        sftp.close()
                    except Exception:  # noqa: BLE001 - shutdown must not raise
                        pass
    except _Stop as stop:
        receipt["status"] = stop.status
        receipt["failure"] = stop.failure
    except SessionAuthenticationRefused:
        receipt["failure"] = "authentication_refused"
    except TwoOwnerRefusal:
        receipt["failure"] = "session_already_owned"
    except SessionReconnectBlocked:
        receipt["failure"] = "connection_blocked"
    except SessionConnectionFailed:
        receipt["failure"] = "transport_failed"
    finally:
        cancel_watchdog()
        receipt["transport_factory_attempts"] = factory.attempt_count
    _redact(receipt, password, credential_ref)
    return receipt


def _readback(sftp: Any, path: str, expected: int, arm: Callable[[], None]) -> tuple[str, int]:
    digest = sha256()
    total = 0
    arm()
    with sftp.open(path, "rb") as stream:
        while True:
            arm()
            chunk = stream.read(min(CHUNK_BYTES, expected + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > expected:
                break
            digest.update(chunk)
    return digest.hexdigest(), total


def _redact(value: Any, *secrets_: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str):
                for secret in secrets_:
                    if secret:
                        item = item.replace(secret, "[REDACTED]")
                value[key] = item
            else:
                _redact(item, *secrets_)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                for secret in secrets_:
                    if secret:
                        item = item.replace(secret, "[REDACTED]")
                value[index] = item
            else:
                _redact(item, *secrets_)
