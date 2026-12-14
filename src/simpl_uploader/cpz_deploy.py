"""On CP4N, progload only unpacks a CPZ. Starting it requires flat staging, progregister and progreset."""

from __future__ import annotations

import hashlib
import io
import json
import re
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping
from xml.etree import ElementTree

from ._identity import IDENTITY_SCHEMA, _normalized_output, capture_target_identity_on_client
from ._ssh import UploadError
from .transaction import TargetPolicy
from simplwin_assets import canonical_json
from simplwin_fsio import create_exclusive, windows_cannot_store
from simplwin_session import actor as session_actor
from simplwin_session.connection import bounded_factory
from simplwin_session.credentials import read_credential_file
from simplwin_session.diagnostics import _slot_pattern, error_log_entries, error_log_is_whole
from simplwin_session.transports import validated_ssh_factory

from simplwin_transaction.slot import (
    SlotError, SlotSession, clear_slot_directory, initialization_events, is_directory,
    preserve, preserve_digest, registered_slots, slot_dir, slot_has_no_process, slot_inventory,
    write_new_slot_file,
)

RESULT_SCHEMA = "simplwin.cpz-deploy/v1"
RECEIPT_SCHEMA = "simplwin.cpz-deploy-receipt/v2"
RECEIPT_FILE = "CPZ-DEPLOY.json"
PROGRAM_INFO = "ProgramInfo.config"
HOST_PROGRAM = "SimplSharpPro.exe"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 256
MAX_CONSOLE_LINES = 100
MAX_LOG_ENTRIES = 20
START_GRACE_SECONDS = 3.0
IDENTITY_ATTEMPTS = 3
_ENTRY_POINT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_MEMBER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_. +()\[\]-]{0,254}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SECRET_REF = re.compile(r"^env-dev:([A-Za-z_][A-Za-z0-9_]*)$")
_START_FAILURES = ("exited ungracefully", "Do Not Start", "Cannot open assembly", "shutting down unexpectedly")


class CpzDeployError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class CpzPlan:
    policy: TargetPolicy
    policy_sha256: str
    slot: int
    archive: Path
    archive_sha256: str
    entry_point: str
    friendly_name: str
    compiled_on: str
    members: tuple[dict[str, Any], ...]
    preserve_to: Path
    route: dict[str, Any]

    def report(self) -> dict[str, Any]:
        return {
            "target": {"target_id": self.policy.target_id, "host": self.policy.host, "port": self.policy.port,
                       "slot": self.slot, "classification": self.policy.classification, "route": self.route,
                       "policy_sha256": self.policy_sha256},
            "candidate": {"archive": self.archive.name, "sha256": self.archive_sha256, "entry_point": self.entry_point,
                          "friendly_name": self.friendly_name, "compiled_on": self.compiled_on,
                          "members": len(self.members)},
            "commands": [f"progregister -P:{self.slot} -C:{self.entry_point}", f"progreset -P:{self.slot}"],
        }


def _pinned_members(plan: CpzPlan) -> dict[str, bytes]:
    with plan.archive.open("rb") as stream:
        raw = stream.read(MAX_ARCHIVE_BYTES + 1)
    if len(raw) > MAX_ARCHIVE_BYTES or hashlib.sha256(raw).hexdigest() != plan.archive_sha256:
        raise CpzDeployError("CPZ-ARCHIVE", "the archive changed after planning")
    with zipfile.ZipFile(io.BytesIO(raw)) as bundle:
        return {item["name"]: bundle.read(item["name"]) for item in plan.members}


def read_archive(path: str | Path) -> dict[str, Any]:
    archive = Path(path).expanduser().absolute()
    if archive.is_symlink() or not archive.is_file() or archive.suffix.casefold() != ".cpz":
        raise CpzDeployError("CPZ-ARCHIVE", "the candidate must be a regular .cpz file")
    if archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise CpzDeployError("CPZ-ARCHIVE", "the archive exceeds the size limit")
    try:
        content = archive.read_bytes()
        with zipfile.ZipFile(io.BytesIO(content)) as bundle:
            entries = bundle.infolist()
            names = [entry.filename for entry in entries]
            if (not entries or len(entries) > MAX_MEMBERS or len({name.casefold() for name in names}) != len(names)
                    or any(entry.is_dir() or not _MEMBER.fullmatch(entry.filename) or entry.flag_bits & 1
                           for entry in entries)):
                raise CpzDeployError("CPZ-ARCHIVE", "the archive must hold a bounded set of unique flat members")
            if sum(entry.file_size for entry in entries) > MAX_ARCHIVE_BYTES:
                raise CpzDeployError("CPZ-ARCHIVE", "the archive's members exceed the size limit")
            if PROGRAM_INFO not in names or HOST_PROGRAM not in names:
                raise CpzDeployError("CPZ-ARCHIVE", f"the archive lacks {PROGRAM_INFO} or {HOST_PROGRAM}")
            info = ElementTree.fromstring(bundle.read(PROGRAM_INFO))
            members = tuple(
                {"name": entry.filename, "bytes": entry.file_size, "sha256": hashlib.sha256(bundle.read(entry)).hexdigest()}
                for entry in entries
            )
    except (zipfile.BadZipFile, ElementTree.ParseError, OSError) as exc:
        raise CpzDeployError("CPZ-ARCHIVE", f"the archive is unreadable: {exc}") from exc
    entry_point = (info.findtext("RequiredInfo/EntryPoint") or "").strip()
    friendly = (info.findtext("RequiredInfo/FriendlyName") or "").strip()
    if not _ENTRY_POINT.fullmatch(entry_point) or f"{entry_point}.dll" not in names or not friendly:
        raise CpzDeployError("CPZ-ARCHIVE", "ProgramInfo.config names no entry point assembly the archive holds")
    return {"path": archive, "sha256": hashlib.sha256(content).hexdigest(), "entry_point": entry_point, "friendly_name": friendly,
            "compiled_on": (info.findtext("OptionalInfo/CompiledOn") or "").strip(), "members": members}


def plan_cpz_deploy(
    target_policy: str | Path, cpz: str | Path, build_result: str | Path, slot: int, preserve_to: str | Path,
) -> CpzPlan:
    policy, policy_digest = TargetPolicy.load_bound(target_policy)
    if type(slot) is not int or slot not in policy.allowed_slots:
        raise CpzDeployError("CPZ-SLOT", f"the target policy does not allow slot {slot}")
    if policy.route_depends_on_slot(slot):
        raise CpzDeployError("CPZ-SLOT", "the route to this target runs in that slot")
    if policy.runtime_truth_table_required:
        raise CpzDeployError("CPZ-POLICY", "CPZ startup cannot satisfy a required digital truth table")
    archive = read_archive(cpz)
    try:
        result = json.loads(Path(build_result).read_bytes())
    except (OSError, ValueError) as exc:
        raise CpzDeployError("CPZ-BUILD-RESULT", f"the build result is unreadable: {exc}") from exc
    artifacts = result.get("artifacts") if isinstance(result, dict) else None
    if (not isinstance(artifacts, list) or result.get("success") is not True or result.get("result_kind") != "cpz_packaged"
            or not any(isinstance(item, dict) and item.get("sha256") == archive["sha256"]
                       and item.get("relative_path") == archive["path"].name for item in artifacts)):
        raise CpzDeployError("CPZ-BUILD-RESULT", "the build result did not emit this archive")
    saved = Path(preserve_to).expanduser().absolute()
    if saved.is_symlink() or (saved.exists() and (not saved.is_dir() or any(saved.iterdir()))):
        raise CpzDeployError("CPZ-PRESERVE", "the preserve directory must be new or empty")
    return CpzPlan(policy, policy_digest, slot, archive["path"],
                   archive["sha256"], archive["entry_point"], archive["friendly_name"], archive["compiled_on"],
                   archive["members"], saved, policy.require_route())


def _registration(output: str, slot: int) -> tuple[bool, str]:
    if slot not in registered_slots(output):
        return False, ""
    found = re.search(rf"^.*Program\s+0*{int(slot)}\s+is registered(.*)$", output, re.IGNORECASE | re.MULTILINE)
    if found is None:
        raise CpzDeployError("CPZ-REGISTRATION", "the registration listing is ambiguous")
    _, separator, name = found.group(1).partition(":")
    return True, name.strip() if separator else ""


def _credentials(username: str, credential_ref: str | None, credential_file: str | Path | None) -> tuple[str, str]:
    if (credential_ref is None) == (credential_file is None):
        raise CpzDeployError("CPZ-CREDENTIAL", "choose exactly one of a credential reference or a credential file")
    if credential_file is not None:
        file_username, password = read_credential_file(credential_file)
        return file_username or username, password
    import os

    match = _SECRET_REF.fullmatch(credential_ref) if isinstance(credential_ref, str) else None
    value = os.environ.get(match.group(1)) if match else None
    if not value or len(value) > 4096 or any(ch in value for ch in "\r\n\x00"):
        raise CpzDeployError("CPZ-CREDENTIAL", "the credential reference is unavailable or malformed")
    return username, value


class _Session:
    def __init__(self, policy: TargetPolicy, slot: int, *, username: str, credential_ref: str | None,
                 credential_file: str | Path | None, known_hosts: str | Path | None, lease_dir: str | Path | None,
                 operation: str, timeout: float, transport_factory: Callable[[], Any] | None) -> None:
        self.password = ""
        if transport_factory is None:
            username, self.password = _credentials(username, credential_ref, credential_file)
            transport_factory = validated_ssh_factory(
                policy.host, policy.port, username=username, password=self.password, known_hosts=known_hosts,
                identity_file=None, timeout=timeout)
        self.policy = policy
        self.timeout = timeout
        self.identity_evidence: dict[str, Any] = {}
        self._transports: list[Any] = []

        def opened() -> Any:
            self._transports.append(transport_factory())
            return self._transports[-1]

        self.actor = session_actor.open_session(
            session_actor.TargetKey(policy.host, policy.port), bounded_factory(opened),
            operation=operation, purpose="SIMPL# Pro program deployment", lease_dir=lease_dir)
        self.console = SlotSession(actor=self.actor, slot=slot, command_timeout=timeout,
                                   classification=policy.classification)

    def close(self) -> None:
        self.actor.close(reason="cpz-deploy-complete")

    def clean(self, text: str) -> str:
        if self.password:
            text = text.replace(self.password, "[REDACTED]")
        return _CONTROL.sub("", text).strip()

    def identity_matches(self) -> bool:
        client = getattr(self._transports[-1], "client", None) if self._transports else None
        if client is not None:
            # CP4N program output can cause transient identity mismatches that clear on retry.
            for _ in range(IDENTITY_ATTEMPTS):
                try:
                    observed = capture_target_identity_on_client(client, op_timeout_sec=self.timeout)
                except UploadError as exc:
                    self.identity_evidence = {"error": self.clean(str(exc))[:200]}
                    continue
                if observed["identity_sha256"] == self.policy.identity_sha256:
                    self.identity_evidence = {}
                    return True
                self.identity_evidence = {
                    "host_key_sha256": observed["host_key"]["sha256"],
                    "replies": {command: self.clean(text)[:200] for command, text in observed["responses"].items()},
                }
            return False
        key = self.actor.remote_host_key()
        if key is None:
            return False
        core = {
            "schema_version": IDENTITY_SCHEMA,
            "host_key": {"type": key[0], "sha256": hashlib.sha256(key[1]).hexdigest()},
            "probes": {
                command: hashlib.sha256(_normalized_output(reading.output.encode("utf-8")).encode("utf-8")).hexdigest()
                for command, reading in (("ver", self.console.version()), ("hostname", self.console.hostname()))
            },
        }
        return hashlib.sha256(canonical_json(core)).hexdigest() == self.policy.identity_sha256

    def slot_log(self) -> tuple[list[dict[str, Any]], bool]:
        """The slot's entries, and whether the processor printed its log to the end."""

        text = self.console.error_log().output
        pattern = _slot_pattern(self.console.slot)
        return [entry for entry in error_log_entries(text) if pattern.search(entry["text"])], error_log_is_whole(text)

    def console_lines(self, text: str, seconds: float) -> list[str]:
        lines = [self.clean(line) for line in text.splitlines()]
        deadline = time.monotonic() + seconds
        while (remaining := deadline - time.monotonic()) > 0:
            event = self.actor.next_event(timeout=min(remaining, 0.25))
            if event is not None and event.channel == "console":
                lines.append(self.clean(event.text))
        return [line[:512] for line in lines if line][:MAX_CONSOLE_LINES]


def _listing(sftp, slot: int) -> tuple[list[str], list[str]]:
    files, directories = [], []
    for entry in sftp.listdir_attr(slot_dir(slot)):
        (directories if is_directory(entry) else files).append(entry.filename)
    return sorted(files), sorted(directories)


def _saved_payload(saved: Path, receipt: Mapping[str, Any], directories: list[str]) -> dict[str, bytes]:
    payload = {}
    if not isinstance(directories, list) or any(not isinstance(n, str) or windows_cannot_store(n) for n in directories):
        raise CpzDeployError("CPZ-PRESERVE", "invalid saved directory names")
    for item in receipt["files"]:
        name = item["name"]
        if not isinstance(name, str) or windows_cannot_store(name) or name in payload or name in directories:
            raise CpzDeployError("CPZ-PRESERVE", "invalid preserved file name")
        source = saved / name
        if source.is_symlink() or not source.is_file():
            raise CpzDeployError("CPZ-PRESERVE", "a preserved file is unavailable")
        payload[name] = source.read_bytes()
        if hashlib.sha256(payload[name]).hexdigest() != item["sha256"]:
            raise CpzDeployError("CPZ-PRESERVE", "a preserved file changed")
    return payload


def _take_out(session: _Session, saved: Path, receipt: Mapping[str, Any], directories: list[str],
              expected: Mapping[str, Any]) -> dict[str, Any]:
    console, slot = session.console, session.console.slot
    remote = slot_dir(slot)
    report: dict[str, Any] = {"attempted": False, "passed": False}
    try:
        payload = _saved_payload(saved, receipt, directories)
        if slot_inventory(console.open_files(), remote) != expected:
            raise CpzDeployError("CPZ-RESTORE-BINDING", "the slot changed before stopping")
        report["attempted"] = True
        if slot in registered_slots(console.registration().output):
            console.stop_program()
            console.unregister()
        for attempt in range(5):
            if attempt:
                time.sleep(0.25)
            report["unregistered"] = slot not in registered_slots(console.registration().output)
            report["no_slot_process"] = slot_has_no_process(console.taskstat().output, slot)
            if report["unregistered"] and report["no_slot_process"]:
                break
        else:
            return {**report, "error": "the slot did not finish stopping and unregistering"}
        sftp = console.open_files()
        clear_slot_directory(sftp, remote, expected=expected)
        for name in directories:
            sftp.mkdir(f"{remote}/{name}")
        for name, content in payload.items():
            write_new_slot_file(sftp, remote, name, content)
        restored = {item["name"]: item["sha256"] for item in receipt["files"]}
        restored.update({name: {} for name in directories})
        report["files_restored"] = len(payload)
        report["directory_matches"] = slot_inventory(sftp, remote) == restored
        report["passed"] = (report["directory_matches"] and slot not in registered_slots(console.registration().output)
                            and slot_has_no_process(console.taskstat().output, slot))
    except Exception as exc:
        report["error"] = getattr(exc, "code", type(exc).__name__)
    return report


def _result(plan_report: Mapping[str, Any], state: str, **fields: Any) -> dict[str, Any]:
    return {"schema_version": RESULT_SCHEMA, "state": state, "success": state in ("planned", "committed", "restored"),
            **plan_report, **fields}


def deploy_cpz(
    plan: CpzPlan,
    *,
    username: str = "crestron",
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    known_hosts: str | Path | None = None,
    lease_dir: str | Path | None = None,
    expect_console: str | None = None,
    start_timeout: float = 60.0,
    command_timeout: float = 20.0,
    transport_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """A device-side outcome is a result, never an exception."""

    if expect_console is not None and (not expect_console or len(expect_console) > 256
                                       or any(ch in expect_console for ch in "\r\n\x00")):
        raise CpzDeployError("CPZ-EXPECT-CONSOLE", "the expected console text must be one bounded line")
    if not 5 <= start_timeout <= 300:
        raise CpzDeployError("CPZ-START-TIMEOUT", "the start timeout must be from 5 to 300 seconds")
    base = plan.report()
    try:
        payload = _pinned_members(plan)
        if plan.policy.require_route() != plan.route or plan.policy.route_depends_on_slot(plan.slot):
            raise CpzDeployError("CPZ-SLOT", "the approved route changed or uses the slot")
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        return _result(base, "refused", reason_code=getattr(exc, "code", "CPZ-ARCHIVE"),
                       error="the archive or route no longer matches the plan", slot_changed=False, logins=0)
    try:
        session = _Session(plan.policy, plan.slot, username=username, credential_ref=credential_ref,
                           credential_file=credential_file, known_hosts=known_hosts, lease_dir=lease_dir,
                           operation="cpz-deploy", timeout=command_timeout, transport_factory=transport_factory)
    except session_actor.SessionActorError as exc:
        return _result(base, "refused", reason_code="CPZ-SESSION", error=type(exc).__name__, slot_changed=False)
    console, slot = session.console, plan.slot
    gates: dict[str, Any] = {}
    mutated = False
    receipt: Mapping[str, Any] | None = None
    directories: list[str] = []
    expected: dict[str, Any] = {}
    try:
        try:
            gates["identity_matches_policy"] = session.identity_matches()
            if session.identity_evidence:
                gates["identity_observed"] = session.identity_evidence
            listing = console.registration().output
            registered, name = _registration(listing, slot)
            running = not slot_has_no_process(console.taskstat().output, slot)
            shells, _ = console.shell_connections()
            gates.update(slot_unregistered=not registered, incumbent_name=name, slot_has_no_process=not running,
                         registered_slots=sorted(registered_slots(listing)),
                         console_is_exclusive=shells == 1)
            if not gates["identity_matches_policy"]:
                raise CpzDeployError("CPZ-TARGET-BINDING", "the unit did not answer as the target policy binds it")
            if registered or running:
                raise CpzDeployError("CPZ-SLOT-REGISTERED", f"slot {slot} holds a registered or running program; only "
                                     "an unregistered slot can be loaded and put back as found")
            if shells != 1:
                raise CpzDeployError("CPZ-CONSOLE-SHARED", "another console session is connected to the unit")
            entries, whole_before = session.slot_log()
            gates["error_log_read_whole"] = whole_before
            if not whole_before:
                raise CpzDeployError("CPZ-ERROR-LOG", "the initial error log was incomplete")
            log_before = {entry["text"] for entry in entries}
            sftp = console.open_files()
            remote = slot_dir(slot)
            found, directories = _listing(sftp, slot)
            gates.update(slot_files=len(found), slot_folders=directories)
            if any(sftp.listdir(f"{remote}/{name}") for name in directories):
                raise CpzDeployError("CPZ-SLOT-DIRECTORY", "the slot holds a folder that is not empty")
            receipt = preserve(sftp, slot, plan.preserve_to, empty_directories=directories)
            gates.update(preserved_files=len(receipt["files"]), preserved_sha256=preserve_digest(receipt))
            original = {item["name"]: item["sha256"] for item in receipt["files"]}
            original.update({name: {} for name in directories})
            if (slot in registered_slots(console.registration().output)
                    or not slot_has_no_process(console.taskstat().output, slot)
                    or console.shell_connections()[0] != 1 or slot_inventory(sftp, remote) != original):
                raise CpzDeployError("CPZ-SLOT-CHANGED", "the slot changed during preservation")
            mutated = True
            clear_slot_directory(sftp, remote, expected=original)
            for item in plan.members:
                write_new_slot_file(sftp, remote, item["name"], payload[item["name"]])
                expected[item["name"]] = item["sha256"]
            gates["staged_members_match"] = slot_inventory(sftp, remote) == expected
            if not gates["staged_members_match"]:
                raise CpzDeployError("CPZ-STAGE", "the staged members are not the archive's")
            console.register_entrypoint(plan.entry_point)
            registered, _ = _registration(console.registration().output, slot)
            if not registered:
                raise CpzDeployError("CPZ-REGISTER", "the entry point did not register")
            reset = console.reset(timeout=command_timeout, settle=start_timeout)
            lines = session.console_lines(reset.output, START_GRACE_SECONDS)
            events = initialization_events(reset.output, slot)
            registered, name = _registration(console.registration().output, slot)
            entries, whole_after = session.slot_log()
            log_new = [entry for entry in entries if entry["text"] not in log_before]
            gates.update(
                initialization_events=events,
                initialized=bool(events) and events[-1] == "initialized",
                registered_as=name,
                registration_names_program=registered and name == plan.friendly_name,
                error_log_read_whole=whole_after,
                error_log_start_failure=any(marker.casefold() in entry["text"].casefold()
                                            for entry in log_new for marker in _START_FAILURES),
            )
            if expect_console is not None:
                gates["expected_console_line_seen"] = any(expect_console in line for line in lines)
            started = (gates["initialized"] and gates["registration_names_program"]
                       and not gates["error_log_start_failure"] and gates.get("expected_console_line_seen", True))
            evidence = {"console_lines": lines,
                        "error_log_new": [{**entry, "text": session.clean(entry["text"])[:1024]}
                                          for entry in log_new[-MAX_LOG_ENTRIES:]]}
            installed = slot_inventory(console.open_files(), remote)
            if isinstance(installed.get("hashFile.hash"), dict):
                expected["hashFile.hash"] = installed["hashFile.hash"]
            if installed != expected:
                raise CpzDeployError("CPZ-STAGE", "the installed members differ from the archive")
            if not started:
                raise _StartFailed(evidence)
            if not whole_after:
                raise _StartFailed(evidence, "CPZ-ERROR-LOG", "the processor stopped part-way through its error log")
            record = {"schema_version": RECEIPT_SCHEMA, **base, "directories": directories,
                      "installed_sha256": hashlib.sha256(canonical_json(installed)).hexdigest(),
                      "preserved_sha256": gates["preserved_sha256"]}
            create_exclusive(plan.preserve_to / RECEIPT_FILE, canonical_json(record))
            return _result(base, "committed", gates=gates, slot_changed=True, preserved_to=str(plan.preserve_to),
                           logins=1, **evidence)
        except Exception as exc:
            code = getattr(exc, "code", None) or "CPZ-DEVICE"
            evidence = exc.evidence if isinstance(exc, _StartFailed) else {}
            error = str(exc) if code != "CPZ-DEVICE" else type(exc).__name__
            if not mutated:
                return _result(base, "refused", reason_code=code, error=session.clean(error), gates=gates,
                               slot_changed=False, logins=1)
            rollback = _take_out(session, plan.preserve_to, receipt, directories, expected)
            return _result(base, "rolled_back" if rollback["passed"] else "rollback_failed", reason_code=code,
                           error=session.clean(error), gates=gates, rollback=rollback, slot_changed=not rollback["passed"],
                           preserved_to=str(plan.preserve_to), logins=1, **evidence)
    finally:
        session.close()


class _StartFailed(Exception):
    def __init__(self, evidence: dict[str, Any], code: str = "CPZ-START",
                 error: str = "the program did not start as its archive declares") -> None:
        super().__init__(error)
        self.evidence, self.code = evidence, code


def restore_cpz_slot(
    target_policy: str | Path,
    preserved: str | Path,
    slot: int,
    *,
    username: str = "crestron",
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    known_hosts: str | Path | None = None,
    lease_dir: str | Path | None = None,
    command_timeout: float = 20.0,
    transport_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    policy, policy_digest = TargetPolicy.load_bound(target_policy)
    saved = Path(preserved).expanduser().absolute()
    if (type(slot) is not int or slot not in policy.allowed_slots or policy.route_depends_on_slot(slot)
            or saved.is_symlink() or (saved / RECEIPT_FILE).is_symlink() or (saved / "MANIFEST.json").is_symlink()):
        raise CpzDeployError("CPZ-PRESERVE", "invalid slot, route or preserve directory")
    try:
        record = json.loads((saved / RECEIPT_FILE).read_bytes())
        receipt = json.loads((saved / "MANIFEST.json").read_bytes())
        target = record["target"]
        if (record["schema_version"] != RECEIPT_SCHEMA or target["target_id"] != policy.target_id
                or target["host"] != policy.host or target["port"] != policy.port
                or target["slot"] != slot or receipt["slot"] != slot or target["policy_sha256"] != policy_digest
                or preserve_digest(receipt) != record["preserved_sha256"] or not record["installed_sha256"]):
            raise CpzDeployError("CPZ-PRESERVE", "the deployment does not match this target and slot")
        _saved_payload(saved, receipt, record["directories"])
        base = {"target": {**target, "route": policy.require_route()}, "candidate": record["candidate"]}
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise CpzDeployError("CPZ-PRESERVE", "the saved deployment or its policy does not match") from exc
    try:
        session = _Session(policy, slot, username=username, credential_ref=credential_ref,
                           credential_file=credential_file, known_hosts=known_hosts, lease_dir=lease_dir,
                           operation="cpz-restore", timeout=command_timeout, transport_factory=transport_factory)
    except session_actor.SessionActorError as exc:
        return _result(base, "refused", reason_code="CPZ-SESSION", error=type(exc).__name__, slot_changed=False)
    try:
        try:
            identity = session.identity_matches()
            registered, name = _registration(session.console.registration().output, slot)
            inventory = slot_inventory(session.console.open_files(), slot_dir(slot))
            gates = {"identity_matches_policy": identity, "registered_as": name,
                     "console_is_exclusive": session.console.shell_connections()[0] == 1,
                     "slot_holds_the_deployment": (
                         hashlib.sha256(canonical_json(inventory)).hexdigest() == record["installed_sha256"]
                         and (name == record["candidate"]["friendly_name"] if registered
                              else slot_has_no_process(session.console.taskstat().output, slot)))}
            if not all(gates[k] for k in ("identity_matches_policy", "console_is_exclusive", "slot_holds_the_deployment")):
                return _result(base, "refused", reason_code="CPZ-RESTORE-BINDING", gates=gates, slot_changed=False,
                               error="the target, console or installed files differ from this deployment", logins=1)
            restore = _take_out(session, saved, receipt, record["directories"], inventory)
            return _result(base, "restored" if restore["passed"] else "restore_failed", gates=gates, restore=restore,
                           slot_changed=restore["attempted"], logins=1)
        except (SlotError, session_actor.SessionActorError, OSError, ValueError, KeyError, TypeError) as exc:
            return _result(base, "refused", reason_code=getattr(exc, "code", "CPZ-DEVICE"),
                           error=type(exc).__name__, slot_changed=False, logins=1)
    finally:
        session.close()
