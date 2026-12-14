from __future__ import annotations

from pathlib import Path, PurePosixPath
from hashlib import sha256
import math
import re
import time
from typing import Callable
import uuid
import zipfile

from ._paths import program_directory_sftp, validate_slot
from ._progload import run_progload
from ._sftp import sftp_put, sftp_remove, sftp_sha256
from ._ssh import UploadError, open_ssh
from ._stage import copy_to_program_slot
from ._verify import verify_upload
from .build_deploy import BuildDeployResult, build_and_deploy_transactional
from .result import UploadResult
from .transaction import TransactionalDeployResult, deploy_transactional

__all__ = [
    "BuildDeployResult",
    "UploadResult",
    "TransactionalDeployResult",
    "build_and_deploy_transactional",
    "deploy_transactional",
]

def _null_log(_: str) -> None:
    pass


def _file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_timeout(value: float, *, name: str, maximum: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not 0 < float(value) <= maximum
    ):
        raise UploadError(
            "invalid_input", f"{name} must be greater than zero and at most {maximum:g}s"
        )
    return float(value)


def _validate_lpz_archive(path: Path) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > 20_000:
                raise UploadError(
                    "invalid_input", ".lpz must contain between 1 and 20,000 entries"
                )
            total_uncompressed = 0
            normalized_names: set[str] = set()
            boot_info: zipfile.ZipInfo | None = None
            for info in infos:
                raw_name = info.filename
                if "\x00" in raw_name:
                    raise UploadError("invalid_input", ".lpz contains a NUL path")
                portable_name = raw_name.replace("\\", "/")
                candidate = PurePosixPath(portable_name)
                parts = candidate.parts
                if (
                    candidate.is_absolute()
                    or not parts
                    or any(part in {"", ".", ".."} for part in parts)
                    or re.match(r"^[A-Za-z]:", portable_name)
                    or any(":" in part for part in parts)
                ):
                    raise UploadError(
                        "invalid_input", f".lpz contains an unsafe path: {raw_name!r}"
                    )
                normalized = "/".join(parts).casefold().rstrip("/")
                if normalized in normalized_names:
                    raise UploadError(
                        "invalid_input",
                        f".lpz contains a case-insensitive path collision: {raw_name!r}",
                    )
                normalized_names.add(normalized)
                if info.flag_bits & 0x1:
                    raise UploadError("invalid_input", ".lpz contains an encrypted entry")
                unix_kind = (info.external_attr >> 16) & 0o170000
                if unix_kind == 0o120000:
                    raise UploadError("invalid_input", ".lpz contains a symbolic link")
                if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    raise UploadError(
                        "invalid_input", ".lpz uses an unsupported compression method"
                    )
                if info.file_size < 0 or info.file_size > 2 * 1024**3:
                    raise UploadError("invalid_input", ".lpz entry exceeds the 2 GiB bound")
                total_uncompressed += info.file_size
                if total_uncompressed > 8 * 1024**3:
                    raise UploadError(
                        "invalid_input", ".lpz uncompressed content exceeds 8 GiB"
                    )
                if normalized == "boot.bt":
                    boot_info = info
            if boot_info is None or boot_info.is_dir() or boot_info.file_size > 4 * 1024**2:
                raise UploadError(
                    "invalid_input", ".lpz must contain a bounded root boot.bt file"
                )
            # Reading to EOF checks the entry's CRC without expanding the whole LPZ.
            with archive.open(boot_info, "r") as boot:
                while boot.read(64 * 1024):
                    pass
    except UploadError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise UploadError("invalid_input", f"invalid .lpz archive: {exc}") from exc


def _upload_once(
    lpz_path: str | Path,
    host: str,
    user: str,
    password: str,
    *,
    known_hosts: str | Path,
    port: int = 22,
    slot: int = 1,
    verify: bool = True,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 120.0,
    log: Callable[[str], None] | None = None,
    session=None,
    expected_sha256: str | None = None,
    before_copy: Callable[[], None] | None = None,
) -> UploadResult:
    if log is None:
        log = _null_log

    result = UploadResult()
    started = time.monotonic()
    lpz = Path(lpz_path)
    try:
        slot = validate_slot(slot)
    except UploadError as exc:
        result.fail_stage = exc.fail_stage
        result.fail_reason = exc.fail_reason
        result.duration_sec = time.monotonic() - started
        return result
    result.slot = slot
    if lpz.is_symlink() or not lpz.is_file():
        result.fail_stage = "invalid_input"
        result.fail_reason = f".lpz not found: {lpz}"
        result.duration_sec = time.monotonic() - started
        return result
    if lpz.suffix.lower() != ".lpz":
        result.fail_stage = "invalid_input"
        result.fail_reason = f"expected an .lpz file: {lpz}"
        result.duration_sec = time.monotonic() - started
        return result
    if verify is not True:
        result.fail_stage = "invalid_input"
        result.fail_reason = "running-program verification is mandatory"
        result.duration_sec = time.monotonic() - started
        return result
    try:
        connect_timeout_sec = _validate_timeout(
            connect_timeout_sec, name="connect_timeout_sec", maximum=120.0
        )
        op_timeout_sec = _validate_timeout(
            op_timeout_sec, name="op_timeout_sec", maximum=900.0
        )
        _validate_lpz_archive(lpz)
        lpz_size = lpz.stat().st_size
    except (OSError, UploadError) as exc:
        result.fail_stage = getattr(exc, "fail_stage", "invalid_input")
        result.fail_reason = getattr(exc, "fail_reason", str(exc))
        result.duration_sec = time.monotonic() - started
        return result
    if lpz_size <= 0 or lpz_size > 2 * 1024 * 1024 * 1024:
        result.fail_stage = "invalid_input"
        result.fail_reason = ".lpz size must be between 1 byte and 2 GiB"
        result.duration_sec = time.monotonic() - started
        return result
    try:
        local_sha256 = _file_sha256(lpz)
    except OSError as exc:
        result.fail_stage = "invalid_input"
        result.fail_reason = f"cannot read .lpz: {exc}"
        result.duration_sec = time.monotonic() - started
        return result
    if expected_sha256 is not None and expected_sha256 != local_sha256:
        result.fail_stage = "invalid_input"
        result.fail_reason = "the LPZ differs from the admitted bytes"
        result.duration_sec = time.monotonic() - started
        return result
    result.local_sha256 = local_sha256
    result.local_bytes = lpz_size

    safe_stem = (
        re.sub(r"[^A-Za-z0-9_-]+", "-", lpz.stem).strip("-")[:40] or "program"
    )
    remote_name = f"{safe_stem}-{slot:02d}-{uuid.uuid4().hex[:12]}.lpz"

    if session is None:
        log(f"[ ... ] Connecting to {user}@{host}")
    staged_path = ""
    try:
        client = session if session is not None else open_ssh(
            host,
            user,
            password,
            known_hosts,
            connect_timeout_sec,
            port=port,
        )
    except UploadError as exc:
        result.fail_stage = exc.fail_stage
        result.fail_reason = exc.fail_reason
        result.duration_sec = time.monotonic() - started
        log(f"[FAIL ] {exc.fail_stage}: {exc.fail_reason}")
        return result
    log("[ OK  ] SSH connected")
    result.host_key_verified = True

    try:
        log(f"[ ... ] SFTP uploading {lpz.name} to stable /user staging")
        try:
            staged_path, bytes_sent = sftp_put(
                client, lpz, op_timeout_sec, remote_name=remote_name
            )
            result.sftp_path = staged_path
        except UploadError as exc:
            result.fail_stage = exc.fail_stage
            result.fail_reason = exc.fail_reason
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] {exc.fail_stage}: {exc.fail_reason}")
            return result
        log(f"[ OK  ] SFTP PUT {staged_path} ({bytes_sent:,} bytes)")
        try:
            staged_sha256, staged_bytes = sftp_sha256(
                client,
                staged_path,
                op_timeout_sec,
                max_bytes=lpz_size,
            )
        except UploadError as exc:
            result.fail_stage = exc.fail_stage
            result.fail_reason = exc.fail_reason
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] {exc.fail_stage}: {exc.fail_reason}")
            return result
        result.staged_sha256 = staged_sha256
        result.staged_bytes = staged_bytes
        if (staged_sha256, staged_bytes) != (local_sha256, lpz_size):
            result.fail_stage = "sftp_verify"
            result.fail_reason = "staged remote bytes do not match the local LPZ"
            result.duration_sec = time.monotonic() - started
            log("[FAIL ] staged remote byte identity mismatch")
            return result
        log("[ OK  ] Staged remote SHA-256 matches local LPZ")

        log(f"[ ... ] Staging archive into program slot {slot}")
        try:
            if before_copy is not None:
                before_copy()
            copied = copy_to_program_slot(client, staged_path, slot, op_timeout_sec)
        except UploadError as exc:
            result.fail_stage = exc.fail_stage
            result.fail_reason = exc.fail_reason
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] {exc.fail_stage}: {exc.fail_reason}")
            return result
        result.program_path = copied.destination
        result.staging_evidence = copied.evidence
        result.program_listed_bytes = copied.listed_bytes
        result.removed_orphans = list(copied.removed_orphans)
        log(f"[ OK  ] Staged {copied.destination}")
        if copied.listed_bytes != lpz_size:
            result.fail_stage = "stage_verify"
            result.fail_reason = (
                "console listing reports a different byte length for the "
                "program-directory copy than the local LPZ"
            )
            result.duration_sec = time.monotonic() - started
            log("[FAIL ] console-listed program-slot byte length mismatch")
            return result
        verify_path = f"{program_directory_sftp(slot)}/{PurePosixPath(copied.destination).name}"
        result.program_verify_path = verify_path
        try:
            program_sha256, program_bytes = sftp_sha256(
                client,
                verify_path,
                op_timeout_sec,
                max_bytes=lpz_size,
            )
        except UploadError as exc:
            result.fail_stage = "stage_verify"
            result.fail_reason = (
                "cannot read the program-directory copy back over SFTP at "
                f"'{verify_path}' (console path '{copied.destination}'): "
                f"{exc.fail_reason}"
            )
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] stage_verify: {result.fail_reason}")
            return result
        result.program_sha256 = program_sha256
        result.program_bytes = program_bytes
        if (program_sha256, program_bytes) != (local_sha256, lpz_size):
            result.fail_stage = "stage_verify"
            result.fail_reason = "program-slot bytes do not match the local LPZ"
            result.duration_sec = time.monotonic() - started
            log("[FAIL ] program-slot byte identity mismatch")
            return result
        log("[ OK  ] Program-slot SHA-256 matches local LPZ")

        log(f"[ ... ] Running progload -P:{slot}")
        try:
            verdict, output, exit_code = run_progload(client, slot, op_timeout_sec)
        except UploadError as exc:
            result.fail_stage = exc.fail_stage
            result.fail_reason = exc.fail_reason
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] {exc.fail_stage}: {exc.fail_reason}")
            return result
        result.progload_output = output
        result.exit_code = exit_code
        if not verdict:
            result.fail_stage = "exec_read"
            result.fail_reason = (
                f"progload output lacks success markers (exit={exit_code})"
            )
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] progload failed (exit={exit_code})")
            log(output.rstrip())
            return result
        log(f"[ OK  ] progload -P:{slot} succeeded (exit={exit_code})")

        log(f"[ ... ] Verifying upload via progcomments:{slot} ...")
        local_ts, remote_ts, matched = verify_upload(
            client, lpz, slot=slot, op_timeout_sec=op_timeout_sec
        )
        result.compiled_on_local = local_ts
        result.compiled_on_remote = remote_ts
        if matched is not True:
            result.fail_stage = "verify"
            result.fail_reason = (
                "running-program identity could not be verified"
                if matched is None
                else f"running program timestamp mismatch: local={local_ts!r}, remote={remote_ts!r}"
            )
            result.duration_sec = time.monotonic() - started
            log(f"[FAIL ] {result.fail_reason}")
            return result
        log(f"[ OK  ] Running slot {slot} matches Compiled On: {remote_ts}")

        result.success = True
        result.duration_sec = time.monotonic() - started
        log(f"[ OK  ] Upload complete in {result.duration_sec:.1f}s")
        return result
    finally:
        if staged_path:
            try:
                sftp_remove(client, staged_path, min(op_timeout_sec, 30.0))
                log(f"[ OK  ] Removed staging file {staged_path}")
            except UploadError as exc:
                result.cleanup_warning = exc.fail_reason
                log(f"[WARN ] {exc.fail_reason}")
        if session is None:
            client.close()
