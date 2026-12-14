"""Test and production builds can share a boot.bt timestamp. Their progcomments System Names distinguish them."""
from __future__ import annotations

import re
import time
import zipfile
from pathlib import Path

from simplwin_project import archive_timer_profile, running_timer_profile

from ._transport import paramiko

from ._paths import validate_slot

_COMPILED_ON_RE = re.compile(r"Compiled On:\s*(.+?)(?:\r?\n|$)")
_COMPILE_DATETIME_RE = re.compile(r"CompileDateTime=(.+?)(?:\r?\n|$)")

_VERIFY_DEADLINE_SEC = 60.0
_POLL_INTERVAL_SEC = 2.5


def parse_compiled_on(output: str) -> str:
    match = _COMPILED_ON_RE.search(output)
    return match.group(1).strip() if match else ""


def _read_local_compiled_on(lpz_path: str | Path) -> str:
    try:
        with zipfile.ZipFile(lpz_path, "r") as zf:
            boot_name = next(
                (
                    name
                    for name in zf.namelist()
                    if name.replace("\\", "/").casefold() == "boot.bt"
                ),
                None,
            )
            if boot_name is None:
                return ""
            with zf.open(boot_name) as f:
                content = f.read().decode("utf-8", errors="replace")
        m = _COMPILE_DATETIME_RE.search(content)
        return m.group(1).strip() if m else ""
    except (zipfile.BadZipFile, KeyError, OSError):
        return ""


def running_test_build(output: str) -> str | None:
    marker = running_timer_profile(output)
    return None if marker is None else marker["system_name"]


def local_test_build(lpz_path: str | Path) -> str | None:
    try:
        marker = archive_timer_profile(lpz_path)
    except ValueError:
        return None
    return None if marker is None else marker["system_name"]


def _run_progcomments(
    client: paramiko.SSHClient, slot: int, op_timeout_sec: float
) -> str:
    try:
        _, stdout, _ = client.exec_command(
            f"progcomments:{validate_slot(slot)}", timeout=op_timeout_sec
        )
        return stdout.read().decode("utf-8", errors="replace")
    except (paramiko.SSHException, OSError):
        return ""


def verify_upload(
    client: paramiko.SSHClient,
    lpz_path: str | Path,
    op_timeout_sec: float = 15.0,
    deadline_sec: float = _VERIFY_DEADLINE_SEC,
    poll_interval_sec: float = _POLL_INTERVAL_SEC,
    *,
    slot: int = 1,
) -> tuple[str, str, bool | None]:
    slot = validate_slot(slot)
    compiled_on_local = _read_local_compiled_on(lpz_path)

    deadline = time.monotonic() + deadline_sec
    compiled_on_remote = ""

    while True:
        output = _run_progcomments(client, slot, op_timeout_sec)
        compiled_on_remote = parse_compiled_on(output)
        if compiled_on_remote:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_interval_sec, remaining))

    if not compiled_on_remote:
        return compiled_on_local, "", None

    if compiled_on_local and compiled_on_remote:
        matched = compiled_on_local == compiled_on_remote and (
            local_test_build(lpz_path) == running_test_build(output)
        )
    else:
        matched = None

    return compiled_on_local, compiled_on_remote, matched
