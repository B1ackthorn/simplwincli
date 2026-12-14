from __future__ import annotations

from pathlib import PurePosixPath
import re
from typing import NamedTuple

from ._transport import paramiko

from ._paths import program_directory, validate_slot
from ._ssh import UploadError


_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}\.lpz$", re.IGNORECASE)
#: The filename is the rest of the console dir row and can contain spaces.
_DIR_ENTRY = re.compile(
    r"^\s*(\[DIR\]|\d{1,19})\s+\d\d-\d\d-\d\d\s+\d\d:\d\d:\d\d\s+(\S.*?)\s*$"
)


_STAGED_NAME = r"[A-Za-z0-9_-]{1,40}-%02d-[0-9a-f]{12}\.lpz"
_ARCHIVE_SUFFIXES = (".lpz", ".cpz", ".zip")
_SOURCE_ARCHIVE_SUFFIX = "_archive.zip"


class SlotCopy(NamedTuple):
    destination: str
    evidence: str
    listed_bytes: int
    removed_orphans: tuple[str, ...] = ()


_FAILURE_MARKERS = (
    "error:",
    "not found",
    "does not exist",
    "failed",
    "unable to",
    "invalid parameter",
    "unknown command",
)


def _exec_console(
    client: paramiko.SSHClient, command: str, timeout: float
) -> tuple[str, int]:
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    except paramiko.SSHException as exc:
        raise UploadError("stage_open", f"console command failed to start: {exc}")
    stdin.close()
    try:
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        exit_code = stdout.channel.recv_exit_status()
    except (TimeoutError, OSError, paramiko.SSHException) as exc:
        raise UploadError("stage_read", f"console command timed out or failed: {exc}")
    combined = out + (("\n" + err) if err else "")
    return combined, exit_code


def _listed_bytes(listing: str, name: str) -> int:
    sizes: list[str] = []
    for line in listing.replace("\r\n", "\n").split("\n"):
        entry = _DIR_ENTRY.match(line)
        if entry is not None and entry.group(2).casefold() == name.casefold():
            sizes.append(entry.group(1))
    if len(sizes) != 1 or sizes[0] == "[DIR]":
        raise UploadError(
            "stage_verify",
            "console listing did not report exactly one byte length for the "
            "copied archive",
        )
    return int(sizes[0])


def _listed_files(listing: str) -> list[str]:
    names = []
    for line in listing.replace("\r\n", "\n").split("\n"):
        entry = _DIR_ENTRY.match(line)
        if entry is not None and entry.group(1) != "[DIR]":
            names.append(entry.group(2))
    return names


def _listed_archives(listing: str) -> list[str]:
    return [name for name in _listed_files(listing) if name.casefold().endswith(_ARCHIVE_SUFFIXES)]


def _loaded_source_archives(listing: str) -> set[str]:
    """With automatic archiving, progload unpacks the program's own source ZIP beside its matching BIN."""

    files = {name.casefold() for name in _listed_files(listing)}
    return {
        name.casefold()
        for name in _listed_archives(listing)
        if name.casefold().endswith(_SOURCE_ARCHIVE_SUFFIX)
        and name.casefold()[: -len(_SOURCE_ARCHIVE_SUFFIX)] + ".bin" in files
    }


def _clear_orphan_archives(
    client: paramiko.SSHClient,
    directory: str,
    slot: int,
    keep: str,
    listing: str,
    op_timeout_sec: float,
) -> tuple[str, ...]:
    others = [name for name in _listed_archives(listing) if name.casefold() != keep.casefold()]
    if not others:
        return ()
    staged = re.compile(_STAGED_NAME % slot)
    replaced = _loaded_source_archives(listing)
    foreign = sorted(
        name for name in others
        if not staged.fullmatch(name) and name.casefold() not in replaced
    )
    if foreign:
        raise UploadError(
            "stage_conflict",
            f"{directory} holds archives this product did not stage "
            f"({', '.join(foreign)}); progload refuses more than one",
        )
    for name in others:
        _exec_console(client, f"del {directory}/{name}", op_timeout_sec)
    relisting, _ = _exec_console(client, f"dir {directory}", op_timeout_sec)
    remaining = [n for n in _listed_archives(relisting) if n.casefold() != keep.casefold()]
    if remaining:
        raise UploadError(
            "stage_conflict",
            f"could not remove orphaned archives from {directory}: {', '.join(remaining)}",
        )
    return tuple(sorted(others))


def copy_to_program_slot(
    client: paramiko.SSHClient,
    staged_path: str,
    slot: int,
    op_timeout_sec: float = 120.0,
) -> SlotCopy:
    validate_slot(slot)
    source = PurePosixPath(staged_path)
    if source.parent.as_posix() != "/user" or not _SAFE_NAME.fullmatch(source.name):
        raise UploadError(
            "invalid_input", "staged LPZ must be a safe basename directly under /user"
        )
    directory = program_directory(slot)
    destination = f"{directory}/{source.name}"
    copy_output, copy_exit = _exec_console(
        client, f"copyfile {source.as_posix()} {destination}", op_timeout_sec
    )
    lowered = copy_output.casefold()
    if copy_exit != 0 or any(marker in lowered for marker in _FAILURE_MARKERS):
        raise UploadError(
            "stage_copy",
            f"copyfile did not succeed (exit={copy_exit}): {copy_output.strip()[:300]}",
        )

    listing, list_exit = _exec_console(client, f"dir {directory}", op_timeout_sec)
    if list_exit != 0 or source.name.casefold() not in listing.casefold():
        raise UploadError(
            "stage_verify",
            f"staged archive was not visible in {directory} after copyfile",
        )
    listed_bytes = _listed_bytes(listing, source.name)
    removed = _clear_orphan_archives(
        client, directory, slot, source.name, listing, op_timeout_sec
    )
    evidence = (
        f"copyfile exit={copy_exit}; dir exit={list_exit}; destination={destination}; "
        f"console_listed_bytes={listed_bytes}"
    )
    if removed:
        evidence += f"; removed_orphans={','.join(removed)}"
    return SlotCopy(destination, evidence, listed_bytes, removed)
