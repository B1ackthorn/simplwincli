"""Interpret CP4N console replies and access slot files through the same session."""

from __future__ import annotations

import hashlib
import json
import re
import stat as _stat
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from simplwin_fsio import create_exclusive, windows_cannot_store
from simplwin_project import refuse_test_build_load
from simplwin_session import actor as session_actor

ARCHIVE_SUFFIXES = (".lpz", ".cpz", ".zip")

PROGLOAD_OK = "Program(s) Started"
PROGLOAD_BAD = ("Error:", "Unable to load", "Aborting", "No LPZ", "No CPZ")
# A CP4N restart marker can be the last line observed even though the slot was already replaced.
PROGLOAD_IN_FLIGHT = (
    "Unzipping new program",
    "Registering Simpl Program",
    "Program Start successfully sent",
    "Restarting Program:",
)
PROGRAM_INITIALIZED = "Program Initialized:"
PROGRAM_INITIALIZING = "Initializing:"
PROGRAM_STOPPED = "Program Stopped:"

# Below this heading proginfo describes the current load, so timings differ after a reload.
PROGINFO_INSTRUMENTATION_HEADING = "Times (in milliseconds)"
PROGINFO_VOLATILE_KEYS = ("Number waves",)

# CP4N wraps unsolicited text and synchronous signal reads in SOH/ETX; strip it only for identity comparisons.
DEBUG_STREAM_BRACKETS = ("\x01", "\x03")


def strip_debug_stream_lines(text: str) -> tuple[str, int]:
    kept: list[str] = []
    dropped = 0
    for line in text.splitlines():
        if any(marker in line for marker in DEBUG_STREAM_BRACKETS):
            dropped += 1
            continue
        kept.append(line)
    return "\n".join(kept), dropped


def slot_dir(slot: int) -> str:
    return f"/program{int(slot):02d}"


def is_directory(entry: Any) -> bool:
    """SFTP may omit st_mode; fall back to the long listing and treat unclassified entries as files."""

    mode = getattr(entry, "st_mode", None)
    if isinstance(mode, int) and not isinstance(mode, bool):
        return _stat.S_ISDIR(mode)
    return str(entry).startswith("d")


def loaded(output: str) -> bool:
    """A failed progload can print both markers, so a refusal takes precedence."""

    if any(marker in output for marker in PROGLOAD_BAD):
        return False
    return PROGLOAD_OK in output


def mutated(output: str) -> bool:
    """Whether the archive reached the slot, finished or not."""

    return any(marker in output for marker in PROGLOAD_IN_FLIGHT)


def initialization_events(output: str, slot: int) -> list[str]:
    patterns = (
        (rf"{re.escape(PROGRAM_INITIALIZING)}0*{slot}\b", "initializing"),
        (rf"Initializing Program:0*{slot}\b", "initializing"),
        (rf"{re.escape(PROGRAM_INITIALIZED)}0*{slot}\b", "initialized"),
        (rf"{re.escape(PROGRAM_STOPPED)}0*{slot}\b", "stopped"),
    )
    found: list[tuple[int, str]] = []
    for pattern, state in patterns:
        found.extend((match.start(), state) for match in re.finditer(pattern, output))
    return [state for _, state in sorted(found)]


def initialization_state(output: str, slot: int) -> str:
    events = initialization_events(output, slot)
    return events[-1] if events else "not_observed"


def slot_is_healthy(info: Mapping[str, str], register_line: str) -> bool:
    """A registration without its friendly name signals a stale runtime that can report success without loading."""

    if not info.get("Compile Date/Time"):
        return False
    tail = register_line.split("is registered", 1)[-1]
    _, separator, friendly_name = tail.partition(":")
    return bool(separator and friendly_name.strip())


def program_info_fields(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key and value:
            fields.setdefault(key, value)
    return fields


def program_info_identity(output: str) -> tuple[str, list[str]]:
    """Keep the stable proginfo block and return the names of excluded fields."""

    kept: list[str] = []
    excluded: list[str] = []
    for line in output.splitlines():
        key = line.split(":", 1)[0].strip()
        if key.startswith(PROGINFO_INSTRUMENTATION_HEADING):
            excluded.append(f"{PROGINFO_INSTRUMENTATION_HEADING} and below")
            break
        if any(key.startswith(volatile) for volatile in PROGINFO_VOLATILE_KEYS):
            excluded.append(key)
            continue
        kept.append(line)
    return "\n".join(kept), excluded


def registration_line(output: str, slot: int) -> str:
    found = re.search(
        rf"Program\s+{int(slot)}\s+is registered(?::[^\r\n]*)?", output, re.IGNORECASE
    )
    return found.group(0).strip() if found else ""


def registered_slots(output: str) -> set[int]:
    """A prompt can follow an error or unsolicited text as well as a complete registration listing."""
    rows = [
        line.strip() for line in output.splitlines()
        if line.strip() and not re.fullmatch(r"\x01[^\x01\x03]*\x03", line.strip())
    ]
    if len(rows) == 1 and re.fullmatch(r"No programs? (?:are |is )?registered\.?", rows[0], re.I):
        return set()
    result: set[int] = set()
    for row in rows:
        match = re.fullmatch(r"Program\s+(0*[1-9]|10)\s+is registered(?: \(#[^)]*\))?(?::.*)?", row, re.I)
        if match is None or int(match[1]) in result:
            raise SlotError("TXN-REGISTRATION-UNKNOWN", "the registration listing is incomplete or unrecognized")
        result.add(int(match[1]))
    if not result:
        raise SlotError("TXN-REGISTRATION-UNKNOWN", "the registration command returned no listing")
    return result


def taskstat_rows(output: str) -> list[dict[str, str]]:
    """A taskstat row can end at the process name when the command column is empty."""

    rows: list[dict[str, str]] = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 13:
            continue
        if not (fields[0].isdigit() and fields[1].isdigit()):
            continue
        rows.append(
            {
                "pid": fields[0],
                "ppid": fields[1],
                "threads": fields[8],
                "name": fields[12],
            }
        )
    return rows


def slot_has_no_process(output: str, slot: int) -> bool:
    rows = taskstat_rows(output)
    process = rf"(?:SPLUS\[0*{slot}\]|\[App0*{slot}\]|\bLogicEngine0*{slot}\b)"
    return bool(rows) and re.search(process, output, re.I) is None


def shell_connection_rows(output: str) -> list[str]:
    """An absent transport table yields no rows and leaves shell exclusivity unproven."""

    rows: list[str] = []
    inside = False
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("TableStart:"):
            inside = "Transport Connections" in stripped
            continue
        if not inside or not stripped or stripped.startswith("-"):
            continue
        if stripped.endswith(">") or stripped.startswith("Name"):
            continue
        if "|" in stripped:
            rows.append(stripped)
    return rows


def hostname_of(output: str) -> str:
    found = re.search(r"Host Name\s*:\s*(\S+)", output)
    return found.group(1) if found else ""


def _require_flat_name(name: Any) -> None:
    """The processor supplies these names, and each becomes a local path and a rollback upload."""

    if not isinstance(name, str) or windows_cannot_store(name):
        raise SlotError(
            "TXN-PRESERVE-UNSAFE-NAME",
            "the slot lists a file whose name is not a plain filename, so nothing was preserved",
        )


def _checked_entries(sftp, remote: str):
    entries = sftp.listdir_attr(remote)
    seen = set()
    for entry in entries:
        _require_flat_name(entry.filename)
        folded = entry.filename.casefold()
        mode = getattr(entry, "st_mode", None)
        if folded in seen or not isinstance(mode, int) or not (_stat.S_ISDIR(mode) or _stat.S_ISREG(mode)):
            raise SlotError("TXN-SLOT-ENTRY", "the slot has duplicate names or unrecognized file types")
        seen.add(folded)
    return entries


def slot_inventory(sftp, remote: str) -> dict[str, Any]:
    """Bind files and empty directories, including the flat hash folder created at startup."""
    found: dict[str, Any] = {}
    for entry in _checked_entries(sftp, remote):
        name = entry.filename
        path = f"{remote}/{name}"
        if not is_directory(entry):
            found[name] = _remote_digest(sftp, path)
            continue
        children = _checked_entries(sftp, path)
        if children and (name != "hashFile.hash" or any(is_directory(child) for child in children)):
            raise SlotError("TXN-SLOT-DIRECTORY", "the slot contains an unidentified folder")
        found[name] = {child.filename: _remote_digest(sftp, f"{path}/{child.filename}") for child in children}
    return found


def write_new_slot_file(sftp, remote: str, name: str, content: bytes) -> None:
    with sftp.open(f"{remote}/{name}", "wx") as target:
        getattr(target, "set_pipelined", lambda _: None)(True)
        for offset in range(0, len(content), 1024 * 1024):
            target.write(content[offset:offset + 1024 * 1024])


def restore_saved_file(sftp, remote: str, saved: Path, expected: str) -> None:
    if saved.is_symlink() or not saved.is_file():
        raise SlotError("TXN-ROLLBACK-DRIFT", "a preserved file is missing or unsafe")
    content = saved.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected:
        raise SlotError("TXN-ROLLBACK-DRIFT", "a preserved file changed")
    write_new_slot_file(sftp, remote, saved.name, content)


def clear_slot_directory(sftp, remote: str, *, expected: Mapping[str, Any], remove_last: str | None = None) -> None:
    if slot_inventory(sftp, remote) != expected:
        raise SlotError("TXN-SLOT-CHANGED", "the slot changed before removal")
    for name in sorted(expected, key=lambda item: item == remove_last):
        path = f"{remote}/{name}"
        if isinstance(expected[name], dict):
            for child in expected[name]:
                sftp.remove(f"{path}/{child}")
            sftp.rmdir(path)
        else:
            sftp.remove(path)


def prepare_preserve(directory: Path) -> None:
    if directory.is_symlink() or (directory.exists() and (not directory.is_dir() or any(directory.iterdir()))):
        raise SlotError("TXN-PRESERVE-DIR-OCCUPIED", "a new or empty preserve directory is required")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)


def preserve(sftp, slot: int, out_dir: str | Path, *, empty_directories: Sequence[str] = ()) -> dict[str, Any]:
    """Rebuild the archive from boot.bt and save unlisted files separately because progload clears the slot."""
    directory = Path(out_dir)
    prepare_preserve(directory)
    remote = slot_dir(slot)
    files: list[dict[str, Any]] = []
    entries = _checked_entries(sftp, remote)
    folders = [entry.filename for entry in entries if is_directory(entry)]
    if sorted(folders) != sorted(empty_directories) or any(sftp.listdir(f"{remote}/{name}") for name in folders):
        raise SlotError("TXN-PRESERVE-DIRECTORY", "cannot preserve the slot's folders")
    entries = [entry for entry in entries if not is_directory(entry)]
    reserved = {"manifest.json", "rollback.lpz", "cpz-deploy.json"}
    if any(entry.filename.casefold() in reserved for entry in entries):
        raise SlotError("TXN-PRESERVE-UNSAFE-NAME", "a name conflicts with a preserve file")
    for entry in sorted(entries, key=lambda item: item.filename):
        local = directory / entry.filename
        create_exclusive(local, b"")
        sftp.get(f"{remote}/{entry.filename}", str(local))
        if local.stat().st_size != entry.st_size:
            raise SlotError("TXN-PRESERVE-INCOMPLETE", "an incomplete slot file was received")
        files.append({"name": entry.filename, "bytes": entry.st_size,
                      "sha256": hashlib.sha256(local.read_bytes()).hexdigest()})

    boot = directory / "boot.bt"
    rollback = None
    manifest = []
    if boot.is_file():
        manifest = [match.group(1).strip() for match in re.finditer(
            r"ManifestEntry\d+=(.+)", boot.read_text(errors="ignore")
        )]
        for name in manifest:
            _require_flat_name(name)
        names = {item["name"] for item in files}
        if len(set(manifest)) != len(manifest) or not set(manifest).issubset(names):
            raise SlotError("TXN-PRESERVE-INCOMPLETE", "boot.bt lists duplicate or absent slot files")
        if manifest:
            rollback = directory / "ROLLBACK.lpz"
            create_exclusive(rollback, b"")
            with zipfile.ZipFile(rollback, "w", zipfile.ZIP_DEFLATED) as archive:
                for name in manifest:
                    archive.write(directory / name, name)

    receipt = {
        "slot": int(slot),
        "remote": remote,
        "files": files,
        "rollback_archive": rollback.name if rollback else None,
        "rollback_sha256": hashlib.sha256(rollback.read_bytes()).hexdigest() if rollback else None,
        "unmanifested": sorted(names - set(manifest)) if rollback else [],
    }
    create_exclusive(directory / "MANIFEST.json", (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode())
    return receipt


def preserve_digest(receipt: Mapping[str, Any]) -> str:
    """Bind names, sizes and digests without exposing the preserved filenames in an attestation."""

    payload = json.dumps(
        [
            {"name": item["name"], "bytes": item["bytes"], "sha256": item["sha256"]}
            for item in receipt.get("files", [])
        ],
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _remote_digest(sftp, path: str) -> str:
    digest = hashlib.sha256()
    with sftp.open(path, "rb") as handle:
        prefetch = getattr(handle, "prefetch", None)
        if prefetch is not None:
            prefetch()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class SlotError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass
class ConsoleReading:
    command: str
    output: str
    duration_ms: int
    absorbed_console_lines: int = 0
    absorbed_signal_lines: int = 0

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.output.encode("utf-8", "replace")).hexdigest()


@dataclass
class SlotSession:
    """Restrict slot traffic to the commands in the offline plan on a single owned connection."""

    actor: session_actor.SessionActor
    slot: int
    command_timeout: float = 20.0
    commands: list[str] = field(default_factory=list)
    classification: str = field(kw_only=True)

    def _run(
        self,
        command: str,
        *,
        timeout: float | None = None,
        settle: float = 0.0,
        stop: Callable[[str], bool] | None = None,
    ) -> ConsoleReading:
        started = time.monotonic()
        try:
            result = self.actor.run_command(
                command, timeout=timeout if timeout is not None else self.command_timeout
            )
        except session_actor.SessionActorError as exc:
            raise SlotError("TXN-SESSION-UNUSABLE", str(exc)) from exc
        if not result.ok:
            raise SlotError(
                "TXN-CONSOLE-" + result.status.upper(),
                f"{command!r} did not complete: status={result.status}",
            )
        self.commands.append(command)
        text = result.response
        console_lines = 0
        signal_lines = 0
        if settle > 0 and not (stop is not None and stop(text)):
            # Progress can follow the prompt, so read until a verdict; count stray signal events separately.
            deadline = time.monotonic() + settle
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                event = self.actor.next_event(timeout=min(remaining, 0.25))
                if event is None:
                    continue
                if event.channel == "signal":
                    signal_lines += 1
                    continue
                console_lines += 1
                text = f"{text}\n{event.text}"
                if stop is not None and stop(text):
                    break
        return ConsoleReading(
            command=command,
            output=text,
            duration_ms=int(round((time.monotonic() - started) * 1000)),
            absorbed_console_lines=console_lines,
            absorbed_signal_lines=signal_lines,
        )

    def version(self) -> ConsoleReading:
        return self._run("ver")

    def hostname(self) -> ConsoleReading:
        return self._run("hostname")

    def who(self) -> ConsoleReading:
        return self._run("who")

    def taskstat(self) -> ConsoleReading:
        return self._run("taskstat")

    def program_info(self) -> ConsoleReading:
        return self._run(f"proginfo:{self.slot}")

    def program_comments(self) -> dict[str, str]:
        return program_info_fields(self._run(f"progcomments:{self.slot}").output)

    def registration(self) -> ConsoleReading:
        return self._run("progregister")

    def progload(self, *, timeout: float, settle: float) -> ConsoleReading:
        """CP4N reports the restart in the reply and the load verdict later on the asynchronous stream."""

        return self._run(
            f"progload -P:{self.slot}",
            timeout=timeout,
            settle=settle,
            stop=lambda text: loaded(text)
            or any(marker in text for marker in PROGLOAD_BAD),
        )

    def stop_program(self) -> ConsoleReading:
        return self._run(f"stopprogram -P:{self.slot}")

    def unregister(self) -> ConsoleReading:
        return self._run(f"progregister -P:{self.slot} -U")

    def register_entrypoint(self, name: str) -> ConsoleReading:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name):
            raise SlotError("TXN-ENTRY-POINT", "the entry point is not a safe console identifier")
        return self._run(f"progregister -P:{self.slot} -C:{name}")

    def reset(self, *, timeout: float, settle: float) -> ConsoleReading:
        return self._run(
            f"progreset -P:{self.slot}",
            timeout=timeout,
            settle=settle,
            stop=lambda text: initialization_state(text, self.slot) == "initialized",
        )

    def error_log(self) -> ConsoleReading:
        return self._run("err all")

    def program_fields(self) -> tuple[dict[str, str], ConsoleReading]:
        reading = self.program_info()
        return program_info_fields(reading.output), reading

    def registration_for_slot(self) -> tuple[str, ConsoleReading]:
        reading = self.registration()
        return registration_line(reading.output, self.slot), reading

    def shell_connections(self) -> tuple[int, ConsoleReading]:
        reading = self.who()
        rows = shell_connection_rows(reading.output)
        return (
            sum(1 for row in rows if row.lower().startswith("shell connection")),
            reading,
        )

    def named_process_count(self, name: str) -> tuple[int, ConsoleReading]:
        reading = self.taskstat()
        return sum(1 for row in taskstat_rows(reading.output) if row["name"] == name), reading

    def splus_manager_name(self) -> str:
        return f"SPLUS[{int(self.slot):02d}]"

    def open_files(self):
        """On a CP4N, opening SFTP here adds no shell connection to the device's who table."""

        return self.actor.open_sftp()

    def stage_archive(
        self, sftp, archive: str | Path, *, before_write: Callable[[], None] | None = None,
        expected_sha256: str | None = None, expected_inventory: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Stage a single archive because progload refuses a slot containing more than one."""

        path = Path(archive)
        if path.is_symlink() or not path.is_file():
            raise SlotError(
                "TXN-STAGE-ARCHIVE-MISSING",
                f"{path.name} is not a regular file, so nothing was removed from "
                "the slot and nothing was staged",
            )
        with tempfile.TemporaryDirectory() as directory:
            pinned = Path(directory) / path.name
            data = path.read_bytes()
            if expected_sha256 is None or hashlib.sha256(data).hexdigest() != expected_sha256:
                raise SlotError("TXN-PACKAGE-DRIFT", "the archive changed before staging")
            create_exclusive(pinned, data)
            try:
                refuse_test_build_load(classification=self.classification, archive=pinned)
            except ValueError as exc:
                raise SlotError("TXN-TIMER-PROFILE-REFUSED", str(exc)) from exc
            remote = slot_dir(self.slot)
            if expected_inventory is None or slot_inventory(sftp, remote) != expected_inventory:
                raise SlotError("TXN-SLOT-CHANGED", "the slot changed before staging")
            if before_write is not None:
                before_write()
            removed = 0
            for name in expected_inventory:
                if name.lower().endswith(ARCHIVE_SUFFIXES):
                    sftp.remove(f"{remote}/{name}")
                    removed += 1
            write_new_slot_file(sftp, remote, pinned.name, data)
            staged = sftp.stat(f"{remote}/{pinned.name}").st_size
            if staged != len(data):
                raise SlotError(
                    "TXN-STAGE-SIZE-MISMATCH",
                    f"staged {staged} bytes of {pinned.name}, expected {len(data)}",
                )
            return {"archive": pinned.name, "bytes": len(data), "removed_archives": removed}

    def staged_digest(self, sftp, prior: Mapping[str, Any], name: str, digest: str) -> dict[str, Any]:
        installed = slot_inventory(sftp, slot_dir(self.slot))
        expected = {k: v for k, v in prior.items() if not k.lower().endswith(ARCHIVE_SUFFIXES)}
        expected[name] = digest
        extra = installed.keys() - expected.keys()
        return {
            "expected_files": 1,
            "files_checked": int(name in installed),
            "files_absent": int(name not in installed),
            "files_with_a_different_digest": int(name in installed and installed[name] != digest),
            "slot_entry_count": len(installed),
            "extra_entry_count": len(extra),
            "extra_archive_count": sum(key.lower().endswith(ARCHIVE_SUFFIXES) for key in extra),
            "requires_no_stray_archive": True,
            "passed": installed == expected,
        }

    def digest_slot_files(
        self, sftp, expected: Sequence[Mapping[str, Any]], *, exactly: bool = False
    ) -> dict[str, Any]:
        remote = slot_dir(self.slot)
        present = {entry.filename for entry in sftp.listdir_attr(remote)}
        absent: list[str] = []
        differing: list[str] = []
        checked = 0
        for item in expected:
            name = item["name"]
            if name not in present:
                absent.append(name)
                continue
            digest = hashlib.sha256()
            with sftp.open(f"{remote}/{name}", "rb") as handle:
                prefetch = getattr(handle, "prefetch", None)
                if prefetch is not None:
                    prefetch()
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            checked += 1
            if digest.hexdigest() != item["sha256"]:
                differing.append(name)
        extra = present - {item["name"] for item in expected}
        extra_archives = [
            name for name in extra if name.lower().endswith(ARCHIVE_SUFFIXES)
        ]
        return {
            "expected_files": len(expected),
            "files_checked": checked,
            "files_absent": len(absent),
            "files_with_a_different_digest": len(differing),
            "slot_entry_count": len(present),
            "extra_entry_count": len(extra),
            "extra_archive_count": len(extra_archives),
            "requires_no_stray_archive": bool(exactly),
            "passed": bool(
                not absent
                and not differing
                and checked == len(expected)
                and (not exactly or not extra)
            ),
        }

    def reconcile_slot(
        self, sftp, saved: Path, receipt: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Only the saved unmanifested files may be missing after a healthy reload."""
        remote = slot_dir(self.slot)
        expected = {item["name"]: item["sha256"] for item in receipt["files"]}
        present = slot_inventory(sftp, remote)
        rollback = receipt["rollback_archive"]
        removed = 0
        if rollback in present:
            if present.pop(rollback) != receipt["rollback_sha256"]:
                raise SlotError("TXN-ROLLBACK-DRIFT", "the rollback archive changed after reload")
            removed = 1
        missing = expected.keys() - present.keys()
        if (not missing.issubset(receipt["unmanifested"])
                or any(expected.get(name) != digest for name, digest in present.items())):
            raise SlotError("TXN-ROLLBACK-DRIFT", "the reloaded slot differs from the preserved program")
        if removed:
            sftp.remove(f"{remote}/{rollback}")
        for name in sorted(missing):
            restore_saved_file(sftp, remote, saved / name, expected[name])
        return {"files_replaced": len(missing), "archives_removed": removed, "device_created_entries_left_alone": 0}
