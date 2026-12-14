from __future__ import annotations

import hashlib
import json
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Mapping

from simplwin_fsio import FileLock, lock_path_for, sync_dir, sync_file
from simplwin_fsio.privacy import PrivateFileError, create_private, require_private

from .errors import AccessContractError
from .policy import NOT_APPLICABLE as _SLOT_NOT_APPLICABLE
from .policy import Decision
from .tokens import PREFIX, Principal

AUDIT_SCHEMA = "simplwin.mcp-access-audit/v1"
GENESIS = "0" * 64

#: A named unauthenticated identity distinguishes a rejected login from an incomplete audit record.
ANONYMOUS: dict[str, Any] = {"handle": None, "subject": None, "audience": None}

NO_DECISION: dict[str, Any] = {"allowed": False, "reason": "not-authenticated"}

ADMITTED_NO_DECISION: dict[str, Any] = {"allowed": None, "reason": _SLOT_NOT_APPLICABLE}

_RECORD_FIELDS = (
    "schema_version",
    "sequence",
    "emitted_utc",
    "previous_sha256",
    "identity",
    "request",
    "decision",
    "touched",
    "outcome",
)


def canonical_json(value: object) -> bytes:
    """The serialization `event_sha256` covers; changing it invalidates every written chain."""

    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def assert_credential_free(record: Mapping[str, Any]) -> None:
    """A credential is `swm_<id>.<secret>`; a handle has no dot."""

    def walk(value: Any) -> None:
        if isinstance(value, str):
            for token in value.split():
                if token.startswith(PREFIX) and "." in token:
                    raise AccessContractError(
                        "audit record carries a bearer-shaped credential"
                    )
        elif isinstance(value, Mapping):
            for item in value.values():
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    walk(record)


@dataclass(frozen=True)
class AuditRecord:
    sequence: int
    emitted_utc: str
    previous_sha256: str
    identity: dict[str, Any]
    request: dict[str, Any]
    decision: dict[str, Any]
    touched: dict[str, Any]
    outcome: dict[str, Any]

    def core(self) -> dict[str, Any]:
        return {
            "schema_version": AUDIT_SCHEMA,
            "sequence": self.sequence,
            "emitted_utc": self.emitted_utc,
            "previous_sha256": self.previous_sha256,
            "identity": self.identity,
            "request": self.request,
            "decision": self.decision,
            "touched": self.touched,
            "outcome": self.outcome,
        }

    def to_dict(self) -> dict[str, Any]:
        core = self.core()
        assert_credential_free(core)
        return {**core, "event_sha256": event_digest(core)}


def event_digest(core: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(core))).hexdigest()


class AccessAuditLog:
    """A verified chain serialized across cooperating local writers."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._read_tail()

    def _read_tail(self) -> tuple[int, str]:
        with _locked_file(self.path) as stream:
            return _verified_tail(stream)

    def append(
        self,
        *,
        principal: Principal | None,
        decision: Decision | None,
        request: Mapping[str, Any],
        touched: Mapping[str, Any],
        outcome: Mapping[str, Any],
    ) -> dict[str, Any]:
        if decision is not None:
            decision_block = decision.to_dict()
        elif outcome.get("status") == "refused":
            decision_block = NO_DECISION
        else:
            decision_block = ADMITTED_NO_DECISION
        with _locked_file(self.path, create=True) as stream:
            sequence, previous = _verified_tail(stream)
            try:
                record = AuditRecord(
                    sequence=sequence + 1,
                    emitted_utc=_now_iso(),
                    previous_sha256=previous,
                    identity=principal.identity() if principal is not None else ANONYMOUS,
                    request=dict(request),
                    decision=decision_block,
                    touched=dict(touched),
                    outcome=dict(outcome),
                ).to_dict()
                encoded = (json.dumps(record, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
                record = _checked_record(encoded, sequence + 1, previous)
            except AccessContractError:
                raise
            except (ValueError, TypeError, RecursionError, OverflowError):
                raise AccessContractError("audit record is malformed") from None
            try:
                _write_all(stream.fileno(), encoded)
                sync_file(stream.fileno())
                sync_dir(self.path.parent)
                _check_current_file(self.path, stream.fileno())
            except OSError:
                raise AccessContractError("audit append durability is uncertain") from None
            return record


def verify_chain(path: str | os.PathLike[str]) -> int:
    """Check every link while excluding writers; return the record count."""

    with _locked_file(Path(path)) as stream:
        return _verified_tail(stream)[0]


@contextmanager
def _locked_file(path: Path, *, create: bool = False) -> Iterator[BinaryIO | None]:
    # On POSIX, locking the sink itself preserves exclusion with existing writers.
    lock_file = lock_path_for(path)
    sidecar = lock_file != path
    lock = None
    descriptor = None
    try:
        if create:
            path.parent.mkdir(parents=True, exist_ok=True)
        elif sidecar and not os.path.lexists(path):
            yield None
            return
        flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        if create:
            flags |= os.O_APPEND
        try:
            if sidecar:
                if path.is_symlink():
                    raise OSError("audit sink is a symlink")
                lock = FileLock(lock_file).acquire()
                if create and not os.path.lexists(path):
                    descriptor = create_private(path, append=True)
                else:
                    descriptor = os.open(path, (os.O_RDWR if create else os.O_RDONLY) | flags)
            else:
                lock = FileLock(path, create=create, read_only=not create, extra_flags=flags).acquire()
                descriptor = lock.fd
        except FileNotFoundError:
            if create:
                raise
            yield None
            return
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise AccessContractError("audit sink must be a regular file")
        _check_current_file(path, descriptor)
        if create:
            try:
                require_private(descriptor, label="audit sink")
            except PrivateFileError as exc:
                raise AccessContractError("audit sink needs private permissions") from exc
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            yield stream
    except OSError:
        raise AccessContractError("audit sink is unavailable") from None
    finally:
        if sidecar and descriptor is not None:
            os.close(descriptor)
        if lock is not None:
            lock.release()


def _check_current_file(path: Path, descriptor: int) -> None:
    opened = os.fstat(descriptor)
    current = path.stat(follow_symlinks=False)
    if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
        raise AccessContractError("audit sink changed while locked")


def _write_all(descriptor: int, encoded: bytes) -> None:
    remaining = memoryview(encoded)
    while remaining:
        written = os.write(descriptor, remaining)
        if written <= 0:
            raise OSError("audit write made no progress")
        remaining = remaining[written:]


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise AccessContractError("audit record contains duplicate fields")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise AccessContractError("audit record contains a non-JSON number")


def _checked_record(line: bytes, sequence: int, previous: str) -> dict[str, Any]:
    if not line.endswith(b"\n"):
        raise AccessContractError("audit record is incomplete")
    try:
        record = json.loads(line, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
        if not isinstance(record, dict) or set(record) != {*_RECORD_FIELDS, "event_sha256"}:
            raise AccessContractError("audit record fields are invalid")
        if record["schema_version"] != AUDIT_SCHEMA or not isinstance(record["emitted_utc"], str):
            raise AccessContractError("audit record schema is invalid")
        if any(not isinstance(record[key], dict) for key in ("identity", "request", "decision", "touched", "outcome")):
            raise AccessContractError("audit record blocks are invalid")
        if type(record["sequence"]) is not int or record["sequence"] != sequence:
            raise AccessContractError(f"audit chain sequence gap at {sequence}")
        if record["previous_sha256"] != previous:
            raise AccessContractError(f"audit chain break at sequence {sequence}")
        core = {field: record[field] for field in _RECORD_FIELDS}
        if event_digest(core) != record["event_sha256"]:
            raise AccessContractError(f"audit record {sequence} does not match its digest")
        assert_credential_free(record)
        return record
    except AccessContractError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise AccessContractError("audit record is malformed") from None


def _verified_tail(stream: BinaryIO | None) -> tuple[int, str]:
    sequence, previous = 0, GENESIS
    if stream is not None:
        for line in stream:
            record = _checked_record(line, sequence + 1, previous)
            sequence, previous = record["sequence"], record["event_sha256"]
    return sequence, previous
