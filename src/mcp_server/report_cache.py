"""Short-lived, caller-scoped read caches; never an authority for applying edits."""

from __future__ import annotations

from collections import OrderedDict
from hashlib import sha256
import json
from pathlib import Path
from stat import S_ISREG
from threading import RLock
import time
from typing import Any

from simplwin_project.contracts import ProjectLock
from smw_parser.bounded_io import read_bounded, read_verified

from .report_pages import PreparedReport


def input_stamp(payload: dict[str, Any]) -> str | None:
    try:
        lock_path = Path(payload["lock"])
        if not lock_path.is_file() or lock_path.is_symlink():
            return None
        lock_bytes = read_bounded(lock_path)
        lock = ProjectLock.from_dict(json.loads(lock_bytes))
        root = Path(payload["project_root"]).resolve()
        store = Path(payload["store"]).resolve()
        editable = {Path(payload["manifest"])}
        for name in lock.source_digests:
            source = root / name
            if not source.resolve().is_relative_to(root):
                return None
            editable.add(source)
        editable.update(Path(name) for name in payload["donor_programs"])
        paths = {lock_path, store / "registry.sqlite3", *editable}
        paths.update(store / "blobs" / "sha256" / ref.sha256[:2] / ref.sha256[2:]
                     for ref in (*lock.assets, *lock.overrides.values()))
        optional = [store / name for name in ("registry.sqlite3-wal", "registry.sqlite3-journal")]
        rows = []
        for path in sorted(paths.union(optional)):
            try:
                stat = path.stat()
            except FileNotFoundError:
                if path not in optional:
                    return None
                rows.append((str(path), None))
                continue
            if not S_ISREG(stat.st_mode) or path.resolve() != path.absolute():
                return None
            # Same-size edits can preserve every timestamp on a coarse filesystem.
            digest = None
            if path in editable:
                digest = sha256(read_verified(path, expected_bytes=stat.st_size)).hexdigest()
            rows.append((str(path), stat.st_dev, stat.st_ino, stat.st_size,
                         stat.st_mtime_ns, stat.st_ctime_ns, stat.st_mode, digest))
        return sha256(json.dumps([sha256(lock_bytes).hexdigest(), rows]).encode()).hexdigest()
    except (OSError, ValueError, KeyError, TypeError):
        return None


def request_key(scope: str, family: str, payload: dict[str, Any]) -> str:
    request = {key: value for key, value in payload.items()
               if key not in {"action", "output", "authorize_write"}}
    return sha256(json.dumps([scope, family, request], sort_keys=True).encode()).hexdigest()


class ReportCache:
    def __init__(self, *, max_bytes: int = 64 * 1024 * 1024, max_entries: int = 32,
                 ttl_seconds: float = 1800) -> None:
        self.max_bytes = max_bytes
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._entries: OrderedDict[tuple[str, str, str], tuple[float, PreparedReport]] = OrderedDict()
        self._bytes = 0
        self._lock = RLock()

    def _prune(self) -> None:
        now = time.monotonic()
        for key, (expires, report) in list(self._entries.items()):
            if expires <= now:
                del self._entries[key]
                self._bytes -= report.size_bytes
        while self._bytes > self.max_bytes or len(self._entries) > self.max_entries:
            _, (_, report) = self._entries.popitem(last=False)
            self._bytes -= report.size_bytes

    def get(self, key: str, stamp: str | None, digest: str | None) -> PreparedReport | None:
        if stamp is None or digest is None:
            return None
        with self._lock:
            self._prune()
            entry_key = (key, stamp, digest)
            entry = self._entries.get(entry_key)
            if entry is None:
                return None
            self._entries.move_to_end(entry_key)
            return entry[1]

    def put(self, key: str, stamp: str | None, report: PreparedReport) -> None:
        if stamp is None or report.size_bytes > self.max_bytes:
            return
        with self._lock:
            entry_key = (key, stamp, report.digest)
            old = self._entries.pop(entry_key, None)
            if old is not None:
                self._bytes -= old[1].size_bytes
            self._entries[entry_key] = (time.monotonic() + self.ttl_seconds, report)
            self._bytes += report.size_bytes
            self._prune()
