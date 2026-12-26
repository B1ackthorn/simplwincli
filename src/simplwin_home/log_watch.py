"""Follow one Home log through an already authorized SFTP channel."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import json
import stat
import threading
import time
from typing import Any

from .logs import (
    LOG_DIRECTORY, MAX_LINES_PER_FILE, MAX_PAGE_BYTES, MAX_WATCH_BYTES, MAX_WATCH_SECONDS,
    HomeLogError, LogData, LogEntry, LogQuery, WatchWindow, query_logs, sanitize,
)

Emitter = Callable[[dict[str, Any]], None]
_OVERLAP = 128


def validate_fetch(
    query: LogQuery, seconds: int | None, *, list_only: bool, deadline: float, stream: bool, refresh: bool,
) -> None:
    if type(refresh) is not bool:
        raise HomeLogError("LOG-QUERY-INVALID", "refresh_log must be a boolean")
    if refresh and (list_only or query.dates or query.from_date or query.since_date or query.until_date):
        raise HomeLogError("LOG-QUERY-INVALID", "log refresh requires the current log. Omit listing and dated filters.")
    if seconds is None and not stream:
        return
    if type(seconds) is not int or not 1 <= seconds <= MAX_WATCH_SECONDS:
        raise HomeLogError("LOG-QUERY-INVALID", f"watch seconds must be an integer from 1 to {MAX_WATCH_SECONDS}")
    if not seconds < deadline <= 600:
        raise HomeLogError("LOG-QUERY-INVALID", "allow a deadline longer than the watch, up to 600 seconds")
    if list_only or query.dates or query.from_date or query.windowed or query.offset or query.newest_first:
        raise HomeLogError(
            "LOG-QUERY-INVALID", "a watch follows new records in order. Use dates, times and paging on the saved capture",
        )


def _changed() -> HomeLogError:
    return HomeLogError("LOG-WATCH-GAP", "the current log rotated, shrank or changed during the watch")


def _sample(
    sftp: Any, entry: LogEntry, offset: int | None, overlap: bytes, budget: int, expired: threading.Event,
) -> tuple[LogEntry, bytes, bytes]:
    path = f"{LOG_DIRECTORY}/{entry.name}"
    if not stat.S_ISDIR(sftp.lstat(LOG_DIRECTORY).st_mode or 0):
        raise HomeLogError("LOG-DIRECTORY-UNSAFE", "the log directory is no longer a plain directory")
    if not stat.S_ISREG(sftp.lstat(path).st_mode or 0):
        raise HomeLogError("LOG-FILE-UNSAFE", "the current log is not a regular file")
    with sftp.open(path, "rb") as stream:
        info = stream.stat()
        size = info.st_size
        if not stat.S_ISREG(info.st_mode or 0) or type(size) is not int or size < 0:
            raise HomeLogError("LOG-FILE-UNSAFE", "the current log has no reliable length or type")
        if offset is not None and size < offset:
            raise _changed()
        added = 0 if offset is None else size - offset
        if added > budget:
            raise HomeLogError("LOG-RANGE-TOO-LARGE", "more than 1 MiB arrived during the watch")
        start = max(0, size - _OVERLAP) if offset is None else offset - len(overlap)
        stream.seek(start)
        block = bytearray()
        while len(block) < size - start:
            if expired.is_set():
                raise HomeLogError("LOG-READ-TIMEOUT", "the watch deadline passed")
            chunk = stream.read(min(32768, size - start - len(block)))
            if not chunk or len(chunk) > size - start - len(block):
                raise _changed()
            block.extend(chunk)
    if not block.startswith(overlap):
        raise _changed()
    current = LogEntry(entry.name, entry.date, False, size, info.st_mtime)
    return current, bytes(block[-_OVERLAP:]), bytes(block[-added:]) if added else b""


def _pause(expired: threading.Event, seconds: float) -> None:
    if expired.wait(seconds):
        raise HomeLogError("LOG-READ-TIMEOUT", "the watch deadline passed")


def watch_log(
    sftp: Any, entry: LogEntry, query: LogQuery, *, seconds: int, expired: threading.Event,
    secrets: Sequence[str], emit: Emitter | None, refresh: Callable[[LogEntry], None] | None = None,
) -> LogData:
    try:
        current, overlap, _ = _sample(sftp, entry, None, b"", 0, expired)
        start_byte = current.size
        partial_start = skipping = bool(overlap and not overlap.endswith(b"\n"))
        started = time.monotonic()
        if emit:
            emit({"type": "ready", "file": entry.name, "start_byte": start_byte, "seconds": seconds})
        samples: list[tuple[int, int]] = []
        lines: list[str] = []
        pending = bytearray()
        remaining = MAX_PAGE_BYTES
        sent = 0
        requested = None
        while True:
            _pause(expired, max(0.0, min(1.0, started + seconds - time.monotonic())))
            if refresh is not None and (elapsed := time.monotonic() - started) >= seconds:
                requested = int(1000 * elapsed)
                refresh(current)
            current, overlap, delta = _sample(
                sftp, entry, current.size, overlap, MAX_WATCH_BYTES - (current.size - start_byte), expired,
            )
            elapsed = time.monotonic() - started
            if skipping:
                _, separator, delta = delta.partition(b"\n")
                skipping = not separator
            pending.extend(delta)
            end = pending.rfind(b"\n") + 1
            if end:
                batch = sanitize(current, bytes(pending[:end]), secrets=secrets)
                del pending[:end]
                if len(lines) + len(batch.lines) > MAX_LINES_PER_FILE:
                    raise HomeLogError("LOG-RANGE-TOO-LARGE", "too many lines during the watch")
                if emit and sent < query.limit and remaining > 0:
                    page = query_logs([batch], query, selected=[entry.date], missing=[], read_at=0, now=0)
                    for record in page["records"]:
                        record["line"] += len(lines)
                        record["observed_after_ms"] = int(1000 * elapsed)
                        remaining -= len(json.dumps(record)) + 2
                        if remaining < 0 or sent == query.limit:
                            break
                        emit({"type": "record", "record": record})
                        sent += 1
                lines.extend(batch.lines)
            samples.append((len(lines), int(1000 * elapsed)))
            if elapsed >= seconds and (refresh is None or requested is not None):
                break
    except FileNotFoundError:
        raise _changed() from None
    window = WatchWindow(seconds, start_byte, current.size, partial_start, tuple(samples), requested)
    return LogData(current, tuple(lines), partial_final_line=skipping or bool(pending), watch=window)
