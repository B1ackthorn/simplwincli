"""Read or follow Crestron Home diagnostic logs over one bounded SSH connection."""

from __future__ import annotations

import stat
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from simplwin_session.actor import open_session, owned_transport
from simplwin_session.connection import (
    SessionAuthenticationRefused,
    SessionConnectionFailed,
    SessionReconnectBlocked,
    bounded_factory,
)
from simplwin_session.lease import TargetKey, TwoOwnerRefusal
from simplwin_session.transports import HostKeyRequired

from .log_refresh import refresh_log as request_refresh
from .log_watch import Emitter, validate_fetch, watch_log
from .logs import (
    LOG_DIRECTORY,
    MAX_DIRECTORY_ENTRIES,
    MAX_FILE_BYTES,
    REPORT_SCHEMA,
    HomeLogError,
    LogData,
    LogEntry,
    LogQuery,
    ReadBudget,
    file_report,
    log_entry,
    query_logs,
    sanitize,
    select_files,
    write_capture,
)

CHANNEL_TIMEOUT_SECONDS = 15.0
DEADLINE_SECONDS = 120.0
_CHUNK = 32 * 1024


class _Rotated(Exception):
    pass


def _is_kind(info: Any, predicate: Callable[[int], bool]) -> bool:
    mode = getattr(info, "st_mode", None)
    return mode is not None and predicate(mode)


def _listing(sftp: Any) -> list[LogEntry]:
    try:
        directory = sftp.lstat(LOG_DIRECTORY)
    except FileNotFoundError:
        raise HomeLogError("LOG-DIRECTORY-ABSENT", f"{LOG_DIRECTORY} is not on this processor") from None
    if not _is_kind(directory, stat.S_ISDIR):
        raise HomeLogError("LOG-DIRECTORY-UNSAFE", f"{LOG_DIRECTORY} is not a plain directory")
    entries = []
    seen = set()
    for number, child in enumerate(sftp.listdir_iter(LOG_DIRECTORY, read_aheads=1)):
        if number >= MAX_DIRECTORY_ENTRIES:
            raise HomeLogError("LOG-RANGE-TOO-LARGE", "the log directory has too many entries")
        if entry := log_entry(child.filename, child.st_size, child.st_mtime):
            if entry.name in seen:
                raise HomeLogError("LOG-SOURCE-AMBIGUOUS", "a log appeared twice in the directory")
            seen.add(entry.name)
            entries.append(entry)
    return entries


def _read(sftp: Any, entry: LogEntry, secrets: Iterable[str], expired: threading.Event, budget: ReadBudget) -> LogData:
    path = f"{LOG_DIRECTORY}/{entry.name}"
    try:
        if not _is_kind(sftp.lstat(path), stat.S_ISREG):
            raise HomeLogError("LOG-FILE-UNSAFE", f"{entry.name} is not a regular file")
        with sftp.open(path, "rb") as stream:
            info = stream.stat()
            if not _is_kind(info, stat.S_ISREG) or info.st_size is None:
                raise HomeLogError("LOG-FILE-UNSAFE", f"{entry.name} is not a regular file")
            wanted = budget.reserve(info.st_size)
            truncated = info.st_size > MAX_FILE_BYTES
            if truncated:
                stream.seek(info.st_size - wanted)
            payload = bytearray()
            while len(payload) < wanted:
                if expired.is_set():
                    raise HomeLogError("LOG-READ-TIMEOUT", "the read deadline passed")
                chunk = stream.read(min(_CHUNK, wanted - len(payload)))
                if not chunk:
                    raise HomeLogError("LOG-FILE-CHANGED", f"{entry.name} shrank while it was read; read again")
                payload.extend(chunk)
    except FileNotFoundError:
        raise _Rotated from None
    current = LogEntry(entry.name, entry.date, entry.archived, info.st_size, info.st_mtime)
    return sanitize(current, bytes(payload), head_truncated=truncated, secrets=secrets)


def _collect(
    sftp: Any, query: LogQuery, list_only: bool, secrets: Iterable[str], expired: threading.Event,
) -> tuple[list[LogEntry], list[LogData], list[str], list[str]]:
    # Midnight rotation renames the current log between listing and opening; one fresh listing settles it.
    budget = ReadBudget()
    for _ in range(2):
        entries = _listing(sftp)
        if list_only:
            return entries, [], [], []
        chosen, wanted, missing = select_files(entries, query, default_today=True)
        try:
            return entries, [_read(sftp, item, secrets, expired, budget) for item in chosen], wanted, missing
        except _Rotated:
            continue
    raise HomeLogError("LOG-ROTATED-DURING-READ", "the logs were renamed during the read; read again")


def _current(entries: list[LogEntry], query: LogQuery) -> LogEntry:
    chosen, _, _ = select_files(entries, query, default_today=True)
    if len(chosen) != 1 or chosen[0].archived or sum(not item.archived for item in entries) != 1:
        raise HomeLogError("LOG-SOURCE-AMBIGUOUS", "select one unambiguous current log")
    return chosen[0]


@contextmanager
def _reader(
    target: TargetKey, factory: Callable[[], Any], lease_dir: str | Path | None, refresh: bool,
    expired: threading.Event, deadline: float,
) -> Iterator[tuple[Any, Callable[[LogEntry], None] | None]]:
    transport = None

    def connect():
        nonlocal transport
        transport = factory()
        return transport

    def expire() -> None:
        expired.set()
        # A blocked SFTP open holds the actor's operation lock. Interrupt the transport directly.
        transport.close()

    with ExitStack() as resources:
        options = dict(operation="home-log-read", purpose="read Crestron Home diagnostic logs", lease_dir=lease_dir)
        if refresh:
            actor = resources.enter_context(open_session(target, connect, **options))
        else:
            resources.enter_context(owned_transport(target, bounded_factory(connect), **options))
        watchdog = threading.Timer(deadline, expire)
        watchdog.daemon = True
        watchdog.start()
        resources.callback(watchdog.cancel)
        if refresh:
            sftp = actor.open_sftp()
            resources.callback(sftp.close)
            sftp.get_channel().settimeout(CHANNEL_TIMEOUT_SECONDS)

            def request(entry: LogEntry) -> None:
                if not _is_kind(sftp.lstat(LOG_DIRECTORY), stat.S_ISDIR):
                    raise HomeLogError("LOG-DIRECTORY-UNSAFE", "the log directory is not a plain directory")
                if not _is_kind(sftp.lstat(f"{LOG_DIRECTORY}/{entry.name}"), stat.S_ISREG):
                    raise HomeLogError("LOG-FILE-UNSAFE", "the current log is not a regular file")
                if expired.is_set():
                    raise HomeLogError("LOG-READ-TIMEOUT", "the log deadline passed")
                request_refresh(actor)

            yield sftp, request
            if actor.closed or actor.disconnected or actor.desynchronized:
                raise HomeLogError("LOG-REFRESH-FAILED", "the console connection was lost during the log read")
        else:
            sftp = transport.open_sftp(timeout=CHANNEL_TIMEOUT_SECONDS)
            resources.callback(sftp.close)
            yield sftp, None


def fetch_logs(
    *, host: str, port: int, query: LogQuery, factory: Callable[[], Any], list_only: bool = False,
    capture: Path | None = None, secrets: Iterable[str] = (), lease_dir: str | Path | None = None,
    deadline_seconds: float = DEADLINE_SECONDS, clock: Callable[[], float] = time.time,
    watch_seconds: int | None = None, emit: Emitter | None = None, refresh_log: bool = False,
) -> dict[str, Any]:
    """Read through the single session owner. Opens files for reading and writes nothing remotely."""

    if query.console:
        raise HomeLogError("LOG-QUERY-INVALID", "console input requires a saved transcript")
    validate_fetch(query, watch_seconds, list_only=list_only, deadline=deadline_seconds, stream=emit is not None,
                   refresh=refresh_log)
    secrets = tuple(secrets)
    if type(port) is not int or not 1 <= port <= 65535:
        raise HomeLogError("LOG-TARGET-INVALID", "select a valid SSH port")
    # Refused before the login: a read that cannot be kept would cost the processor a second one.
    if capture is not None and (capture.exists() or capture.is_symlink() or not capture.parent.is_dir()):
        raise HomeLogError("LOG-OUTPUT-UNAVAILABLE", "the capture folder must be new, inside an existing folder")
    expired = threading.Event()
    try:
        target = TargetKey(host, port)
        with _reader(target, factory, lease_dir, refresh_log, expired, deadline_seconds) as (sftp, request):
            if watch_seconds is None:
                if request is not None:
                    entry = _current(_listing(sftp), query)
                    request(entry)
                entries, loaded, wanted, missing = _collect(sftp, query, list_only, secrets, expired)
                if request is not None and _current(entries, query).name != entry.name:
                    raise HomeLogError("LOG-ROTATED-DURING-READ", "the current log rotated during refresh")
            else:
                entry = _current(_listing(sftp), query)
                data = watch_log(
                    sftp, entry, query, seconds=watch_seconds, expired=expired, secrets=secrets, emit=emit, refresh=request,
                )
                if _current(_listing(sftp), query).name != entry.name:
                    raise HomeLogError("LOG-WATCH-GAP", "the current log rotated during the watch")
                loaded, wanted, missing = [data], [entry.date], []
    except (HomeLogError, HostKeyRequired):
        raise
    except SessionAuthenticationRefused:
        raise HomeLogError("LOG-AUTH-REFUSED", "the processor refused the login; do not retry it") from None
    except SessionReconnectBlocked as exc:
        raise HomeLogError(exc.code, "another login is blocked for now; do not retry it") from None
    except TwoOwnerRefusal:
        raise HomeLogError("LOG-SESSION-BUSY", "another session owns this processor; close it first") from None
    except PermissionError:
        raise HomeLogError("LOG-PERMISSION-DENIED", "the account may not read the log directory") from None
    except TimeoutError:
        raise HomeLogError("LOG-READ-TIMEOUT", "the log read timed out before it finished") from None
    except SessionConnectionFailed:
        raise HomeLogError("LOG-TRANSPORT-FAILED", "the SSH connection failed") from None
    except Exception as exc:
        # A transport library's message can quote server text, so only the type is reported.
        code = "LOG-READ-TIMEOUT" if expired.is_set() else "LOG-TRANSPORT-FAILED"
        raise HomeLogError(code, f"the read did not finish ({type(exc).__name__})") from None

    if expired.is_set():
        raise HomeLogError("LOG-READ-TIMEOUT", "the read deadline passed")
    now = clock()
    source = {"kind": "processor", "target": {"host": host, "port": port}, "directory": LOG_DIRECTORY}
    if refresh_log:
        source["refresh_log"] = "acknowledged"
    if list_only:
        ordered = sorted(entries, key=lambda item: (item.date, not item.archived))
        return {
            "schema": REPORT_SCHEMA, "source": source, "read_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "files": [file_report(item, now) for item in ordered],
        }
    if capture is not None:
        write_capture(capture, loaded, host=host, port=port, read_at=now, covered=wanted, missing=missing,
                      refresh_log=refresh_log)
    try:
        report = query_logs(loaded, query, selected=wanted, missing=missing, read_at=now, now=now)
    except HomeLogError as exc:
        if capture is None:
            raise
        raise HomeLogError(exc.code, f"{exc.message}. The logs are saved in capture {capture.name}") from None
    report["source"] = source
    report["not_captured_dates"] = []
    return report
