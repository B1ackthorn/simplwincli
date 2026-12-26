"""Bounded, redacted reading of Crestron Home SeawolfDiagnostic logs.

The logs are evidence of what the processor recorded. They are not evidence that a device moved.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import stat
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simplwin_fsio.privacy import create_private

from .trace import TRACE_HINTS, TRACE_KINDS, classify_console, classify_event, classify_info

LOG_DIRECTORY = "/rm/SeawolfDiagnostic"
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_DATES = 31
MAX_DIRECTORY_ENTRIES = 1000
MAX_LINE_CHARS = 4096
MAX_LINES_PER_FILE = 250_000
MAX_TEXT_CHARS = 512
MAX_FIELD_CHARS = 256
MAX_CONTAINS_CHARS = 128
DEFAULT_LIMIT = 50
MAX_LIMIT = 200
MAX_PAGE_BYTES = 48 * 1024
MAX_OFFSET = 2 * MAX_DATES * MAX_LINES_PER_FILE
CLOCK_STEP_SECONDS = 60
MAX_ROLLOVER_GAP_SECONDS = 120
MAX_WATCH_SECONDS = 60
MAX_WATCH_BYTES = 1024 * 1024

CAPTURE_FILE = "capture.home-log"
CAPTURE_SCHEMA = "simplwin.home-log-capture/v1"
WATCH_CAPTURE_SCHEMA = "simplwin.home-log-watch-capture/v1"
REPORT_SCHEMA = "simplwin.home-log/v1"
MAX_CAPTURE_METADATA_BYTES = 64 * 1024

DEFAULT_KINDS = (
    "schedule-registered", "schedule-fired", "button", "macro", "macro-step", "macro-finished",
    "scene-recall", "error",
)
_KIND_GROUPS = {"trace": TRACE_KINDS, "timeline": (*DEFAULT_KINDS, *TRACE_KINDS)}
KINDS = (*DEFAULT_KINDS, "other", *_KIND_GROUPS, *TRACE_KINDS)

_CURRENT_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})\.log")
_ARCHIVED_NAME = re.compile(r"Log-(\d{4}-\d{2}-\d{2})\.bac")
_RECORD = re.compile(
    r"L:\d{1,9} \[(\d\d):(\d\d):(\d\d)\]: ([A-Za-z]{1,32})\|([A-Za-z]{1,32})\|(.*)"
)
_OMITTED = "[continuation omitted]"
_REDACTED = "[REDACTED]"

_SECRET_ASSIGNMENT = re.compile(
    r"(?:passw(?:or)?d|passphrase|pwd|secret|token|api[ _-]?key|authorization|bearer|credential|"
    r"cookie|session[ _-]?id|private[ _-]?key|"
    r"(?<![A-Za-z])(?:pass(?:code)?|pin(?:[ _-]?(?:code|number))?)s?(?![A-Za-z])|"
    r"(?:access|user|lock|alarm|entry|door)[ _-]?(?:code|pin))[A-Za-z0-9_.-]{0,32}[\"']?\s*(?:=|:|\||\bis\b)\s*",
    re.IGNORECASE,
)
_SECRET_WORD = re.compile(
    r"(?:\b(?:passw(?:or)?d|passphrase|pwd|bearer|token|secret|api[ _-]?key|authorization|"
    r"credential|cookie|session[ _-]?id|pin(?:[ _-]?(?:code|number))?|passcode|"
    r"(?:access|user|lock|alarm|entry|door)[ _-]?(?:code|pin))s?\b\s+(?=\S)|"
    r"-----BEGIN[A-Z ]{0,32}PRIVATE KEY)",
    re.IGNORECASE,
)
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,31}://)[^\s/]*@")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+){1,2}")
_LONG_RUN = re.compile(r"[A-Za-z0-9+_=-]{40,}")
_QUOTED_KEY = re.compile(r"(?:for IF \(|Key\s*=\s*)'((?:[^'|]|'(?=\w))+)'", re.IGNORECASE)
_SENSITIVE_LABEL = re.compile(
    r"(?:security|garage|gate|unlock|door|alarm|entry|access|user|lock)[ _-]*(?:code|pin)"
    r"|(?:^|\W)pin(?:$|[^a-z])|(?:wi[ -]?fi|network)[ _-]*key",
    re.IGNORECASE,
)

_CLOCK = r"(\d\d):(\d\d)(?::(\d\d))?"
_TIME_ONLY = re.compile(_CLOCK)
_STAMP = re.compile(r"(\d{4}-\d{2}-\d{2})T" + _CLOCK)

_SYSTEM_MESSAGE = "System|NA|GeneralMessage|"
_RUNTIME_MESSAGE = "System|RuntimeSubsystem|GeneralMessage|"
_INFO_PREFIX = re.compile(r"^\[ *[0-9]{1,9}\] +\[[^\[\]|]{1,64}\] +\[INFO\] +")
_SUBSCRIBE = re.compile(r"ScheduledEvents:\s*SubscribeToTime\s+timeInMinutes=(\d{1,6})\s+eventId=(-?\d{1,9})")
_MACRO = re.compile(r"Starting to execute macro\s+'(.*)'\s+with\s+(\d{1,6})\s+step\(s\)\.?")
_RUNTIME_MACRO = re.compile(
    r"(Starting to execute|Finished executing) macro +(?:'([^|]*)' +)?with +([0-9]{1,6}) step\(s\)\."
)
_STEP = re.compile(r"Executing sequence step operation\s*-\s*'([^']*)'\s+on\s+'(.*)'\.?")


class HomeLogError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass
class ReadBudget:
    """A directory listing is only an estimate. Charge the length at open, including retries."""

    used: int = 0

    def reserve(self, size: int) -> int:
        if type(size) is not int or size < 0:
            raise HomeLogError("LOG-FILE-UNSAFE", "unknown log length")
        wanted = min(size, MAX_FILE_BYTES)
        self.used += wanted
        if self.used > MAX_TOTAL_BYTES:
            raise HomeLogError("LOG-RANGE-TOO-LARGE", "the selected logs exceed the read limit; narrow the dates")
        return wanted


@dataclass(frozen=True)
class LogEntry:
    name: str
    date: str
    archived: bool
    size: int
    modified: float | None


@dataclass(frozen=True)
class WatchWindow:
    """A slice begins at the old EOF. Each sample ends at a complete line."""

    seconds: int
    start_byte: int
    end_byte: int
    partial_start: bool
    samples: tuple[tuple[int, int], ...]
    refresh_after_ms: int | None = None

    def report(self) -> dict[str, Any]:
        batches = []
        previous = 0
        for count, elapsed in self.samples:
            if count > previous:
                batches.append(elapsed)
            previous = count
        return {
            "seconds": self.seconds, "elapsed_ms": self.samples[-1][1], "polls": len(self.samples),
            "start_byte": self.start_byte, "end_byte": self.end_byte, "partial_start": self.partial_start,
            "appended_bytes": self.end_byte - self.start_byte, "complete_lines": previous,
            "batches": len(batches), "first_lines_after_ms": batches[0] if batches else None,
            "last_lines_after_ms": batches[-1] if batches else None,
            **({"refresh_after_ms": self.refresh_after_ms} if self.refresh_after_ms is not None else {}),
            "line_basis": "Lines start at 1 in this watch. A line in progress at the start is excluded.",
            "time_basis": "observed_after_ms measures when the reader saw a complete line. "
                          "Home may write older events in batches. A quiet file cannot rule out activity.",
        }

    @classmethod
    def from_capture(cls, data: dict[str, Any], size: int) -> WatchWindow:
        seconds, start, end = data["seconds"], data["start_byte"], data["end_byte"]
        samples = data["samples"]
        if (not all(type(x) is int for x in (seconds, start, end)) or type(data["partial_start"]) is not bool
                or not 1 <= seconds <= MAX_WATCH_SECONDS or not 0 <= start <= end == size
                or end - start > MAX_WATCH_BYTES or (data["partial_start"] and not start)
                or not isinstance(samples, list) or not 1 <= len(samples) <= seconds):
            raise ValueError
        refresh = data.get("refresh_after_ms")
        if "refresh_after_ms" in data and (type(refresh) is not int or not seconds * 1000 <= refresh <= 600_000):
            raise ValueError
        lines = elapsed = 0
        for index, sample in enumerate(samples):
            if not isinstance(sample, list) or len(sample) != 2:
                raise ValueError
            count, ms = sample
            # The preceding SFTP read can finish past the watch interval before the final request.
            final_request = index == len(samples) - 1 and refresh is not None
            if (type(count) is not int or type(ms) is not int or (not final_request and elapsed >= seconds * 1000)
                    or (final_request and not elapsed <= refresh <= ms)
                    or not lines <= count <= min(MAX_LINES_PER_FILE, end - start)
                    or not elapsed <= ms <= 600_000 or (ms == elapsed and not final_request)):
                raise ValueError
            lines, elapsed = count, ms
        if elapsed < 1000 * seconds:
            raise ValueError
        return cls(seconds, start, end, data["partial_start"], tuple((n, ms) for n, ms in samples), refresh)


@dataclass(frozen=True)
class LogData:
    """One file's complete lines after redaction; raw bytes are not retained."""

    entry: LogEntry
    lines: tuple[str, ...]
    head_truncated: bool = False
    partial_final_line: bool = False
    watch: WatchWindow | None = None


@dataclass(frozen=True)
class LogQuery:
    today: bool
    dates: tuple[str, ...]
    since_date: str | None
    since_seconds: int | None
    until_date: str | None
    until_seconds: int | None
    since: str | None
    until: str | None
    from_date: str | None
    to_date: str | None
    kinds: tuple[str, ...]
    contains: str | None
    limit: int
    offset: int
    newest_first: bool
    trace_details: bool = False
    console: bool = False

    @property
    def windowed(self) -> bool:
        return self.since_seconds is not None or self.until_seconds is not None

    def report(self) -> dict[str, Any]:
        return {
            "today": self.today, "dates": list(self.dates), "from_date": self.from_date,
            "to_date": self.to_date, "since": self.since, "until": self.until,
            "kinds": list(self.kinds), "text_filter": self.contains is not None, "limit": self.limit,
            "offset": self.offset, "newest_first": self.newest_first,
            **({"trace_details": True} if self.trace_details else {}),
            **({"console": True} if self.console else {}),
        }


def _invalid(message: str) -> HomeLogError:
    return HomeLogError("LOG-QUERY-INVALID", message)


def _date(text: str) -> dt.date:
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise _invalid("a date is written YYYY-MM-DD")
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        raise _invalid("a date is not on the calendar") from None


def _boundary(text: str | None, *, end: bool) -> tuple[str | None, int | None]:
    if text is None:
        return None, None
    day = None
    if match := _STAMP.fullmatch(text):
        day, hour, minute, second = match.groups()
        _date(day)
    elif match := _TIME_ONLY.fullmatch(text):
        hour, minute, second = match.groups()
    else:
        raise _invalid("since/until is HH:MM[:SS] or YYYY-MM-DDTHH:MM[:SS] in processor time, without a zone")
    seconds = int(second) if second is not None else (59 if end else 0)
    if int(hour) > 23 or int(minute) > 59 or seconds > 59:
        raise _invalid("since/until is not a time of day")
    return day, int(hour) * 3600 + int(minute) * 60 + seconds


def build_query(
    *, today: bool = False, dates: Sequence[str] | None = None, from_date: str | None = None,
    to_date: str | None = None, since: str | None = None, until: str | None = None,
    kinds: Sequence[str] | None = None, contains: str | None = None, limit: int = DEFAULT_LIMIT,
    offset: int = 0, newest_first: bool = False, trace_details: bool = False, console: bool = False,
) -> LogQuery:
    selected = tuple(sorted({_date(item).isoformat() for item in (dates or ())}))
    if len(selected) > MAX_DATES:
        raise _invalid(f"at most {MAX_DATES} dates")
    if (from_date is None) != (to_date is None):
        raise _invalid("a range needs both from_date and to_date")
    if from_date is not None:
        first, last = _date(from_date), _date(to_date)
        if not 0 <= (last - first).days < MAX_DATES:
            raise _invalid(f"a range runs forward and covers at most {MAX_DATES} days")
    since_date, since_seconds = _boundary(since, end=False)
    until_date, until_seconds = _boundary(until, end=True)
    if since is not None and until is not None:
        if (since_date is None) != (until_date is None):
            raise HomeLogError("LOG-TIME-AMBIGUOUS", "give since and until both with dates or both without")
        if since_date is None and since_seconds > until_seconds:
            raise HomeLogError("LOG-TIME-AMBIGUOUS", "since is after until; to cross midnight give both as dated times")
        if since_date is not None and (since_date, since_seconds) > (until_date, until_seconds):
            raise _invalid("since is after until")
    if since_date is not None and until_date is not None:
        if (_date(until_date) - _date(since_date)).days >= MAX_DATES:
            raise _invalid(f"a window covers at most {MAX_DATES} days")
    dated_window = since_date is not None or until_date is not None
    if sum((bool(today), bool(selected), from_date is not None, dated_window)) > 1:
        raise _invalid("choose one of today, dates, from_date/to_date or a dated since/until window")
    if type(trace_details) is not bool:
        raise _invalid("trace_details must be a boolean")
    if type(console) is not bool:
        raise _invalid("console must be a boolean")
    requested = kinds or (TRACE_KINDS if trace_details or console else DEFAULT_KINDS)
    if any(item not in KINDS for item in requested):
        raise _invalid("kinds are: " + ", ".join(KINDS))
    chosen = tuple(dict.fromkeys(kind for item in requested for kind in _KIND_GROUPS.get(item, (item,))))
    if trace_details and not any(kind in TRACE_KINDS for kind in chosen):
        raise _invalid("trace details require a trace kind")
    if console and any(kind not in TRACE_KINDS for kind in chosen):
        raise _invalid("a saved console transcript supports only recognized trace records")
    if contains is not None and (not contains or len(contains) > MAX_CONTAINS_CHARS or not contains.isprintable()):
        raise _invalid(f"contains is one printable line of at most {MAX_CONTAINS_CHARS} characters")
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise _invalid(f"limit is from 1 through {MAX_LIMIT}")
    if type(offset) is not int or not 0 <= offset <= MAX_OFFSET:
        raise _invalid(f"offset is from 0 through {MAX_OFFSET}")
    return LogQuery(
        bool(today), selected, since_date, since_seconds, until_date, until_seconds, since, until,
        from_date, to_date, chosen, contains, limit, offset, bool(newest_first), trace_details, console,
    )


def log_entry(name: str, size: int, modified: float | None) -> LogEntry | None:
    """An entry only for the two names Home writes; anything else is not a log."""

    for pattern, archived in ((_CURRENT_NAME, False), (_ARCHIVED_NAME, True)):
        if match := pattern.fullmatch(name):
            try:
                dt.date.fromisoformat(match[1])
            except ValueError:
                return None
            return LogEntry(name, match[1], archived, size, modified)
    return None


def _chronological(entry: LogEntry) -> tuple[str, bool]:
    return entry.date, not entry.archived


def select_files(
    entries: Iterable[LogEntry], query: LogQuery, *, default_today: bool, covered: Sequence[str] = (),
) -> tuple[list[LogEntry], list[str], list[str]]:
    """Return the files to read, the dates asked for and the dates with no file."""

    ordered = sorted(entries, key=_chronological)
    present = {item.date for item in ordered}
    dated_window = query.since_date is not None or query.until_date is not None
    unspecified = not (query.today or query.dates or query.from_date or dated_window)
    if query.today or (unspecified and default_today):
        current = [item.date for item in ordered if not item.archived]
        if not current:
            raise HomeLogError("LOG-TODAY-UNAVAILABLE", "there is no current YYYY-MM-DD.log; give dates")
        if max(present) > max(current):
            raise HomeLogError("LOG-TIME-AMBIGUOUS", "an archived log is newer than the current log; give dates")
        wanted = [max(current)]
    elif query.dates:
        wanted = list(query.dates)
    elif query.from_date or (query.since_date and query.until_date):
        first = _date(query.from_date or query.since_date)
        last = _date(query.to_date or query.until_date)
        wanted = [(first + dt.timedelta(days=step)).isoformat() for step in range((last - first).days + 1)]
    else:
        wanted = sorted(
            day for day in set(covered) | present
            if (query.since_date is None or day >= query.since_date)
            and (query.until_date is None or day <= query.until_date)
        )
    if len(wanted) > MAX_DATES:
        raise HomeLogError("LOG-RANGE-TOO-LARGE", f"more than {MAX_DATES} days of logs; narrow the dates")
    wanted_set = set(wanted)
    chosen = [item for item in ordered if item.date in wanted_set]
    estimate = ReadBudget()
    for item in chosen:
        estimate.reserve(item.size)
    return chosen, wanted, [day for day in wanted if day not in present]


def _redact(line: str, secrets: tuple[str, ...]) -> str:
    for secret in secrets:
        line = line.replace(secret, _REDACTED)
    # A tab separates a keyword from its value, so whitespace must survive the control-character filter.
    line = "".join(" " if char.isspace() else char for char in line if char.isprintable() or char.isspace())
    for secret in secrets:
        line = line.replace(secret, _REDACTED)
    # Home separates an IF or prompt label from its value with prose.
    for key in _QUOTED_KEY.finditer(line):
        label = key[1].strip()
        if _SECRET_ASSIGNMENT.search(label + "=") or _SECRET_WORD.search(label) or _SENSITIVE_LABEL.search(label):
            line = line[:key.start(1)] + _REDACTED
            break
    for pattern in (_SECRET_ASSIGNMENT, _SECRET_WORD):
        if match := pattern.search(line):
            line = line[:match.end()] + _REDACTED
    line = _URL_USERINFO.sub(r"\1[REDACTED]@", line)
    line = _JWT.sub(_REDACTED, line)
    return _LONG_RUN.sub(lambda found: _REDACTED if any(c.isdigit() for c in found[0]) else found[0], line)


def sanitize(
    entry: LogEntry, data: bytes, *, head_truncated: bool = False, secrets: Iterable[str] = (), console: bool = False,
) -> LogData:
    """Redact before anything is parsed, filtered or stored, so a filter cannot probe a secret.

    Only header lines are kept: a continuation line has no known shape and may hold anything.
    """

    hidden = tuple(item for item in secrets if item)
    if data.count(b"\n") > MAX_LINES_PER_FILE:
        raise HomeLogError("LOG-RANGE-TOO-LARGE", "too many lines in one log")
    pieces = data.split(b"\n")
    partial = pieces.pop() != b""
    if head_truncated and pieces:
        pieces.pop(0)
    lines = []
    for piece in pieces:
        text = piece[:4 * MAX_LINE_CHARS + 4].rstrip(b"\r").decode("utf-8", "replace").lstrip("\ufeff")
        if len(text) > MAX_LINE_CHARS:
            header = _RECORD.fullmatch(text)
            text = (text[:header.start(6)] if header else "") + "[oversized record omitted]"
        if console:
            safe = _redact(text, hidden)
            lines.append(safe if classify_console(safe) else _OMITTED)
        elif not text or _RECORD.fullmatch(text):
            lines.append(_redact(text, hidden)[:MAX_LINE_CHARS])
        else:
            lines.append(_OMITTED)
    return LogData(entry, tuple(lines), head_truncated, partial)


def _classify(
    level: str, message: str, *, trace: bool = False, details: bool = False,
) -> tuple[str, dict[str, Any]]:
    if level.casefold() == "error":
        return "error", {"message": message[:MAX_FIELD_CHARS]}
    trace = trace and level == "Information" and _REDACTED not in message and "\ufffd" not in message
    if trace and (event := classify_event(message, details=details)):
        return event
    if message.startswith(_RUNTIME_MESSAGE):
        body = message[len(_RUNTIME_MESSAGE):].strip()
        if match := _RUNTIME_MACRO.fullmatch(body):
            kind = "macro" if match[1] == "Starting to execute" else "macro-finished"
            return kind, {"name": match[2], "steps": int(match[3])}
        if match := _STEP.fullmatch(body):
            return "macro-step", {"operation": match[1], "target": match[2]}
        return "other", {}
    if message.startswith("System|Event|ScheduledEvent|"):
        message = message.removeprefix("System|Event|")
    if message.startswith(_SYSTEM_MESSAGE):
        body = message[len(_SYSTEM_MESSAGE):].strip()
        message, prefixed = _INFO_PREFIX.subn("", body)
        if trace and prefixed and (observation := classify_info(message, details=details)):
            return observation
    if match := _SUBSCRIBE.fullmatch(message):
        return "schedule-registered", {"time_in_minutes": int(match[1]), "event_id": int(match[2])}
    if match := _MACRO.fullmatch(message):
        return "macro", {"name": match[1], "steps": int(match[2])}
    if match := _STEP.fullmatch(message):
        return "macro-step", {"operation": match[1], "target": match[2]}
    parts = message.split("|")
    if len(parts) == 5 and parts[0] == "ScheduledEvent" and parts[4] == "EventTriggered" and re.fullmatch(r"\d{1,9}", parts[1]):
        return "schedule-fired", {"event_id": int(parts[1]), "name": parts[2], "detail": parts[3], "state": parts[4]}
    if len(parts) == 8 and parts[0] == "Keypad" and parts[2] == "ButtonChangedEvent":
        keys = ("device_id", "device", "room", "button", "action")
        return "button", dict(zip(keys, parts[3:]))
    if (len(parts) == 7 and parts[0] in {"Lights", "Shades"}
            and parts[1:3] == ["Scene", "SceneChangedEvent"] and parts[6] == "SceneRecalled"):
        fields = {"scene_id": parts[3], "scene": parts[4], "room": parts[5]}
        if parts[0] == "Shades":
            fields["subsystem"] = "Shades"
        return "scene-recall", fields
    return "other", {}


def _clock(seconds: int) -> str:
    return f"{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"


def _in_window(query: LogQuery, day: str, seconds: int) -> bool:
    if query.since_seconds is not None:
        if query.since_date is None:
            if seconds < query.since_seconds:
                return False
        elif (day, seconds) < (query.since_date, query.since_seconds):
            return False
    if query.until_seconds is not None:
        if query.until_date is None:
            if seconds > query.until_seconds:
                return False
        elif (day, seconds) > (query.until_date, query.until_seconds):
            return False
    return True


def _utc(timestamp: float) -> str:
    return dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def file_report(entry: LogEntry, now: float) -> dict[str, Any]:
    known = entry.modified is not None
    return {
        "name": entry.name, "date": entry.date, "state": "archived" if entry.archived else "current",
        "size": entry.size, "modified_utc": _utc(entry.modified) if known else None,
        "age_seconds": int(now - entry.modified) if known else None,
    }


def _archive_rollover(data: LogData) -> tuple[int, str] | None:
    # Home can append the first seconds of the next day before rotating the archive.
    if not data.entry.archived or data.partial_final_line:
        return None
    start = None
    last_second = 59
    for number in range(len(data.lines), 0, -1):
        match = _RECORD.fullmatch(data.lines[number - 1])
        if not match:
            continue
        minute = match.group(1, 2)
        second = int(match[3])
        if minute == ("00", "00") and second <= last_second:
            start = number
            last_second = second
            continue
        if start is not None and minute[0] == "23" and int(minute[1]) < 60 and second < 60:
            # A quiet archive may have no 23:59 record before the final 00:00 entries.
            gap = (60 - int(minute[1])) * 60 - second + last_second
            if gap > MAX_ROLLOVER_GAP_SECONDS:
                break
            day = _date(data.entry.date)
            if day < dt.date.max:
                return start, (day + dt.timedelta(days=1)).isoformat()
        break
    return None


def _parse_line(
    line: str, entry: LogEntry, query: LogQuery, trace: bool,
) -> tuple[int, str, str, str, dict[str, Any], str] | None:
    if query.console:
        row = classify_console(line, details=query.trace_details)
        if row is None:
            return None
        stamp, kind, fields = row
        if stamp[:10] != entry.date:
            raise HomeLogError("LOG-TIME-AMBIGUOUS", "save each console day separately as YYYY-MM-DD.log")
        hour, minute, second = map(int, stamp[11:19].split(":"))
        seconds = hour * 3600 + minute * 60 + second
        return seconds, stamp[11:], "Information", kind, fields, ""
    match = _RECORD.fullmatch(line)
    if match is None:
        return None
    hour, minute, second = int(match[1]), int(match[2]), int(match[3])
    if hour > 23 or minute > 59 or second > 59:
        return None
    seconds = hour * 3600 + minute * 60 + second
    text = match[6].strip()
    kind, fields = _classify(match[5], text, trace=trace, details=query.trace_details)
    return seconds, _clock(seconds), match[5], kind, fields, text


def query_logs(
    files: Sequence[LogData], query: LogQuery, *, selected: Sequence[str], missing: Sequence[str],
    read_at: float, now: float,
) -> dict[str, Any]:
    page = []
    room = MAX_PAGE_BYTES
    total = 0
    counts: Counter[str] = Counter()
    steps: list[dict[str, Any]] = []
    needle = query.contains.casefold() if query.contains else None
    trace = any(kind in TRACE_KINDS for kind in query.kinds)
    unclassified_trace = 0
    unparsed = 0
    hidden = 0
    last_event = None
    previous: tuple[str, int, str, int] | None = None
    ordered = sorted(files, key=lambda item: _chronological(item.entry))
    rollovers = {data.entry.name: tail for data in ordered if (tail := _archive_rollover(data))}
    explicit_days = set(selected) if query.dates or query.today or query.from_date else None
    for data in reversed(ordered) if query.newest_first else ordered:
        rollover = rollovers.get(data.entry.name)
        numbers = range(1, len(data.lines) + 1)
        for number in reversed(numbers) if query.newest_first else numbers:
            line = data.lines[number - 1]
            parsed = _parse_line(line, data.entry, query, trace)
            if parsed is None:
                unparsed += bool(line)
                continue
            seconds, stamp, level, kind, fields, text = parsed
            day = rollover[1] if rollover and number >= rollover[0] else data.entry.date
            current = (day, seconds, data.entry.name, number)
            earlier, later = (current, previous) if query.newest_first else (previous, current)
            if earlier and later and earlier[0] == later[0] and earlier[1] - later[1] > CLOCK_STEP_SECONDS:
                if query.windowed:
                    raise HomeLogError(
                        "LOG-TIME-AMBIGUOUS",
                        f"the clock runs backwards on {day} ({later[2]} line {later[3]}); "
                        "read that date without since/until",
                    )
                if len(steps) < 20:
                    steps.append({"file": later[2], "line": later[3],
                                  "from": _clock(earlier[1]), "to": _clock(later[1])})
            previous = current
            if not query.newest_first or last_event is None:
                last_event = f"{day}T{stamp}"
            hidden += kind == "other" and _REDACTED in line
            if explicit_days is not None and day not in explicit_days:
                continue
            if not _in_window(query, day, seconds):
                continue
            if needle and needle not in line.casefold():
                continue
            if trace and kind == "other" and any(hint in line for hint in TRACE_HINTS):
                unclassified_trace += 1
            if kind not in query.kinds:
                continue
            counts[kind] += 1
            total += 1
            if total > query.offset and len(page) < query.limit and room > 0:
                record = {
                    "date": day, "time": stamp, "kind": kind, "level": level,
                    "fields": {key: value[:MAX_FIELD_CHARS] if isinstance(value, str) else value
                               for key, value in fields.items()},
                    "file": data.entry.name, "line": number,
                }
                if clipped := [key for key, value in fields.items() if isinstance(value, str) and len(value) > MAX_FIELD_CHARS]:
                    record["truncated_fields"] = clipped
                if data.watch:
                    record["observed_after_ms"] = next(ms for last, ms in data.watch.samples if number <= last)
                if query.console and len(stamp) == 8:
                    record["console_format"] = "application-list"
                if kind not in TRACE_KINDS:
                    record.update(text=text[:MAX_TEXT_CHARS], text_truncated=len(text) > MAX_TEXT_CHARS)
                room -= len(json.dumps(record)) + 2
                if room >= 0 or not page:
                    page.append(record)
    after = query.offset + len(page)
    reports = [
        {**file_report(data.entry, now), "head_truncated": data.head_truncated,
         "partial_final_line": data.partial_final_line}
        for data in ordered
    ]
    report = {
        "schema": REPORT_SCHEMA,
        "query": query.report(),
        "time_basis": "processor-local; the log records no UTC offset",
        "device_motion": "not-observed",
        "note": "A schedule registration is not a fired event, and no record proves a device moved.",
        "read_utc": _utc(read_at),
        "age_seconds": max(0, int(now - read_at)),
        "last_event": last_event,
        "selected_dates": list(selected),
        "missing_dates": list(missing),
        "files": reports,
        "complete_read": bool(files) and not missing and not any(
            data.head_truncated or data.partial_final_line for data in files
        ),
        "unparsed_lines": unparsed,
        "redacted_unclassified_lines": hidden,
        "archive_rollovers": [
            {"file": name, "line": number, "date": day} for name, (number, day) in rollovers.items()
        ],
        "clock_steps": steps,
        "total_matches": total,
        "matched_by_kind": dict(sorted(counts.items())),
        "offset": query.offset,
        "returned": len(page),
        "next_offset": after if after < total else None,
        "truncated": after < total,
        "records": page,
    }
    if trace:
        report["trace"] = {
            "caller": None,
            "unclassified_matches": unclassified_trace,
            "note": "A fired schedule ID or button action identifies that event. No shared ID links it to an operation. "
                    "Count room-dnd rows for reported values. One change can trigger several notifications. "
                    "Execution cannot confirm a device responded. Logs can lag or omit activity.",
        }
    if len(ordered) == 1 and (watch := ordered[0].watch):
        report["watch"] = watch.report()
        if watch.partial_start:
            report["complete_read"] = False
    return report


def _regular(path: Path) -> os.stat_result:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise HomeLogError("LOG-FILE-UNSAFE", f"{path.name} is not a regular file")
    return info


def _read_tail(path: Path, budget: ReadBudget, *, metadata: bool = False) -> tuple[bytes, bool]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise HomeLogError("LOG-FILE-UNSAFE", f"{path.name} is not a regular file")
        if metadata and info.st_size > MAX_CAPTURE_METADATA_BYTES:
            raise HomeLogError("LOG-CAPTURE-INVALID", "capture metadata is too large")
        wanted = budget.reserve(info.st_size)
        truncated = info.st_size > wanted
        if truncated:
            stream.seek(info.st_size - wanted)
        payload = stream.read(wanted)
        if len(payload) != wanted:
            raise HomeLogError("LOG-FILE-CHANGED", "the file changed during the read")
        return payload, truncated


def _capture_metadata(folder: Path) -> dict[str, Any]:
    path = folder / CAPTURE_FILE
    _regular(path)
    try:
        meta = json.loads(_read_tail(path, ReadBudget(), metadata=True)[0])
        if meta["schema"] != (WATCH_CAPTURE_SCHEMA if "watch" in meta else CAPTURE_SCHEMA):
            raise ValueError
        _utc(meta["read_at"])
        target = meta["target"]
        if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", target["host"]):
            raise ValueError
        if type(target["port"]) is not int or not 1 <= target["port"] <= 65535:
            raise ValueError
        meta["target"] = {"host": target["host"], "port": target["port"]}
        for key in ("covered_dates", "missing_dates"):
            if not isinstance(meta[key], list) or len(meta[key]) > MAX_DATES:
                raise ValueError
            for day in meta[key]:
                _date(day)
        seen = set()
        for item in meta["files"]:
            entry = log_entry(item["name"], item["size"], item["modified"])
            if not entry or type(entry.size) is not int or entry.size < 0:
                raise ValueError
            if entry.modified is not None:
                _utc(entry.modified)
            if not re.fullmatch("[0-9a-f]{64}", item["sha256"]):
                raise ValueError
            seen.add(entry.date)
        absent = set(meta["missing_dates"])
        if seen & absent or seen | absent != set(meta["covered_dates"]):
            raise ValueError
        count = len(meta["files"])
        meta["files"] = {item["name"]: item for item in meta["files"]}
        if len(meta["files"]) != count:
            raise ValueError
        if "refresh_log" in meta and meta["refresh_log"] is not True:
            raise ValueError
        if "refresh_log" in meta or "watch" in meta:
            if count != 1 or absent:
                raise ValueError
            item, = meta["files"].values()
            if not _CURRENT_NAME.fullmatch(item["name"]):
                raise ValueError
        if "watch" in meta:
            if item["head_truncated"] is not False:
                raise ValueError
            meta["watch"] = WatchWindow.from_capture(meta["watch"], item["size"])
            if ("refresh_log" in meta) != (meta["watch"].refresh_after_ms is not None):
                raise ValueError
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError, HomeLogError):
        raise HomeLogError("LOG-CAPTURE-INVALID", "capture metadata is unreadable") from None
    return meta


def read_saved(
    paths: Sequence[Path], query: LogQuery, *, list_only: bool = False, now: float,
    permit: Callable[[Path], None] | None = None, authorize_target: Callable[[str], Any] | None = None,
    file_name: str | None = None,
) -> dict[str, Any]:
    """Query saved log files, folders of them, or one capture folder."""

    found: dict[str, tuple[LogEntry, Path]] = {}
    capture = None
    if query.console and (
        file_name is not None or authorize_target or list_only or len(paths) != 1
        or not _CURRENT_NAME.fullmatch(paths[0].name) or paths[0].is_dir()
    ):
        raise _invalid("use console only with a single saved YYYY-MM-DD.log transcript")
    for path in paths:
        if path.is_symlink():
            raise HomeLogError("LOG-FILE-UNSAFE", f"{path.name} is a symbolic link")
        if path.is_dir():
            if (path / CAPTURE_FILE).exists():
                if len(paths) != 1:
                    raise HomeLogError("LOG-SOURCE-AMBIGUOUS", "a capture folder is read by itself")
                if permit:
                    permit(path / CAPTURE_FILE)
                capture = _capture_metadata(path)
                if authorize_target:
                    authorize_target(capture["target"]["host"])
            candidates = []
            for count, child in enumerate(path.iterdir()):
                if count >= MAX_DIRECTORY_ENTRIES:
                    raise HomeLogError("LOG-RANGE-TOO-LARGE", "the folder has too many entries")
                if log_entry(child.name, 0, None):
                    candidates.append(child)
        elif not path.exists():
            raise HomeLogError("LOG-SOURCE-ABSENT", f"{path.name} does not exist")
        elif log_entry(path.name, 0, None) is None:
            raise HomeLogError(
                "LOG-NAME-UNRECOGNIZED",
                "a saved log keeps its processor name, YYYY-MM-DD.log or Log-YYYY-MM-DD.bac, which dates it",
            )
        else:
            candidates = [path]
        for child in candidates:
            if permit:
                permit(child)
            info = _regular(child)
            if child.name in found:
                raise HomeLogError("LOG-SOURCE-AMBIGUOUS", f"{child.name} was supplied twice")
            saved = capture["files"].get(child.name) if capture else None
            if capture and saved is None:
                continue
            size = saved["size"] if saved else info.st_size
            modified = saved["modified"] if saved else info.st_mtime
            found[child.name] = log_entry(child.name, size, modified), child

    entries = [entry for entry, _ in found.values()]
    source: dict[str, Any] = {"kind": "console" if query.console else "saved"}
    read_at = now
    if capture:
        if found.keys() != capture["files"].keys():
            raise HomeLogError("LOG-CAPTURE-INVALID", "a captured log is missing")
        source = {"kind": "capture", "target": capture["target"]}
        if capture.get("refresh_log"):
            source["refresh_log"] = "acknowledged"
        read_at = capture["read_at"]
    elif authorize_target:
        raise HomeLogError("LOG-CAPTURE-INVALID", "missing capture metadata")
    if file_name is not None:
        if not capture or file_name not in found:
            raise _invalid("name a file from this capture")
        if list_only or query != build_query(limit=query.limit, offset=query.offset):
            raise _invalid("a file page accepts only limit and offset")
        entries = [found[file_name][0]]
    if list_only:
        return {
            "schema": REPORT_SCHEMA, "source": source, "read_utc": _utc(read_at),
            "files": [file_report(item, now) for item in sorted(entries, key=_chronological)],
            **({"watch": capture["watch"].report()} if capture and "watch" in capture else {}),
        }
    if not entries and not capture:
        raise HomeLogError("LOG-SOURCE-EMPTY", "there is no YYYY-MM-DD.log or Log-YYYY-MM-DD.bac there")
    chosen, wanted, absent = select_files(
        entries, query, default_today=False, covered=capture["covered_dates"] if capture else (),
    )
    loaded = []
    budget = ReadBudget()
    for entry in chosen:
        data, truncated = _read_tail(found[entry.name][1], budget)
        saved = capture["files"][entry.name] if capture else {}
        if saved and (truncated or hashlib.sha256(data).hexdigest() != saved["sha256"]):
            raise HomeLogError("LOG-CAPTURE-INVALID", "a captured log changed")
        item = sanitize(entry, data, head_truncated=truncated, console=query.console)
        watch = capture.get("watch") if capture else None
        if watch and watch.samples[-1][0] != len(item.lines):
            raise HomeLogError("LOG-CAPTURE-INVALID", "the watch line count changed")
        loaded.append(LogData(
            entry, item.lines,
            item.head_truncated or bool(saved.get("head_truncated")),
            item.partial_final_line or bool(saved.get("partial_final_line")),
            watch,
        ))
    if file_name is not None:
        data = loaded[0]
        lines = []
        used = 0
        for line in data.lines[query.offset:query.offset + query.limit]:
            used += len(json.dumps(line)) + 2
            if lines and used > MAX_PAGE_BYTES:
                break
            lines.append(line)
        after = query.offset + len(lines)
        return {
            "schema": REPORT_SCHEMA, "source": source, "read_utc": _utc(read_at),
            "file": file_report(data.entry, now), "head_truncated": data.head_truncated,
            "partial_final_line": data.partial_final_line, "total_lines": len(data.lines),
            "offset": query.offset, "lines": lines, "next_offset": after if after < len(data.lines) else None,
            **({"watch": data.watch.report()} if data.watch else {}),
        }
    report = query_logs(loaded, query, selected=wanted, missing=absent, read_at=read_at, now=now)
    not_captured: list[str] = []
    if capture:
        known = set(capture["covered_dates"])
        not_captured = [day for day in absent if day not in known]
        report["missing_dates"] = [day for day in absent if day in known]
    report["source"] = source
    report["not_captured_dates"] = not_captured
    return report


def _write_private(path: Path, payload: bytes) -> None:
    with os.fdopen(create_private(path), "wb") as stream:
        stream.write(payload)


def write_capture(
    folder: Path, files: Sequence[LogData], *, host: str, port: int, read_at: float,
    covered: Sequence[str], missing: Sequence[str], refresh_log: bool = False,
) -> None:
    """Keep the redacted lines in a new owner-only folder so later pages need no login."""

    folder.mkdir(mode=0o700)
    digests = {}
    budget = ReadBudget()
    for data in files:
        payload = "".join(line + "\n" for line in data.lines).encode("utf-8")
        if budget.reserve(len(payload)) != len(payload):
            raise HomeLogError("LOG-RANGE-TOO-LARGE", "the redacted log exceeds the file limit")
        _write_private(folder / data.entry.name, payload)
        digests[data.entry.name] = hashlib.sha256(payload).hexdigest()
    meta = {
        "schema": CAPTURE_SCHEMA, "target": {"host": host, "port": port}, "read_at": read_at,
        "covered_dates": list(covered), "missing_dates": list(missing),
        "files": [
            {"name": data.entry.name, "size": data.entry.size, "modified": data.entry.modified,
             "sha256": digests[data.entry.name],
             "head_truncated": data.head_truncated, "partial_final_line": data.partial_final_line}
            for data in files
        ],
    }
    if refresh_log:
        meta["refresh_log"] = True
    if len(files) == 1 and (watch := files[0].watch):
        meta["schema"] = WATCH_CAPTURE_SCHEMA
        meta["watch"] = {
            "seconds": watch.seconds, "start_byte": watch.start_byte, "end_byte": watch.end_byte,
            "partial_start": watch.partial_start, "samples": watch.samples,
        }
        if watch.refresh_after_ms is not None:
            meta["watch"]["refresh_after_ms"] = watch.refresh_after_ms
    _write_private(folder / CAPTURE_FILE, json.dumps(meta, indent=2).encode("utf-8"))
