from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from .actor import SessionActorError, TargetKey, TwoOwnerRefusal, open_session
from .connection import SessionAuthenticationRefused, SessionConnectionFailed, bounded_factory
from .credentials import read_credential_file
from .transports import Transport, validated_ssh_factory

_SECRET_REF = re.compile(r"env-dev:([A-Za-z_][A-Za-z0-9_]*)\Z")
_MAX_OUTPUT = 2048
_MAX_RECEIVE_BYTES = 64 * 1024
_MAX_LOG_RECEIVE_BYTES = 1024 * 1024
_MAX_CONSOLE_RECEIVE_BYTES = 256 * 1024
_MAX_ENTRY = 1024
MAX_LOG_LIMIT = 100
MAX_CONSOLE_SECONDS = 30
MAX_CONSOLE_LINES = 200
_MAX_CONSOLE_LINE = 512
_LOG_TIMEOUT = 20.0
# A 4-Series error log numbers its entries: "  12. Notice: SimplSharpPro[App01] # <time> # text".
_LOG_ENTRY = re.compile(r"^\s*(\d{1,5})\.\s+([A-Za-z]+):\s*(.*)$")
# The processor ends its log with a count line: "Total Errors Logged = 500".
_LOG_COUNT = re.compile(r"^\s*Total\s+\w+\s+Logged\s*=\s*\d+\Z", re.MULTILINE)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

_USAGE_REPLY = re.compile(r"\A\s*([A-Za-z][A-Za-z0-9_]*)\[")
_REJECTION_REPLY = re.compile(
    r"\A\s*(?:error\s*:\s*)?(?:bad(?:\s+or\s+incomplete)?|incomplete|unknown|invalid)\s+command\b",
    re.IGNORECASE,
)


def _has_usable_content(command: str, status: str, response: str) -> bool:
    if status != "ok" or not response.strip():
        return False
    match = _USAGE_REPLY.match(response)
    if match is not None:
        token = re.split(r"[:\s]", command, maxsplit=1)[0]
        if match.group(1).casefold() == token.casefold():
            return False
    return _REJECTION_REPLY.match(response) is None


def _slot_pattern(slot: int) -> re.Pattern[str]:
    number = rf"0*{slot}(?!\d)"
    return re.compile(
        rf"\[App\s*{number}\]|\bApp\s*{number}|AppManager_{number}|\bfor app {number}|\bProgram\s*:?\s*{number}",
        re.IGNORECASE,
    )


def error_log_entries(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in _LOG_COUNT.sub("", text.rstrip()).splitlines():
        match = _LOG_ENTRY.match(line)
        if match is not None:
            entries.append({"index": int(match.group(1)), "severity": match.group(2), "text": match.group(3).strip()})
        elif entries and line.strip():
            entries[-1]["text"] += "\n" + line.strip()
    return entries


def error_log_is_whole(text: str) -> bool:
    """A processor that stops part-way through its log never prints the count line."""

    return _LOG_COUNT.search(text.rstrip()) is not None


def _error_log_page(text: str, slot: int, contains: str | None, offset: int, limit: int) -> dict[str, Any]:
    entries = error_log_entries(text)
    pattern = _slot_pattern(slot)
    needle = contains.casefold() if contains else None
    matching = [
        entry for entry in entries
        if pattern.search(entry["text"]) and (needle is None or needle in entry["text"].casefold())
    ]
    end = max(len(matching) - offset, 0)
    page = matching[max(end - limit, 0):end]
    return {
        "whole": error_log_is_whole(text),
        "entries_read": len(entries),
        "total_matching": len(matching),
        "offset": offset,
        "limit": limit,
        "next_offset": offset + len(page) if end - len(page) > 0 else None,
        "entries": [
            {**entry, "text": entry["text"][:_MAX_ENTRY], "truncated": len(entry["text"]) > _MAX_ENTRY}
            for entry in page
        ],
    }


class _ReceiveLimitedTransport:
    def __init__(self, transport: Transport, budget: int = _MAX_RECEIVE_BYTES) -> None:
        self.budget = budget
        self.transport = transport
        self.received = 0
        self.exceeded = False
        self.closed = False

    def send(self, data: bytes) -> None:
        self.transport.send(data)

    def recv(self, size: int) -> bytes:
        remaining = self.budget - self.received
        chunk = self.transport.recv(min(size, remaining + 1))
        if len(chunk) > remaining:
            self.exceeded = True
            self.close()
            raise OSError("diagnostics receive budget exceeded")
        self.received += len(chunk)
        return chunk

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.transport.close()


def _password(reference: str) -> str:
    match = _SECRET_REF.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise ValueError("credential must be an env-dev:NAME reference")
    value = os.environ.get(match.group(1))
    if not value or len(value) > 4096 or any(char in value for char in "\r\n\x00"):
        raise ValueError("credential reference is unavailable or malformed")
    return value


def diagnose_processor(
    host: str,
    *,
    slot: int,
    username: str,
    known_hosts: str | Path,
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    port: int = 22,
    timeout: float = 8.0,
    lease_dir: str | Path | None = None,
    transport_factory: Callable[[], Transport] | None = None,
    error_log: bool = False,
    log_offset: int = 0,
    log_limit: int = 50,
    contains: str | None = None,
    console_seconds: int = 0,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host or len(host) > 255 or any(ch.isspace() for ch in host):
        raise ValueError("host must be a bounded hostname or address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be from 1 to 65535")
    if type(slot) is not int or not 1 <= slot <= 10:
        raise ValueError("slot must be from 1 to 10")
    if not isinstance(username, str) or not username or len(username) > 128:
        raise ValueError("username must be bounded")
    if type(timeout) not in (int, float) or not 1 <= timeout <= 12:
        raise ValueError("timeout must be from 1 to 12 seconds")
    if type(log_offset) is not int or not 0 <= log_offset <= 100_000:
        raise ValueError("log_offset must be from 0 to 100000")
    if type(log_limit) is not int or not 1 <= log_limit <= MAX_LOG_LIMIT:
        raise ValueError(f"log_limit must be from 1 to {MAX_LOG_LIMIT}")
    if type(console_seconds) is not int or not 0 <= console_seconds <= MAX_CONSOLE_SECONDS:
        raise ValueError(f"console_seconds must be from 0 to {MAX_CONSOLE_SECONDS}")
    if contains is not None and (not isinstance(contains, str) or not contains or len(contains) > 128
                                 or any(ch in contains for ch in "\r\n\x00")):
        raise ValueError("contains must be one bounded line of text")
    if (credential_ref is None) == (credential_file is None):
        raise ValueError("choose exactly one of a credential reference or a credential file")
    if credential_file is not None:
        file_username, password = read_credential_file(credential_file)
        username = file_username or username
    else:
        password = _password(credential_ref)
    secrets = [password] + ([credential_ref] if credential_ref else [])

    def redact(text: str) -> str:
        for secret in secrets:
            text = text.replace(secret, "[REDACTED]")
        return text

    raw_factory = transport_factory or validated_ssh_factory(
        host, port, username=username, password=password, identity_file=None,
        known_hosts=known_hosts, timeout=timeout,
    )
    limited: list[_ReceiveLimitedTransport] = []
    budget = (_MAX_RECEIVE_BYTES + (_MAX_LOG_RECEIVE_BYTES if error_log else 0)
              + (_MAX_CONSOLE_RECEIVE_BYTES if console_seconds else 0))

    def limited_factory() -> _ReceiveLimitedTransport:
        transport = _ReceiveLimitedTransport(raw_factory(), budget)
        limited.append(transport)
        return transport

    def over_budget() -> bool:
        return bool(limited and limited[0].exceeded)

    factory = bounded_factory(limited_factory)
    commands = ("ver", "appstat", f"proginfo:{slot}", "who", "taskstat")
    report: dict[str, Any] = {
        "schema_version": "simplwin.processor-diagnostics/v1",
        "target": {"host": host, "port": port, "slot": slot},
        "status": "incomplete", "failure": None, "observations": [],
        "transport_factory_attempts": 0, "session_ready": False,
        "commands_planned": list(commands), "commands_attempted": 0,
    }
    actor = None
    try:
        actor = open_session(
            TargetKey(host, port), factory, operation="processor-diagnostics",
            purpose="bounded read-only diagnostics", lease_dir=lease_dir,
            handshake_deadline=min(timeout, 6.0),
        )
        report["session_ready"] = True
        for command in commands:
            report["commands_attempted"] += 1
            try:
                result = actor.run_command(command, timeout=timeout)
            except SessionActorError:
                report["failure"] = "output_limit" if over_budget() else "console_failure"
                break
            observed = redact(result.response)
            usable = _has_usable_content(command, result.status, observed)
            report["observations"].append({
                "command": command,
                "status": result.status,
                "output": observed[:_MAX_OUTPUT],
                "truncated": len(observed) > _MAX_OUTPUT,
                "duration_ms": result.duration_ms,
                "data_available": usable,
            })
            if result.status != "ok":
                report["failure"] = "output_limit" if over_budget() else "command_" + result.status
                break
            if not usable:
                report["failure"] = "command_unavailable"
                break
        else:
            report["status"] = "complete"
        # Proginfo refuses SIMPL# slots but leaves the console usable.
        if report["failure"] in (None, "command_unavailable") and (error_log or console_seconds):
            report["program"] = _read_program(actor, slot, timeout, redact)
            if error_log:
                report["error_log"] = _read_error_log(actor, slot, contains, log_offset, log_limit, redact, over_budget)
            if console_seconds:
                report["console"] = _watch_console(actor, console_seconds, contains, redact)
    except SessionAuthenticationRefused:
        report["failure"] = "authentication_refused"
    except TwoOwnerRefusal:
        report["failure"] = "session_already_owned"
    except SessionConnectionFailed:
        report["failure"] = "transport_failed"
    except SessionActorError as exc:
        report["failure"] = (
            "output_limit" if over_budget() else
            "prompt_failed" if str(exc).startswith("no prompt") else "transport_failed"
        )
    finally:
        if actor is not None:
            actor.close(reason="diagnostics-complete")
        report["transport_factory_attempts"] = factory.attempt_count
    return report


def _read_program(actor, slot, timeout, redact) -> dict[str, Any]:
    """`progcomments` answers for SIMPL Windows and SIMPL# programs alike."""

    command = f"progcomments:{slot}"
    try:
        result = actor.run_command(command, timeout=timeout)
    except SessionActorError:
        return {"command": command, "status": "console_failure", "output": "", "truncated": False}
    observed = redact(result.response)
    usable = _has_usable_content(command, result.status, observed)
    return {"command": command, "status": result.status if result.status != "ok" or usable else "unavailable",
            "output": observed[:_MAX_OUTPUT], "truncated": len(observed) > _MAX_OUTPUT}


def _read_error_log(actor, slot, contains, offset, limit, redact, over_budget) -> dict[str, Any]:
    """`err all` is the whole log; plain `err` is the fallback."""

    section: dict[str, Any] = {"status": "unavailable", "command": None}
    for command in ("err all", "err"):
        try:
            result = actor.run_command(command, timeout=_LOG_TIMEOUT)
        except SessionActorError:
            section["status"] = "output_limit" if over_budget() else "console_failure"
            return section
        section["command"] = command
        if result.status != "ok":
            section["status"] = result.status
            return section
        if _has_usable_content(command, result.status, result.response):
            section.update(status="ok", **_error_log_page(redact(result.response), slot, contains, offset, limit))
            return section
    return section


def _watch_console(actor, seconds, contains, redact) -> dict[str, Any]:
    """The console does not say which program printed a line."""

    needle = contains.casefold() if contains else None
    lines: list[dict[str, Any]] = []
    seen = dropped = 0
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            event = actor.next_event(timeout=min(remaining, 0.25))
        except SessionActorError:
            break
        if event is None or event.channel != "console":
            continue
        text = _CONTROL.sub("", redact(event.text)).strip()
        if not text:
            continue
        seen += 1
        if needle is not None and needle not in text.casefold():
            continue
        if len(lines) >= MAX_CONSOLE_LINES:
            dropped += 1
            continue
        lines.append({"elapsed_ms": event.elapsed_ms, "text": text[:_MAX_CONSOLE_LINE],
                      "truncated": len(text) > _MAX_CONSOLE_LINE})
    return {"seconds": seconds, "lines_seen": seen, "lines_dropped": dropped, "lines": lines}
