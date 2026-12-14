from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from .lease import SessionLeaseError, TargetKey, now_iso

SCHEMA = "simplwin.session-transcript/v1"

DEFAULT_PAYLOAD_LIMIT = 64 * 1024
DEFAULT_EVENT_LIMIT = 20_000

REDACTION_PLACEHOLDER = "<<redacted:{name}>>"


class TranscriptError(SessionLeaseError):
    """A transcript could not be trusted, replayed, or graded."""


@dataclass
class Redactor:
    _secrets: list[tuple[str, str]] = field(default_factory=list)

    def add(self, name: str, value: str | None) -> None:
        if not value:
            return
        if len(value) < 4:
            raise TranscriptError(
                f"refusing to redact {name!r}: a value under four characters "
                "would rewrite ordinary console text"
            )
        self._secrets.append((name, value))

    def apply(self, text: str) -> str:
        for name, value in self._secrets:
            if value in text:
                text = text.replace(value, REDACTION_PLACEHOLDER.format(name=name))
        return text

    def __bool__(self) -> bool:
        return bool(self._secrets)

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self._secrets]


class Transcript:
    def __init__(
        self,
        target: TargetKey,
        *,
        operation: str,
        session_id: str,
        purpose: str = "",
        redactor: Redactor | None = None,
        payload_limit: int = DEFAULT_PAYLOAD_LIMIT,
        event_limit: int = DEFAULT_EVENT_LIMIT,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], str] = now_iso,
    ) -> None:
        if payload_limit < 64:
            raise TranscriptError("payload_limit must leave room for a usable head")
        self.target = target
        self.operation = operation
        self.session_id = session_id
        self.purpose = purpose
        self.redactor = redactor or Redactor()
        self.payload_limit = payload_limit
        self.event_limit = event_limit
        self._clock = clock
        self._wall_clock = wall_clock
        self._origin = clock()
        self._events: list[dict[str, Any]] = []
        self._dropped_events = 0
        self._append(
            {
                "kind": "session_open",
                "schema": SCHEMA,
                "host": target.host,
                "port": target.port,
                "operation": operation,
                "session_id": session_id,
                "purpose": purpose,
                "redacted_names": self.redactor.names,
                "payload_limit": payload_limit,
                "event_limit": event_limit,
            }
        )

    def _payload(self, text: str) -> tuple[str, dict[str, int] | None]:
        text = self.redactor.apply(text)
        raw = text.encode("utf-8", "replace")
        if len(raw) <= self.payload_limit:
            return text, None
        kept = raw[: self.payload_limit].decode("utf-8", "replace")
        return kept, {"kept_bytes": len(kept.encode("utf-8")), "dropped_bytes": len(raw) - self.payload_limit}

    def _append(self, event: dict[str, Any]) -> dict[str, Any] | None:
        if len(self._events) >= self.event_limit:
            self._dropped_events += 1
            return None
        event = {
            "seq": len(self._events),
            "elapsed_ms": int(round((self._clock() - self._origin) * 1000)),
            "wall": self._wall_clock(),
            **event,
        }
        self._events.append(event)
        return event

    def record_command(
        self,
        *,
        command: str,
        response: str,
        status: str,
        duration_ms: int,
        generation: int = 0,
    ) -> None:
        command_text, command_trunc = self._payload(command)
        response_text, response_trunc = self._payload(response)
        event: dict[str, Any] = {
            "kind": "command",
            "command": command_text,
            "response": response_text,
            "status": status,
            "duration_ms": duration_ms,
            "generation": generation,
        }
        if command_trunc:
            event["command_truncated"] = command_trunc
        if response_trunc:
            event["response_truncated"] = response_trunc
        self._append(event)

    def record_event(self, text: str, *, channel: str = "console", generation: int = 0) -> None:
        payload, truncated = self._payload(text)
        event: dict[str, Any] = {
            "kind": "event",
            "channel": channel,
            "text": payload,
            "generation": generation,
        }
        if truncated:
            event["text_truncated"] = truncated
        self._append(event)

    def record_verb(self, result: "VerbResult") -> None:
        command_text, _ = self._payload(result.command)
        reread_text, _ = self._payload(result.reread_command)
        command_out, command_trunc = self._payload(result.command_output)
        reread_out, reread_trunc = self._payload(result.reread_output)
        event: dict[str, Any] = {
            "kind": "verb",
            "verb": result.verb,
            "command": command_text,
            "reread_command": reread_text,
            "command_output": command_out,
            "reread_output": reread_out,
            "confirmed": result.confirmed,
        }
        if command_trunc:
            event["command_output_truncated"] = command_trunc
        if reread_trunc:
            event["reread_output_truncated"] = reread_trunc
        self._append(event)

    def record_reconnect(self, *, generation: int, reason: str) -> None:
        self._append({"kind": "reconnect", "generation": generation, "reason": reason})

    def record_note(self, note: str, **fields: Any) -> None:
        self._append({"kind": "note", "note": self.redactor.apply(note), **fields})

    def record_close(self, *, lease_released: bool, reason: str = "") -> None:
        if self._dropped_events:
            # Emit the truncation record even after the ordinary event budget is exhausted.
            self._events.append(
                {
                    "seq": len(self._events),
                    "elapsed_ms": int(round((self._clock() - self._origin) * 1000)),
                    "wall": self._wall_clock(),
                    "kind": "truncation",
                    "dropped_events": self._dropped_events,
                    "event_limit": self.event_limit,
                }
            )
        self._events.append(
            {
                "seq": len(self._events),
                "elapsed_ms": int(round((self._clock() - self._origin) * 1000)),
                "wall": self._wall_clock(),
                "kind": "session_close",
                "lease_released": lease_released,
                "reason": reason,
            }
        )

    @property
    def events(self) -> list[dict[str, Any]]:
        return list(self._events)

    def canonical_bytes(self) -> bytes:
        lines = (json.dumps(e, sort_keys=True, ensure_ascii=False) for e in self._events)
        return ("\n".join(lines) + "\n").encode("utf-8")

    def content_sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def write(self, path: str | Path) -> Path:
        from simplwin_fsio.evidence import write_evidence

        return write_evidence(path, self.canonical_bytes())


@dataclass(frozen=True)
class VerbResult:
    verb: str
    command: str
    reread_command: str
    command_output: str
    reread_output: str
    confirmed: bool
    wall: str


@dataclass(frozen=True)
class Expectation:
    command: str
    contains: str | None = None
    status: str = "ok"


@dataclass(frozen=True)
class Replay:
    path: Path
    content_sha256: str
    header: dict[str, Any]
    records: tuple[dict[str, Any], ...]

    @property
    def target(self) -> TargetKey:
        return TargetKey(self.header["host"], int(self.header["port"]))

    @property
    def operation(self) -> str:
        return str(self.header.get("operation", ""))

    def of_kind(self, kind: str) -> list[dict[str, Any]]:
        return [r for r in self.records if r.get("kind") == kind]

    def commands(self) -> list[dict[str, Any]]:
        return self.of_kind("command")

    def events(self) -> list[dict[str, Any]]:
        return self.of_kind("event")

    def verbs(self) -> list[dict[str, Any]]:
        return self.of_kind("verb")

    def verify_expected(self, expectations: Iterable[Expectation]) -> list[str]:
        failures: list[str] = []
        commands = self.commands()
        cursor = 0
        for expected in expectations:
            match = None
            for index in range(cursor, len(commands)):
                if commands[index].get("command") == expected.command:
                    match = commands[index]
                    cursor = index + 1
                    break
            if match is None:
                failures.append(f"command {expected.command!r} not found in order")
                continue
            if match.get("status") != expected.status:
                failures.append(
                    f"command {expected.command!r} status "
                    f"{match.get('status')!r} != expected {expected.status!r}"
                )
            if expected.contains is not None and expected.contains not in str(
                match.get("response", "")
            ):
                failures.append(
                    f"command {expected.command!r} response does not contain "
                    f"{expected.contains!r}"
                )
        return failures


def replay(path: str | Path) -> Replay:
    source = Path(path)
    digest_path = source.with_name(source.name + ".sha256")
    if not digest_path.is_file():
        raise TranscriptError(f"no content-bound digest sidecar for {source}")
    raw = source.read_bytes()
    recomputed = hashlib.sha256(raw).hexdigest()
    recorded = digest_path.read_text(encoding="utf-8").strip()
    if recomputed != recorded:
        raise TranscriptError(
            f"transcript {source} digest mismatch: recorded={recorded} recomputed={recomputed}"
        )
    try:
        events = [
            json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()
        ]
    except json.JSONDecodeError as exc:
        raise TranscriptError(f"transcript {source} is not valid JSON Lines: {exc}") from exc
    if not events:
        raise TranscriptError(f"transcript {source} is empty")
    header = events[0]
    if header.get("kind") != "session_open":
        raise TranscriptError(f"transcript {source} does not open with a session_open header")
    if header.get("schema") != SCHEMA:
        raise TranscriptError(
            f"transcript {source} declares schema {header.get('schema')!r}, expected {SCHEMA!r}"
        )
    for missing in ("host", "port", "operation", "session_id"):
        if missing not in header:
            raise TranscriptError(f"transcript {source} header lacks {missing!r} binding")
    _verify_order(source, events)
    return Replay(
        path=source,
        content_sha256=recomputed,
        header=header,
        records=tuple(events[1:]),
    )


def _verify_order(source: Path, events: Sequence[dict[str, Any]]) -> None:
    previous_elapsed = -1
    for index, event in enumerate(events):
        if event.get("seq") != index:
            raise TranscriptError(
                f"transcript {source} event {index} carries seq {event.get('seq')!r}; "
                "the sequence is not dense and ordered"
            )
        elapsed = event.get("elapsed_ms")
        if not isinstance(elapsed, int):
            raise TranscriptError(f"transcript {source} event {index} lacks an integer elapsed_ms")
        if elapsed < previous_elapsed:
            raise TranscriptError(
                f"transcript {source} event {index} goes backwards in time "
                f"({elapsed} < {previous_elapsed})"
            )
        previous_elapsed = elapsed
        if not isinstance(event.get("wall"), str):
            raise TranscriptError(f"transcript {source} event {index} lacks a wall timestamp")
