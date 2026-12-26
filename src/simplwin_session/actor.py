"""A Crestron processor exposes one Text Console. Competing readers consume one another's replies."""

from __future__ import annotations

import os
import queue
import re
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from .lease import (
    Lease,
    TargetKey,
    TwoOwnerRefusal,
    acquire_lease,
    lease_path,
    now_iso,
    peek_holder,
)
from .transcript import Redactor, Transcript, TranscriptError, VerbResult
from .transports import RECV_BUF, Transport
from .connection import (
    SessionActorError,
    SessionAuthenticationRefused,
    SessionConnectionFailed,
    SessionReconnectBlocked,
    bounded_factory,
)

__all__ = [
    "CommandResult",
    "SessionActor",
    "SessionActorError",
    "SessionAuthenticationRefused",
    "SessionConnectionFailed",
    "SessionReconnectBlocked",
    "SessionClosed",
    "SessionDesynchronized",
    "SessionDisconnected",
    "SessionEvent",
    "TargetKey",
    "TwoOwnerRefusal",
    "active_owner",
    "lease_path",
    "open_owned_transport",
    "open_session",
    "owned_transport",
    "peek_holder",
    "run_verb",
]

ANSI_RE = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
PROMPT_TAIL_RE = re.compile(rb"(?:^|[\r\n])([A-Za-z][\w\-]{1,29})>\s*\Z")
PROMPT_LINE_RE = re.compile(rb"^\s*([A-Za-z][\w\-]{1,29})>\s*$")

HANDSHAKE_DEADLINE = 6.0
DEFAULT_COMMAND_TIMEOUT = 8.0
CANCEL_POLL_SECONDS = 0.05
READER_JOIN_TIMEOUT = 5.0
CR = b"\r"

#: Replies lack a start marker, so wait briefly for quiet before sending.
SETTLE_TIMEOUT = 0.5


class SessionClosed(SessionActorError):
    """The session has been closed and cannot be used again."""


class SessionDisconnected(SessionActorError):
    """The transport dropped. `reconnect()` is the recovery."""


class SessionDesynchronized(SessionActorError):
    """A timed-out or cancelled command can still reply, leaving subsequent output unattributable."""


@dataclass(frozen=True)
class SessionEvent:
    channel: str
    text: str
    generation: int
    wall: str
    elapsed_ms: int


@dataclass(frozen=True)
class CommandResult:
    command: str
    response: str
    status: str
    duration_ms: int
    generation: int
    #: A CP4N SSH console need not echo the command.
    echo_seen: bool = False

    @property
    def ok(self) -> bool:
        return self.status == "ok"


@dataclass
class _Pending:
    command: str
    lines: list[str] = field(default_factory=list)
    done: threading.Event = field(default_factory=threading.Event)
    echo_seen: bool = False
    abandoned: bool = False
    status: str = "ok"
    event_shaped_reply: bool = False
    expects_leading_prompt: bool = False
    lead_consumed: bool = False

    def text(self) -> str:
        return "\n".join(self.lines)


class _Owner:
    def __init__(self, target: TargetKey, lease: Lease, *, operation: str, purpose: str):
        self.target = target
        self.operation = operation
        self.purpose = purpose
        self.session_id = uuid.uuid4().hex
        self.opened_wall = now_iso()
        self._lease: Lease | None = lease
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def holder_record(self) -> dict[str, Any]:
        return {
            "pid": os.getpid(),
            "purpose": self.purpose,
            "operation": self.operation,
            "session_id": self.session_id,
            "acquired_wall": self.opened_wall,
        }

    def _release_lease(self) -> bool:
        if self._lease is None:
            return False
        self._lease.release()
        self._lease = None
        return True


_REGISTRY_LOCK = threading.RLock()
_OWNERS: dict[TargetKey, _Owner] = {}


def active_owner(target: TargetKey) -> _Owner | None:
    with _REGISTRY_LOCK:
        owner = _OWNERS.get(target)
        if owner is not None and owner.closed:
            return None
        return owner


def _deregister(owner: _Owner) -> None:
    with _REGISTRY_LOCK:
        if _OWNERS.get(owner.target) is owner:
            del _OWNERS[owner.target]


def _claim(
    target: TargetKey,
    *,
    operation: str,
    purpose: str,
    lease_dir: str | Path | None,
    build: Callable[[Lease], Any],
) -> Any:
    with _REGISTRY_LOCK:
        existing = _OWNERS.get(target)
        if existing is not None and not existing.closed:
            raise TwoOwnerRefusal(target, existing.holder_record(), scope="process")
        lease = acquire_lease(target, lease_dir=lease_dir, purpose=purpose or operation)
        try:
            owner = build(lease)
        except BaseException:
            lease.release()
            raise
        _OWNERS[target] = owner
        return owner


class SessionActor(_Owner):
    def __init__(
        self,
        target: TargetKey,
        transport_factory: Callable[[], Transport],
        *,
        lease: Lease,
        operation: str,
        purpose: str = "",
        transcript: Transcript | None = None,
        event_predicate: Callable[[str], bool] | None = None,
        handshake_deadline: float = HANDSHAKE_DEADLINE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(target, lease, operation=operation, purpose=purpose)
        self._factory = bounded_factory(transport_factory, clock=clock)
        self._transcript = transcript
        self._event_predicate = event_predicate or (lambda line: False)
        self._handshake_deadline = handshake_deadline
        self._clock = clock
        self._origin = clock()

        self.prompt: str | None = None
        self._generation = 0

        self._op_lock = threading.RLock()
        self._state_lock = threading.RLock()
        self._transport: Transport | None = None
        self._reader: threading.Thread | None = None
        self._stop = threading.Event()
        self._pending: _Pending | None = None
        self._line_buf = bytearray()
        self._events: "queue.Queue[SessionEvent]" = queue.Queue()
        self._idle = threading.Event()
        self._disconnected = False
        self._desync_reason: str | None = None
        self._transport_opens = 0
        self._transport_closes = 0
        self._sftp_channels = 0

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def transcript(self) -> Transcript | None:
        return self._transcript

    @property
    def clock_origin(self) -> float:
        return self._origin

    @property
    def desynchronized(self) -> str | None:
        return self._desync_reason

    @property
    def disconnected(self) -> bool:
        with self._state_lock:
            return self._disconnected or self._transport is None

    @property
    def transport_open_count(self) -> int:
        return self._transport_opens

    @property
    def transport_attempt_count(self) -> int:
        return self._factory.attempt_count

    @property
    def transport_failure_count(self) -> int:
        return self._factory.failure_count

    @property
    def transport_close_count(self) -> int:
        return self._transport_closes

    @property
    def sftp_channel_count(self) -> int:
        return self._sftp_channels

    def open_sftp(self) -> Any:
        with self._op_lock:
            transport = self._require_usable()
            opener = getattr(transport, "open_sftp", None)
            if opener is None:
                raise SessionActorError(
                    f"the transport for {self.target} carries no file subchannel; "
                    "SFTP is available on the SSH transport only"
                )
            channel = opener()
            self._sftp_channels += 1
            return channel

    def target_identity_sha256(self, timeout: float) -> str:
        with self._op_lock:
            reader = getattr(self._require_usable(), "target_identity_sha256", None)
            if reader is None:
                raise SessionActorError("the transport cannot verify the target policy identity")
            return reader(timeout)

    def remote_host_key(self) -> tuple[str, bytes] | None:
        with self._state_lock:
            transport = self._transport
        reader = getattr(transport, "remote_host_key", None)
        return reader() if reader is not None else None

    def open(self) -> "SessionActor":
        with self._op_lock:
            if self._closed:
                raise SessionClosed(f"session for {self.target} is closed")
            if self._transport is not None:
                raise SessionActorError(f"session for {self.target} is already open")
            self._start_transport()
        return self

    def _start_transport(self) -> None:
        try:
            transport = self._factory()
        except BaseException as exc:
            if self._transcript is not None:
                self._transcript.record_note(
                    "connection refused",
                    connection_attempts=self.transport_attempt_count,
                    connection_failures=self.transport_failure_count,
                    reason_code=getattr(exc, "code", "SESSION-CONNECTION-FAILED"),
                )
            raise
        self._transport_opens += 1
        with self._state_lock:
            self._transport = transport
            self._line_buf.clear()
            self._pending = None
            self._disconnected = False
            self._desync_reason = None
        try:
            self._handshake(transport)
        except Exception:
            self._factory.record_failure()
            self._transport_closes += 1
            transport.close()
            with self._state_lock:
                self._transport = None
            raise
        self._stop.clear()
        reader = threading.Thread(
            target=self._read_loop,
            args=(transport, self._generation),
            name=f"simplwin-session-{self.target.slug()}-g{self._generation}",
            daemon=True,
        )
        with self._state_lock:
            self._reader = reader
        reader.start()

    def _handshake(self, transport: Transport) -> None:
        """Wait without sending a CR, which would leave a phantom prompt for the first command."""

        deadline = self._clock() + self._handshake_deadline
        buf = bytearray()
        while self._clock() < deadline:
            try:
                chunk = transport.recv(RECV_BUF)
            except (TimeoutError, OSError) as exc:
                if isinstance(exc, TimeoutError):
                    continue
                raise SessionActorError(f"transport failed during handshake: {exc}") from exc
            if not chunk:
                raise SessionActorError("device closed the connection during handshake")
            buf.extend(ANSI_RE.sub(b"", chunk))
            match = PROMPT_TAIL_RE.search(buf)
            if match:
                self.prompt = match.group(1).decode("ascii", "replace")
                return
        raise SessionActorError(
            f"no prompt from {self.target} within {self._handshake_deadline}s; "
            f"tail={bytes(buf[-200:])!r}"
        )

    def close(self, *, reason: str = "") -> None:
        with self._op_lock:
            if self._closed:
                return
            self._closed = True
            self._teardown_transport()
            released = self._release_lease()
            _deregister(self)
            if self._transcript is not None:
                self._transcript.record_close(lease_released=released, reason=reason)

    def _teardown_transport(self) -> None:
        self._stop.set()
        with self._state_lock:
            transport, reader = self._transport, self._reader
            self._transport = None
            self._reader = None
        if transport is not None:
            self._transport_closes += 1
            transport.close()
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=READER_JOIN_TIMEOUT)
            if reader.is_alive():  # pragma: no cover - would need a wedged socket
                raise SessionActorError(
                    f"reader thread for {self.target} did not exit within "
                    f"{READER_JOIN_TIMEOUT}s; refusing to open a second connection"
                )
        with self._state_lock:
            pending = self._pending
            self._pending = None
        if pending is not None and not pending.done.is_set():
            pending.status = "disconnected"
            pending.done.set()

    def __enter__(self) -> "SessionActor":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close(reason="context-exit")

    def reconnect(self, *, reason: str = "recovery") -> None:
        with self._op_lock:
            if self._closed:
                raise SessionClosed(f"session for {self.target} is closed")
            self._factory.check_available()
            self._teardown_transport()
            self._generation += 1
            self._start_transport()
            if self._transcript is not None:
                self._transcript.record_reconnect(generation=self._generation, reason=reason)

    def _read_loop(self, transport: Transport, generation: int) -> None:
        while not self._stop.is_set():
            try:
                chunk = transport.recv(RECV_BUF)
            except TimeoutError:
                self._flush_prompt_tail(generation)
                self._idle.set()
                continue
            except OSError:
                break
            except Exception:  # noqa: BLE001 - a dead transport is not a crash
                break
            if not chunk:
                break
            self._idle.clear()
            self._consume(ANSI_RE.sub(b"", chunk), generation)
        if not self._stop.is_set():
            self._on_disconnect(generation)

    def _consume(self, chunk: bytes, generation: int) -> None:
        buf = self._line_buf
        buf.extend(chunk)
        while True:
            nl_n = buf.find(b"\n")
            nl_r = buf.find(b"\r")
            candidates = [i for i in (nl_n, nl_r) if i != -1]
            if not candidates:
                break
            index = min(candidates)
            line = bytes(buf[:index])
            consume = index + 1
            if (
                consume < len(buf)
                and buf[index : index + 1] != buf[consume : consume + 1]
                and buf[consume : consume + 1] in (b"\r", b"\n")
            ):
                consume += 1
            del buf[:consume]
            if line:
                self._route(line.decode("utf-8", "replace").rstrip(), generation)
        self._flush_prompt_tail(generation)

    def _flush_prompt_tail(self, generation: int) -> None:
        """Crestron prompts lack a trailing newline."""

        buf = self._line_buf
        if not buf:
            return
        tail = bytes(buf)
        match = PROMPT_LINE_RE.match(tail)
        if match is None:
            return
        if self.prompt is not None and match.group(1).decode("ascii", "replace") != self.prompt:
            return
        buf.clear()
        self._route(tail.decode("utf-8", "replace").rstrip(), generation)

    def _is_pending_echo(self, remainder: str) -> bool:
        with self._state_lock:
            pending = self._pending
            return (
                pending is not None
                and not pending.echo_seen
                and remainder.strip() == pending.command.strip()
            )

    def _route(self, line: str, generation: int) -> None:
        prompt_token = f"{self.prompt}>" if self.prompt else None
        if (
            prompt_token
            and line.startswith(prompt_token)
            and line.strip() != prompt_token
            and not self._is_pending_echo(line[len(prompt_token) :])
        ):
            self._route(prompt_token, generation)
            remainder = line[len(prompt_token) :].strip()
            if remainder:
                self._route(remainder, generation)
            return
        with self._state_lock:
            pending = self._pending

            body, terminates = line, False
            if prompt_token:
                if line.strip() == prompt_token:
                    body, terminates = "", True
                elif line.startswith(prompt_token):
                    # In a prompt-prefixed command echo, the prompt belongs to the previous exchange.
                    body, terminates = line[len(prompt_token) :], False
                elif line.endswith(prompt_token):
                    body, terminates = line[: -len(prompt_token)].rstrip(), True

            if pending is not None:
                if not pending.echo_seen and body.strip() == pending.command.strip():
                    pending.echo_seen = True
                    return
                # A synchronous signal read can match the asynchronous event grammar.
                if (
                    not pending.event_shaped_reply
                    and body.strip()
                    and self._event_predicate(body)
                ):
                    self._emit_event_locked(body, "signal", generation)
                    if terminates:
                        self._complete_pending(pending)
                    return
                # On CP4N, subscribed dbgsignal reads have prompts on both sides. Setsignal ends at its only prompt.
                if (
                    terminates
                    and pending.expects_leading_prompt
                    and not pending.lead_consumed
                ):
                    pending.lead_consumed = True
                    if body.strip():
                        pending.lines.append(body)
                    return
                if body.strip():
                    pending.lines.append(body)
                if terminates:
                    self._complete_pending(pending)
                return

        if terminates and not body.strip():
            return
        if not line.strip():
            return
        channel = "signal" if self._event_predicate(body or line) else "console"
        self._emit_event(body if body.strip() else line, channel, generation)

    def _complete_pending(self, pending: _Pending) -> None:
        """Called with `_state_lock` held."""

        self._pending = None
        if pending.abandoned:
            self._desync_reason = None
            text = pending.text()
            if text.strip():
                self._emit_event_locked(
                    f"[late reply to {pending.command!r}] {text}",
                    "late_response",
                    self._generation,
                )
            return
        pending.done.set()

    def _emit_event(self, text: str, channel: str, generation: int) -> None:
        with self._state_lock:
            self._emit_event_locked(text, channel, generation)

    def _emit_event_locked(self, text: str, channel: str, generation: int) -> None:
        event = SessionEvent(
            channel=channel,
            text=text,
            generation=generation,
            wall=now_iso(),
            elapsed_ms=int(round((self._clock() - self._origin) * 1000)),
        )
        self._events.put(event)
        if self._transcript is not None:
            self._transcript.record_event(text, channel=channel, generation=generation)

    def _on_disconnect(self, generation: int) -> None:
        with self._state_lock:
            self._disconnected = True
            pending = self._pending
            self._pending = None
        self._emit_event("transport closed by peer", "disconnect", generation)
        if pending is not None and not pending.done.is_set():
            pending.status = "disconnected"
            pending.done.set()

    def next_event(self, timeout: float | None = None) -> SessionEvent | None:
        try:
            return self._events.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain_events(self) -> list[SessionEvent]:
        out: list[SessionEvent] = []
        while True:
            try:
                out.append(self._events.get_nowait())
            except queue.Empty:
                return out

    def iter_events(
        self, *, timeout: float | None = None, cancel: threading.Event | None = None
    ) -> Iterator[SessionEvent]:
        while True:
            if cancel is not None and cancel.is_set():
                return
            if self._closed and self._events.empty():
                return
            event = self.next_event(timeout=CANCEL_POLL_SECONDS if cancel else timeout)
            if event is None:
                if cancel is not None:
                    continue
                return
            yield event

    def send_line(self, command: str) -> None:
        if not isinstance(command, str) or not command.isprintable():
            raise ValueError("console command must be one printable line")
        # A leading CR queues a stray prompt-only reply.
        payload = command.encode("utf-8", "replace") + CR
        with self._op_lock:
            transport = self._require_usable()
            try:
                transport.send(payload)
            except Exception as exc:
                # A failed send may have queued an echo that the next command would mistake for its reply.
                with self._state_lock:
                    self._disconnected = True
                raise SessionDisconnected(
                    f"transport to {self.target} failed on write ({type(exc).__name__}); "
                    "call reconnect() to recover"
                ) from None

    def run_command(
        self,
        command: str,
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
        cancel: threading.Event | None = None,
        record: bool = True,
        event_shaped_reply: bool = False,
        leading_prompt: bool = False,
    ) -> CommandResult:
        with self._op_lock:
            self._require_usable()
            self._idle.wait(SETTLE_TIMEOUT)
            started = self._clock()
            pending = _Pending(
                command=command,
                event_shaped_reply=event_shaped_reply,
                expects_leading_prompt=leading_prompt,
            )
            with self._state_lock:
                if self._pending is not None:  # pragma: no cover - lock makes this unreachable
                    raise SessionActorError("a command is already outstanding")
                self._pending = pending
            try:
                self.send_line(command)
            except Exception:
                with self._state_lock:
                    self._pending = None
                raise

            deadline = started + timeout
            while True:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    break
                if pending.done.wait(min(remaining, CANCEL_POLL_SECONDS)):
                    break
                if cancel is not None and cancel.is_set():
                    break

            duration_ms = int(round((self._clock() - started) * 1000))
            if pending.done.is_set():
                status = pending.status
                response = pending.text()
            else:
                status = "cancelled" if (cancel is not None and cancel.is_set()) else "timeout"
                response = pending.text()
                with self._state_lock:
                    if self._pending is pending:
                        pending.abandoned = True
                        self._desync_reason = (
                            f"{status} waiting for the reply to {command!r}"
                        )
                    else:
                        status = "ok"
                        response = pending.text()

            result = CommandResult(
                command=command,
                response=response,
                status=status,
                duration_ms=duration_ms,
                generation=self._generation,
                echo_seen=pending.echo_seen,
            )
            if record and self._transcript is not None:
                self._transcript.record_command(
                    command=command,
                    response=response,
                    status=status,
                    duration_ms=duration_ms,
                    generation=self._generation,
                )
            return result

    def _require_usable(self) -> Transport:
        with self._state_lock:
            if self._closed:
                raise SessionClosed(f"session for {self.target} is closed")
            if self._disconnected:
                raise SessionDisconnected(
                    f"transport to {self.target} dropped; call reconnect() to recover"
                )
            if self._desync_reason is not None:
                raise SessionDesynchronized(
                    f"session for {self.target} is desynchronized ({self._desync_reason}); "
                    "the outstanding reply has not arrived, so the next output cannot be "
                    "attributed -- call reconnect() to recover"
                )
            if self._transport is None:
                raise SessionDisconnected(f"no transport open for {self.target}")
            return self._transport

    def run_verb(
        self,
        *,
        verb: str,
        command: str,
        reread_command: str,
        confirm: Callable[[str, str], bool],
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
        event_shaped_reread: bool = True,
    ) -> VerbResult:
        def send(text: str) -> str:
            return self.run_command(
                text,
                timeout=timeout,
                event_shaped_reply=(event_shaped_reread and text == reread_command),
            ).response

        return run_verb(
            send,
            verb=verb,
            command=command,
            reread_command=reread_command,
            confirm=confirm,
            transcript=self._transcript,
        )


def run_verb(
    send: Callable[[str], str],
    *,
    verb: str,
    command: str,
    reread_command: str,
    confirm: Callable[[str, str], bool],
    transcript: Transcript | None = None,
) -> VerbResult:
    if command.strip() == reread_command.strip():
        raise SessionActorError(
            f"verb {verb!r}: reread_command must independently differ from command"
        )
    command_output = send(command)
    reread_output = send(reread_command)
    result = VerbResult(
        verb=verb,
        command=command,
        reread_command=reread_command,
        command_output=command_output,
        reread_output=reread_output,
        confirmed=bool(confirm(command_output, reread_output)),
        wall=now_iso(),
    )
    if transcript is not None:
        transcript.record_verb(result)
    return result


def open_session(
    target: TargetKey,
    transport_factory: Callable[[], Transport],
    *,
    operation: str,
    purpose: str = "",
    lease_dir: str | Path | None = None,
    transcript: Transcript | None = None,
    event_predicate: Callable[[str], bool] | None = None,
    handshake_deadline: float = HANDSHAKE_DEADLINE,
) -> SessionActor:
    actor: SessionActor = _claim(
        target,
        operation=operation,
        purpose=purpose,
        lease_dir=lease_dir,
        build=lambda lease: SessionActor(
            target,
            transport_factory,
            lease=lease,
            operation=operation,
            purpose=purpose,
            transcript=transcript,
            event_predicate=event_predicate,
            handshake_deadline=handshake_deadline,
        ),
    )
    try:
        actor.open()
    except BaseException:
        actor._closed = True
        released = actor._release_lease()
        _deregister(actor)
        if transcript is not None:
            transcript.record_close(lease_released=released, reason="connection-failed")
        raise
    return actor


class OwnedTransport(_Owner):
    def __init__(self, target: TargetKey, lease: Lease, *, operation: str, purpose: str):
        super().__init__(target, lease, operation=operation, purpose=purpose)
        self.handle: Any = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.handle is not None:
            try:
                self.handle.close()
            except Exception:  # noqa: BLE001 - shutdown must not raise
                pass
        self._release_lease()
        _deregister(self)


def open_owned_transport(
    target: TargetKey,
    factory: Callable[[], Any],
    *,
    operation: str,
    purpose: str = "",
    lease_dir: str | Path | None = None,
) -> OwnedTransport:
    owner: OwnedTransport = _claim(
        target,
        operation=operation,
        purpose=purpose,
        lease_dir=lease_dir,
        build=lambda lease: OwnedTransport(
            target, lease, operation=operation, purpose=purpose
        ),
    )
    try:
        owner.handle = factory()
    except BaseException:
        owner._closed = True
        owner._release_lease()
        _deregister(owner)
        raise
    return owner


@contextmanager
def owned_transport(
    target: TargetKey,
    factory: Callable[[], Any],
    *,
    operation: str,
    purpose: str = "",
    lease_dir: str | Path | None = None,
) -> Iterator[OwnedTransport]:
    owner = open_owned_transport(
        target, factory, operation=operation, purpose=purpose, lease_dir=lease_dir
    )
    try:
        yield owner
    finally:
        owner.close()


def new_transcript(
    target: TargetKey,
    *,
    operation: str,
    purpose: str = "",
    redactor: Redactor | None = None,
) -> Transcript:
    return Transcript(
        target,
        operation=operation,
        session_id=uuid.uuid4().hex,
        purpose=purpose,
        redactor=redactor,
    )


__all__ += ["OwnedTransport", "Redactor", "Transcript", "TranscriptError", "new_transcript"]
