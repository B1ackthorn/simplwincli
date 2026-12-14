from __future__ import annotations

import re
import threading
from typing import Any, Callable, Iterable, Mapping, Sequence

from simplwin_session.tests._fakes import FakeDevice

_SYNC_RE = re.compile(r"^dbgsignal:(\d+)\s+(\S+)\s+sync$", re.IGNORECASE)
_SUBSCRIBE_RE = re.compile(r"^dbgsignal:(\d+)\s+(\S+)\s+on$", re.IGNORECASE)
_RESET_RE = re.compile(r"^dbgsignal:(\d+)\s+reset$", re.IGNORECASE)
_SET_RE = re.compile(r"^setsignal:(\d+)\s+(\S+)\s+(.+)$", re.IGNORECASE)
_IDENTITY_RE = re.compile(r"^(progcomments:(\d+)|proginfo\s+-P:(\d+))$", re.IGNORECASE)
_SERIAL_RE = re.compile(r'^"((?:\\x[0-9A-Fa-f]{2})*)"$')

DEFAULT_IDENTITY = {
    "Program Boot Directory": "/simpl/app01",
    "Program File": "chain-or-not.smw",
    "Programmer": "Oracle Fixture",
    "Compiled On": "8/6/2026 12:00 AM",
    "Target Rack": "CP4N",
    "Friendly Name": "Main",
}


class Gate:
    def __init__(self, kind: str, inputs: Sequence[int], output: int) -> None:
        self.kind = kind
        self.inputs = tuple(inputs)
        self.output = output

    def evaluate(self, values: Mapping[int, Any]) -> Any:
        readings = [int(values.get(signum, 0) or 0) for signum in self.inputs]
        if self.kind == "or":
            return 1 if any(readings) else 0
        if self.kind == "and":
            return 1 if all(readings) else 0
        if self.kind == "not":
            return 0 if readings[0] else 1
        raise AssertionError(f"unknown gate {self.kind!r}")


class FakeProcessor(FakeDevice):
    def __init__(
        self,
        *,
        types: Mapping[int, str],
        values: Mapping[int, Any] | None = None,
        gates: Iterable[Gate] = (),
        slot: int = 1,
        prompt: str = "CP4N",
        identity: Mapping[str, str] | None = None,
        propagation_delay: float = 0.0,
        emit_unchanged: bool = False,
        transient_serial: Iterable[int] = (),
        on_command: Callable[[str], None] | None = None,
    ) -> None:
        # The real console echoes nothing; relying on an echo would pass here and hang on hardware.
        super().__init__(prompt=prompt, echo=False, banner=True)
        self.types = dict(types)
        self.values: dict[int, Any] = {
            signum: (values or {}).get(signum, "" if kind == "serial" else 0)
            for signum, kind in self.types.items()
        }
        self.gates = list(gates)
        self.slot = slot
        self.identity = dict(identity if identity is not None else DEFAULT_IDENTITY)
        self.subscribed: set[int] = set()
        self.propagation_delay = propagation_delay
        self.emit_unchanged = emit_unchanged
        #: Serial signals carried transiently: sync reads answer empty while subscribed events still carry the value.
        self.transient_serial = set(transient_serial)
        self.on_command = on_command
        self.commands: list[str] = []
        self.writes: list[tuple[int, Any]] = []
        self.refuse_writes = False
        #: After this many accepted writes the processor silently ignores the rest.
        self.max_accepted_writes: int | None = None
        #: Answer every synchronous read with this signum, the wrong-signal reply a reader must catch.
        self.misread_signum: int | None = None
        self._timers: list[threading.Timer] = []
        self._settle()


    def _settle(self) -> dict[int, Any]:
        changed: dict[int, Any] = {}
        for _pass in range(len(self.gates) + 1):
            stable = True
            for gate in self.gates:
                new = gate.evaluate(self.values)
                if self.values.get(gate.output) != new:
                    self.values[gate.output] = new
                    changed[gate.output] = new
                    stable = False
            if stable:
                break
        return changed

    def wire(self, signum: int, value: Any) -> str:
        return f"{signum:08X}:{self.slot}={_rendered(self.types[signum], value)}"

    def inject_signal(self, signum: int, value: Any, *, slot: int | None = None) -> None:
        """Emit one unsolicited event, whether or not anything subscribed."""

        rendered = _rendered(self.types.get(signum, "digital"), value)
        target = slot if slot is not None else self.slot
        self.inject_raw(self._burst([f"{signum:08X}:{target}={rendered}"]))

    def inject_noise(self, text: str = "[Console Data] link up") -> None:
        self.inject(text)


    def _debug_block(self, lines: Sequence[str]) -> str:
        body = "".join(f"{line}\r\n" for line in lines)
        return f"\x01\r\n{body}\x03\r\n"

    def _burst(self, lines: Sequence[str]) -> str:
        return "".join(f"\x01\r\n{line}\r\n\x03" for line in lines)

    def _leads_with_a_prompt(self, command: str) -> bool:
        if not self.subscribed:
            return False
        return command.split(":", 1)[0].casefold() in ("dbgsignal", "setsignal")

    def _reply(self, command: str) -> None:
        text = command.strip()
        self.commands.append(text)
        if self.on_command is not None:
            self.on_command(text)
        leading = self._leads_with_a_prompt(text)
        response, events = self._handle(text)
        if text.split(":", 1)[0].casefold() == "setsignal":
            # One prompt in front and no closing one: the burst is asynchronous and unterminated.
            self._push(
                f"\r\n\r\n\r\n{self.prompt}>" if leading else f"\r\n\r\n{self.prompt}>"
            )
            if events:
                self._push(self._burst(events))
            return
        out = f"\r\n\r\n\r\n{self.prompt}>" if leading else "\r\n"
        if events:
            out += self._debug_block(events)
        if response:
            out += f"{response}\r\n"
        if not (leading and events):
            # Only the glued form runs the leading prompt straight into the value block.
            out += "\r\n"
        self._push(out + f"{self.prompt}>")

    def _handle(self, command: str) -> tuple[str, list[str]]:
        match = _IDENTITY_RE.match(command)
        if match:
            return (
                "\n".join(f"{key}: {value}" for key, value in self.identity.items()),
                [],
            )

        match = _RESET_RE.match(command)
        if match:
            self.subscribed.clear()
            return "", []

        match = _SUBSCRIBE_RE.match(command)
        if match:
            signum = _signum(match.group(2))
            if signum is None:
                return "Invalid Command Syntax", []
            self.subscribed.add(signum)
            return "", []

        match = _SYNC_RE.match(command)
        if match:
            signum = _signum(match.group(2))
            if signum is None or signum not in self.types:
                return "Invalid Command Syntax", []
            # A value read is bracketed like an unsolicited event, so the caller must say which it asked for.
            if self.misread_signum is not None:
                answered = self.misread_signum
                return "", [self.wire(answered, self.values.get(answered, 0))]
            if signum in self.transient_serial:
                return "", [f"{signum:08X}:{self.slot}="]
            return "", [self.wire(signum, self.values[signum])]

        match = _SET_RE.match(command)
        if match:
            slot = int(match.group(1))
            signum = _signum(match.group(2))
            if signum is None or signum not in self.types:
                return "Invalid Command Syntax", []
            if self.refuse_writes or (
                self.max_accepted_writes is not None
                and len(self.writes) >= self.max_accepted_writes
            ):
                return "", []
            value = _decode(self.types[signum], match.group(3))
            self.writes.append((signum, value))
            previous = self.values.get(signum)
            self.values[signum] = value
            changed = self._settle()
            if previous != value or self.emit_unchanged:
                changed[signum] = value
            events = [
                self.wire(num, val)
                for num, val in changed.items()
                if num in self.subscribed and num == signum
            ]
            driven = {
                num: val
                for num, val in changed.items()
                if num in self.subscribed and num != signum
            }
            if self.propagation_delay > 0 and driven:
                timer = threading.Timer(
                    self.propagation_delay,
                    lambda pairs=tuple(driven.items()): self.inject_raw(
                        self._burst([self.wire(num, val) for num, val in pairs])
                    ),
                )
                timer.daemon = True
                self._timers.append(timer)
                timer.start()
            else:
                events.extend(self.wire(num, val) for num, val in driven.items())
            _ = slot
            return "", events

        return "", []

    def close(self) -> None:
        for timer in self._timers:
            timer.cancel()
        super().close()


class ProcessorFactory:
    """Hands out processors that share one slot's state across reconnects."""

    def __init__(self, **kwargs: Any) -> None:
        self._kwargs = kwargs
        self.devices: list[FakeProcessor] = []
        self.calls = 0

    def __call__(self) -> FakeProcessor:
        self.calls += 1
        kwargs = dict(self._kwargs)
        if self.devices:
            previous = self.devices[-1]
            kwargs["values"] = dict(previous.values)
        device = FakeProcessor(**kwargs)
        if self.devices:
            device.max_accepted_writes = self.devices[-1].max_accepted_writes
            device.refuse_writes = self.devices[-1].refuse_writes
            device.writes = self.devices[-1].writes
        self.devices.append(device)
        return device

    @property
    def latest(self) -> FakeProcessor:
        return self.devices[-1]

    @property
    def commands(self) -> list[str]:
        return [command for device in self.devices for command in device.commands]


def _rendered(kind: str, value: Any) -> str:
    if kind == "digital":
        return "1" if value else "0"
    if kind == "analog":
        return f"{int(value)}d"
    return "".join(f"[{ord(ch):02X}]" for ch in str(value))


def _signum(token: str) -> int | None:
    try:
        return int(token, 16) if token.lower().startswith("0x") else int(token, 10)
    except ValueError:
        return None


def _decode(kind: str, token: str) -> Any:
    token = token.strip()
    if kind == "serial":
        match = _SERIAL_RE.match(token)
        if match is None:
            return token
        body = match.group(1)
        return "".join(
            chr(int(body[index + 2 : index + 4], 16)) for index in range(0, len(body), 4)
        )
    try:
        return int(token, 10)
    except ValueError:
        return 0
