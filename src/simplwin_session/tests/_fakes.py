from __future__ import annotations

import threading
import time
from typing import Callable

RECV_IDLE_SECONDS = 0.001

SILENT = object()


class FakeDevice:
    def __init__(
        self,
        *,
        prompt: str = "MC4",
        responses: dict[str, object] | None = None,
        default_response: object | Callable[[str], object] | None = "",
        echo: bool = True,
        banner: bool = True,
    ) -> None:
        self.prompt = prompt
        self.responses = dict(responses or {})
        self.default_response = default_response
        self.echo = echo
        self.sent: list[str] = []
        self.closed = False
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._deferred: list[str] = []
        if banner:
            self._push(f"\r\n{prompt} Control Console\r\n{prompt}>")


    def _push(self, text: str) -> None:
        with self._lock:
            self._buf.extend(text.encode("utf-8"))

    def inject(self, line: str) -> None:
        self._push(f"{line}\r\n")

    def inject_raw(self, text: str) -> None:
        self._push(text)

    def wait_read(self, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if not self._buf:
                    return
            if time.monotonic() >= deadline:
                raise TimeoutError("the client did not read the pushed output")
            time.sleep(RECV_IDLE_SECONDS)

    def defer(self, command: str) -> None:
        self._deferred.append(command)

    def release_deferred(self) -> None:
        pending, self._deferred = self._deferred, []
        for command in pending:
            self._reply(command)

    def drop(self) -> None:
        self.closed = True


    def send(self, data: bytes) -> None:
        if self.closed:
            raise OSError("transport closed")
        command = data.decode("utf-8", "replace").strip("\r\n")
        self.sent.append(command)
        if self.echo:
            self._push(f"{self.prompt}>{command}\r\n")
        if command in self._deferred:
            return
        self._reply(command)

    def _reply(self, command: str) -> None:
        response = self.responses.get(command, None)
        if response is None:
            response = (
                self.default_response(command)
                if callable(self.default_response)
                else self.default_response
            )
        if response is SILENT:
            return
        text = str(response)
        if text:
            self._push(f"{text}\r\n")
        self._push(f"{self.prompt}>")

    def recv(self, size: int = 8192) -> bytes:
        if self.closed:
            return b""
        with self._lock:
            if self._buf:
                chunk = bytes(self._buf[:size])
                del self._buf[:size]
                return chunk
        time.sleep(RECV_IDLE_SECONDS)
        if self.closed:
            return b""
        raise TimeoutError("no data")

    def close(self) -> None:
        self.closed = True


class RecordingFactory:
    def __init__(self, build: Callable[[], FakeDevice] | None = None) -> None:
        self._build = build or (lambda: FakeDevice())
        self.devices: list[FakeDevice] = []
        self.timeline: list[str] = []
        self.calls = 0

    def __call__(self) -> FakeDevice:
        self.calls += 1
        device = _WitnessedDevice(self)
        self.devices.append(device)
        self.timeline.append(f"open:{len(self.devices) - 1}")
        return device

    @property
    def max_concurrent(self) -> int:
        live = 0
        peak = 0
        for entry in self.timeline:
            if entry.startswith("open"):
                live += 1
                peak = max(peak, live)
            else:
                live -= 1
        return peak

    @property
    def live(self) -> int:
        return sum(1 for device in self.devices if not device.closed)


class _WitnessedDevice(FakeDevice):
    def __init__(self, factory: RecordingFactory) -> None:
        base = factory._build()
        super().__init__(prompt=base.prompt, responses=base.responses, banner=False)
        self.default_response = base.default_response
        self._factory = factory
        self._index = len(factory.devices)
        self._recorded_close = False
        self._push(f"\r\n{self.prompt} Control Console\r\n{self.prompt}>")

    def close(self) -> None:
        # Recorded apart from `closed`: a peer-initiated drop sets `closed` without the actor releasing anything.
        if not self._recorded_close:
            self._recorded_close = True
            self._factory.timeline.append(f"close:{self._index}")
        super().close()
