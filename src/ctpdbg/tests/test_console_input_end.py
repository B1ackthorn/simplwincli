from __future__ import annotations

import io
import queue
import threading
import time
from types import SimpleNamespace

import pytest

import ctpdbg


class _Console:
    prompt = "CP4N"

    def __init__(self) -> None:
        self.sent: list[str] = []
        self._pending: queue.Queue[str] = queue.Queue()
        self._replies: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._answer, daemon=True).start()

    def _answer(self) -> None:
        # One thread answers in the order asked, as the processor does.
        while True:
            command = self._pending.get()
            time.sleep(0.3)
            self._replies.put(f"reply to {command}")

    def send_line(self, command: str) -> None:
        self.sent.append(command)
        self._pending.put(command)

    def lines(self):
        while True:
            try:
                yield self._replies.get(timeout=0.1)
            except queue.Empty:
                continue


def test_replies_that_arrive_after_the_input_ends_are_still_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(ctpdbg, "CONSOLE_QUIET_S", 0.8)
    monkeypatch.setattr("sys.stdin", io.StringIO("ver\nhostname\n"))
    console = _Console()

    assert ctpdbg.cmd_console(console, SimpleNamespace()) == 0

    assert console.sent == ["ver", "hostname"]
    assert capsys.readouterr().out.splitlines() == ["reply to ver", "reply to hostname"]
