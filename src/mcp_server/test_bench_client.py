from __future__ import annotations

import mcp_server.simpl_mcp as server


def test_bench_client_pins_the_configured_known_hosts(monkeypatch, tmp_path) -> None:
    seen = {}

    class Recorder:
        def __init__(self, **kwargs) -> None:
            seen.update(kwargs)

        def connect(self, timeout: float) -> None:
            seen["timeout"] = timeout

    pinned = tmp_path / "known_hosts"
    monkeypatch.setattr(server.ctpdbg, "CtpClient", Recorder)
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", pinned)
    monkeypatch.setattr(server, "CRESTRON_PASS", "x")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["192.0.2.175"])
    server._bench_client("192.0.2.175")
    assert seen["known_hosts"] == pinned and seen["transport"] == "ssh"
