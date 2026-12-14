from __future__ import annotations

import pytest

from simplwin_session import lease, probe, route


class ReadOnlySocket:
    def __init__(self, data):
        self.data = iter(bytes([byte]) for byte in data)
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, timeout):
        assert timeout > 0

    def recv(self, size):
        assert size == 1
        return next(self.data, b"")


@pytest.mark.parametrize("data,banner,reason", [
    (b"SSH-2.0-CrestronSSH\r\n", "SSH-2.0-CrestronSSH", None),
    (b"Notice\r\nSSH-1.99-Test\r\n", "SSH-1.99-Test", None),
    (b"SSH-2.0-\r\n", None, "invalid_ssh_banner"),
    (b"SSH-2.0-X\x00\r\n", None, "invalid_ssh_banner"),
    (b"SSH-2.0-" + b"x" * 250 + b"\r\n", None, "invalid_ssh_banner"),
    (b"HTTP/1.0 200 OK\r\n", None, "closed_before_banner"),
    (b"SSH-2.0-partial", None, "closed_before_banner"),
    (b"x" * 5000, None, "banner_byte_limit"),
])
def test_probe_never_sends_and_always_closes(monkeypatch, tmp_path, data, banner, reason):
    connection = ReadOnlySocket(data)
    calls = []

    def connect(*args, **kwargs):
        calls.append((args, kwargs))
        return connection

    monkeypatch.setattr(route.socket, "create_connection", connect)
    result = probe.probe_banner("example.test", lease_dir=tmp_path)
    assert len(calls) == 1
    assert result["banner"] == banner
    assert result.get("reason") == reason
    assert result["ssh_banner_received"] == (banner is not None)
    assert result["authentication_attempts"] == result["bytes_sent"] == 0
    assert result["authenticated"] is False
    assert connection.closed
    assert lease.peek_holder(lease.TargetKey("example.test", 22), tmp_path) is None


@pytest.mark.parametrize("error,reason", [(OSError, "transport_error"), (TimeoutError, "timeout")])
def test_probe_failure_does_not_retry(monkeypatch, tmp_path, error, reason):
    calls = []

    def connect(*args, **kwargs):
        calls.append(1)
        raise error("private diagnostic")

    monkeypatch.setattr(route.socket, "create_connection", connect)
    result = probe.probe_banner("example.test", lease_dir=tmp_path)
    assert calls == [1]
    assert result["reason"] == reason
    assert "private diagnostic" not in str(result)


def test_probe_refuses_a_live_owner_before_connect(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        pytest.fail("network must not be touched")

    monkeypatch.setattr(route.socket, "create_connection", forbidden)
    with lease.acquire_lease(lease.TargetKey("example.test", 22), lease_dir=tmp_path):
        with pytest.raises(lease.TwoOwnerRefusal):
            probe.probe_banner("example.test", lease_dir=tmp_path)


@pytest.mark.parametrize("timeout", [0, -1, 61, float("nan"), float("inf")])
def test_probe_refuses_unbounded_timeout(tmp_path, timeout):
    with pytest.raises(ValueError):
        probe.probe_banner("example.test", timeout=timeout, lease_dir=tmp_path)


def test_probe_deadline_bounds_trickled_preamble(monkeypatch, tmp_path):
    connection = ReadOnlySocket(b"Notice\r\n" * 100)
    opened = []
    monkeypatch.setattr(route.socket, "create_connection", lambda *a, **kw: opened.append(1) or connection)
    # The clock starts with the connection: taking the lease may read it too.
    ticks = iter([1, 2])
    monkeypatch.setattr(probe.time, "monotonic", lambda: next(ticks, 6) if opened else 0)
    result = probe.probe_banner("example.test", timeout=5, lease_dir=tmp_path)
    assert result["reason"] == "timeout"
    assert connection.closed
