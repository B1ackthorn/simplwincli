from __future__ import annotations

import socket
import threading

import pytest

from simplwin_session import probe, route
from simplwin_session.connection import SessionConnectionFailed


def test_route_table_parses_and_describes_without_secrets():
    routes = route.parse_routes(" 192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213 ,")
    chosen = routes["192.0.2.175"]
    assert chosen.describe() == {
        "kind": "node-socks5", "node": "SITE-NODE", "proxy": "127.0.0.1:7213",
    }
    assert route.route_for("203.0.113.1", {route.ROUTES_ENV_VAR: "192.0.2.175=socks5://N@h:1"}) == route.DIRECT


@pytest.mark.parametrize("text", [
    "192.0.2.175",
    "192.0.2.175=http://N@127.0.0.1:1",
    "192.0.2.175=socks5://N@127.0.0.1:70000",
    "192.0.2.175=socks5://N@127.0.0.1:1,192.0.2.175=socks5://M@127.0.0.1:1",
    "bad host=socks5://N@127.0.0.1:1",
])
def test_malformed_route_tables_refuse(text):
    with pytest.raises(route.RouteError):
        route.parse_routes(text)


def test_a_routed_host_is_never_dialled_directly(monkeypatch):
    dialled = []

    def connect(address, timeout=None):
        dialled.append(address)
        raise ConnectionRefusedError()

    monkeypatch.setattr(route.socket, "create_connection", connect)
    chosen = route.parse_routes("192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213")["192.0.2.175"]
    with pytest.raises(SessionConnectionFailed):
        route.open_route_socket("192.0.2.175", 22, timeout=1, route=chosen)
    assert dialled == [("127.0.0.1", 7213)]


def _socks_server(reply_code: int, payload: bytes):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    seen = {}

    def serve():
        conn, _ = server.accept()
        with conn:
            seen["greeting"] = conn.recv(3)
            conn.sendall(b"\x05\x02")
            head = conn.recv(2)
            user = conn.recv(head[1])
            plen = conn.recv(1)[0]
            seen["user"], seen["password"] = user, conn.recv(plen)
            conn.sendall(b"\x01\x00")
            req = conn.recv(5)
            name = conn.recv(req[4])
            seen["target"] = (name, int.from_bytes(conn.recv(2), "big"))
            conn.sendall(bytes([5, reply_code, 0, 1]) + b"\x00" * 6)
            if reply_code == 0:
                conn.sendall(payload)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, thread, seen


def test_socks5_selects_the_node_by_username_and_reaches_the_banner(monkeypatch):
    server, thread, seen = _socks_server(0, b"SSH-2.0-CrestronSSH\r\n")
    port = server.getsockname()[1]
    monkeypatch.setenv(route.ROUTES_ENV_VAR, f"192.0.2.175=socks5://SITE-NODE@127.0.0.1:{port}")
    report = probe.read_banner("192.0.2.175", 22, timeout=5)
    thread.join(5)
    server.close()
    assert report["banner"] == "SSH-2.0-CrestronSSH"
    assert report["route"]["node"] == "SITE-NODE"
    assert report["authentication_attempts"] == report["bytes_sent"] == 0
    assert seen["greeting"] == b"\x05\x01\x02"
    assert seen["user"] == b"SITE-NODE"
    assert seen["target"] == (b"192.0.2.175", 22)


def test_socks5_refusal_is_a_transport_failure(monkeypatch):
    server, thread, _ = _socks_server(4, b"")
    port = server.getsockname()[1]
    monkeypatch.setenv(route.ROUTES_ENV_VAR, f"192.0.2.175=socks5://SITE-NODE@127.0.0.1:{port}")
    report = probe.read_banner("192.0.2.175", 22, timeout=5)
    thread.join(5)
    server.close()
    assert report["ssh_banner_received"] is False
    assert report["reason"] == "transport_error"
    assert "host_unreachable" in report["detail"]


def test_named_alias_connects_to_its_explicit_site_destination(monkeypatch):
    server, thread, seen = _socks_server(0, b"SSH-2.0-CrestronSSH\r\n")
    port = server.getsockname()[1]
    monkeypatch.setenv(route.ROUTES_ENV_VAR, f"site=socks5://NODE@127.0.0.1:{port}/127.0.0.1")
    report = probe.read_banner("site", 22, timeout=5)
    thread.join(5)
    server.close()
    assert report["ssh_banner_received"] is True
    assert seen["target"] == (b"127.0.0.1", 22)
    assert seen["user"] == b"NODE"
