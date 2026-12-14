from __future__ import annotations

import json
import socket
import threading

import paramiko
import pytest

from simplwin_session import cli, probe, route
from simplwin_session.transports import ledgered_connect


def test_named_routes_distinguish_identical_site_addresses(monkeypatch):
    monkeypatch.setenv(route.ROUTES_ENV_VAR,
        "site-a=socks5://NODE-A@localhost:7103/127.0.0.1,"
        "site-b=socks5://NODE-B@localhost:7103/127.0.0.1")
    a = route.inspect_route("site-a", expected_node="NODE-A")
    b = route.inspect_route("site-b", expected_node="NODE-B")
    assert a["destination"] == b["destination"] == {"host": "127.0.0.1", "port": 22}
    assert a["known_hosts_name"] != b["known_hosts_name"]
    assert a["pin_scope"] == "node-and-destination"
    assert all(value is False for value in a["claims"].values())
    with pytest.raises(route.RouteError, match="requested site node"):
        route.inspect_route("site-a", expected_node="NODE-B")
    with pytest.raises(route.RouteError, match="requested site node"):
        route.inspect_route("unrouted", expected_node="NODE-A")


def test_pin_identity_ignores_proxy_endpoint_and_local_alias():
    a = route.Route("node-socks5", "NODE", "localhost", 7103, "192.0.2.1")
    b = route.Route("node-socks5", "NODE", "proxy.invalid", 7213, "192.0.2.1")
    assert a.ssh_host("site-a") == b.ssh_host("site-b")
    assert a.ssh_host("site-a") != route.Route("node-socks5", "NODE-2", "localhost", 7103, "192.0.2.1").ssh_host("site-a")
    assert a.known_hosts_name("site-a", 2222) == f"[{a.ssh_host('site-a')}]:2222"
    assert route.DIRECT.known_hosts_name("bench.invalid", 2222) == "[bench.invalid]:2222"


@pytest.mark.parametrize("text", [
    "a=socks5://N@h:1/127.0.0.1,b=socks5://N@h:2/127.0.0.1",
    "a=socks5://N@h:1/a/b",
    "a=socks5://N@h:1/",
    "a=socks5://N@h:1/a?secret=x",
    "a=socks5://N@h:1/with space",
    pytest.param("x" * (route.MAX_ROUTE_TEXT_BYTES + 1), id="oversized"),
])
def test_ambiguous_or_unbounded_routes_refuse(text):
    with pytest.raises(route.RouteError):
        route.parse_routes(text)


def test_route_inspection_and_cli_do_not_open_a_socket(monkeypatch, capsys):
    monkeypatch.setenv(route.ROUTES_ENV_VAR, "site=socks5://N@localhost:7103/127.0.0.1")
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("network contact"))
    expected = route.inspect_route("site", 2222, expected_node="N")
    assert cli.main(["route", "site", "--port", "2222", "--expect-node", "N"]) == 0
    assert json.loads(capsys.readouterr().out) == expected


def test_route_table_has_a_bounded_entry_count():
    with pytest.raises(route.RouteError, match="route limit"):
        route.parse_routes(",".join(f"h{i}=socks5://N@p:1" for i in range(route.MAX_ROUTES + 1)))


@pytest.mark.parametrize("pin", ["correct", "wrong-key", "other-node", "old-ip"])
def test_real_ssh_uses_node_scoped_pin_before_authentication(tmp_path, monkeypatch, pin):
    monkeypatch.setenv(route.ROUTES_ENV_VAR, "site=socks5://NODE-A@proxy.invalid:7103/127.0.0.1")
    monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path / "ledger"))
    selected = route.route_for("site")
    key = paramiko.RSAKey.generate(1024)
    trust = paramiko.HostKeys()
    name = selected.known_hosts_name("site", 2222)
    if pin == "other-node":
        name = route.Route("node-socks5", "NODE-B", "proxy.invalid", 7103, "127.0.0.1").known_hosts_name("site", 2222)
    elif pin == "old-ip":
        name = "[127.0.0.1]:2222"
    trust.add(name, key.get_name(), paramiko.RSAKey.generate(1024) if pin == "wrong-key" else key)
    trust_path = tmp_path / "known_hosts"
    trust.save(str(trust_path))
    authenticated = []
    stopped = threading.Event()
    client_socket, server_socket = socket.socketpair()

    class Server(paramiko.ServerInterface):
        def check_auth_password(self, username, password):
            authenticated.append(username)
            return paramiko.AUTH_SUCCESSFUL

        def get_allowed_auths(self, username):
            return "password"

    def serve():
        transport = paramiko.Transport(server_socket)
        transport.add_server_key(key)
        try:
            transport.start_server(server=Server())
            stopped.wait(5)
        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            transport.close()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    monkeypatch.setattr("simplwin_session.transports.open_route_socket", lambda *a, **k: client_socket)
    client = paramiko.SSHClient()
    client.load_host_keys(str(trust_path))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        if pin == "correct":
            ledgered_connect(client, "site", 2222, username="operator", operation="fixture",
                timeout=3, password="fixture", look_for_keys=False, allow_agent=False)
            assert authenticated == ["operator"]
        else:
            expected_error = paramiko.BadHostKeyException if pin == "wrong-key" else paramiko.SSHException
            with pytest.raises(expected_error):
                ledgered_connect(client, "site", 2222, username="operator", operation="fixture",
                    timeout=3, password="fixture", look_for_keys=False, allow_agent=False)
            assert authenticated == []
    finally:
        client.close()
        stopped.set()
        worker.join(5)
        client_socket.close()
        server_socket.close()
    assert not worker.is_alive()
    ledgers = list((tmp_path / "ledger").glob("*.json"))
    assert ledgers
    assert {json.loads(path.read_text())["host"] for path in ledgers} == {"site", selected.ssh_host("site")}


@pytest.mark.parametrize("routed,port", [(False, 22), (False, 2222), (True, 22), (True, 2222)])
def test_unauthenticated_hostkey_probe_reports_the_actual_trust_name(tmp_path, monkeypatch, routed, port):
    monkeypatch.setenv(route.ROUTES_ENV_VAR, "site=socks5://NODE@localhost:7103/127.0.0.1" if routed else "")
    selected = route.route_for("site")
    key = paramiko.RSAKey.generate(1024)
    pin_name = selected.known_hosts_name("site", port)
    trust = tmp_path / "known_hosts"
    trust.write_text(f"{pin_name} {key.get_name()} {key.get_base64()}\n")

    class Socket:
        def close(self):
            pass

    class Transport:
        def __init__(self, sock):
            pass

        def start_client(self, timeout):
            pass

        def get_remote_server_key(self):
            return key

        def close(self):
            pass

    monkeypatch.setattr(probe, "open_route_socket", lambda *a, **k: Socket())
    monkeypatch.setattr(paramiko, "Transport", Transport)
    report = probe.read_host_key("site", port, pinned=trust, lease_dir=tmp_path / "leases")
    assert report["matches_pinned"] is True
    assert report["known_hosts_line"] == trust.read_text().strip()
    assert report["authentication_attempts"] == 0


def test_malformed_route_errors_do_not_echo_the_configuration():
    with pytest.raises(route.RouteError) as exc:
        route.parse_routes("private-credential-without-a-host-selector")
    assert "private-credential" not in str(exc.value)
