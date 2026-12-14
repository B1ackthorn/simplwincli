import errno
import ipaddress
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import MagicMock

import pytest

import simplwin_cli
from cip_discovery import crestron_discovery as cdp


def reply(host=b"room", description=b"CP4 [v2.3 (build), #1234] @E-001122334455"):
    return (bytes.fromhex("15 00 00 00 01 84 00 01 00 00")
            + host.ljust(256, b"\0") + description.ljust(128, b"\0"))


@pytest.fixture
def loopback(monkeypatch):
    sends = []
    packets = [reply()]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(("127.0.0.1", 0))
        peer.settimeout(1)
        port = peer.getsockname()[1]
        monkeypatch.setattr(cdp, "CDP_PORT", port)

        class Client(socket.socket):
            def bind(self, addr):
                assert addr == ("127.0.0.1", port)
                # A single loopback address needs distinct ports for the two sockets.
                super().bind(("127.0.0.1", 0))

            def sendto(self, data, addr):
                ip, dest_port = addr
                assert dest_port == port
                if ip == "255.255.255.255":
                    assert self.getsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST)
                else:
                    assert ipaddress.IPv4Address(ip).is_loopback
                sends.append(ip)
                size = super().sendto(data, peer.getsockname())
                query, source = peer.recvfrom(512)
                assert query == bytes.fromhex("14 00 00 00 01 04 00 03 00 00") + b"client".ljust(256, b"\0")
                for packet in packets:
                    peer.sendto(packet, source)
                return size

        monkeypatch.setattr(socket, "socket", Client)
        yield sends, packets


def cli(*args):
    return simplwin_cli.main(["discover", "--source", "127.0.0.1", "--hostname", "client", *args])


@pytest.mark.parametrize(("args", "targets"), [
    ([], ["255.255.255.255"]),
    (["127.0.0.1"], ["127.0.0.1"]),
    (["room-host"], ["127.0.0.1"]),
    (["127.0.0.1-2"], ["127.0.0.1", "127.0.0.2"]),
    (["127.0.0.0/30"], ["127.0.0.1", "127.0.0.2"]),
])
def test_cli_queries_each_target_once(args, targets, loopback, monkeypatch, capsys):
    sends, packets = loopback
    monkeypatch.setattr(socket, "gethostbyname", lambda name: "127.0.0.1")
    packets[:] = [reply()[:12], reply() + bytes(1024), reply(), reply()]
    assert cli(*args, "--json", "--timeout", "0.1") == 0
    assert sends == targets
    assert json.loads(capsys.readouterr().out) == [{
        "hostname": "room", "model": "CP4", "firmware": "2.3", "address": "127.0.0.1",
        "build_date": "build", "mac": "001122334455", "raw_flag": 1, "serial": "1234",
        "is_control_system": True, "description": "CP4 [v2.3 (build), #1234] @E-001122334455",
    }]


def test_two_loopback_hosts_use_the_same_udp_port(monkeypatch, capsys):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(("127.0.0.1", 0))
        port = peer.getsockname()[1]
        peer.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.bind(("127.0.0.2", port))
            except OSError:
                pytest.skip("a second loopback IPv4 address is unavailable")
        monkeypatch.setattr(cdp, "CDP_PORT", port)

        def respond():
            query, client = peer.recvfrom(512)
            assert len(query) == 266
            assert client == ("127.0.0.2", port)
            peer.sendto(reply(), client)

        with ThreadPoolExecutor(max_workers=1) as worker:
            done = worker.submit(respond)
            assert simplwin_cli.main(["discover", "127.0.0.1", "--source", "127.0.0.2"]) == 0
            done.result()
        table = capsys.readouterr().out.splitlines()
        assert len(table) == 2
        assert table[1].split() == ["room", "CP4", "127.0.0.1", "001122334455", "2.3"]


def test_unrecognized_version_text_is_displayed(loopback, capsys):
    _, packets = loopback
    packets[:] = [reply(b"", b"Controller release candidate @E-001122334455")]
    assert cli("127.0.0.1") == 0
    assert "Controller release candidate" in capsys.readouterr().out


@pytest.mark.parametrize("bad", [
    b"", reply()[:-1], reply() + b"\0", b"X" + reply()[1:], reply()[:5] + b"X" + reply()[6:],
    reply()[:9] + b"X" + reply()[10:], reply(b"x\x1by"), reply(description=b"bad\rtext"),
    reply(b"x\0hidden"), reply(description=b"model\0hidden"), reply(b"", b""),
])
def test_malformed_packets_are_refused(bad):
    assert cdp.parse_response("127.0.0.1", bad) is None


@pytest.mark.parametrize("args", [
    ["0.0.0.0/0"], ["127.0.0.0/23"], ["127.0.0.1-256"], ["127.0.0.5-2"],
    ["::1/128"], ["::1"], ["127.0.0.999"], ["224.0.0.1"], ["0.0.0.0"],
    ["--timeout", "nan"], ["--timeout", "inf"], ["--timeout", "11"], ["--timeout", "0"],
    ["--source", "unknown"],
])
def test_invalid_arguments_never_open_a_socket(args, monkeypatch, capsys):
    monkeypatch.setattr(socket, "socket", lambda *a: pytest.fail("unexpected UDP socket"))
    assert cli(*args) == 2
    assert capsys.readouterr().err


def test_hostname_resolution_obeys_deadline(monkeypatch):
    release = Event()
    monkeypatch.setattr(socket, "gethostbyname", lambda _: release.wait(2) and "127.0.0.1")
    try:
        with pytest.raises(cdp.DiscoveryError, match="timed out resolving"):
            cdp.discover("test-host", timeout=0.03)
    finally:
        release.set()


def test_largest_cidr_and_range():
    subnet, broadcast = cdp._expand_targets("127.0.0.0/24", 0)
    assert not broadcast and len(subnet) == 254
    span, broadcast = cdp._expand_targets("127.0.0.0-255", 0)
    assert not broadcast and len(span) == cdp.MAX_TARGETS


def test_repeated_queries_are_refused():
    with pytest.raises(cdp.DiscoveryError, match="one query"):
        cdp.discover("127.0.0.1", retries=2)


def test_port_collision_is_reported(monkeypatch, capsys):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as owner:
        owner.bind(("127.0.0.1", 0))
        monkeypatch.setattr(cdp, "CDP_PORT", owner.getsockname()[1])
        assert cli("127.0.0.1") == 2
        assert str(owner.getsockname()[1]) in capsys.readouterr().err


@pytest.fixture
def udp(monkeypatch):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    monkeypatch.setattr(socket, "socket", lambda *args: sock)
    return sock


@pytest.mark.parametrize(("code", "message"), [
    (errno.EADDRINUSE, "in use"), (10048, "in use"), (errno.EACCES, "permission denied"),
    (10013, "permission denied"), (errno.EADDRNOTAVAIL, "no usable IPv4 interface"),
    (10049, "no usable IPv4 interface"), (errno.ENETUNREACH, "no usable IPv4 interface"),
])
def test_socket_errors_reach_stderr(udp, code, message, capsys):
    udp.bind.side_effect = OSError(code, "bind failed")
    assert cli("127.0.0.1") == 2
    assert message in capsys.readouterr().err
    udp.sendto.assert_not_called()
    udp.__exit__.assert_called_once()


def test_port_is_exclusive_on_windows_and_never_reused(udp, monkeypatch):
    monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", -5, raising=False)
    udp.recvfrom.side_effect = TimeoutError
    assert cdp.discover("127.0.0.1") == []
    udp.setsockopt.assert_called_once_with(socket.SOL_SOCKET, -5, 1)
    udp.bind.assert_called_once_with(("0.0.0.0", 41794))


def test_noise_and_duplicates_count_toward_the_receive_limit(udp):
    peer = ("127.0.0.1", cdp.CDP_PORT)
    udp.recvfrom.side_effect = [(reply(), peer), (reply(), peer)] + [
        (b"invalid", peer)
    ] * (cdp.MAX_REPLIES - 2)
    devices = cdp.discover()
    assert [d.hostname for d in devices] == ["room"]
    assert udp.recvfrom.call_count == cdp.MAX_REPLIES
    assert all(call.args == (395,) for call in udp.recvfrom.call_args_list)


def test_unicast_discards_foreign_and_oversized_replies(udp):
    udp.recvfrom.side_effect = [
        OSError(10040, "datagram too large"), OSError(10054, "port unreachable"),
        (reply(b"stray"), ("127.0.0.2", cdp.CDP_PORT)), (reply(b"stray"), ("127.0.0.1", 42)),
        (reply(), ("127.0.0.1", cdp.CDP_PORT)),
    ]
    assert [d.hostname for d in cdp.discover("127.0.0.1")] == ["room"]


def test_listening_uses_the_remaining_total_budget(udp, monkeypatch):
    ticks = iter([0.0, 0.1, 0.4, 0.8, 1.0])
    monkeypatch.setattr(cdp.time, "monotonic", lambda: next(ticks))
    udp.recvfrom.return_value = (b"bad", ("127.0.0.1", cdp.CDP_PORT))
    assert cdp.discover(timeout=1) == []
    assert [call.args[0] for call in udp.settimeout.call_args_list] == pytest.approx([0.9, 0.6, 0.2])
