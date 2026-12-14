from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_session.transports import SshFileTransport, validated_sftp_factory


def test_trust_snapshot_is_validated_before_any_connection():
    for bad in (None, b"", b"  \n", "text", b"x" * (2 * 1024 * 1024 + 1)):
        with pytest.raises(RuntimeError):
            validated_sftp_factory("home.invalid", 22, username="u", password="p", known_hosts_snapshot=bad, timeout=5)
    with pytest.raises(RuntimeError, match="password"):
        validated_sftp_factory("home.invalid", 22, username="u", password="", known_hosts_snapshot=b"k\n", timeout=5)
    factory = validated_sftp_factory("home.invalid", 22, username="u", password="p", known_hosts_snapshot=b"k\n", timeout=5)
    assert factory.attempt_count == 0


def test_file_transport_opens_sftp_on_its_one_client_and_no_shell():
    calls = []

    class Client:
        def open_sftp(self):
            calls.append("sftp")
            return "channel"

        def invoke_shell(self, *args, **kwargs):  # pragma: no cover - must not be used
            raise AssertionError("no shell")

        def close(self):
            calls.append("close")

    transport = SshFileTransport(Client())
    assert transport.open_sftp() == "channel"
    transport.close()
    assert calls == ["sftp", "close"]


def test_connect_refuses_unknown_host_key_and_maps_auth_refusal(monkeypatch, tmp_path):
    paramiko = pytest.importorskip("paramiko")
    from simplwin_session import transports
    from simplwin_session.connection import SessionAuthenticationRefused

    seen = {}

    class Client:
        def load_host_keys(self, path):
            seen["known_hosts"] = path
            seen["loaded"] = Path(path).read_bytes()

        def set_missing_host_key_policy(self, policy):
            seen["policy"] = policy

        def connect(self, host, **kwargs):
            seen.update(kwargs)
            raise paramiko.AuthenticationException("no")

        def close(self):
            seen["closed"] = True

    monkeypatch.setattr(paramiko, "SSHClient", Client)
    with pytest.raises(SessionAuthenticationRefused):
        transports.connect_ssh_file_client("home.invalid", 22, username="u", password="p",
                                           known_hosts_snapshot=b"home.invalid ssh-ed25519 AAAA\n", timeout=5)
    assert isinstance(seen["policy"], paramiko.RejectPolicy)
    assert seen["look_for_keys"] is False and seen["allow_agent"] is False
    assert seen["auth_timeout"] == 5 and seen["banner_timeout"] == 5 and seen["closed"]
    assert seen["loaded"] == b"home.invalid ssh-ed25519 AAAA\n"
    assert not Path(seen["known_hosts"]).exists()


def test_bounded_sftp_open_times_out_channel_and_version_exchange(monkeypatch):
    paramiko = pytest.importorskip("paramiko")
    events = []

    class Channel:
        def settimeout(self, value):
            events.append(("settimeout", value))

        def invoke_subsystem(self, name):
            events.append(("subsystem", name))

    class Transport:
        def is_active(self):
            return True

        def open_session(self, timeout=None):
            events.append(("open_session", timeout))
            return Channel()

    class Client:
        def get_transport(self):
            return Transport()

    monkeypatch.setattr(paramiko, "SFTPClient", lambda channel: ("sftp", channel))
    assert SshFileTransport(Client()).open_sftp(timeout=4.0)[0] == "sftp"
    assert events == [("open_session", 4.0), ("settimeout", 4.0), ("subsystem", "sftp")]
