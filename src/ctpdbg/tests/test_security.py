from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

import ctpdbg


class _Channel:
    def settimeout(self, _timeout):
        pass

    def close(self):
        pass


class _SSHClient:
    instances = []

    def __init__(self):
        self.loaded = None
        self.policy = None
        self.connect_kwargs = None
        self.__class__.instances.append(self)

    def load_host_keys(self, path):
        self.loaded = path

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def connect(self, host, **kwargs):
        self.connect_kwargs = {"host": host, **kwargs}

    def invoke_shell(self, **kwargs):
        self.shell_kwargs = kwargs
        return _Channel()

    def close(self):
        pass


class _RejectPolicy:
    pass


def _paramiko(monkeypatch):
    module = SimpleNamespace(SSHClient=_SSHClient, RejectPolicy=_RejectPolicy)
    monkeypatch.setitem(sys.modules, "paramiko", module)
    _SSHClient.instances.clear()
    return module


def test_ssh_requires_regular_pinned_known_hosts_before_client_creation(
    monkeypatch, tmp_path: Path
) -> None:
    _paramiko(monkeypatch)
    client = ctpdbg.CtpClient("processor", password="secret")
    with pytest.raises(RuntimeError, match="pinned known_hosts"):
        client._ssh_factory(1.0)
    assert _SSHClient.instances == []

    actual = tmp_path / "actual"
    actual.write_text("processor ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    link = tmp_path / "known_hosts"
    link.symlink_to(actual)
    client.known_hosts = link
    with pytest.raises(RuntimeError, match="non-symlink"):
        client._ssh_factory(1.0)
    assert _SSHClient.instances == []


def test_ssh_loads_only_pinned_keys_and_uses_reject_policy(
    monkeypatch, tmp_path: Path
) -> None:
    _paramiko(monkeypatch)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("processor ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    client = ctpdbg.CtpClient(
        "processor",
        username="operator",
        password="secret",
        known_hosts=known_hosts,
    )
    client._ssh_factory(2.0)()
    ssh = _SSHClient.instances[0]
    assert ssh.loaded == str(known_hosts.absolute())
    assert isinstance(ssh.policy, _RejectPolicy)
    # A wide PTY keeps long replies from being hard-wrapped into separate lines.
    assert ssh.shell_kwargs == {"width": 220, "height": 400}
    assert ssh.connect_kwargs == {
        "host": "processor",
        "port": 22,
        "username": "operator",
        "password": "secret",
        "key_filename": None,
        "look_for_keys": False,
        "allow_agent": False,
        "timeout": 2.0,
        "banner_timeout": 2.0,
        "auth_timeout": 2.0,
        "channel_timeout": 2.0,
    }


def test_ssh_requires_exactly_one_explicit_auth_method(
    monkeypatch, tmp_path: Path
) -> None:
    _paramiko(monkeypatch)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("fixture\n", encoding="utf-8")
    identity = tmp_path / "id_ed25519"
    identity.write_text("fixture-private-key\n", encoding="utf-8")
    identity.chmod(0o600)

    neither = ctpdbg.CtpClient("processor", known_hosts=known_hosts)
    with pytest.raises(RuntimeError, match="exactly one"):
        neither._ssh_factory(1.0)
    both = ctpdbg.CtpClient(
        "processor",
        password="secret",
        known_hosts=known_hosts,
        identity_file=identity,
    )
    with pytest.raises(RuntimeError, match="exactly one"):
        both._ssh_factory(1.0)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_identity_file_permissions_are_private(monkeypatch, tmp_path: Path) -> None:
    _paramiko(monkeypatch)
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("fixture\n", encoding="utf-8")
    identity = tmp_path / "id_ed25519"
    identity.write_text("fixture-private-key\n", encoding="utf-8")
    identity.chmod(0o644)
    client = ctpdbg.CtpClient(
        "processor", known_hosts=known_hosts, identity_file=identity
    )
    with pytest.raises(RuntimeError, match="permissions"):
        client._ssh_factory(1.0)


def test_password_is_resolved_only_from_bounded_reference(monkeypatch) -> None:
    monkeypatch.setenv("PROCESSOR_TEST_PASSWORD", "not-logged")
    assert ctpdbg._password_from_secret_ref(
        "env-dev:PROCESSOR_TEST_PASSWORD"
    ) == "not-logged"
    with pytest.raises(ValueError, match="only env-dev"):
        ctpdbg._password_from_secret_ref("literal:password")
    with pytest.raises(ValueError, match="unavailable"):
        ctpdbg._password_from_secret_ref("env-dev:MISSING_PASSWORD")
    parser_help = ctpdbg.build_parser().format_help()
    assert "--password" not in parser_help


class _RawSocket:
    def settimeout(self, _timeout):
        pass

    def close(self):
        pass


class _TlsContext:
    def __init__(self):
        self.server_name = None

    def wrap_socket(self, raw, *, server_hostname):
        self.server_name = server_hostname
        return raw


def test_secure_cip_requires_ca_and_verified_server_name_before_network(
    monkeypatch, tmp_path: Path
) -> None:
    connected = []
    monkeypatch.setattr(
        ctpdbg.socket,
        "create_connection",
        lambda *args, **kwargs: connected.append((args, kwargs)),
    )
    with pytest.raises(ValueError, match="requires tls_ca_file"):
        ctpdbg.send_cip_digital_join(
            "processor", ipid="A1", join=1, value=True, secure=True
        )
    assert connected == []

    ca = tmp_path / "processor-ca.pem"
    ca.write_text("fixture-ca\n", encoding="utf-8")
    raw = _RawSocket()
    context = _TlsContext()
    monkeypatch.setattr(ctpdbg.socket, "create_connection", lambda *a, **k: raw)
    observed = {}

    def create_default_context(*, cafile):
        observed["cafile"] = cafile
        return context

    monkeypatch.setattr(ctpdbg.ssl, "create_default_context", create_default_context)
    monkeypatch.setattr(ctpdbg, "_cip_sign_on", lambda sock, ipid: (1, 2, 3))
    monkeypatch.setattr(ctpdbg, "_send_digital_join", lambda sock, join, value: None)
    assert ctpdbg.send_cip_digital_join(
        "203.0.113.2",
        ipid="A1",
        join=1,
        value=True,
        secure=True,
        tls_ca_file=ca,
        tls_server_name="processor.example",
    ) == (1, 2, 3)
    assert observed["cafile"] == str(ca.absolute())
    assert context.server_name == "processor.example"


def test_plain_cip_and_ctp_require_explicit_credential_free_legacy_opt_in(
    monkeypatch,
) -> None:
    connected = []
    monkeypatch.setattr(
        ctpdbg.socket,
        "create_connection",
        lambda *args, **kwargs: connected.append((args, kwargs)),
    )
    with pytest.raises(ValueError, match="explicitly allow"):
        ctpdbg.send_cip_digital_join(
            "processor", ipid="A1", join=1, value=True, secure=False
        )
    assert connected == []

    default_client = ctpdbg.CtpClient("processor", transport="tcp")
    with pytest.raises(RuntimeError, match="explicitly allow"):
        default_client.connect()
    credentialed = ctpdbg.CtpClient(
        "processor",
        transport="tcp",
        password="must-not-cross-plaintext",
        allow_insecure_legacy_tcp=True,
    )
    with pytest.raises(RuntimeError, match="must not receive credentials"):
        credentialed.connect()
    assert connected == []


def test_cli_defaults_join_to_verified_tls_and_names_legacy_opt_ins() -> None:
    parser = ctpdbg.build_parser()
    secure = parser.parse_args(["processor", "join", "A1", "1", "1"])
    assert secure.secure is True
    legacy = parser.parse_args(
        ["processor", "join", "A1", "1", "1", "--allow-insecure-legacy-cip"]
    )
    assert legacy.secure is False
    legacy_ctp = parser.parse_args(
        ["processor", "discover", "--transport", "tcp", "--allow-insecure-legacy-ctp"]
    )
    assert legacy_ctp.allow_insecure_legacy_ctp is True
