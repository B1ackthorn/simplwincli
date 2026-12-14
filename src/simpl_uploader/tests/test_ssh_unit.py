from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from simpl_uploader._ssh import open_ssh, UploadError


class TestOpenSsh:
    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_successful_connect(self, MockSSHClient, tmp_path):
        client = MagicMock()
        MockSSHClient.return_value = client
        known_hosts = tmp_path / "known_hosts"
        known_hosts.write_text("fixture\n", encoding="utf-8")

        result = open_ssh(
            "192.0.2.100",
            "admin",
            "password",
            known_hosts,
            connect_timeout_sec=5.0,
        )

        client.load_host_keys.assert_called_once_with(str(known_hosts.absolute()))
        policy = client.set_missing_host_key_policy.call_args.args[0]
        assert isinstance(policy, __import__("paramiko").RejectPolicy)
        client.connect.assert_called_once_with(
            "192.0.2.100",
            port=22,
            username="admin",
            password="password",
            timeout=5.0,
            banner_timeout=5.0,
            auth_timeout=5.0,
            look_for_keys=False,
            allow_agent=False,
        )
        assert result is client

    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_auth_failure_raises_upload_error(self, MockSSHClient, tmp_path):
        import paramiko
        client = MagicMock()
        client.connect.side_effect = paramiko.AuthenticationException("auth failed")
        MockSSHClient.return_value = client
        known_hosts = tmp_path / "known_hosts"
        known_hosts.write_text("fixture\n", encoding="utf-8")

        with pytest.raises(UploadError) as exc_info:
            open_ssh("192.0.2.100", "admin", "wrongpass", known_hosts)
        assert exc_info.value.fail_stage == "auth"

    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_tcp_timeout_raises_upload_error(self, MockSSHClient, tmp_path):
        client = MagicMock()
        client.connect.side_effect = TimeoutError("connection timed out")
        MockSSHClient.return_value = client
        known_hosts = tmp_path / "known_hosts"
        known_hosts.write_text("fixture\n", encoding="utf-8")

        with pytest.raises(UploadError) as exc_info:
            open_ssh("203.0.113.254", "admin", "password", known_hosts)
        assert exc_info.value.fail_stage == "tcp_connect"

    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_ssh_handshake_failure_raises_upload_error(self, MockSSHClient, tmp_path):
        import paramiko
        client = MagicMock()
        client.connect.side_effect = paramiko.SSHException("no matching key exchange method")
        MockSSHClient.return_value = client
        known_hosts = tmp_path / "known_hosts"
        known_hosts.write_text("fixture\n", encoding="utf-8")

        with pytest.raises(UploadError) as exc_info:
            open_ssh("192.0.2.100", "admin", "password", known_hosts)
        assert exc_info.value.fail_stage == "handshake"

    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_unknown_host_key_fails_closed(self, MockSSHClient, tmp_path):
        import paramiko

        client = MagicMock()
        client.connect.side_effect = paramiko.SSHException(
            "Server 'processor' not found in known_hosts"
        )
        MockSSHClient.return_value = client
        known_hosts = tmp_path / "known_hosts"
        known_hosts.write_text("fixture\n", encoding="utf-8")

        with pytest.raises(UploadError) as exc_info:
            open_ssh("processor", "admin", "password", known_hosts)

        assert exc_info.value.fail_stage == "host_key"

    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_missing_known_hosts_fails_before_client_creation(
        self, MockSSHClient, tmp_path
    ):
        with pytest.raises(UploadError) as exc_info:
            open_ssh("processor", "admin", "password", tmp_path / "missing")

        assert exc_info.value.fail_stage == "host_key"
        MockSSHClient.assert_not_called()

    @patch("simpl_uploader._ssh.paramiko.SSHClient")
    def test_symlink_known_hosts_is_rejected(self, MockSSHClient, tmp_path):
        target = tmp_path / "real"
        target.write_text("fixture\n", encoding="utf-8")
        link = tmp_path / "known_hosts"
        link.symlink_to(target)

        with pytest.raises(UploadError) as exc_info:
            open_ssh("processor", "admin", "password", link)

        assert exc_info.value.fail_stage == "host_key"
        MockSSHClient.assert_not_called()
