from __future__ import annotations

import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import MagicMock
import paramiko
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from simpl_uploader._sftp import (
    _REMOTE_STAGING_DIR,
    sftp_put,
    sftp_remove,
    sftp_sha256,
)
from simpl_uploader._ssh import UploadError


class TestSftpPut:
    def _make_client_and_sftp(self):
        remote_file = MagicMock()
        remote_file.__enter__ = lambda s: s
        remote_file.__exit__ = MagicMock(return_value=False)
        remote_file.write = MagicMock()

        sftp = MagicMock()
        sftp.open.return_value = remote_file
        sftp.get_channel.return_value = MagicMock()

        client = MagicMock()
        client.open_sftp.return_value = sftp
        return client, sftp, remote_file

    def test_remote_path_uses_basename(self, tmp_path):
        lpz = tmp_path / "MyProgram.lpz"
        lpz.write_bytes(b"PK\x03\x04" + b"\x00" * 20)

        client, sftp, _ = self._make_client_and_sftp()
        remote_path, bytes_sent = sftp_put(client, lpz)

        assert remote_path == f"{_REMOTE_STAGING_DIR}/MyProgram.lpz"
        sftp.open.assert_called_once_with(
            f"{_REMOTE_STAGING_DIR}/MyProgram.lpz", "wb"
        )

    def test_explicit_unique_remote_name(self, tmp_path):
        lpz = tmp_path / "My Program.lpz"
        lpz.write_bytes(b"data")
        client, sftp, _ = self._make_client_and_sftp()

        remote_path, _ = sftp_put(
            client, lpz, remote_name="My-Program-03-deadbeef.lpz"
        )

        assert remote_path == "/user/My-Program-03-deadbeef.lpz"
        sftp.open.assert_called_once_with(
            "/user/My-Program-03-deadbeef.lpz", "wb"
        )

    @pytest.mark.parametrize(
        "name", ["../escape.lpz", "/absolute.lpz", "bad name.lpz", "not-lpz.zip"]
    )
    def test_remote_name_rejects_unsafe_values(self, tmp_path, name):
        lpz = tmp_path / "test.lpz"
        lpz.write_bytes(b"data")
        client, _, _ = self._make_client_and_sftp()
        with pytest.raises(UploadError) as exc_info:
            sftp_put(client, lpz, remote_name=name)
        assert exc_info.value.fail_stage == "invalid_input"

    def test_bytes_sent_matches_file_size(self, tmp_path):
        data = b"A" * 100_000
        lpz = tmp_path / "test.lpz"
        lpz.write_bytes(data)

        client, _, _ = self._make_client_and_sftp()
        _, bytes_sent = sftp_put(client, lpz)
        assert bytes_sent == len(data)

    def test_file_not_found_raises_upload_error(self):
        client = MagicMock()
        with pytest.raises(UploadError) as exc_info:
            sftp_put(client, "/nonexistent/path.lpz")
        assert exc_info.value.fail_stage == "sftp_open"

    def test_sftp_init_failure_raises_upload_error(self, tmp_path):
        lpz = tmp_path / "test.lpz"
        lpz.write_bytes(b"data")

        client = MagicMock()
        client.open_sftp.side_effect = paramiko.SSHException("no sftp")

        with pytest.raises(UploadError) as exc_info:
            sftp_put(client, lpz)
        assert exc_info.value.fail_stage == "sftp_init"

    def test_sftp_write_failure_raises_upload_error(self, tmp_path):
        lpz = tmp_path / "test.lpz"
        lpz.write_bytes(b"A" * 1000)

        remote_file = MagicMock()
        remote_file.__enter__ = lambda s: s
        remote_file.__exit__ = MagicMock(return_value=False)
        remote_file.write.side_effect = IOError("connection lost during write")

        sftp = MagicMock()
        sftp.open.return_value = remote_file
        sftp.get_channel.return_value = MagicMock()

        client = MagicMock()
        client.open_sftp.return_value = sftp

        with pytest.raises(UploadError) as exc_info:
            sftp_put(client, lpz)
        assert exc_info.value.fail_stage == "sftp_write"

    def test_sftp_always_closed_on_error(self, tmp_path):
        lpz = tmp_path / "test.lpz"
        lpz.write_bytes(b"data")

        sftp = MagicMock()
        sftp.open.side_effect = FileNotFoundError("remote dir missing")
        sftp.get_channel.return_value = MagicMock()

        client = MagicMock()
        client.open_sftp.return_value = sftp

        with pytest.raises(UploadError):
            sftp_put(client, lpz)

        sftp.close.assert_called_once()


class TestSftpRemove:
    def test_removes_only_user_staging_path(self):
        sftp = MagicMock()
        sftp.get_channel.return_value = MagicMock()
        client = MagicMock()
        client.open_sftp.return_value = sftp

        sftp_remove(client, "/user/job-01.lpz", 12.0)

        sftp.get_channel.return_value.settimeout.assert_called_once_with(12.0)
        sftp.remove.assert_called_once_with("/user/job-01.lpz")
        sftp.close.assert_called_once()

    @pytest.mark.parametrize("path", ["/program01/x.lpz", "/user/sub/x.lpz", "x.lpz"])
    def test_refuses_cleanup_outside_staging_directory(self, path):
        with pytest.raises(UploadError) as exc_info:
            sftp_remove(MagicMock(), path)
        assert exc_info.value.fail_stage == "invalid_input"


class TestSftpSha256:
    def _client(self, chunks):
        remote_file = MagicMock()
        remote_file.__enter__ = lambda value: value
        remote_file.__exit__ = MagicMock(return_value=False)
        remote_file.read.side_effect = [*chunks, b""]
        sftp = MagicMock()
        sftp.open.return_value = remote_file
        sftp.get_channel.return_value = MagicMock()
        client = MagicMock()
        client.open_sftp.return_value = sftp
        return client, sftp

    @pytest.mark.parametrize("path", ["/user/job.lpz", "/program10/job.lpz"])
    def test_hashes_only_bounded_lpz_paths(self, path):
        chunks = [b"first", b"second"]
        client, sftp = self._client(chunks)

        digest, byte_count = sftp_sha256(
            client, path, 7.0, max_bytes=sum(map(len, chunks))
        )

        assert digest == sha256(b"firstsecond").hexdigest()
        assert byte_count == len(b"firstsecond")
        sftp.open.assert_called_once_with(path, "rb")
        sftp.close.assert_called_once()

    @pytest.mark.parametrize(
        "path",
        [
            "/etc/passwd",
            "/program00/job.lpz",
            "/program11/job.lpz",
            "/user/sub/job.lpz",
            "job.lpz",
            "/simpl/app01/job.lpz",
            "/Program01/job.lpz",
        ],
    )
    def test_rejects_paths_outside_bounded_roots(self, path):
        with pytest.raises(UploadError) as exc_info:
            sftp_sha256(MagicMock(), path, 5.0, max_bytes=20)
        assert exc_info.value.fail_stage == "invalid_input"

    def test_size_bound_fails_and_closes_sftp(self):
        client, sftp = self._client([b"too-large"])

        with pytest.raises(UploadError) as exc_info:
            sftp_sha256(client, "/user/job.lpz", 5.0, max_bytes=3)

        assert exc_info.value.fail_stage == "sftp_verify"
        sftp.close.assert_called_once()
