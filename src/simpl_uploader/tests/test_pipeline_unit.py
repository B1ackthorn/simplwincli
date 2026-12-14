from __future__ import annotations

from hashlib import sha256
from unittest.mock import MagicMock, patch
import zipfile

from simpl_uploader import _upload_once as upload
from simpl_uploader._ssh import UploadError
from simpl_uploader._stage import SlotCopy


def _lpz(tmp_path):
    path = tmp_path / "My Program.lpz"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        info = zipfile.ZipInfo("boot.bt", date_time=(1980, 1, 1, 0, 0, 0))
        archive.writestr(info, "[File]\nCompileDateTime=2026/07/14 12:00:00\n")
    return path


def _known_hosts(tmp_path):
    path = tmp_path / "known_hosts"
    path.write_text("bench ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    return path


def _identity(tmp_path):
    data = _lpz(tmp_path).read_bytes()
    return sha256(data).hexdigest(), len(data)


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.verify_upload")
@patch("simpl_uploader.run_progload")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.copy_to_program_slot")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_slot_aware_pipeline(
    open_ssh,
    sftp_put,
    copy_to_program_slot,
    sftp_sha256,
    run_progload,
    verify_upload,
    sftp_remove,
    tmp_path,
):
    client = MagicMock()
    open_ssh.return_value = client
    digest, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/My-Program-03-abc.lpz", byte_count)
    sftp_sha256.side_effect = [(digest, byte_count), (digest, byte_count)]
    copy_to_program_slot.return_value = SlotCopy(
        "/simpl/app03/My-Program-03-abc.lpz", "copy proof", byte_count
    )
    run_progload.return_value = (
        True,
        "Program Start successfully sent to slot 3",
        0,
    )
    verify_upload.return_value = ("2026/07/14 12:00:00", "2026/07/14 12:00:00", True)

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        slot=3,
    )

    assert result.success is True
    assert result.slot == 3
    assert result.sftp_path == "/user/My-Program-03-abc.lpz"
    assert result.program_path == "/simpl/app03/My-Program-03-abc.lpz"
    assert result.program_verify_path == "/program03/My-Program-03-abc.lpz"
    assert sftp_sha256.call_args_list[1].args[1] == "/program03/My-Program-03-abc.lpz"
    assert result.program_listed_bytes == byte_count
    assert result.staging_evidence == "copy proof"
    assert result.host_key_verified is True
    assert (result.local_sha256, result.local_bytes) == (digest, byte_count)
    assert (result.staged_sha256, result.staged_bytes) == (digest, byte_count)
    assert (result.program_sha256, result.program_bytes) == (digest, byte_count)
    remote_name = sftp_put.call_args.kwargs["remote_name"]
    assert remote_name.startswith("My-Program-03-") and remote_name.endswith(".lpz")
    copy_to_program_slot.assert_called_once_with(
        client, "/user/My-Program-03-abc.lpz", 3, 120.0
    )
    run_progload.assert_called_once_with(client, 3, 120.0)
    verify_upload.assert_called_once_with(
        client, _lpz(tmp_path), slot=3, op_timeout_sec=120.0
    )
    sftp_remove.assert_called_once_with(client, "/user/My-Program-03-abc.lpz", 30.0)
    client.close.assert_called_once()


@patch("simpl_uploader.open_ssh")
def test_invalid_slot_fails_before_network(open_ssh, tmp_path):
    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        slot=11,
    )
    assert result.success is False
    assert result.fail_stage == "invalid_input"
    open_ssh.assert_not_called()


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.copy_to_program_slot")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_stage_failure_still_cleans_sftp_source(
    open_ssh, sftp_put, copy_to_program_slot, sftp_sha256, sftp_remove, tmp_path
):
    client = MagicMock()
    open_ssh.return_value = client
    digest, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/job.lpz", byte_count)
    sftp_sha256.return_value = (digest, byte_count)
    copy_to_program_slot.side_effect = UploadError("stage_copy", "copy failed")

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        slot=2,
    )

    assert result.success is False
    assert result.fail_stage == "stage_copy"
    sftp_remove.assert_called_once_with(client, "/user/job.lpz", 30.0)
    client.close.assert_called_once()


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.run_progload")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.copy_to_program_slot")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_unreadable_program_directory_copy_fails_after_the_copy(
    open_ssh, sftp_put, copy_to_program_slot, sftp_sha256, run_progload, sftp_remove,
    tmp_path,
):
    client = MagicMock()
    open_ssh.return_value = client
    digest, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/job.lpz", byte_count)
    sftp_sha256.side_effect = [
        (digest, byte_count),
        UploadError("sftp_verify", "cannot read back '/program01/job.lpz': No such file"),
    ]
    copy_to_program_slot.return_value = SlotCopy(
        "/simpl/app01/job.lpz", "proof", byte_count
    )

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        slot=1,
    )

    assert result.success is False
    assert result.fail_stage == "stage_verify"
    assert "/program01/job.lpz" in str(result.fail_reason)
    assert "/simpl/app01/job.lpz" in str(result.fail_reason)
    assert result.program_path == "/simpl/app01/job.lpz"
    run_progload.assert_not_called()
    sftp_remove.assert_called_once_with(client, "/user/job.lpz", 30.0)


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.run_progload")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.copy_to_program_slot")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_console_listed_length_must_match_the_local_lpz(
    open_ssh, sftp_put, copy_to_program_slot, sftp_sha256, run_progload, sftp_remove,
    tmp_path,
):
    open_ssh.return_value = MagicMock()
    digest, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/job.lpz", byte_count)
    sftp_sha256.side_effect = [(digest, byte_count), (digest, byte_count)]
    copy_to_program_slot.return_value = SlotCopy(
        "/simpl/app01/job.lpz", "proof", byte_count + 1
    )

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        slot=1,
    )

    assert result.success is False
    assert result.fail_stage == "stage_verify"
    assert sftp_sha256.call_count == 1
    run_progload.assert_not_called()


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.verify_upload")
@patch("simpl_uploader.run_progload")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.copy_to_program_slot")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_cleanup_warning_does_not_relabel_success(
    open_ssh,
    sftp_put,
    copy_to_program_slot,
    sftp_sha256,
    run_progload,
    verify_upload,
    sftp_remove,
    tmp_path,
):
    open_ssh.return_value = MagicMock()
    digest, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/job.lpz", byte_count)
    sftp_sha256.side_effect = [(digest, byte_count), (digest, byte_count)]
    copy_to_program_slot.return_value = SlotCopy(
        "/simpl/app01/job.lpz", "proof", byte_count
    )
    run_progload.return_value = (True, "Restarting Program: slot 1", 0)
    verify_upload.return_value = ("2026/07/14", "2026/07/14", True)
    sftp_remove.side_effect = UploadError("cleanup", "cleanup unavailable")

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        slot=1,
    )

    assert result.success is True
    assert result.cleanup_warning == "cleanup unavailable"


@patch("simpl_uploader.open_ssh")
def test_verification_cannot_be_disabled(open_ssh, tmp_path):
    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        verify=False,
    )

    assert result.success is False
    assert result.fail_stage == "invalid_input"
    open_ssh.assert_not_called()


@patch("simpl_uploader.open_ssh")
def test_malformed_lpz_fails_before_network(open_ssh, tmp_path):
    lpz = tmp_path / "bad.lpz"
    lpz.write_bytes(b"PK-not-an-archive")

    result = upload(
        lpz,
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
    )

    assert result.success is False
    assert result.fail_stage == "invalid_input"
    open_ssh.assert_not_called()


@patch("simpl_uploader.open_ssh")
def test_traversal_lpz_fails_before_network(open_ssh, tmp_path):
    lpz = tmp_path / "bad.lpz"
    with zipfile.ZipFile(lpz, "w") as archive:
        archive.writestr("boot.bt", "[File]\n")
        archive.writestr("../escape.bin", b"payload")

    result = upload(
        lpz,
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
    )

    assert result.success is False
    assert result.fail_stage == "invalid_input"
    assert "unsafe path" in result.fail_reason
    open_ssh.assert_not_called()


@patch("simpl_uploader.open_ssh")
def test_unbounded_timeout_fails_before_network(open_ssh, tmp_path):
    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
        op_timeout_sec=float("inf"),
    )

    assert result.success is False
    assert result.fail_stage == "invalid_input"
    open_ssh.assert_not_called()


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_staged_byte_mismatch_fails_before_slot_copy(
    open_ssh, sftp_put, sftp_sha256, sftp_remove, tmp_path
):
    open_ssh.return_value = MagicMock()
    _, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/job.lpz", byte_count)
    sftp_sha256.return_value = ("0" * 64, byte_count)

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
    )

    assert result.success is False
    assert result.fail_stage == "sftp_verify"
    sftp_remove.assert_called_once()


@patch("simpl_uploader.sftp_remove")
@patch("simpl_uploader.verify_upload")
@patch("simpl_uploader.run_progload")
@patch("simpl_uploader.sftp_sha256")
@patch("simpl_uploader.copy_to_program_slot")
@patch("simpl_uploader.sftp_put")
@patch("simpl_uploader.open_ssh")
def test_running_identity_failure_is_fatal(
    open_ssh,
    sftp_put,
    copy_to_program_slot,
    sftp_sha256,
    run_progload,
    verify_upload,
    sftp_remove,
    tmp_path,
):
    open_ssh.return_value = MagicMock()
    digest, byte_count = _identity(tmp_path)
    sftp_put.return_value = ("/user/job.lpz", byte_count)
    sftp_sha256.side_effect = [(digest, byte_count), (digest, byte_count)]
    copy_to_program_slot.return_value = SlotCopy(
        "/simpl/app01/job.lpz", "proof", byte_count
    )
    run_progload.return_value = (True, "Restarting Program: slot 1", 0)
    verify_upload.return_value = ("local", "remote", False)

    result = upload(
        _lpz(tmp_path),
        "bench",
        "user",
        "secret",
        known_hosts=_known_hosts(tmp_path),
    )

    assert result.success is False
    assert result.fail_stage == "verify"
    assert "timestamp mismatch" in result.fail_reason
    sftp_remove.assert_called_once()
