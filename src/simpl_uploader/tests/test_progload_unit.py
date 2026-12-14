from __future__ import annotations

import pytest
from unittest.mock import MagicMock
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from simpl_uploader._progload import progload_success, run_progload, _SUCCESS_MARKERS, _FAILURE_MARKERS
from simpl_uploader._ssh import UploadError


class TestProgloadSuccess:
    @pytest.mark.parametrize("marker", _SUCCESS_MARKERS)
    def test_success_markers(self, marker):
        assert progload_success(f"Some preamble\n{marker}\nSome trailer") is True

    @pytest.mark.parametrize("marker", _FAILURE_MARKERS)
    def test_failure_markers_take_precedence(self, marker):
        assert progload_success(f"Program Start successfully sent\n{marker}") is False

    def test_empty_output_is_failure(self):
        assert progload_success("") is False

    def test_unrecognized_output_is_failure(self):
        assert progload_success("Loading program...\nDone.\n") is False

    def test_restarting_program_success(self):
        assert progload_success("Restarting Program: slot 1") is True

    def test_program_start_success(self):
        assert progload_success("Program Start successfully sent to slot 1") is True

    def test_error_colon_failure(self):
        assert progload_success("Error: no such file") is False

    def test_no_lpz_failure(self):
        assert progload_success("No LPZ file found in /program01") is False

    def test_aborting_failure(self):
        assert progload_success("Aborting progload operation") is False


class TestRunProgload:
    def _make_client(self, stdout_data: bytes, exit_code: int = 0):
        channel = MagicMock()
        channel.recv_exit_status.return_value = exit_code

        stdout = MagicMock()
        stdout.read.return_value = stdout_data
        stdout.channel = channel

        stdin = MagicMock()
        stderr = MagicMock()

        client = MagicMock()
        client.exec_command.return_value = (stdin, stdout, stderr)
        return client

    def test_successful_upload(self):
        client = self._make_client(b"Program Start successfully sent to slot 1\n")
        verdict, output, exit_code = run_progload(client, slot=1)
        assert verdict is True
        assert "Program Start successfully sent" in output
        assert exit_code == 0
        client.exec_command.assert_called_once_with("progload -P:1", timeout=120.0)

    def test_slot_number_in_command(self):
        client = self._make_client(b"Restarting Program: 3\n")
        run_progload(client, slot=3)
        client.exec_command.assert_called_once_with("progload -P:3", timeout=120.0)

    def test_failure_output(self):
        client = self._make_client(b"Error: program file not found\n", exit_code=1)
        verdict, output, exit_code = run_progload(client, slot=1)
        assert verdict is False
        assert exit_code == 1

    def test_ssh_exception_on_exec_raises_upload_error(self):
        import paramiko
        client = MagicMock()
        client.exec_command.side_effect = paramiko.SSHException("channel failed")
        with pytest.raises(UploadError) as exc_info:
            run_progload(client)
        assert exc_info.value.fail_stage == "exec_open"

    def test_timeout_on_read_raises_upload_error(self):
        channel = MagicMock()
        channel.recv_exit_status.side_effect = TimeoutError("read timeout")
        stdout = MagicMock()
        stdout.read.side_effect = TimeoutError("read timeout")
        stdout.channel = channel
        client = MagicMock()
        client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
        with pytest.raises(UploadError) as exc_info:
            run_progload(client)
        assert exc_info.value.fail_stage == "exec_read"
