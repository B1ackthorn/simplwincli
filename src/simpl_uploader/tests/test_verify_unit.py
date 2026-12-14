from __future__ import annotations

import sys
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from simpl_uploader._verify import verify_upload, _read_local_compiled_on


def _make_lpz_with_compiled_on(tmp_path: Path, compiled_on: str) -> Path:
    lpz = tmp_path / "test.lpz"
    boot_bt_content = (
        f"[File]\n"
        f"CompileDateTime={compiled_on}\n"
        f"NumberSymbols=1\n"
    )
    with zipfile.ZipFile(lpz, "w") as zf:
        zf.writestr("boot.bt", boot_bt_content)
    return lpz


def _make_client(progcomments_responses: list[str]):
    call_iter = iter(progcomments_responses)

    def exec_command(cmd, timeout=None):
        response = next(call_iter, "")
        stdout = MagicMock()
        stdout.read.return_value = response.encode()
        return MagicMock(), stdout, MagicMock()

    client = MagicMock()
    client.exec_command.side_effect = exec_command
    return client


class TestReadLocalCompiledOn:
    def test_reads_compile_datetime(self, tmp_path):
        lpz = _make_lpz_with_compiled_on(tmp_path, "2024/01/15 14:30:00")
        assert _read_local_compiled_on(lpz) == "2024/01/15 14:30:00"

    def test_missing_boot_bt_returns_empty(self, tmp_path):
        lpz = tmp_path / "empty.lpz"
        with zipfile.ZipFile(lpz, "w") as zf:
            zf.writestr("other.txt", "nothing here")
        assert _read_local_compiled_on(lpz) == ""

    def test_bad_zip_returns_empty(self, tmp_path):
        lpz = tmp_path / "corrupt.lpz"
        lpz.write_bytes(b"this is not a zip")
        assert _read_local_compiled_on(lpz) == ""

    def test_missing_field_returns_empty(self, tmp_path):
        lpz = tmp_path / "nofield.lpz"
        with zipfile.ZipFile(lpz, "w") as zf:
            zf.writestr("boot.bt", "[File]\nNumberSymbols=0\n")
        assert _read_local_compiled_on(lpz) == ""


class TestVerifyUpload:
    def test_matching_timestamps_returns_true(self, tmp_path):
        ts = "2024/01/15 14:30:00"
        lpz = _make_lpz_with_compiled_on(tmp_path, ts)
        client = _make_client([
            f"Compiled On: {ts}\nSome other text\n"
        ])
        local, remote, matched = verify_upload(
            client, lpz, 5.0, 10.0, 0.01
        )
        assert local == ts
        assert remote == ts
        assert matched is True

    def test_mismatched_timestamps_returns_false(self, tmp_path):
        lpz = _make_lpz_with_compiled_on(tmp_path, "2024/01/15 14:30:00")
        client = _make_client([
            "Compiled On: 2024/01/10 09:00:00\n"
        ])
        local, remote, matched = verify_upload(
            client, lpz, deadline_sec=10.0, poll_interval_sec=0.01
        )
        assert matched is False
        assert local != remote

    def test_timeout_returns_none_matched(self, tmp_path):
        lpz = _make_lpz_with_compiled_on(tmp_path, "2024/01/15 14:30:00")
        client = _make_client(["Program Loading\n"] * 100)
        local, remote, matched = verify_upload(
            client, lpz, deadline_sec=0.05, poll_interval_sec=0.01
        )
        assert remote == ""
        assert matched is None

    def test_delayed_compiled_on_eventually_detected(self, tmp_path):
        ts = "2024/06/01 12:00:00"
        lpz = _make_lpz_with_compiled_on(tmp_path, ts)
        responses = [
            "Loading program...\n",
            "Loading program...\n",
            "Loading program...\n",
            f"Compiled On: {ts}\n",
        ]
        client = _make_client(responses)
        local, remote, matched = verify_upload(
            client, lpz, deadline_sec=5.0, poll_interval_sec=0.01
        )
        assert matched is True

    def test_empty_local_boot_bt_returns_none(self, tmp_path):
        lpz = tmp_path / "nobt.lpz"
        with zipfile.ZipFile(lpz, "w") as zf:
            zf.writestr("other.txt", "no boot.bt")
        client = _make_client(["Compiled On: 2024/01/01 00:00:00\n"])
        local, remote, matched = verify_upload(
            client, lpz, deadline_sec=5.0, poll_interval_sec=0.01
        )
        assert local == ""
        assert remote == "2024/01/01 00:00:00"
        assert matched is None

    def test_queries_the_selected_program_slot(self, tmp_path):
        ts = "2024/01/15 14:30:00"
        lpz = _make_lpz_with_compiled_on(tmp_path, ts)
        client = _make_client([f"Compiled On: {ts}\n"])

        _, _, matched = verify_upload(
            client,
            lpz,
            slot=3,
            deadline_sec=5.0,
            poll_interval_sec=0.01,
        )

        assert matched is True
        client.exec_command.assert_called_once_with("progcomments:3", timeout=15.0)
