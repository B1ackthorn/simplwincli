from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from simpl_uploader._stage import copy_to_program_slot
from simpl_uploader._ssh import UploadError


def _client(responses: list[tuple[str, str, int]]) -> MagicMock:
    client = MagicMock()
    values = []
    for stdout_text, stderr_text, exit_code in responses:
        stdin = MagicMock()
        stdout = MagicMock()
        stdout.read.return_value = stdout_text.encode()
        stdout.channel.recv_exit_status.return_value = exit_code
        stderr = MagicMock()
        stderr.read.return_value = stderr_text.encode()
        values.append((stdin, stdout, stderr))
    client.exec_command.side_effect = values
    return client


def _listing(*rows: str) -> str:
    return "\r\n".join(["", "Directory of \\simpl\\app03", *rows, "", "CP4N>"])


def test_copies_to_selected_program_directory_and_verifies_listing() -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (
                _listing(
                    "    4769  08-15-26 07:33:00 boot.bt",
                    "    1664  08-18-26 09:04:12 job-03-abcd.lpz",
                    "   [DIR]  08-15-26 07:33:34 hashFile.hash",
                ),
                "",
                0,
            ),
        ]
    )

    copied = copy_to_program_slot(
        client, "/user/job-03-abcd.lpz", slot=3, op_timeout_sec=15.0
    )

    assert copied.destination == "/simpl/app03/job-03-abcd.lpz"
    assert copied.listed_bytes == 1664
    assert "destination=/simpl/app03/job-03-abcd.lpz" in copied.evidence
    assert "console_listed_bytes=1664" in copied.evidence
    assert client.exec_command.call_args_list[0].args == (
        "copyfile /user/job-03-abcd.lpz /simpl/app03/job-03-abcd.lpz",
    )
    assert client.exec_command.call_args_list[1].args == ("dir /simpl/app03",)


def test_console_listing_without_a_byte_length_fails_closed() -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (_listing("   [DIR]  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
        ]
    )

    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert exc_info.value.fail_stage == "stage_verify"


def test_ambiguous_duplicate_listing_entries_fail_closed() -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (
                _listing(
                    "    1664  08-18-26 09:04:12 job-03-abcd.lpz",
                    "    1665  08-18-26 09:04:13 job-03-abcd.lpz",
                ),
                "",
                0,
            ),
        ]
    )

    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert exc_info.value.fail_stage == "stage_verify"


def test_copy_failure_marker_fails_closed() -> None:
    client = _client([("Error: source not found\n", "", 0)])
    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job.lpz", slot=2)
    assert exc_info.value.fail_stage == "stage_copy"


def test_copy_nonzero_exit_fails_closed() -> None:
    client = _client([("", "", 1)])
    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job.lpz", slot=2)
    assert exc_info.value.fail_stage == "stage_copy"


def test_missing_destination_listing_fails_closed() -> None:
    client = _client([("Copy complete", "", 0), ("Directory is empty", "", 0)])
    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job.lpz", slot=2)
    assert exc_info.value.fail_stage == "stage_verify"


@pytest.mark.parametrize(
    "path", ["/program02/job.lpz", "/user/sub/job.lpz", "/user/bad name.lpz"]
)
def test_rejects_unsafe_staged_path_before_console(path: str) -> None:
    client = MagicMock()
    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, path, slot=2)
    assert exc_info.value.fail_stage == "invalid_input"
    client.exec_command.assert_not_called()


@pytest.mark.parametrize("slot", [0, 11, -1])
def test_rejects_invalid_slot_before_console(slot: int) -> None:
    client = MagicMock()
    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job.lpz", slot=slot)
    assert exc_info.value.fail_stage == "invalid_input"
    client.exec_command.assert_not_called()


ORPHAN = "chain-not-not-03-e11e1a45a5ec.lpz"


def test_an_orphan_this_product_staged_for_the_slot_is_removed_before_progload() -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (_listing(f"    1635  10-23-26 01:27:45 {ORPHAN}",
                      "    1664  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
            ("", "", 0),
            (_listing("    1664  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
        ]
    )

    copied = copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert copied.removed_orphans == (ORPHAN,)
    assert f"removed_orphans={ORPHAN}" in copied.evidence
    assert client.exec_command.call_args_list[2].args == (f"del /simpl/app03/{ORPHAN}",)


def test_the_loaded_programs_own_source_archive_is_removed_before_progload() -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (_listing("     890  12-02-26 10:21:00 AndGate.bin",
                      "     826  12-02-26 10:21:00 AndGate_archive.zip",
                      "    1664  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
            ("", "", 0),
            (_listing("     890  12-02-26 10:21:00 AndGate.bin",
                      "    1664  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
        ]
    )

    copied = copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert copied.removed_orphans == ("AndGate_archive.zip",)
    assert client.exec_command.call_args_list[2].args == ("del /simpl/app03/AndGate_archive.zip",)


def test_a_source_archive_without_its_program_image_is_never_removed() -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (_listing("     890  12-02-26 10:21:00 Other.bin",
                      "     826  12-02-26 10:21:00 AndGate_archive.zip",
                      "    1664  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
        ]
    )

    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert exc_info.value.fail_stage == "stage_conflict"
    assert all(not c.args[0].startswith("del ") for c in client.exec_command.call_args_list)


@pytest.mark.parametrize(
    "name",
    [
        "Customer Program.lpz",
        "chain-not-not-04-e11e1a45a5ec.lpz",
        "chain-not-not-03-e11e1a45a5.lpz",
        "NodeLoader.cpz",
        "update.zip",
    ],
)
def test_an_archive_this_product_did_not_stage_for_the_slot_is_never_removed(name: str) -> None:
    client = _client(
        [
            ("Copy complete\n", "", 0),
            (_listing(f"    1635  10-23-26 01:27:45 {name}",
                      "    1664  08-18-26 09:04:12 job-03-abcd.lpz"), "", 0),
        ]
    )

    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert exc_info.value.fail_stage == "stage_conflict"
    assert all(not c.args[0].startswith("del ") for c in client.exec_command.call_args_list)


def test_an_orphan_that_survives_its_delete_refuses_before_progload() -> None:
    listing = _listing(f"    1635  10-23-26 01:27:45 {ORPHAN}",
                       "    1664  08-18-26 09:04:12 job-03-abcd.lpz")
    client = _client([("Copy complete\n", "", 0), (listing, "", 0), ("", "", 0), (listing, "", 0)])

    with pytest.raises(UploadError) as exc_info:
        copy_to_program_slot(client, "/user/job-03-abcd.lpz", slot=3)

    assert exc_info.value.fail_stage == "stage_conflict"
