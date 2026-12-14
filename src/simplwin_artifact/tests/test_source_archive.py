from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
import zipfile

from jsonschema import Draft202012Validator
import pytest

from simpl_compiler import product_cli
from simplwin_artifact import compare_lpz

SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "artifact-diff-v1.schema.json"
STAMP = (2026, 1, 2, 3, 4, 0)
LATER = (2026, 1, 2, 3, 5, 0)


def _zip(members: dict[str, bytes], stamp: tuple[int, ...] = STAMP, *, comment: bytes = b"") -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
        archive.comment = comment
    return output.getvalue()


def _lpz(path: Path, inner: bytes) -> Path:
    path.write_bytes(_zip({"Room.cdm": b"table", "Room_archive.zip": inner}))
    return path


SOURCE = {"Room.smw": b"[\r\nVersion=1\r\n]\r\n", "Room_Manifest.arcv": b"Room.smw\r\n"}


def _report(tmp_path: Path, before: bytes, after: bytes) -> tuple[dict, dict]:
    report = compare_lpz(_lpz(tmp_path / "before.lpz", before), _lpz(tmp_path / "after.lpz", after))
    Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8"))).validate(report)
    return report, next(row for row in report["entries"]["reports"] if row["name"] == "Room_archive.zip")


def test_a_rebuild_that_only_restamps_the_source_archive_is_rebuild_variance(tmp_path: Path) -> None:
    report, row = _report(tmp_path, _zip(SOURCE), _zip(SOURCE, LATER))

    assert report["status"] == row["status"] == "classified-rebuild-variance-only"
    assert row["parser"] == "source-archive/v1"
    assert row["timestamp_changed_members"] == sorted(SOURCE) and row["changed_members"] == []


@pytest.mark.parametrize(("members", "field", "names"), [
    ({**SOURCE, "Room.smw": b"[\r\nVersion=2\r\n]\r\n"}, "changed_members", ["Room.smw"]),
    ({**SOURCE, "Extra.umc": b"x"}, "added_members", ["Extra.umc"]),
    ({"Room.smw": SOURCE["Room.smw"]}, "removed_members", ["Room_Manifest.arcv"]),
])
def test_a_changed_source_member_is_a_difference(tmp_path: Path, members, field, names) -> None:
    report, row = _report(tmp_path, _zip(SOURCE), _zip(members, LATER))

    assert report["status"] == row["status"] == "different"
    assert row[field] == names


def test_a_change_outside_members_and_stamps_stays_unclassified(tmp_path: Path) -> None:
    report, row = _report(tmp_path, _zip(SOURCE), _zip(SOURCE) + b"\x00")

    assert report["status"] == row["status"] == "unclassified"


def test_the_cli_compares_two_archives(tmp_path: Path, capsys) -> None:
    before = _lpz(tmp_path / "before.lpz", _zip(SOURCE))
    after = _lpz(tmp_path / "after.lpz", _zip(SOURCE, LATER))

    assert product_cli.main(["compare", "--before-lpz", str(before), "--after-lpz", str(after)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "classified-rebuild-variance-only"
