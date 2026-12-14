from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from simplwin_transaction.slot import SlotError, preserve


class _Sftp:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.fetched: list[str] = []

    def listdir_attr(self, remote: str):
        return [SimpleNamespace(filename=name, st_size=len(data), st_mode=0o100644) for name, data in self.files.items()]

    def get(self, remote: str, local: str) -> None:
        self.fetched.append(remote)
        Path(local).write_bytes(self.files[remote.split("/", 2)[2]])


@pytest.mark.parametrize(
    "name", ["../planted.txt", "sub/planted.txt", "..", "bad\x00name", "back\\slash", "CON", "nul.txt", "a?b", "name."]
)
def test_a_listed_name_outside_the_preserve_directory_is_refused(tmp_path: Path, name: str) -> None:
    saved = tmp_path / "work" / "saved"
    sftp = _Sftp({"program.bin": b"P", name: b"planted"})

    with pytest.raises(SlotError, match="TXN-PRESERVE-UNSAFE-NAME"):
        preserve(sftp, 1, saved)

    assert sftp.fetched == []
    assert not (tmp_path / "work" / "planted.txt").exists()


def test_an_absolute_listed_name_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.txt"
    sftp = _Sftp({str(target): b"planted"})

    with pytest.raises(SlotError, match="TXN-PRESERVE-UNSAFE-NAME"):
        preserve(sftp, 1, tmp_path / "saved")

    assert not target.exists()


def test_a_manifest_entry_cannot_pull_a_local_file_into_the_rollback_archive(tmp_path: Path) -> None:
    (tmp_path / "private.txt").write_bytes(b"local secret")
    sftp = _Sftp({"boot.bt": b"ManifestEntry1=../private.txt\n"})

    with pytest.raises(SlotError, match="TXN-PRESERVE-UNSAFE-NAME"):
        preserve(sftp, 1, tmp_path / "saved")

    assert not (tmp_path / "saved" / "ROLLBACK.lpz").exists()


def test_flat_names_are_preserved(tmp_path: Path) -> None:
    sftp = _Sftp({"boot.bt": b"ManifestEntry1=program.bin\n", "program.bin": b"P", "notes v2.txt": b"N"})

    receipt = preserve(sftp, 1, tmp_path / "saved")

    assert [item["name"] for item in receipt["files"]] == ["boot.bt", "notes v2.txt", "program.bin"]
    assert receipt["rollback_archive"] == "ROLLBACK.lpz" and receipt["unmanifested"] == ["boot.bt", "notes v2.txt"]


@pytest.mark.parametrize("name", ["MANIFEST.json", "rollback.LPZ", "cpz-deploy.json", "Main.BIN"])
def test_preserve_metadata_and_case_collisions_are_refused(tmp_path, name):
    sftp = _Sftp({"main.bin": b"P", name: b"X"})
    with pytest.raises(SlotError):
        preserve(sftp, 1, tmp_path / "saved")
    assert not sftp.fetched


def test_nonempty_destination_cannot_be_overwritten(tmp_path):
    saved = tmp_path / "saved"
    saved.mkdir()
    (saved / "main.bin").write_bytes(b"keep")
    with pytest.raises(SlotError):
        preserve(_Sftp({"main.bin": b"P"}), 1, saved)
    assert (saved / "main.bin").read_bytes() == b"keep"


@pytest.mark.parametrize("mode", [0o040755, 0o120777])
def test_nonregular_incumbent_cannot_be_silently_omitted(tmp_path, mode):
    sftp = _Sftp({})
    sftp.listdir_attr = lambda remote: [SimpleNamespace(filename="keep", st_size=1, st_mode=mode)]
    with pytest.raises(SlotError):
        preserve(sftp, 1, tmp_path / "saved")
    assert not sftp.fetched
