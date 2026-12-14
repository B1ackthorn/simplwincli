from datetime import datetime
import os
from types import SimpleNamespace

import pytest

from simplwin_authoring import ide_save
from simplwin_project.ide_archive import ArchiveFile


@pytest.fixture
def save_files(tmp_path, monkeypatch):
    data = b"[\r\nObjTp=FSgntr\r\nSgntr=UserMacro\r\n]\r\n"
    stamp = datetime(2020, 1, 2)
    source = ArchiveFile("Example.umc", data, stamp)
    companion = ArchiveFile("Example.zip", b"archive", stamp)
    monkeypatch.setattr(ide_save, "_save_files", lambda *a, **kw: (SimpleNamespace(source=source, dependencies=[]), [companion]))
    real = tmp_path / "real"
    (real / "outputs").mkdir(parents=True)
    alias = tmp_path / "alias"
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(real), str(alias))
    else:
        alias.symlink_to(real, target_is_directory=True)
    return alias / "outputs", source, companion


def test_save_publishes_under_an_aliased_ancestor(save_files):
    parent, source, companion = save_files
    target = parent / "saved"
    ide_save.save_locked_document(None, None, None, source.name, source.data, target)
    assert (target / source.name).read_bytes() == source.data
    assert (target / companion.name).read_bytes() == companion.data
    with pytest.raises(ide_save.AuthoringError):
        ide_save.save_locked_document(None, None, None, source.name, source.data, target)


@pytest.mark.parametrize("replace_companion", [False, pytest.param(True, marks=pytest.mark.skipif(
    os.name == "nt", reason="Windows refuses to replace the published file while it is held open"))])
def test_save_as_rolls_back_only_its_own_files(save_files, monkeypatch, replace_companion):
    parent, source, companion = save_files
    target = parent / source.name
    publish = ide_save.publish_new
    monkeypatch.setattr(ide_save, "_require_roundtrip", lambda data: None)

    def race(staged, destination):
        if destination.name == source.name:
            if replace_companion:
                replacement = parent / "replacement"
                replacement.write_bytes(b"new owner")
                replacement.replace(parent / companion.name)
            destination.write_bytes(b"existing")
        publish(staged, destination)

    monkeypatch.setattr(ide_save, "publish_new", race)
    with pytest.raises(ide_save.AuthoringError, match="without replacement"):
        ide_save.publish_save_as(None, None, None, None, target, source.data)
    assert target.read_bytes() == b"existing"
    if replace_companion:
        assert (parent / companion.name).read_bytes() == b"new owner"
    else:
        assert not (parent / companion.name).exists()
