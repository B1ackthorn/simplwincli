import os
import subprocess

import pytest

from simplwin_fsio import privacy


@pytest.mark.parametrize(("owner", "entries", "accepted"), [
    ("user", [(0, "user")], True),
    ("user", [(0, "user"), (0, "S-1-5-18"), (0, "S-1-5-32-544")], True),
    ("user", [(0, "user"), (1, "other")], True),
    ("other", [(0, "user")], False),
    ("user", [(0, "user"), (0, "other")], False),
    ("user", [(0, "user"), (5, "other")], False),
    ("user", [], False),
])
def test_only_the_owner_and_windows_system_administrators_can_have_access(owner, entries, accepted):
    assert privacy._private_acl(owner, "user", entries) is accepted


def test_the_checked_handle_supplies_the_bytes(tmp_path, monkeypatch):
    path = tmp_path / "input"
    path.write_bytes(b"fixture")
    monkeypatch.setattr(privacy._platform, "is_windows", lambda: True)
    checked = []
    monkeypatch.setattr(privacy, "_windows_private", lambda fd: checked.append(fd) or True)
    with privacy.private_input(path, label="input") as stream:
        assert checked == [stream.fileno()]
        assert stream.read() == b"fixture"


@pytest.mark.skipif(os.name != "nt", reason="Windows file security descriptor")
def test_windows_reads_the_owner_and_acl_on_the_open_file(tmp_path):
    path = tmp_path / "input"
    from simplwin_fsio import write_atomic

    write_atomic(path, b"fixture", expect_new=True)
    with privacy.private_input(path, label="input") as stream:
        assert stream.read() == b"fixture"
    subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:R"], capture_output=True, check=True)
    with pytest.raises(privacy.PrivateFileError):
        with privacy.private_input(path, label="input"):
            pytest.fail("a readable-by-everyone file was accepted")


def test_private_creation_preserves_existing_content(tmp_path):
    path = tmp_path / "file"
    with os.fdopen(privacy.create_private(path), "wb") as stream:
        stream.write(b"first")
    with pytest.raises(FileExistsError):
        privacy.create_private(path)
    with privacy.private_input(path, label="new file") as stream:
        assert stream.read() == b"first"


def test_a_private_atomic_write_is_refused_without_safe_creation(tmp_path, monkeypatch):
    from simplwin_fsio import files

    def refuse(*args, **kwargs):
        raise PermissionError("private file unavailable")

    monkeypatch.setattr(files, "create_private", refuse)
    path = tmp_path / "result"
    with pytest.raises(PermissionError):
        files.write_atomic(path, b"fixture", expect_new=True)
    assert not list(tmp_path.iterdir())
