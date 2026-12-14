import os
from pathlib import Path

import pytest

from simpl_compiler import confined_input as confined


@pytest.mark.parametrize("relative", ["../outside", "nested/../../outside", "/outside", r"C:\outside", r"\outside", "./file", "a//file"])
def test_nonrelative_or_unnormalized_names_cannot_escape_the_root(tmp_path: Path, relative: str) -> None:
    with pytest.raises(confined.ConfinementError):
        confined.read_confined_regular_file(tmp_path, relative)


def test_absolute_path_does_not_read_an_existing_outside_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside")
    with pytest.raises(confined.ConfinementError):
        confined.read_confined_regular_file(root, str(outside))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs require POSIX")
def test_fifo_is_refused_without_opening_or_waiting_for_a_writer(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "fifo")
    assert confined.read_confined_regular_file(tmp_path, "fifo") is None


def test_oversized_sparse_file_is_refused_before_reading(tmp_path: Path, monkeypatch) -> None:
    with (tmp_path / "large").open("wb") as handle:
        handle.truncate(1024 * 1024 * 1024)
    monkeypatch.setattr(confined.os, "read", lambda *_: pytest.fail("oversized input must not be read"))
    with pytest.raises(confined.ConfinedInputLimitError):
        confined.read_confined_regular_file(tmp_path, "large", maximum=16)


def test_read_stays_bounded_if_a_file_grows_after_open(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "growing"
    path.write_bytes(b"small")
    original = os.read
    requested = []

    def grow(descriptor, size):
        requested.append(size)
        if len(requested) == 1:
            with path.open("ab") as handle:
                handle.write(b"x" * 64)
        return original(descriptor, size)

    monkeypatch.setattr(confined.os, "read", grow)
    with pytest.raises(confined.ConfinedInputLimitError):
        confined.read_confined_regular_file(tmp_path, "growing", maximum=16)
    assert requested == [17]


def test_same_size_mutation_during_read_is_not_a_coherent_input(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "changing"
    path.write_bytes(b"before")
    original = os.read

    def change(descriptor, size):
        result = original(descriptor, size)
        if result:
            path.write_bytes(b"after!")
            os.utime(path, ns=(1, 1))
        return result

    monkeypatch.setattr(confined.os, "read", change)
    assert confined.read_confined_regular_file(tmp_path, "changing", maximum=16) is None


def test_literal_discovery_is_case_insensitive_and_optionally_nonrecursive(tmp_path: Path) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "[Vendor].CLZ").write_bytes(b"root")
    (tmp_path / "nested" / "[Vendor].clz").write_bytes(b"nested")
    (tmp_path / "V.clz").write_bytes(b"not a literal match")
    assert list(confined.iter_confined_relative_paths(tmp_path, "[vendor].clz", recursive=False)) == [Path("[Vendor].CLZ")]
    assert set(confined.iter_confined_relative_paths(tmp_path, "[vendor].clz")) == {
        Path("[Vendor].CLZ"), Path("nested/[Vendor].clz"),
    }


@pytest.mark.parametrize("limit", ["MAX_SEARCH_ENTRIES", "MAX_SEARCH_DEPTH"])
def test_discovery_is_bounded(tmp_path: Path, monkeypatch, limit: str) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "input.clz").write_bytes(b"data")
    monkeypatch.setattr(confined, limit, 0)
    with pytest.raises(confined.ConfinedInputLimitError):
        list(confined.iter_confined_relative_paths(tmp_path, "input.clz"))


@pytest.mark.skipif(os.name == "nt", reason="emulates Windows handles with POSIX descriptors")
def test_windows_confined_handles_read_and_create_without_following_reparse_points(tmp_path, monkeypatch):
    import ctypes
    import stat
    import sys
    from types import SimpleNamespace
    from unittest.mock import Mock

    from simpl_compiler import _windows_confined as win

    parent = tmp_path / "nested"
    parent.mkdir()
    leaf = parent / "é.bin"
    payload = b"\x1a\r\nbytes"
    leaf.write_bytes(payload)
    root_handles = set()

    def open_root(path, access, share, security, disposition, flags, template):
        assert Path(path) == tmp_path and flags == 0x02200000 and disposition == 3
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        root_handles.add(fd)
        return fd

    def nt_create(result, access, attributes, io_status, size, file_attrs, share, disposition, options, ea, length):
        obj = ctypes.cast(attributes, ctypes.POINTER(win._ObjectAttributes)).contents
        name = obj.name.contents
        assert obj.root in root_handles and obj.attributes == 0x1040
        assert name.length == len(name.buffer.encode("utf-16-le")) and options == 0x200060
        if name.buffer == "linked\\leaf":
            return -1
        flags = os.O_RDONLY if disposition == 1 else os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(name.buffer.replace("\\", "/"), flags | os.O_NOFOLLOW, 0o600, dir_fd=obj.root)
        ctypes.cast(result, ctypes.POINTER(ctypes.c_void_p))[0] = fd
        return 0

    def fstat(fd):
        info = os.fstat(fd)
        attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT if reject_handle else 0
        return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=attributes)

    reject_handle = False
    monkeypatch.setattr(confined, "_WINDOWS", True)
    monkeypatch.setitem(sys.modules, "_winapi", SimpleNamespace(CreateFile=open_root, OPEN_EXISTING=3, CloseHandle=os.close))
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(open_osfhandle=lambda h, flags: h, get_osfhandle=lambda fd: fd))
    monkeypatch.setattr(win, "os", SimpleNamespace(O_BINARY=0, O_RDONLY=os.O_RDONLY, O_WRONLY=os.O_WRONLY, close=os.close, fstat=fstat))
    nt = SimpleNamespace(NtCreateFile=Mock(side_effect=nt_create), RtlNtStatusToDosError=Mock(return_value=5))
    monkeypatch.setattr(win, "_ntdll", win._ntdll.__wrapped__)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name: nt, raising=False)
    monkeypatch.setattr(ctypes, "WinError", lambda code: PermissionError(code, "reparse point"), raising=False)

    assert confined.read_confined_regular_file(tmp_path, "nested/é.bin").payload == payload
    assert confined.read_confined_regular_file(tmp_path, "linked/leaf") is None
    with confined.confined_directory(tmp_path) as directory:
        with confined.create_confined_file(directory, "new.dll") as stream:
            stream.write(payload)
        with pytest.raises(FileExistsError):
            confined.create_confined_file(directory, "new.dll")
    assert (tmp_path / "new.dll").read_bytes() == payload
    reject_handle = True
    assert confined.read_confined_regular_file(tmp_path, "nested/é.bin") is None
