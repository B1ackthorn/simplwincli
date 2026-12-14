from __future__ import annotations

import ctypes
import errno
import multiprocessing
import os
import time
from types import SimpleNamespace

import pytest

from simplwin_fsio import (
    create_exclusive,
    pid_alive,
    publish_new,
    retry_sharing,
    sync_dir,
    sync_file,
    write_atomic,
)
from simplwin_fsio import _platform, _sharing, files

from . import _workers

CTX = multiprocessing.get_context("spawn")


class _SharingViolation(PermissionError):
    winerror = 32


def test_write_atomic_creates_and_replaces(tmp_path):
    target = tmp_path / "state.json"
    write_atomic(target, b"one")
    write_atomic(target, b"two")
    assert target.read_bytes() == b"two"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o600


def test_write_atomic_expect_new_refuses_an_existing_file(tmp_path):
    target = tmp_path / "state.json"
    write_atomic(target, b"one", expect_new=True)
    with pytest.raises(FileExistsError):
        write_atomic(target, b"two", expect_new=True)
    assert target.read_bytes() == b"one"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_write_atomic_failure_leaves_target_and_no_temp(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    write_atomic(target, b"old")

    def refuse(src, dst):
        raise OSError(errno.EIO, "boom")

    monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(OSError):
        write_atomic(target, b"new")
    assert target.read_bytes() == b"old"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_write_atomic_retries_sharing_violations(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    real, failures = os.replace, []

    def flaky(src, dst):
        if len(failures) < 3:
            failures.append(1)
            raise _SharingViolation(13, "in use")
        real(src, dst)

    monkeypatch.setattr(os, "replace", flaky)
    write_atomic(target, b"data")
    assert target.read_bytes() == b"data" and len(failures) == 3


def test_write_atomic_never_exposes_a_torn_file(tmp_path):
    target, ready = tmp_path / "state", tmp_path / "ready"
    write_atomic(target, b"A" * 4096)
    writer = CTX.Process(target=_workers.replace_forever, args=(str(target), str(ready)))
    writer.start()
    try:
        deadline = time.monotonic() + 20
        while not ready.exists():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        whole, deadline = 0, time.monotonic() + 20
        while whole < 500 and time.monotonic() < deadline:
            try:
                data = target.read_bytes()
            except PermissionError:
                # Windows refuses an open while the name is being replaced.
                if os.name != "nt":
                    raise
                continue
            assert len(data) == 4096 and len(set(data)) == 1
            whole += 1
        assert whole
    finally:
        writer.kill()
        writer.join()


def test_create_exclusive(tmp_path):
    target = tmp_path / "x"
    create_exclusive(target, b"payload")
    assert target.read_bytes() == b"payload"
    with pytest.raises(FileExistsError):
        create_exclusive(target, b"other")
    assert target.read_bytes() == b"payload"
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o600


def test_publish_new_moves_the_file(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.write_text("body")
    publish_new(src, dst)
    assert dst.read_text() == "body" and not src.exists()


def test_publish_new_refuses_an_existing_target_and_keeps_the_source(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.write_text("new")
    dst.write_text("old")
    with pytest.raises(FileExistsError):
        publish_new(src, dst)
    assert dst.read_text() == "old" and src.read_text() == "new"


def test_publish_new_windows_path_uses_rename(tmp_path, monkeypatch):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.write_text("body")
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    publish_new(src, dst)
    assert dst.read_text() == "body" and not src.exists()


def test_publish_new_macos_directory_uses_exclusive_rename(tmp_path, monkeypatch):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    dst.mkdir()

    def rename(source, destination, flags):
        assert (source, destination, flags) == (os.fsencode(src), os.fsencode(dst), 4)
        if dst.exists():
            ctypes.set_errno(errno.EEXIST)
            return -1
        os.rename(src, dst)
        return 0

    monkeypatch.setattr(_platform, "is_windows", lambda: False)
    monkeypatch.setattr(_platform, "is_macos", lambda: True)
    monkeypatch.setattr(ctypes, "CDLL", lambda *_args, **_kwargs: SimpleNamespace(renamex_np=rename))
    with pytest.raises(FileExistsError):
        publish_new(src, dst)
    assert src.is_dir() and dst.is_dir()
    dst.rmdir()
    publish_new(src, dst)
    assert dst.is_dir() and not src.exists()


def test_exactly_one_racing_publisher_wins(tmp_path):
    src_dir, results = tmp_path / "src", tmp_path / "results"
    src_dir.mkdir()
    results.mkdir()
    dst = tmp_path / "dst"
    processes = [
        CTX.Process(target=_workers.publish, args=(str(src_dir), str(dst), f"p{i}", str(results)))
        for i in range(8)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(60)
        assert process.exitcode == 0
    outcomes = {p.name: p.read_text() for p in results.iterdir()}
    winners = [name for name, outcome in outcomes.items() if outcome == "won"]
    assert len(outcomes) == 8 and len(winners) == 1
    assert dst.read_text() == winners[0]


def test_sync_helpers(tmp_path):
    target = tmp_path / "f"
    with open(target, "wb") as stream:
        stream.write(b"x")
        stream.flush()
        sync_file(stream.fileno())
    sync_dir(tmp_path)


def test_sync_dir_is_a_no_op_on_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    sync_dir(tmp_path / "does-not-exist")


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot flush a directory")
def test_sync_dir_tolerates_unsupported_filesystems(tmp_path, monkeypatch):
    def unsupported(fd):
        raise OSError(errno.EINVAL, "no")

    monkeypatch.setattr(files, "sync_file", unsupported)
    sync_dir(tmp_path)
    monkeypatch.setattr(files, "sync_file", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "io")))
    with pytest.raises(OSError):
        sync_dir(tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX directory descriptor")
def test_sync_open_directory_tolerates_unsupported_flush_and_leaves_it_open(tmp_path, monkeypatch):
    calls = []

    def unsupported(fd):
        calls.append(os.fstat(fd))
        raise OSError(errno.EINVAL, "unsupported")

    monkeypatch.setattr(files, "sync_file", unsupported)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        sync_dir(fd)
        assert len(calls) == 1 and os.path.samestat(calls[0], os.fstat(fd))
    finally:
        os.close(fd)


def test_sync_file_uses_full_fsync_where_present(tmp_path, monkeypatch):
    calls = []

    class FakeFcntl:
        F_FULLFSYNC = 51

        @staticmethod
        def fcntl(fd, op):
            calls.append(op)

    monkeypatch.setattr(files, "fcntl", FakeFcntl)
    monkeypatch.setattr(os, "fsync", lambda fd: calls.append("fsync"))
    sync_file(0)
    assert calls == [51]


def test_retry_sharing_retries_then_succeeds():
    attempts = []

    def fn():
        attempts.append(1)
        if len(attempts) < 4:
            raise _SharingViolation(13, "in use")
        return "ok"

    assert retry_sharing(fn, timeout=5) == "ok" and len(attempts) == 4


def test_retry_sharing_gives_up_at_the_deadline():
    attempts = []

    def fn():
        attempts.append(1)
        raise _SharingViolation(13, "in use")

    with pytest.raises(_SharingViolation):
        retry_sharing(fn, timeout=0.05)
    assert len(attempts) > 1


def test_retry_sharing_propagates_a_posix_permission_error_at_once(monkeypatch):
    monkeypatch.setattr(_platform, "is_windows", lambda: False)
    attempts = []

    def fn():
        attempts.append(1)
        raise PermissionError(errno.EACCES, "denied")

    with pytest.raises(PermissionError):
        retry_sharing(fn, timeout=5)
    assert attempts == [1]


def test_retry_sharing_retries_what_a_failed_open_raises_on_windows(monkeypatch):
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    attempts = []

    def fn():
        attempts.append(1)
        if len(attempts) < 3:
            raise PermissionError(errno.EACCES, "Permission denied")
        return "ok"

    assert retry_sharing(fn, timeout=5) == "ok" and len(attempts) == 3


@pytest.mark.parametrize(
    "error",
    (FileNotFoundError(errno.ENOENT, "missing"), type("E", (OSError,), {"winerror": 3})(errno.EACCES, "path")),
)
def test_retry_sharing_propagates_other_errors_at_once_on_windows(monkeypatch, error):
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    attempts = []

    def fn():
        attempts.append(1)
        raise error

    with pytest.raises(OSError):
        retry_sharing(fn, timeout=5)
    assert attempts == [1]


@pytest.mark.parametrize("code", sorted(_sharing.SHARING_WINERRORS))
def test_every_sharing_winerror_is_retried(code):
    error = type("E", (OSError,), {"winerror": code})
    assert _sharing.is_sharing_error(error(13, "x"))


def test_pid_alive_for_self_and_dead_child():
    assert pid_alive(os.getpid())
    assert not pid_alive(0) and not pid_alive(-5)
    child = CTX.Process(target=_workers.pid, args=(os.devnull,))
    child.start()
    child.join()
    assert not pid_alive(child.pid)


def test_pid_alive_sends_no_signal_on_windows(monkeypatch):
    called = []
    monkeypatch.setattr(os, "kill", lambda *a: called.append(a))
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    monkeypatch.setattr("simplwin_fsio.process._windows_pid_alive", lambda pid: pid == 7)
    assert pid_alive(7) and not pid_alive(8)
    assert called == []


@pytest.mark.skipif(os.name == "nt", reason="Windows queries the process and sends no signal")
def test_pid_alive_treats_a_foreign_process_as_alive(monkeypatch):
    def denied(pid, sig):
        raise PermissionError

    monkeypatch.setattr(os, "kill", denied)
    assert pid_alive(12345)


def test_pid_alive_rejects_out_of_range_pids():
    assert not pid_alive(2**80)
