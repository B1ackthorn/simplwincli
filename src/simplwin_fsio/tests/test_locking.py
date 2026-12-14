from __future__ import annotations

import multiprocessing
import os
import sys
import time
from pathlib import Path

import pytest

from simplwin_fsio import FileLock, LockTimeout, lock_held, lock_path_for
from simplwin_fsio import _platform, locking

from . import _workers

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses fork-free spawn but POSIX signals")
CTX = multiprocessing.get_context("spawn")


def _wait_for(path: Path, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.02)


def _spawn(target, *args) -> multiprocessing.Process:
    process = CTX.Process(target=target, args=args)
    process.start()
    return process


def test_lock_is_exclusive_within_a_process(tmp_path):
    target = tmp_path / "a.lock"
    with FileLock(target):
        with pytest.raises(LockTimeout):
            FileLock(target, timeout=0).acquire()
    FileLock(target, timeout=0).acquire().release()


def test_shared_locks_coexist_and_block_exclusive(tmp_path):
    target = tmp_path / "a.lock"
    with FileLock(target, shared=True), FileLock(target, shared=True, timeout=0):
        with pytest.raises(LockTimeout):
            FileLock(target, timeout=0).acquire()


def test_timed_acquire_waits_then_fails(tmp_path):
    target = tmp_path / "a.lock"
    with FileLock(target):
        started = time.monotonic()
        with pytest.raises(LockTimeout):
            FileLock(target, timeout=0.2).acquire()
        assert time.monotonic() - started >= 0.2


def test_timed_acquire_succeeds_when_released(tmp_path):
    import threading

    target = tmp_path / "a.lock"
    holder = FileLock(target).acquire()
    threading.Timer(0.1, holder.release).start()
    with FileLock(target, timeout=5):
        pass


def test_blocking_acquire_waits_for_release(tmp_path):
    import threading

    target = tmp_path / "a.lock"
    holder = FileLock(target).acquire()
    threading.Timer(0.1, holder.release).start()
    with FileLock(target):
        pass


def test_release_is_idempotent_and_fd_requires_a_held_lock(tmp_path):
    lock = FileLock(tmp_path / "a.lock")
    with pytest.raises(ValueError):
        lock.fd
    lock.acquire()
    assert lock.held and lock.fd >= 0
    lock.release()
    lock.release()
    assert not lock.held


def test_double_acquire_is_refused(tmp_path):
    lock = FileLock(tmp_path / "a.lock").acquire()
    with pytest.raises(RuntimeError):
        lock.acquire()
    lock.release()


def test_failed_acquire_leaks_no_descriptor(tmp_path):
    target = tmp_path / "a.lock"
    before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
    with FileLock(target):
        for _ in range(20):
            with pytest.raises(LockTimeout):
                FileLock(target, timeout=0).acquire()
    if before is not None:
        assert len(os.listdir("/proc/self/fd")) == before


def test_create_false_requires_an_existing_file(tmp_path):
    target = tmp_path / "missing.lock"
    with pytest.raises(FileNotFoundError):
        FileLock(target, create=False).acquire()
    assert not target.exists()
    assert lock_held(target) is False


def test_created_file_is_private(tmp_path):
    target = tmp_path / "a.lock"
    FileLock(target).acquire().release()
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlink_is_refused_unless_followed(tmp_path):
    real = tmp_path / "real"
    real.write_text("")
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(OSError):
        FileLock(link).acquire()
    FileLock(link, follow_symlinks=True).acquire().release()


def test_lock_held_probe(tmp_path):
    target = tmp_path / "a.lock"
    target.write_text("")
    assert lock_held(target) is False
    with FileLock(target):
        assert lock_held(target) is True
    with FileLock(target, shared=True):
        assert lock_held(target) is False
    assert lock_held(target) is False


def test_lock_path_for_follows_the_platform(tmp_path, monkeypatch):
    data = tmp_path / "ledger.json"
    monkeypatch.setattr(_platform, "is_windows", lambda: False)
    assert lock_path_for(data) == data
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    assert lock_path_for(data) == tmp_path / "ledger.json.lock"


def test_second_process_fails_at_once(tmp_path):
    target, ready, result = tmp_path / "a.lock", tmp_path / "ready", tmp_path / "result"
    holder = _spawn(_workers.hold, str(target), str(ready))
    try:
        _wait_for(ready)
        child = _spawn(_workers.try_lock, str(target), str(result))
        child.join(30)
        assert result.read_text() == "timeout"
        assert lock_held(target) is True
    finally:
        holder.kill()
        holder.join()


def test_shared_holder_admits_a_shared_process_only(tmp_path):
    target, ready = tmp_path / "a.lock", tmp_path / "ready"
    holder = _spawn(_workers.hold, str(target), str(ready), True)
    try:
        _wait_for(ready)
        for shared, expected in ((True, "acquired"), (False, "timeout")):
            result = tmp_path / f"result-{shared}"
            _spawn(_workers.try_lock, str(target), str(result), shared).join(30)
            assert result.read_text() == expected
    finally:
        holder.kill()
        holder.join()


def test_killed_holder_releases_its_lock(tmp_path):
    target, ready, result = tmp_path / "a.lock", tmp_path / "ready", tmp_path / "result"
    holder = _spawn(_workers.hold, str(target), str(ready))
    _wait_for(ready)
    assert lock_held(target) is True
    holder.kill()
    holder.join()
    assert lock_held(target) is False
    _spawn(_workers.try_lock, str(target), str(result)).join(30)
    assert result.read_text() == "acquired"


def test_no_lost_updates_under_concurrent_writers(tmp_path):
    target, counter = tmp_path / "a.lock", tmp_path / "counter"
    workers, rounds = 4, 25
    processes = [_spawn(_workers.count, str(target), str(counter), rounds) for _ in range(workers)]
    for process in processes:
        process.join(120)
        assert process.exitcode == 0
    assert int(counter.read_text()) == workers * rounds


class _FakeKernel32:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def LockFileEx(self, handle, flags, reserved, low, high, overlapped):
        self.calls.append((handle, flags, low, high))
        return self.results.pop(0)


class _FakeCtypes:
    def __init__(self, errors):
        self.errors = list(errors)

    def get_last_error(self):
        return self.errors.pop(0)

    def byref(self, value):
        return value

    def WinError(self, code):
        return OSError(f"WinError {code}")


class _FakeMsvcrt:
    @staticmethod
    def get_osfhandle(fd):
        return 1000 + fd


@pytest.fixture
def windows_backend(monkeypatch):
    def install(results, errors):
        kernel32 = _FakeKernel32(results)
        monkeypatch.setattr(locking, "fcntl", None)
        monkeypatch.setattr(locking, "_kernel32", lambda: kernel32)
        monkeypatch.setattr(locking, "_overlapped_type", lambda: type("O", (), {}))
        monkeypatch.setitem(sys.modules, "msvcrt", _FakeMsvcrt)
        monkeypatch.setitem(sys.modules, "ctypes", _FakeCtypes(errors))
        return kernel32

    return install


def test_windows_backend_requests_the_right_flags(tmp_path, windows_backend):
    kernel32 = windows_backend([True, True, True], [])
    with FileLock(tmp_path / "a.lock", timeout=0), FileLock(tmp_path / "b.lock", shared=True), FileLock(
        tmp_path / "c.lock"
    ):
        pass
    exclusive_nb, shared_blocking, exclusive_blocking = (call[1] for call in kernel32.calls)
    assert exclusive_nb == 0x2 | 0x1
    assert shared_blocking == 0
    assert exclusive_blocking == 0x2
    assert all(call[2] == 1 and call[3] == 0 for call in kernel32.calls)


def test_windows_backend_maps_lock_violation_to_timeout(tmp_path, windows_backend):
    windows_backend([False], [33])
    with pytest.raises(LockTimeout):
        FileLock(tmp_path / "a.lock", timeout=0).acquire()


def test_windows_backend_raises_other_errors(tmp_path, windows_backend):
    windows_backend([False], [5])
    with pytest.raises(OSError, match="WinError 5"):
        FileLock(tmp_path / "a.lock", timeout=0).acquire()


def test_sidecar_lock_path_is_a_neighbour_on_every_system(tmp_path):
    from simplwin_fsio import sidecar_lock_path

    assert sidecar_lock_path(tmp_path / "store.json") == tmp_path / "store.json.lock"


@posix_only
def test_read_only_lock_opens_a_read_only_file(tmp_path):
    target = tmp_path / "a"
    target.write_bytes(b"x")
    target.chmod(0o400)
    with FileLock(target, read_only=True, create=False, extra_flags=os.O_NONBLOCK) as lock:
        assert os.read(lock.fd, 1) == b"x"
