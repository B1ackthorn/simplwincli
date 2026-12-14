"""The kernel releases these file locks on close or process exit."""

from __future__ import annotations

import functools
import os
import time
from pathlib import Path
from types import TracebackType
from typing import Any

from . import _platform

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

_POLL_S = 0.01
_ERROR_LOCK_VIOLATION = 33
_LOCKFILE_FAIL_IMMEDIATELY = 0x1
_LOCKFILE_EXCLUSIVE_LOCK = 0x2
# Windows byte locks are mandatory; lock beyond EOF so ordinary readers can still read a locked file.
_RANGE_OFFSET_HIGH = 0x7FFFFFFF
_RANGE_LENGTH = 1


class LockTimeout(BlockingIOError):
    """The lock stayed held by someone else for the whole wait."""


def sidecar_lock_path(path: Path | str) -> Path:
    """Use a sidecar for atomically replaced data files because a rename changes the locked file's identity."""

    path = Path(path)
    return path.with_name(path.name + ".lock")


def lock_path_for(path: Path | str) -> Path:
    """Use the data file on POSIX for compatibility with existing lockers, and a sidecar on Windows."""

    path = Path(path)
    if _platform.is_windows():
        return path.with_name(path.name + ".lock")
    return path


class FileLock:
    """Each acquisition opens a separate handle so threads in the same process also contend for the lock."""

    def __init__(
        self,
        path: Path | str,
        *,
        shared: bool = False,
        timeout: float | None = None,
        create: bool = True,
        follow_symlinks: bool = False,
        mode: int = 0o600,
        read_only: bool = False,
        extra_flags: int = 0,
    ) -> None:
        self.path = Path(path)
        self.shared = shared
        self.timeout = timeout
        self._create = create
        self._follow = follow_symlinks
        self._mode = mode
        self._read_only = read_only
        self._extra_flags = extra_flags
        self._fd: int | None = None

    @property
    def fd(self) -> int:
        if self._fd is None:
            raise ValueError("lock is not held")
        return self._fd

    @property
    def held(self) -> bool:
        return self._fd is not None

    def acquire(self) -> "FileLock":
        if self._fd is not None:
            raise RuntimeError("lock is already held")
        flags = (os.O_RDONLY if self._read_only else os.O_RDWR) | getattr(os, "O_BINARY", 0) | self._extra_flags
        if self._create:
            flags |= os.O_CREAT
        if not self._follow:
            flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, self._mode)
        try:
            _lock_fd(fd, self.shared, self.timeout)
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)

    def __enter__(self) -> "FileLock":
        return self.acquire()

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.release()


def lock_held(path: Path | str) -> bool:
    """Probe for an exclusive lock with a shared lock so concurrent probes cannot block each other."""

    probe = FileLock(path, shared=True, timeout=0, create=False)
    try:
        probe.acquire()
    except FileNotFoundError:
        return False
    except LockTimeout:
        return True
    probe.release()
    return False


def _lock_fd(fd: int, shared: bool, timeout: float | None) -> None:
    attempt = _windows_attempt if fcntl is None else _posix_attempt
    if timeout is None:
        attempt(fd, shared, wait=True)
        return
    deadline = time.monotonic() + timeout
    while not attempt(fd, shared, wait=False):
        if time.monotonic() >= deadline:
            raise LockTimeout(f"lock still held after {timeout:g} s")
        time.sleep(min(_POLL_S, max(deadline - time.monotonic(), 0)))


def _posix_attempt(fd: int, shared: bool, *, wait: bool) -> bool:
    operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    if not wait:
        operation |= fcntl.LOCK_NB
    try:
        fcntl.flock(fd, operation)
    except BlockingIOError:
        return False
    return True


def _windows_attempt(fd: int, shared: bool, *, wait: bool) -> bool:
    import ctypes
    import msvcrt

    kernel32 = _kernel32()
    flags = 0 if shared else _LOCKFILE_EXCLUSIVE_LOCK
    if not wait:
        flags |= _LOCKFILE_FAIL_IMMEDIATELY
    overlapped = _overlapped_type()()
    overlapped.OffsetHigh = _RANGE_OFFSET_HIGH
    handle = msvcrt.get_osfhandle(fd)
    if kernel32.LockFileEx(handle, flags, 0, _RANGE_LENGTH, 0, ctypes.byref(overlapped)):
        return True
    error = ctypes.get_last_error()
    if error == _ERROR_LOCK_VIOLATION and not wait:
        return False
    raise ctypes.WinError(error)


@functools.cache
def _overlapped_type() -> Any:
    import ctypes
    from ctypes import wintypes

    class Overlapped(ctypes.Structure):
        _fields_ = (
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        )

    return Overlapped


@functools.cache
def _kernel32() -> Any:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LockFileEx.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(_overlapped_type()),
    )
    kernel32.LockFileEx.restype = wintypes.BOOL
    return kernel32
