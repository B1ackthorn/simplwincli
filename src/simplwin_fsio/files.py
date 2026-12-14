from __future__ import annotations

import errno
import os
import stat
import sys
import uuid
from pathlib import Path

from . import _platform
from .privacy import create_private
from ._sharing import retry_sharing

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

_UNSUPPORTED = {errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP}


def canonical_directory(path: Path) -> Path:
    if path.is_symlink() or path.is_junction() or not path.is_dir():
        raise NotADirectoryError(path)
    return path.resolve(strict=True)


def sync_file(fd: int) -> None:
    """Flush file data, and the drive cache on macOS; Windows needs a writable descriptor."""

    if fcntl is not None and hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def sync_dir(path: Path | str | int) -> None:
    if _platform.is_windows():
        return
    fd = os.dup(path) if isinstance(path, int) else os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        sync_file(fd)
    except OSError as exc:
        if exc.errno not in _UNSUPPORTED:
            raise
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def create_exclusive(path: Path | str, data: bytes, *, mode: int = 0o600, durable: bool = True) -> None:
    if mode == 0o600:
        fd = create_private(path)
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    try:
        _write_all(fd, data)
        if durable:
            sync_file(fd)
    finally:
        os.close(fd)


def publish_new(src: Path | str, dst: Path | str, *, dir_fd: int | None = None) -> None:
    """Publish without replacement; if `dst` exists, raise FileExistsError and leave `src` in place."""

    if dir_fd is not None:
        os.link(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
    elif _platform.is_windows():
        retry_sharing(lambda: os.rename(src, dst))
        return
    elif stat.S_ISDIR(os.lstat(src).st_mode):
        if _platform.is_macos():
            _rename_macos_exclusive(src, dst)
        elif sys.platform.startswith("linux"):
            _rename_linux_exclusive(src, dst)
        else:
            raise OSError(errno.ENOTSUP, "exclusive directory rename unavailable")
        return
    else:
        os.link(src, dst)
    try:
        os.unlink(src, dir_fd=dir_fd)
    except FileNotFoundError:
        pass


def _rename_linux_exclusive(src: Path | str, dst: Path | str) -> None:
    import ctypes

    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    at_fdcwd, rename_noreplace = -100, 1
    if rename(at_fdcwd, os.fsencode(src), at_fdcwd, os.fsencode(dst), rename_noreplace):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), src, None, dst)


def _rename_macos_exclusive(src: Path | str, dst: Path | str) -> None:
    import ctypes

    rename = getattr(ctypes.CDLL(None, use_errno=True), "renamex_np", None)
    if rename is None:
        raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    rename_excl = 0x00000004  # Darwin <sys/stdio.h>
    if rename(os.fsencode(src), os.fsencode(dst), rename_excl):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), src, None, dst)


def write_atomic(
    path: Path | str,
    data: bytes,
    *,
    mode: int = 0o600,
    durable: bool = True,
    expect_new: bool = False,
) -> None:
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    create_exclusive(tmp, data, mode=mode, durable=durable)
    try:
        if expect_new:
            publish_new(tmp, path)
        else:
            retry_sharing(lambda: os.replace(tmp, path))
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    if durable:
        sync_dir(path.parent)
