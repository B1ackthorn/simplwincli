"""Read and create private files using the permissions of the open descriptor."""
from __future__ import annotations

import os
import stat
from contextlib import contextmanager
from pathlib import Path

from . import _platform


class PrivateFileError(ValueError):
    pass


@contextmanager
def private_input(path: Path, *, label: str):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PrivateFileError(f"{label} must be a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not os.path.samestat(before, info):
            raise PrivateFileError(f"{label} changed while opening")
        require_private(stream.fileno(), label=label)
        yield stream


def require_private(fd: int, *, label: str) -> None:
    if _platform.is_windows():
        try:
            private = _windows_private(fd)
        except (ImportError, OSError, ValueError, AttributeError):
            private = False
        if not private:
            raise PrivateFileError(f"{label} needs a private Windows access list and the current user as owner")
    else:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PrivateFileError(f"{label} must be owned by this user with mode 0600")


def create_private(path: Path | str, *, append: bool = False) -> int:
    """Create an exclusive output with its private permissions in force from the first byte."""
    if os.name == "nt":
        from ._windows_privacy import create

        fd = create(path, append=append)
        try:
            require_private(fd, label="new file")
        except BaseException:
            os.close(fd)
            raise
        return fd
    flags = (os.O_RDWR | os.O_APPEND) if append else os.O_WRONLY
    return os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)


def _private_acl(owner: str, user: str, entries: list[tuple[int, str]]) -> bool:
    trusted = {user, "S-1-5-18", "S-1-5-32-544"}
    return (owner == user and any(kind == 0 and sid == user for kind, sid in entries)
            and all(kind == 1 or (kind == 0 and sid in trusted) for kind, sid in entries))


def _windows_private(fd: int) -> bool:
    from ._windows_privacy import permissions

    return _private_acl(*permissions(fd))
