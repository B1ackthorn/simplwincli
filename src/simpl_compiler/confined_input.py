from __future__ import annotations

import os
import stat
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterator

from . import _windows_confined

_WINDOWS = os.name == "nt"

__all__ = [
    "confined_directory",
    "confined_regular_file_identity",
    "create_confined_file",
    "ConfinementError",
    "ConfinedInputLimitError",
    "ConfinedFile",
    "read_confined_regular_file",
    "iter_confined_relative_paths",
]


class ConfinementError(OSError):
    """The host lacks a primitive this module requires to prove confinement."""


class ConfinedInputLimitError(ConfinementError):
    """An input or its discovery exceeds the declared resource budget."""


MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_SEARCH_ENTRIES = 100_000
MAX_SEARCH_DEPTH = 32


@dataclass(frozen=True)
class ConfinedFile:
    payload: bytes
    identity: tuple[int, int]


def _require_primitives() -> None:
    if (
        os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
        or not all(hasattr(os, name) for name in ("O_DIRECTORY", "O_NOFOLLOW"))
    ):
        raise ConfinementError(
            "filesystem lacks descriptor-relative no-follow primitives required "
            "for confined reads"
        )


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _relative_parts(relative: str | Path) -> tuple[str, ...]:
    posix = str(relative).replace("\\", "/")
    parts = PurePosixPath(posix).parts
    if (
        not parts or PurePosixPath(posix).is_absolute() or ":" in posix
        or any(part in ("", ".", "..") for part in posix.split("/"))
        or any(ord(c) < 32 for c in posix)
    ):
        raise ConfinementError(f"not a normalized relative path: {relative!r}")
    return parts


@contextmanager
def confined_directory(root: str | Path) -> Iterator[int]:
    if _WINDOWS:
        descriptor = _windows_confined.open_root(Path(root))
    else:
        _require_primitives()
        descriptor = os.open(root, _directory_flags())
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def create_confined_file(directory: int, filename: str):
    parts = _relative_parts(filename)
    if len(parts) != 1:
        raise ConfinementError("assembly output must be a flat filename")
    if _WINDOWS:
        fd = _windows_confined.open_relative(directory, parts, create=True)
    else:
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    return os.fdopen(fd, "wb")


def _read_opened(fd: int, opened: os.stat_result, maximum: int) -> ConfinedFile | None:
    if opened.st_size > maximum:
        raise ConfinedInputLimitError(f"input exceeds the {maximum}-byte limit")
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = os.read(fd, min(1024 * 1024, maximum + 1 - size))
        if not chunk:
            break
        size += len(chunk)
        if size > maximum:
            raise ConfinedInputLimitError(f"input exceeds the {maximum}-byte limit")
        chunks.append(chunk)
    after = os.fstat(fd)
    if (
        _identity(after) != _identity(opened) or after.st_size != size
        or (after.st_mtime_ns, after.st_ctime_ns) != (opened.st_mtime_ns, opened.st_ctime_ns)
    ):
        return None
    return ConfinedFile(b"".join(chunks), _identity(opened))


def _open_regular(
    directory: int, parts: tuple[str, ...], stack: ExitStack,
) -> tuple[int, os.stat_result] | None:
    try:
        if _WINDOWS:
            fd = _windows_confined.open_relative(directory, parts)
        else:
            for part in parts[:-1]:
                directory = os.open(part, _directory_flags(), dir_fd=directory)
                stack.callback(os.close, directory)
            before = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                return None
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        stack.callback(os.close, fd)
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (not _WINDOWS and _identity(before) != _identity(opened)):
            return None
        return fd, opened
    except OSError:
        return None


def confined_regular_file_identity(directory: int, relative: str | Path) -> tuple[int, int] | None:
    with ExitStack() as stack:
        opened = _open_regular(directory, _relative_parts(relative), stack)
        return _identity(opened[1]) if opened is not None else None


def read_confined_regular_file(
    root: str | Path | int, relative: str | Path, *, maximum: int = MAX_INPUT_BYTES,
) -> ConfinedFile | None:
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 0:
        raise ValueError("maximum must be a non-negative integer")
    parts = _relative_parts(relative)
    with ExitStack() as stack:
        if isinstance(root, int):
            directory = root
        else:
            try:
                directory = stack.enter_context(confined_directory(root))
            except ConfinementError:
                raise
            except OSError:
                return None
        opened = _open_regular(directory, parts, stack)
        if opened is None:
            return None
        result = _read_opened(*opened, maximum)
        if result is None or confined_regular_file_identity(directory, relative) != result.identity:
            return None
        return result


def iter_confined_relative_paths(
    root: str | Path, filename: str, *, recursive: bool = True,
) -> Iterator[Path]:
    """Discovery only supplies candidates; the confined read must still verify every path component."""

    base = Path(root)
    if len(_relative_parts(filename)) != 1:
        raise ConfinementError("discovery filename must be a flat literal name")
    try:
        if base.is_symlink() or base.is_junction() or not base.is_dir():
            return
    except OSError:
        return
    pending = [(base, 0)]
    count = 0
    while pending:
        directory, depth = pending.pop()
        if depth > MAX_SEARCH_DEPTH:
            raise ConfinedInputLimitError("input search exceeds the directory-depth limit")
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_SEARCH_ENTRIES:
                        raise ConfinedInputLimitError("input search exceeds the entry-count limit")
                    if recursive and entry.is_dir(follow_symlinks=False) and not entry.is_junction():
                        pending.append((Path(entry.path), depth + 1))
                    elif entry.name.casefold() == filename.casefold() and entry.is_file(follow_symlinks=False):
                        yield Path(entry.path).relative_to(base)
        except ConfinedInputLimitError:
            raise
        except OSError as exc:
            raise ConfinementError(f"input search could not inspect a directory: {exc}") from exc
