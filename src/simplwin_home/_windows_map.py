"""Open a Home map without following Windows reparse points."""

from __future__ import annotations

from contextlib import ExitStack
import ctypes as c
from ctypes.wintypes import BOOL, DWORD, HANDLE
from functools import cache
import os
from pathlib import Path
import stat

from simplwin_fsio.names import windows_cannot_store


_READ_ATTRIBUTES = 0x80
_LIST_DIRECTORY = 0x01
_GENERIC_READ = 0x80000000
_SHARE_READ = 1
_OPEN_EXISTING = 3
_BACKUP_SEMANTICS = 0x02000000
_OPEN_REPARSE_POINT = 0x00200000
_ATTRIBUTE_TAG_INFO = 9


@cache
def _kernel32():
    api = c.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.restype = HANDLE
    api.CreateFileW.argtypes = [c.c_wchar_p, DWORD, DWORD, c.c_void_p, DWORD, DWORD, HANDLE]
    api.GetFileInformationByHandleEx.restype = BOOL
    api.GetFileInformationByHandleEx.argtypes = [HANDLE, c.c_int, c.c_void_p, DWORD]
    api.CloseHandle.restype = BOOL
    api.CloseHandle.argtypes = [HANDLE]
    return api


def _open(path: Path, *, directory: bool) -> int:
    api = _kernel32()
    flags = _OPEN_REPARSE_POINT | (_BACKUP_SEMANTICS if directory else 0)
    # A handle with only attribute access does not prevent a directory rename.
    access = _READ_ATTRIBUTES | _LIST_DIRECTORY if directory else _GENERIC_READ
    handle = api.CreateFileW(str(path), access, _SHARE_READ, None, _OPEN_EXISTING, flags, None)
    if handle == HANDLE(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        # FILE_ATTRIBUTE_TAG_INFO reports the opened object, even if the path has since changed.
        info = (DWORD * 2)()
        if not api.GetFileInformationByHandleEx(handle, _ATTRIBUTE_TAG_INFO, info, c.sizeof(info)):
            raise c.WinError(c.get_last_error())
        if info[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT or bool(info[0] & stat.FILE_ATTRIBUTE_DIRECTORY) != directory:
            raise OSError("unexpected map path component")
        return handle
    except BaseException:
        api.CloseHandle(handle)
        raise


def open_map(path: Path, root: Path | None) -> int:
    import msvcrt

    close = _kernel32().CloseHandle
    with ExitStack() as parents:
        parts = path.relative_to(root).parts if root is not None else (path.name,)
        if not parts or any(windows_cannot_store(part) for part in parts):
            raise OSError("invalid map path")
        if root is not None:
            # Hold each checked directory without write or delete sharing until the file is open.
            folder = root
            parents.callback(close, _open(folder, directory=True))
            for part in parts[:-1]:
                folder /= part
                parents.callback(close, _open(folder, directory=True))
        handle = _open(path, directory=False)
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            close(handle)
            raise
