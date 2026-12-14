"""Handle-relative opens for locked compiler inputs on Windows."""

from __future__ import annotations

import ctypes
import os
import stat
from functools import cache
from pathlib import Path


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("maximum", ctypes.c_ushort), ("buffer", ctypes.c_wchar_p)]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_uint32), ("root", ctypes.c_void_p), ("name", ctypes.POINTER(_UnicodeString)),
        ("attributes", ctypes.c_uint32), ("security", ctypes.c_void_p), ("quality", ctypes.c_void_p),
    ]


class _IOStatusBlock(ctypes.Structure):
    _fields_ = [("status", ctypes.c_void_p), ("information", ctypes.c_size_t)]


def _descriptor(handle: int, *, directory: bool, create: bool = False) -> int:
    import _winapi
    import msvcrt

    try:
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_WRONLY if create else os.O_RDONLY))
    except BaseException:
        _winapi.CloseHandle(handle)
        raise
    try:
        info = os.fstat(fd)
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        if not expected(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("confined path has the wrong type or is a reparse point")
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_root(root: Path) -> int:
    import _winapi

    file_traverse, read_attributes = 0x20, 0x80
    backup_semantics, open_reparse_point = 0x02000000, 0x00200000
    handle = _winapi.CreateFile(
        str(root), file_traverse | read_attributes, 7, 0, _winapi.OPEN_EXISTING,
        backup_semantics | open_reparse_point, 0,
    )
    return _descriptor(handle, directory=True)


@cache
def _ntdll():
    nt = ctypes.WinDLL("ntdll")
    nt.NtCreateFile.argtypes = (
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32, ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IOStatusBlock), ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
    )
    nt.NtCreateFile.restype = ctypes.c_int32
    nt.RtlNtStatusToDosError.argtypes = (ctypes.c_int32,)
    nt.RtlNtStatusToDosError.restype = ctypes.c_uint32
    return nt


def open_relative(root_fd: int, parts: tuple[str, ...], *, create: bool = False) -> int:
    import msvcrt

    name = "\\".join(parts)
    size = len(name.encode("utf-16-le", errors="surrogatepass"))
    if size > 65534:
        raise OSError("confined name exceeds the Windows path limit")
    string = _UnicodeString(size, size, name)
    case_insensitive, dont_reparse = 0x40, 0x1000
    attributes = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes), msvcrt.get_osfhandle(root_fd), ctypes.pointer(string),
        case_insensitive | dont_reparse, None, None,
    )
    nt = _ntdll()
    result = ctypes.c_void_p()
    synchronize, read_attributes = 0x100000, 0x80
    read_data, write_data = 1, 2
    file_open, file_create = 1, 2
    synchronous_nonalert, non_directory_file, open_reparse_point = 0x20, 0x40, 0x00200000
    status = nt.NtCreateFile(
        ctypes.byref(result), synchronize | read_attributes | (write_data if create else read_data),
        ctypes.byref(attributes), ctypes.byref(_IOStatusBlock()), None, 0, 3,
        file_create if create else file_open, synchronous_nonalert | non_directory_file | open_reparse_point,
        None, 0,
    )
    if status < 0:
        raise ctypes.WinError(nt.RtlNtStatusToDosError(status))
    return _descriptor(result.value, directory=False, create=create)
