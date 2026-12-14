"""User-only file descriptors and access checks on Windows."""

from __future__ import annotations

import ctypes as c
from ctypes.wintypes import BOOL, DWORD, HANDLE
from functools import cache
import os
from pathlib import Path


Ptr = c.c_void_p
Out = c.POINTER(Ptr)


class SecurityAttributes(c.Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", Ptr), ("bInheritHandle", BOOL)]


@cache
def _function(library: str, name: str, result, *parameters):
    fn = getattr(c.WinDLL(library, use_last_error=True), name)
    fn.restype, fn.argtypes = result, parameters
    return fn


def _free(pointer) -> None:
    _function("kernel32", "LocalFree", Ptr, Ptr)(pointer)


def _close(handle) -> None:
    _function("kernel32", "CloseHandle", BOOL, HANDLE)(handle)


def _sid_text(sid) -> str:
    convert = _function("advapi32", "ConvertSidToStringSidW", BOOL, Ptr, Out)
    text = Ptr()
    if not sid or not convert(sid, c.byref(text)):
        raise OSError("unreadable SID")
    try:
        return c.wstring_at(text)
    finally:
        _free(text)


def _user() -> str:
    open_token = _function("advapi32", "OpenProcessToken", BOOL, HANDLE, DWORD, Out)
    token_info = _function("advapi32", "GetTokenInformation", BOOL, HANDLE, DWORD, Ptr, DWORD, c.POINTER(DWORD))
    token = Ptr()
    if not open_token(HANDLE(-1), 0x0008, c.byref(token)):  # TOKEN_QUERY
        raise c.WinError(c.get_last_error())
    try:
        data, size = c.create_string_buffer(256), DWORD()
        if not token_info(token, 1, data, c.sizeof(data), c.byref(size)):  # TokenUser
            raise c.WinError(c.get_last_error())
        return _sid_text(Ptr.from_buffer(data).value)
    finally:
        _close(token)


def permissions(fd: int) -> tuple[str, str, list[tuple[int, str]]]:
    import msvcrt

    security = _function("advapi32", "GetSecurityInfo", DWORD, HANDLE, DWORD, DWORD, Out, Out, Out, Out, Out)
    get_ace = _function("advapi32", "GetAce", BOOL, Ptr, DWORD, Out)
    owner, acl, descriptor = Ptr(), Ptr(), Ptr()
    error = security(msvcrt.get_osfhandle(fd), 1, 0x05, c.byref(owner), None, c.byref(acl), None, c.byref(descriptor))
    if error:
        raise c.WinError(error)
    try:
        if not acl.value or not _function("advapi32", "IsValidAcl", BOOL, Ptr)(acl):
            raise OSError("missing or invalid access list")
        # ACL.AceCount follows the revision and size. A simple allow ACE stores its SID after header and mask.
        entries = []
        for index in range(c.c_ushort.from_address(acl.value + 4).value):
            ace = Ptr()
            if not get_ace(acl, index, c.byref(ace)) or not ace.value:
                raise OSError("unreadable access entry")
            kind = c.c_ubyte.from_address(ace.value).value
            if kind not in (0, 1):
                raise OSError("unsupported access entry")
            entries.append((kind, _sid_text(ace.value + 8)))
        return _sid_text(owner), _user(), entries
    finally:
        _free(descriptor)


def create(path: Path | str, *, append: bool) -> int:
    import msvcrt

    convert = _function("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                        BOOL, c.c_wchar_p, DWORD, Out, Ptr)
    create_file = _function("kernel32", "CreateFileW", HANDLE, c.c_wchar_p, DWORD, DWORD,
                            c.POINTER(SecurityAttributes), DWORD, DWORD, HANDLE)
    user = _user()
    descriptor = Ptr()
    if not convert(f"O:{user}D:P(A;;FA;;;{user})", 1, c.byref(descriptor), None):
        raise c.WinError(c.get_last_error())
    try:
        attributes = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
        # GENERIC_READ | GENERIC_WRITE, shared read/write, CREATE_NEW, FILE_ATTRIBUTE_NORMAL.
        handle = create_file(os.fspath(path), 0xC0000000, 3, c.byref(attributes), 1, 0x80, None)
        if handle == HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
    finally:
        _free(descriptor)
    try:
        return msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_APPEND if append else 0))
    except BaseException:
        _close(handle)
        raise
