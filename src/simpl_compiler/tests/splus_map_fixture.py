"""Synthetic format-six module maps."""

import struct
from pathlib import PureWindowsPath

PROGRAM_DIRECTORY = r"C:\Job"


def _text(value: str) -> bytes:
    data = value.encode("ascii")
    return bytes([len(data)]) + data


def _class(name: str, schema: int = 1) -> bytes:
    return struct.pack("<HHH", 0xffff, schema, len(name)) + name.encode("ascii")


def module_map(compiler: str, include: str, *, version: int = 6, name: str = "Mod One.usp",
               directory: str = PROGRAM_DIRECTORY, work: str = PROGRAM_DIRECTORY, library_files: tuple[str, ...] = ()) -> bytes:
    source = str(PureWindowsPath(directory) / name) if directory else ""
    map_file = PureWindowsPath(work) / "SPlsWork" / PureWindowsPath(name).with_suffix(".inf")
    symbol = _class("CS3_MapFileObj_Fn") + struct.pack("<I", 1) + _text("") + bytes(4) + _text(source) + bytes(15)
    prefix = struct.pack("<I", version) + _text(compiler) + _text(include) + struct.pack("<IH", 0, 1) + symbol
    libraries = struct.pack("<H", bool(library_files))
    times = struct.pack("<H", bool(library_files))
    clock = struct.pack("<Iq", 0x8000000a, 1_700_000_000)
    if library_files:
        first, second, target, container = library_files
        libraries += _class("CS2_FileObj", 2) + struct.pack("<I", 5) + _text(first) + _text(second) + _text(target)
        libraries += bytes(6) + _text(container) + bytes(4)
        times += _class("CS2_FileObj_Time") + clock * 4
    return prefix + libraries + bytes(6) + _text(str(map_file)) + times + clock
