"""The vendor includes alignment padding in each Win32 version string's length."""

from __future__ import annotations

import struct

RT_VERSION = 16
HIGH_BIT = 0x80000000
STRING_FILE_INFO = "StringFileInfo"
STRING_TYPE = 1


class VersionResourceError(ValueError):
    """The image carries no version resource this module can frame."""


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _locate(image: bytes) -> tuple[int, int]:
    """File offset and size of the single RT_VERSION leaf."""

    try:
        pe = struct.unpack_from("<I", image, 60)[0]
        sections = struct.unpack_from("<H", image, pe + 6)[0]
        optional_size = struct.unpack_from("<H", image, pe + 20)[0]
        optional = pe + 24
        directory = {0x10B: 96, 0x20B: 112}[struct.unpack_from("<H", image, optional)[0]]
        rva = struct.unpack_from("<I", image, optional + directory + 16)[0]
        table = optional + optional_size
        spans = [struct.unpack_from("<IIII", image, table + 40 * index + 8) for index in range(sections)]

        def offset(address: int) -> int:
            for virtual_size, virtual_address, raw_size, raw_offset in spans:
                if virtual_address <= address < virtual_address + max(virtual_size, raw_size):
                    return raw_offset + address - virtual_address
            raise VersionResourceError("resource address lies outside every section")

        base = offset(rva) if rva else -1
        if base < 0:
            raise VersionResourceError("image has no resource directory")

        def entries(relative: int) -> list[tuple[int, int]]:
            named, numbered = struct.unpack_from("<HH", image, base + relative + 12)
            return [struct.unpack_from("<II", image, base + relative + 16 + 8 * index) for index in range(named + numbered)]

        roots = [target for name, target in entries(0) if name == RT_VERSION]
        if len(roots) != 1 or not roots[0] & HIGH_BIT:
            raise VersionResourceError("image has no unique RT_VERSION directory")
        names = entries(roots[0] & ~HIGH_BIT)
        if len(names) != 1 or not names[0][1] & HIGH_BIT:
            raise VersionResourceError("RT_VERSION has no unique name")
        languages = entries(names[0][1] & ~HIGH_BIT)
        if len(languages) != 1 or languages[0][1] & HIGH_BIT:
            raise VersionResourceError("RT_VERSION has no unique language leaf")
        address, size = struct.unpack_from("<II", image, base + languages[0][1])
        start = offset(address)
    except (struct.error, KeyError) as error:
        raise VersionResourceError("not a PE image with a readable resource directory") from error
    if start + size > len(image):
        raise VersionResourceError("version leaf exceeds the image")
    return start, size


def pad_string_lengths(image: bytes) -> bytes:
    """``image`` with every String entry's length spanning the padding that follows it."""

    origin, size = _locate(image)
    out = bytearray(image)

    def header(offset: int, limit: int) -> tuple[int, int, int, str, int]:
        if offset + 8 > limit:
            raise VersionResourceError("version entry header exceeds its parent")
        length, value, kind = struct.unpack_from("<HHH", out, offset)
        end = offset + 6
        while end + 2 <= limit and out[end : end + 2] != b"\0\0":
            end += 2
        if end + 2 > limit:
            raise VersionResourceError("version entry key is unterminated")
        key = bytes(out[offset + 6 : end]).decode("utf-16le")
        body = origin + _align4(end + 2 - origin)
        if length < body - offset or offset + length > limit:
            raise VersionResourceError("version entry exceeds its parent")
        return length, value, kind, key, body

    def children(offset: int, limit: int):
        while offset + 6 <= limit:
            length, value, kind, key, body = header(offset, limit)
            yield offset, length, value, kind, key, body
            offset = origin + _align4(offset + length - origin)

    root_length, root_value, _, root_key, root_body = header(origin, origin + size)
    if root_key != "VS_VERSION_INFO":
        raise VersionResourceError("version resource root is not VS_VERSION_INFO")
    root_end = origin + root_length
    for at, length, value, kind, key, body in children(origin + _align4(root_body - origin + root_value), root_end):
        if key != STRING_FILE_INFO:
            continue
        for table, table_length, _, _, _, table_body in children(body, at + length):
            limit = table + table_length
            for entry, entry_length, _, kind, _, _ in children(table_body, limit):
                if kind != STRING_TYPE:
                    raise VersionResourceError("string table holds a non-string entry")
                padded = _align4(entry_length)
                if entry + padded > limit:
                    raise VersionResourceError("string entry padding exceeds its table")
                struct.pack_into("<H", out, entry, padded)
    return bytes(out)
