from __future__ import annotations

import re
import struct


class PeVersionError(ValueError):
    """A PE version carrier is absent, malformed, or ambiguous."""


def resource_strings(data: bytes, field: str) -> tuple[str, ...]:
    if field not in {"ProductVersion", "FileVersion", "ProductName", "CompanyName", "FileDescription"}:
        raise PeVersionError("unsupported version-resource field")
    def unpack(fmt: str, offset: int):
        if offset < 0 or offset + struct.calcsize(fmt) > len(data):
            raise PeVersionError("PE structure exceeds file bounds")
        return struct.unpack_from(fmt, data, offset)

    if data[:2] != b"MZ":
        raise PeVersionError("file is not a PE image")
    pe = unpack("<I", 60)[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise PeVersionError("PE signature is missing")
    sections = unpack("<H", pe + 6)[0]
    optional_size = unpack("<H", pe + 20)[0]
    optional = pe + 24
    magic = unpack("<H", optional)[0]
    directory = {0x10B: 96, 0x20B: 112}.get(magic)
    if directory is None or not 1 <= sections <= 96 or optional_size < directory + 24:
        raise PeVersionError("unsupported PE optional header")
    if unpack("<I", optional + directory - 4)[0] < 3:
        raise PeVersionError("PE has no resource directory")
    rva, resource_size = unpack("<II", optional + directory + 16)
    if not rva or not 16 <= resource_size <= 16 * 1024 * 1024:
        raise PeVersionError("PE resource directory is absent or oversized")
    section_table = optional + optional_size

    def file_offset(address: int, size: int) -> int:
        matches = []
        for index in range(sections):
            header = section_table + 40 * index
            virtual_address, raw_size, raw_offset = unpack("<III", header + 12)
            displacement = address - virtual_address
            if 0 <= displacement and displacement + size <= raw_size:
                offset = raw_offset + displacement
                if offset + size <= len(data):
                    matches.append(offset)
        if len(matches) != 1:
            raise PeVersionError("resource RVA has no unique file-backed section")
        return matches[0]

    resource = file_offset(rva, resource_size)
    visits = 0

    def entries(relative: int):
        nonlocal visits
        visits += 1
        if visits > 256 or relative < 0 or relative + 16 > resource_size:
            raise PeVersionError("resource directory exceeds traversal bounds")
        named, numbered = unpack("<HH", resource + relative + 12)
        count = named + numbered
        if count > 256 or relative + 16 + count * 8 > resource_size:
            raise PeVersionError("resource directory entries exceed bounds")
        return [
            unpack("<II", resource + relative + 16 + index * 8)
            for index in range(count)
        ]

    roots = [target for name, target in entries(0) if name == 16]
    if len(roots) != 1 or not roots[0] & 0x80000000:
        raise PeVersionError("PE has no unique RT_VERSION directory")
    leaves = []
    for _, names in entries(roots[0] & 0x7FFFFFFF):
        if not names & 0x80000000:
            raise PeVersionError("version name is not a language directory")
        for _, leaf in entries(names & 0x7FFFFFFF):
            if leaf & 0x80000000 or leaf + 16 > resource_size:
                raise PeVersionError("version language is not a bounded resource leaf")
            address, size = unpack("<II", resource + leaf)
            if not 6 <= size <= 65536 or len(leaves) >= 64:
                raise PeVersionError("version resource exceeds bounds")
            offset = file_offset(address, size)
            leaves.append(data[offset : offset + size])
    if not leaves:
        raise PeVersionError("PE declares no version resource")
    values = []
    for leaf in leaves:
        values.extend(_version_strings(leaf, field))
        if len(values) > 64:
            raise PeVersionError(f"{field} declaration count exceeds bounds")
    return tuple(values)


def _version_strings(payload: bytes, field: str = "ProductVersion") -> list[str]:
    nodes = 0
    values = []

    def block(start: int, limit: int, parents: tuple[str, ...]) -> int:
        nonlocal nodes
        nodes += 1
        if nodes > 1024 or len(parents) > 3 or start + 6 > limit:
            raise PeVersionError("version block exceeds structural bounds")
        length, value_length, kind = struct.unpack_from("<HHH", payload, start)
        end = start + length
        if length < 6 or end > limit or kind not in (0, 1):
            raise PeVersionError("malformed version block")
        cursor = start + 6
        key_end = cursor
        while key_end + 2 <= end and payload[key_end : key_end + 2] != b"\0\0":
            key_end += 2
            if key_end - cursor > 256:
                raise PeVersionError("version key exceeds bounds")
        if key_end + 2 > end:
            raise PeVersionError("unterminated version key")
        try:
            key = payload[cursor:key_end].decode("utf-16-le")
        except UnicodeError as exc:
            raise PeVersionError("invalid version key encoding") from exc
        cursor = (key_end + 2 + 3) & ~3
        value_bytes = value_length * (2 if kind else 1)
        if cursor + value_bytes > end:
            raise PeVersionError("version value exceeds its block")
        path = (*parents, key)
        if not parents and key != "VS_VERSION_INFO":
            raise PeVersionError("version root has the wrong key")
        if (
            len(path) == 4
            and path[:2] == ("VS_VERSION_INFO", "StringFileInfo")
            and key == field
        ):
            if (
                kind != 1
                or not re.fullmatch(r"[0-9A-Fa-f]{8}", path[2])
                or value_bytes > 130
            ):
                raise PeVersionError(f"malformed {field} declaration")
            raw = payload[cursor : cursor + value_bytes]
            if raw and not raw.endswith(b"\0\0"):
                raise PeVersionError(f"{field} is not terminated")
            try:
                value = (raw[:-2] if raw else raw).decode("utf-16-le")
            except UnicodeError as exc:
                raise PeVersionError(f"invalid {field} encoding") from exc
            if "\0" in value:
                raise PeVersionError(f"{field} contains an embedded terminator")
            values.append(value)
        cursor = (cursor + value_bytes + 3) & ~3
        while cursor < end:
            if end - cursor < 6 and not any(payload[cursor:end]):
                break
            cursor = (block(cursor, end, path) + 3) & ~3
        return end

    end = block(0, len(payload), ())
    if any(payload[end:]):
        raise PeVersionError("trailing version resource content")
    return values
