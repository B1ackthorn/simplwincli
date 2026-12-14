from __future__ import annotations

import struct
from dataclasses import dataclass

from .splus_library import SPlusLibraryError, _metadata_streams


@dataclass(frozen=True)
class AssemblyIdentity:
    name: str
    version: tuple[int, int, int, int]
    public_key_token: bytes
    culture: str = ""


# ECMA-335 II.22: table number -> (name, columns); a column is a fixed byte width, or a heap / coded-index key.
_TABLE_COLUMNS: dict[int, tuple[object, ...]] = {
    0x00: (2, "string", "guid", "guid", "guid"),
    0x01: (("coded", "resolution_scope"), "string", "string"),
    0x02: (4, "string", "string", ("coded", "type_def_or_ref"), ("simple", 0x04), ("simple", 0x06)),
    0x03: (("simple", 0x04),),
    0x04: (2, "string", "blob"),
    0x05: (("simple", 0x06),),
    0x06: (4, 2, 2, "string", "blob", ("simple", 0x08)),
    0x07: (("simple", 0x08),),
    0x08: (2, 2, "string"),
    0x09: (("simple", 0x02), ("coded", "type_def_or_ref")),
    0x0A: (("coded", "member_ref_parent"), "string", "blob"),
    0x0B: (2, ("coded", "has_constant"), "blob"),
    0x0C: (("coded", "has_custom_attribute"), ("coded", "custom_attribute_type"), "blob"),
    0x0D: (("coded", "has_field_marshal"), "blob"),
    0x0E: (2, ("coded", "has_decl_security"), "blob"),
    0x0F: (2, 4, ("simple", 0x02)),
    0x10: (4, ("simple", 0x04)),
    0x11: ("blob",),
    0x12: (("simple", 0x02), ("simple", 0x14)),
    0x13: (("simple", 0x14),),
    0x14: (2, "string", ("coded", "type_def_or_ref")),
    0x15: (("simple", 0x02), ("simple", 0x17)),
    0x16: (("simple", 0x17),),
    0x17: (2, "string", "blob"),
    0x18: (2, ("simple", 0x06), ("coded", "has_semantics")),
    0x19: (("simple", 0x02), ("coded", "method_def_or_ref"), ("coded", "method_def_or_ref")),
    0x1A: ("string",),
    0x1B: ("blob",),
    0x1C: (2, ("coded", "member_forwarded"), "string", ("simple", 0x1A)),
    0x1D: (4, ("simple", 0x04)),
    0x1E: (4, 4),
    0x1F: (4,),
    0x20: (4, 8, 4, "blob", "string", "string"),
    0x21: (4,),
    0x22: (4, 4, 4),
    0x23: (8, 4, "blob", "string", "string", "blob"),
    0x24: (4, 4, 4, 4, "string", "string"),
    0x25: (4, ("simple", 0x23)),
    0x26: (4, "string", "blob"),
    0x27: (4, 4, "string", "string", ("coded", "implementation")),
    0x28: (4, 4, "string", ("coded", "implementation")),
    0x29: (("simple", 0x02), ("simple", 0x02)),
    0x2A: (2, 2, ("coded", "type_or_method_def"), "string"),
    0x2B: (("coded", "method_def_or_ref"), "blob"),
    0x2C: (("simple", 0x2A), ("coded", "type_def_or_ref")),
}

_CODED = {
    "type_def_or_ref": (2, (0x02, 0x01, 0x1B)),
    "has_constant": (2, (0x04, 0x08, 0x17)),
    "has_custom_attribute": (5, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)),
    "has_field_marshal": (1, (0x04, 0x08)),
    "has_decl_security": (2, (0x02, 0x06, 0x20)),
    "member_ref_parent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "has_semantics": (1, (0x14, 0x17)),
    "method_def_or_ref": (1, (0x06, 0x0A)),
    "member_forwarded": (1, (0x04, 0x06)),
    "implementation": (2, (0x26, 0x23, 0x27)),
    "custom_attribute_type": (3, (None, None, 0x06, 0x0A, None)),
    "resolution_scope": (2, (0x00, 0x1A, 0x23, 0x01)),
    "type_or_method_def": (1, (0x02, 0x06)),
}


class _Tables:
    def __init__(self, data: bytes) -> None:
        streams = _metadata_streams(data)
        if "#~" not in streams or "#Strings" not in streams:
            raise SPlusLibraryError("no compressed metadata table stream")
        self.data = data
        self.strings = streams["#Strings"][0]
        self.blobs = streams.get("#Blob", (0, 0))[0]
        offset = streams["#~"][0]
        heap_sizes = data[offset + 6]
        self.string_width = 4 if heap_sizes & 1 else 2
        self.guid_width = 4 if heap_sizes & 2 else 2
        self.blob_width = 4 if heap_sizes & 4 else 2
        valid = struct.unpack_from("<Q", data, offset + 8)[0]
        cursor = offset + 24
        self.rows: dict[int, int] = {}
        for table in range(64):
            if valid & (1 << table):
                self.rows[table] = struct.unpack_from("<I", data, cursor)[0]
                cursor += 4
        unknown = set(self.rows) - set(_TABLE_COLUMNS)
        if unknown:
            raise SPlusLibraryError("metadata table is not in the layout this reader knows")
        self.start: dict[int, int] = {}
        self.row_size: dict[int, int] = {}
        for table in sorted(self.rows):
            self.start[table] = cursor
            self.row_size[table] = sum(self._width(column) for column in _TABLE_COLUMNS[table])
            cursor += self.row_size[table] * self.rows[table]
        if cursor > len(data):
            raise SPlusLibraryError("metadata tables run past the end of the image")

    def _width(self, column: object) -> int:
        if isinstance(column, int):
            return column
        if column == "string":
            return self.string_width
        if column == "guid":
            return self.guid_width
        if column == "blob":
            return self.blob_width
        kind, key = column
        if kind == "simple":
            return 4 if self.rows.get(key, 0) >= 1 << 16 else 2
        bits, tables = _CODED[key]
        largest = max((self.rows.get(table, 0) for table in tables if table is not None), default=0)
        return 4 if largest >= 1 << (16 - bits) else 2

    def _cell(self, table: int, row: int, column: int) -> tuple[int, int]:
        columns = _TABLE_COLUMNS[table]
        position = self.start[table] + row * self.row_size[table] + sum(self._width(item) for item in columns[:column])
        width = self._width(columns[column])
        return position, width

    def number(self, table: int, row: int, column: int) -> int:
        position, width = self._cell(table, row, column)
        return int.from_bytes(self.data[position : position + width], "little")

    def string(self, table: int, row: int, column: int) -> str:
        start = self.strings + self.number(table, row, column)
        end = self.data.index(b"\0", start)
        return self.data[start:end].decode("utf-8")

    def blob(self, table: int, row: int, column: int) -> bytes:
        start = self.blobs + self.number(table, row, column)
        first = self.data[start]
        if first & 0x80 == 0:
            skip, length = 1, first
        elif first & 0xC0 == 0x80:
            skip, length = 2, ((first & 0x3F) << 8) | self.data[start + 1]
        else:
            skip, length = 4, int.from_bytes(self.data[start : start + 4], "big") & 0x1FFFFFFF
        if start + skip + length > len(self.data):
            raise SPlusLibraryError("a blob runs past the end of the image")
        return self.data[start + skip : start + skip + length]


_ASSEMBLY = 0x20
_ASSEMBLY_REF = 0x23


def public_key_token(public_key: bytes) -> bytes:
    if not public_key:
        return b""
    from hashlib import sha1

    return sha1(public_key).digest()[-8:][::-1]


def read_identity(data: bytes) -> AssemblyIdentity:
    try:
        tables = _Tables(data)
        if not tables.rows.get(_ASSEMBLY):
            raise SPlusLibraryError("the image declares no assembly")
        position, _ = tables._cell(_ASSEMBLY, 0, 1)
        version = struct.unpack_from("<HHHH", data, position)
        return AssemblyIdentity(
            tables.string(_ASSEMBLY, 0, 4), version, public_key_token(tables.blob(_ASSEMBLY, 0, 3)),
            tables.string(_ASSEMBLY, 0, 5),
        )
    except (struct.error, ValueError, IndexError) as error:
        raise SPlusLibraryError("assembly identity is unreadable") from error


def read_public_key(data: bytes) -> bytes:
    try:
        tables = _Tables(data)
        if tables.rows.get(_ASSEMBLY) != 1:
            raise SPlusLibraryError("the image must declare one assembly")
        return tables.blob(_ASSEMBLY, 0, 3) if tables.number(_ASSEMBLY, 0, 2) & 1 else b""
    except (struct.error, ValueError, IndexError) as error:
        raise SPlusLibraryError("assembly public key is unreadable") from error


def read_references(data: bytes) -> tuple[AssemblyIdentity, ...]:
    try:
        tables = _Tables(data)
        found = []
        for row in range(tables.rows.get(_ASSEMBLY_REF, 0)):
            position, _ = tables._cell(_ASSEMBLY_REF, row, 0)
            version = struct.unpack_from("<HHHH", data, position)
            key = tables.blob(_ASSEMBLY_REF, row, 2)
            found.append(
                AssemblyIdentity(
                    tables.string(_ASSEMBLY_REF, row, 3), version,
                    public_key_token(key) if tables.number(_ASSEMBLY_REF, row, 1) & 1 else key,
                    tables.string(_ASSEMBLY_REF, row, 4),
                )
            )
        return tuple(found)
    except (struct.error, ValueError, IndexError) as error:
        raise SPlusLibraryError("assembly references are unreadable") from error


_TYPE_REF = 0x01
_MEMBER_REF = 0x0A


def references_member(data: bytes, namespace: str, type_name: str, member: str) -> bool:
    try:
        tables = _Tables(data)
        bits, parents = _CODED["member_ref_parent"]
        for row in range(tables.rows.get(_MEMBER_REF, 0)):
            parent = tables.number(_MEMBER_REF, row, 0)
            if parents[parent & ((1 << bits) - 1)] != _TYPE_REF or tables.string(_MEMBER_REF, row, 1) != member:
                continue
            index = (parent >> bits) - 1
            if tables.string(_TYPE_REF, index, 1) == type_name and tables.string(_TYPE_REF, index, 2) == namespace:
                return True
        return False
    except (struct.error, ValueError, IndexError) as error:
        raise SPlusLibraryError("member references are unreadable") from error


_FIELD = 0x04


def field_names(data: bytes) -> tuple[str, ...]:
    try:
        tables = _Tables(data)
        return tuple(tables.string(_FIELD, row, 1) for row in range(tables.rows.get(_FIELD, 0)))
    except (struct.error, ValueError, IndexError) as error:
        raise SPlusLibraryError("field definitions are unreadable") from error
