"""Vendor-generated C# rebuilds vary in the PE timestamp and module MVID."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import struct
from typing import Any

from .byte_offset import first_difference

__all__ = [
    "PARSER_NAME",
    "MANAGED_SUFFIXES",
    "MAX_ASSEMBLY_BYTES",
    "ManagedAssemblyError",
    "ManagedAssemblyFacts",
    "parse_managed_assembly",
    "compare_managed_assemblies",
    "CLASSIFIED_MANAGED_VARIANCE",
]

PARSER_NAME = "managed-assembly/v1"

MANAGED_SUFFIXES: tuple[str, ...] = (".dll", ".exe")

CLASSIFIED_MANAGED_VARIANCE: tuple[str, ...] = (
    "managed assembly PE COFF TimeDateStamp",
    "managed assembly CLI Module-table MVID",
)

MAX_ASSEMBLY_BYTES = 64 * 1024 * 1024
MAX_SECTIONS = 96
MAX_METADATA_STREAMS = 32
MAX_METADATA_VERSION_BYTES = 256
MAX_STREAM_NAME_BYTES = 32

_PE32_MAGIC = 0x10B
_PE32PLUS_MAGIC = 0x20B
_COFF_HEADER_BYTES = 20
_TIMESTAMP_BYTES = 4
_MVID_BYTES = 16
_CLI_DIRECTORY_INDEX = 14
_DIRECTORY_ENTRY_BYTES = 8
_SECTION_HEADER_BYTES = 40
_METADATA_SIGNATURE = 0x424A5342
_TABLE_STREAM_NAME = "#~"
_GUID_STREAM_NAME = "#GUID"
_TABLE_HEADER_BYTES = 24
_MODULE_TABLE_BIT = 1
_HEAP_SIZE_STRING_WIDE = 0x01
_HEAP_SIZE_GUID_WIDE = 0x02
_HEAP_SIZE_EXTRA_DATA = 0x40


class ManagedAssemblyError(ValueError):
    """Input is not a well-formed managed assembly this reader can bind."""


def _digest(payload: bytes) -> str:
    return sha256(payload).hexdigest()


def _slice(data: bytes, offset: int, size: int, what: str) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ManagedAssemblyError(f"{what} is truncated")
    return data[offset : offset + size]


def _u16(data: bytes, offset: int, what: str) -> int:
    return int(struct.unpack("<H", _slice(data, offset, 2, what))[0])


def _u32(data: bytes, offset: int, what: str) -> int:
    return int(struct.unpack("<I", _slice(data, offset, 4, what))[0])


def _u64(data: bytes, offset: int, what: str) -> int:
    return int(struct.unpack("<Q", _slice(data, offset, 8, what))[0])


@dataclass(frozen=True)
class _Section:
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


@dataclass(frozen=True)
class ManagedAssemblyFacts:
    total_bytes: int
    machine: int
    pe_offset: int
    timestamp_offset: int
    timestamp: int
    guid_heap_offset: int
    guid_heap_bytes: int
    mvid_index: int
    mvid_offset: int
    mvid_sha256: str
    module_name: str | None
    linker_version: tuple[int, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "machine": self.machine,
            "timestamp_offset": self.timestamp_offset,
            "guid_heap_offset": self.guid_heap_offset,
            "guid_heap_bytes": self.guid_heap_bytes,
            "mvid_index": self.mvid_index,
            "mvid_offset": self.mvid_offset,
        }

    @property
    def regions(self) -> tuple[tuple[int, int], ...]:
        return (
            (self.timestamp_offset, _TIMESTAMP_BYTES),
            (self.mvid_offset, _MVID_BYTES),
        )

    @property
    def layout(self) -> tuple[int, ...]:
        return (
            self.total_bytes,
            self.timestamp_offset,
            self.guid_heap_offset,
            self.guid_heap_bytes,
            self.mvid_index,
            self.mvid_offset,
        )


def _rva_to_offset(sections: tuple[_Section, ...], rva: int, size: int, what: str) -> int:
    hits = [
        section
        for section in sections
        if section.virtual_address <= rva
        and rva - section.virtual_address < max(section.virtual_size, section.raw_size)
    ]
    if not hits:
        raise ManagedAssemblyError(f"{what} RVA is outside every section")
    if len(hits) > 1:
        raise ManagedAssemblyError(f"{what} RVA maps into more than one section")
    section = hits[0]
    delta = rva - section.virtual_address
    if delta + size > section.raw_size:
        raise ManagedAssemblyError(f"{what} extends past its section's raw data")
    return section.raw_offset + delta


def _parse_sections(data: bytes, offset: int, count: int) -> tuple[_Section, ...]:
    sections: list[_Section] = []
    for index in range(count):
        base = offset + index * _SECTION_HEADER_BYTES
        what = "section table"
        virtual_size = _u32(data, base + 8, what)
        virtual_address = _u32(data, base + 12, what)
        raw_size = _u32(data, base + 16, what)
        raw_offset = _u32(data, base + 20, what)
        if raw_size and raw_offset + raw_size > len(data):
            raise ManagedAssemblyError("a section's raw data is truncated")
        sections.append(_Section(virtual_address, virtual_size, raw_offset, raw_size))
    return tuple(sections)


def _parse_streams(
    data: bytes, metadata_offset: int, metadata_bytes: int
) -> dict[str, tuple[int, int]]:
    what = "metadata root"
    if _u32(data, metadata_offset, what) != _METADATA_SIGNATURE:
        raise ManagedAssemblyError("metadata root signature is not BSJB")
    version_bytes = _u32(data, metadata_offset + 12, what)
    if version_bytes % 4 or not 0 < version_bytes <= MAX_METADATA_VERSION_BYTES:
        raise ManagedAssemblyError("metadata version length is malformed")
    cursor = metadata_offset + 16 + version_bytes
    stream_count = _u16(data, cursor + 2, what)
    if not 0 < stream_count <= MAX_METADATA_STREAMS:
        raise ManagedAssemblyError("metadata stream count is out of bounds")
    cursor += 4
    streams: dict[str, tuple[int, int]] = {}
    for _ in range(stream_count):
        stream_offset = _u32(data, cursor, "metadata stream header")
        stream_bytes = _u32(data, cursor + 4, "metadata stream header")
        cursor += 8
        end = data.find(b"\x00", cursor, cursor + MAX_STREAM_NAME_BYTES)
        if end < 0:
            raise ManagedAssemblyError("metadata stream name is unterminated")
        raw_name = data[cursor:end]
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ManagedAssemblyError("metadata stream name is not ASCII") from exc
        cursor += (len(raw_name) + 4) & ~3
        if stream_offset + stream_bytes > metadata_bytes:
            raise ManagedAssemblyError(f"metadata stream {name!r} exceeds the root")
        if name in streams:
            raise ManagedAssemblyError(f"metadata stream {name!r} is declared twice")
        streams[name] = (metadata_offset + stream_offset, stream_bytes)
    if cursor > metadata_offset + metadata_bytes:
        raise ManagedAssemblyError("metadata stream headers exceed the root")
    ranges = sorted(streams.values())
    for (offset, size), (next_offset, _) in zip(ranges, ranges[1:]):
        if offset + size > next_offset:
            raise ManagedAssemblyError("metadata streams overlap each other")
    return streams


def parse_managed_assembly(data: bytes) -> ManagedAssemblyFacts:
    if len(data) > MAX_ASSEMBLY_BYTES:
        raise ManagedAssemblyError("assembly exceeds the supported size bound")
    if data[:2] != b"MZ":
        raise ManagedAssemblyError("file does not start with an MZ header")
    pe_offset = _u32(data, 0x3C, "DOS header")
    if pe_offset < 0x40:
        raise ManagedAssemblyError("PE header offset overlaps the DOS header")
    if _slice(data, pe_offset, 4, "PE signature") != b"PE\x00\x00":
        raise ManagedAssemblyError("PE signature is absent")

    coff = pe_offset + 4
    machine = _u16(data, coff, "COFF header")
    section_count = _u16(data, coff + 2, "COFF header")
    timestamp_offset = coff + 4
    timestamp = _u32(data, timestamp_offset, "COFF header")
    optional_bytes = _u16(data, coff + 16, "COFF header")
    if not 0 < section_count <= MAX_SECTIONS:
        raise ManagedAssemblyError("section count is out of bounds")

    optional = coff + _COFF_HEADER_BYTES
    magic = _u16(data, optional, "optional header")
    if magic == _PE32_MAGIC:
        directory_count_offset, directory_offset = optional + 92, optional + 96
    elif magic == _PE32PLUS_MAGIC:
        directory_count_offset, directory_offset = optional + 108, optional + 112
    else:
        raise ManagedAssemblyError("optional header magic is unsupported")
    directory_count = _u32(data, directory_count_offset, "optional header")
    if directory_count <= _CLI_DIRECTORY_INDEX:
        raise ManagedAssemblyError("image carries no CLI header directory entry")
    directories_bytes = directory_count * _DIRECTORY_ENTRY_BYTES
    if directory_offset + directories_bytes > optional + optional_bytes:
        raise ManagedAssemblyError("data directories exceed the optional header")

    cli_entry = directory_offset + _CLI_DIRECTORY_INDEX * _DIRECTORY_ENTRY_BYTES
    cli_rva = _u32(data, cli_entry, "CLI directory entry")
    cli_bytes = _u32(data, cli_entry + 4, "CLI directory entry")
    if not cli_rva or not cli_bytes:
        raise ManagedAssemblyError("image is native: the CLI header is empty")

    sections = _parse_sections(data, optional + optional_bytes, section_count)
    cli_offset = _rva_to_offset(sections, cli_rva, cli_bytes, "CLI header")
    if cli_bytes < 16:
        raise ManagedAssemblyError("CLI header is too short to carry metadata")
    metadata_rva = _u32(data, cli_offset + 8, "CLI header")
    metadata_bytes = _u32(data, cli_offset + 12, "CLI header")
    if not metadata_rva or not metadata_bytes:
        raise ManagedAssemblyError("CLI header names no metadata root")
    metadata_offset = _rva_to_offset(sections, metadata_rva, metadata_bytes, "metadata")

    streams = _parse_streams(data, metadata_offset, metadata_bytes)
    if _TABLE_STREAM_NAME not in streams:
        raise ManagedAssemblyError("metadata carries no #~ table stream")
    if _GUID_STREAM_NAME not in streams:
        raise ManagedAssemblyError("metadata carries no #GUID heap")
    tables_offset, tables_bytes = streams[_TABLE_STREAM_NAME]
    guid_heap_offset, guid_heap_bytes = streams[_GUID_STREAM_NAME]
    if not guid_heap_bytes or guid_heap_bytes % _MVID_BYTES:
        raise ManagedAssemblyError("#GUID heap length is not a whole GUID count")
    _slice(data, guid_heap_offset, guid_heap_bytes, "#GUID heap")

    if tables_bytes < _TABLE_HEADER_BYTES:
        raise ManagedAssemblyError("#~ stream is shorter than its own header")
    heap_sizes = _slice(data, tables_offset + 6, 1, "#~ header")[0]
    valid = _u64(data, tables_offset + 8, "#~ header")
    if not valid & _MODULE_TABLE_BIT:
        raise ManagedAssemblyError("the Module table is absent")
    row_count_bytes = 4 * bin(valid).count("1")
    module_rows = _u32(data, tables_offset + _TABLE_HEADER_BYTES, "#~ row counts")
    if module_rows != 1:
        raise ManagedAssemblyError("the Module table does not hold exactly one row")
    rows_offset = tables_offset + _TABLE_HEADER_BYTES + row_count_bytes
    if heap_sizes & _HEAP_SIZE_EXTRA_DATA:
        rows_offset += 4
    string_index_bytes = 4 if heap_sizes & _HEAP_SIZE_STRING_WIDE else 2
    guid_index_bytes = 4 if heap_sizes & _HEAP_SIZE_GUID_WIDE else 2
    module_row_bytes = 2 + string_index_bytes + 3 * guid_index_bytes
    if rows_offset + module_row_bytes > tables_offset + tables_bytes:
        raise ManagedAssemblyError("the Module row exceeds the #~ stream")

    mvid_column = rows_offset + 2 + string_index_bytes
    what = "Module.Mvid"
    mvid_index = (
        _u32(data, mvid_column, what)
        if guid_index_bytes == 4
        else _u16(data, mvid_column, what)
    )
    if mvid_index < 1:
        raise ManagedAssemblyError("Module.Mvid is a null #GUID index")
    if mvid_index * _MVID_BYTES > guid_heap_bytes:
        raise ManagedAssemblyError("Module.Mvid indexes past the #GUID heap")
    mvid_offset = guid_heap_offset + (mvid_index - 1) * _MVID_BYTES
    if mvid_offset < timestamp_offset + _TIMESTAMP_BYTES:
        raise ManagedAssemblyError("the MVID overlaps the COFF header")

    module_name = None
    if "#Strings" in streams:
        strings, size = streams["#Strings"]
        index = int.from_bytes(data[rows_offset + 2 : mvid_column], "little")
        if 0 < index < size:
            end = data.find(b"\0", strings + index, strings + min(size, index + 1025))
            if end > strings + index:
                try:
                    module_name = data[strings + index : end].decode("utf-8")
                except UnicodeDecodeError:
                    pass
    return ManagedAssemblyFacts(
        total_bytes=len(data),
        machine=machine,
        pe_offset=pe_offset,
        timestamp_offset=timestamp_offset,
        timestamp=timestamp,
        guid_heap_offset=guid_heap_offset,
        guid_heap_bytes=guid_heap_bytes,
        mvid_index=mvid_index,
        mvid_offset=mvid_offset,
        mvid_sha256=_digest(_slice(data, mvid_offset, _MVID_BYTES, "MVID")),
        module_name=module_name,
        linker_version=struct.unpack_from("BB", data, optional + 2),
    )


def _mask(data: bytes, facts: ManagedAssemblyFacts) -> bytes:
    masked = bytearray(data)
    for offset, size in facts.regions:
        masked[offset : offset + size] = bytes(size)
    return bytes(masked)


def compare_managed_assemblies(
    before: bytes, after: bytes, *, boot_module: str | None = None
) -> dict[str, Any]:
    """Classify rebuild variance only if layout agrees and every byte outside the two fields matches."""

    facts_before = parse_managed_assembly(before)
    facts_after = parse_managed_assembly(after)
    layout_equal = facts_before.layout == facts_after.layout
    left = _mask(before, facts_before)
    right = _mask(after, facts_after)
    residual_equal = layout_equal and left == right
    if before == after:
        status = "identical"
    elif residual_equal:
        status = "classified-rebuild-variance-only"
    else:
        status = "different"
    evidence = {}
    if (
        status == "different" and boot_module is not None
        and facts_before.module_name == facts_after.module_name == boot_module
        and facts_before.machine == facts_after.machine
        and facts_before.mvid_sha256 != facts_after.mvid_sha256
        and {facts_before.linker_version, facts_after.linker_version} == {(8, 0), (48, 0)}
    ):
        status = "rebuilt"
        evidence = {
            "module_name_matches_member": True,
            "before_linker_version": ".".join(map(str, facts_before.linker_version)),
            "after_linker_version": ".".join(map(str, facts_after.linker_version)),
            "behaviour_compared": False,
        }
    return {
        **evidence,
        "status": status,
        "parser": PARSER_NAME,
        "timestamp_changed": facts_before.timestamp != facts_after.timestamp,
        "mvid_changed": facts_before.mvid_sha256 != facts_after.mvid_sha256,
        "layout_equal": layout_equal,
        "residual_equal": residual_equal,
        "before_sha256": _digest(before),
        "after_sha256": _digest(after),
        "before_residual_sha256": _digest(left),
        "after_residual_sha256": _digest(right),
        **({"residual_difference_offset": first_difference(left, right)} if left != right else {}),
    }
