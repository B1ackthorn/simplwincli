from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Sequence


@dataclass(frozen=True)
class TypeTarget:
    namespace: str
    name: str
    assembly: str | None = None


@dataclass(frozen=True)
class FieldFixture:
    name: str
    target: TypeTarget | None = None
    static: bool = True
    visibility: int = 0x0001
    signature: bytes | None = None


@dataclass(frozen=True)
class MethodFixture:
    name: str
    returns: object = None
    parameters: tuple[object, ...] = ()
    static: bool = False
    visibility: int = 0x0006
    special_name: bool = False
    signature: bytes | None = None


@dataclass(frozen=True)
class TypeFixture:
    namespace: str
    name: str
    visibility: int = 0x01
    fields: tuple[FieldFixture, ...] = ()
    methods: tuple[MethodFixture, ...] = ()
    extends: TypeTarget | None = None
    interface: bool = False


_ELEMENT_TYPES = {
    "boolean": b"\x02",
    "int16": b"\x06",
    "uint16": b"\x07",
    "int32": b"\x08",
    "uint32": b"\x09",
    "int64": b"\x0a",
    "single": b"\x0c",
    "double": b"\x0d",
    "string": b"\x0e",
    "uint16[]": b"\x1d\x07",
    "string[]": b"\x1d\x0e",
    "double[]": b"\x1d\x0d",
}


class _Heap:
    def __init__(self, *, blobs: bool = False) -> None:
        self.data = bytearray(b"\0")
        self.indexes: dict[bytes, int] = {b"": 0}
        self.blobs = blobs

    def add(self, value: str | bytes) -> int:
        raw = value.encode("utf-8") if isinstance(value, str) else value
        if raw in self.indexes:
            return self.indexes[raw]
        index = len(self.data)
        self.indexes[raw] = index
        if self.blobs:
            self.data.extend(_compressed(len(raw)))
            self.data.extend(raw)
        else:
            self.data.extend(raw)
            self.data.append(0)
        return index


def managed_assembly(
    assembly_name: str,
    types: Sequence[TypeFixture],
    *,
    version: tuple[int, int, int, int] = (1, 0, 0, 0),
    resources: Sequence[tuple[str, bytes]] = (),
    overlap_resources: bool = False,
    compact: bool = False,
) -> bytes:
    strings = _Heap()
    blobs = _Heap(blobs=True)
    module_name = strings.add(f"{assembly_name}.dll")
    assembly_name_index = strings.add(assembly_name)
    module_type_name = strings.add("<Module>")

    type_rids = {
        (fixture.namespace, fixture.name): index
        for index, fixture in enumerate(types, start=2)
    }
    def referenced_targets() -> list[TypeTarget]:
        found: list[TypeTarget] = []
        for fixture in types:
            if fixture.extends is not None:
                found.append(fixture.extends)
            for field in fixture.fields:
                if field.target is not None:
                    found.append(field.target)
            for method in fixture.methods:
                for value in (method.returns, *method.parameters):
                    if isinstance(value, TypeTarget):
                        found.append(value)
        return found

    assembly_ref_names = sorted(
        {
            target.assembly
            for target in referenced_targets()
            if target.assembly is not None
        }
    )
    if compact and "mscorlib" not in assembly_ref_names:
        assembly_ref_names.append("mscorlib")
    assembly_ref_rids = {
        name: index for index, name in enumerate(assembly_ref_names, start=1)
    }
    type_ref_targets = sorted(
        {
            (target.assembly, target.namespace, target.name)
            for target in referenced_targets()
            if target.assembly is not None
        }
    )
    type_ref_rids = {
        target: index for index, target in enumerate(type_ref_targets, start=1)
    }

    type_refs = bytearray()
    for assembly, namespace, name in type_ref_targets:
        scope = (assembly_ref_rids[assembly] << 2) | 2
        type_refs.extend(
            struct.pack("<HHH", scope, strings.add(name), strings.add(namespace))
        )

    def coded_token(target: TypeTarget) -> int:
        if target.assembly is None:
            return type_rids[(target.namespace, target.name)] << 2
        rid = type_ref_rids[(target.assembly, target.namespace, target.name)]
        return (rid << 2) | 1

    def type_signature(value: object, *, allow_void: bool) -> bytes:
        if value is None:
            if not allow_void:
                raise ValueError("only a return type may be void")
            return b"\x01"
        if isinstance(value, bytes):
            return value
        if isinstance(value, TypeTarget):
            return b"\x12" + _compressed(coded_token(value))
        element = _ELEMENT_TYPES.get(str(value))
        if element is None:
            raise ValueError(f"unsupported fixture type: {value!r}")
        return element

    fields = bytearray()
    field_starts: list[int] = []
    field_count = 0
    for fixture in types:
        field_starts.append(field_count + 1)
        for field in fixture.fields:
            field_count += 1
            signature = field.signature
            if signature is None:
                if field.target is None:
                    signature = b"\x06\x08"
                elif field.target.assembly is None:
                    rid = type_rids[(field.target.namespace, field.target.name)]
                    signature = b"\x06\x12" + _compressed(rid << 2)
                else:
                    rid = type_ref_rids[
                        (
                            field.target.assembly,
                            field.target.namespace,
                            field.target.name,
                        )
                    ]
                    signature = b"\x06\x12" + _compressed((rid << 2) | 1)
            fields.extend(
                struct.pack(
                    "<HHH",
                    field.visibility | (0x0010 if field.static else 0),
                    strings.add(field.name),
                    blobs.add(signature),
                )
            )

    methods = bytearray()
    method_starts: list[int] = []
    method_count = 0
    for fixture in types:
        method_starts.append(method_count + 1)
        for method in fixture.methods:
            method_count += 1
            signature = method.signature
            if signature is None:
                signature = (
                    bytes([0x00 if method.static else 0x20])
                    + _compressed(len(method.parameters))
                    + type_signature(method.returns, allow_void=True)
                    + b"".join(
                        type_signature(value, allow_void=False)
                        for value in method.parameters
                    )
                )
            flags = method.visibility
            if method.static:
                flags |= 0x0010
            if method.special_name:
                flags |= 0x0800
            methods.extend(
                struct.pack(
                    "<IHHHHH",
                    0,
                    0,
                    flags,
                    strings.add(method.name),
                    blobs.add(signature),
                    1,
                )
            )

    type_defs = bytearray()
    type_defs.extend(struct.pack("<IHHHHH", 0, module_type_name, 0, 0, 1, 1))
    for fixture, field_start, method_start in zip(
        types, field_starts, method_starts, strict=True
    ):
        flags = fixture.visibility | (0x0020 if fixture.interface else 0)
        type_defs.extend(
            struct.pack(
                "<IHHHHH",
                flags,
                strings.add(fixture.name),
                strings.add(fixture.namespace),
                coded_token(fixture.extends) if fixture.extends is not None else 0,
                field_start,
                method_start,
            )
        )

    assembly_refs = bytearray()
    for name in assembly_ref_names:
        compact_core = compact and name == "mscorlib"
        assembly_refs.extend(
            struct.pack(
                "<HHHHIHHHH",
                *((3, 5, 0, 0) if compact_core else (1, 0, 0, 0)),
                0,
                blobs.add(bytes.fromhex("969db8053d3322ac")) if compact_core else 0,
                strings.add(name),
                0,
                0,
            )
        )

    rows = {
        0x00: (1, struct.pack("<HHHHH", 0, module_name, 1, 0, 0)),
        0x01: (len(type_ref_targets), bytes(type_refs)),
        0x02: (len(types) + 1, bytes(type_defs)),
        0x04: (field_count, bytes(fields)),
        0x06: (method_count, bytes(methods)),
        0x20: (
            1,
            struct.pack(
                "<IHHHHIHHH",
                0x00008004,
                *version,
                0,
                0,
                assembly_name_index,
                0,
            ),
        ),
        0x23: (len(assembly_ref_names), bytes(assembly_refs)),
    }
    resource_rows = bytearray()
    resource_data = bytearray()
    resource_offsets: list[int] = []
    for name, payload in resources:
        resource_offsets.append(len(resource_data))
        resource_rows.extend(struct.pack("<IIHH", len(resource_data), 1, strings.add(name), 0))
        resource_data.extend(struct.pack("<I", len(payload)) + payload)
        resource_data.extend(b"\0" * (_align(len(resource_data), 8) - len(resource_data)))
    if overlap_resources and len(resource_offsets) >= 2:
        struct.pack_into("<I", resource_rows, 12, resource_offsets[0])
    rows[0x28] = (len(resources), bytes(resource_rows))
    rows = {table: value for table, value in rows.items() if value[0]}
    valid = sum(1 << table for table in rows)
    table_stream = bytearray(struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0))
    for table in sorted(rows):
        table_stream.extend(struct.pack("<I", rows[table][0]))
    for table in sorted(rows):
        table_stream.extend(rows[table][1])

    metadata = _metadata_root(
        (
            ("#~", bytes(table_stream)),
            ("#Strings", bytes(strings.data)),
            ("#Blob", bytes(blobs.data)),
            ("#GUID", b"\0" * 16),
        )
    )
    return _pe_image(metadata, bytes(resource_data))


def _metadata_root(streams: Sequence[tuple[str, bytes]]) -> bytes:
    version = b"v4.0.30319\0\0"
    prefix = bytearray(b"BSJB")
    prefix.extend(struct.pack("<HHII", 1, 1, 0, len(version)))
    prefix.extend(version)
    prefix.extend(struct.pack("<HH", 0, len(streams)))
    descriptor_size = sum(8 + _align(len(name) + 1, 4) for name, _ in streams)
    stream_offset = _align(len(prefix) + descriptor_size, 4)
    descriptors = bytearray()
    payload = bytearray()
    for name, value in streams:
        while stream_offset % 4:
            stream_offset += 1
            payload.append(0)
        descriptors.extend(struct.pack("<II", stream_offset, len(value)))
        encoded = name.encode("ascii") + b"\0"
        descriptors.extend(encoded)
        descriptors.extend(b"\0" * (_align(len(encoded), 4) - len(encoded)))
        payload.extend(value)
        stream_offset += len(value)
    root = prefix + descriptors
    root.extend(b"\0" * (_align(len(root), 4) - len(root)))
    root.extend(payload)
    return bytes(root)


def _pe_image(metadata: bytes, resources: bytes = b"") -> bytes:
    pe_offset = 0x80
    raw_pointer = 0x200
    section_rva = 0x2000
    metadata_offset = 0x100
    section = bytearray(metadata_offset + len(metadata))
    struct.pack_into("<IHHII", section, 0, 0x48, 2, 5, section_rva + metadata_offset, len(metadata))
    struct.pack_into("<I", section, 16, 0x00000001)
    section[metadata_offset : metadata_offset + len(metadata)] = metadata
    if resources:
        resources_offset = _align(len(section), 8)
        section.extend(b"\0" * (resources_offset - len(section)))
        section.extend(resources)
        struct.pack_into("<II", section, 24, section_rva + resources_offset, len(resources))
    raw_size = _align(len(section), 0x200)
    section.extend(b"\0" * (raw_size - len(section)))

    image = bytearray(raw_pointer + raw_size)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, pe_offset + 4, 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    optional = pe_offset + 24
    struct.pack_into("<H", image, optional, 0x10B)
    struct.pack_into("<I", image, optional + 32, 0x2000)
    struct.pack_into("<I", image, optional + 36, 0x200)
    struct.pack_into("<I", image, optional + 56, 0x4000)
    struct.pack_into("<I", image, optional + 60, raw_pointer)
    struct.pack_into("<H", image, optional + 68, 3)
    struct.pack_into("<I", image, optional + 92, 16)
    struct.pack_into("<II", image, optional + 96 + 14 * 8, section_rva, 0x48)
    section_header = optional + 0xE0
    image[section_header : section_header + 8] = b".text\0\0\0"
    struct.pack_into(
        "<IIII",
        image,
        section_header + 8,
        len(section),
        section_rva,
        raw_size,
        raw_pointer,
    )
    struct.pack_into("<I", image, section_header + 36, 0x60000020)
    image[raw_pointer:] = section
    return bytes(image)


def _compressed(value: int) -> bytes:
    if value < 0x80:
        return bytes((value,))
    if value < 0x4000:
        return bytes((0x80 | (value >> 8), value & 0xFF))
    if value < 0x20000000:
        return bytes(
            (
                0xC0 | (value >> 24),
                (value >> 16) & 0xFF,
                (value >> 8) & 0xFF,
                value & 0xFF,
            )
        )
    raise ValueError("compressed integer is too large")


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment
