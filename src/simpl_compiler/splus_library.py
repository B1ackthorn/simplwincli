"""Resolve SIMPL# types from the library container and dependencies named by the managed lock."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from hashlib import md5, sha256
from pathlib import Path
import io
import json
import re
import stat
import struct
import zipfile

from simplwin_fsio import windows_cannot_store
from smw_parser.bounded_io import read_bounded

from .confined_input import (
    ConfinementError, confined_directory, create_confined_file, iter_confined_relative_paths,
    read_confined_regular_file,
)


class SPlusLibraryError(ValueError):
    """A SIMPL# library dependency is missing, drifted, or ambiguous."""


LOCK_SCHEMA_VERSION = "simpl-compiler.splus-managed-lock/v1"
MAX_MANAGED_LOCK_BYTES = 1024 * 1024
MAX_LOCKED_LIBRARIES = 128
MAX_LOCKED_MEMBERS = 128
MAX_CONTAINER_BYTES = 64 * 1024 * 1024
MAX_RESOLUTION_BYTES = 256 * 1024 * 1024
MAX_SEARCH_ROOTS = 32
MAX_ARCHIVE_MEMBERS = 512
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024


def _flat_filename(value: object, label: str) -> str:
    if (
        not isinstance(value, str) or len(value) > 1024 or windows_cannot_store(value)
    ):
        raise SPlusLibraryError(f"{label} must be a flat filename")
    return value


def _hex_digest(value: object, digits: int, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(rf"[0-9a-fA-F]{{{digits}}}", value) is None:
        raise SPlusLibraryError(f"{label} must be a {digits}-digit hexadecimal digest")
    return value.lower()


def _unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SPlusLibraryError(f"managed lock repeats field {key!r}")
        result[key] = value
    return result


def load_managed_lock_document(path: str | Path) -> dict:
    try:
        document = json.loads(read_bounded(path, maximum=MAX_MANAGED_LOCK_BYTES), object_pairs_hook=_unique_json_fields)
    except (OSError, ValueError) as exc:
        raise SPlusLibraryError(f"managed lock is unreadable: {exc}") from exc
    if not isinstance(document, dict):
        raise SPlusLibraryError("managed lock must be a JSON object")
    return document

# ``TypeAttributes.VisibilityMask``; ``Public`` is the only top-level visibility a SIMPL+ module can name.
_TYPE_VISIBILITY_MASK = 0x07
_TYPE_VISIBILITY_PUBLIC = 0x01


@dataclass(frozen=True)
class PublicType:
    namespace: str
    name: str
    assembly: str

    @property
    def full_name(self) -> str:
        return f"{self.namespace}.{self.name}" if self.namespace else self.name


@dataclass(frozen=True)
class LibraryMember:
    kind: str
    readable: bool
    writable: bool


def _public_members(data: bytes, owner: PublicType, *, static: bool) -> dict[str, LibraryMember]:
    """Public members whose value types can be resolved within this assembly."""
    from .splus_assembly_identity import _Tables

    type_def, field_def, method_def, property_map, prop, semantics = 2, 4, 6, 21, 23, 24

    def owned(table, row, column, children):
        start = tables.number(table, row, column)
        count = tables.rows.get(children, 0)
        end = tables.number(table, row + 1, column) if row + 1 < tables.rows[table] else count + 1
        if not 1 <= start <= end <= count + 1:
            raise SPlusLibraryError("invalid library member range")
        return range(start - 1, end - 1)

    def accessible(flags):
        return flags & 7 == 6 and bool(flags & 0x10) == static

    def class_argument(spec):
        element = spec.blob[spec.position]
        if element == 0x12:
            spec.byte()
            return spec.compressed()
        if element == 0x13:
            spec.byte()
            return arguments.get(spec.compressed())
        spec.kind()
        return None

    def add(name, signature, prefix, readable, writable, *, literal=False):
        tagged = signature.startswith((prefix + b"\x11", prefix + b"\x12", prefix + b"\x13"))
        if inherited and (name in shadowed or not tagged):
            return
        if name in members:
            raise SPlusLibraryError("duplicate library member")
        if signature[:-1] == prefix and (kind := _PRIMITIVE_ELEMENTS.get(signature[-1])) is not None:
            members[name] = LibraryMember(kind, readable, writable)
        elif tagged:
            reference = _Signature(signature[len(prefix) + 1:])
            coded = reference.compressed()
            element = signature[len(prefix)]
            if element == 0x13:
                coded = arguments.get(coded)
            if (reference.position != len(reference.blob) or not coded or coded & 3
                    or not 0 < coded >> 2 <= tables.rows.get(type_def, 0)):
                return
            type_row = (coded >> 2) - 1
            base = tables.number(type_def, type_row, 3)
            base_type = None
            if base & 3 == 1 and 0 < base >> 2 <= tables.rows.get(1, 0):
                row = (base >> 2) - 1
                base_type = tables.string(1, row, 2), tables.string(1, row, 1)
                if base_type == ("System", "MulticastDelegate") and element == 0x12 and prefix == b"\x08\x00":
                    members[name] = LibraryMember("delegate", readable, writable)
                if base_type == ("System", "Enum") and element == 0x11:
                    full = ".".join(filter(None, (tables.string(type_def, type_row, 2), tables.string(type_def, type_row, 1))))
                    if not static or (literal and owner.full_name == full):
                        members[name] = LibraryMember(f"enum:{full}", readable, writable)
            if element in (0x12, 0x13) and base_type not in (
                    ("System", "MulticastDelegate"), ("System", "Enum"), ("System", "ValueType")):
                full = ".".join(filter(None, (tables.string(type_def, type_row, 2), tables.string(type_def, type_row, 1))))
                members[name] = LibraryMember(f"object:{full}", readable, writable)

    members: dict[str, LibraryMember] = {}
    try:
        tables = _Tables(data)
        if any(tables.rows.get(pointer) for pointer in (3, 5, 22)):
            raise SPlusLibraryError("indirect library member tables are unsupported")
        owners = [row for row in range(tables.rows.get(type_def, 0))
                  if tables.number(type_def, row, 0) & 7 == 1 and tables.string(type_def, row, 1) == owner.name
                  and tables.string(type_def, row, 2) == owner.namespace]
        if len(owners) != 1:
            raise SPlusLibraryError("library member owner is absent or ambiguous")
        row = owners[0]
        seen = set()
        shadowed = set()
        arguments = {}
        while True:
            if row in seen:
                raise SPlusLibraryError("cyclic library base type")
            seen.add(row)
            inherited = row != owners[0]
            declared = set()
            for index in owned(type_def, row, 4, field_def):
                flags = tables.number(field_def, index, 0)
                declared.add(tables.string(field_def, index, 1))
                if accessible(flags):
                    add(tables.string(field_def, index, 1), tables.blob(field_def, index, 2), b"\x06", True, not flags & 0x60,
                        literal=bool(flags & 0x40))
            methods = owned(type_def, row, 5, method_def)
            access: dict[int, int] = {}
            for index in range(tables.rows.get(semantics, 0)):
                association = tables.number(semantics, index, 2)
                method = tables.number(semantics, index, 1) - 1
                if association & 1 and method in methods and accessible(tables.number(method_def, method, 2)):
                    pid = (association >> 1) - 1
                    access[pid] = access.get(pid, 0) | tables.number(semantics, index, 0)
                elif static and not association & 1 and method in methods and tables.number(semantics, index, 0) == 8:
                    if accessible(tables.number(method_def, method, 2)) and 0 < association >> 1 <= tables.rows.get(20, 0):
                        members[tables.string(20, (association >> 1) - 1, 1)] = LibraryMember("event", False, False)
            for index in range(tables.rows.get(property_map, 0)):
                if tables.number(property_map, index, 0) == row + 1:
                    for pid in owned(property_map, index, 1, prop):
                        declared.add(tables.string(prop, pid, 1))
                        modes = access.get(pid, 0)
                        if modes & 3:
                            prefix = b"\x08\x00" if static else b"\x28\x00"
                            add(tables.string(prop, pid, 1), tables.blob(prop, pid, 2), prefix, bool(modes & 2), bool(modes & 1))
            base = tables.number(type_def, row, 3)
            if not static and base & 3 == 2 and 0 < base >> 2 <= tables.rows.get(0x1B, 0):
                # A property on EventArgs<T> has type !0. Its derived class supplies the actual type.
                spec = _Signature(tables.blob(0x1B, (base >> 2) - 1, 0))
                if spec.byte() != 0x15 or spec.byte() != 0x12:
                    break
                base = spec.compressed()
                arguments = {i: class_argument(spec) for i in range(spec.compressed())}
                if spec.position != len(spec.blob):
                    raise SPlusLibraryError("invalid generic base class signature")
            else:
                arguments = {}
            if static or base & 3 or not (0 < base >> 2 <= tables.rows.get(type_def, 0)):
                break
            shadowed.update(declared)
            row = (base >> 2) - 1
    except SPlusLibraryError:
        raise
    except (struct.error, ValueError, IndexError, KeyError, RecursionError) as error:
        raise SPlusLibraryError("library member metadata is unreadable") from error
    return members


def _section_map(data: bytes) -> tuple[list[tuple[int, int, int]], int, int]:
    """Return ([(virtual_addr, span, raw_ptr)], cli_directory_rva, magic)."""

    if data[:2] != b"MZ":
        raise SPlusLibraryError("member is not a PE image")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise SPlusLibraryError("member has no PE signature")
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    # Data directory 14 is the CLI header, after 96 (PE32) or 112 (PE32+) bytes of optional-header fields.
    directories = optional + (112 if magic == 0x20B else 96)
    cli_rva = struct.unpack_from("<I", data, directories + 14 * 8)[0]
    sections = []
    base = pe + 24 + optional_size
    for index in range(section_count):
        off = base + index * 40
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, max(vsize, rsize), rptr))
    return sections, cli_rva, magic


def _rva_to_offset(sections: list[tuple[int, int, int]], rva: int) -> int:
    for vaddr, span, rptr in sections:
        if vaddr <= rva < vaddr + span:
            return rptr + (rva - vaddr)
    raise SPlusLibraryError(f"RVA {rva:#x} is outside every section")


def _metadata_streams(data: bytes) -> dict[str, tuple[int, int]]:
    sections, cli_rva, _magic = _section_map(data)
    if not cli_rva:
        raise SPlusLibraryError("member carries no CLI header (not managed code)")
    cli = _rva_to_offset(sections, cli_rva)
    meta_rva, meta_size = struct.unpack_from("<II", data, cli + 8)
    root = _rva_to_offset(sections, meta_rva)
    if data[root : root + 4] != b"BSJB":
        raise SPlusLibraryError("member has no BSJB metadata root")
    version_length = struct.unpack_from("<I", data, root + 12)[0]
    cursor = root + 16 + version_length + 2  # + flags
    stream_count = struct.unpack_from("<H", data, cursor)[0]
    cursor += 2
    streams: dict[str, tuple[int, int]] = {}
    for _ in range(stream_count):
        offset, size = struct.unpack_from("<II", data, cursor)
        cursor += 8
        end = data.index(b"\0", cursor)
        name = data[cursor:end].decode("ascii")
        cursor = end + 1
        cursor += (-(cursor - root)) % 4
        streams[name] = (root + offset, size)
    if meta_size and root + meta_size > len(data):
        raise SPlusLibraryError("metadata extends past the end of the member")
    return streams


def is_managed_assembly(data: bytes) -> bool:
    try:
        _sections, cli_rva, _magic = _section_map(data)
    except (SPlusLibraryError, struct.error, ValueError, IndexError):
        return False
    return bool(cli_rva)


class _Metadata:
    def __init__(self, data: bytes, assembly: str) -> None:
        streams = _metadata_streams(data)
        if "#~" not in streams:
            raise SPlusLibraryError(f"{assembly}: no compressed metadata table stream")
        strings_offset, strings_size = streams.get("#Strings", (0, 0))
        if not strings_size:
            raise SPlusLibraryError(f"{assembly}: no #Strings heap")
        self.assembly = assembly
        self.data = data
        self.strings = strings_offset
        self.blobs = streams.get("#Blob", (0, 0))[0]

        table_offset, _table_size = streams["#~"]
        heap_sizes = data[table_offset + 6]
        self.string_index = 4 if heap_sizes & 0x01 else 2
        guid_index = 4 if heap_sizes & 0x02 else 2
        self.blob_index = 4 if heap_sizes & 0x04 else 2
        valid = struct.unpack_from("<Q", data, table_offset + 8)[0]
        cursor = table_offset + 24
        self.rows: dict[int, int] = {}
        for table in range(64):
            if valid & (1 << table):
                self.rows[table] = struct.unpack_from("<I", data, cursor)[0]
                cursor += 4

        def coded_index(tables: tuple[int, ...], tag_bits: int) -> int:
            largest = max((self.rows.get(table, 0) for table in tables), default=0)
            return 4 if largest >= (1 << (16 - tag_bits)) else 2

        def simple_index(table: int) -> int:
            return 4 if self.rows.get(table, 0) >= (1 << 16) else 2

        # Module (0x00) and TypeRef (0x01) precede TypeDef (0x02); their widths are all a type read needs to skip them.
        module_row = 2 + self.string_index + 3 * guid_index
        self.scope_index = coded_index((0x00, 0x1A, 0x23, 0x01), 2)
        self.typeref_row = self.scope_index + 2 * self.string_index
        self.typeref = cursor + self.rows.get(0x00, 0) * module_row
        self.typedef = self.typeref + self.rows.get(0x01, 0) * self.typeref_row

        self.extends_index = coded_index((0x02, 0x01, 0x1B), 2)
        self.field_list_index = simple_index(0x04)
        self.method_list_index = simple_index(0x06)
        self.typedef_row = 4 + 2 * self.string_index + self.extends_index + self.field_list_index + self.method_list_index
        # Field (0x04) and MethodDef (0x06) follow TypeDef; FieldPtr and MethodPtr sit between only when uncompressed.
        field_row = 2 + self.string_index + self.blob_index
        self.method_row = 4 + 2 + 2 + self.string_index + self.blob_index + simple_index(0x08)
        self.indirect = bool(self.rows.get(0x03) or self.rows.get(0x05))
        self.method = (
            self.typedef
            + self.rows.get(0x02, 0) * self.typedef_row
            + self.rows.get(0x04, 0) * field_row
        )

    def cell(self, offset: int, width: int) -> int:
        return int.from_bytes(self.data[offset : offset + width], "little")

    def string(self, index: int) -> str:
        start = self.strings + index
        end = self.data.index(b"\0", start)
        return self.data[start:end].decode("utf-8")

    def blob(self, index: int) -> bytes:
        start = self.blobs + index
        first = self.data[start]
        if first & 0x80 == 0:
            skip, length = 1, first
        elif first & 0xC0 == 0x80:
            skip, length = 2, ((first & 0x3F) << 8) | self.data[start + 1]
        else:
            skip, length = 4, int.from_bytes(self.data[start : start + 4], "big") & 0x1FFFFFFF
        if start + skip + length > len(self.data):
            raise SPlusLibraryError(f"{self.assembly}: a signature runs past the end of the assembly")
        return self.data[start + skip : start + skip + length]


def read_public_types(data: bytes, *, assembly: str) -> tuple[PublicType, ...]:
    metadata = _Metadata(data, assembly)
    out: list[PublicType] = []
    for row in range(metadata.rows.get(0x02, 0)):
        base = metadata.typedef + row * metadata.typedef_row
        flags = struct.unpack_from("<I", data, base)[0]
        if flags & _TYPE_VISIBILITY_MASK != _TYPE_VISIBILITY_PUBLIC:
            continue
        width = metadata.string_index
        name_idx = metadata.cell(base + 4, width)
        ns_idx = metadata.cell(base + 4 + width, width)
        out.append(
            PublicType(
                namespace=metadata.string(ns_idx),
                name=metadata.string(name_idx),
                assembly=assembly,
            )
        )
    return tuple(out)


_TYPE_INTERFACE = 0x20
_VISIBILITY_NOT_PUBLIC = 0x00
_VISIBILITY_NESTED_PUBLIC = 0x02
_VISIBILITY_NESTED_PRIVATE = 0x03
_VALUE_BASES = frozenset({("System", "ValueType"), ("System", "Enum")})


def read_namespaces(data: bytes, *, assembly: str) -> tuple[str, ...]:
    """Follow vendor reflection order and assign each nested type to its outermost namespace."""

    from .splus_assembly_identity import _CODED, _Tables

    typedef, typeref, nested_class, generic_param = 0x02, 0x01, 0x29, 0x2A
    try:
        tables = _Tables(data)
        rows = tables.rows.get(typedef, 0)
        enclosing = {tables.number(nested_class, row, 0) - 1: tables.number(nested_class, row, 1) - 1
                     for row in range(tables.rows.get(nested_class, 0))}
        owner_bits, owners = _CODED["type_or_method_def"]
        generic = set()
        for row in range(tables.rows.get(generic_param, 0)):
            owner = tables.number(generic_param, row, 2)
            if owners[owner & ((1 << owner_bits) - 1)] == typedef:
                generic.add((owner >> owner_bits) - 1)
        base_bits, bases = _CODED["type_def_or_ref"]

        def base_of(row: int) -> tuple[str, str] | None:
            extends = tables.number(typedef, row, 3)
            index = (extends >> base_bits) - 1
            if index < 0:
                return None
            table = bases[extends & ((1 << base_bits) - 1)]
            if table in {typedef, typeref}:
                return tables.string(table, index, 2), tables.string(table, index, 1)
            return "", ""  # a generic instantiation

        def namespace_of(row: int) -> str:
            seen = set()
            while row in enclosing:
                if row in seen:
                    raise SPlusLibraryError(f"{assembly}: type nesting contains a cycle")
                seen.add(row)
                row = enclosing[row]
            return tables.string(typedef, row, 2)

        reflected: dict[str, None] = {}
        others: dict[str, None] = {}
        for row in range(1, rows):
            flags = tables.number(typedef, row, 0)
            visibility, nested, base = flags & _TYPE_VISIBILITY_MASK, row in enclosing, base_of(row)
            is_class = not flags & _TYPE_INTERFACE and base not in _VALUE_BASES
            if visibility == _VISIBILITY_NOT_PUBLIC or (is_class and nested and visibility == _VISIBILITY_NESTED_PRIVATE):
                continue
            namespace = namespace_of(row)
            if not namespace:
                continue
            if row in generic or base is None or tables.string(typedef, row, 1).startswith("<"):
                kept = False
            elif base[1] == "Enum":
                kept = visibility == (_VISIBILITY_NESTED_PUBLIC if nested else _TYPE_VISIBILITY_PUBLIC)
            else:
                kept = base[1] != "ValueType" or not nested
            (reflected if kept else others).setdefault(namespace)
    except (struct.error, ValueError, IndexError, KeyError) as error:
        raise SPlusLibraryError(f"{assembly}: type metadata is unreadable") from error
    return (*reflected, *(name for name in others if name not in reflected))


#: ECMA-335 element types that name a C# primitive, by the keyword that spells it.
_PRIMITIVE_ELEMENTS = {
    0x02: "bool",
    0x03: "char",
    0x04: "sbyte",
    0x05: "byte",
    0x06: "short",
    0x07: "ushort",
    0x08: "int",
    0x09: "uint",
    0x0A: "long",
    0x0B: "ulong",
    0x0C: "float",
    0x0D: "double",
    0x0E: "string",
}
_ELEMENT_VOID = 0x01
_ELEMENT_BYREF = 0x10
_ELEMENT_SZARRAY = 0x1D
_METHOD_ACCESS_MASK = 0x0007
_METHOD_PUBLIC = 0x0006
_METHOD_STATIC = 0x0010


class _Signature:
    def __init__(self, blob: bytes, named_type=None) -> None:
        self.blob = blob
        self.position = 0
        self.named_type = named_type

    def byte(self) -> int:
        if self.position >= len(self.blob):
            raise SPlusLibraryError("a method signature ends inside a type")
        value = self.blob[self.position]
        self.position += 1
        return value

    def compressed(self) -> int:
        first = self.byte()
        if first & 0x80 == 0:
            return first
        if first & 0xC0 == 0x80:
            return ((first & 0x3F) << 8) | self.byte()
        return ((first & 0x1F) << 24) | (self.byte() << 16) | (self.byte() << 8) | self.byte()

    def kind(self) -> str:
        """Primitive/runtime-string kinds, arrays or by-reference parameters; other types stay opaque."""

        element = self.byte()
        while element in (0x1F, 0x20):  # a custom modifier qualifies the type that follows it
            self.compressed()
            element = self.byte()
        if element in _PRIMITIVE_ELEMENTS:
            return _PRIMITIVE_ELEMENTS[element]
        if element == _ELEMENT_VOID:
            return "void"
        if element == _ELEMENT_BYREF:
            self.kind()
            return "ref"
        if element == _ELEMENT_SZARRAY:
            return f"{self.kind()}[]"
        if element in (0x11, 0x12):
            coded = self.compressed()
            if self.named_type is not None and self.named_type(coded) == "Crestron.SimplSharp.SimplSharpString":
                return "simplsharp_string"
        elif element == 0x13:  # generic type parameter
            return f"!{self.compressed()}"
        elif element == 0x1E:  # generic method parameter
            self.compressed()
        elif element in (0x0F, 0x45):  # pointer, pinned
            self.kind()
        elif element == 0x15:  # generic instantiation: class or value type, its name, then the arguments
            self.byte()
            self.compressed()
            for _ in range(self.compressed()):
                self.kind()
        elif element == 0x14:  # array: element type, rank, sizes, lower bounds
            self.kind()
            self.compressed()
            for _ in range(self.compressed()):
                self.compressed()
            for _ in range(self.compressed()):
                self.compressed()
        elif element == 0x1B:  # function pointer: a method signature
            self.method()
        elif element not in (0x16, 0x18, 0x19, 0x1C):  # typed reference, native integers, object
            raise SPlusLibraryError(f"a method signature holds the unknown element type {element:#x}")
        return "other"

    def method(self) -> tuple[str, ...]:
        """The parameter kinds of the method signature at the cursor."""

        convention = self.byte()
        if convention & 0x10:
            self.compressed()  # generic parameter count
        count = self.compressed()
        self.kind()  # the return type
        return tuple(self.kind() for _ in range(count))


_BASE_NOT_READ = "<base type not read>"


@dataclass(frozen=True)
class DeclaredType:
    base: str | None
    methods: tuple[tuple[str, tuple[str, ...] | None], ...]
    statics: tuple[tuple[str, tuple[str, ...] | None], ...] = ()
    base_arguments: tuple[str, ...] = ()


def read_declared_types(data: bytes, *, assembly: str) -> dict[str, DeclaredType]:
    metadata = _Metadata(data, assembly)
    if metadata.indirect:
        raise SPlusLibraryError(f"{assembly}: its method table is indirect, which this reader does not follow")
    count = metadata.rows.get(0x02, 0)
    method_total = metadata.rows.get(0x06, 0)
    width = metadata.string_index
    extends_at = 4 + 2 * width
    method_list_at = extends_at + metadata.extends_index + metadata.field_list_index
    tables = None

    def row_of(row: int) -> int:
        return metadata.typedef + row * metadata.typedef_row

    def full_name(namespace_index: int, name_index: int) -> str:
        namespace, name = metadata.string(namespace_index), metadata.string(name_index)
        return f"{namespace}.{name}" if namespace else name

    def top_level(row: int) -> bool:
        return struct.unpack_from("<I", data, row_of(row))[0] & _TYPE_VISIBILITY_MASK <= _TYPE_VISIBILITY_PUBLIC

    def base_of(coded: int) -> str | None:
        tag, row = coded & 3, (coded >> 2) - 1
        if row < 0:
            return None
        if tag == 0 and row < count and top_level(row):
            at = row_of(row)
            return full_name(metadata.cell(at + 4 + width, width), metadata.cell(at + 4, width))
        if tag == 1 and row < metadata.rows.get(0x01, 0):
            at = metadata.typeref + row * metadata.typeref_row
            if metadata.cell(at, metadata.scope_index) & 3 != 3:  # a nested type is not named by its own row
                at += metadata.scope_index
                return full_name(metadata.cell(at + width, width), metadata.cell(at, width))
        return _BASE_NOT_READ

    def methods_of(first: int, last: int, static: bool) -> tuple[tuple[str, tuple[str, ...] | None], ...]:
        found = []
        for rid in range(first, min(last, method_total + 1)):
            at = metadata.method + (rid - 1) * metadata.method_row
            flags = metadata.cell(at + 6, 2)
            if flags & _METHOD_ACCESS_MASK != _METHOD_PUBLIC or bool(flags & _METHOD_STATIC) != static:
                continue
            try:
                parameters = _Signature(metadata.blob(metadata.cell(at + 8 + width, metadata.blob_index)), base_of).method()
            except SPlusLibraryError:
                parameters = None
            found.append((metadata.string(metadata.cell(at + 8, width)), parameters))
        return tuple(found)

    # A type's methods run from its own MethodList to the next row's; nested types hold rows in the range too.
    starts = [metadata.cell(row_of(row) + method_list_at, metadata.method_list_index) for row in range(count)]
    declared: dict[str, DeclaredType] = {}
    for row in range(count):
        if not top_level(row):
            continue
        at = row_of(row)
        name = full_name(metadata.cell(at + 4 + width, width), metadata.cell(at + 4, width))
        last = starts[row + 1] if row + 1 < count else method_total + 1
        extends = metadata.cell(at + extends_at, metadata.extends_index)
        base, arguments = base_of(extends), ()
        if extends & 3 == 2:
            from .splus_assembly_identity import _Tables

            if tables is None:
                tables = _Tables(data)
            rid = extends >> 2
            if not 1 <= rid <= tables.rows.get(0x1B, 0):
                raise SPlusLibraryError("generic base class signature is absent")
            spec = _Signature(tables.blob(0x1B, rid - 1, 0), base_of)
            if spec.byte() == 0x15 and spec.byte() == 0x12:  # GENERICINST CLASS
                base = base_of(spec.compressed())
                arguments = tuple(spec.kind() for _ in range(spec.compressed()))
                if spec.position != len(spec.blob):
                    raise SPlusLibraryError("invalid generic base class signature")
        declared.setdefault(
            name,
            DeclaredType(
                base,
                methods_of(starts[row], last, False),
                methods_of(starts[row], last, True),
                arguments,
            ),
        )
    return declared


def declared_types(assemblies) -> dict[str, DeclaredType]:
    """The declared types of ``(file name, bytes)`` assemblies together; a full name two of them declare keeps the first."""

    declared: dict[str, DeclaredType] = {}
    for filename, payload in assemblies:
        try:
            found = read_declared_types(payload, assembly=filename)
        except (struct.error, ValueError, IndexError) as error:  # SPlusLibraryError is a ValueError
            reason = str(error)
            raise SPlusLibraryError(reason if reason.startswith(f"{filename}:") else f"{filename}: {reason}") from error
        for name, entry in found.items():
            declared.setdefault(name, entry)
    return declared


def method_overloads(declared: dict[str, DeclaredType], full_name: str, method: str) -> tuple[tuple[str, ...], ...] | None:
    """Return None for unknown signatures and an empty tuple for a verified absence of overloads."""

    found: dict[tuple[str, ...], None] = {}
    name: str | None = full_name
    arguments: tuple[str, ...] = ()

    def substitute(kind: str) -> str:
        if not kind.startswith("!"):
            return kind
        parameter, brackets, suffix = kind[1:].partition("[")
        index = int(parameter)
        if index >= len(arguments):
            raise SPlusLibraryError("library method has an unbound generic type parameter")
        return arguments[index] + brackets + suffix

    seen: set[str] = set()
    while name is not None and name not in seen:
        seen.add(name)
        entry = declared.get(name)
        if entry is None:
            return tuple(found) if found else None
        for method_name, parameters in entry.methods:
            if method_name == method:
                if parameters is None:
                    return None
                found.setdefault(tuple(substitute(kind) for kind in parameters), None)
        arguments = tuple(substitute(kind) for kind in entry.base_arguments)
        name = entry.base
    return tuple(found)


def static_method_overloads(declared: dict[str, DeclaredType], full_name: str, method: str) -> tuple[tuple[str, ...], ...] | None:
    """An empty tuple means the type declares no public static overload of that name."""

    entry = declared.get(full_name)
    if entry is None:
        return None
    found: dict[tuple[str, ...], None] = {}
    for method_name, parameters in entry.statics:
        if method_name == method:
            if parameters is None:
                return None
            found.setdefault(parameters, None)
    return tuple(found)


@dataclass(frozen=True)
class LockedMember:
    filename: str
    sha256: str
    md5: str


@dataclass(frozen=True)
class LockedLibrary:
    name: str
    container: str
    container_sha256: str
    main_assembly: str
    members: tuple[LockedMember, ...]


@dataclass(frozen=True)
class SimplSharpLock:
    libraries: dict

    @classmethod
    def from_document(cls, document: dict) -> "SimplSharpLock":
        if not isinstance(document, dict):
            raise SPlusLibraryError("managed lock must be a JSON object")
        version = document.get("schema_version")
        if version != LOCK_SCHEMA_VERSION:
            raise SPlusLibraryError(
                f"lock schema {version!r} is not {LOCK_SCHEMA_VERSION!r}"
            )
        entries = document.get("simplsharp_libraries", [])
        if not isinstance(entries, list) or len(entries) > MAX_LOCKED_LIBRARIES:
            raise SPlusLibraryError("managed lock must contain a bounded library list")
        libraries = {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise SPlusLibraryError("managed lock library must be an object")
            name = _flat_filename(entry.get("name"), "library name")
            if name.casefold() in libraries:
                raise SPlusLibraryError(f"lock names {name!r} more than once")
            rows = entry.get("members")
            if not isinstance(rows, list) or len(rows) > MAX_LOCKED_MEMBERS:
                raise SPlusLibraryError(f"library {name!r} must contain a bounded member list")
            members = []
            seen = set()
            for row in rows:
                if not isinstance(row, dict):
                    raise SPlusLibraryError(f"library {name!r} member must be an object")
                filename = _flat_filename(row.get("filename"), "library member")
                if filename.casefold() in seen:
                    raise SPlusLibraryError(f"library {name!r} repeats member {filename!r}")
                seen.add(filename.casefold())
                members.append(LockedMember(filename, _hex_digest(row.get("sha256"), 64, "member sha256"),
                                            _hex_digest(row.get("md5"), 32, "member md5")))
            libraries[name.casefold()] = LockedLibrary(
                name=name,
                container=_flat_filename(entry.get("container"), "library container"),
                container_sha256=_hex_digest(entry.get("container_sha256"), 64, "container sha256"),
                main_assembly=_flat_filename(entry.get("main_assembly"), "main assembly"),
                members=tuple(members),
            )
        return cls(libraries=libraries)

    @classmethod
    def from_path(cls, path: Path) -> "SimplSharpLock":
        return cls.from_document(load_managed_lock_document(path))


def _resolve_public_type(types, simple_name: str, label: str) -> PublicType:
    matches = [t for t in types if t.name == simple_name]
    if not matches:
        matches = [t for t in types if t.name.casefold() == simple_name.casefold()]
    if not matches:
        raise SPlusLibraryError(
            f"SIMPL# library {label!r} exposes no public type {simple_name!r}"
        )
    distinct = sorted({t.full_name for t in matches})
    if len(distinct) > 1:
        raise SPlusLibraryError(
            f"type {simple_name!r} is ambiguous in SIMPL# library {label!r}: {', '.join(distinct)}"
        )
    return matches[0]


def _unique_namespaces(assemblies) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for filename, payload in assemblies:
        for namespace in read_namespaces(payload, assembly=filename):
            seen.setdefault(namespace)
    return tuple(seen)


@dataclass(frozen=True)
class ResolvedLibrary:
    name: str
    container_path: Path
    container_sha256: str
    main_assembly: str
    assemblies: tuple[Path, ...]
    types: tuple[PublicType, ...]

    def resolve_type(self, simple_name: str) -> PublicType:
        return _resolve_public_type(self.types, simple_name, self.name)

    def public_members(self, owner: PublicType, *, static: bool) -> dict[str, LibraryMember]:
        for path in self.assemblies:
            if path.name == owner.assembly:
                return _public_members(path.read_bytes(), owner, static=static)
        raise SPlusLibraryError("library member assembly is absent")

    @cached_property
    def using_namespaces(self) -> tuple[str, ...]:
        return _unique_namespaces((path.name, path.read_bytes()) for path in self.assemblies)

    @cached_property
    def _declared(self) -> dict[str, DeclaredType]:
        return declared_types((path.name, path.read_bytes()) for path in self.assemblies)

    def method_overloads(self, full_name: str, method: str) -> tuple[tuple[str, ...], ...] | None:
        return method_overloads(self._declared, full_name, method)

    def static_method_overloads(self, full_name: str, method: str) -> tuple[tuple[str, ...], ...] | None:
        return static_method_overloads(self._declared, full_name, method)


@dataclass(frozen=True)
class LibraryClosure:
    names: tuple[str, ...]
    types: tuple[PublicType, ...]
    assemblies: tuple[tuple[str, bytes], ...] = field(default=(), repr=False, compare=False)

    def resolve_type(self, simple_name: str) -> PublicType:
        return _resolve_public_type(self.types, simple_name, ", ".join(self.names))

    def public_members(self, owner: PublicType, *, static: bool) -> dict[str, LibraryMember]:
        for filename, data in self.assemblies:
            if filename == owner.assembly:
                return _public_members(data, owner, static=static)
        raise SPlusLibraryError("library member assembly is absent")

    @cached_property
    def using_namespaces(self) -> tuple[str, ...]:
        return _unique_namespaces(self.assemblies)

    @cached_property
    def _declared(self) -> dict[str, DeclaredType]:
        return declared_types(self.assemblies)

    def method_overloads(self, full_name: str, method: str) -> tuple[tuple[str, ...], ...] | None:
        return method_overloads(self._declared, full_name, method)

    def static_method_overloads(self, full_name: str, method: str) -> tuple[tuple[str, ...], ...] | None:
        return static_method_overloads(self._declared, full_name, method)


def closure_from_assemblies(names, assemblies) -> LibraryClosure:
    types: list[PublicType] = []
    for filename, payload in assemblies.items():
        try:
            types.extend(read_public_types(payload, assembly=filename))
        except (SPlusLibraryError, struct.error, ValueError, IndexError) as error:
            raise SPlusLibraryError("a linked library assembly is not readable managed code") from error
    return LibraryClosure(tuple(names), tuple(types), tuple(assemblies.items()))


def _digest(payload: bytes) -> str:
    return sha256(payload).hexdigest()


def resolve_locked_container(
    name: str, *, lock: SimplSharpLock, search_roots
) -> tuple[LockedLibrary, Path, bytes]:
    """Return verified container bytes so staging never has to reopen the path after validation."""

    locked = lock.libraries.get(name.casefold())
    if locked is None:
        raise SPlusLibraryError(
            f"#USER_SIMPLSHARP_LIBRARY {name!r} is not in the project lock"
        )

    _flat_filename(locked.container, "library container")
    found = False
    accepted: tuple[Path, bytes, tuple[int, int]] | None = None
    total = 0
    try:
        for index, root in enumerate(search_roots):
            if index >= MAX_SEARCH_ROOTS:
                raise SPlusLibraryError("container search exceeds the root-count limit")
            root = Path(root)
            for relative in iter_confined_relative_paths(root, locked.container):
                confined = read_confined_regular_file(root, relative, maximum=MAX_CONTAINER_BYTES)
                if confined is None:
                    continue
                found = True
                total += len(confined.payload)
                if total > MAX_RESOLUTION_BYTES:
                    raise SPlusLibraryError("container search exceeds the total-byte limit")
                if _digest(confined.payload) != locked.container_sha256:
                    continue
                if accepted is not None and accepted[2] != confined.identity:
                    raise SPlusLibraryError(
                        f"{locked.container!r} resolves to more than one distinct path; the search roots are ambiguous"
                    )
                accepted = (root / relative, confined.payload, confined.identity)
    except ConfinementError as exc:
        raise SPlusLibraryError(f"cannot read locked container {locked.container!r}: {exc}") from exc
    if not found:
        raise SPlusLibraryError(
            f"locked SIMPL# container {locked.container!r} for {name!r} was not "
            "found under any supplied search root"
        )
    if accepted is None:
        raise SPlusLibraryError(
            f"every candidate for {locked.container!r} drifted from the locked "
            f"digest {locked.container_sha256}"
        )
    path, payload, _identity = accepted
    return locked, path, payload


def resolve_simplsharp_library(
    name: str,
    *,
    lock: SimplSharpLock,
    search_roots,
    extract_root: Path,
) -> ResolvedLibrary:
    locked, container, container_bytes = resolve_locked_container(
        name, lock=lock, search_roots=search_roots
    )

    types: list[PublicType] = []
    expected = {}
    if len(locked.members) > MAX_LOCKED_MEMBERS:
        raise SPlusLibraryError("locked library exceeds the member-count limit")
    for member in locked.members:
        filename = _flat_filename(member.filename, "library member")
        if filename.casefold() in {item.casefold() for item in expected}:
            raise SPlusLibraryError(f"locked library repeats member {filename!r}")
        expected[filename] = member
    payloads: dict[str, bytes] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(container_bytes)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise SPlusLibraryError("container exceeds the archive member-count limit")
            names = [item.filename.casefold() for item in infos]
            if len(names) != len(set(names)):
                raise SPlusLibraryError("container has duplicate or case-colliding member names")
            present = {info.filename: info for info in infos}
            missing = sorted(set(expected) - set(present))
            if missing:
                raise SPlusLibraryError(
                    f"{locked.container!r} is missing locked member(s): {', '.join(missing)}"
                )
            if locked.main_assembly not in expected:
                raise SPlusLibraryError(
                    f"lock for {name!r} does not list its own main assembly {locked.main_assembly!r}"
                )
            for filename in sorted(expected):
                member, info = expected[filename], present[filename]
                if (
                    info.is_dir() or info.flag_bits & 1 or stat.S_ISLNK(info.external_attr >> 16)
                    or info.file_size > MAX_MEMBER_BYTES
                ):
                    raise SPlusLibraryError(f"container member {filename!r} is unsafe or exceeds the byte limit")
                total += info.file_size
                if total > MAX_EXTRACTED_BYTES:
                    raise SPlusLibraryError("container exceeds the total expanded-byte limit")
                with archive.open(info) as stream:
                    payload = stream.read(info.file_size + 1)
                if len(payload) != info.file_size:
                    raise SPlusLibraryError(f"container member {filename!r} has inconsistent size")
                if _digest(payload) != member.sha256:
                    raise SPlusLibraryError(f"{filename} in {locked.container!r} drifted from its locked sha256")
                if md5(payload).hexdigest() != member.md5:
                    raise SPlusLibraryError(f"{filename} in {locked.container!r} drifted from the container manifest's own md5")
                if filename.casefold().endswith(".dll"):
                    types.extend(read_public_types(payload, assembly=filename))
                    payloads[filename] = payload
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise SPlusLibraryError(f"cannot read locked container {locked.container!r}: {exc}") from exc

    extract_root = Path(extract_root)
    extract_root.mkdir(parents=True, exist_ok=True)
    try:
        with confined_directory(extract_root) as directory:
            for filename, payload in payloads.items():
                try:
                    stream = create_confined_file(directory, filename)
                except FileExistsError:
                    existing = read_confined_regular_file(directory, filename, maximum=MAX_MEMBER_BYTES)
                    if existing is None or existing.payload != payload:
                        raise SPlusLibraryError(f"assembly output {filename!r} already exists with different or unsafe content")
                else:
                    with stream:
                        stream.write(payload)
    except OSError as exc:
        raise SPlusLibraryError(f"cannot materialize locked assemblies: {exc}") from exc

    return ResolvedLibrary(
        name=name,
        container_path=container,
        container_sha256=locked.container_sha256,
        main_assembly=locked.main_assembly,
        assemblies=tuple(extract_root / filename for filename in payloads),
        types=tuple(types),
    )
