from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha1, sha256
from pathlib import Path
import struct
from typing import Any, Iterable, Sequence


RESULT_SCHEMA = "simplwin.simplsharp-assembly-safety/v1"
REFUSAL_INPUT = "SPLUS-ASSEMBLY-INPUT"
REFUSAL_METADATA = "SPLUS-ASSEMBLY-METADATA"
REFUSAL_FIELD_TYPE = "SPLUS-ASSEMBLY-FIELD-TYPE"
REFUSAL_UNSAFE = "SPLUS-ASSEMBLY-UNSAFE"

_TABLE_MODULE = 0x00
_TABLE_TYPE_REF = 0x01
_TABLE_TYPE_DEF = 0x02
_TABLE_FIELD = 0x04
_TABLE_METHOD_DEF = 0x06
_TABLE_EVENT = 0x14
_TABLE_PROPERTY = 0x17
_TABLE_MODULE_REF = 0x1A
_TABLE_TYPE_SPEC = 0x1B
_TABLE_ASSEMBLY = 0x20
_TABLE_ASSEMBLY_REF = 0x23
_TABLE_NESTED_CLASS = 0x29
_POINTER_TABLES = {0x03, 0x05, 0x07, 0x13, 0x16}
_TYPE_DEF_OR_REF = (_TABLE_TYPE_DEF, _TABLE_TYPE_REF, _TABLE_TYPE_SPEC)
_RESOLUTION_SCOPE = (
    _TABLE_MODULE,
    _TABLE_MODULE_REF,
    _TABLE_ASSEMBLY_REF,
    _TABLE_TYPE_REF,
)

_FIELD_STATIC = 0x0010
_FIELD_ACCESS_MASK = 0x0007
_METHOD_STATIC = 0x0010
_METHOD_ACCESS_MASK = 0x0007
_METHOD_SPECIAL_NAME = 0x0800
_TYPE_INTERFACE = 0x0020
_TYPE_VISIBILITY_MASK = 0x07

_PRIMITIVE_TYPES = {
    0x02: "Boolean",
    0x03: "Char",
    0x04: "SByte",
    0x05: "Byte",
    0x06: "Int16",
    0x07: "UInt16",
    0x08: "Int32",
    0x09: "UInt32",
    0x0A: "Int64",
    0x0B: "UInt64",
    0x0C: "Single",
    0x0D: "Double",
    0x0E: "String",
    0x16: "TypedReference",
    0x18: "IntPtr",
    0x19: "UIntPtr",
    0x1C: "Object",
}


class _MetadataFailure(ValueError):
    def __init__(self, detail: str, *, kind: str = "malformed_metadata") -> None:
        super().__init__(detail)
        self.kind = kind


class _SignatureFailure(ValueError):
    def __init__(self, detail: str, *, kind: str = "unresolved_field_type") -> None:
        super().__init__(detail)
        self.kind = kind


@dataclass(frozen=True)
class AssemblyInput:
    name: str
    payload: bytes


@dataclass(frozen=True)
class AssemblySafetyResult:
    assembly_set_sha256: str
    assemblies: tuple[dict[str, Any], ...]
    collisions: tuple[dict[str, Any], ...]
    hierarchical_static_fields: tuple[dict[str, Any], ...]
    errors: tuple[dict[str, Any], ...]
    refusal_code: str | None

    @property
    def safe(self) -> bool:
        return self.refusal_code is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": RESULT_SCHEMA,
            "success": self.safe,
            "safe": self.safe,
            "refusal_code": self.refusal_code,
            "assembly_set_sha256": self.assembly_set_sha256,
            "assemblies": [dict(item) for item in self.assemblies],
            "collisions": [dict(item) for item in self.collisions],
            "hierarchical_static_fields": [
                dict(item) for item in self.hierarchical_static_fields
            ],
            "errors": [dict(item) for item in self.errors],
        }


@dataclass(frozen=True)
class _AssemblyIdentity:
    file: str
    name: str
    version: str
    culture: str
    public_key_token: str
    sha256: str

    @property
    def display_name(self) -> str:
        return (
            f"{self.name}, Version={self.version}, Culture={self.culture}, "
            f"PublicKeyToken={self.public_key_token}"
        )

    def to_dict(self, *, type_count: int, static_field_count: int) -> dict[str, Any]:
        return {
            "file": self.file,
            "name": self.name,
            "version": self.version,
            "culture": self.culture,
            "public_key_token": self.public_key_token,
            "display_name": self.display_name,
            "sha256": self.sha256,
            "type_count": type_count,
            "static_field_count": static_field_count,
            "status": "analyzed",
        }


@dataclass(frozen=True)
class _AssemblyRef:
    name: str
    version: str
    culture: str
    public_key_token: str

    @property
    def display_name(self) -> str:
        return (
            f"{self.name}, Version={self.version}, Culture={self.culture}, "
            f"PublicKeyToken={self.public_key_token}"
        )


@dataclass(frozen=True)
class _TypeDef:
    flags: int
    name: str
    namespace: str
    extends: int
    field_list: int
    method_list: int


@dataclass(frozen=True)
class _TypeRef:
    scope: int
    name: str
    namespace: str


@dataclass(frozen=True)
class _Field:
    flags: int
    name: str
    signature_index: int


@dataclass(frozen=True)
class _Method:
    flags: int
    name: str
    signature_index: int


@dataclass(frozen=True)
class _ResolvedType:
    assembly: str
    namespace: str
    name: str
    full_name: str
    source: str

    def to_dict(self) -> dict[str, str]:
        return {
            "assembly": self.assembly,
            "namespace": self.namespace,
            "name": self.name,
            "full_name": self.full_name,
            "source": self.source,
        }


@dataclass(frozen=True)
class _MemberShape:
    type: _ResolvedType | None
    array_depth: int = 0
    void: bool = False
    by_ref: bool = False
    pointer: bool = False
    # One rank per array constructor, so a jagged array stays distinct from a multidimensional one.
    array_ranks: tuple[int, ...] = ()
    generic_instantiated: bool = False
    generic_arguments: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Tables:
    data: bytes
    rows: dict[int, int]
    offsets: dict[int, int]
    row_sizes: dict[int, int]
    string_size: int
    blob_size: int
    guid_size: int
    strings: tuple[int, int]
    blobs: tuple[int, int]

    def simple_index_size(self, table: int) -> int:
        return 4 if self.rows.get(table, 0) >= 1 << 16 else 2

    def coded_index_size(self, tables: Sequence[int], tag_bits: int) -> int:
        largest = max((self.rows.get(table, 0) for table in tables), default=0)
        return 4 if largest >= 1 << (16 - tag_bits) else 2

    def integer(self, offset: int, size: int) -> int:
        _require_range(self.data, offset, size, "metadata table value")
        if size == 2:
            return struct.unpack_from("<H", self.data, offset)[0]
        if size == 4:
            return struct.unpack_from("<I", self.data, offset)[0]
        raise AssertionError(size)

    def string(self, index: int) -> str:
        start, size = self.strings
        if not 0 <= index < size:
            raise _MetadataFailure("#Strings index is outside the heap")
        absolute = start + index
        end = self.data.find(b"\0", absolute, start + size)
        if end < 0:
            raise _MetadataFailure("#Strings value is not terminated")
        try:
            return self.data[absolute:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _MetadataFailure("#Strings value is not UTF-8") from exc

    def blob(self, index: int) -> bytes:
        start, size = self.blobs
        if not 0 <= index < size:
            raise _MetadataFailure("#Blob index is outside the heap")
        if index == 0:
            return b""
        length, cursor = _compressed_uint(self.data, start + index, start + size)
        if cursor + length > start + size:
            raise _MetadataFailure("#Blob value extends past the heap")
        return self.data[cursor : cursor + length]


@dataclass(frozen=True)
class _AssemblyMetadata:
    identity: _AssemblyIdentity
    tables: _Tables
    type_defs: tuple[_TypeDef, ...]
    type_refs: tuple[_TypeRef, ...]
    fields: tuple[_Field, ...]
    type_specs: tuple[bytes, ...]
    assembly_refs: tuple[_AssemblyRef, ...]
    nested: dict[int, int]
    field_owners: tuple[int, ...]
    methods: tuple[_Method, ...] = ()
    method_owners: tuple[int, ...] = ()

    def type_def_identity(self, rid: int) -> _ResolvedType:
        return self._type_def_identity(rid, ())

    def _type_def_identity(self, rid: int, trail: tuple[int, ...]) -> _ResolvedType:
        if not 1 <= rid <= len(self.type_defs):
            raise _SignatureFailure("TypeDef signature token is outside the table")
        if rid in trail:
            raise _MetadataFailure("NestedClass ownership contains a cycle")
        value = self.type_defs[rid - 1]
        if rid in self.nested:
            outer = self._type_def_identity(self.nested[rid], trail + (rid,))
            namespace = outer.namespace
            full_name = f"{outer.full_name}+{value.name}"
        else:
            namespace = value.namespace
            full_name = f"{namespace}.{value.name}" if namespace else value.name
        return _ResolvedType(
            self.identity.display_name,
            namespace,
            value.name,
            full_name,
            "TypeDef",
        )

    def type_ref_identity(self, rid: int) -> _ResolvedType:
        return self._type_ref_identity(rid, ())

    def _type_ref_identity(self, rid: int, trail: tuple[int, ...]) -> _ResolvedType:
        if not 1 <= rid <= len(self.type_refs):
            raise _SignatureFailure("TypeRef signature token is outside the table")
        if rid in trail:
            raise _SignatureFailure("TypeRef resolution scope contains a cycle")
        value = self.type_refs[rid - 1]
        tag = value.scope & 0x03
        scope_rid = value.scope >> 2
        if tag == 0:
            if scope_rid != 1:
                raise _SignatureFailure("TypeRef Module scope is not the current module")
            assembly = self.identity.display_name
            namespace = value.namespace
            full_name = f"{namespace}.{value.name}" if namespace else value.name
        elif tag == 1:
            raise _SignatureFailure(
                "TypeRef uses an unsupported multi-module ModuleRef scope",
                kind="unsupported_metadata",
            )
        elif tag == 2:
            if not 1 <= scope_rid <= len(self.assembly_refs):
                raise _SignatureFailure("TypeRef AssemblyRef scope is outside the table")
            assembly = self.assembly_refs[scope_rid - 1].display_name
            namespace = value.namespace
            full_name = f"{namespace}.{value.name}" if namespace else value.name
        else:
            if value.namespace:
                raise _SignatureFailure("nested TypeRef unexpectedly declares a namespace")
            outer = self._type_ref_identity(scope_rid, trail + (rid,))
            assembly = outer.assembly
            namespace = outer.namespace
            full_name = f"{outer.full_name}+{value.name}"
        return _ResolvedType(assembly, namespace, value.name, full_name, "TypeRef")

    def resolve_type_token(self, encoded: int, depth: int) -> _ResolvedType | None:
        tag = encoded & 0x03
        rid = encoded >> 2
        if rid == 0:
            raise _SignatureFailure("TypeDefOrRef signature token has a zero row")
        if tag == 0:
            return self.type_def_identity(rid)
        if tag == 1:
            return self.type_ref_identity(rid)
        if tag == 2:
            if not 1 <= rid <= len(self.type_specs):
                raise _SignatureFailure("TypeSpec signature token is outside the table")
            return _SignatureReader(self, self.type_specs[rid - 1]).parse_type(
                depth=depth + 1
            )
        raise _SignatureFailure("TypeDefOrRef signature token uses a reserved tag")


class _SignatureReader:
    def __init__(self, metadata: _AssemblyMetadata, payload: bytes) -> None:
        self.metadata = metadata
        self.payload = payload
        self.cursor = 0
        self.array_depth = 0
        self.array_ranks: list[int] = []
        self.pointer = False
        self.generic_instantiated = False
        self.generic_arguments: tuple[str, ...] = ()

    def parse_field(self) -> _ResolvedType | None:
        if not self.payload:
            raise _SignatureFailure("field signature blob is empty")
        calling_convention = self._byte()
        if calling_convention != 0x06:
            raise _SignatureFailure("field signature has the wrong calling convention")
        resolved = self._type(depth=0)
        if self.cursor != len(self.payload):
            raise _SignatureFailure("field signature has trailing bytes")
        return resolved

    def parse_method(self) -> tuple[_MemberShape, tuple[_MemberShape, ...]]:
        if not self.payload:
            raise _SignatureFailure("method signature blob is empty")
        calling_convention = self._byte()
        convention = calling_convention & 0x0F
        if convention not in {0x00, 0x05}:
            raise _SignatureFailure(
                "method signature has an unsupported calling convention",
                kind="unsupported_method_signature",
            )
        if calling_convention & 0x10:
            self._compressed()
        parameter_count = self._compressed()
        if parameter_count > 1024:
            raise _SignatureFailure("method signature has too many parameters")
        returns = self._shaped_component(allow_void=True)
        parameters: list[_MemberShape] = []
        sentinel = False
        for _ in range(parameter_count):
            if self._peek() == 0x41:
                if convention != 0x05 or sentinel:
                    raise _SignatureFailure(
                        "method signature has an invalid sentinel",
                        kind="unsupported_method_signature",
                    )
                self._byte()
                sentinel = True
            parameters.append(self._shaped_component(allow_void=False))
        if self.cursor != len(self.payload):
            raise _SignatureFailure("method signature has trailing bytes")
        return returns, tuple(parameters)

    def _shaped_component(self, *, allow_void: bool) -> _MemberShape:
        self.array_depth = 0
        self.array_ranks = []
        self.pointer = False
        self.generic_instantiated = False
        self.generic_arguments = ()
        self._modifiers(depth=0)
        if allow_void and self._peek() == 0x01:
            self._byte()
            return _MemberShape(None, 0, True, False)
        by_ref = False
        if self._peek() == 0x10:
            self._byte()
            by_ref = True
        resolved = self._type(depth=0, allow_void_pointer=True)
        return _MemberShape(
            resolved,
            self.array_depth,
            False,
            by_ref,
            pointer=self.pointer,
            array_ranks=tuple(self.array_ranks),
            generic_instantiated=self.generic_instantiated,
            generic_arguments=self.generic_arguments,
        )

    def parse_type(self, *, depth: int) -> _ResolvedType | None:
        resolved = self._type(depth=depth)
        if self.cursor != len(self.payload):
            raise _SignatureFailure("TypeSpec signature has trailing bytes")
        return resolved

    def _type(
        self, *, depth: int, allow_void_pointer: bool = False
    ) -> _ResolvedType | None:
        if depth > 64:
            raise _SignatureFailure("field type signature nesting exceeds 64")
        self._modifiers(depth=depth)
        element = self._byte()
        if element in _PRIMITIVE_TYPES:
            name = _PRIMITIVE_TYPES[element]
            return _ResolvedType("mscorlib", "System", name, f"System.{name}", "primitive")
        if element in {0x11, 0x12}:
            return self.metadata.resolve_type_token(self._compressed(), depth + 1)
        if element == 0x0F:
            self.pointer = True
            self._modifiers(depth=depth + 1)
            if allow_void_pointer and self._peek() == 0x01:
                self._byte()
                return None
            return self._type(
                depth=depth + 1, allow_void_pointer=allow_void_pointer
            )
        if element == 0x1D:
            self.array_depth += 1
            self.array_ranks.append(1)
            return self._type(depth=depth + 1)
        if element in {0x10, 0x45}:
            raise _SignatureFailure(
                "field signature uses a parameter/local-only type modifier",
                kind="unsupported_field_signature",
            )
        if element == 0x14:
            self.array_depth += 1
            resolved = self._type(depth=depth + 1)
            rank = self._compressed()
            if not 1 <= rank <= 32:
                raise _SignatureFailure("array field type rank is outside 1..32")
            self.array_ranks.append(rank)
            size_count = self._compressed()
            if size_count > rank:
                raise _SignatureFailure("array field type has more sizes than dimensions")
            for _ in range(size_count):
                self._compressed()
            bound_count = self._compressed()
            if bound_count > rank:
                raise _SignatureFailure("array field type has more bounds than dimensions")
            for _ in range(bound_count):
                self._compressed_signed()
            return resolved
        if element == 0x15:
            kind = self._byte()
            if kind not in {0x11, 0x12}:
                raise _SignatureFailure("generic instance has no class/value-type marker")
            resolved = self.metadata.resolve_type_token(self._compressed(), depth + 1)
            argument_count = self._compressed()
            if argument_count > 1024:
                raise _SignatureFailure("generic field type has too many arguments")
            outer_arrays = self.array_depth
            outer_ranks = list(self.array_ranks)
            arguments: list[str] = []
            for _ in range(argument_count):
                self.generic_instantiated = False
                self.generic_arguments = ()
                argument = self._type(depth=depth + 1)
                if argument is None:
                    arguments.append("<unnamed>")
                elif self.generic_instantiated:
                    arguments.append(
                        f"{argument.full_name}<{','.join(self.generic_arguments)}>"
                    )
                else:
                    arguments.append(argument.full_name)
            # Array ranks on a generic argument belong to the argument, not the enclosing type.
            self.array_depth = outer_arrays
            self.array_ranks = outer_ranks
            self.generic_instantiated = True
            self.generic_arguments = tuple(arguments)
            return resolved
        if element in {0x13, 0x1E}:
            self._compressed()
            return None
        if element == 0x1B:
            self._method_signature(depth=depth + 1)
            return None
        raise _SignatureFailure(
            f"field signature uses unsupported element type 0x{element:02x}",
            kind="unsupported_field_signature",
        )

    def _modifiers(self, *, depth: int) -> None:
        while self._peek() in {0x1F, 0x20}:
            self._byte()
            self.metadata.resolve_type_token(self._compressed(), depth + 1)

    def _method_signature(self, *, depth: int) -> None:
        if depth > 64:
            raise _SignatureFailure("field type signature nesting exceeds 64")
        calling_convention = self._byte()
        convention = calling_convention & 0x0F
        if calling_convention & 0x80 or convention not in {0x00, 0x05}:
            raise _SignatureFailure(
                "function-pointer signature has an unsupported calling convention",
                kind="unsupported_field_signature",
            )
        if calling_convention & 0x10:
            self._compressed()
        parameter_count = self._compressed()
        if parameter_count > 1024:
            raise _SignatureFailure("function-pointer signature has too many parameters")
        self._method_component(depth=depth + 1, allow_void=True)
        sentinel = False
        for _ in range(parameter_count):
            if self._peek() == 0x41:
                if convention != 0x05 or sentinel:
                    raise _SignatureFailure(
                        "function-pointer signature has an invalid sentinel",
                        kind="unsupported_field_signature",
                    )
                self._byte()
                sentinel = True
            self._method_component(depth=depth + 1, allow_void=False)

    def _method_component(self, *, depth: int, allow_void: bool) -> None:
        self._modifiers(depth=depth)
        if allow_void and self._peek() == 0x01:
            self._byte()
            return
        if self._peek() == 0x10:
            self._byte()
        self._type(depth=depth, allow_void_pointer=True)

    def _peek(self) -> int:
        if self.cursor >= len(self.payload):
            raise _SignatureFailure("field signature ends before its type")
        return self.payload[self.cursor]

    def _byte(self) -> int:
        value = self._peek()
        self.cursor += 1
        return value

    def _compressed(self) -> int:
        try:
            value, self.cursor = _compressed_uint(
                self.payload, self.cursor, len(self.payload)
            )
        except _MetadataFailure as exc:
            raise _SignatureFailure(str(exc)) from exc
        return value

    def _compressed_signed(self) -> int:
        first = self._peek()
        value = self._compressed()
        if first & 0x80 == 0:
            bits = 7
        elif first & 0xC0 == 0x80:
            bits = 14
        else:
            bits = 29
        return (value >> 1) ^ -(value & 1) if bits else value


def analyze_assembly_set(assemblies: Iterable[AssemblyInput]) -> AssemblySafetyResult:
    supplied = tuple(assemblies)
    input_errors: list[dict[str, Any]] = []
    normalized: list[AssemblyInput] = []
    for index, item in enumerate(supplied):
        if not isinstance(item, AssemblyInput):
            input_errors.append(
                {
                    "assembly": None,
                    "code": "invalid_assembly_input",
                    "detail": f"assembly input {index} has the wrong type",
                }
            )
            continue
        if (
            not item.name
            or Path(item.name).name != item.name
            or "/" in item.name
            or "\\" in item.name
        ):
            input_errors.append(
                {
                    "assembly": None,
                    "code": "invalid_assembly_name",
                    "detail": f"assembly input {index} needs a path-free name",
                }
            )
            continue
        if not isinstance(item.payload, bytes) or not item.payload:
            input_errors.append(
                {
                    "assembly": item.name,
                    "code": "invalid_assembly_bytes",
                    "detail": "assembly bytes are empty or not immutable bytes",
                }
            )
            continue
        normalized.append(item)
    normalized.sort(key=lambda item: (item.name.casefold(), item.name, sha256(item.payload).hexdigest()))

    duplicate_names: dict[str, list[str]] = {}
    for item in normalized:
        duplicate_names.setdefault(item.name.casefold(), []).append(item.name)
    for names in duplicate_names.values():
        if len(names) > 1:
            input_errors.append(
                {
                    "assembly": None,
                    "code": "ambiguous_assembly_name",
                    "detail": "assembly names are not unique case-insensitively: "
                    + ", ".join(sorted(names)),
                }
            )
    if not supplied:
        input_errors.append(
            {
                "assembly": None,
                "code": "empty_assembly_set",
                "detail": "the exact assembly set is empty",
            }
        )

    set_digest = _assembly_set_digest(normalized)
    parsed: list[_AssemblyMetadata] = []
    assembly_rows: list[dict[str, Any]] = []
    metadata_errors: list[dict[str, Any]] = []
    for item in normalized:
        digest = sha256(item.payload).hexdigest()
        try:
            metadata = _read_assembly(item)
        except _MetadataFailure as exc:
            metadata_errors.append(
                {"assembly": item.name, "code": exc.kind, "detail": str(exc)}
            )
            assembly_rows.append(
                {
                    "file": item.name,
                    "sha256": digest,
                    "status": "error",
                    "error_code": exc.kind,
                }
            )
            continue
        parsed.append(metadata)
        assembly_rows.append(
            metadata.identity.to_dict(
                type_count=max(0, len(metadata.type_defs) - 1),
                static_field_count=sum(
                    bool(field.flags & _FIELD_STATIC) for field in metadata.fields
                ),
            )
        )

    identity_groups: dict[str, list[str]] = {}
    for metadata in parsed:
        identity_groups.setdefault(
            metadata.identity.display_name.casefold(), []
        ).append(metadata.identity.file)
    for files in identity_groups.values():
        if len(files) > 1:
            input_errors.append(
                {
                    "assembly": None,
                    "code": "ambiguous_assembly_identity",
                    "detail": "assembly identity occurs more than once: "
                    + ", ".join(sorted(files)),
                }
            )

    collisions = _collision_findings(parsed, metadata_errors)
    field_findings, field_errors = _field_findings(parsed)
    errors = tuple(
        sorted(
            input_errors + metadata_errors + field_errors,
            key=lambda item: (
                str(item.get("assembly") or "").casefold(),
                str(item.get("declaring_type") or "").casefold(),
                str(item.get("member") or "").casefold(),
                str(item["code"]),
                str(item["detail"]),
            ),
        )
    )
    if input_errors:
        refusal = REFUSAL_INPUT
    elif metadata_errors:
        refusal = REFUSAL_METADATA
    elif field_errors:
        refusal = REFUSAL_FIELD_TYPE
    elif collisions or field_findings:
        refusal = REFUSAL_UNSAFE
    else:
        refusal = None
    return AssemblySafetyResult(
        set_digest,
        tuple(sorted(assembly_rows, key=lambda item: (str(item["file"]).casefold(), str(item["file"])))),
        tuple(collisions),
        tuple(field_findings),
        errors,
        refusal,
    )


def analyze_assembly_paths(paths: Iterable[str | Path]) -> AssemblySafetyResult:
    inputs: list[AssemblyInput] = []
    errors: list[dict[str, Any]] = []
    for raw in paths:
        path = Path(raw).expanduser().absolute()
        label = path.name or "<unnamed>"
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError("input is not a regular non-symlink file")
            before = path.stat()
            payload = path.read_bytes()
            after = path.stat()
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise OSError("input changed while it was read")
        except OSError as exc:
            # OS error text can include an absolute path; expose only the reason.
            detail = exc.strerror if exc.strerror else str(exc)
            errors.append(
                {"assembly": label, "code": "unreadable_assembly", "detail": detail}
            )
            continue
        inputs.append(AssemblyInput(label, payload))
    result = analyze_assembly_set(inputs)
    if not errors:
        return result
    combined = tuple(
        sorted(
            (*result.errors, *errors),
            key=lambda item: (
                str(item.get("assembly") or "").casefold(),
                str(item["code"]),
                str(item["detail"]),
            ),
        )
    )
    return AssemblySafetyResult(
        result.assembly_set_sha256,
        result.assemblies,
        result.collisions,
        result.hierarchical_static_fields,
        combined,
        REFUSAL_INPUT,
    )


def _collision_findings(
    assemblies: Sequence[_AssemblyMetadata], errors: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, str]]] = {}
    exact: set[tuple[str, str]] = set()
    for metadata in assemblies:
        for rid, value in enumerate(metadata.type_defs, start=1):
            if value.name == "<Module>":
                continue
            try:
                identity = metadata.type_def_identity(rid)
            except (_MetadataFailure, _SignatureFailure) as exc:
                errors.append(
                    {
                        "assembly": metadata.identity.file,
                        "code": "malformed_nested_type",
                        "detail": str(exc),
                    }
                )
                continue
            exact_key = (metadata.identity.display_name, identity.full_name)
            if exact_key in exact:
                errors.append(
                    {
                        "assembly": metadata.identity.file,
                        "code": "duplicate_type_identity",
                        "detail": f"type identity occurs more than once: {identity.full_name}",
                    }
                )
            exact.add(exact_key)
            groups.setdefault(value.name.casefold(), []).append(
                {
                    "assembly": metadata.identity.display_name,
                    "namespace": identity.namespace,
                    "name": identity.name,
                    "full_name": identity.full_name,
                    "visibility": _visibility(value.flags),
                }
            )
    findings = []
    for folded_name, types in groups.items():
        if len(types) < 2:
            continue
        ordered = sorted(
            types,
            key=lambda item: (
                item["assembly"].casefold(),
                item["full_name"].casefold(),
                item["full_name"],
            ),
        )
        findings.append(
            {"simple_name_casefold": folded_name, "types": ordered}
        )
    return sorted(findings, key=lambda item: item["simple_name_casefold"])


def _field_findings(
    assemblies: Sequence[_AssemblyMetadata],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for metadata in assemblies:
        for field_rid, field in enumerate(metadata.fields, start=1):
            if not field.flags & _FIELD_STATIC:
                continue
            owner_rid = metadata.field_owners[field_rid - 1]
            try:
                declaring = metadata.type_def_identity(owner_rid)
            except (_MetadataFailure, _SignatureFailure) as exc:
                errors.append(
                    {
                        "assembly": metadata.identity.file,
                        "declaring_type": None,
                        "member": field.name,
                        "code": "malformed_declaring_type",
                        "detail": str(exc),
                    }
                )
                continue
            try:
                signature = metadata.tables.blob(field.signature_index)
                referenced = _SignatureReader(metadata, signature).parse_field()
            except (_MetadataFailure, _SignatureFailure) as exc:
                errors.append(
                    {
                        "assembly": metadata.identity.file,
                        "declaring_type": declaring.full_name,
                        "member": field.name,
                        "metadata_token": f"0x04{field_rid:06x}",
                        "code": getattr(exc, "kind", "malformed_field_signature"),
                        "detail": str(exc),
                    }
                )
                continue
            if referenced is None or "." not in referenced.namespace:
                continue
            findings.append(
                {
                    "assembly": metadata.identity.display_name,
                    "declaring_type": declaring.to_dict(),
                    "member": {
                        "name": field.name,
                        "metadata_token": f"0x04{field_rid:06x}",
                    },
                    "referenced_type": referenced.to_dict(),
                }
            )
    findings.sort(
        key=lambda item: (
            item["assembly"].casefold(),
            item["declaring_type"]["full_name"].casefold(),
            item["member"]["name"].casefold(),
            item["member"]["metadata_token"],
        )
    )
    return findings, errors


def _read_assembly(item: AssemblyInput) -> _AssemblyMetadata:
    data = item.payload
    streams = _metadata_streams(data)
    tables = _metadata_tables(data, streams)
    if tables.rows.get(_TABLE_MODULE, 0) != 1:
        raise _MetadataFailure("managed assembly must carry exactly one Module row")
    if tables.rows.get(_TABLE_ASSEMBLY, 0) != 1:
        raise _MetadataFailure(
            "managed input is a netmodule or has an ambiguous Assembly table",
            kind="unsupported_metadata",
        )
    identity = _assembly_identity(item, tables)
    type_refs = _read_type_refs(tables)
    type_defs = _read_type_defs(tables)
    fields = _read_fields(tables)
    type_specs = _read_type_specs(tables)
    assembly_refs = _read_assembly_refs(tables)
    nested = _read_nested(tables, len(type_defs))
    _validate_type_nesting(type_defs, nested)
    field_owners = _field_owners(
        type_defs, len(fields), tables.rows.get(_TABLE_METHOD_DEF, 0)
    )
    methods = _read_methods(tables)
    metadata = _AssemblyMetadata(
        identity,
        tables,
        type_defs,
        type_refs,
        fields,
        type_specs,
        assembly_refs,
        nested,
        field_owners,
        methods,
        _method_owners(type_defs, len(methods)),
    )
    _validate_type_references(metadata)
    return metadata


def _cli_header(data: bytes) -> tuple[list[tuple[int, int, int]], int]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise _MetadataFailure("input is not a PE image")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    _require_range(data, pe, 24, "PE header")
    if data[pe : pe + 4] != b"PE\0\0":
        raise _MetadataFailure("PE signature is absent")
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    if optional_size < 2:
        raise _MetadataFailure("PE optional header is shorter than its magic")
    _require_range(data, optional, optional_size, "optional header")
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        directory_offset = optional + 96
        directory_count_offset = optional + 92
    elif magic == 0x20B:
        directory_offset = optional + 112
        directory_count_offset = optional + 108
    else:
        raise _MetadataFailure("PE optional-header magic is unsupported")
    _require_range(data, directory_count_offset, 4, "PE data-directory count")
    if struct.unpack_from("<I", data, directory_count_offset)[0] <= 14:
        raise _MetadataFailure("PE image has no CLI data-directory entry")
    _require_range(data, directory_offset + 14 * 8, 8, "CLI data directory")
    cli_rva, cli_size = struct.unpack_from("<II", data, directory_offset + 14 * 8)
    if not cli_rva or cli_size < 0x48:
        raise _MetadataFailure("PE image carries no complete CLI header")
    sections: list[tuple[int, int, int]] = []
    section_headers = optional + optional_size
    _require_range(data, section_headers, section_count * 40, "section table")
    for index in range(section_count):
        offset = section_headers + index * 40
        virtual_address = struct.unpack_from("<I", data, offset + 12)[0]
        raw_size, raw_pointer = struct.unpack_from("<II", data, offset + 16)
        _require_range(data, raw_pointer, raw_size, "PE section bytes")
        sections.append((virtual_address, raw_size, raw_pointer))
    return sections, _rva_offset(sections, cli_rva, 0x48)


def _metadata_streams(data: bytes) -> dict[str, tuple[int, int]]:
    sections, cli = _cli_header(data)
    metadata_rva, metadata_size = struct.unpack_from("<II", data, cli + 8)
    if not metadata_rva or metadata_size < 20:
        raise _MetadataFailure("CLI header carries no complete metadata root")
    root = _rva_offset(sections, metadata_rva, metadata_size)
    if data[root : root + 4] != b"BSJB":
        raise _MetadataFailure("CLI metadata root has no BSJB signature")
    version_length = struct.unpack_from("<I", data, root + 12)[0]
    cursor = root + 16 + version_length
    _require_range(data, cursor, 4, "metadata stream header")
    cursor += 2
    stream_count = struct.unpack_from("<H", data, cursor)[0]
    cursor += 2
    streams: dict[str, tuple[int, int]] = {}
    metadata_end = root + metadata_size
    for _ in range(stream_count):
        _require_range(data, cursor, 8, "metadata stream record")
        relative, size = struct.unpack_from("<II", data, cursor)
        cursor += 8
        name_end = data.find(b"\0", cursor, min(metadata_end, cursor + 33))
        if name_end < 0:
            raise _MetadataFailure("metadata stream name is not terminated")
        try:
            name = data[cursor:name_end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise _MetadataFailure("metadata stream name is not ASCII") from exc
        cursor = name_end + 1
        cursor += (-(cursor - root)) % 4
        if name in streams:
            raise _MetadataFailure(f"metadata stream {name!r} occurs more than once")
        absolute = root + relative
        if absolute < root or absolute + size > metadata_end:
            raise _MetadataFailure(f"metadata stream {name!r} leaves the metadata root")
        streams[name] = (absolute, size)
    if "#~" in streams and "#-" in streams:
        raise _MetadataFailure("metadata carries both compressed and uncompressed tables")
    if "#~" not in streams and "#-" not in streams:
        raise _MetadataFailure("metadata carries no ECMA-335 table stream")
    if "#Strings" not in streams or "#Blob" not in streams:
        raise _MetadataFailure("metadata omits #Strings or #Blob")
    return streams


def _metadata_tables(
    data: bytes, streams: dict[str, tuple[int, int]]
) -> _Tables:
    table_name = "#~" if "#~" in streams else "#-"
    table_offset, table_size = streams[table_name]
    _require_range(data, table_offset, 24, "metadata table header")
    heap_sizes = data[table_offset + 6]
    string_size = 4 if heap_sizes & 0x01 else 2
    guid_size = 4 if heap_sizes & 0x02 else 2
    blob_size = 4 if heap_sizes & 0x04 else 2
    valid = struct.unpack_from("<Q", data, table_offset + 8)[0]
    if valid >> 45:
        raise _MetadataFailure(
            "metadata carries unsupported non-ECMA tables",
            kind="unsupported_metadata",
        )
    cursor = table_offset + 24
    rows: dict[int, int] = {}
    for table in range(45):
        if valid & (1 << table):
            _require_range(data, cursor, 4, "metadata row count")
            rows[table] = struct.unpack_from("<I", data, cursor)[0]
            cursor += 4
    present_pointers = sorted(table for table in _POINTER_TABLES if rows.get(table))
    if present_pointers:
        rendered = ", ".join(f"0x{table:02x}" for table in present_pointers)
        raise _MetadataFailure(
            f"uncompressed metadata pointer tables are unsupported: {rendered}",
            kind="unsupported_metadata",
        )
    partial = _Tables(
        data,
        rows,
        {},
        {},
        string_size,
        blob_size,
        guid_size,
        streams["#Strings"],
        streams["#Blob"],
    )
    row_sizes = {table: _table_row_size(partial, table) for table in rows}
    offsets: dict[int, int] = {}
    for table in range(45):
        if table not in rows:
            continue
        offsets[table] = cursor
        byte_count = rows[table] * row_sizes[table]
        if cursor + byte_count > table_offset + table_size:
            raise _MetadataFailure("metadata table rows extend past the stream")
        cursor += byte_count
    return _Tables(
        data,
        rows,
        offsets,
        row_sizes,
        string_size,
        blob_size,
        guid_size,
        streams["#Strings"],
        streams["#Blob"],
    )


def _table_row_size(tables: _Tables, table: int) -> int:
    s = tables.string_size
    b = tables.blob_size
    g = tables.guid_size
    simple = tables.simple_index_size
    coded = tables.coded_index_size
    sizes = {
        0x00: 2 + s + 3 * g,
        0x01: coded(_RESOLUTION_SCOPE, 2) + 2 * s,
        0x02: 4 + 2 * s + coded(_TYPE_DEF_OR_REF, 2) + simple(0x04) + simple(0x06),
        0x03: simple(0x04),
        0x04: 2 + s + b,
        0x05: simple(0x06),
        0x06: 8 + s + b + simple(0x08),
        0x07: simple(0x08),
        0x08: 4 + s,
        0x09: simple(0x02) + coded(_TYPE_DEF_OR_REF, 2),
        0x0A: coded((0x02, 0x01, 0x1A, 0x06, 0x1B), 3) + s + b,
        0x0B: 2 + coded((0x04, 0x08, 0x17), 2) + b,
        0x0C: coded(
            (
                0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E,
                0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27,
                0x28, 0x2A, 0x2C, 0x2B,
            ),
            5,
        ) + coded((0x06, 0x0A), 3) + b,
        0x0D: coded((0x04, 0x08), 1) + b,
        0x0E: 2 + coded((0x02, 0x06, 0x20), 2) + b,
        0x0F: 6 + simple(0x02),
        0x10: 4 + simple(0x04),
        0x11: b,
        0x12: simple(0x02) + simple(0x14),
        0x13: simple(0x14),
        0x14: 2 + s + coded(_TYPE_DEF_OR_REF, 2),
        0x15: simple(0x02) + simple(0x17),
        0x16: simple(0x17),
        0x17: 2 + s + b,
        0x18: 2 + simple(0x06) + coded((0x14, 0x17), 1),
        0x19: simple(0x02) + 2 * coded((0x06, 0x0A), 1),
        0x1A: s,
        0x1B: b,
        0x1C: 2 + coded((0x04, 0x06), 1) + s + simple(0x1A),
        0x1D: 4 + simple(0x04),
        0x1E: 8,
        0x1F: 4,
        0x20: 16 + b + 2 * s,
        0x21: 4,
        0x22: 12,
        0x23: 12 + b + 2 * s + b,
        0x24: 4 + simple(0x23),
        0x25: 12 + simple(0x23),
        0x26: 4 + s + b,
        0x27: 8 + 2 * s + coded((0x26, 0x23, 0x27), 2),
        0x28: 8 + s + coded((0x26, 0x23, 0x27), 2),
        0x29: 2 * simple(0x02),
        0x2A: 4 + coded((0x02, 0x06), 1) + s,
        0x2B: coded((0x06, 0x0A), 1) + b,
        0x2C: simple(0x2A) + coded(_TYPE_DEF_OR_REF, 2),
    }
    try:
        return sizes[table]
    except KeyError as exc:
        raise _MetadataFailure(
            f"metadata table 0x{table:02x} is unsupported",
            kind="unsupported_metadata",
        ) from exc


def _assembly_identity(item: AssemblyInput, tables: _Tables) -> _AssemblyIdentity:
    offset = tables.offsets[_TABLE_ASSEMBLY]
    major, minor, build, revision = struct.unpack_from("<HHHH", tables.data, offset + 4)
    flags = struct.unpack_from("<I", tables.data, offset + 12)[0]
    cursor = offset + 16
    public_key_index = tables.integer(cursor, tables.blob_size)
    cursor += tables.blob_size
    name_index = tables.integer(cursor, tables.string_size)
    cursor += tables.string_size
    culture_index = tables.integer(cursor, tables.string_size)
    name = tables.string(name_index)
    if not name:
        raise _MetadataFailure("Assembly row has an empty name")
    culture = tables.string(culture_index) or "neutral"
    token = _public_key_token(tables.blob(public_key_index), flags)
    return _AssemblyIdentity(
        item.name,
        name,
        f"{major}.{minor}.{build}.{revision}",
        culture,
        token,
        sha256(item.payload).hexdigest(),
    )


def _read_assembly_refs(tables: _Tables) -> tuple[_AssemblyRef, ...]:
    out = []
    row_size = tables.row_sizes.get(_TABLE_ASSEMBLY_REF, 0)
    for row in range(tables.rows.get(_TABLE_ASSEMBLY_REF, 0)):
        offset = tables.offsets[_TABLE_ASSEMBLY_REF] + row * row_size
        major, minor, build, revision = struct.unpack_from("<HHHH", tables.data, offset)
        flags = struct.unpack_from("<I", tables.data, offset + 8)[0]
        cursor = offset + 12
        key_index = tables.integer(cursor, tables.blob_size)
        cursor += tables.blob_size
        name_index = tables.integer(cursor, tables.string_size)
        cursor += tables.string_size
        culture_index = tables.integer(cursor, tables.string_size)
        cursor += tables.string_size
        tables.integer(cursor, tables.blob_size)
        name = tables.string(name_index)
        if not name:
            raise _MetadataFailure("AssemblyRef row has an empty name")
        out.append(
            _AssemblyRef(
                name,
                f"{major}.{minor}.{build}.{revision}",
                tables.string(culture_index) or "neutral",
                _public_key_token(tables.blob(key_index), flags),
            )
        )
    return tuple(out)


def _read_type_refs(tables: _Tables) -> tuple[_TypeRef, ...]:
    out = []
    scope_size = tables.coded_index_size(_RESOLUTION_SCOPE, 2)
    row_size = tables.row_sizes.get(_TABLE_TYPE_REF, 0)
    for row in range(tables.rows.get(_TABLE_TYPE_REF, 0)):
        offset = tables.offsets[_TABLE_TYPE_REF] + row * row_size
        scope = tables.integer(offset, scope_size)
        name_index = tables.integer(offset + scope_size, tables.string_size)
        namespace_index = tables.integer(
            offset + scope_size + tables.string_size, tables.string_size
        )
        name = tables.string(name_index)
        if not name:
            raise _MetadataFailure("TypeRef row has an empty name")
        out.append(_TypeRef(scope, name, tables.string(namespace_index)))
    return tuple(out)


def _read_type_defs(tables: _Tables) -> tuple[_TypeDef, ...]:
    out = []
    extends_size = tables.coded_index_size(_TYPE_DEF_OR_REF, 2)
    field_size = tables.simple_index_size(_TABLE_FIELD)
    method_size = tables.simple_index_size(_TABLE_METHOD_DEF)
    row_size = tables.row_sizes.get(_TABLE_TYPE_DEF, 0)
    for row in range(tables.rows.get(_TABLE_TYPE_DEF, 0)):
        offset = tables.offsets[_TABLE_TYPE_DEF] + row * row_size
        flags = struct.unpack_from("<I", tables.data, offset)[0]
        cursor = offset + 4
        name_index = tables.integer(cursor, tables.string_size)
        cursor += tables.string_size
        namespace_index = tables.integer(cursor, tables.string_size)
        cursor += tables.string_size
        extends = tables.integer(cursor, extends_size)
        cursor += extends_size
        field_list = tables.integer(cursor, field_size)
        cursor += field_size
        method_list = tables.integer(cursor, method_size)
        name = tables.string(name_index)
        if not name:
            raise _MetadataFailure("TypeDef row has an empty name")
        out.append(
            _TypeDef(
                flags,
                name,
                tables.string(namespace_index),
                extends,
                field_list,
                method_list,
            )
        )
    if not out or out[0].name != "<Module>":
        raise _MetadataFailure("TypeDef table does not begin with <Module>")
    return tuple(out)


def _read_fields(tables: _Tables) -> tuple[_Field, ...]:
    out = []
    row_size = tables.row_sizes.get(_TABLE_FIELD, 0)
    for row in range(tables.rows.get(_TABLE_FIELD, 0)):
        offset = tables.offsets[_TABLE_FIELD] + row * row_size
        flags = struct.unpack_from("<H", tables.data, offset)[0]
        name_index = tables.integer(offset + 2, tables.string_size)
        signature_index = tables.integer(
            offset + 2 + tables.string_size, tables.blob_size
        )
        name = tables.string(name_index)
        if not name:
            raise _MetadataFailure("Field row has an empty name")
        out.append(_Field(flags, name, signature_index))
    return tuple(out)


def _read_methods(tables: _Tables) -> tuple[_Method, ...]:
    out = []
    row_size = tables.row_sizes.get(_TABLE_METHOD_DEF, 0)
    for row in range(tables.rows.get(_TABLE_METHOD_DEF, 0)):
        offset = tables.offsets[_TABLE_METHOD_DEF] + row * row_size
        flags = struct.unpack_from("<H", tables.data, offset + 6)[0]
        name_index = tables.integer(offset + 8, tables.string_size)
        signature_index = tables.integer(
            offset + 8 + tables.string_size, tables.blob_size
        )
        name = tables.string(name_index)
        if not name:
            raise _MetadataFailure("MethodDef row has an empty name")
        out.append(_Method(flags, name, signature_index))
    return tuple(out)


def _method_owners(
    type_defs: Sequence[_TypeDef], method_count: int
) -> tuple[int, ...]:
    starts = [value.method_list for value in type_defs]
    _validate_ordered_list(starts, method_count, "MethodList", "MethodDef")
    owners = [0] * method_count
    for rid, start in enumerate(starts, start=1):
        end = starts[rid] if rid < len(starts) else method_count + 1
        for method_rid in range(start, end):
            owners[method_rid - 1] = rid
    if any(owner == 0 for owner in owners):
        raise _MetadataFailure("MethodDef table contains an unowned row")
    return tuple(owners)


def _read_type_specs(tables: _Tables) -> tuple[bytes, ...]:
    out = []
    row_size = tables.row_sizes.get(_TABLE_TYPE_SPEC, 0)
    for row in range(tables.rows.get(_TABLE_TYPE_SPEC, 0)):
        offset = tables.offsets[_TABLE_TYPE_SPEC] + row * row_size
        out.append(tables.blob(tables.integer(offset, tables.blob_size)))
    return tuple(out)


def _read_nested(tables: _Tables, type_count: int) -> dict[int, int]:
    nested: dict[int, int] = {}
    index_size = tables.simple_index_size(_TABLE_TYPE_DEF)
    row_size = tables.row_sizes.get(_TABLE_NESTED_CLASS, 0)
    for row in range(tables.rows.get(_TABLE_NESTED_CLASS, 0)):
        offset = tables.offsets[_TABLE_NESTED_CLASS] + row * row_size
        child = tables.integer(offset, index_size)
        parent = tables.integer(offset + index_size, index_size)
        if not 1 <= child <= type_count or not 1 <= parent <= type_count:
            raise _MetadataFailure("NestedClass row names an absent TypeDef")
        if child in nested:
            raise _MetadataFailure("NestedClass names one type more than once")
        if child == parent:
            raise _MetadataFailure("NestedClass makes a type its own parent")
        nested[child] = parent
    return nested


def _field_owners(
    type_defs: Sequence[_TypeDef], field_count: int, method_count: int
) -> tuple[int, ...]:
    starts = [value.field_list for value in type_defs]
    _validate_ordered_list(starts, field_count, "FieldList", "Field")
    _validate_ordered_list(
        [value.method_list for value in type_defs],
        method_count,
        "MethodList",
        "MethodDef",
    )
    owners = [0] * field_count
    for rid, start in enumerate(starts, start=1):
        end = starts[rid] if rid < len(starts) else field_count + 1
        for field_rid in range(start, end):
            owners[field_rid - 1] = rid
    if any(owner == 0 for owner in owners):
        raise _MetadataFailure("Field table contains an unowned row")
    return tuple(owners)


def _validate_ordered_list(
    starts: Sequence[int],
    row_count: int,
    label: str,
    table_name: str,
) -> None:
    if any(not 1 <= value <= row_count + 1 for value in starts):
        raise _MetadataFailure(
            f"TypeDef {label} index is outside the {table_name} table"
        )
    if list(starts) != sorted(starts) or starts[0] != 1:
        raise _MetadataFailure(f"TypeDef {label} indexes are not ordered from row one")


def _validate_type_nesting(
    type_defs: Sequence[_TypeDef], nested: dict[int, int]
) -> None:
    for rid, value in enumerate(type_defs, start=1):
        visibility = value.flags & _TYPE_VISIBILITY_MASK
        if rid in nested:
            if visibility < 0x02:
                raise _MetadataFailure("nested TypeDef has top-level visibility")
            if value.namespace:
                raise _MetadataFailure("nested TypeDef unexpectedly declares a namespace")
        elif rid > 1 and visibility >= 0x02:
            raise _MetadataFailure("nested-visible TypeDef has no NestedClass owner")
        trail: set[int] = set()
        current = rid
        while current in nested:
            if current in trail:
                raise _MetadataFailure("NestedClass ownership contains a cycle")
            trail.add(current)
            current = nested[current]


def _validate_type_references(metadata: _AssemblyMetadata) -> None:
    for value in metadata.type_defs:
        if value.extends == 0:
            continue
        tag = value.extends & 0x03
        rid = value.extends >> 2
        if tag >= len(_TYPE_DEF_OR_REF) or not 1 <= rid <= metadata.tables.rows.get(
            _TYPE_DEF_OR_REF[tag], 0
        ):
            raise _MetadataFailure("TypeDef Extends token is invalid")
    for rid in range(1, len(metadata.type_refs) + 1):
        try:
            metadata.type_ref_identity(rid)
        except _SignatureFailure as exc:
            raise _MetadataFailure(str(exc), kind=exc.kind) from exc


def _visibility(flags: int) -> str:
    return {
        0x00: "not_public",
        0x01: "public",
        0x02: "nested_public",
        0x03: "nested_private",
        0x04: "nested_family",
        0x05: "nested_assembly",
        0x06: "nested_family_and_assembly",
        0x07: "nested_family_or_assembly",
    }[flags & _TYPE_VISIBILITY_MASK]


def _public_key_token(value: bytes, flags: int) -> str:
    if not value:
        return "null"
    if flags & 0x0001:
        return sha1(value).digest()[-8:][::-1].hex()
    return value.hex()


def _assembly_set_digest(assemblies: Sequence[AssemblyInput]) -> str:
    digest = sha256()
    digest.update(b"simplwin.simplsharp-assembly-set/v1\0")
    for item in assemblies:
        digest.update(item.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256(item.payload).digest())
    return digest.hexdigest()


def _rva_offset(
    sections: Sequence[tuple[int, int, int]], rva: int, size: int
) -> int:
    for virtual_address, raw_size, raw_pointer in sections:
        if virtual_address <= rva and rva - virtual_address + size <= raw_size:
            return raw_pointer + (rva - virtual_address)
    raise _MetadataFailure(f"RVA 0x{rva:x} is outside the backed section bytes")


def _require_range(data: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise _MetadataFailure(f"{label} extends past the input")


def _compressed_uint(data: bytes, offset: int, end: int) -> tuple[int, int]:
    if offset >= end:
        raise _MetadataFailure("compressed integer is truncated")
    first = data[offset]
    if first & 0x80 == 0:
        return first, offset + 1
    if first & 0xC0 == 0x80:
        if offset + 2 > end:
            raise _MetadataFailure("compressed integer is truncated")
        return ((first & 0x3F) << 8) | data[offset + 1], offset + 2
    if first & 0xE0 == 0xC0:
        if offset + 4 > end:
            raise _MetadataFailure("compressed integer is truncated")
        return (
            ((first & 0x1F) << 24)
            | (data[offset + 1] << 16)
            | (data[offset + 2] << 8)
            | data[offset + 3],
            offset + 4,
        )
    raise _MetadataFailure("compressed integer uses a reserved encoding")


_SIMPLPLUS_SCALARS = {
    "System.UInt16": "INTEGER",
    "System.Int16": "SIGNED_INTEGER",
    "System.UInt32": "LONG_INTEGER",
    "System.Int32": "SIGNED_LONG_INTEGER",
    "System.String": "STRING",
    "Crestron.SimplSharp.SimplSharpString": "STRING",
}
_SIMPLPLUS_BASE_KINDS = {
    "System.Enum": "enum",
    "System.ValueType": "value-type",
    "System.MulticastDelegate": "delegate",
    "System.Delegate": "delegate",
}
_MEMBER_ACCESS = {
    0x00: "compiler_controlled",
    0x01: "private",
    0x02: "family_and_assembly",
    0x03: "assembly",
    0x04: "family",
    0x05: "family_or_assembly",
    0x06: "public",
}


@dataclass(frozen=True)
class AssemblyDeclarations:
    assembly: dict[str, Any]
    types: tuple[dict[str, Any], ...]
    omitted: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "assembly": dict(self.assembly),
            "types": [dict(item) for item in self.types],
            "omitted": dict(self.omitted),
        }


_TABLE_CUSTOM_ATTRIBUTE = 0x0C
_TABLE_MEMBER_REF = 0x0A
# HasCustomAttribute, in ECMA-335 tag order.
_HAS_CUSTOM_ATTRIBUTE = (
    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E,
    0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27,
    0x28, 0x2A, 0x2C, 0x2B,
)
_CUSTOM_ATTRIBUTE_TYPE = (0x06, 0x0A)
_MEMBER_REF_PARENT = (0x02, 0x01, 0x1A, 0x06, 0x1B)
_PARENT_TABLE_NAMES = {
    0x00: "Module", 0x01: "TypeRef", 0x02: "TypeDef", 0x04: "Field",
    0x06: "MethodDef", 0x08: "Param", 0x09: "InterfaceImpl", 0x0A: "MemberRef",
    0x0E: "DeclSecurity", 0x11: "StandAloneSig", 0x14: "Event", 0x17: "Property",
    0x1A: "ModuleRef", 0x1B: "TypeSpec", 0x20: "Assembly", 0x23: "AssemblyRef",
    0x26: "File", 0x27: "ExportedType", 0x28: "ManifestResource",
    0x2A: "GenericParam", 0x2B: "MethodSpec", 0x2C: "GenericParamConstraint",
}
_MAX_ATTRIBUTE_ROWS = 20_000


@dataclass(frozen=True)
class AssemblyAttributeSurface:
    assembly: dict[str, Any]
    bases: tuple[dict[str, Any], ...]
    attributes: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "assembly": dict(self.assembly),
            "bases": [dict(item) for item in self.bases],
            "attributes": [dict(item) for item in self.attributes],
        }


def _member_ref_class(metadata: _AssemblyMetadata, rid: int) -> int:
    tables = metadata.tables
    rows = tables.rows.get(_TABLE_MEMBER_REF, 0)
    if not 1 <= rid <= rows:
        raise _MetadataFailure("MemberRef row is outside the table")
    parent_size = tables.coded_index_size(_MEMBER_REF_PARENT, 3)
    offset = tables.offsets[_TABLE_MEMBER_REF] + (rid - 1) * tables.row_sizes[_TABLE_MEMBER_REF]
    return tables.integer(offset, parent_size)


def _attribute_type_name(metadata: _AssemblyMetadata, encoded: int) -> str:
    tag = encoded & 0x07
    rid = encoded >> 3
    if rid == 0 or tag not in {2, 3}:
        raise _MetadataFailure("CustomAttributeType token is unresolvable")
    if tag == 2:
        if not 1 <= rid <= len(metadata.method_owners):
            raise _MetadataFailure("CustomAttribute constructor is outside the MethodDef table")
        return metadata.type_def_identity(metadata.method_owners[rid - 1]).full_name
    owner = _member_ref_class(metadata, rid)
    resolved = metadata.resolve_type_token(_member_ref_owner_token(owner), 0)
    if resolved is None:
        raise _MetadataFailure("CustomAttribute declaring type is unresolvable")
    return resolved.full_name


def _member_ref_owner_token(encoded: int) -> int:
    tag = encoded & 0x07
    rid = encoded >> 3
    if rid == 0 or tag not in {0, 1, 4}:
        raise _MetadataFailure("CustomAttribute declaring type is not a TypeDefOrRef")
    return (rid << 2) | {0: 0, 1: 1, 4: 2}[tag]


def read_attribute_surface(
    assemblies: Iterable[AssemblyInput],
) -> tuple[tuple[AssemblyAttributeSurface, ...], tuple[dict[str, Any], ...]]:
    surfaces: list[AssemblyAttributeSurface] = []
    errors: list[dict[str, Any]] = []
    for item in sorted(assemblies, key=lambda value: (value.name.casefold(), value.name)):
        try:
            metadata = _read_assembly(item)
            surfaces.append(_attribute_surface(metadata))
        except (_MetadataFailure, _SignatureFailure) as exc:
            errors.append(
                {
                    "assembly": item.name,
                    "code": getattr(exc, "kind", "malformed_metadata"),
                    "detail": str(exc),
                }
            )
    return tuple(surfaces), tuple(
        sorted(errors, key=lambda value: (value["assembly"].casefold(), value["code"], value["detail"]))
    )


_TABLE_MANIFEST_RESOURCE = 0x28
_MANIFEST_RESOURCE_IMPLEMENTATION = (0x26, 0x23, 0x27)
_MAX_MANIFEST_RESOURCES = 256


@dataclass(frozen=True)
class AssemblyManifestResources:
    assembly: dict[str, Any]
    resources: tuple[tuple[str, bytes], ...]


def read_manifest_resources(
    assemblies: Iterable[AssemblyInput],
) -> tuple[tuple[AssemblyManifestResources, ...], tuple[dict[str, Any], ...]]:
    results: list[AssemblyManifestResources] = []
    errors: list[dict[str, Any]] = []
    for item in sorted(assemblies, key=lambda value: (value.name.casefold(), value.name)):
        try:
            metadata = _read_assembly(item)
            results.append(_manifest_resources(metadata, item.payload))
        except (_MetadataFailure, _SignatureFailure) as exc:
            errors.append(
                {
                    "assembly": item.name,
                    "code": getattr(exc, "kind", "malformed_metadata"),
                    "detail": str(exc),
                }
            )
    return tuple(results), tuple(
        sorted(errors, key=lambda value: (value["assembly"].casefold(), value["code"], value["detail"]))
    )


def _manifest_resources(metadata: _AssemblyMetadata, data: bytes) -> AssemblyManifestResources:
    tables = metadata.tables
    rows = tables.rows.get(_TABLE_MANIFEST_RESOURCE, 0)
    if rows > _MAX_MANIFEST_RESOURCES:
        raise _MetadataFailure("ManifestResource table exceeds the bounded row count")
    resources: list[tuple[str, bytes]] = []
    if rows:
        sections, cli = _cli_header(data)
        resources_rva, resources_size = struct.unpack_from("<II", data, cli + 24)
        if not resources_rva or resources_size < 4:
            raise _MetadataFailure("ManifestResource rows exist but the CLI header has no resources")
        directory = _rva_offset(sections, resources_rva, resources_size)
        implementation_size = tables.coded_index_size(_MANIFEST_RESOURCE_IMPLEMENTATION, 2)
        extents: list[tuple[int, int]] = []
        total = 0
        for rid in range(1, rows + 1):
            offset = tables.offsets[_TABLE_MANIFEST_RESOURCE] + (rid - 1) * tables.row_sizes[_TABLE_MANIFEST_RESOURCE]
            relative = tables.integer(offset, 4)
            name = tables.string(tables.integer(offset + 8, tables.string_size))
            if tables.integer(offset + 8 + tables.string_size, implementation_size) != 0:
                raise _MetadataFailure(f"manifest resource {name!r} is linked, not embedded", kind="unsupported_metadata")
            if relative + 4 > resources_size:
                raise _MetadataFailure(f"manifest resource {name!r} leaves the resources directory")
            length = struct.unpack_from("<I", data, directory + relative)[0]
            if relative + 4 + length > resources_size:
                raise _MetadataFailure(f"manifest resource {name!r} leaves the resources directory")
            extent = (relative, relative + 4 + length)
            if any(extent[0] < end and start < extent[1] for start, end in extents):
                raise _MetadataFailure(f"manifest resource {name!r} overlaps another resource", kind="unsupported_metadata")
            extents.append(extent)
            total += length
            if total > resources_size:
                raise _MetadataFailure("manifest resources exceed the bounded resources directory")
            start = directory + relative + 4
            resources.append((name, data[start : start + length]))
    return AssemblyManifestResources(
        dict(metadata.identity.to_dict(type_count=max(0, len(metadata.type_defs) - 1), static_field_count=0)),
        tuple(resources),
    )


def _attribute_surface(metadata: _AssemblyMetadata) -> AssemblyAttributeSurface:
    tables = metadata.tables
    bases: list[dict[str, Any]] = []
    for rid, value in enumerate(metadata.type_defs, start=1):
        if value.name == "<Module>":
            continue
        identity = metadata.type_def_identity(rid)
        base = metadata.resolve_type_token(value.extends, 0) if value.extends else None
        bases.append(
            {
                "full_name": identity.full_name,
                "base_type": None if base is None else base.full_name,
                "base_assembly": None if base is None else base.assembly,
            }
        )
    rows = tables.rows.get(_TABLE_CUSTOM_ATTRIBUTE, 0)
    if rows > _MAX_ATTRIBUTE_ROWS:
        raise _MetadataFailure("CustomAttribute table exceeds the bounded row count")
    parent_size = tables.coded_index_size(_HAS_CUSTOM_ATTRIBUTE, 5)
    type_size = tables.coded_index_size(_CUSTOM_ATTRIBUTE_TYPE, 3)
    attributes: list[dict[str, Any]] = []
    for rid in range(1, rows + 1):
        offset = tables.offsets[_TABLE_CUSTOM_ATTRIBUTE] + (rid - 1) * tables.row_sizes[_TABLE_CUSTOM_ATTRIBUTE]
        parent = tables.integer(offset, parent_size)
        constructor = tables.integer(offset + parent_size, type_size)
        parent_tag = parent & 0x1F
        parent_rid = parent >> 5
        if parent_tag >= len(_HAS_CUSTOM_ATTRIBUTE) or parent_rid == 0:
            raise _MetadataFailure("CustomAttribute parent token is unresolvable")
        parent_table = _HAS_CUSTOM_ATTRIBUTE[parent_tag]
        declaring = None
        if parent_table == _TABLE_TYPE_DEF:
            declaring = metadata.type_def_identity(parent_rid).full_name
        elif parent_table in {_TABLE_METHOD_DEF, _TABLE_FIELD}:
            owners = metadata.method_owners if parent_table == _TABLE_METHOD_DEF else metadata.field_owners
            if 1 <= parent_rid <= len(owners):
                declaring = metadata.type_def_identity(owners[parent_rid - 1]).full_name
        attributes.append(
            {
                "attribute_type": _attribute_type_name(metadata, constructor),
                "parent": _PARENT_TABLE_NAMES.get(parent_table, f"0x{parent_table:02x}"),
                "declaring_type": declaring,
            }
        )
    bases.sort(key=lambda value: (value["full_name"].casefold(), value["full_name"]))
    attributes.sort(
        key=lambda value: (
            value["attribute_type"].casefold(),
            value["parent"],
            str(value["declaring_type"] or ""),
        )
    )
    return AssemblyAttributeSurface(
        dict(metadata.identity.to_dict(type_count=max(0, len(metadata.type_defs) - 1), static_field_count=0)),
        tuple(bases),
        tuple(attributes),
    )


def read_assembly_declarations(
    assemblies: Iterable[AssemblyInput],
) -> tuple[tuple[AssemblyDeclarations, ...], tuple[dict[str, Any], ...]]:
    declarations: list[AssemblyDeclarations] = []
    errors: list[dict[str, Any]] = []
    for item in sorted(
        assemblies, key=lambda value: (value.name.casefold(), value.name)
    ):
        try:
            metadata = _read_assembly(item)
        except _MetadataFailure as exc:
            errors.append(
                {"assembly": item.name, "code": exc.kind, "detail": str(exc)}
            )
            continue
        rendered, failures = _declared_types(metadata)
        if failures:
            errors.extend(failures)
            continue
        declarations.append(
            AssemblyDeclarations(
                metadata.identity.to_dict(
                    type_count=max(0, len(metadata.type_defs) - 1),
                    static_field_count=sum(
                        bool(field.flags & _FIELD_STATIC) for field in metadata.fields
                    ),
                ),
                rendered,
                {
                    "property_rows": metadata.tables.rows.get(_TABLE_PROPERTY, 0),
                    "event_rows": metadata.tables.rows.get(_TABLE_EVENT, 0),
                    "special_name_methods": sum(
                        bool(method.flags & _METHOD_SPECIAL_NAME)
                        for method in metadata.methods
                    ),
                },
            )
        )
    return tuple(declarations), tuple(
        sorted(
            errors,
            key=lambda item: (
                str(item.get("assembly") or "").casefold(),
                str(item.get("declaring_type") or "").casefold(),
                str(item.get("member") or "").casefold(),
                str(item["code"]),
                str(item["detail"]),
            ),
        )
    )


def _declared_types(
    metadata: _AssemblyMetadata,
) -> tuple[tuple[dict[str, Any], ...], list[dict[str, Any]]]:
    errors: list[dict[str, Any]] = []
    fields_by_owner: dict[int, list[dict[str, Any]]] = {}
    for field_rid, field in enumerate(metadata.fields, start=1):
        owner = metadata.field_owners[field_rid - 1]
        try:
            reader = _SignatureReader(
                metadata, metadata.tables.blob(field.signature_index)
            )
            resolved = reader.parse_field()
            shape = _MemberShape(
                resolved,
                reader.array_depth,
                False,
                False,
                pointer=reader.pointer,
                array_ranks=tuple(reader.array_ranks),
                generic_instantiated=reader.generic_instantiated,
                generic_arguments=reader.generic_arguments,
            )
        except (_MetadataFailure, _SignatureFailure) as exc:
            errors.append(
                {
                    "assembly": metadata.identity.file,
                    "member": field.name,
                    "code": getattr(exc, "kind", "malformed_field_signature"),
                    "detail": str(exc),
                }
            )
            continue
        fields_by_owner.setdefault(owner, []).append(
            {
                "name": field.name,
                "metadata_token": f"0x04{field_rid:06x}",
                "static": bool(field.flags & _FIELD_STATIC),
                "access": _MEMBER_ACCESS[field.flags & _FIELD_ACCESS_MASK],
                "declared_type": _shape_dict(shape),
            }
        )
    methods_by_owner: dict[int, list[dict[str, Any]]] = {}
    for method_rid, method in enumerate(metadata.methods, start=1):
        owner = metadata.method_owners[method_rid - 1]
        try:
            returns, parameters = _SignatureReader(
                metadata, metadata.tables.blob(method.signature_index)
            ).parse_method()
        except (_MetadataFailure, _SignatureFailure) as exc:
            errors.append(
                {
                    "assembly": metadata.identity.file,
                    "member": method.name,
                    "code": getattr(exc, "kind", "malformed_method_signature"),
                    "detail": str(exc),
                }
            )
            continue
        methods_by_owner.setdefault(owner, []).append(
            {
                "name": method.name,
                "metadata_token": f"0x06{method_rid:06x}",
                "static": bool(method.flags & _METHOD_STATIC),
                "access": _MEMBER_ACCESS[method.flags & _METHOD_ACCESS_MASK],
                "special_name": bool(method.flags & _METHOD_SPECIAL_NAME),
                "returns": _shape_dict(returns),
                "parameters": [_shape_dict(item) for item in parameters],
            }
        )
    rendered: list[dict[str, Any]] = []
    for rid, value in enumerate(metadata.type_defs, start=1):
        if value.name == "<Module>":
            continue
        try:
            identity = metadata.type_def_identity(rid)
            kind = _declared_kind(metadata, value)
        except (_MetadataFailure, _SignatureFailure) as exc:
            errors.append(
                {
                    "assembly": metadata.identity.file,
                    "declaring_type": value.name,
                    "code": getattr(exc, "kind", "malformed_type_declaration"),
                    "detail": str(exc),
                }
            )
            continue
        rendered.append(
            {
                "assembly": metadata.identity.display_name,
                "assembly_name": metadata.identity.name,
                "assembly_file": metadata.identity.file,
                "namespace": identity.namespace,
                "name": identity.name,
                "full_name": identity.full_name,
                "visibility": _visibility(value.flags),
                "kind": kind,
                "nested": rid in metadata.nested,
                "metadata_token": f"0x02{rid:06x}",
                "fields": sorted(
                    fields_by_owner.get(rid, ()),
                    key=lambda item: (
                        item["name"].casefold(),
                        item["metadata_token"],
                    ),
                ),
                "methods": sorted(
                    methods_by_owner.get(rid, ()),
                    key=lambda item: (
                        item["name"].casefold(),
                        item["metadata_token"],
                    ),
                ),
            }
        )
    if errors:
        return (), errors
    rendered.sort(
        key=lambda item: (
            item["namespace"].casefold(),
            item["full_name"].casefold(),
            item["full_name"],
        )
    )
    return tuple(rendered), errors


def _declared_kind(metadata: _AssemblyMetadata, value: _TypeDef) -> str:
    if value.flags & _TYPE_INTERFACE:
        return "interface"
    if not value.extends:
        return "class"
    base = metadata.resolve_type_token(value.extends, 0)
    if base is None:
        return "class"
    return _SIMPLPLUS_BASE_KINDS.get(base.full_name, "class")


def _shape_dict(shape: _MemberShape) -> dict[str, Any]:
    value: dict[str, Any] = {
        "type": shape.type.to_dict() if shape.type is not None else None,
        "array_depth": shape.array_depth,
        "array_ranks": list(shape.array_ranks),
        "void": shape.void,
        "by_ref": shape.by_ref,
        "pointer": shape.pointer,
        "generic_instantiated": shape.generic_instantiated,
        "generic_arguments": list(shape.generic_arguments),
    }
    value.update(_simplplus_spelling(shape))
    return value


def _simplplus_spelling(shape: _MemberShape) -> dict[str, Any]:
    if shape.void:
        return {
            "simplplus_type": None,
            "representable": True,
            "reason": None,
            "handle": False,
        }
    if shape.by_ref:
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": "by-reference members are outside the emulated SIMPL+ surface",
            "handle": False,
        }
    if shape.pointer:
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": "unmanaged pointer types are outside the emulated SIMPL+ surface",
            "handle": False,
        }
    if shape.type is None:
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": "signature has no named type",
            "handle": False,
        }
    if len(shape.array_ranks) > 1:
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": "jagged arrays (arrays of arrays) are outside the emulated "
            "SIMPL+ surface",
            "handle": False,
        }
    if shape.array_ranks and shape.array_ranks[0] != 1:
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": f"multi-dimensional arrays (rank {shape.array_ranks[0]}) are "
            "outside the emulated SIMPL+ surface",
            "handle": False,
        }
    if shape.generic_instantiated or "`" in shape.type.name:
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": "generic types, open or instantiated, have no SIMPL+ spelling",
            "handle": False,
        }
    suffix = "[]" if shape.array_ranks else ""
    scalar = _SIMPLPLUS_SCALARS.get(shape.type.full_name)
    if scalar is not None:
        return {
            "simplplus_type": f"{scalar}{suffix}",
            "representable": True,
            "reason": None,
            "handle": False,
        }
    if shape.type.source == "primitive":
        return {
            "simplplus_type": None,
            "representable": False,
            "reason": f"{shape.type.full_name} has no SIMPL+ spelling",
            "handle": False,
        }
    return {
        "simplplus_type": f"{shape.type.name}{suffix}",
        "representable": True,
        "reason": None,
        "handle": True,
    }
