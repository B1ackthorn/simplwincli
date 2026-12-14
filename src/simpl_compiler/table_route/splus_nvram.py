"""Model GetNVRamBytesUsed by reading the shipped assembly's initialization and resulting SplusObject.NVRAM.Size."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from hashlib import sha256

from simpl_compiler.splus_assembly_identity import _CODED, _Tables
from simpl_compiler.splus_library import SPlusLibraryError, _rva_to_offset, _section_map

RUNTIME_ASSEMBLY = "SplusObjects"
RUNTIME_NAMESPACE = "Crestron.Logos.SplusObjects"
OBJECT_CLASS = "SplusObject"
STRUCTURE_CLASS = "SplusStructureBase"
ATTRIBUTE_CLASS = "SplusStructAttribute"
STRING_CLASS = "CrestronString"
ENCODING_TYPE = "CrestronStringEncoding"
INITIALIZE_METHOD = "LogosSplusInitialize"
POPULATE_METHOD = "PopulateCustomAttributeList"
# The module class's stored-data field: its name is also a word of the method tables, so it is bound by digest.
STORAGE_FIELD = "stored-data"
STORAGE_FIELD_IDENTITY = "79d082c2405b4a5d268790341de87e8e70cb8860c30c9c5dee366db7ed8239b0"
_MEMBER_DOMAIN = b"simplwin.splus-runtime-member/v1\x00"
OWNER_FIELD = "Owner"
OBJECT_INTERFACE = "ISplusObject"
INHERITED_ENCODING_FIELD = "InheritedStringEncoding"
KEEP_ALIVE_FIELD = "ModuleKeepAlive"
STORAGE_CHANGE_SUBSCRIPTION = "add_OnNVRAMChange"
CONSTRUCTOR = ".ctor"

# Bytes ahead of a top-level object's first field, and ahead of an array's elements.
OBJECT_HEADER = 4
ARRAY_HEADER = 4
MATRIX_HEADER = 8
# A string serializes its encoding and its length ahead of its capacity.
STRING_HEADER = 8
ENCODING_ASCII = 1
ENCODING_UTF16 = 2
# Bytes the runtime's string class reserves per character of a UTF16 string's capacity.
UTF16_UNITS = 4
# The encoding the vendor's converter hands the utility for the module under measurement.
MEASURED_ENCODING = ENCODING_UTF16

UNREADABLE = "splus-output-unreadable"
UNSUPPORTED = "splus-output-storage-unsupported"

MAX_STEPS = 4_000_000
MAX_DEPTH = 8
MAX_ELEMENTS = 1 << 20

_TYPEREF, _TYPEDEF, _FIELD, _METHOD, _MEMBERREF, _CUSTOM_ATTRIBUTE = 0x01, 0x02, 0x04, 0x06, 0x0A, 0x0C
_SIGNATURE, _TYPESPEC, _ASSEMBLYREF, _NESTED, _METHODSPEC = 0x11, 0x1B, 0x23, 0x29, 0x2B
_INTERFACE_IMPL = 0x09

_FIELD_ACCESS = 0x0007
_PUBLIC = 0x0006
_STATIC = 0x0010
_HAS_THIS = 0x20
_GENERIC = 0x10

# Element types a field or array element of the stored data can have, and the bytes one takes.
_INTEGERS = {0x06: 2, 0x07: 2, 0x08: 4, 0x09: 4}
_SYSTEM_INTEGERS = {"Int16": 0x06, "UInt16": 0x07, "Int32": 0x08, "UInt32": 0x09}
_VALUE_ELEMENTS = frozenset({0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x18, 0x19})


class OutputStorageError(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _unsupported(detail: str) -> OutputStorageError:
    return OutputStorageError(UNSUPPORTED, detail)


class _Reader:
    """Signature blobs: compressed integers, types and method shapes (ECMA-335 II.23.2)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def byte(self) -> int:
        value = self.data[self.at]
        self.at += 1
        return value

    def peek(self) -> int:
        return self.data[self.at]

    def compressed(self) -> int:
        first = self.byte()
        if first & 0x80 == 0:
            return first
        if first & 0xC0 == 0x80:
            return ((first & 0x3F) << 8) | self.byte()
        return ((first & 0x1F) << 24) | (self.byte() << 16) | (self.byte() << 8) | self.byte()

    def signed(self) -> int:
        start = self.at
        raw = self.compressed()
        width = self.at - start
        bits = {1: 7, 2: 14, 4: 29}[width]
        value = raw >> 1
        return value - (1 << (bits - 1)) if raw & 1 else value

    def type_token(self) -> tuple[int, int]:
        value = self.compressed()
        return ((_TYPEDEF, _TYPEREF, _TYPESPEC)[value & 3], value >> 2)

    def type(self) -> tuple:
        kind = self.byte()
        while kind in (0x1F, 0x20, 0x45):
            if kind != 0x45:
                self.type_token()
            kind = self.byte()
        if kind in _VALUE_ELEMENTS or kind in (0x01, 0x0E, 0x16, 0x1C):
            return ("element", kind)
        if kind in (0x0F, 0x10):
            return ("indirect", kind, self.type())
        if kind in (0x11, 0x12):
            return ("value" if kind == 0x11 else "class", self.type_token())
        if kind in (0x13, 0x1E):
            return ("generic-parameter", kind, self.compressed())
        if kind == 0x1D:
            return ("vector", self.type())
        if kind == 0x14:
            element = self.type()
            rank = self.compressed()
            for _ in range(self.compressed()):
                self.compressed()
            for _ in range(self.compressed()):
                self.signed()
            return ("array", element, rank)
        if kind == 0x15:
            base = self.type()
            return ("instance", base, tuple(self.type() for _ in range(self.compressed())))
        if kind == 0x1B:
            return ("function", self.method())
        raise _unsupported(f"signature element {kind:#x}")

    def method(self) -> tuple[bool, tuple, tuple]:
        convention = self.byte()
        if convention & _GENERIC:
            self.compressed()
        count = self.compressed()
        returns = self.type()
        parameters = []
        for _ in range(count):
            if self.peek() == 0x41:
                self.byte()
            parameters.append(self.type())
        return bool(convention & _HAS_THIS), returns, tuple(parameters)


@dataclass(frozen=True)
class _TypeName:
    """A type by where it is defined: ``assembly`` names a referenced assembly, ``None`` the module itself."""

    namespace: str
    name: str
    assembly: str | None
    enclosing: "_TypeName | None" = None


class _Image:
    def __init__(self, data: bytes) -> None:
        try:
            self.tables = _Tables(data)
            self.sections, _, _ = _section_map(data)
        except (SPlusLibraryError, struct.error, ValueError, IndexError) as error:
            raise OutputStorageError(UNREADABLE, "the output's metadata is unreadable") from error
        self.data = data
        self._enclosing = {
            self.tables.number(_NESTED, row, 0): self.tables.number(_NESTED, row, 1)
            for row in range(self.tables.rows.get(_NESTED, 0))
        }
        self._type_names: dict[tuple[int, int], _TypeName] = {}
        self._owners: dict[int, dict[int, int]] = {}
        self._interfaces: dict[int, list[tuple[int, int]]] | None = None
        self._attributes: dict[tuple[int, int], list[tuple[tuple[int, int], bytes]]] = {}
        for row in range(self.tables.rows.get(_CUSTOM_ATTRIBUTE, 0)):
            parent = self.coded("has_custom_attribute", self.tables.number(_CUSTOM_ATTRIBUTE, row, 0))
            kind = self.coded("custom_attribute_type", self.tables.number(_CUSTOM_ATTRIBUTE, row, 1))
            self._attributes.setdefault(parent, []).append((kind, self.tables.blob(_CUSTOM_ATTRIBUTE, row, 2)))

    def rows(self, table: int) -> int:
        return self.tables.rows.get(table, 0)

    def coded(self, key: str, value: int) -> tuple[int, int]:
        bits, tables = _CODED[key]
        table = tables[value & ((1 << bits) - 1)] if (value & ((1 << bits) - 1)) < len(tables) else None
        if table is None:
            raise OutputStorageError(UNREADABLE, "a coded index names no table")
        return table, value >> bits

    def string(self, table: int, row: int, column: int) -> str:
        return self.tables.string(table, row - 1, column)

    def number(self, table: int, row: int, column: int) -> int:
        return self.tables.number(table, row - 1, column)

    def blob(self, table: int, row: int, column: int) -> bytes:
        return self.tables.blob(table, row - 1, column)

    def type_name(self, token: tuple[int, int]) -> _TypeName | None:
        """The name of a TypeDef or TypeRef; ``None`` for a TypeSpec."""

        if token in self._type_names:
            return self._type_names[token]
        table, row = token
        found = None
        if table == _TYPEDEF:
            enclosing = self._enclosing.get(row)
            found = _TypeName(
                self.string(_TYPEDEF, row, 2),
                self.string(_TYPEDEF, row, 1),
                None,
                self.type_name((_TYPEDEF, enclosing)) if enclosing else None,
            )
        elif table == _TYPEREF:
            scope_table, scope_row = self.coded("resolution_scope", self.number(_TYPEREF, row, 0))
            assembly, enclosing = None, None
            if scope_table == _ASSEMBLYREF:
                assembly = self.string(_ASSEMBLYREF, scope_row, 3)
            elif scope_table == _TYPEREF:
                enclosing = self.type_name((_TYPEREF, scope_row))
                assembly = enclosing.assembly if enclosing is not None else None
            found = _TypeName(self.string(_TYPEREF, row, 2), self.string(_TYPEREF, row, 1), assembly, enclosing)
        self._type_names[token] = found
        return found

    def is_runtime(self, token: tuple[int, int] | None, name: str) -> bool:
        if token is None or token[0] != _TYPEREF:
            return False
        found = self.type_name(token)
        return (
            found is not None
            and found.enclosing is None
            and found.assembly == RUNTIME_ASSEMBLY
            and found.namespace == RUNTIME_NAMESPACE
            and found.name == name
        )

    def in_runtime(self, token: tuple[int, int] | None) -> bool:
        if token is None or token[0] != _TYPEREF:
            return False
        found = self.type_name(token)
        return found is not None and found.assembly == RUNTIME_ASSEMBLY

    def base(self, row: int) -> tuple[int, int] | None:
        value = self.number(_TYPEDEF, row, 3)
        if value == 0:
            return None
        return self.coded("type_def_or_ref", value)

    def derives(self, row: int, name: str) -> bool:
        """Whether a module type derives, through module types, from the runtime type ``name``."""

        seen = set()
        current: tuple[int, int] | None = (_TYPEDEF, row)
        while current is not None and current[0] == _TYPEDEF and current[1] not in seen:
            seen.add(current[1])
            current = self.base(current[1])
        return self.is_runtime(current, name)

    def members(self, row: int, table: int, column: int) -> range:
        first = self.number(_TYPEDEF, row, column)
        last = self.number(_TYPEDEF, row + 1, column) if row < self.rows(_TYPEDEF) else self.rows(table) + 1
        return range(first, max(first, last))

    def owner(self, table: int, column: int, member: int) -> int:
        owners = self._owners.get(table)
        if owners is None:
            owners = self._owners[table] = {
                item: row for row in range(1, self.rows(_TYPEDEF) + 1) for item in self.members(row, table, column)
            }
        if member not in owners:
            raise OutputStorageError(UNREADABLE, "a member has no owning type")
        return owners[member]

    def attributes(self, token: tuple[int, int]) -> list[tuple[tuple[int, int], bytes]]:
        return self._attributes.get(token, [])

    def interfaces(self, row: int) -> list[tuple[int, int]]:
        if self._interfaces is None:
            self._interfaces = {}
            for item in range(1, self.rows(_INTERFACE_IMPL) + 1):
                owner = self.number(_INTERFACE_IMPL, item, 0)
                interface = self.coded("type_def_or_ref", self.number(_INTERFACE_IMPL, item, 1))
                self._interfaces.setdefault(owner, []).append(interface)
        return self._interfaces.get(row, [])

    def method_parent(self, token: tuple[int, int]) -> tuple[int, int] | None:
        table, row = token
        if table == _METHOD:
            return (_TYPEDEF, self.owner(_METHOD, 5, row))
        if table == _MEMBERREF:
            parent = self.coded("member_ref_parent", self.number(_MEMBERREF, row, 0))
            return parent if parent[0] in (_TYPEDEF, _TYPEREF, _TYPESPEC) else None
        return None

    def method_name(self, token: tuple[int, int]) -> str:
        table, row = token
        return self.string(table, row, 3 if table == _METHOD else 1)

    def method_signature(self, token: tuple[int, int]) -> tuple[bool, tuple, tuple]:
        table, row = token
        if table == _METHODSPEC:
            return self.method_signature(self.coded("method_def_or_ref", self.number(_METHODSPEC, row, 0)))
        blob = self.blob(table, row, 4 if table == _METHOD else 2)
        return _Reader(blob).method()

    def field_type(self, token: tuple[int, int]) -> tuple:
        table, row = token
        reader = _Reader(self.blob(table, row, 2))
        if reader.byte() != 0x06:
            raise OutputStorageError(UNREADABLE, "a field signature is malformed")
        return reader.type()

    def typespec(self, row: int) -> tuple:
        return _Reader(self.blob(_TYPESPEC, row, 0)).type()

    def body(self, method: int) -> tuple[bytes, tuple]:
        """A method's IL and its locals' types."""

        rva = self.number(_METHOD, method, 0)
        if rva == 0:
            raise _unsupported("an evaluated method has no body")
        try:
            start = _rva_to_offset(self.sections, rva)
        except SPlusLibraryError as error:
            raise OutputStorageError(UNREADABLE, "a method body lies outside the image") from error
        head = self.data[start]
        locals_: tuple = ()
        if head & 3 == 2:
            size, code = head >> 2, start + 1
        elif head & 3 == 3:
            flags = struct.unpack_from("<H", self.data, start)[0]
            size = struct.unpack_from("<I", self.data, start + 4)[0]
            token = struct.unpack_from("<I", self.data, start + 8)[0]
            code = start + 4 * (flags >> 12)
            if flags & 0x08:
                raise _unsupported("an evaluated method has exception handling")
            if token:
                if token >> 24 != _SIGNATURE:
                    raise OutputStorageError(UNREADABLE, "a method's locals are malformed")
                reader = _Reader(self.blob(_SIGNATURE, token & 0xFFFFFF, 0))
                if reader.byte() != 0x07:
                    raise OutputStorageError(UNREADABLE, "a method's locals are malformed")
                locals_ = tuple(reader.type() for _ in range(reader.compressed()))
        else:
            raise OutputStorageError(UNREADABLE, "a method header is malformed")
        if code + size > len(self.data):
            raise OutputStorageError(UNREADABLE, "a method body runs past the image")
        return self.data[code : code + size], locals_


# Operand widths by opcode; -1 marks the switch table.
_ONE_BYTE: dict[int, int] = {code: 0 for code in range(0x00, 0xE1)}
_ONE_BYTE.update({code: 1 for code in (0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x1F, 0xDE, *range(0x2B, 0x38))})
_ONE_BYTE.update({code: 4 for code in (0x20, 0x22, 0x27, 0x28, 0x29, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x79,
                                       0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5,
                                       0xC2, 0xC6, 0xD0, 0xDD, *range(0x38, 0x45))})
_ONE_BYTE.update({0x21: 8, 0x23: 8, 0x45: -1})
for _missing in (0x24, 0x77, 0x78, *range(0xA6, 0xB3), *range(0xBB, 0xC2), 0xC4, 0xC5, *range(0xC7, 0xD0)):
    _ONE_BYTE.pop(_missing, None)
_TWO_BYTE: dict[int, int] = {code: 0 for code in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x0F, 0x11, 0x13, 0x14, 0x17, 0x18,
                                                  0x1A, 0x1D, 0x1E)}
_TWO_BYTE.update({0x06: 4, 0x07: 4, 0x09: 2, 0x0A: 2, 0x0B: 2, 0x0C: 2, 0x0D: 2, 0x0E: 2, 0x12: 1, 0x15: 4, 0x16: 4,
                  0x19: 1, 0x1C: 4})


@dataclass(frozen=True)
class _Instruction:
    offset: int
    code: int
    operand: int | tuple[int, ...] | None
    end: int


def decode(il: bytes) -> dict[int, _Instruction]:
    """Every instruction of a method body by offset; ``code`` is the opcode, ``0xFE00 | n`` for the two-byte ones."""

    found: dict[int, _Instruction] = {}
    at = 0
    while at < len(il):
        start = at
        code = il[at]
        at += 1
        if code == 0xFE:
            if at >= len(il) or il[at] not in _TWO_BYTE:
                raise OutputStorageError(UNREADABLE, "an instruction is outside the IL set")
            width = _TWO_BYTE[il[at]]
            code = 0xFE00 | il[at]
            at += 1
        elif code in _ONE_BYTE:
            width = _ONE_BYTE[code]
        else:
            raise OutputStorageError(UNREADABLE, "an instruction is outside the IL set")
        operand: int | tuple[int, ...] | None = None
        if width == -1:
            count = struct.unpack_from("<I", il, at)[0]
            at += 4
            if count > len(il):
                raise OutputStorageError(UNREADABLE, "a switch table runs past the method")
            targets = struct.unpack_from(f"<{count}i", il, at)
            at += 4 * count
            operand = tuple(at + target for target in targets)
        elif width:
            if at + width > len(il):
                raise OutputStorageError(UNREADABLE, "an instruction runs past the method")
            raw = il[at : at + width]
            at += width
            if code in (0x1F, 0xDE) or 0x2B <= code <= 0x37:
                operand = struct.unpack("<b", raw)[0]
            elif code == 0x20 or 0x38 <= code <= 0x44 or code == 0xDD:
                operand = struct.unpack("<i", raw)[0]
            elif width == 8:
                operand = int.from_bytes(raw, "little", signed=True)
            else:
                operand = int.from_bytes(raw, "little")
            if 0x2B <= code <= 0x44 or code in (0xDD, 0xDE):
                operand = at + operand
        found[start] = _Instruction(start, code, operand, at)
    return found


class _Opaque:
    """A value the evaluation does not follow: it never stands for stored data."""

    __slots__ = ()


OPAQUE = _Opaque()


@dataclass(eq=False)
class _Object:
    escaped: bool = field(default=False, init=False)


@dataclass(eq=False)
class _Module(_Object):
    fields: dict = field(default_factory=dict)
    storage: object = None
    # True once code outside the module and the runtime holds the module, and so could set its stored data.
    exposed: bool = False


@dataclass(eq=False)
class _Structure(_Object):
    type_row: int = 0
    fields: dict = field(default_factory=dict)
    owner: object = None
    volatile: bool = False
    first_called: bool = False
    is_nv: bool = False
    populated: bool = False
    # ``None`` once the runtime sized it from current values rather than capacities.
    size: int | None = 0


@dataclass(eq=False)
class _String(_Object):
    encoding: int | None = None
    capacity: int | None = None


@dataclass(eq=False)
class _Array(_Object):
    element: tuple = ()
    dimensions: tuple[int, ...] = ()
    items: list = field(default_factory=list)
    # True for the zero-based one-dimensional array ``newarr`` makes; the runtime serializes no other rank-one array.
    vector: bool = True


_MASKS = {0x67: (8, True), 0x68: (16, True), 0x69: (32, True), 0x6A: (64, True), 0xD3: (64, True),
          0xD2: (8, False), 0xD1: (16, False), 0x6D: (32, False), 0x6E: (64, False), 0xE0: (64, False)}
_BINARY = {
    0x58: lambda a, b: a + b, 0x59: lambda a, b: a - b, 0x5A: lambda a, b: a * b,
    0x5F: lambda a, b: a & b, 0x60: lambda a, b: a | b, 0x61: lambda a, b: a ^ b,
}
_COMPARE = {
    0x2E: lambda a, b: a == b, 0x2F: lambda a, b: a >= b, 0x30: lambda a, b: a > b, 0x31: lambda a, b: a <= b,
    0x32: lambda a, b: a < b, 0x33: lambda a, b: a != b, 0x34: lambda a, b: a >= b, 0x35: lambda a, b: a > b,
    0x36: lambda a, b: a <= b, 0x37: lambda a, b: a < b,
}
_UNSIGNED_COMPARE = frozenset({0x33, 0x34, 0x35, 0x36, 0x37})


def _wrap(value: int, bits: int, signed: bool) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if signed and value >> (bits - 1) else value


def _unsigned(value: int) -> int:
    return value & 0xFFFFFFFFFFFFFFFF


def _default(kind: tuple) -> object:
    if kind[0] == "element" and kind[1] in _VALUE_ELEMENTS:
        return 0
    if kind[0] == "value":
        return OPAQUE
    return None


class _Evaluation:
    def __init__(self, image: _Image) -> None:
        self.image = image
        self.steps = 0
        self.bodies: dict[int, tuple[dict[int, _Instruction], tuple]] = {}

    def token(self, value: int) -> tuple[int, int]:
        return value >> 24, value & 0xFFFFFF

    def field_key(self, token: tuple[int, int]) -> tuple:
        """A field's identity: its own row, or the runtime type and name it is reached by."""

        table, row = token
        if table == _FIELD:
            return ("field", row)
        if table != _MEMBERREF:
            raise OutputStorageError(UNREADABLE, "a field token names no field")
        parent = self.image.coded("member_ref_parent", self.image.number(_MEMBERREF, row, 0))
        name = self.image.string(_MEMBERREF, row, 1)
        if parent[0] == _TYPEDEF:
            for member in self.image.members(parent[1], _FIELD, 4):
                if self.image.string(_FIELD, member, 1) == name:
                    return ("field", member)
            raise OutputStorageError(UNREADABLE, "a field reference names no field of its type")
        found = self.image.type_name(parent)
        if found is None:
            return ("unfollowed", row)
        if sha256(_MEMBER_DOMAIN + name.encode("utf-8")).hexdigest() == STORAGE_FIELD_IDENTITY:
            name = STORAGE_FIELD
        return ("runtime" if found.assembly == RUNTIME_ASSEMBLY and found.namespace == RUNTIME_NAMESPACE else "external",
                found.name, name)

    def element(self, token: tuple[int, int]) -> tuple:
        """The element kind ``newarr`` names: an integer element type, else the type token."""

        if token[0] == _TYPEREF:
            found = self.image.type_name(token)
            if found is not None and found.enclosing is None and found.namespace == "System" and found.name in _SYSTEM_INTEGERS:
                return ("element", _SYSTEM_INTEGERS[found.name])
            return ("class", token)
        if token[0] == _TYPEDEF:
            return ("class", token)
        if token[0] == _TYPESPEC:
            return self.image.typespec(token[1])
        raise OutputStorageError(UNREADABLE, "an array token names no type")

    def escape(self, *values: object, runtime: bool = False) -> None:
        """Stored data that escapes to unmodeled code can no longer be sized reliably."""

        for value in values:
            if isinstance(value, _Module) and not runtime:
                value.exposed = True
            if isinstance(value, (_Structure, _String, _Array)) and not value.escaped:
                value.escaped = True
                if isinstance(value, _Structure):
                    self.escape(*value.fields.values(), runtime=runtime)
                elif isinstance(value, _Array):
                    self.escape(*value.items, runtime=runtime)

    def method_body(self, row: int) -> tuple[dict[int, _Instruction], tuple]:
        if row not in self.bodies:
            il, locals_ = self.image.body(row)
            self.bodies[row] = (decode(il), locals_)
        return self.bodies[row]

    def run(self, method: int, arguments: list, depth: int = 0) -> object:
        if depth > MAX_DEPTH:
            raise _unsupported("module calls nest too deeply")
        code, local_types = self.method_body(method)
        locals_ = [_default(kind) for kind in local_types]
        stack: list = []
        at = 0
        while True:
            self.steps += 1
            if self.steps > MAX_STEPS:
                raise _unsupported("the module's initialisation runs too long to evaluate")
            instruction = code.get(at)
            if instruction is None:
                raise OutputStorageError(UNREADABLE, "control flow leaves the method's instructions")
            at = self.step(instruction, stack, locals_, arguments, depth)
            if at is None:
                return stack.pop() if stack else None

    def pop(self, stack: list, count: int = 1) -> list:
        if len(stack) < count:
            raise OutputStorageError(UNREADABLE, "the evaluation stack underflows")
        values = stack[len(stack) - count :]
        del stack[len(stack) - count :]
        return values

    def number(self, value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise _unsupported("a value the initialisation depends on is not decided by the module")
        return value

    def truth(self, value: object) -> bool:
        if isinstance(value, int) and not isinstance(value, bool):
            return value != 0
        if value is None:
            return False
        if isinstance(value, _Object):
            return True
        raise _unsupported("a branch the initialisation takes is not decided by the module")

    def step(self, ins: _Instruction, stack: list, locals_: list, arguments: list, depth: int) -> int | None:
        code, operand = ins.code, ins.operand
        nxt = ins.end
        if code == 0x00:
            return nxt
        if 0x02 <= code <= 0x05 or code in (0x0E, 0xFE09):
            index = code - 0x02 if code <= 0x05 else operand
            if index >= len(arguments):
                raise OutputStorageError(UNREADABLE, "an argument index is out of range")
            stack.append(arguments[index])
            return nxt
        if code in (0x10, 0xFE0B):
            arguments[operand] = self.pop(stack)[0]
            return nxt
        if 0x06 <= code <= 0x09 or code in (0x11, 0xFE0C):
            index = code - 0x06 if code <= 0x09 else operand
            if index >= len(locals_):
                raise OutputStorageError(UNREADABLE, "a local index is out of range")
            stack.append(locals_[index])
            return nxt
        if 0x0A <= code <= 0x0D or code in (0x13, 0xFE0E):
            index = code - 0x0A if code <= 0x0D else operand
            if index >= len(locals_):
                raise OutputStorageError(UNREADABLE, "a local index is out of range")
            locals_[index] = self.pop(stack)[0]
            return nxt
        if code == 0x14:
            stack.append(None)
            return nxt
        if 0x15 <= code <= 0x1E:
            stack.append(code - 0x16)
            return nxt
        if code in (0x1F, 0x20, 0x21):
            stack.append(operand)
            return nxt
        if code in (0x22, 0x23, 0x72, 0xD0, 0xFE06):
            stack.append(OPAQUE)
            return nxt
        if code == 0xFE07:
            self.escape(*self.pop(stack))
            stack.append(OPAQUE)
            return nxt
        if code == 0x25:
            value = self.pop(stack)[0]
            stack += [value, value]
            return nxt
        if code == 0x26:
            self.pop(stack)
            return nxt
        if code == 0x2A:
            return None
        if code in (0x2B, 0x38):
            return operand
        if code in (0x2C, 0x39, 0x2D, 0x3A):
            value = self.truth(self.pop(stack)[0])
            return operand if value == (code in (0x2D, 0x3A)) else nxt
        if 0x2E <= code <= 0x37 or 0x3B <= code <= 0x44:
            short = code if code <= 0x37 else code - 0x0D
            left, right = (self.number(value) for value in self.pop(stack, 2))
            if short in _UNSIGNED_COMPARE:
                left, right = _unsigned(left), _unsigned(right)
            return operand if _COMPARE[short](left, right) else nxt
        if code == 0x45:
            index = self.number(self.pop(stack)[0])
            return operand[index] if 0 <= index < len(operand) else nxt
        if code in _BINARY:
            left, right = (self.number(value) for value in self.pop(stack, 2))
            stack.append(_BINARY[code](left, right))
            return nxt
        if code == 0x65:
            stack.append(-self.number(self.pop(stack)[0]))
            return nxt
        if code == 0x66:
            stack.append(~self.number(self.pop(stack)[0]))
            return nxt
        if code in _MASKS:
            bits, signed = _MASKS[code]
            stack.append(_wrap(self.number(self.pop(stack)[0]), bits, signed))
            return nxt
        if code in (0xFE01, 0xFE02, 0xFE03, 0xFE04, 0xFE05):
            left, right = self.pop(stack, 2)
            if code == 0xFE01 and not isinstance(left, int) and not isinstance(right, int):
                if isinstance(left, _Opaque) or isinstance(right, _Opaque):
                    raise _unsupported("a comparison the initialisation makes is not decided by the module")
                stack.append(int(left is right))
                return nxt
            left, right = self.number(left), self.number(right)
            if code in (0xFE03, 0xFE05):
                left, right = _unsigned(left), _unsigned(right)
            stack.append(int({0xFE01: left == right, 0xFE02: left > right, 0xFE03: left > right,
                              0xFE04: left < right, 0xFE05: left < right}[code]))
            return nxt
        if code in (0x74, 0x75):
            value = self.pop(stack)[0]
            stack.append(value)
            return nxt
        if code in (0x8C, 0xA5, 0x79):
            value = self.pop(stack)[0]
            self.escape(value)
            stack.append(OPAQUE)
            return nxt
        if code == 0x7B:
            stack.append(self.load_field(self.pop(stack)[0], self.token(operand)))
            return nxt
        if code == 0x7D:
            target, value = self.pop(stack, 2)
            self.store_field(target, self.token(operand), value)
            return nxt
        if code == 0x7E:
            stack.append(OPAQUE)
            return nxt
        if code == 0x80:
            self.escape(self.pop(stack)[0])
            return nxt
        if code == 0x8D:
            length = self.number(self.pop(stack)[0])
            stack.append(self.new_array(self.element(self.token(operand)), (length,)))
            return nxt
        if code == 0x8E:
            array = self.pop(stack)[0]
            if not isinstance(array, _Array):
                if isinstance(array, _Opaque):
                    stack.append(OPAQUE)
                    return nxt
                raise _unsupported("the length of an array the module does not build is read")
            stack.append(len(array.items))
            return nxt
        if 0x90 <= code <= 0x9A or code == 0xA3:
            array, index = self.pop(stack, 2)
            stack.append(self.load_element(array, index))
            return nxt
        if 0x9B <= code <= 0xA2 or code == 0xA4:
            array, index, value = self.pop(stack, 3)
            self.store_element(array, index, value)
            return nxt
        if code in (0x28, 0x6F):
            return self.call(self.token(operand), stack, depth, virtual=code == 0x6F) or nxt
        if code == 0x73:
            self.construct(self.token(operand), stack, depth)
            return nxt
        raise _unsupported(f"instruction {code:#x} in the module's initialisation")

    def field_default(self, key: tuple) -> object:
        if key[0] == "field":
            return _default(self.image.field_type((_FIELD, key[1])))
        return OPAQUE

    def load_field(self, target: object, token: tuple[int, int]) -> object:
        key = self.field_key(token)
        if isinstance(target, _Module):
            if key == ("runtime", OBJECT_CLASS, STORAGE_FIELD):
                return target.storage
            return target.fields.get(key, self.field_default(key)) if key[0] == "field" else target.fields.get(key, OPAQUE)
        if isinstance(target, _Structure):
            if key == ("runtime", STRUCTURE_CLASS, OWNER_FIELD):
                return target.owner
            if key[0] != "field":
                raise _unsupported("a runtime field of stored data is read during initialisation")
            return target.fields.get(key, self.field_default(key))
        if isinstance(target, _Opaque):
            return OPAQUE
        if target is None:
            raise _unsupported("the initialisation reads a field of a null reference")
        raise _unsupported("a field is read from a value that has none")

    def store_field(self, target: object, token: tuple[int, int], value: object) -> None:
        key = self.field_key(token)
        if isinstance(target, _Module):
            if key == ("runtime", OBJECT_CLASS, STORAGE_FIELD):
                target.storage = value
            elif key[0] == "field":
                target.fields[key] = value
            else:
                target.fields[key] = value
                self.escape(value, runtime=key[0] == "runtime")
            return
        if isinstance(target, _Structure):
            if key[0] != "field":
                raise _unsupported("a runtime field of stored data is written during initialisation")
            target.fields[key] = value
            return
        if isinstance(target, _Opaque):
            self.escape(value)
            return
        raise _unsupported("a field is written to a value that has none")

    def new_array(self, element: tuple, dimensions: tuple[int, ...], vector: bool = True) -> _Array:
        count = 1
        for size in dimensions:
            if size < 0:
                raise _unsupported("an array is created with a negative length")
            count *= size
        if count > MAX_ELEMENTS:
            raise _unsupported("an array is too large to evaluate")
        return _Array(element, dimensions, [_default(element)] * count, vector)

    def load_element(self, array: object, index: object) -> object:
        if isinstance(array, _Opaque):
            return OPAQUE
        if not isinstance(array, _Array) or not array.vector:
            raise _unsupported("an element is read from a value that is not a vector")
        position = self.number(index)
        if not 0 <= position < len(array.items):
            raise _unsupported("an element read is out of range")
        return array.items[position]

    def store_element(self, array: object, index: object, value: object) -> None:
        if isinstance(array, _Opaque):
            self.escape(value)
            return
        if not isinstance(array, _Array) or not array.vector:
            raise _unsupported("an element is written to a value that is not a vector")
        position = self.number(index)
        if not 0 <= position < len(array.items):
            raise _unsupported("an element written is out of range")
        array.items[position] = value

    def call(self, token: tuple[int, int], stack: list, depth: int, *, virtual: bool) -> int | None:
        image = self.image
        has_this, returns, parameters = image.method_signature(token)
        values = self.pop(stack, len(parameters) + (1 if has_this else 0))
        name = image.method_name(token if token[0] != _METHODSPEC else image.coded("method_def_or_ref", image.number(_METHODSPEC, token[1], 0)))
        parent = image.method_parent(token) if token[0] != _METHODSPEC else None
        receiver = values[0] if has_this else None
        if name == STORAGE_CHANGE_SUBSCRIPTION:
            raise _unsupported("the module subscribes to changes of its stored data")
        if token[0] == _METHOD and parent is not None:
            result = self.run(token[1], list(values), depth + 1)
            if returns != ("element", 0x01):
                stack.append(result)
            return None
        if image.is_runtime(parent, STRUCTURE_CLASS) and isinstance(receiver, _Structure):
            if name == CONSTRUCTOR:
                self.structure_base(receiver, values[1:])
                return None
            if name == POPULATE_METHOD and len(values) == 2:
                stack.append(populate(self, receiver, self.number(values[1]) != 0))
                return None
            raise _unsupported("stored data is handed to a runtime method this rule does not model")
        if image.is_runtime(parent, OBJECT_CLASS) and name == CONSTRUCTOR and isinstance(receiver, _Module):
            if len(parameters) == 3 and parameters[2][0] == "value" and image.is_runtime(parameters[2][1], ENCODING_TYPE):
                # The runtime's constructor keeps its encoding argument as the one the module's strings inherit.
                receiver.fields[("runtime", OBJECT_CLASS, INHERITED_ENCODING_FIELD)] = values[3]
            self.escape(*values[1:], runtime=True)
            return None
        self.escape(*values, runtime=image.in_runtime(parent))
        if returns != ("element", 0x01):
            stack.append(OPAQUE)
        return None

    def structure_base(self, receiver: _Structure, values: list) -> None:
        """The runtime structure base constructor: the owner, and whether the structure is volatile."""

        if len(values) not in (1, 2):
            raise _unsupported("a structure base constructor this rule does not model")
        receiver.owner = values[0]
        receiver.volatile = len(values) == 2 and self.number(values[1]) != 0

    def construct(self, token: tuple[int, int], stack: list, depth: int) -> None:
        image = self.image
        _, _, parameters = image.method_signature(token)
        values = self.pop(stack, len(parameters))
        parent = image.method_parent(token)
        if parent is not None and parent[0] == _TYPEDEF:
            if image.derives(parent[1], STRUCTURE_CLASS):
                created = _Structure(type_row=parent[1])
                if token[0] != _METHOD:
                    raise _unsupported("a structure is constructed through a reference")
                self.run(token[1], [created, *values], depth + 1)
                stack.append(created)
                return
            self.escape(*values)
            stack.append(OPAQUE)
            return
        if parent is not None and image.is_runtime(parent, STRING_CLASS):
            stack.append(self.string(parameters, values))
            return
        if image.in_runtime(parent):
            self.escape(*values, runtime=True)
            stack.append(OPAQUE)
            return
        if parent is not None and parent[0] == _TYPESPEC:
            kind = image.typespec(parent[1])
            if kind[0] == "array" and all(item == ("element", 0x08) for item in parameters) and len(parameters) == kind[2]:
                stack.append(self.new_array(kind[1], tuple(self.number(value) for value in values), vector=False))
                return
        self.escape(*values)
        stack.append(OPAQUE)

    def string(self, parameters: tuple, values: list) -> _String:
        """A runtime string's encoding and capacity, where the constructor states both; otherwise neither is known."""

        shape = []
        for kind in parameters:
            if kind[0] == "value" and self.image.is_runtime(kind[1], ENCODING_TYPE):
                shape.append("encoding")
            elif kind == ("element", 0x08):
                shape.append("capacity")
            elif kind[0] == "class" and self.image.is_runtime(kind[1], OBJECT_CLASS):
                shape.append("owner")
            else:
                shape.append("other")
        if shape[-3:] == ["encoding", "capacity", "owner"] and (len(shape) == 3 or shape[:-3] == ["other"]):
            encoding, capacity = values[-3], values[-2]
            if isinstance(encoding, int) and isinstance(capacity, int) and not isinstance(encoding, bool):
                return _String(encoding, capacity)
        self.escape(*values, runtime=True)
        return _String(None, None)


# SplusStructureBase.PopulateCustomAttributeList sizes stored fields using StructureExtentions.ConvertToByteArray.


@dataclass(frozen=True)
class _Slot:
    index: int
    structure: bool
    stored: bool
    key: tuple
    kind: tuple


def _slots(evaluation: _Evaluation, row: int) -> list[_Slot]:
    """The fields the runtime sizes: public, carrying exactly one structure attribute, in index order without gaps."""

    image = evaluation.image
    base = image.base(row)
    if not image.is_runtime(base, STRUCTURE_CLASS):
        raise _unsupported("stored data derives from a type this rule does not model")
    found: dict[int, _Slot] = {}
    for member in image.members(row, _FIELD, 4):
        flags = image.number(_FIELD, member, 0)
        attributes = [blob for kind, blob in image.attributes((_FIELD, member)) if _is_structure_attribute(image, kind)]
        if flags & _FIELD_ACCESS != _PUBLIC or len(attributes) != 1:
            continue
        if flags & _STATIC:
            raise _unsupported("a static field carries the structure attribute")
        blob = attributes[0]
        if len(blob) != 10 or blob[:2] != b"\x01\x00" or blob[8:] != b"\x00\x00":
            raise _unsupported("a structure attribute is not in the form this rule reads")
        index = struct.unpack_from("<i", blob, 2)[0]
        if index in found:
            raise _unsupported("two fields carry one structure index")
        found[index] = _Slot(index, blob[6] != 0, blob[7] != 0, ("field", member), image.field_type((_FIELD, member)))
    ordered = [found[index] for index in sorted(found)]
    if [slot.index for slot in ordered] != list(range(len(ordered))):
        raise _unsupported("structure indices have a gap")
    return ordered


def _is_structure_attribute(image: _Image, kind: tuple[int, int]) -> bool:
    """Whether an attribute constructor is the runtime structure attribute's ``(int32, bool, bool)`` one."""

    if kind[0] == _METHOD:
        if image.derives(image.owner(_METHOD, 5, kind[1]), ATTRIBUTE_CLASS):
            raise _unsupported("a module type extends the structure attribute")
        return False
    if kind[0] != _MEMBERREF:
        return False
    parent = image.coded("member_ref_parent", image.number(_MEMBERREF, kind[1], 0))
    if not image.is_runtime(parent, ATTRIBUTE_CLASS):
        return False
    if image.method_signature(kind)[2] != (("element", 0x08), ("element", 0x02), ("element", 0x02)):
        raise _unsupported("a structure attribute constructor this rule does not read")
    return True


def _reachable(value: object, seen: set[int]) -> bool:
    """Whether stored data reachable from ``value`` was handed to code this rule does not model."""

    if not isinstance(value, _Object) or id(value) in seen:
        return False
    seen.add(id(value))
    if value.escaped:
        return True
    children = value.fields.values() if isinstance(value, _Structure) else value.items if isinstance(value, _Array) else ()
    return any(_reachable(child, seen) for child in children)


def populate(evaluation: _Evaluation, target: _Structure, fixed: bool) -> object:
    """Refuse stored structures sized from current values because the supported rule models capacities."""

    if not target.first_called:
        target.first_called = True
        if target.volatile:
            target.size = 0
            return 0
    if target.is_nv and target.populated:
        return OPAQUE if target.size is None else target.size
    if _overrides_populate(evaluation.image, target.type_row):
        raise _unsupported("a structure replaces the runtime's sizing")
    if not fixed:
        if any(slot.stored for slot in _slots(evaluation, target.type_row)) and not target.volatile:
            target.is_nv = True
        target.size, target.populated = None, True
        return OPAQUE
    return _populate(evaluation, target, 0, fixed)


def _overrides_populate(image: _Image, row: int) -> bool:
    return any(image.string(_METHOD, method, 3) == POPULATE_METHOD for method in image.members(row, _METHOD, 5))


def _populate(evaluation: _Evaluation, target: _Structure, start: int, fixed: bool) -> int:
    owner = target.owner
    if not isinstance(owner, _Module):
        raise _unsupported("a structure is sized without an owning module")
    # PopulateCustomAttributeList calls the owning module's keep-alive hook while sizing the structure.
    if ("runtime", OBJECT_CLASS, KEEP_ALIVE_FIELD) in owner.fields:
        raise _unsupported("the module sets the hook the runtime calls while sizing")
    if _reachable(target, set()):
        raise _unsupported("stored data is handed to code this rule does not model before it is sized")
    slots = _slots(evaluation, target.type_row)
    if any(slot.stored for slot in slots) and not target.volatile:
        target.is_nv = True
    cursor = start + (OBJECT_HEADER if start == 0 else 0)
    for slot in slots:
        value = target.fields.get(slot.key, _default(slot.kind))
        if not slot.structure:
            cursor += _length(evaluation, slot.kind, value, fixed)
        elif slot.kind[0] != "vector" and slot.kind[0] != "array":
            if not isinstance(value, _Structure):
                raise _unsupported("a structure field holds no structure")
            if target.is_nv:
                value.is_nv = True
            cursor += _populate(evaluation, value, cursor, fixed)
        else:
            if not isinstance(value, _Array) or not value.vector:
                raise _unsupported("a structure array field holds no vector")
            cursor += ARRAY_HEADER
            for item in value.items:
                if not isinstance(item, _Structure):
                    raise _unsupported("a structure array holds an element that is no structure")
                if target.is_nv:
                    item.is_nv = True
                cursor += _populate(evaluation, item, cursor, fixed)
    target.size = cursor - start
    if start == 0 and target.size == OBJECT_HEADER:
        target.size = 0
    target.populated = True
    return target.size


def _length(evaluation: _Evaluation, kind: tuple, value: object, fixed: bool) -> int:
    """The bytes the runtime serializes one field that is not a structure to."""

    if kind[0] == "element" and kind[1] in _INTEGERS:
        return _INTEGERS[kind[1]]
    if kind[0] == "element" or kind[0] == "value":
        raise _unsupported("a stored field has a value type the runtime does not serialize")
    if value is None:
        raise _unsupported("a stored field is null when it is sized")
    if isinstance(value, _String):
        return _string_length(value, fixed)
    if isinstance(value, _Array):
        element = value.element
        if element[0] == "element" and element[1] in _INTEGERS:
            if value.vector:
                header = ARRAY_HEADER
            elif len(value.dimensions) == 2:
                header = MATRIX_HEADER
            else:
                raise _unsupported("a stored integer array is neither a vector nor two-dimensional")
            return header + len(value.items) * _INTEGERS[element[1]] if value.items else 0
        if element[0] == "class" and evaluation.image.is_runtime(element[1], STRING_CLASS) and value.vector:
            total = ARRAY_HEADER
            for item in value.items:
                if not isinstance(item, _String):
                    raise _unsupported("a stored string array holds an element that is no string")
                total += _string_length(item, fixed)
            return total
        raise _unsupported("a stored array has an element type the runtime does not serialize")
    raise _unsupported("a stored field holds a value the runtime does not serialize")


def _string_length(value: _String, fixed: bool) -> int:
    if not fixed:
        raise _unsupported("stored data is sized without fixed offsets")
    if value.escaped or value.encoding is None or value.capacity is None:
        raise _unsupported("a stored string's encoding or capacity is not stated by the module")
    if value.encoding not in (ENCODING_ASCII, ENCODING_UTF16):
        raise _unsupported("a stored string is neither ASCII nor UTF16")
    if value.capacity <= 0:
        raise _unsupported("a stored string has no fixed capacity")
    return STRING_HEADER + value.capacity * (UTF16_UNITS if value.encoding == ENCODING_UTF16 else 1)


def _implements_object(image: _Image, row: int) -> bool | None:
    """Whether a module type implements the runtime's object interface; ``None`` when its base does not say."""

    seen = set()
    current: tuple[int, int] | None = (_TYPEDEF, row)
    while current is not None and current[0] == _TYPEDEF and current[1] not in seen:
        seen.add(current[1])
        if any(image.is_runtime(interface, OBJECT_INTERFACE) for interface in image.interfaces(current[1])):
            return True
        current = image.base(current[1])
    if current is None or image.is_runtime(current, STRUCTURE_CLASS) or image.is_runtime(current, ATTRIBUTE_CLASS):
        return False
    if image.is_runtime(current, OBJECT_CLASS):
        return True
    found = image.type_name(current) if current[0] == _TYPEREF else None
    if found is None or current[1] in seen or found.assembly == RUNTIME_ASSEMBLY:
        return None
    return False


def _module_class(image: _Image) -> tuple[int, int, int]:
    """The utility selects the first implementing type even when that type lacks the required constructor."""

    for row in range(1, image.rows(_TYPEDEF) + 1):
        implements = _implements_object(image, row)
        if implements is None:
            raise _unsupported("a type ahead of the module class has a base this rule cannot place")
        if not implements:
            continue
        if not image.derives(row, OBJECT_CLASS):
            raise _unsupported("the first object type is not built on the runtime's module class")
        constructor = initialize = None
        for method in image.members(row, _METHOD, 5):
            name = image.string(_METHOD, method, 3)
            flags = image.number(_METHOD, method, 2)
            has_this, returns, parameters = image.method_signature((_METHOD, method))
            if name == CONSTRUCTOR and has_this and flags & _FIELD_ACCESS == _PUBLIC and _utility_constructor(image, parameters):
                constructor = method
            elif name == INITIALIZE_METHOD and has_this and not parameters and returns == ("element", 0x01):
                initialize = method
        if constructor is None:
            raise _unsupported("the first object type lacks the constructor the utility calls")
        if initialize is None:
            raise _unsupported("the module class has no initialisation of its own")
        return row, constructor, initialize
    raise _unsupported("the output holds no module class the utility can construct")


def _utility_constructor(image: _Image, parameters: tuple) -> bool:
    return (
        len(parameters) == 3
        and parameters[0] == ("element", 0x0E)
        and parameters[1] == ("element", 0x0E)
        and parameters[2][0] == "value"
        and image.is_runtime(parameters[2][1], ENCODING_TYPE)
    )


def claim(assembly: bytes) -> int:
    """Bytes of stored memory a compiled module claims, or :class:`OutputStorageError`."""

    try:
        return _claim(_Image(assembly))
    except OutputStorageError:
        raise
    except Exception as error:  # noqa: BLE001 - a fault in the evaluation leaves the output unread, never a crash mid-build
        raise OutputStorageError(UNREADABLE, f"the output cannot be evaluated: {type(error).__name__}") from error


def _claim(image: _Image) -> int:
    _, constructor, initialize = _module_class(image)
    evaluation = _Evaluation(image)
    module = _Module()
    evaluation.run(constructor, [module, OPAQUE, OPAQUE, MEASURED_ENCODING])
    evaluation.run(initialize, [module])
    storage = module.storage
    if storage is None:
        if module.exposed:
            raise _unsupported("code this rule does not model could set the stored-data object")
        return 0
    if not isinstance(storage, _Structure):
        raise _unsupported("the stored-data object is not one the module builds")
    if not storage.first_called:
        raise _unsupported("the stored-data object is never sized")
    if storage.size is None:
        raise _unsupported("stored data is sized without fixed offsets")
    if _reachable(storage, set()):
        raise _unsupported("stored data is handed to code this rule does not model")
    return storage.size
