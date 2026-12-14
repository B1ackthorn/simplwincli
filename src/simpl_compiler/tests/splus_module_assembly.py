"""A synthetic compiled-module assembly written in code; nothing here is taken from a real module."""

from __future__ import annotations

import struct

from simplwin_clz.tests.managed_assembly import _Heap, _align, _compressed, _metadata_root, _pe_image

TYPEREF, TYPEDEF, FIELD, METHOD, INTERFACE, MEMBERREF, ATTRIBUTE, SIGNATURE, TYPESPEC, ASSEMBLY, ASSEMBLYREF, NESTED = (
    0x01, 0x02, 0x04, 0x06, 0x09, 0x0A, 0x0C, 0x11, 0x1B, 0x20, 0x23, 0x29,
)
_MODULE = 0x00
_SECTION_RVA = 0x2000
_METADATA_OFFSET = 0x100

VOID, BOOLEAN, UINT16, INT32, UINT32, STRING = b"\x01", b"\x02", b"\x07", b"\x08", b"\x09", b"\x0e"
ENCODING_ASCII, ENCODING_UTF16 = 1, 2

_TYPE_DEF_OR_REF = (TYPEDEF, TYPEREF, TYPESPEC)
_RESOLUTION_SCOPE = (_MODULE, 0x1A, ASSEMBLYREF, TYPEREF)
_MEMBER_REF_PARENT = (TYPEDEF, TYPEREF, 0x1A, METHOD, TYPESPEC)
_HAS_CUSTOM_ATTRIBUTE = (METHOD, FIELD, TYPEREF, TYPEDEF)
_CUSTOM_ATTRIBUTE_TYPE = (None, None, METHOD, MEMBERREF)


def _coded(token: int, order: tuple, bits: int) -> int:
    return ((token & 0xFFFFFF) << bits) | order.index(token >> 24)


def class_type(token: int) -> bytes:
    return b"\x12" + _compressed(_coded(token, _TYPE_DEF_OR_REF, 2))


def value_type(token: int) -> bytes:
    return b"\x11" + _compressed(_coded(token, _TYPE_DEF_OR_REF, 2))


def vector(element: bytes) -> bytes:
    return b"\x1d" + element


def array(element: bytes, rank: int) -> bytes:
    return b"\x14" + element + _compressed(rank) + b"\x00\x00"


def method_signature(returns: bytes, *parameters: bytes, instance: bool = True) -> bytes:
    return bytes([0x20 if instance else 0x00]) + _compressed(len(parameters)) + returns + b"".join(parameters)


class Assembly:
    """Metadata rows and method bodies, added in order; a field or method belongs to the type defined last."""

    def __init__(self, name: str = "Synthetic") -> None:
        self.strings, self.blobs = _Heap(), _Heap(blobs=True)
        self.rows: dict[int, list[bytes]] = {}
        self.bodies: dict[int, bytes] = {}
        self._add(_MODULE, struct.pack("<HHHHH", 0, self.strings.add(name + ".dll"), 1, 0, 0))
        self._add(ASSEMBLY, struct.pack("<IHHHHIHHH", 0x8004, 1, 0, 0, 0, 0, 0, self.strings.add(name), 0))
        self.type_def("<Module>", None)

    def _add(self, table: int, row: bytes) -> int:
        self.rows.setdefault(table, []).append(row)
        return (table << 24) | len(self.rows[table])

    def assembly_ref(self, name: str) -> int:
        return self._add(ASSEMBLYREF, struct.pack("<HHHHIHHHH", 1, 0, 0, 0, 0, 0, self.strings.add(name), 0, 0))

    def type_ref(self, scope: int, namespace: str, name: str) -> int:
        return self._add(TYPEREF, struct.pack("<HHH", _coded(scope, _RESOLUTION_SCOPE, 2), self.strings.add(name), self.strings.add(namespace)))

    def type_def(self, name: str, extends: int | None, namespace: str = "") -> int:
        base = _coded(extends, _TYPE_DEF_OR_REF, 2) if extends is not None else 0
        fields, methods = len(self.rows.get(FIELD, [])) + 1, len(self.rows.get(METHOD, [])) + 1
        return self._add(TYPEDEF, struct.pack("<IHHHHH", 1, self.strings.add(name), self.strings.add(namespace), base, fields, methods))

    def field(self, name: str, kind: bytes, flags: int = 0x0006) -> int:
        return self._add(FIELD, struct.pack("<HHH", flags, self.strings.add(name), self.blobs.add(b"\x06" + kind)))

    def method(self, name: str, signature: bytes, il: bytes, *, locals_: tuple[bytes, ...] = (), flags: int = 0x0006) -> int:
        token = self._add(METHOD, struct.pack("<IHHHHH", 0, 0, flags, self.strings.add(name), self.blobs.add(signature), 1))
        if locals_ or len(il) >= 64:
            local_token = 0
            if locals_:
                local_token = self._add(SIGNATURE, struct.pack("<H", self.blobs.add(b"\x07" + _compressed(len(locals_)) + b"".join(locals_))))
            self.bodies[token & 0xFFFFFF] = struct.pack("<HHII", 0x3013, 8, len(il), local_token) + il
        else:
            self.bodies[token & 0xFFFFFF] = bytes([(len(il) << 2) | 2]) + il
        return token

    def member_ref(self, parent: int, name: str, signature: bytes) -> int:
        return self._add(MEMBERREF, struct.pack("<HHH", _coded(parent, _MEMBER_REF_PARENT, 3), self.strings.add(name), self.blobs.add(signature)))

    def field_ref(self, parent: int, name: str, kind: bytes) -> int:
        return self.member_ref(parent, name, b"\x06" + kind)

    def type_spec(self, signature: bytes) -> int:
        return self._add(TYPESPEC, struct.pack("<H", self.blobs.add(signature)))

    def attribute(self, parent: int, constructor: int, blob: bytes) -> None:
        self._add(ATTRIBUTE, struct.pack(
            "<HHH", _coded(parent, _HAS_CUSTOM_ATTRIBUTE, 5), _coded(constructor, _CUSTOM_ATTRIBUTE_TYPE, 3), self.blobs.add(blob)
        ))

    def interface(self, implementer: int, interface: int) -> None:
        self._add(INTERFACE, struct.pack("<HH", implementer & 0xFFFFFF, _coded(interface, _TYPE_DEF_OR_REF, 2)))

    def nested(self, inner: int, enclosing: int) -> None:
        self._add(NESTED, struct.pack("<HH", inner & 0xFFFFFF, enclosing & 0xFFFFFF))

    def _metadata(self, addresses: dict[int, int]) -> bytes:
        rows = {table: list(found) for table, found in self.rows.items()}
        for row, address in addresses.items():
            rows[METHOD][row - 1] = struct.pack("<I", address) + rows[METHOD][row - 1][4:]
        stream = bytearray(struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, sum(1 << table for table in rows), 0))
        for table in sorted(rows):
            stream += struct.pack("<I", len(rows[table]))
        for table in sorted(rows):
            stream += b"".join(rows[table])
        return _metadata_root((("#~", bytes(stream)), ("#Strings", bytes(self.strings.data)), ("#Blob", bytes(self.blobs.data)), ("#GUID", b"\0" * 16)))

    def build(self) -> bytes:
        start = _align(_METADATA_OFFSET + len(self._metadata({})), 8)
        code = bytearray()
        addresses = {}
        for row, body in self.bodies.items():
            code += b"\0" * (_align(len(code), 4) - len(code))
            addresses[row] = _SECTION_RVA + start + len(code)
            code += body
        return _pe_image(self._metadata(addresses), bytes(code))


def token(value: int) -> bytes:
    return struct.pack("<I", value)


def number(value: int) -> bytes:
    """``ldc.i4``."""

    return b"\x20" + struct.pack("<i", value)


LDARG_0, LDARG_1, LDARG_2, LDARG_3, LDLOC_0, STLOC_0, LDNULL, DUP, POP, RET, ADD = (
    b"\x02", b"\x03", b"\x04", b"\x05", b"\x06", b"\x0a", b"\x14", b"\x25", b"\x26", b"\x2a", b"\x58",
)
CALL, CALLVIRT, NEWOBJ, LDFLD, STFLD, NEWARR, STELEM_REF, BR, BLT_UN = (
    b"\x28", b"\x6f", b"\x73", b"\x7b", b"\x7d", b"\x8d", b"\xa2", b"\x38", b"\x44",
)


def compiled_module(
    fields: list[tuple],
    *,
    populate: bool | None = True,
    assign: bool = True,
    owner: bool = True,
    volatile: bool = False,
    keep_alive: bool = False,
    subscribe: bool = False,
    constructor: bool = True,
    decoy: str = "",
    indices: list[int] | None = None,
    hand_over: str = "",
    loop: bool = False,
    name: str = "Synthetic",
) -> bytes:
    """Stored-data ``fields`` are ``(kind, ...)`` tuples; ``populate`` None sizes from current values, False never sizes."""

    image = Assembly(name)
    runtime = image.assembly_ref("SplusObjects")
    system = image.assembly_ref("mscorlib")
    other = image.assembly_ref("Elsewhere")
    space = "Crestron.Logos.SplusObjects"
    splus_object = image.type_ref(runtime, space, "SplusObject")
    structure_base = image.type_ref(runtime, space, "SplusStructureBase")
    attribute = image.type_ref(runtime, space, "SplusStructAttribute")
    string = image.type_ref(runtime, space, "CrestronString")
    encoding = image.type_ref(runtime, space, "CrestronStringEncoding")
    object_interface = image.type_ref(runtime, space, "ISplusObject")
    handler = image.type_ref(runtime, space, "UpdateNVRAMHandler")
    keep_alive_handler = image.type_ref(runtime, space, "LoadModuleKeepAliveHandler")
    system_object = image.type_ref(system, "System", "Object")
    integer_types = {UINT16: image.type_ref(system, "System", "UInt16"), UINT32: image.type_ref(system, "System", "UInt32")}
    outside = image.type_ref(other, "Elsewhere", "Helper")

    object_constructor = image.member_ref(splus_object, ".ctor", method_signature(VOID, STRING, STRING, value_type(encoding)))
    base_constructor = image.member_ref(structure_base, ".ctor", method_signature(VOID, class_type(splus_object)))
    volatile_constructor = image.member_ref(structure_base, ".ctor", method_signature(VOID, class_type(splus_object), BOOLEAN))
    populate_method = image.member_ref(structure_base, "PopulateCustomAttributeList", method_signature(UINT32, BOOLEAN))
    attribute_constructor = image.member_ref(attribute, ".ctor", method_signature(VOID, INT32, BOOLEAN, BOOLEAN))
    string_constructor = image.member_ref(string, ".ctor", method_signature(VOID, value_type(encoding), INT32, class_type(splus_object)))
    storage_field = image.field_ref(splus_object, "NVRAM", class_type(structure_base))
    owner_field = image.field_ref(structure_base, "Owner", class_type(splus_object))
    keep_alive_field = image.field_ref(splus_object, "ModuleKeepAlive", class_type(keep_alive_handler))
    inherited_field = image.field_ref(splus_object, "InheritedStringEncoding", value_type(encoding))
    subscription = image.member_ref(splus_object, "add_OnNVRAMChange", method_signature(VOID, class_type(handler)))
    outside_method = image.member_ref(outside, "Take", method_signature(VOID, class_type(system_object), instance=False))
    object_base = image.member_ref(system_object, ".ctor", method_signature(VOID))

    if decoy:
        ahead = image.type_def("Ahead", system_object)
        image.method(".ctor", method_signature(VOID), LDARG_0 + CALL + token(object_base) + RET)
        if decoy == "object":
            image.interface(ahead, object_interface)

    module = image.type_def("ModuleClass", splus_object, "Synthetic")
    # The stored-data class and the structures are written after the module class; their rows are numbered ahead.
    pending: list[tuple[str, list[tuple]]] = [("Stored", fields)]
    counter = [0]

    def register(members: list[tuple]) -> str:
        counter[0] += 1
        name = f"Structure{counter[0]}"
        pending.append((name, members))
        return name

    def walk(members: list[tuple]) -> list[tuple]:
        named = []
        for member in members:
            if member[0] == "structure":
                named.append(("structure", register(walk(member[1]))))
            elif member[0] == "structures":
                named.append(("structures", member[1], register(walk(member[2]))))
            else:
                named.append(member)
        return named

    pending[0] = ("Stored", walk(fields))
    # TypeDef rows follow the module class in registration order.
    first = (module & 0xFFFFFF) + 1
    type_tokens = {name: (TYPEDEF << 24) | (first + position) for position, (name, _) in enumerate(pending)}
    stored_type = type_tokens["Stored"]
    # Field and method rows are assigned as the types are written; the module's come first.
    module_fields = 1
    field_rows: dict[tuple[str, int], int] = {}
    cursor = len(image.rows.get(FIELD, [])) + module_fields + 1
    for name, members in pending:
        for position in range(len(members)):
            field_rows[(name, position)] = (FIELD << 24) | cursor
            cursor += 1
    module_methods = 2 if constructor else 1
    constructors = {
        name: (METHOD << 24) | (len(image.rows.get(METHOD, [])) + module_methods + position + 1)
        for position, (name, _) in enumerate(pending)
    }
    matrix_constructors: dict[tuple[bytes, int], int] = {}

    def matrix(element: bytes, rank: int) -> int:
        if (element, rank) not in matrix_constructors:
            spec = image.type_spec(array(element, rank))
            matrix_constructors[(element, rank)] = image.member_ref(spec, ".ctor", method_signature(VOID, *([INT32] * rank)))
        return matrix_constructors[(element, rank)]

    def kind_of(member: tuple) -> bytes:
        if member[0] == "integer":
            return member[1]
        if member[0] == "integers":
            return vector(member[1])
        if member[0] == "matrix":
            return array(member[1], 2)
        if member[0] == "cube":
            return array(member[1], 3)
        if member[0] == "string":
            return class_type(string)
        if member[0] == "strings":
            return vector(class_type(string))
        if member[0] == "structure":
            return class_type(type_tokens[member[1]])
        return vector(class_type(type_tokens[member[2]]))

    def new_string(member_encoding: int | None, capacity: int, module_value: bytes) -> bytes:
        stated = number(member_encoding) if member_encoding is not None else module_value + LDFLD + token(inherited_field)
        return stated + number(capacity) + module_value + NEWOBJ + token(string_constructor)

    def fill(name: str, members: list[tuple], target: bytes, module_value: bytes) -> bytes:
        """IL that builds each member of ``target``, an expression leaving the structure on the stack."""

        il = b""
        for position, member in enumerate(members):
            store = STFLD + token(field_rows[(name, position)])
            load = LDFLD + token(field_rows[(name, position)])
            if member[0] == "integers":
                il += target + number(member[2]) + NEWARR + token(integer_types[member[1]]) + store
            elif member[0] == "matrix":
                il += target + number(member[2]) + number(member[3]) + NEWOBJ + token(matrix(member[1], 2)) + store
            elif member[0] == "cube":
                il += target + number(1) + number(1) + number(1) + NEWOBJ + token(matrix(member[1], 3)) + store
            elif member[0] == "string":
                il += target + new_string(member[1], member[2], module_value) + store
            elif member[0] == "strings":
                il += target + number(member[1]) + NEWARR + token(string) + store
                element = new_string(member[2], member[3], module_value)
                if loop:
                    body = target + load + LDLOC_0 + element + STELEM_REF + LDLOC_0 + number(1) + ADD + STLOC_0
                    test = LDLOC_0 + number(member[1])
                    il += number(0) + STLOC_0 + BR + struct.pack("<i", len(body)) + body + test
                    il += BLT_UN + struct.pack("<i", -(len(body) + len(test) + 5))
                else:
                    for index in range(member[1]):
                        il += target + load + number(index) + element + STELEM_REF
            elif member[0] == "structure":
                il += target + module_value + NEWOBJ + token(constructors[member[1]]) + store
            elif member[0] == "structures":
                il += target + number(member[1]) + NEWARR + token(type_tokens[member[2]]) + store
                for index in range(member[1]):
                    il += target + load + number(index) + module_value + NEWOBJ + token(constructors[member[2]]) + STELEM_REF
        return il

    image.field("_Stored", class_type(stored_type), flags=0x0001)
    stored = LDARG_0 + LDFLD + token((FIELD << 24) | len(image.rows[FIELD]))
    if constructor:
        image.method(".ctor", method_signature(VOID, STRING, STRING, value_type(encoding)),
                     LDARG_0 + LDARG_1 + LDARG_2 + LDARG_3 + CALL + token(object_constructor) + RET)
    il = LDARG_0 + (LDARG_0 if owner else LDNULL) + NEWOBJ + token(constructors["Stored"]) + STFLD + token((FIELD << 24) | len(image.rows[FIELD]))
    il += fill("Stored", pending[0][1], stored, LDARG_0)
    if keep_alive:
        il += LDARG_0 + LDNULL + STFLD + token(keep_alive_field)
    if subscribe:
        il += LDARG_0 + LDNULL + CALLVIRT + token(subscription)
    if hand_over:
        il += (stored if hand_over == "data" else LDARG_0) + CALL + token(outside_method)
    if populate is not False:
        il += stored + number(1 if populate else 0) + CALLVIRT + token(populate_method) + POP
    if assign:
        il += LDARG_0 + stored + STFLD + token(storage_field)
    image.method("LogosSplusInitialize", method_signature(VOID), il + RET, locals_=(INT32,) if loop else (), flags=0x00C6)

    for name, members in pending:
        made = image.type_def(name, structure_base, "Synthetic")
        assert made == type_tokens[name]
        for position, member in enumerate(members):
            field_token = image.field(f"Member{position}", kind_of(member))
            assert field_token == field_rows[(name, position)]
            index = indices[position] if indices is not None and name == "Stored" else position
            structured = member[0] in ("structure", "structures")
            image.attribute(field_token, attribute_constructor, b"\x01\x00" + struct.pack("<i", index) + bytes([structured, True]) + b"\x00\x00")
        base = LDARG_0 + LDARG_1 + (number(1) + CALL + token(volatile_constructor) if volatile and name == "Stored" else CALL + token(base_constructor))
        inner = fill(name, members, LDARG_0, LDARG_0 + LDFLD + token(owner_field)) if name != "Stored" else b""
        made_constructor = image.method(".ctor", method_signature(VOID, class_type(splus_object)), base + inner + RET)
        assert made_constructor == constructors[name]
    return image.build()


def runtime_assembly() -> bytes:
    """A stand-in for the runtime assembly a module is compiled against: its name and its framework reference."""

    image = Assembly("SplusObjects")
    image.assembly_ref("mscorlib")
    return image.build()
