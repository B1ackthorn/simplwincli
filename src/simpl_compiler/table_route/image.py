"""Assemble the image in symbol-path order and allocate signal numbers on first use."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from functools import cache

from . import classes, devices
from . import devices as devices_module
from . import ir_drivers
from . import vocabulary as vocab
from .emit import TAG_SLAVE_OPERATION, TAG_STORAGE, PinDefinition, PinLayout, Pins, Record, SplusOffset, StorageOffset, Tables, TextError, Unresolved, classless, decode_text, emit, parameter_method_key, selected_method
from .flatten import CLASS_KEY, MODULE_CALL_CLASS, SELF_DESCRIBING_CLASS, Call, CONST_HIGH, CONST_LOW, Flattened, Instance, SignalPins, _is_placeholder
from .library import SymbolLibrary

HEADER_KIND = 31
SPECIAL_RECORD_CLASSES = {"15", SELF_DESCRIBING_CLASS, MODULE_CALL_CLASS}
FIRST_SIGNAL = 0x20
TAG_PARAMETER_COUNT = 15
TAG_TEXT = 3
HEADER_NAME = "LeadingREM"
TAG_NAME = 4
OMITTED_KIND = 0
TAG_DWORD_VALUE = 2
EXTENDED_IR_UNPROVEN = "IR-BINDING-PROFILE-UNSUPPORTED"
DRIVER_PIN_PROBLEM = "driver-function-pin-unnamed"
NOT_CONVERTIBLE_KEY = "Convertable"


class ImageBuildError(ValueError):
    pass


@dataclass
class Item:
    instance: Instance
    record: Record
    deferred: bool = False


@dataclass
class BuiltImage:
    items: list[Item]
    numbers: dict[tuple, int]
    data: bytes
    # Serialized record bytes in stream order, after the header; empty where a record could not be built.
    records: list[bytes] = field(default_factory=list)
    unbuilt: list[str] = field(default_factory=list)
    storage_used: int = 0
    splus_storage: int = 0
    infrared: ir_drivers.InfraredData = field(default_factory=ir_drivers.InfraredData)
    pin_entries: dict[tuple[int, ...], list[tuple]] = field(default_factory=dict)
    # Each item's input and output signal numbers, in record order.
    numbered: list[tuple[list[int], list[int]]] = field(default_factory=list)


def header_record(text: str = "") -> bytes:
    fields = [
        (TAG_NAME, HEADER_NAME.encode("utf-16le")),
        (TAG_PARAMETER_COUNT, (1).to_bytes(4, "little")),
        (TAG_TEXT, text.encode("utf-16le")),
    ]
    return serialize(HEADER_KIND, fields, (), ())


def serialize(kind: int, fields, outputs, inputs) -> bytes:
    for item in fields:
        if isinstance(item, Unresolved):
            raise ImageBuildError(item.reason)
        if isinstance(item, StorageOffset):
            raise ImageBuildError("storage offset not allocated")
    packed = b"".join(struct.pack("<HH", 2 + len(payload), tag) + payload for tag, payload in fields)
    out_words = struct.pack(f"<{len(outputs)}I", *outputs)
    in_words = struct.pack(f"<{len(inputs)}I", *inputs)
    fields_end = 16 + len(packed)
    inputs_at = fields_end + len(out_words)
    size = inputs_at + len(in_words)
    return struct.pack("<IiII", size, kind, inputs_at, fields_end) + packed + out_words + in_words


def _emit_items(instances, library: SymbolLibrary, tables: Tables) -> list[Item]:
    tables = replace(tables, pin_definition=cache(PinDefinition), pin_layout=cache(PinLayout))
    return [Item(instance, emit(instance, library, tables)) for instance in instances]


def compiled_items(flat: Flattened, library: SymbolLibrary, tables: Tables) -> list[Item]:
    """Records in stream order, with the symbols the compiler leaves out removed."""

    items = _emit_items(flat.instances, library, tables)
    items = [item for item in items if not _omitted(item)]
    _name_shared_symbols(items)
    assign_storage([item.record for item in items])
    return items


STORAGE_OWN = classes.STORAGE_OWN
STORAGE_GROUPS = frozenset({2, 3})


def _place_device_storage(items: list[Item]) -> None:
    """Device records precede the logic: one that stores nothing, with nothing stored before it, reads its own block at
    the start; any other stays unplaced."""

    for item in items:
        record = item.record
        if item.instance.device.late:
            continue
        if record.storage_size is not None:
            return
        record.fields = [(TAG_STORAGE, (0).to_bytes(4, "little")) if isinstance(entry, StorageOffset) and entry.reference == STORAGE_OWN
                         else entry for entry in record.fields]


def assign_storage(records: list[Record]) -> int:
    """Compiled modules allocate separately in compile order, each starting at the running total."""

    cursor = 0
    group_starts: dict[int, int] = {}
    compiled = 0
    for record in records:
        start = cursor
        for position, entry in enumerate(record.fields):
            if isinstance(entry, SplusOffset):
                record.fields[position] = (TAG_STORAGE, compiled.to_bytes(4, "little"))
                continue
            if not isinstance(entry, StorageOffset):
                continue
            if entry.reference == STORAGE_OWN:
                offset = start
            elif entry.reference in STORAGE_GROUPS:
                offset = group_starts.get(entry.reference, 0)
            else:
                record.fields[position] = Unresolved(f"unbound-parameter-token: storage reference {entry.reference}")
                continue
            record.fields[position] = (TAG_STORAGE, offset.to_bytes(4, "little"))
        if record.storage_size is not None:
            group_starts[record.storage_group] = start
            cursor += record.storage_size
        compiled += record.splus_size or 0
    return cursor


def _omitted(item: Item) -> bool:
    """Drop type-only symbols and ordinary records whose builders produced no payload before the name."""

    definition = item.instance.definition
    flag = definition.get(NOT_CONVERTIBLE_KEY) if definition is not None else None
    record = item.record
    if record.kind == OMITTED_KIND and (flag or "").lower() == "false":
        return True
    if record.kind == OMITTED_KIND and definition is not None and classless(definition):
        return False
    return (definition is not None and definition.get(CLASS_KEY) not in SPECIAL_RECORD_CLASSES
            and record.kind is not None and not record.problems and not record.inputs and not record.outputs
            and len(record.fields) == 1 and record.fields[0][0] == TAG_NAME)


def _depth(path: str) -> int:
    return path.count(".") + path.count(":")


def _name_shared_symbols(items: list[Item]) -> None:
    """A multiply listed symbol uses its shallowest path, breaking ties by first occurrence."""

    groups: dict[tuple[int, int], list[Item]] = {}
    for item in items:
        handle = item.instance.block.number("H", -1)
        groups.setdefault((id(item.instance.scope), handle), []).append(item)
    for group in groups.values():
        if len(group) < 2:
            continue
        name = min(enumerate(group), key=lambda pair: (_depth(pair[1].record.path), pair[0]))[1].record.path
        for item in group:
            item.record.path = name
            item.record.fields[0] = (item.record.fields[0][0], name.encode("utf-16le"))


def _scope_of(signal: tuple):
    """The scope a signal is numbered with, or ``None`` for an extra carried by one symbol."""

    if signal[0] == "top":
        return ""
    if signal[0] == "local" or (signal[0] in ("unnamed", "anonymous") and len(signal) == 3):
        return signal[1]
    return None


def number_signals(
    visits: list,
    fixed: dict[tuple, int] | None = None,
    reserved: frozenset[int] | set[int] = frozenset(),
    positions: dict[tuple, int] | None = None,
) -> dict[tuple, int]:
    """Allocate program signals first and each module's own signals when its scope opens."""

    numbers: dict[tuple, int] = {CONST_LOW: 0, CONST_HIGH: 1}
    taken = set(reserved)
    if fixed:
        taken.update(fixed.values())
    if fixed:
        numbers.update(fixed)
    by_scope: dict = {}
    # Per visit, the signals numbered with no scope, in the order the visit meets them.
    extras: list[list[tuple]] = []
    position = 0
    for _, scope, signals in visits:
        bucket = by_scope.setdefault(scope, {})
        own = []
        for signal, rank, driven in signals:
            position += 1
            if _scope_of(signal) is None:
                own.append(signal)
                continue
            seen = bucket.get(signal)
            if seen is None:
                bucket[signal] = [rank, position, position if driven else None]
            elif driven and seen[2] is None:
                seen[2] = position
        extras.append(own)
    positions = positions or {}
    for signal in positions:
        # An unwired argument is numbered with its module whether or not anything inside uses it.
        by_scope.setdefault(signal[1], {}).setdefault(signal, [3, _NEVER, None])
    cursor = [FIRST_SIGNAL]

    def assign(signals) -> None:
        for signal in signals:
            if signal in numbers:
                continue
            while cursor[0] in taken:
                cursor[0] += 1
            numbers[signal] = cursor[0]
            cursor[0] += 1

    def in_order(bucket: dict):
        # Nameless signals first, by type and then first driver met (read-only ones after); named ones follow by first use.
        nameless = [s for s in bucket if s[0] in ("unnamed", "anonymous")]
        nameless.sort(
            key=lambda s: (0, positions[s]) if s in positions else (1, bucket[s][0], bucket[s][2] or _NEVER, bucket[s][1])
        )
        named = [s for s in bucket if s[0] not in ("unnamed", "anonymous")]
        named.sort(key=lambda s: bucket[s][1])
        return nameless + named

    assign(in_order(by_scope.get("", {})))
    for (entered, _, _), own in zip(visits, extras):
        if entered is not None:
            assign(in_order(by_scope.get(entered, {})))
        else:
            assign(own)
    return numbers


LIST_TWO_KEYS = {"I": "SmplCInputList2Cue1", "O": "SmplCOutputList2Cue1"}
LIST_TWO_TYPE_KEYS = {"I": "InputList2SigType", "O": "OutputList2SigType"}
TYPE_LIST_TWO = 1


def first_lists(item: "Item") -> dict[str, int] | None:
    """Pins in the first list of each side of a compiled module, as its record states them."""

    if not item.instance.compiled:
        return None
    sizes = {tag: int.from_bytes(entry[1], "little") for entry in item.record.fields if isinstance(entry, tuple) and isinstance(entry[1], bytes) for tag in [entry[0]]}
    return {"I": sizes.get(classes.TAG_LIST_SIZES, 0), "O": sizes.get(classes.TAG_LIST_SIZES + 1, 0)}


def _pin_rank(owner, prefix: str, index: int, lists: dict[str, int] | None) -> int:
    if lists is not None and index > lists[prefix]:
        declared = _declared_rank(owner, LIST_TWO_TYPE_KEYS[prefix], index - lists[prefix])
        if declared is not None:
            return declared
        if owner.definition.get(LIST_TWO_KEYS[prefix]) is not None:
            return TYPE_LIST_TWO
    return _type_rank(owner, prefix, index)


def pin_entry_key(owner, lists):
    return (id(owner), lists["I"], lists["O"]) if lists is not None else (id(owner),)


def pin_entries(owner, lists: dict[str, int] | None = None, ranks: dict | None = None) -> list[tuple]:
    """Visit inputs before outputs, using the header's list split for compiled module pins.

    ``ranks`` holds pin ranks already worked out, by definition and list split, for the build that passes it.
    """

    block = owner.block
    definition = getattr(owner, "definition", None)
    split = (id(definition), lists["I"], lists["O"]) if lists is not None else (id(definition),)
    held = ranks.get(split) if ranks is not None else None
    if held is None:
        held = (definition, {"I": {}, "O": {}})
        if ranks is not None:
            ranks[split] = held
    found = []
    for prefix in ("I", "O"):
        _, present = block.pin_numbers(prefix)
        known = held[1][prefix]
        driven = prefix == "O"
        for index in present:
            signal = owner.pin(prefix, index)
            if signal is not None and not _is_placeholder(signal):
                rank = known.get(index)
                if rank is None:
                    rank = known[index] = _pin_rank(owner, prefix, index, lists)
                found.append((signal, rank, driven, prefix, index))
    return found


LIST_TYPE_KEYS = {"I": ("InputList2SigType", "InputList3SigType"), "O": ("OutputList2SigType", "OutputList3SigType")}


def pin_type(owner, prefix: str, index: int, rank: int) -> int:
    """The type a pin gives its signal: a pin in a symbol's second or third list has the type that list declares."""

    definition = getattr(owner, "definition", None)
    if definition is None:
        return rank
    first = owner.block.number(f"n1{prefix}")
    second = owner.block.number(f"n2{prefix}")
    for stem, start in zip(LIST_TYPE_KEYS[prefix], (first, first + second)):
        if index > start and first and _declared_rank(owner, stem, 1) is not None:
            later = start + second if stem == LIST_TYPE_KEYS[prefix][0] else None
            if later is None or index <= later:
                return _declared_rank(owner, stem, index - start)
    return rank


def pin_takes_any_type(owner, prefix: str, index: int) -> bool:
    """Whether a pin's declared type lists several types, so the signal it meets elsewhere decides."""

    stem = "InputSigType" if prefix == "I" else "OutputSigType"
    declared = _pin_declaration(owner, stem, index)
    return declared is not None and "|" in declared


_NEVER = 1 << 60
_TYPE_RANK = {"digital": 0, "analog": 1, "serial": 2}


def _type_rank(owner, prefix: str, index: int) -> int:
    """Declared type of a pin, the last declared type covering the pins after it; digital when none."""

    declared = _declared_rank(owner, "InputSigType" if prefix == "I" else "OutputSigType", index)
    return 0 if declared is None else declared


def _declared_rank(owner, stem: str, index: int) -> int | None:
    declared = _pin_declaration(owner, stem, index)
    return None if declared is None else _TYPE_RANK.get(declared.split("|")[0].strip().lower(), 0)


def _pin_declaration(owner, stem, index):
    definition = getattr(owner, "definition", None)
    if definition is None:
        return None
    if preceding := getattr(definition, "preceding", None):
        return preceding(stem, index)
    for probe in range(index, 0, -1):
        if (declared := definition.get(f"{stem}{probe}")) is not None:
            return declared
    return None


def build_image(
    flat: Flattened,
    library: SymbolLibrary,
    tables: Tables,
    header_text: str = "",
    fixed: dict[tuple, int] | None = None,
    reserved: frozenset[int] | set[int] = frozenset(),
    devices: list[Instance] | None = None,
    drivers: dict[int, tuple[str, ir_drivers.Driver]] | None = None,
) -> BuiltImage:
    """Device records precede logic and therefore claim signal numbers first."""

    items = compiled_items(flat, library, tables)
    # A moved device is numbered after the logic it is compiled behind.
    devices_module.number_late(list(devices or ()), len(items))
    device_items = _emit_items(devices or (), library, tables)
    _place_device_storage(device_items)
    infrared = ir_drivers.InfraredData()
    for item in device_items:
        found = (drivers or {}).get(id(item.instance))
        if found is not None:
            add_driver_functions(item, found[1], infrared)
        elif devices_module.sends_strings(item.instance.definition):
            add_string_functions(item, infrared)
    early = [item for item in device_items if not item.instance.device.late]
    late = [item for item in device_items if item.instance.device.late]
    kept = {id(item.instance): item for item in items}
    visits = []
    entries_seen: dict[tuple[int, ...], list[tuple]] = {}
    ranks: dict = {}

    def signals_of(entry, lists=None) -> list[tuple]:
        key = pin_entry_key(entry, lists)
        found = entries_seen.get(key)
        if found is None:
            found = entries_seen[key] = pin_entries(entry, lists, ranks)
        return [(signal, rank, driven) for signal, rank, driven, _, _ in found]

    anchored: dict[int, list] = {}
    for item in late:
        if item.instance.device.anchor is not None:
            position, moved = item.instance.device.anchor
            anchored.setdefault(position, []).extend(moved)

    def met_where_moved_from(position: int) -> None:
        visits.extend((None, moved.scope.instance, signals_of(moved)) for moved in anchored.pop(position, ()))

    for position, item in enumerate(early):
        met_where_moved_from(position)
        visits.append((None, item.instance.scope.instance, signals_of(item.instance) + _own_signals(item)))
        # The named signals of a moved device are met where the device sits in the tree.
        visits.extend((None, moved.scope.instance, signals_of(moved)) for moved in item.instance.device.relocated)
    for position in sorted(anchored):
        met_where_moved_from(position)
    for entry in flat.sequence:
        item = kept.get(id(entry))
        if item is not None:
            visits.append((None, entry.scope.instance, signals_of(entry, first_lists(item)) + [(s, 3, False) for s in item.record.outputs + item.record.inputs]))
        elif isinstance(entry, SignalPins):
            visits.append((entry.path if isinstance(entry, Call) else None, entry.scope.instance, signals_of(entry)))
    # A moved device's own signals are numbered where its record falls, after the logic.
    visits.extend((None, item.instance.scope.instance, signals_of(item.instance) + _own_signals(item)) for item in late)
    items = early + items + late
    for item in device_items:
        helper = item.record.serial_io
        if helper is not None:
            items.append(Item(helper, emit(helper, library, tables), deferred=True))
    positions = {signal: place for scope in flat.scopes for signal, place in scope.argument_position.items()}
    numbers = number_signals(visits, fixed, reserved, positions)
    records = []
    unbuilt = []
    numbered = []
    for item in items:
        outputs = [numbers[s] for s in item.record.outputs]
        inputs = [numbers[s] for s in item.record.inputs]
        numbered.append((inputs, outputs))
        try:
            records.append(serialize(item.record.kind, item.record.fields, outputs, inputs))
        except ImageBuildError as error:
            records.append(b"")
            unbuilt.append(str(error))
    data = header_record(header_text) + b"".join(records)
    return BuiltImage(
        items,
        numbers,
        data,
        records,
        unbuilt,
        sum(item.record.storage_size or 0 for item in items),
        sum(item.record.splus_size or 0 for item in items),
        infrared,
        entries_seen,
        numbered,
    )


def _own_signals(item: Item) -> list[tuple]:
    return [(signal, 3, False) for signal in item.record.inputs + item.record.outputs]


FIXED_INPUTS_KEY = "NumFixedInputs"


def add_driver_functions(item: Item, driver: ir_drivers.Driver, infrared: ir_drivers.InfraredData) -> None:
    """Each IR function pin names its driver function in the parameter one position below it."""

    instance = item.instance
    pins = Pins(instance, "I")
    first = instance.definition.number(FIXED_INPUTS_KEY) + 1
    added = []
    for index in range(first, pins.total + 1):
        signal = instance.pin("I", index)
        if signal is None or _is_placeholder(signal):
            continue
        if item.record.kind == -319:
            item.record.fields.append(Unresolved(f"{EXTENDED_IR_UNPROVEN}: -319"))
            return
        name = instance.parameter(index - 1)
        if name is None:
            item.record.fields.append(Unresolved(f"{DRIVER_PIN_PROBLEM}: {index}"))
            return
        code = driver.code(name)
        if code is None:
            continue
        added.append((TAG_DWORD_VALUE, infrared.index(code).to_bytes(4, "little")))
    if not added:
        return
    _count_values(item.record.fields, len(added))
    item.record.fields.extend(added)


def _count_values(fields: list, more: int) -> None:
    for position, entry in enumerate(fields):
        if isinstance(entry, tuple) and entry[0] == TAG_PARAMETER_COUNT:
            fields[position] = (TAG_PARAMETER_COUNT, (int.from_bytes(entry[1], "little") + more).to_bytes(4, "little"))
            return
    fields.insert(1, (TAG_PARAMETER_COUNT, more.to_bytes(4, "little")))


STRING_PIN_PROBLEM = "string-function-pin-unwired"


def add_string_functions(item: Item, infrared: ir_drivers.InfraredData) -> None:
    """A one-way port lists each function pin's string, the parameter one below the pin, followed by the first."""

    instance = item.instance
    pins = Pins(instance, "I")
    first = instance.definition.number(FIXED_INPUTS_KEY) + 1
    try:
        delimiter = decode_text(instance.parameter(1) or "").encode("latin-1")
        added = []
        for index in range(first, pins.total + 1):
            signal = instance.pin("I", index)
            if signal is None or _is_placeholder(signal):
                item.record.fields.append(Unresolved(f"{STRING_PIN_PROBLEM}: {index}"))
                return
            code = decode_text(instance.parameter(index - 1) or "").encode("latin-1") + delimiter
            added.append((TAG_DWORD_VALUE, infrared.index(code).to_bytes(4, "little")))
    except (TextError, UnicodeEncodeError, ir_drivers.DriverError) as error:
        item.record.fields.append(Unresolved(f"{STRING_PIN_PROBLEM}: {error}"))
        return
    if not added:
        return
    fields = item.record.fields
    _count_values(fields, len(added))
    # The values precede the slave operation a record ends with.
    end = len(fields) - 1 if fields and isinstance(fields[-1], tuple) and fields[-1][0] == TAG_SLAVE_OPERATION else len(fields)
    fields[end:end] = added


def device_summary(instances: list[Instance], library: SymbolLibrary, tables: Tables) -> dict:
    """The boot table needs the highest registered address per node type."""

    highest: dict[int, int] = {}
    registering = 0
    slaves: dict[int, int] = {}
    for instance in instances:
        context = instance.device
        if instance.definition.number("SlaveType") > 0:
            slaves[context.index] = 0
        method = selected_method(instance, library, tables.parameters, parameter_method_key(instance, library))
        operations = tuple(
            vocab.DEVICE_OPERATIONS[item.head] for item in (method.statements if method else ()) if item.head in vocab.DEVICE_OPERATIONS
        )
        if devices.registers_node(instance, operations):
            node = devices.device_value("parent-type", instance, library, operations)
            if node is not None:
                highest[node] = max(highest.get(node, 0), instance.device.identity or 0)
        level = devices.registration_level(instance, library, operations)
        if context.through_network:
            # A replayed 16-bit endpoint registers through the network device whose address it carries.
            level = None
        if level == context.level:
            registering += 1
        elif (level is not None and context.level == level + 2 and slaves
              and context.above is not None and context.above.device.slave_type > 0):
            slaves[next(reversed(slaves))] += 1
    return {
        "highest_node_type": max(highest, default=0),
        "nodes": sorted(highest.items()),
        "registering": registering,
        "slaves": tuple(slaves.items()),
    }


def vendor_records_bytes(data: bytes) -> list[bytes]:
    """The vendor image's records, after the header, as the exact bytes of each."""

    out = []
    offset = 0
    while offset < len(data):
        (size,) = struct.unpack_from("<I", data, offset)
        out.append(data[offset : offset + size])
        offset += size
    return out[1:]
