"""Execute the symbol's declared table methods and leave unbound operations unresolved."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cached_property

from . import classes, devices, splus_slots
from . import vocabulary as vocab
from .blocks import Block
from .devices import is_serial_port
from .io_library import IoLibrary
from .flatten import CLASS_KEY, CONST_HIGH, CONST_LOW, CUE_KEYS, Instance, _is_placeholder, cue_labels, pin_bands
from .library import SymbolLibrary
from .methods import Method, MethodError, Statement, evaluate
from .vocabulary import field_digest

TAG_BYTE = 0
TAG_WORD = 1
TAG_DWORD = 2
TAG_TEXT = 3
TAG_NAME = 4
TAG_STORAGE = 5
TAG_PARTITION = 10
TAG_PARAMETER_COUNT = 15
TAG_SLAVE_OPERATION = 40
_WIDTH = {TAG_BYTE: 1, TAG_WORD: 2, TAG_DWORD: 4}


@dataclass
class Unresolved:
    reason: str


@dataclass
class StorageOffset:
    """A storage field whose offset the program-wide allocation fills in."""

    reference: int


@dataclass
class SplusOffset:
    """A compiled module's storage field: where its stored memory starts among the modules'."""


@dataclass
class Record:
    path: str
    kind: int | None
    fields: list
    outputs: list
    inputs: list
    problems: list[str] = field(default_factory=list)
    # Bytes of stored memory the symbol claims, once its method has sized them.
    storage_size: int | None = None
    # Bytes of compiled-module stored memory the instance claims.
    splus_size: int | None = None
    storage_group: int = 0
    serial_io: Instance | None = None


@dataclass
class Tables:
    inputs: dict[int, Method]
    outputs: dict[int, Method]
    parameters: dict[int, Method]
    # Device library; a program with device records needs it.
    io: IoLibrary | None = None
    pin_definition: Callable[[Block], PinDefinition] | None = field(default=None, repr=False, compare=False)
    pin_layout: Callable | None = field(default=None, repr=False, compare=False)


PHANTOM_OUTPUTS_KEY = "UsesPhantomOutputs"
# The device operation whose token spells the library key of a symbol's fixed-parameter count.
FIXED_PARAMETER_OPERATION = "fixed-parameter-count"
# The pins a two-way port's record is built from, in record order, by the names the library's compiler cues give.
SERIAL_PORT_PINS = {
    "I": ("TX$", "ENABLE", "BREAK", "RTS", "LNGBREAK", "DTR"),
    "O": ("RX$", "CTS", "RINGIN", "CARRIERDET", "DSR"),
}
SERIAL_PORT_CUES = {"I": ("SmplCInputCue", "NumFixedInputs"), "O": ("SmplCOutputCue", "NumFixedOutputs")}
# The port's leading inputs that count a wired signal once more, and the place among them that idles high.
SERIAL_PORT_DOUBLED = 2
SERIAL_PORT_ENABLE = 2
SERIAL_IO_CODE = 101

PROBLEM_UNKNOWN_SYMBOL = "symbol-not-in-library"
PROBLEM_NO_OPERATION = "no-operation-code"
PROBLEM_PIN_TOKEN = "unbound-pin-token"
PROBLEM_PIN_METHOD = "pin-method-failed"
PROBLEM_PARAMETER_METHOD = "parameter-method-failed"
PROBLEM_PARAMETER_TOKEN = "unbound-parameter-token"
PROBLEM_CLASS_RULE = "class-rule-unresolved"
PROBLEM_SERIAL_PORT = "serial-port-pins-unordered"
PROBLEM_SERIAL_HELPER = "serial-port-string-io-unqualified"
PROBLEM_STRING_ESCAPE = "string-escape-refused"
PROBLEM_PANEL_DEFINITION = "panel-definition-refused"
PROBLEM_MODULE_HEADER = "module-header-bounds-refused"
PROBLEM_MODULE_ENCODING = "module-encoding-unresolved"
PROBLEM_ARGUMENT_UNIT = "argument-unit-refused"


class PinCues:
    def __init__(self, definition: Block, stem: str):
        entries = cue_labels(definition, stem)
        self.numbers = [number for number, _ in entries]
        self.labels = [label.strip().upper() for _, label in entries]
        self.has_spacers = any(_is_spacer(label) for label in self.labels)
        self.has_phantoms = vocab.PHANTOM_CUE in self.labels
        self._spacers = [False]

    def at(self, offset: int) -> str:
        stop = bisect_right(self.numbers, offset)
        return self.labels[stop - 1] if stop else ""

    def spacers(self, size: int) -> list[bool]:
        """Whether the pin at each offset up to ``size`` carries a spacer, by offset."""
        for offset in range(len(self._spacers), size + 1):
            self._spacers.append(_is_spacer(self.at(offset)))
        return self._spacers

    def kept(self, start: int, size: int, connected=None) -> list[int]:
        pins = range(start + 1, start + size + 1)
        if self.has_spacers:
            spacer = self.spacers(size)
            return [pin for pin in pins if not spacer[pin - start] or (connected and connected(pin))]
        return list(pins)


class PinDefinition:
    def __init__(self, block: Block):
        self.block = block
        self._cues: dict[str, PinCues] = {}

    @cached_property
    def has_defaults(self):
        return any(key.startswith("DefVal") for key in self.block.keys())

    def cues(self, stem: str) -> PinCues:
        if stem not in self._cues:
            self._cues[stem] = PinCues(self.block, stem)
        return self._cues[stem]

    @cached_property
    def serial(self) -> bool:
        return is_serial_port(self.block)

    @cached_property
    def phantom_outputs(self) -> bool:
        return any(key.startswith(PHANTOM_OUTPUTS_KEY) for key in self.block.keys())

    @cached_property
    def fixed_parameters(self) -> int:
        for key, text in self.block.pairs:
            if text.isdigit() and vocab.DEVICE_OPERATIONS.get(field_digest(key)) == FIXED_PARAMETER_OPERATION:
                return int(text)
        return 0


class PinLayout:
    def __init__(self, definition: PinDefinition, labels: PinDefinition, prefix: str, bands: tuple[int, ...]):
        self.definition = definition
        self.labels = labels
        self.prefix = prefix
        self.bands = bands
        self.defaults = {}

    @cached_property
    def only_wired(self) -> bool:
        return (not self.definition.serial and not (self.prefix == "I" and self.definition.has_defaults)
                and not any(self.labels.cues(CUE_KEYS[self.prefix, band]).has_phantoms for band in (1, 2, 3)))

    @cached_property
    def kept(self):
        return self.select()

    @cached_property
    def skips_pins(self):
        return any(len(indices) < size for indices, size in zip(self.kept, self.bands))

    def select(self, connected=None):
        out = []
        start = 0
        block = self.definition.block
        for band, size in enumerate(self.bands, 1):
            cues = self.labels.cues(CUE_KEYS[self.prefix, band])
            indices = cues.kept(start, size, connected) if cues.has_spacers else range(start + 1, start + size + 1)
            if band == 1 and self.prefix == "I" and block.get("FixedInputPosition") is not None:
                fixed = block.number("NumFixedInputs")
                if 0 < fixed < size:
                    indices = [i for i in indices if i > fixed] + [i for i in indices if i <= fixed]
            out.append(indices)
            start += size
        return out

    def unwired(self, index):
        if index not in self.defaults:
            self.defaults[index] = self._default(index)
        return self.defaults[index]

    def _default(self, index):
        serial = self.definition.serial
        if index == 1 and serial:
            return None, False
        if index == SERIAL_PORT_ENABLE and self.prefix == "I" and serial:
            return CONST_HIGH, False
        first, second, _ = self.bands
        if index <= first:
            band, offset = 1, index
        elif index <= first + second:
            band, offset = 2, index - first
        else:
            band, offset = 3, index - first - second
        if self.labels.cues(CUE_KEYS[self.prefix, band]).at(offset) == vocab.PHANTOM_CUE:
            return None, not (self.prefix == "I" and band == 1)
        if self.prefix == "I":
            default = self.definition.block.get(f"DefVal{index}")
            if default is not None:
                return (CONST_HIGH if default == "1" else CONST_LOW), default == "0" and serial
        return CONST_LOW, True


class Pins:
    def __init__(self, instance: Instance, prefix: str, definitions=PinDefinition, layouts=PinLayout):
        block = instance.block
        self.instance = instance
        self.prefix = prefix
        first, second, self.total = pin_bands(block, prefix)
        self.bands = [first, second, self.total - first - second]
        if _is_stub(instance):
            # The record that stands in for a moved device has no pins.
            self.total, self.bands = 0, [0, 0, 0]
        self.definition = definitions(instance.definition)
        self._definitions = definitions
        self._layouts = layouts
        self._entries: dict[int, tuple[tuple, bool]] = {}

    @cached_property
    def _present(self) -> frozenset[int]:
        return frozenset(self.instance.block.pin_numbers(self.prefix)[1])

    @cached_property
    def _layout(self) -> PinLayout:
        return self._layouts(self.definition, self._definitions(self.instance.labels), self.prefix, tuple(self.bands))

    def wired(self, index: int) -> bool:
        return 1 <= index <= self.total and self.instance.pin(self.prefix, index) is not None

    def connected(self, index: int) -> bool:
        return self.instance.block.number(f"{self.prefix}{index}") > 0 and self.instance.wired(self.prefix, index)

    def entry(self, index: int) -> tuple[tuple, bool]:
        """Signal at a pin and whether the pin may be dropped from a list end."""

        if index < 1 or index > self.total:
            return CONST_LOW, True
        found = self._entries.get(index)
        if found is None:
            found = self._entries[index] = self._entry(index) if index in self._present else self._unwired(index)
        return found

    def entries(self, indices) -> list[tuple[tuple, bool]]:
        """``entry`` at each pin of ``indices``, in order."""

        known, present, total = self._entries, self._present, self.total
        unwired = None
        found = []
        for index in indices:
            entry = known.get(index)
            if entry is None:
                if index < 1 or index > total:
                    entry = CONST_LOW, True
                elif index in present:
                    entry = known[index] = self._entry(index)
                else:
                    if unwired is None:
                        unwired = self._layout.unwired
                    entry = unwired(index)
                    if entry[0] is None:
                        entry = ("anonymous", self.instance.key, self.prefix, index), entry[1]
                    known[index] = entry
            found.append(entry)
        return found

    def _unwired(self, index: int) -> tuple[tuple, bool]:
        # No key names the pin, so it has no signal of its own.
        entry = self._layout.unwired(index)
        if entry[0] is None:
            return ("anonymous", self.instance.key, self.prefix, index), entry[1]
        return entry

    def _entry(self, index: int) -> tuple[tuple, bool]:
        signal = self.instance.pin(self.prefix, index)
        serial = self.definition.serial
        # A two-way port reads a pin left on a reserved placeholder as unwired.
        if signal is not None and not (serial and _is_placeholder(signal)):
            if self.prefix == "O" and _is_placeholder(signal) and self.definition.phantom_outputs:
                # A symbol that declares phantom outputs gives an output left unused a signal of its own.
                return ("anonymous", self.instance.key, "O", index), False
            return signal, False
        entry = self._layout.unwired(index)
        if entry[0] is None:
            # The definition declares a phantom, but its signal belongs to this instance.
            return ("anonymous", self.instance.key, self.prefix, index), entry[1]
        return entry

    def kept(self) -> list[list[int]]:
        return [list(band) for band in self._layout.kept]

    def trimmed(self, fixed_outputs: int = 0, kept_inputs: int = 0) -> list[list[int]]:
        out = []
        layout = self._layout
        bands = layout.kept
        block = self.definition.block
        stock_lists = block.get("ProgramTree") == "Logic" if self.instance.device is None else not self.instance.device.stub
        if layout.skips_pins and stock_lists and not self.instance.compiled and self.instance.labels is block:
            bands = layout.select(self.connected)
        if fixed_outputs:
            fixed = [index for band in bands for index in band if index <= fixed_outputs]
            bands = [fixed, [index for index in bands[0] if index > fixed_outputs], *bands[1:]]
        highest, _ = self.instance.block.pin_numbers(self.prefix)
        for indices in bands:
            end = len(indices)
            if layout.only_wired:
                if not highest:
                    end = 0
                elif isinstance(indices, range):
                    end = bisect_right(indices, highest)
            floor = kept_inputs if not out else 0
            if len(indices) < floor:
                indices = range(1, floor + 1)
            if end > floor:
                droppable = [entry[1] for entry in self.entries(indices[floor:end])]
                while end > floor and droppable[end - floor - 1]:
                    end -= 1
            out.append(list(indices[:max(end, floor)]))
        if fixed_outputs:
            return [out[0] + out[1], *out[2:]]
        return out


def serial_port_ordered(definition: Block) -> bool:
    """Positional ordering is valid only when the compiler cue names agree with the port's pin order."""

    for prefix, names in SERIAL_PORT_PINS.items():
        stem, count_key = SERIAL_PORT_CUES[prefix]
        fixed = definition.number(count_key)
        if not SERIAL_PORT_DOUBLED - (prefix == "O") <= fixed <= len(names):
            return False
        if any(not (definition.get(f"{stem}{place}") or "").upper().startswith(name) for place, name in enumerate(names[:fixed], 1)):
            return False
    return True


def _is_spacer(text: str) -> bool:
    return text == vocab.SPACER_CUE or text.startswith(vocab.GROUP_MARKERS)


def _is_stub(instance: Instance) -> bool:
    return instance.device is not None and instance.device.stub


# What a stub is compiled with where the library states it: an operation code and a parameter method of its own.
STUB_KIND_KEY = "StubCompilerCode"
STUB_PARAMETER_METHOD_KEY = "StubCompilerParamCode"
PARAMETER_METHOD_KEY = "CompilerParamCode"


def _stub_value(instance: Instance, library: SymbolLibrary, key: str) -> str | None:
    """What the library states for a stub under ``key``; a zero is no statement."""

    if not _is_stub(instance):
        return None
    value = library.generation_value(instance.definition, key)
    return value if value is not None and value.lstrip("-").isdigit() and int(value) != 0 else None


def parameter_method_key(instance: Instance, library: SymbolLibrary) -> str:
    return STUB_PARAMETER_METHOD_KEY if _stub_value(instance, library, STUB_PARAMETER_METHOD_KEY) is not None else PARAMETER_METHOD_KEY


class Shape:
    def __init__(self, instance: Instance, library: SymbolLibrary, definitions=PinDefinition, layouts=PinLayout):
        definition = instance.definition
        self.instance = instance
        self.inputs = Pins(instance, "I", definitions, layouts)
        self.outputs = Pins(instance, "O", definitions, layouts)
        self.parameter_count = instance.block.number("mP")
        stub = _is_stub(instance)
        self.fixed_inputs = 0 if stub else definition.number("NumFixedInputs")
        self.fixed_outputs = 0 if stub else definition.number("NumFixedOutputs")
        self.fixed_parameters = self.inputs.definition.fixed_parameters
        self.library = library
        self.operations: tuple = ()
        self.listed: dict[str, list[int]] = {"I": [0, 0, 0], "O": [0, 0, 0]}

    def first_partition(self, prefix: str) -> int:
        pins, fixed = (self.inputs, self.fixed_inputs) if prefix == "I" else (self.outputs, self.fixed_outputs)
        if self.instance.device is not None:
            listed = self.listed[prefix][0]
            # A device whose listed pins are all fixed has an empty first list.
            return 0 if listed <= fixed else listed
        if not fixed:
            return self.listed[prefix][0]
        first = pins.trimmed(fixed if prefix == "O" else 0)[0]
        return sum(index > fixed for index in first)

    def count(self, selector: int) -> int:
        ins, outs = self.inputs, self.outputs
        if selector == 1:
            return self.fixed_inputs
        if selector == 2:
            return max(ins.bands[0] - self.fixed_inputs, 0)
        if selector == 3:
            return ins.bands[1]
        if selector == 4:
            return self.fixed_outputs
        if selector == 5:
            return max(outs.bands[0] - self.fixed_outputs, 0)
        if selector == 6:
            return outs.bands[1]
        if selector == 7:
            return self.parameter_count
        if selector in (8, 10):
            wired = [i for i in range(1, ins.bands[0] + 1) if ins.wired(i)]
            return (wired[0] if selector == 8 else wired[-1]) if wired else 0
        if selector in (9, 11):
            wired = [i for i in range(1, outs.bands[0] + 1) if outs.wired(i)]
            return (wired[0] if selector == 9 else wired[-1]) if wired else 0
        if selector == 12:
            return self.fixed_parameters
        if selector == 14 and self.instance.device is not None:
            highest = devices.extension_children(self.instance, self.library)
            if highest is None:
                raise MethodError("extension object ID is not a number")
            return highest
        raise MethodError(f"count selector {selector}")


def classless(definition: Block) -> bool:
    """A symbol with no class and no device, which compiles as an empty record that is kept."""

    return definition.get(CLASS_KEY) is None and definition.get("DeviceCode") == "0"


def emit(instance: Instance, library: SymbolLibrary, tables: Tables) -> Record:
    definition = instance.definition
    record = Record(instance.path, None, [], [], [])
    if definition is None:
        record.problems.append(f"{PROBLEM_UNKNOWN_SYMBOL}: {instance.code}")
        return record
    if instance.device is not None:
        record.problems.extend(instance.device.problems)
    shape = Shape(instance, library, tables.pin_definition or PinDefinition, tables.pin_layout or PinLayout)
    rule = classes.RULES.get(definition.get(CLASS_KEY))
    kind = _stub_value(instance, library, STUB_KIND_KEY) or library.generation_value(definition, "CompilerCode")
    if kind is not None and kind.lstrip("-").isdigit():
        record.kind = int(kind)
    elif (kind is None and definition.get(CLASS_KEY) == "1" and definition.get("ProgramTree") == "Logic"
          and definition.get("DeviceCode") == "0" and instance.device is None):
        record.kind = 0
    elif kind is None and classless(definition) and instance.device is None:
        record.kind = 0
    elif rule is not None and rule.default_kind is not None:
        record.kind = rule.default_kind
    else:
        record.problems.append(f"{PROBLEM_NO_OPERATION}: {instance.code}")
    if _is_stub(instance):
        pass
    elif rule is not None and rule.pins is not None:
        inputs, outputs = rule.pins(instance, shape)
        record.inputs = [_compiled(shape.inputs.entry(index)[0], instance, "I", index, rule) for index in inputs]
        record.outputs = [_compiled(shape.outputs.entry(index)[0], instance, "O", index, rule) for index in outputs]
    else:
        record.outputs = signal_list(instance, library, tables.outputs, "O", "CompilerOutput", shape, record)
        record.inputs = signal_list(instance, library, tables.inputs, "I", "CompilerInput", shape, record)
    if shape.inputs.definition.serial:
        if not serial_port_ordered(definition):
            record.problems.append(f"{PROBLEM_SERIAL_PORT}: {instance.code}")
        elif any(pins.connected(index) for pins, fixed in ((shape.inputs, shape.fixed_inputs), (shape.outputs, shape.fixed_outputs))
                 for index in instance.block.pin_numbers(pins.prefix)[1] if fixed < index <= pins.total):
            record.serial_io = _serial_io(instance, library, shape)
            if record.serial_io is None:
                record.problems.append(f"{PROBLEM_SERIAL_HELPER}: {instance.code}")
            else:
                record.inputs = _fixed_port_pins(shape.inputs, shape.fixed_inputs)
                record.outputs = _fixed_port_pins(shape.outputs, shape.fixed_outputs)
    if instance.extender_refusal:
        record.problems.append(f"{PROBLEM_PANEL_DEFINITION}: {instance.extender_refusal}")
    if instance.header_refusal:
        record.problems.append(f"{PROBLEM_MODULE_HEADER}: {instance.header_refusal}")
    if instance.encoding is None:
        record.problems.append(PROBLEM_MODULE_ENCODING)
    if rule is not None and rule.fields is not None:
        fields = [_field(item, instance) for item in rule.fields(instance, shape)]
    else:
        fields = _parameters(instance, library, tables.parameters, shape, record)
    record.fields = _with_head(instance, fields)
    if instance.device is not None and instance.device.slave_type > 0:
        # A remote processor selects its own generation, then the unsuffixed compiler word.
        code = definition.number(f"CompilerCode{instance.device.slave_type}", 0x2000)
        if code == 0x2000:
            code = definition.number("CompilerCode", 0x2000)
        if code == 0x2000:
            record.problems.append("slave-operation-underived")
        else:
            signed = (code + 0x8000) % 0x10000 - 0x8000
            record.fields.append((TAG_SLAVE_OPERATION, signed.to_bytes(4, "little", signed=True)))
    if rule is not None and rule.stored is not None:
        record.splus_size = rule.stored(instance)
    return record


def _fixed_port_pins(pins: Pins, count: int) -> list:
    while count and pins.entry(count)[1]:
        count -= 1
    return [pins.entry(index)[0] for index in range(1, count + 1)]


def _serial_io(instance: Instance, library: SymbolLibrary, shape: Shape) -> Instance | None:
    above = instance.device.above if instance.device is not None else None
    definition = library.get(SERIAL_IO_CODE)
    if (above is None or above.device.level != 1 or instance.device.late or not above.device.label
            or shape.parameter_count != 3 or above.device.slot is None or above.device.slot.get("Label")
            or definition is None or definition.get(CLASS_KEY) != classes.CLASS_TEXT_PORT):
        return None
    document = instance.scope.document
    if document.children(above.block.number("PrH"))[:1] != [above.block.number("H")]:
        return None
    if not (shape.inputs.connected(1) and shape.outputs.connected(1)):
        return None
    block = instance.block
    enable = block.get("I2")
    if enable in (None, "0") and instance.pin("I", 2) is None:
        enable = str(document.high)
    elif not shape.inputs.connected(2):
        return None
    for pins, fixed in ((shape.inputs, shape.fixed_inputs), (shape.outputs, shape.fixed_outputs)):
        if pins.bands != [fixed + 1, 0, 0] or not pins.connected(fixed + 1):
            return None
    pairs = [("n1I", "3"), ("mI", "3"), ("n1O", "2"), ("mO", "2"), ("tO", "2"),
             ("I1", block.get("O1")), ("I2", enable), ("I3", block.get(f"I{shape.fixed_inputs + 1}")),
             ("O1", block.get("I1")), ("O2", block.get(f"O{shape.fixed_outputs + 1}")), ("mP", "3")]
    pairs.extend((f"P{i}", instance.parameter(i) or "") for i in range(1, 4))
    return Instance(f"COMSIO->{above.device.label} : 1", SERIAL_IO_CODE, Block(pairs), definition, instance.scope)


def _compiled(signal: tuple, instance: Instance, prefix: str, index: int, rule) -> tuple:
    if _is_placeholder(signal):
        # A class that keeps every pin gives an unused one a signal of its own.
        return ("anonymous", instance.key, prefix, index) if rule.own_signals else CONST_LOW
    return signal


def _field(item, instance: Instance):
    kind, value = item
    if kind == classes.FIELD_UNRESOLVED:
        return Unresolved(f"{PROBLEM_CLASS_RULE}: {value}")
    if kind == classes.FIELD_TEXT:
        return _text_field(value, instance)
    if kind == classes.FIELD_RAW_TEXT:
        return (TAG_TEXT, value.encode("utf-16le"))
    if kind == classes.FIELD_NUMBER:
        return _number(TAG_DWORD, value)
    if kind == classes.FIELD_PARAMETER:
        return _parameter_field(instance, value)
    if kind == classes.FIELD_STORAGE:
        return StorageOffset(value)
    if kind == classes.FIELD_SPLUS_STORAGE:
        return SplusOffset()
    return (kind, value.to_bytes(4, "little"))


def _with_head(instance: Instance, fields: list) -> list:
    head: list = [(TAG_NAME, instance.path.encode("utf-16le"))]
    count = sum(1 for item in fields if isinstance(item, tuple) and item[0] in (TAG_BYTE, TAG_WORD, TAG_DWORD, TAG_TEXT))
    if count:
        head.append((TAG_PARAMETER_COUNT, count.to_bytes(4, "little")))
    return head + fields


def selected_method(instance: Instance, library: SymbolLibrary, table: dict[int, Method], key: str) -> Method | None:
    """The method a definition selects, or ``None`` for the default behaviour."""

    value = library.generation_value(instance.definition, key)
    if value is None or not value.isdigit():
        return None
    method = table.get(int(value))
    if method is None or not (method.statements or method.directives or method.assignments):
        return None
    return method


def signal_list(instance, library, table, prefix, key, shape: Shape, record: Record) -> list:
    pins = shape.inputs if prefix == "I" else shape.outputs
    method = selected_method(instance, library, table, key)
    entries: list[tuple[tuple, bool]] = []
    phantoms: list[tuple] = []
    if method is None or method.has_directive(vocab.DIRECTIVE_STANDARD):
        fixed = shape.fixed_outputs if prefix == "O" and method is None else 0
        # A device that names no input method keeps its fixed inputs even when none is wired; a serial port does not.
        undeclared = library.generation_value(instance.definition, key) is None and not pins.definition.serial
        kept = shape.fixed_inputs if prefix == "I" and undeclared and instance.device is not None else 0
        bands = pins.trimmed(fixed, kept)
        shape.listed[prefix] = [len(band) for band in bands]
        if prefix == "I" and shape.fixed_inputs and instance.definition.get("FixedInputPosition") == "After":
            first = bands[0]
            bands[0] = [index for index in first if index > shape.fixed_inputs]
            bands.append([index for index in first if index <= shape.fixed_inputs])
        entries = [entry for band in bands for entry in pins.entries(band)]
    if method is not None:
        placed, phantom_count = _placed(method, pins, shape, record)
        phantoms = [("phantom", instance.key, prefix, number) for number in range(1, phantom_count + 1)]
        if placed:
            entries = [placed.get(index, (CONST_LOW, True)) for index in range(1, max(placed) + 1)]
            if method.has_directive(vocab.DIRECTIVE_TRIM_FRONT):
                while entries and entries[0][1] and entries[0][0] == CONST_LOW:
                    entries.pop(0)
            if not phantoms:
                while entries and entries[-1][1]:
                    entries.pop()
            shape.listed[prefix] = [len(entries), 0, 0]
    return [CONST_LOW if _is_placeholder(signal) else signal for signal, _ in entries] + phantoms


def _placed(method: Method, pins: Pins, shape: Shape, record: Record) -> tuple[dict[int, tuple[tuple, bool]], int]:
    """Trailing unwired pins disappear from a placed list even if they declare defaults."""

    functions = {vocab.FUNCTION_COUNT: shape.count}
    placed: dict[int, tuple[tuple, bool]] = {}
    phantoms = 0
    for statement in method.statements:
        operation = vocab.PIN_OPERATIONS.get(statement.head)
        try:
            start = evaluate(statement.qualifier(vocab.QUALIFIER_START, "1"), functions)
            end = evaluate(statement.qualifier(vocab.QUALIFIER_END, "1"), functions)
            for index in range(start, end + 1):
                if operation == vocab.PIN_PHANTOM_ANALOG:
                    phantoms += 1
                elif operation == vocab.PIN_VISIBLE:
                    source = evaluate(statement.call[1], functions, index)
                    placed[index] = (pins.entry(source)[0], not pins.wired(source))
                elif statement.call is None:
                    constant = evaluate(statement.value, functions, index)
                    placed[index] = (CONST_HIGH if constant == 1 else CONST_LOW, True)
                else:
                    record.problems.append(f"{PROBLEM_PIN_TOKEN}: {statement.head}")
        except MethodError:
            record.problems.append(f"{PROBLEM_PIN_METHOD}: {method.number}")
    return placed, phantoms


def _parameters(instance, library, table, shape: Shape, record: Record) -> list:
    method = selected_method(instance, library, table, parameter_method_key(instance, library))
    fields: list = []
    with_empty = method is not None and method.has_directive(vocab.DIRECTIVE_STANDARD_WITH_EMPTY)
    if method is None or method.has_directive(vocab.DIRECTIVE_STANDARD) or with_empty:
        # The standard list holds every parameter the programmer filled in; its second form also those stated empty.
        fields = [
            _parameter_field(instance, index)
            for index in range(1, shape.parameter_count + 1)
            if instance.block.get(f"P{index}") or (with_empty and instance.block.get(f"P{index}") is not None)
        ]
    if method is None:
        return fields
    functions = {
        vocab.FUNCTION_COUNT: shape.count,
        vocab.FUNCTION_PARAMETER: lambda index: _parameter_number(instance, index),
        vocab.FUNCTION_NAMED_VALUE: lambda index: _named_value(instance, index),
    }
    for key, expression in method.assignments.items():
        if field_digest(key) == vocab.STORAGE:
            try:
                record.storage_size = evaluate(expression, functions)
                record.storage_group = instance.definition.number("NVStorage")
            except MethodError:
                record.problems.append(f"{PROBLEM_PARAMETER_METHOD}: {method.number}")
    shape.operations = tuple(
        vocab.DEVICE_OPERATIONS[statement.head] for statement in method.statements if statement.head in vocab.DEVICE_OPERATIONS
    )
    for statement in method.statements:
        try:
            start = evaluate(statement.qualifier(vocab.QUALIFIER_START, "1"), functions)
            end = evaluate(statement.qualifier(vocab.QUALIFIER_END, "1"), functions)
        except MethodError:
            record.problems.append(f"{PROBLEM_PARAMETER_METHOD}: {method.number}")
            continue
        for index in range(start, end + 1):
            if vocab.PARAMETER_OPERATIONS.get(statement.head) == vocab.PARAMETER_AS_ENTERED:
                try:
                    position = evaluate(statement.call[1], functions, index) if statement.call else -1
                except MethodError:
                    position = -1
                if position < 0:
                    record.problems.append(f"{PROBLEM_PARAMETER_METHOD}: {method.number}")
                    continue
                # Source positions are one-based in the field list as it stands at this statement.
                for slot in (range(1, shape.parameter_count + 1) if position == 0 else (position,)):
                    fields.insert(slot - 1, _parameter_field(instance, slot))
                continue
            produced = _statement_fields(statement, index, functions, shape)
            if statement.mode_digest == vocab.MODE_HEAD:
                fields[0:0] = produced
            else:
                fields.extend(produced)
    return fields


def _statement_fields(statement: Statement, index: int, functions, shape: Shape) -> list:
    head = statement.head
    device_operation = vocab.DEVICE_OPERATIONS.get(head)
    if device_operation is not None and shape.instance.device is not None:
        found = devices.device_fields(
            device_operation,
            statement,
            shape.instance,
            shape.library,
            functions,
            shape.operations,
            vocab.TARGET_TAGS.get(statement.target_digest, vocab.DEFAULT_TARGET_TAG),
        )
        return found if found is not None else [Unresolved(f"{PROBLEM_PARAMETER_TOKEN}: {head}")]
    operation = vocab.PARAMETER_OPERATIONS.get(head)
    if (head == vocab.FUNCTION_PARAMETER and statement.call is not None and statement.call[1] == "1" and shape.parameter_count == 0
            and shape.instance.parameter(1) is None):
        return [_number(vocab.TARGET_TAGS.get(statement.target_digest, vocab.DEFAULT_TARGET_TAG), 0)]
    if operation in (vocab.PARAMETER_PARTITION_ALL, vocab.PARAMETER_PARTITION_FIRST):
        ins, outs = shape.listed["I"], shape.listed["O"]
        if operation == vocab.PARAMETER_PARTITION_ALL:
            values = [ins[0], outs[0], ins[0] + ins[1], outs[0] + outs[1]]
            if shape.instance.device is not None:
                # A device's partitions count only its variable pins.
                fixed = (shape.fixed_inputs, shape.fixed_outputs) * 2
                values = [max(value - held, 0) for value, held in zip(values, fixed)]
        else:
            values = [shape.first_partition("I"), shape.first_partition("O")]
        return [(TAG_PARTITION + offset, value.to_bytes(4, "little")) for offset, value in enumerate(values)]
    if head == vocab.STORAGE and statement.call is not None:
        try:
            reference = evaluate(statement.call[1], functions, index)
        except MethodError:
            return [Unresolved(f"{PROBLEM_PARAMETER_TOKEN}: {head}")]
        return [StorageOffset(reference)]
    try:
        value = evaluate(statement.value, functions, index)
    except MethodError:
        return [Unresolved(f"{PROBLEM_PARAMETER_TOKEN}: {head}")]
    return [_number(vocab.TARGET_TAGS.get(statement.target_digest, vocab.DEFAULT_TARGET_TAG), value)]


def _number(tag: int, value: int):
    width = _WIDTH.get(tag, 4)
    return (tag, (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little"))


NUMERIC_PARAMETER_TYPES = frozenset({"constant", "percent", "time", "hexaddress"})
LIST_PARAMETER_TYPE = "list"
# The type a numeric parameter takes when only its source declares it: what a non-number compiles as depends on the unit.
UNIT_NOT_DECLARED = splus_slots.PARAMETER_NUMERIC.lower()
_DECIMAL = re.compile(r"^(-?\d+)d$", re.I)
_HEX = re.compile(r"^([0-9A-F]+)h$", re.I)
_TICKS = re.compile(r"^(\d+)t$", re.I)
_TIME = re.compile(r"^([0-9.]*[0-9][0-9.]*)s$", re.I)
_PERCENT = re.compile(r"^(\d*)(?:\.(\d*))?%$")
_CHARACTER = re.compile(r"^'(.)'$", re.S)
_PLAIN = re.compile(r"^-?\d+$")
_WHOLE = re.compile(r"^\d+$")
# Forms a unitless argument is tried in, in order: its literal, and its maximum on every and on any target.
ARGUMENT_FORMS = (
    ("Time", "{}s", 582, 42949672),
    ("Percent", "{}%", 100, 100),
    ("Constant", "{}d", 0xFFFF, 0x7FFFFFFF),
    ("HexAddress", "{}h", 4, 8),
)
# Types under which any printable argument stands as written.
TEXT_PARAMETER_TYPES = frozenset({"String", "FileName", "List", "ListD", "Table", "UI_RO_String", "AsIs", "Any"})
# A time is at most hours, minutes, seconds and hundredths, each field of at most this many digits.
TIME_FIELDS = 4
TIME_FIELD_DIGITS = 14
# A percentage is read in thousandths of a percent and scaled to a word with 32-bit arithmetic.
PERCENT_FRACTION_DIGITS = 3
PERCENT_FULL_SCALE = 0xFFFF
_WORD32 = 0xFFFFFFFF


def time_ticks(text: str) -> int | None:
    """A lone decimal digit in the final time field represents tenths of a second."""

    fields = text.split(".")
    if any(len(item) > TIME_FIELD_DIGITS for item in fields):
        return None
    if len(fields) == 1:
        return int(text or "0") * 100
    if len(fields) > TIME_FIELDS:
        return None
    last = fields[-1] + "0" if len(fields[-1]) == 1 else fields[-1]
    values = [int(last or "0")] + [int(item or "0") for item in reversed(fields[:-1])]
    hundredths, seconds, minutes, hours = values + [0] * (TIME_FIELDS - len(values))
    return ((hours * 60 + minutes) * 60 + seconds) * 100 + hundredths


def percent_word(whole: str, fraction: str) -> int:
    """Scale percentages by 65536 and saturate the full-scale result to a word."""

    scaled_fraction = (int(fraction.ljust(PERCENT_FRACTION_DIGITS, "0") or "0") << 16) & _WORD32
    scaled_whole = (int(whole or "0") << 16) & _WORD32
    value = scaled_fraction // 100000 + scaled_whole // 100
    if value > PERCENT_FULL_SCALE:
        return PERCENT_FULL_SCALE
    remainder = ((scaled_whole - value * 100) * 1000 + scaled_fraction) & _WORD32
    return value + (remainder >= 50000)


def parse_number(text: str) -> int | None:
    text = text.strip()
    match = _DECIMAL.match(text)
    if match:
        return int(match.group(1))
    match = _HEX.match(text)
    if match:
        return int(match.group(1), 16)
    match = _TICKS.match(text)
    if match:
        return int(match.group(1))
    match = _TIME.match(text)
    if match:
        return time_ticks(match.group(1))
    match = _PERCENT.match(text)
    if match and (match.group(1) or match.group(2)):
        return percent_word(match.group(1), match.group(2) or "")
    match = _CHARACTER.match(text)
    if match:
        return ord(match.group(1))
    if _PLAIN.match(text):
        return int(text)
    return None


def argument_literal(definition: Block | None, index: int, text: str) -> str | None:
    """A unitless integer inherits the first admitted form it fits unless the parameter declares text or a property."""

    if definition is None or not _WHOLE.match(text):
        return text
    properties = definition.get("MPp") or ""
    handle = definition.get(f"Pp{index}") or ""
    if properties.isdigit() and index <= int(properties) and handle.isdigit() and int(handle) > 0:
        return text
    types = set(_declared_type(definition, index).split("|"))
    if types & TEXT_PARAMETER_TYPES or not types & {form for form, *_ in ARGUMENT_FORMS}:
        return text
    for form, literal, everywhere, anywhere in ARGUMENT_FORMS:
        if form in types:
            size = len(text) if form == "HexAddress" else int(text)
            if size <= everywhere:
                return literal.format(text)
            if size <= anywhere:
                return None
    return None


def _parameter_text(instance: Instance, index: int) -> str | None:
    text = instance.parameter(index)
    if text is None or not instance.stated_by_caller(index):
        return text
    literal = argument_literal(instance.definition, index, text)
    if literal is None:
        raise MethodError(f"{PROBLEM_ARGUMENT_UNIT}: parameter {index}")
    return literal


# An empty string parameter read as a number is zero.
EMPTY_STRING = '""'


def _parameter_number(instance: Instance, index: int) -> int:
    text = _parameter_text(instance, index)
    value = parse_number(text) if text is not None else None
    if value is None:
        if text and text.isascii() and text.isalpha() and _parameter_type(instance, index) == "list":
            return 0
        if text == EMPTY_STRING and _parameter_type(instance, index).endswith("string"):
            return 0
        # A symbol placed with no parameters reads its first as zero.
        if text is None and index == 1 and instance.block.number("mP") == 0:
            return 0
        raise MethodError(f"parameter {index} is not a number")
    return value


# The named-value lookup finds no table for this target, so any stated parameter reads as one.
NAMED_VALUE = 1


def _named_value(instance: Instance, index: int) -> int:
    if not instance.block.get(f"P{index}"):
        raise MethodError(f"parameter {index} is not stated")
    return NAMED_VALUE


def _declared_type(definition: Block, index: int) -> str:
    """Declared type of a parameter as the definition writes it; the last declared type covers the rest."""

    declared = None
    probe = index
    while probe >= 1 and declared is None:
        declared = definition.get(f"ParamSigType{probe}")
        probe -= 1
    return declared or ""


def _parameter_type(instance: Instance, index: int) -> str:
    return _declared_type(instance.definition, index).lower()


def _compiles_as_zero(instance: Instance, declared: str) -> bool:
    """A value that is no number in a numeric slot compiles as zero.

    A device states the label of a list choice and compiles any of them as zero. A symbol states the list's own value,
    so a string list keeps its text.
    """

    kind = declared.split("|")[0].strip()
    return kind in NUMERIC_PARAMETER_TYPES or (kind == LIST_PARAMETER_TYPE and instance.device is not None)


def _parameter_field(instance: Instance, index: int):
    try:
        text = _parameter_text(instance, index) or ""
    except MethodError as error:
        return Unresolved(str(error))
    declared = _parameter_type(instance, index)
    if "string" not in declared:
        value = parse_number(text)
        if value is None and declared == UNIT_NOT_DECLARED:
            return Unresolved(f"{PROBLEM_CLASS_RULE}: parameter unit")
        if value is None and _compiles_as_zero(instance, declared):
            value = 0
        if value is not None:
            return _number(TAG_DWORD, value)
    return _text_field(text, instance)


_ESCAPED = {"a": "\a", "b": "\b", "f": "\f", "n": "\r\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}
_HEX_DIGITS = frozenset("0123456789ABCDEFabcdef")


class TextError(ValueError):
    """A string literal the vendor rejects, or whose conversion this route does not implement."""


def decode_text(text: str, in_module: bool = False) -> str:
    """The characters a string literal compiles to, by the vendor's escape table."""

    if text[:1] == '"' and text[-1:] == '"':
        text = text[1:-1]
    out = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "\\":
            out.append(char)
            index += 1
            continue
        if index + 1 == len(text):
            raise TextError(f"{PROBLEM_STRING_ESCAPE}: escape at end of string")
        code = text[index + 1]
        if code in "xX":
            if index + 4 > len(text):
                raise TextError(f"{PROBLEM_STRING_ESCAPE}: incomplete hex constant")
            digits = text[index + 2 : index + 4]
            # A sequence with an illegal digit compiles to nothing.
            if all(digit in _HEX_DIGITS for digit in digits):
                out.append(chr(int(digits, 16)))
            index += 4
            continue
        if code in "uU":
            raise TextError(f"{PROBLEM_STRING_ESCAPE}: unicode escape")
        if code in "[]":
            # A partial substitution marker keeps its bracket inside a module and is dropped outside one.
            if in_module:
                out.append(code)
        else:
            # Any other escape is dropped whole.
            out.append(_ESCAPED.get(code, ""))
        index += 2
    return "".join(out)


def _text_field(text: str, instance: Instance):
    try:
        return (TAG_TEXT, decode_text(text, instance.in_module).encode("utf-16le"))
    except TextError as error:
        return Unresolved(str(error))
