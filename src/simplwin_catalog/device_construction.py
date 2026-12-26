from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import cached_property
import json
import re
from typing import Any, Mapping, Sequence

from .device_cues import _series
from .device_generation import parse_tio

DEVICE_OBJECT = "IoDevice"
SYMBOL_OBJECT = "Symbol"
SLOT_OBJECT = "Slot"
PARAMETER_OBJECT = "Dp"
_RELEASE = re.compile(rb"^\s*RelVrs=(\S+)", re.M)
_CHILD_SLOT = re.compile(r"(Fixed|Expand)\d+")
_OCCUPY = re.compile(r"Occupy\d+")
_SIGNAL_TYPE = re.compile(r"(Input|Output)(?:List([23]))?SigType\d+")
_PIN = re.compile(r"([IO])([1-9][0-9]*)")
_SLOT_PROPERTY = re.compile(r"Property[1-9][0-9]*")
_RANGE = re.compile(r"-?[\d.]+\s*-\s*-?[\d.]+")
_SYMBOL_CODE = re.compile(r"SymbolCode\d*")
_REPORTED_SIZE = re.compile(r"Report(MaxVariable(?:Input|Output)s(?:List[23])?)")
_SYMBOL_DEVICES = re.compile(rb"^[ \t]*DeviceCode[ \t]*=([^\r\n]*)", re.M)
#: The compiler environments number a 3-Series control system's generation 6 and a 4-Series one's 7. A device may name a
#: symbol per generation; the compiler reads such keys from the newest generation down to the unsuffixed one.
SYMBOL_GENERATIONS = (("6", "5", ""), ("7", "6", "5", ""))
_GROUP_MARKERS = ("[~begingroup~]", "[~endgroup~]")
#: What opens the cue of a position that is no pin: a spacer, a group marker or a reserved position.
_NO_PIN = ("[~", "[reserved]")
LIST_TYPES = ("digital", "analog", "serial")
DEFAULT_MASK = "255.255.255.0"
DEFAULT_ADDRESS = "127.0.0.1"
RESERVED_SLOTS = frozenset({"NotUsed", "Not_Used"})
#: Slot address formats written as the slot's two-digit decimal number.
DECIMAL_ADDRESS_FORMATS = frozenset({None, "DECIMALCOMPM1"})
SERIAL_TRANSPORT = "COM"
#: A serial port record's fields in written order, each with the slot property that bounds it.
PORT_FIELDS = (("Ptl", "Protocol"), ("Tis", None), ("BRt", "Baud"), ("Pty", "Parity"), ("SBt", "Stopbits"),
               ("DBt", "Databits"), ("hHs", "HWHandshaking"), ("sHs", "SWHandshaking"))
PORT_UNBOUNDED = {"Tis": ("1", "2")}
#: The slot setting range that a constant literal covers.
CONSTANT_RANGE = "0-65535"
EXPANDING_PARAMETERS = "expand_parameters_with_total_inputs_and_outputs"
MAX_SLOTS = 4096
MAX_TREE_DEPTH = 8
MAX_TREE_DEVICES = 512


class DeviceConstructionError(ValueError):
    """``choice`` is ``(path, field, value)`` when an operation answers the refusal by stating that value."""

    def __init__(self, code: str, message: str, choice: tuple[tuple[int, ...], str, Any] | None = None) -> None:
        self.code = code
        self.choice = choice
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class DeviceDefinitions:
    devices: Mapping[int, Mapping[str, str]]
    symbols: Mapping[int, Mapping[str, str]]
    device_release: str
    symbol_release: str
    slots: Mapping[str, Sequence[Mapping[str, str]]] = field(default_factory=dict)
    device_names: Mapping[str, Sequence[int]] = field(default_factory=dict)
    parameter_defaults: Mapping[str, str] = field(default_factory=dict)
    #: The devices some symbol names; None when that is unknown, and then no device counts as having no symbol.
    symbol_devices: frozenset[int] | None = None

    @cached_property
    def occupants(self) -> Mapping[str, frozenset[int]]:
        """The devices each slot class admits."""

        found: dict[str, set[int]] = {}
        for code, device in self.devices.items():
            for kind in _occupied(device):
                found.setdefault(kind, set()).add(code)
        return {kind: frozenset(codes) for kind, codes in found.items()}

    @classmethod
    def from_tables(cls, device_table: bytes, symbol_table: bytes) -> "DeviceDefinitions":
        def by_code(blocks: Sequence[Mapping[str, str]], kind: str) -> dict[int, Mapping[str, str]]:
            found: dict[int, Mapping[str, str]] = {}
            for block in blocks:
                code = block.get("Code", "")
                if block.get("ObjTp") == kind and code.isdigit():
                    found.setdefault(int(code), block)
            return found

        def release(data: bytes) -> str:
            stated = _RELEASE.search(data[:4096])
            if stated is None:
                raise DeviceConstructionError("DEVICE-TABLE-RELEASE", "a definition table states no release")
            return stated[1].decode("ascii")

        device_blocks, symbol_blocks = parse_tio(device_table), parse_tio(symbol_table)
        devices = by_code(device_blocks, DEVICE_OBJECT)
        slots: dict[str, list[Mapping[str, str]]] = {}
        for block in device_blocks:
            if block.get("ObjTp") == SLOT_OBJECT and block.get("Name"):
                slots.setdefault(block["Name"], []).append(block)
        names: dict[str, list[int]] = {}
        for code, block in devices.items():
            names.setdefault(block.get("Name", ""), []).append(code)
        defaults = {block["H"]: block["DV"] for block in symbol_blocks
                    if block.get("ObjTp") == PARAMETER_OBJECT and "H" in block and "DV" in block}
        return cls(devices, by_code(symbol_blocks, SYMBOL_OBJECT), release(device_table), release(symbol_table),
                   slots, names, defaults, devices_named_by_symbols(symbol_table))


def devices_named_by_symbols(symbol_table: bytes) -> frozenset[int]:
    """A symbol may name several devices, separated by commas. Read without parsing the table, which a device search avoids."""

    return frozenset(int(code) for stated in _SYMBOL_DEVICES.findall(symbol_table) for code in re.findall(rb"\d+", stated)) - {0}


@dataclass(frozen=True)
class EthernetDeviceChoices:
    code: int
    model: str
    name: str
    ip_id: str
    slot_name: str
    inputs: tuple[int, int, int]
    outputs: tuple[int, int, int]
    address: str | None = None
    pins: Mapping[str, int] = None  # type: ignore[assignment]
    parameters: Mapping[str, str] = None  # type: ignore[assignment]
    records: Sequence[str] = ("Db", "Cs")
    comment: str | None = None
    type_label: str | None = None


@dataclass(frozen=True)
class EthernetDeviceConstruction:
    """Field lists without handles: the writer assigns ``H`` and the links between the blocks."""

    device: tuple[tuple[str, str], ...]
    symbol: tuple[tuple[str, str], ...]
    records: Mapping[str, tuple[tuple[str, str], ...]]
    pin_types: Mapping[str, str]


def _edges(definition: Mapping[str, str], direction: str, position: int) -> tuple[str, str | None, str | None]:
    suffix = "" if position == 0 else f"List{position + 1}"
    low, high = (definition.get(f"{edge}Variable{direction}s{suffix}") for edge in ("Min", "Max"))
    return suffix, low, high


def _bounded(definition: Mapping[str, str], direction: str, position: int, size: int) -> None:
    suffix, low, high = _edges(definition, direction, position)
    if low is not None and low.isdigit() and size < int(low):
        raise DeviceConstructionError("DEVICE-LIST-SIZE", f"{direction} list {position + 1} holds at least {low} positions")
    if high is not None and high.isdigit() and size > int(high):
        raise DeviceConstructionError("DEVICE-LIST-SIZE", f"{direction} list {position + 1} holds at most {high} positions")
    if size and high is None and low is None and not any(
        key.startswith(f"{direction}{suffix}Cue") for key in definition
    ):
        raise DeviceConstructionError("DEVICE-LIST-SIZE", f"the symbol declares no {direction.lower()} list {position + 1}")


def _least_sizes(definition: Mapping[str, str], direction: str) -> tuple[int, int, int]:
    least = [int(low) if low and low.isdigit() else 0 for _, low, _ in (_edges(definition, direction, n) for n in range(3))]
    fixed = definition.get(f"NumFixed{direction}s", "")
    return (max(least[0], int(fixed) if fixed.isdigit() else 0), least[1], least[2])


def parameter_cues(symbol: Mapping[str, str], keys: Sequence[str]) -> dict[str, str]:
    return {key: symbol[f"ParamCue{key[1:]}"] for key in keys if f"ParamCue{key[1:]}" in symbol}


def constant_parameters(symbol: Mapping[str, str], count: int) -> dict[str, str]:
    """The cue of each parameter typed as a constant. The last declared type covers the parameters after it."""

    found, kind = {}, None
    for number in range(1, count + 1):
        kind = symbol.get(f"ParamSigType{number}", kind)
        if kind == "Constant":
            found[f"P{number}"] = symbol.get(f"ParamCue{number}", "")
    return found


def pin_cues(symbol: Mapping[str, str], inputs: Sequence[int], outputs: Sequence[int]) -> dict[str, str]:
    """The pins that lists of these sizes name. A cue names the positions after it too, up to the next one stated."""

    found = {}
    for direction, sizes in (("Input", inputs), ("Output", outputs)):
        before = 0
        for position, size in enumerate(sizes):
            stem = f"{direction}{'' if position == 0 else f'List{position + 1}'}Cue"
            stated = {int(key[len(stem):]): cue for key, cue in symbol.items()
                      if key.startswith(stem) and key[len(stem):].isdigit()}
            found.update((f"{direction[0]}{index}", cue) for index, cue in enumerate(_series(stated, size, ""), before + 1)
                         if cue and not cue.casefold().startswith(_NO_PIN))
            before += size
    return found


def _check_parameters(definitions: DeviceDefinitions, symbol: Mapping[str, str], count: int,
                      stated: Mapping[str, str], label: str, path: tuple[int, ...]) -> None:
    expected = {f"P{n}": definitions.parameter_defaults.get(symbol.get(f"Pp{n}", ""), "") for n in range(1, count + 1)}
    if set(stated) == set(expected):
        return
    shown = list(expected)[:8]
    names = ", ".join(f"{key} {cue}" for key, cue in parameter_cues(symbol, shown).items())
    raise DeviceConstructionError(
        "DEVICE-PARAMETERS", f"{label} takes exactly {count} parameter(s): state \"parameters\": "
        f"{json.dumps({key: expected[key] for key in shown})}" + (f" and on to P{count}" if count > 8 else "")
        + (f" ({names})" if names else ""), (path, "parameters", expected))


def _size_range(definition: Mapping[str, str], direction: str, position: int) -> str:
    suffix, low, high = _edges(definition, direction, position)
    if low is None and high is None:
        return "any" if any(key.startswith(f"{direction}{suffix}Cue") for key in definition) else "0"
    return f"{low or 0}-{high}" if high is not None else f"at least {low}"


def device_symbol(definitions: DeviceDefinitions, code: int) -> Mapping[str, str] | None:
    """The symbol a device names for 3-Series and 4-Series control systems alike, or None where the two differ."""

    device = definitions.devices.get(code, {})
    named = {next((device[f"SymbolCode{suffix}"] for suffix in order if f"SymbolCode{suffix}" in device), "")
             for order in SYMBOL_GENERATIONS}
    stated = named.pop() if len(named) == 1 else ""
    return definitions.symbols.get(int(stated)) if stated.isdigit() else None


def _paired_definition(
    definitions: DeviceDefinitions, code: int, *, shared: bool = False,
) -> tuple[Mapping[str, str], Mapping[str, str]]:
    """A fixed child may name a symbol that names no one device back."""

    device = definitions.devices.get(code)
    if device is None:
        raise DeviceConstructionError("DEVICE-UNKNOWN", f"the installed device table holds no device {code}")
    symbol = device_symbol(definitions, code)
    if symbol is None:
        raise DeviceConstructionError("DEVICE-SYMBOL", f"device {code} names no one symbol for 3-Series and 4-Series control systems")
    if symbol.get("DeviceCode") not in ({str(code), "0"} if shared else {str(code)}):
        raise DeviceConstructionError("DEVICE-SYMBOL", f"device {code} and its symbol do not name each other")
    if _reports_other_sizes(symbol):
        raise DeviceConstructionError("DEVICE-LIST-SIZE", f"the symbol of device {code} reports list sizes other than those it declares")
    return device, symbol


def _reports_other_sizes(symbol: Mapping[str, str]) -> bool:
    """A symbol may report a list size beside the one it declares. Where the two differ, nothing says which one the editor saves."""

    return any(
        stated is not None and value != symbol.get(stated[1])
        for stated, value in ((_REPORTED_SIZE.fullmatch(key), value) for key, value in symbol.items()))


def _names_symbol(device: Mapping[str, str]) -> bool:
    return any(value not in {"", "0"} for key, value in device.items() if _SYMBOL_CODE.fullmatch(key))


def _child_symbol(definitions: DeviceDefinitions, code: int) -> Mapping[str, str] | None:
    """A fixed child's symbol, or None for a device that names none, that no symbol names and that holds no slots."""

    if (_names_symbol(definitions.devices[code]) or definitions.symbol_devices is None
            or code in definitions.symbol_devices):
        return _paired_definition(definitions, code, shared=True)[1]
    if declares_slots(definitions, code):
        raise DeviceConstructionError("DEVICE-SYMBOL", f"device {code} holds slots and has no symbol to hold their devices' symbols")
    return None


def fixed_child(definitions: DeviceDefinitions, device: Mapping[str, str], number: int, kind: str) -> str | None:
    """The device a slot holds with nothing to choose: its fixed one, or a default one without a symbol, which no operation
    could state, unless the slot class also admits another device.

    A run of slots of a fixed class states its device once: a slot that states nothing holds the device of the one before.
    """

    first = number
    closed = any(slot.get("Fixed") == "Yes" for slot in definitions.slots.get(kind, ()))
    while closed and first > 1 and not any(f"{key}{first}" in device for key in ("Expand", "Fixed", "DefDev")):
        first -= 1
    fixed, default = device.get(f"Fixed{first}"), device.get(f"DefDev{number}")
    if closed and fixed is None and default is None:
        raise DeviceConstructionError(
            "DEVICE-SLOT-OCCUPANT", f"device {device.get('Code')} states no device for slot {number}, a fixed {kind}")
    if fixed is not None or default is None:
        return fixed
    codes = frozenset(definitions.device_names.get(default, ()))
    chosen = (not codes or definitions.occupants.get(kind, frozenset()) > codes
              or any(_names_symbol(definitions.devices[code]) for code in codes))
    return None if chosen else default


def _retyped(symbol: Mapping[str, str]) -> bool:
    return any(
        stated is not None and value.strip().casefold() != LIST_TYPES[int(stated[2] or 1) - 1]
        for stated, value in ((_SIGNAL_TYPE.fullmatch(key), value) for key, value in symbol.items()))


def declares_slots(definitions: DeviceDefinitions, code: int) -> bool:
    device = definitions.devices.get(code, {})
    return device.get("MaxSlots", "0") != "0" or any(_CHILD_SLOT.fullmatch(key) for key in device)


def ethernet_device_definition(definitions: DeviceDefinitions, code: int, model: str) -> tuple[Mapping[str, str], Mapping[str, str]]:
    device, symbol = _paired_definition(definitions, code)
    if symbol.get("Name") != model:
        raise DeviceConstructionError("DEVICE-MODEL", f"device {code} is a {symbol.get('Name')!r}, not {model!r}")
    if declares_slots(definitions, code):
        raise DeviceConstructionError("DEVICE-CHILD-SLOTS", f"device {code} declares slots of its own")
    if _retyped(symbol):
        raise DeviceConstructionError("DEVICE-PIN-TYPES", f"the symbol of device {code} retypes a list position")
    return device, symbol


def _group_state(symbol: Mapping[str, str], direction: str, sizes: Sequence[int]) -> list[tuple[str, str]]:
    """Editor group markers and their enclosed positions use the expanded-state codes."""

    values, opened, grouped = [], False, False
    for position, size in enumerate(sizes):
        suffix = "" if position == 0 else f"List{position + 1}"
        for index in range(1, size + 1):
            cue = symbol.get(f"{direction}{suffix}Cue{index}", "").casefold()
            begins, ends = (cue.startswith(marker) for marker in _GROUP_MARKERS)
            if (begins and opened) or (ends and not opened):
                raise DeviceConstructionError("DEVICE-CUE-GROUPS", "the symbol nests or leaves open a cue group")
            grouped |= begins
            values.append("4" if begins else "6" if ends else "2" if opened else "0")
            opened = begins or (opened and not ends)
    if opened:
        raise DeviceConstructionError("DEVICE-CUE-GROUPS", "the stated lists end inside a cue group")
    if not grouped:
        return []
    letter = direction[0]
    return [(f"NGrpSt{letter}", str(len(values))), *((f"GrpSt{letter}{n}", value) for n, value in enumerate(values, 1))]


def _type_label(device: Mapping[str, str], code: int, label: str, records: Sequence[str]) -> None:
    if "Db" not in records:
        raise DeviceConstructionError(
            "DEVICE-TYPE-LABEL", 'a type label is written on the Db record: state "records": ["Db", "Cs"], or type_label null')
    if label not in {device.get("Hint"), device.get("Name")}:
        raise DeviceConstructionError("DEVICE-TYPE-LABEL", f"device {code}'s type label is its name "
                                      f"{device.get('Name')!r} or hint {device.get('Hint')!r}, or null")


def construct_ethernet_device(definitions: DeviceDefinitions, choices: EthernetDeviceChoices) -> EthernetDeviceConstruction:
    device, symbol = ethernet_device_definition(definitions, choices.code, choices.model)
    if choices.slot_name not in {value for key, value in device.items() if _OCCUPY.fullmatch(key)}:
        raise DeviceConstructionError(
            "DEVICE-SLOT-INCOMPATIBLE", f"a {choices.model} does not occupy a {choices.slot_name} slot")
    unknown = sorted(set(choices.records) - {"Db", "Cs"})
    if unknown:
        raise DeviceConstructionError("DEVICE-RECORDS", f"records {unknown} are not optional records of an Ethernet device")
    try:
        for direction, sizes in (("Input", choices.inputs), ("Output", choices.outputs)):
            for position, size in enumerate(sizes):
                _bounded(symbol, direction, position, size)
    except DeviceConstructionError as exc:
        taken = {direction: ", ".join(_size_range(symbol, direction, position) for position in range(3))
                 for direction in ("Input", "Output")}
        raise DeviceConstructionError("DEVICE-LIST-SIZE", f"{str(exc).split(': ', 1)[1]}; device {choices.code} takes "
                                      f"input_lists [{taken['Input']}] and output_lists [{taken['Output']}]") from None
    totals = {"I": sum(choices.inputs), "O": sum(choices.outputs)}
    pin_types: dict[str, str] = {}
    pins = dict(choices.pins or {})
    for key in pins:
        match = _PIN.fullmatch(key)
        if match is None or int(match[2]) > totals[match[1]]:
            raise DeviceConstructionError("DEVICE-PIN", f"{key} is not a position of the stated lists")
        sizes, index = (choices.inputs if match[1] == "I" else choices.outputs), int(match[2])
        pin_types[key] = LIST_TYPES[0 if index <= sizes[0] else 1 if index <= sizes[0] + sizes[1] else 2]
    declared = symbol.get("NumFixedParams", "0")
    count = int(declared) if declared.isdigit() else 0
    parameters = dict(choices.parameters or {})
    _check_parameters(definitions, symbol, count, parameters, "the device", ())

    def ordered(prefix: str) -> list[tuple[str, str]]:
        return [(key, str(pins[key])) for key in sorted((k for k in pins if k[0] == prefix), key=lambda k: int(k[1:]))]

    device_fields: list[tuple[str, str]] = [
        ("ObjTp", "Dv"), ("Nm", choices.name), ("DvC", str(choices.code)), ("ObjVer", device.get("ObjVer", "1")),
        ("DvVr", definitions.device_release), ("Ad", choices.ip_id),
        ("RelStat", device.get("CDSReleaseStatus", "Release")),
    ]
    if "CDSProdLine" in device:
        device_fields.append(("ProdLine", device["CDSProdLine"]))
    if "SbObjRev" in device:
        device_fields.append(("SbObjRev", device["SbObjRev"]))
    symbol_fields: list[tuple[str, str]] = [
        ("ObjTp", "Sm"), ("SmC", symbol["Code"]), ("Nm", choices.model), ("ObjVer", symbol.get("ObjVer", "1")),
        ("SmVr", definitions.symbol_release), ("CF", "2"), ("n1I", str(choices.inputs[0])),
    ]
    if any("InputList2" in key or "InputsList2" in key for key in symbol):
        symbol_fields.append(("n2I", str(choices.inputs[1])))
    elif choices.inputs[1]:
        raise DeviceConstructionError("DEVICE-LIST-SIZE", "the symbol declares no input list 2")
    symbol_fields += [
        ("n1O", str(choices.outputs[0])), ("Cmn1", choices.name if choices.comment is None else choices.comment),
        ("mI", str(totals["I"])), *ordered("I"),
        ("mO", str(choices.outputs[0] + choices.outputs[1])), ("tO", str(totals["O"])), *ordered("O"),
    ]
    if count:
        symbol_fields += [("mP", str(count)), *((f"P{n}", parameters[f"P{n}"]) for n in range(1, count + 1))]
    symbol_fields += _group_state(symbol, "Input", choices.inputs) + _group_state(symbol, "Output", choices.outputs)
    description = [("Whc", "3"), ("Mnf", "Crestron"), ("Mdl", device.get("Name", choices.model))]
    if choices.type_label is not None:
        _type_label(device, choices.code, choices.type_label, choices.records)
        description.append(("Tpe", choices.type_label))
    records: dict[str, tuple[tuple[str, str], ...]] = {
        "Et": (("ObjTp", "Et"), ("IPM", DEFAULT_MASK), ("IPA", choices.address or device.get("DefaultIP", DEFAULT_ADDRESS))),
    }
    if "Db" in choices.records:
        records["Db"] = (("ObjTp", "Db"), *description)
    if "Cs" in choices.records:
        records["Cs"] = (("ObjTp", "Cs"),)
    return EthernetDeviceConstruction(tuple(device_fields), tuple(symbol_fields), records, pin_types)


@dataclass(frozen=True)
class NodeChoices:
    """An unstated list size is the definition's fixed one."""

    name: str | None = None
    inputs: tuple[int, int, int] | None = None
    outputs: tuple[int, int, int] | None = None
    pins: Mapping[str, int] = field(default_factory=dict)
    parameters: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PortDeviceChoices:
    """``port`` states the settings that differ from the slot's defaults."""

    code: int
    model: str
    node: NodeChoices = field(default_factory=NodeChoices)
    port: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SlotConstruction:
    number: int
    address: str
    fields: tuple[tuple[str, str], ...]
    occupant: "DeviceNodeConstruction | None"


@dataclass(frozen=True)
class DeviceNodeConstruction:
    """``symbol`` is empty for a device the definitions give none."""

    path: tuple[int, ...]
    device: tuple[tuple[str, str], ...]
    symbol: tuple[tuple[str, str], ...]
    records: Mapping[str, tuple[tuple[str, str], ...]]
    pin_types: Mapping[str, str]
    slots: tuple[SlotConstruction, ...]


def _fixed_sizes(symbol: Mapping[str, str], direction: str, stated: Sequence[int] | None, label: str,
                 path: tuple[int, ...] = ()) -> tuple[int, int, int]:
    if stated is not None:
        for position, size in enumerate(stated):
            _bounded(symbol, direction, position, size)
        fixed = symbol.get(f"NumFixed{direction}s", "")
        if fixed.isdigit() and stated[0] < int(fixed):
            raise DeviceConstructionError("DEVICE-LIST-SIZE", f"{direction} list 1 of {label} holds at least {fixed} positions")
        return (stated[0], stated[1], stated[2])
    sizes = []
    for position in range(3):
        suffix = "" if position == 0 else f"List{position + 1}"
        low, high = (symbol.get(f"{edge}Variable{direction}s{suffix}") for edge in ("Min", "Max"))
        if low is None and high is None and (position or f"NumFixed{direction}s" not in symbol):
            sizes.append(0)
        elif low is not None and low == high and low.isdigit():
            sizes.append(int(low))
        else:
            raise DeviceConstructionError(
                "DEVICE-LIST-SIZE", f"{direction.lower()} list {position + 1} of {label} is variable: state its size",
                (path, direction.lower() + "s", _least_sizes(symbol, direction)))
    return (sizes[0], sizes[1], sizes[2])


def _tree_symbol(
    definitions: DeviceDefinitions, symbol: Mapping[str, str], comment: str, choices: NodeChoices, label: str,
    path: tuple[int, ...],
) -> tuple[tuple[tuple[str, str], ...], dict[str, str]]:
    """A list size of zero and the totals of an empty side are not written."""

    inputs = _fixed_sizes(symbol, "Input", choices.inputs, label, path)
    outputs = _fixed_sizes(symbol, "Output", choices.outputs, label, path)
    totals = {"I": sum(inputs), "O": sum(outputs)}
    positional = _retyped(symbol)
    pins, pin_types = dict(choices.pins), {}
    for key in pins:
        match = _PIN.fullmatch(key)
        if match is None or int(match[2]) > totals[match[1]]:
            raise DeviceConstructionError("DEVICE-PIN", f"{key} is not a position of {label}")
        sizes, index = (inputs if match[1] == "I" else outputs), int(match[2])
        if positional:
            stated = symbol.get(f"{'Input' if match[1] == 'I' else 'Output'}SigType{index}", "").casefold()
            if sizes[1] or sizes[2] or stated not in LIST_TYPES:
                raise DeviceConstructionError("DEVICE-PIN-TYPES", f"the definition of {label} does not type {key}")
            pin_types[key] = stated
        else:
            pin_types[key] = LIST_TYPES[0 if index <= sizes[0] else 1 if index <= sizes[0] + sizes[1] else 2]
    declared = symbol.get("NumFixedParams", "0")
    count = int(declared) if declared.isdigit() else 0
    if symbol.get("Expand") == EXPANDING_PARAMETERS:
        count += sum(size - int(symbol.get(f"NumFixed{direction}s", "0"))
                     for direction, size in (("Input", inputs[0]), ("Output", outputs[0])))
    elif "MaxVariableParams" in symbol:
        raise DeviceConstructionError("DEVICE-PARAMETERS", f"the parameter count of {label} is unproven")
    parameters = dict(choices.parameters)
    _check_parameters(definitions, symbol, count, parameters, label, path)

    def ordered(prefix: str) -> list[tuple[str, str]]:
        return [(key, str(pins[key])) for key in sorted((k for k in pins if k[0] == prefix), key=lambda k: int(k[1:]))]

    fields: list[tuple[str, str]] = [
        ("ObjTp", "Sm"), ("SmC", symbol["Code"]), ("Nm", symbol.get("Name", "")), ("ObjVer", symbol.get("ObjVer", "1")),
        ("SmVr", definitions.symbol_release), ("CF", "2"),
        *((key, str(size)) for key, size in (("n1I", inputs[0]), ("n2I", inputs[1]), ("n1O", outputs[0])) if size),
        ("Cmn1", comment),
    ]
    if totals["I"]:
        fields += [("mI", str(totals["I"])), *ordered("I")]
    if totals["O"]:
        fields += [("mO", str(outputs[0] + outputs[1])), ("tO", str(totals["O"])), *ordered("O")]
    if count:
        fields += [("mP", str(count)), *((f"P{n}", parameters[f"P{n}"]) for n in range(1, count + 1))]
    fields += _group_state(symbol, "Input", inputs) + _group_state(symbol, "Output", outputs)
    return tuple(fields), pin_types


def _declared_slots(device: Mapping[str, str], label: str) -> list[tuple[int, str]]:
    """A slot the definition does not name continues the kind of the one before it."""

    stated = device.get("MaxSlots", "0")
    count = int(stated) if stated.isdigit() else -1
    if not 0 <= count <= MAX_SLOTS or any(
        int(key[len(match[1]):]) > count for key, match in ((key, _CHILD_SLOT.fullmatch(key)) for key in device) if match
    ):
        raise DeviceConstructionError("DEVICE-SLOTS", f"{label} declares slots outside its slot count")
    slots, kind = [], None
    for number in range(1, count + 1):
        kind = device.get(f"Expand{number}", kind)
        if kind is None:
            raise DeviceConstructionError("DEVICE-SLOTS", f"{label} names no kind for slot {number}")
        slots.append((number, kind))
    return slots


def _slot_settings(slot: Mapping[str, str]) -> dict[str, list[str]]:
    """Each setting of a slot class: its default, then the values it takes."""

    settings: dict[str, list[str]] = {}
    for key, value in slot.items():
        if _SLOT_PROPERTY.fullmatch(key):
            name, _, rest = value.partition(",")
            settings[name] = rest.split(",")
    return settings


def _port_record(slot: Mapping[str, str], stated: Mapping[str, str], label: str) -> tuple[tuple[str, str], ...]:
    properties = _slot_settings(slot)
    fields: list[tuple[str, str]] = [("ObjTp", "Cm")]
    known = set()
    for name, bound in PORT_FIELDS:
        if bound is None:
            default, allowed = PORT_UNBOUNDED[name][0], PORT_UNBOUNDED[name]
        elif bound in properties:
            default, allowed = properties[bound][0], [item for item in properties[bound][1:] if item]
        else:
            continue
        known.add(name)
        value = stated.get(name, default)
        if value != default and value not in allowed:
            raise DeviceConstructionError("DEVICE-PORT-SETTING", f"{label} does not take {name}={value!r}")
        fields.append((name, value))
    if set(stated) - known:
        raise DeviceConstructionError("DEVICE-PORT-SETTING", f"{label} has no setting {sorted(set(stated) - known)}")
    return tuple(fields)


def _check_unsymbolled(slot: Mapping[str, str], parent: Mapping[str, str], name: str, chosen: NodeChoices, label: str) -> None:
    """Without a symbol a device states none of its slot's settings, so each must take one value only or be a range that a
    constant of the same name on its parent states."""

    if chosen != NodeChoices(chosen.name):
        raise DeviceConstructionError("DEVICE-SYMBOL", f"the {name} at {label} has no symbol: state no lists, pins or parameters for it")
    declared = parent.get("NumFixedParams", "0")
    stated = set(constant_parameters(parent, int(declared) if declared.isdigit() else 0).values())
    unstated = sorted(
        setting for setting, (default, *allowed) in _slot_settings(slot).items()
        if set(filter(None, allowed)) - {default}
        or (_RANGE.match(default) and not (default == CONSTANT_RANGE and setting in stated)))
    if unstated:
        raise DeviceConstructionError("DEVICE-PORT-SETTING", f"the {name} at {label} has no symbol to state {', '.join(unstated)} with")


def construct_device_tree(
    definitions: DeviceDefinitions,
    root: EthernetDeviceChoices,
    children: Mapping[tuple[int, ...], NodeChoices] | None = None,
    slots: Mapping[tuple[int, ...], PortDeviceChoices | None] | None = None,
) -> DeviceNodeConstruction:
    """Use root-relative slot paths to place fixed and configurable children unambiguously."""

    children, slots = dict(children or {}), dict(slots or {})
    device, symbol = _paired_definition(definitions, root.code)
    if symbol.get("Name") != root.model:
        raise DeviceConstructionError("DEVICE-MODEL", f"device {root.code} is a {symbol.get('Name')!r}, not {root.model!r}")
    if root.slot_name not in _occupied(device):
        raise DeviceConstructionError("DEVICE-SLOT-INCOMPATIBLE", f"a {root.model} does not occupy a {root.slot_name} slot")
    unknown = sorted(set(root.records) - {"Db", "Cs"})
    if unknown:
        raise DeviceConstructionError("DEVICE-RECORDS", f"records {unknown} are not optional records of an Ethernet device")
    visited: set[tuple[int, ...]] = set()
    chosen_slots: set[tuple[int, ...]] = set()

    def slot_definition(name: str, label: str) -> Mapping[str, str]:
        found = definitions.slots.get(name, ())
        if len(found) != 1 or not found[0].get("Code", "").isdigit():
            raise DeviceConstructionError("DEVICE-SLOT-UNRESOLVED", f"{label} is a {name!r} slot, which the tables do not define once")
        if found[0].get("AddressFormat") not in DECIMAL_ADDRESS_FORMATS:
            raise DeviceConstructionError("DEVICE-SLOT-ADDRESS", f"the address format of a {name!r} slot is unproven")
        return found[0]

    def node(
        device: Mapping[str, str], symbol: Mapping[str, str] | None, path: tuple[int, ...], name: str, slot_code: str | None,
        address: str, choices: NodeChoices, records: Mapping[str, tuple[tuple[str, str], ...]],
    ) -> DeviceNodeConstruction:
        label = "the device" if not path else "slot " + "/".join(map(str, path))
        visited.add(path)
        if len(path) > MAX_TREE_DEPTH or len(visited) > MAX_TREE_DEVICES:
            raise DeviceConstructionError("DEVICE-TREE-SIZE", "the device tree is deeper or larger than a tree this constructor proves")
        if "SbObjRev" in device:
            raise DeviceConstructionError("DEVICE-TREE-UNPROVEN", f"{label} carries a sub-object revision")
        built: list[SlotConstruction] = []
        for number, kind in _declared_slots(device, label):
            here = (*path, number)
            where = "slot " + "/".join(map(str, here))
            slot = slot_definition(kind, where)
            fixed, occupant = fixed_child(definitions, device, number, kind), None
            slot_address = f"{number:02d}"
            if fixed is not None:
                codes = definitions.device_names.get(fixed, ())
                if len(codes) != 1:
                    raise DeviceConstructionError("DEVICE-CHILD-UNRESOLVED", f"{where} names {fixed!r}, which {len(codes)} devices answer")
                child, child_symbol = definitions.devices[codes[0]], _child_symbol(definitions, codes[0])
                if kind not in _occupied(child):
                    raise DeviceConstructionError("DEVICE-SLOT-INCOMPATIBLE", f"a {fixed} does not occupy the {kind} at {where}")
                chosen = children.get(here, NodeChoices())
                if child_symbol is None:
                    _check_unsymbolled(slot, symbol or {}, fixed, chosen, where)
                occupant = node(child, child_symbol, here, chosen.name or child.get("InstanceName") or child["Name"],
                                slot["Code"], slot_address, chosen, {})
            elif kind not in RESERVED_SLOTS:
                if here not in slots:
                    raise DeviceConstructionError(
                        "DEVICE-SLOT-UNCHOSEN", f"{where} is a {kind}: name the device it holds, or null to leave it empty",
                        (here, "slot", None))
                chosen_slots.add(here)
                placed = slots[here]
                if placed is not None:
                    if slot.get("Transport") != SERIAL_TRANSPORT:
                        raise DeviceConstructionError("DEVICE-SLOT-TRANSPORT", f"{where} is a {kind}: only a serial port takes a device")
                    child, child_symbol = _paired_definition(definitions, placed.code)
                    if child_symbol.get("Name") != placed.model:
                        raise DeviceConstructionError(
                            "DEVICE-MODEL", f"device {placed.code} is a {child_symbol.get('Name')!r}, not {placed.model!r}")
                    if kind not in _occupied(child):
                        raise DeviceConstructionError("DEVICE-SLOT-INCOMPATIBLE", f"a {placed.model} does not occupy the {kind} at {where}")
                    if declares_slots(definitions, placed.code):
                        raise DeviceConstructionError("DEVICE-CHILD-SLOTS", f"device {placed.code} declares slots of its own")
                    occupant = node(child, child_symbol, here, placed.node.name or child.get("InstanceName") or child["Name"],
                                    slot["Code"], slot_address, placed.node, {"Cm": _port_record(slot, placed.port, where)})
            fields = [("ObjTp", "Dv"), ("Nm", kind), ("ObjVer", slot.get("ObjVer", "1")), ("SlC", slot["Code"]), ("DvF", "Sl")]
            if slot.get("AllowChild") == "Yes":
                fields.append(("SlF", "Ex"))
            built.append(SlotConstruction(number, slot_address, (*fields, ("DvVr", definitions.device_release)), occupant))
        fields = [("ObjTp", "Dv"), ("Nm", name), ("DvC", device["Code"]), ("ObjVer", device.get("ObjVer", "1"))]
        if slot_code is not None:
            fields.append(("SlC", slot_code))
        fields += [("DvVr", definitions.device_release), ("Ad", address), ("RelStat", device.get("CDSReleaseStatus", "Release"))]
        if "CDSProdLine" in device:
            fields.append(("ProdLine", device["CDSProdLine"]))
        comment = root.comment if not path and root.comment is not None else name
        symbol_fields, pin_types = ((), {}) if symbol is None else _tree_symbol(definitions, symbol, comment, choices, label, path)
        return DeviceNodeConstruction(path, tuple(fields), symbol_fields, records, pin_types, tuple(built))

    description = [("Whc", "3"), ("Mnf", "Crestron"), ("Mdl", device.get("Name", root.model))]
    if root.type_label is not None:
        _type_label(device, root.code, root.type_label, root.records)
        description.append(("Tpe", root.type_label))
    records: dict[str, tuple[tuple[str, str], ...]] = {
        "Et": (("ObjTp", "Et"), ("IPM", DEFAULT_MASK), ("IPA", root.address or device.get("DefaultIP", DEFAULT_ADDRESS))),
    }
    if "Db" in root.records:
        records["Db"] = (("ObjTp", "Db"), *description)
    if "Cs" in root.records:
        records["Cs"] = (("ObjTp", "Cs"),)
    tree = node(device, symbol, (), root.name, None, root.ip_id,
                NodeChoices(root.name, root.inputs, root.outputs, root.pins or {}, root.parameters or {}), records)
    for stated, known, code, noun in ((children, visited - chosen_slots, "DEVICE-CHILD-UNKNOWN", "fixed child"),
                                      (slots, chosen_slots, "DEVICE-SLOT-UNKNOWN", "configurable slot")):
        missing = sorted(set(stated) - known)
        if missing:
            raise DeviceConstructionError(code, f"the tree has no {noun} at " + ", ".join("/".join(map(str, p)) for p in missing))
    return tree


def least_device_choices(
    definitions: DeviceDefinitions, code: int, model: str, slot_name: str, name: str = "",
) -> tuple[EthernetDeviceChoices, dict[tuple[int, ...], NodeChoices], dict[tuple[int, ...], None], Mapping[str, str]]:
    """The least choices the route completes, binding the first position of each side; any other refusal is the route's."""

    _, symbol = _paired_definition(definitions, code)
    sizes = []
    for direction in ("Input", "Output"):
        least = _least_sizes(symbol, direction)
        if not sum(least):
            try:
                _bounded(symbol, direction, 0, 1)
                least = (1, 0, 0)
            except DeviceConstructionError:
                pass
        sizes.append(least)
    pins = {key: handle for handle, (key, side) in enumerate((("I1", sizes[0]), ("O1", sizes[1])), 1) if sum(side)}
    root = EthernetDeviceChoices(code, model, name, "", slot_name, sizes[0], sizes[1], pins=pins, parameters={})
    children: dict[tuple[int, ...], NodeChoices] = {}
    slots: dict[tuple[int, ...], None] = {}
    for _ in range(4 * MAX_TREE_DEVICES):
        try:
            built = (construct_device_tree(definitions, root, children, slots) if declares_slots(definitions, code)
                     else construct_ethernet_device(definitions, root))
            return root, children, slots, built.pin_types
        except DeviceConstructionError as exc:
            if exc.choice is None:
                raise
            path, key, value = exc.choice
            if key == "slot":
                slots[path] = value
            elif path:
                children[path] = replace(children.get(path, NodeChoices()), **{key: value})
            else:
                root = replace(root, **{key: value})
    raise DeviceConstructionError("DEVICE-TREE-SIZE", "the device tree is larger than a tree this constructor proves")


def _occupied(device: Mapping[str, str]) -> set[str]:
    return {value for key, value in device.items() if _OCCUPY.fullmatch(key)}


def saved_list_sizes(block: Mapping[str, Any]) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    def number(key: str) -> int:
        value = block.get(key)
        return int(value) if isinstance(value, str) and value.isdigit() else 0

    first, second, outputs = number("n1I"), number("n2I"), number("n1O")
    return ((first, second, number("mI") - first - second),
            (outputs, number("mO") - outputs, number("tO") - number("mO")))
