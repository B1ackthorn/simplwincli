"""Create an empty control-system program from the installed definition tables, with no program to start from."""

from __future__ import annotations

from dataclasses import dataclass
import difflib
from hashlib import sha256
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence

from simpl_compiler.dataset.snapshot import IODEV_ROLE, SYMLIB2_ROLE, SYMLIB_ROLE, DatasetSnapshot
from simpl_compiler.table_route.files import COMPILER_VERSION
from simpl_compiler.table_route.firmware import header_splus_series
from simpl_compiler.table_route.flatten import CLASS_KEY, FOLDER_CLASS, NUMBERED_HEAD
from simpl_compiler.table_route.io_library import IoLibrary, parse_io_library
from simpl_compiler.table_route.library import SymbolLibrary, TreeEntry, parse_library
from simplwin_catalog.device_construction import (
    MAX_TREE_DEPTH,
    MAX_TREE_DEVICES,
    SERIAL_TRANSPORT,
    SYMBOL_GENERATIONS,
    _SYMBOL_CODE,
    DeviceConstructionError,
    DeviceDefinitions,
    DeviceNodeConstruction,
    NodeChoices,
    SlotConstruction,
    _declared_slots,
    _edges,
    _least_sizes,
    _names_symbol,
    _occupied,
    _port_record,
    _reports_other_sizes,
    _tree_symbol,
)
from simplwin_fsio.files import create_exclusive
from simplwin_fsio.names import windows_cannot_store
from smw_parser.device_tree import encode_handles
from smw_parser.integrity import IntegrityLibrary, require_integrity
from smw_parser.parse_smw import RawBlock, RawDocument
from smw_parser.relabel import LABEL_BOUNDS, printable_label
from smw_parser.roundtrip_lint import require_roundtrip

from .device_insertion import SLOT_RUN, _after

#: The slot class a control system itself occupies.
PROCESSOR_TRANSPORT = "Processor"
#: A device on this transport needs an address record, which no table fills in.
ETHERNET_TRANSPORT = "Ethernet"
#: The compiler class whose programs the table route builds.
NATIVE_COMPILER = "3"
#: By control system series, the ``SymbolCode`` suffixes that may name a device's symbol, in the order they are read.
SYMBOL_SUFFIXES: Mapping[int | None, tuple[str, ...]] = dict(zip((3, 4), SYMBOL_GENERATIONS, strict=True))
#: The control system is always the second device handle; the first is the implied root its ``PrH`` names.
ROOT_DEVICE, RACK_HANDLE = 1, 2
RACK_ADDRESS = "00"
DEFAULT_PROGRAM_ID = "Main"
#: Signature fields known only from programs of one editor version: its short form, and a constant.
SIGNATURE_FORM = ("RelVrs", "IntStrVrs")
#: Header options that neither a table nor an installation states, as the programs in ``examples`` carry them.
HEADER_OPTIONS = {"APg": "1", "FltTmp": "1", "FpCS": "0", "EnType": "0", "ZeroOnIoOk": "0", "SGMethod": "1"}

#: How ``Ad`` writes a slot's place in each address format, as the compiler reads it back.
_ADDRESS_TEXT: Mapping[str, Callable[[int], str]] = {
    "": "{:02d}".format,
    "DECIMALCOMPM1": "{:02d}".format,
    "HEX": "{:02X}".format,
    "HEXM1": lambda place: f"{place - 1:02X}",
    "NONE": lambda place: "None",
}
#: Formats known only from the compiler's reading, not from a saved program.
_DERIVED_ADDRESSES = frozenset({"HEXM1"})
_WRITER_VERSION = re.compile(r"([0-9]+)\.([0-9]{2})(?:[0-9]{2})?\.([0-9]+)")
_DOTTED_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)+")
_PROGRAM_ID = re.compile(r"[A-Za-z0-9_]+")
_SLOT_FIELD = re.compile(r"(Expand|Fixed|DefDev)([1-9][0-9]*)")


class ProgramCreationError(DeviceConstructionError):
    pass


@dataclass(frozen=True)
class EditorVersions:
    """The versions a saved program states that no definition table holds; ``writer`` is the editor's file version."""

    writer: str | None = None
    crestron_database: str | None = None
    device_database: str | None = None


@dataclass(frozen=True)
class ProgramDefinitions:
    devices: DeviceDefinitions
    io: IoLibrary
    library: SymbolLibrary
    versions: EditorVersions = EditorVersions()

    @classmethod
    def from_tables(
        cls, device_table: bytes, symbol_table: bytes, versions: EditorVersions = EditorVersions(),
    ) -> "ProgramDefinitions":
        return cls(DeviceDefinitions.from_tables(device_table, symbol_table), parse_io_library(device_table),
                   parse_library(symbol_table), versions)

    @classmethod
    def from_snapshot(cls, snapshot: DatasetSnapshot) -> "ProgramDefinitions":
        role = next((role for role in (SYMLIB2_ROLE, SYMLIB_ROLE) if snapshot.has_role(role)), None)
        if role is None or not snapshot.has_role(IODEV_ROLE):
            raise ProgramCreationError("DEVICE-TABLES", "the tables snapshot holds no device and symbol definitions")
        return cls.from_tables(snapshot.read_bytes(IODEV_ROLE), snapshot.read_bytes(role),
                               EditorVersions(snapshot.archive_writer_version, *snapshot.declared_databases))


@dataclass(frozen=True)
class ControlSystem:
    """``refusal`` says why the native route builds no program for the model."""

    code: int
    model: str
    series: int | None
    product_line: str | None
    release_status: str | None
    refusal: str | None


@dataclass(frozen=True)
class ProgramConstruction:
    source: bytes
    control_system: ControlSystem
    report: Mapping[str, Any]


def control_systems(definitions: ProgramDefinitions) -> tuple[ControlSystem, ...]:
    """Every control system the device table defines, by model name."""

    classes = {name for name, blocks in definitions.devices.slots.items()
               if any(block.get("Transport") == PROCESSOR_TRANSPORT for block in blocks)}
    if len(classes) != 1:
        raise ProgramCreationError("PROGRAM-RACK-SLOT", f"the device table defines {len(classes)} slot classes for a control system")
    found = []
    for code, device in definitions.devices.devices.items():
        if not classes & _occupied(device):
            continue
        environment = definitions.io.environments.get(code)
        series = header_splus_series({"CnC": str(code)}, definitions.io)
        refusal = None
        if environment is None:
            refusal = "the device table states no compiler environment for it"
        elif environment.get("CompilerType") != NATIVE_COMPILER or series not in SYMBOL_SUFFIXES:
            refusal = (f"the native compiler has no target for compiler class {environment.get('CompilerType')}, "
                       f"rack class {environment.get('CompilerRackType')}")
        found.append(ControlSystem(code, device.get("Name", ""), series, device.get("CDSProdLine"),
                                   device.get("CDSReleaseStatus"), refusal))
    return tuple(sorted(found, key=lambda item: (item.model, item.code)))


def select_control_system(definitions: ProgramDefinitions, model: str) -> ControlSystem:
    """The one control system of exactly this name that the native route builds for."""

    known = control_systems(definitions)
    named = [item for item in known if item.model == model]
    if not named:
        buildable = {item.model.casefold(): item.model for item in known if item.refusal is None}
        near = [buildable[name] for name in difflib.get_close_matches(model.casefold(), buildable, n=5, cutoff=0.5)]
        raise ProgramCreationError("PROGRAM-MODEL-UNKNOWN", f"the device table defines no control system {model!r}"
                                   + (f"; near names: {', '.join(near)}" if near else ""))
    if len(named) > 1:
        raise ProgramCreationError("PROGRAM-MODEL-AMBIGUOUS", f"{model!r} names devices {', '.join(str(item.code) for item in named)}")
    if named[0].refusal is not None:
        raise ProgramCreationError("PROGRAM-MODEL-UNSUPPORTED", f"{model}: {named[0].refusal}")
    return named[0]


def _where(path: tuple[int, ...]) -> str:
    return "slot " + "/".join(map(str, path)) if path else "the control system"


def _read_slots(device: Mapping[str, str], where: str) -> list[tuple[int, str]]:
    """The vendor reads slot fields up to ``MaxSlots``: past it a class is no slot, and a device contradicts the count."""

    count = device.get("MaxSlots", "0")
    read = {}
    for key, value in device.items():
        match = _SLOT_FIELD.fullmatch(key)
        if match and count.isdigit() and int(match[2]) > int(count):
            if match[1] != "Expand":
                raise ProgramCreationError("DEVICE-SLOTS", f"{where} counts {count} slots but states a device for slot {match[2]}")
            continue
        read[key] = value
    return _declared_slots(read, where)


class _Hardware:
    """What the tables place in a control system, resolved before any handle is given out."""

    def __init__(self, definitions: DeviceDefinitions, tree: Mapping[int, TreeEntry], series: int | None) -> None:
        self.definitions = definitions
        self.symbol_keys = [f"SymbolCode{suffix}" for suffix in SYMBOL_SUFFIXES[series]]
        self.entries = {entry.name: code for code, entry in tree.items()}
        #: By device code, the codes of the symbols that name the device, read as loosely as ``symbol_devices`` is.
        self.claimants: dict[int, set[str]] = {}
        for symbol in definitions.symbols.values():
            for device in re.findall(r"\d+", symbol.get("DeviceCode", "")):
                self.claimants.setdefault(int(device), set()).add(symbol["Code"])
        self.placed: list[Mapping[str, str]] = []
        #: The program tree entry that holds the symbol of each top-level slot's card.
        self.owners: dict[int, int] = {}
        self.open_lists: list[str] = []
        self.derived_addresses: list[str] = []

    def _slot(self, name: str, where: str) -> Mapping[str, str]:
        found = self.definitions.slots.get(name, ())
        if len(found) != 1 or not found[0].get("Code", "").isdigit():
            raise ProgramCreationError("DEVICE-SLOT-UNRESOLVED", f"{where} is a {name!r} slot, which the tables do not define once")
        if found[0].get("AddressFormat", "").upper() not in _ADDRESS_TEXT:
            raise ProgramCreationError("DEVICE-SLOT-ADDRESS", f"{where} is a {name!r} slot, whose address format is unproven")
        return found[0]

    def _symbol(self, code: int, device: Mapping[str, str], where: str) -> Mapping[str, str] | None:
        """The symbol for the control system's series. A port without one has its pins on the symbol of the card that holds it."""

        stated = next((device[key] for key in self.symbol_keys if key in device), "0")
        if stated == "0":
            named = self.definitions.symbol_devices
            if _names_symbol(device) or named is None or code in named:
                raise ProgramCreationError("DEVICE-SYMBOL", f"device {code} at {where} names no symbol for this control system's "
                                           "series, but the tables do not show that it has none")
            return None
        symbol = self.definitions.symbols.get(int(stated)) if stated.isdigit() else None
        listed = symbol.get("DeviceCode", "").split(",") if symbol is not None else []
        if symbol is None or (str(code) not in listed and listed != ["0"]):
            raise ProgramCreationError("DEVICE-SYMBOL", f"device {code} at {where} and its symbol do not name each other")
        # A symbol for no one device confirms nothing: one for this device is its rival, unless the device names that for another series.
        own = {value for key, value in device.items() if _SYMBOL_CODE.fullmatch(key)}
        if str(code) not in listed and self.claimants.get(code, set()) - own:
            raise ProgramCreationError("DEVICE-SYMBOL", f"device {code} at {where} names a symbol for no one device, but a symbol it "
                                       "does not name is for that device")
        if _reports_other_sizes(symbol):
            raise ProgramCreationError(
                "DEVICE-LIST-SIZE", f"the symbol of device {code} at {where} reports list sizes other than those it declares")
        return symbol

    def _symbol_fields(self, symbol: Mapping[str, str], name: str, path: tuple[int, ...]) -> tuple[tuple[str, str], ...]:
        """Every list at the least size its definition allows, every parameter at its stated default."""

        sizes = {side: _least_sizes(symbol, side) for side in ("Input", "Output")}
        bounds = [(size, *_edges(symbol, side, position)[1:]) for side, least in sizes.items() for position, size in enumerate(least)]
        # A stated least size with no readable greatest one leaves the list open too.
        if any(int(high) > size if high is not None and high.isdigit() else (low, high) != (None, None)
               for size, low, high in bounds):
            self.open_lists.append("/".join(map(str, path)))
        count = symbol.get("NumFixedParams", "0")
        parameters = {f"P{n}": self.definitions.parameter_defaults.get(symbol.get(f"Pp{n}", ""), "")
                      for n in range(1, (int(count) if count.isdigit() else 0) + 1)}
        choices = NodeChoices(name, sizes["Input"], sizes["Output"], {}, parameters)
        return _tree_symbol(self.definitions, symbol, name, choices, _where(path), path)[0]

    def control_system(self, code: int) -> DeviceNodeConstruction:
        return self._device(code, (), None, RACK_ADDRESS)

    def _device(self, code: int, path: tuple[int, ...], slot: Mapping[str, str] | None, address: str) -> DeviceNodeConstruction:
        device, where = self.definitions.devices[code], _where(path)
        self.placed.append(device)
        if len(path) > MAX_TREE_DEPTH or len(self.placed) > MAX_TREE_DEVICES:
            raise ProgramCreationError("DEVICE-TREE-SIZE", "the control system holds more devices than this constructor proves")
        if "SbObjRev" in device:
            raise ProgramCreationError("DEVICE-TREE-UNPROVEN", f"{where} carries a sub-object revision, whose place in the record is unproven")
        symbol = self._symbol(code, device, where)
        name = device["Name"]
        fields = [("ObjTp", "Dv"), ("Nm", name), ("DvC", str(code)), ("ObjVer", device.get("ObjVer", "1"))]
        records = {}
        if slot is None:
            if symbol is not None:
                raise ProgramCreationError("DEVICE-TREE-UNPROVEN", f"{where} states a symbol of its own")
        else:
            name = device.get("InstanceName") or name
            fields[1:2] = [("Nm", name)]
            fields.append(("SlC", slot["Code"]))
            if slot.get("Transport") == ETHERNET_TRANSPORT:
                raise ProgramCreationError("DEVICE-SLOT-TRANSPORT", f"{where} holds an Ethernet device, whose address no table states")
            if slot.get("Transport") == SERIAL_TRANSPORT:
                records["Cm"] = _port_record(slot, {}, where)
        fields += [("DvVr", self.definitions.device_release), ("Ad", address), ("RelStat", device.get("CDSReleaseStatus", "Release"))]
        if "CDSProdLine" in device:
            fields.append(("ProdLine", device["CDSProdLine"]))
        symbol_fields = self._symbol_fields(symbol, name, path) if symbol is not None else ()
        slots = self._slots(device, path)
        if slot is not None and symbol is None and any(item.occupant is not None and item.occupant.symbol for item in slots):
            raise ProgramCreationError("DEVICE-SYMBOL", f"{where} has no symbol to hold those of its own slots")
        return DeviceNodeConstruction(path, tuple(fields), symbol_fields, records, {}, slots)

    def _slots(self, device: Mapping[str, str], path: tuple[int, ...]) -> tuple[SlotConstruction, ...]:
        built = []
        fixed = None
        for number, kind in _read_slots(device, _where(path)):
            here = (*path, number)
            slot = self._slot(kind, _where(here))
            # A run of fixed slots states its device once, on the slot that states its class.
            if f"Expand{number}" in device or slot.get("Fixed") != "Yes":
                fixed = None
            fixed = device.get(f"Fixed{number}", fixed)
            default = device.get(f"DefDev{number}")
            if (fixed is None and slot.get("Fixed") == "Yes") or (fixed is not None and default is not None):
                stated = "no device" if fixed is None else "both a fixed and a default device"
                raise ProgramCreationError("DEVICE-SLOT-OCCUPANT", f"the device table states {stated} for the {kind} at {_where(here)}")
            layout = slot.get("AddressFormat", "").upper()
            if layout in _DERIVED_ADDRESSES:
                self.derived_addresses.append("/".join(map(str, here)))
            address = _ADDRESS_TEXT[layout](number)
            fields = [("ObjTp", "Dv"), ("Nm", kind), ("ObjVer", slot.get("ObjVer", "1")), ("SlC", slot["Code"]), ("DvF", "Sl")]
            if slot.get("AllowChild") == "Yes":
                fields.append(("SlF", "Ex"))
            fields.append(("DvVr", self.definitions.device_release))
            occupant = None
            if fixed is not None or default is not None:
                code = self._occupant(fixed or default or "", kind, here, listed=fixed is None)
                occupant = self._device(code, here, slot, address)
            built.append(SlotConstruction(number, address, tuple(fields), occupant))
        return tuple(built)

    def _occupant(self, name: str, kind: str, path: tuple[int, ...], *, listed: bool) -> int:
        """A fixed slot can be of a general class its device does not list; a default device must list its slot's."""

        where = _where(path)
        codes = self.definitions.device_names.get(name, ())
        if len(codes) != 1:
            raise ProgramCreationError("DEVICE-CHILD-UNRESOLVED", f"{where} names {name!r}, which {len(codes)} devices answer")
        device = self.definitions.devices[codes[0]]
        if listed and kind not in _occupied(device):
            raise ProgramCreationError("DEVICE-SLOT-INCOMPATIBLE", f"a {name} does not occupy the {kind} at {where}")
        if len(path) == 1 and (symbol := self._symbol(codes[0], device, where)) is not None:
            entry = self.entries.get(symbol.get("ProgramTree", ""))
            if entry is None:
                raise ProgramCreationError("PROGRAM-TREE-ROOT", f"the symbol at {where} names no entry of the program tree")
            self.owners[path[0]] = entry
        return codes[0]


def _root_symbols(definitions: ProgramDefinitions) -> dict[int, Mapping[str, str]]:
    """The symbol heading each program tree entry.

    An entry that numbers logic is headed by the folder symbol that names it as its own tree; every other entry by the
    one folder symbol that neither holds children by declaration nor stands for a connection.
    """

    folders = [symbol for symbol in definitions.devices.symbols.values()
               if symbol.get(CLASS_KEY) == FOLDER_CLASS and "VirtualCnx" not in symbol]
    plain = [symbol for symbol in folders if "AllowChild" not in symbol]
    roots = {}
    for code, entry in sorted(definitions.library.tree.items()):
        named = [symbol for symbol in folders if f"{entry.tag}-" == NUMBERED_HEAD
                 and symbol.get("AllowChild") == "Yes" and symbol.get("ProgramTree") == entry.name]
        choices = named or plain
        if len(choices) != 1:
            raise ProgramCreationError("PROGRAM-TREE-ROOT", f"{len(choices)} symbols could head the {entry.name!r} tree")
        roots[code] = choices[0]
    if not any("AllowChild" in symbol for symbol in roots.values()):
        raise ProgramCreationError("PROGRAM-TREE-ROOT", "no program tree entry holds logic")
    return roots


def _numbered(handles: Sequence[int]) -> list[tuple[str, str]]:
    return [("mC", str(len(handles))), *((f"C{n}", str(handle)) for n, handle in enumerate(handles, 1))] if handles else []


def _root_block(entry: TreeEntry, symbol: Mapping[str, str], release: str, children: Sequence[int]) -> RawBlock:
    # The editor saves each variable list of a root with one empty position.
    inputs, outputs, parameters = (f"MaxVariable{side}s" in symbol for side in ("Input", "Output", "Param"))
    return RawBlock([
        ("ObjTp", "Sm"), ("H", str(entry.code)), ("SmC", symbol["Code"]), ("Nm", entry.name), ("ObjVer", symbol.get("ObjVer", "1")),
        ("SmVr", release), ("CF", "2"), *([("n1I", "1")] * inputs), *([("n1O", "1")] * outputs), *_numbered(children),
        *([("mI", "1")] * inputs), *([("mO", "1"), ("tO", "1")] * outputs), *([("mP", "1"), ("P1", "")] * parameters),
    ])


def _lay_out(
    rack: DeviceNodeConstruction, owners: Mapping[int, int], first_symbol: int,
) -> tuple[list[RawBlock], list[RawBlock], list[RawBlock], dict[int, list[int]]]:
    """Number everything in the editor's order: device blocks, port records, symbols, and each root's child symbols."""

    devices: list[tuple[int, RawBlock]] = []
    ports: list[RawBlock] = []
    symbols: list[RawBlock] = []
    cards: dict[int, list[int]] = {}
    counters = {"Dv": RACK_HANDLE - 1, "Cm": 0, "Sm": first_symbol - 1}

    def take(kind: str) -> int:
        counters[kind] += 1
        return counters[kind]

    def place(node: DeviceNodeConstruction, parent_slot: int, parent_symbol: int) -> int:
        handle = take("Dv")
        symbol_handle = take("Sm") if node.symbol else None
        block, symbol = RawBlock(list(node.device)), RawBlock(list(node.symbol))
        devices.append((handle, block))
        _after(block.pairs, "Nm", [("H", str(handle)), ("PrH", str(parent_slot))])
        if symbol_handle is not None:
            symbols.append(symbol)
            _after(block.pairs, "Ad", [("SmH", str(symbol_handle))])
            _after(symbol.pairs, "ObjTp", [("H", str(symbol_handle))])
            _after(symbol.pairs, "SmVr", [("DvH", str(handle)), ("PrH", str(parent_symbol))])
        if "Cm" in node.records:
            port = take("Cm")
            head, *settings = node.records["Cm"]
            block.pairs.append(("CmH", str(port)))
            ports.append(RawBlock([head, ("H", str(port)), ("DvH", str(handle)), *settings]))
        slot_handles: list[int] = []
        child_symbols: list[int] = []
        empty: dict[tuple[tuple[str, str], ...], list[tuple[int, str]]] = {}
        for item in node.slots:
            slot_handle = take("Dv")
            slot_handles.append(slot_handle)
            if item.occupant is None:
                empty.setdefault(item.fields, []).append((slot_handle, item.address))
                continue
            holder = symbol_handle if symbol_handle is not None else owners.get(item.number, 0)
            if item.occupant.symbol:
                (child_symbols if node.symbol else cards.setdefault(holder, [])).append(counters["Sm"] + 1)
            child = place(item.occupant, slot_handle, holder)
            head, name, *rest = item.fields
            devices.append((slot_handle, RawBlock([
                head, name, ("H", str(slot_handle)), ("PrH", str(handle)), *rest, ("Ad", item.address), *_numbered([child])])))
        for (head, name, *rest), members in empty.items():
            for start in range(0, len(members), SLOT_RUN):
                run = members[start:start + SLOT_RUN]
                devices.append((run[0][0], RawBlock([
                    head, name, ("H", encode_handles([h for h, _ in run])), ("PrH", str(handle)), *rest,
                    ("Ad", ",".join(address for _, address in run))])))
        block.pairs.extend(_numbered(slot_handles))
        if child_symbols:
            _after(symbol.pairs, "Cmn1", _numbered(child_symbols))
        return handle

    place(rack, ROOT_DEVICE, 0)
    return [block for _, block in sorted(devices, key=lambda item: item[0])], ports, symbols, cards


def _signature(versions: EditorVersions, placed: Sequence[Mapping[str, str]]) -> RawBlock:
    missing = [name for name, value in vars(versions).items() if value is None]
    if missing:
        raise ProgramCreationError("PROGRAM-VERSIONS", f"the installation declares no {' or '.join(missing)} version")
    writer = _WRITER_VERSION.fullmatch(versions.writer or "")
    if writer is None or not all(_DOTTED_VERSION.fullmatch(value) for value in vars(versions).values()):
        raise ProgramCreationError("PROGRAM-VERSIONS", "the installation declares a malformed editor or database version")
    try:
        editor = max(tuple(int(part) for part in item["SMWRev"].split(".")) for item in placed if "SMWRev" in item)
        table = max(int(item["TIORev"]) for item in placed if "TIORev" in item)
    except ValueError:
        raise ProgramCreationError("PROGRAM-VERSIONS", "the devices state no readable minimum editor and table versions") from None
    return RawBlock([
        ("ObjTp", "FSgntr"), ("Sgntr", "SimplWindow"), ("RelVrs", ".".join(writer.groups())), ("IntStrVrs", "2"),
        ("MinSMWVrs", ".".join(map(str, editor))), ("MinTIOVrs", str(table)), ("SavedBy", f"SMW{versions.writer}")])


def _program_id(stated: str | None, environment: Any) -> str:
    chosen = stated if stated is not None else environment.get("DefaultProgramIdTag", DEFAULT_PROGRAM_ID)
    bound = environment.get("MaxPITSize", "")
    if not bound.isdigit() or len(chosen) > int(bound) or not _PROGRAM_ID.fullmatch(chosen):
        raise ProgramCreationError("PROGRAM-ID-TAG", f"{chosen!r} is not letters, digits and underscores within the "
                                   f"{bound or 'unstated'} characters the control system allows a program ID tag")
    return chosen


def construct_program(
    definitions: ProgramDefinitions, model: str, file_name: str, *, programmer: str | None = None, dealer: str | None = None,
    system: str | None = None, program_id: str | None = None,
) -> ProgramConstruction:
    """The source of an empty program for ``model``: its hardware as the tables fix it, and the empty program tree.

    A refusal is a ``ValueError`` with a stable ``code``. ``report["unproven"]`` names, by slot path or field, each value
    written where neither the tables nor the installation state one.
    """

    rack = select_control_system(definitions, model)
    if windows_cannot_store(file_name) or not file_name.casefold().endswith(".smw") or not file_name[:-4].strip():
        raise ProgramCreationError("PROGRAM-FILE-NAME", f"{file_name!r} is not a plain .smw file name")
    file_label, *labels = [(field, printable_label(value, f"Hd {field}", LABEL_BOUNDS["Hd", field])) for field, value in (
        ("PrNm", file_name), ("PgmNm", programmer), ("DlrNm", dealer), ("CltNm", system)) if value is not None]
    environment = definitions.io.environments[rack.code]
    tag = _program_id(program_id, environment)
    tree, versions = definitions.library.tree, definitions.versions
    roots = _root_symbols(definitions)
    hardware = _Hardware(definitions.devices, tree, rack.series)
    node = hardware.control_system(rack.code)
    signature = _signature(versions, hardware.placed)
    devices, ports, symbols, cards = _lay_out(node, hardware.owners, max(tree) + 1)
    device_release, symbol_release = definitions.devices.device_release, definitions.devices.symbol_release
    *options, graphics = HEADER_OPTIONS.items()
    header = RawBlock([
        ("ObjTp", "Hd"), ("CnC", str(rack.code)), ("CnH", str(RACK_HANDLE)), ("S0Nd", "1"), ("S1Nd", "2"), ("SLNd", "3"),
        file_label, ("CmVr", COMPILER_VERSION), ("DbVr", versions.crestron_database or ""), ("DvcDbVr", versions.device_database or ""),
        *labels, ("SmVr", symbol_release), ("DvVr", device_release), *((f"TpN{code}", str(code)) for code in sorted(tree)),
        *options, ("PIT", tag), graphics, ("Cmn1", "\\\\"),
    ])
    document = RawDocument(blocks=[
        RawBlock([("Version", "1")]), signature, header, *devices, *ports,
        *(_root_block(tree[code], symbol, symbol_release, cards.get(code, ())) for code, symbol in roots.items()), *symbols])
    require_roundtrip(document)
    require_integrity(document, library=IntegrityLibrary(definitions.library.symbols, definitions.io.devices, definitions.io.slots))
    source = document.to_bytes()
    unproven = {
        "variable-list-size": hardware.open_lists, "slot-address-format": hardware.derived_addresses, "signature-field": [*SIGNATURE_FORM],
        "header-field": [*HEADER_OPTIONS, *(["PIT"] if program_id is None and environment.get("DefaultProgramIdTag") is None else [])],
    }
    return ProgramConstruction(source, rack, {
        "control_system": {"code": rack.code, "model": rack.model, "series": rack.series},
        "definitions": {"device_release": device_release, "symbol_release": symbol_release},
        "devices_constructed": len(hardware.placed), "symbols_constructed": len(roots) + len(symbols),
        "unproven": {name: places for name, places in unproven.items() if places},
        "donor_program_consulted": False, "source_sha256": sha256(source).hexdigest(),
    })


def create_program(definitions: ProgramDefinitions, model: str, destination: Path, **choices: str | None) -> ProgramConstruction:
    """Write a new program to ``destination``, which must not exist."""

    built = construct_program(definitions, model, destination.name, **choices)
    create_exclusive(destination, built.source, mode=0o644)
    return built
