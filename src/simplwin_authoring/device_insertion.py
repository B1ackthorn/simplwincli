from __future__ import annotations

from typing import Any, Mapping

from simpl_compiler.dataset.snapshot import IODEV_ROLE, SYMLIB2_ROLE, SYMLIB_ROLE, DatasetSnapshot
from simpl_compiler.encoder_support import validate_constant_literal
from simpl_compiler.table_route import TABLE_SNAPSHOT_ROLE
from simplwin_catalog.device_construction import (
    DeviceConstructionError,
    DeviceDefinitions,
    DeviceNodeConstruction,
    EthernetDeviceChoices,
    NodeChoices,
    PortDeviceChoices,
    constant_parameters,
    construct_device_tree,
    construct_ethernet_device,
    declares_slots,
)
from smw_parser.device_tree import (
    SIGNAL_TYPE_CODES,
    DeviceTreeError,
    EthernetDeviceRoot,
    _find_slot,
    encode_handles,
    ethernet_card,
    import_subtrees,
    normalize_ip_id,
    validate_address,
)
from smw_parser.parse_smw import RawBlock, RawDocument

from .contracts import DeviceNodeChoicesV20, InsertDeviceOperationV20

_CARD, _SLOT, _DEVICE, _SYMBOL = "1", "2", "3", "2"
_RECORD_FIELDS = (("CmH", "Cm"), ("DbH", "Db"), ("CsH", "Cs"), ("EtH", "Et"))
#: The editor writes a device's empty slots of one kind as blocks of at most this many.
SLOT_RUN = 501


def locked_device_definitions(context: Any, store: Any) -> DeviceDefinitions:
    if TABLE_SNAPSHOT_ROLE not in context.snapshots:
        raise DeviceConstructionError(
            "DEVICE-TABLES", "inserting a device needs a project lock that declares the installed tables")
    resolved = next(item for item in context.lock.snapshots if item.role == TABLE_SNAPSHOT_ROLE)
    snapshot = DatasetSnapshot(store, context.snapshots[TABLE_SNAPSHOT_ROLE], expected_snapshot_sha256=resolved.sha256)
    role = next((role for role in (SYMLIB2_ROLE, SYMLIB_ROLE) if snapshot.has_role(role)), None)
    if role is None or not snapshot.has_role(IODEV_ROLE):
        raise DeviceConstructionError("DEVICE-TABLES", "the locked tables hold no device and symbol definitions")
    return DeviceDefinitions.from_tables(snapshot.read_bytes(IODEV_ROLE), snapshot.read_bytes(role))


def _after(pairs: list[tuple[str, str]], key: str, items: list[tuple[str, str]]) -> None:
    position = [name for name, _ in pairs].index(key) + 1
    pairs[position:position] = items


class _Signals:
    def __init__(self) -> None:
        self.handles: dict[str, int] = {}
        self.types: dict[str, str] = {}
        self.driven: set[str] = set()

    def bind(self, inputs: Mapping[str, Any], outputs: Mapping[str, Any]) -> dict[str, int]:
        for item in outputs.values():
            if item.signal.casefold() in self.driven:
                raise DeviceTreeError("DT-SIGNAL-DRIVERS", "two outputs of the inserted device drive one signal")
            self.driven.add(item.signal.casefold())
        return {key: self.handles.setdefault(item.signal, len(self.handles) + 1)
                for key, item in (*inputs.items(), *outputs.items())}

    def check(self, bindings: Mapping[str, Any], pin_types: Mapping[str, str]) -> None:
        for key, item in bindings.items():
            if pin_types[key] != item.signal_type or self.types.setdefault(item.signal, item.signal_type) != item.signal_type:
                raise DeviceConstructionError(
                    "DEVICE-PIN-TYPE", f"{key} is a {pin_types[key]} position, bound as {item.signal_type}")

    def blocks(self) -> list[RawBlock]:
        return [RawBlock([("ObjTp", "Sg"), ("H", str(handle)), ("Nm", name),
                          *((("SgTp", SIGNAL_TYPE_CODES[self.types[name]]),) if SIGNAL_TYPE_CODES[self.types[name]] else ())])
                for name, handle in self.handles.items()]


def _node_choices(stated: DeviceNodeChoicesV20, signals: _Signals) -> NodeChoices:
    return NodeChoices(stated.name, stated.input_lists, stated.output_lists,
                       signals.bind(stated.inputs, stated.outputs), stated.parameters)


def _check_constants(definitions: DeviceDefinitions, node: DeviceNodeConstruction) -> None:
    """A child without a symbol has only its parent's constants to be set by. The build drops a blank one and writes one
    past 16 bits as stated, so neither is accepted."""

    if all(item.occupant is None or item.occupant.symbol for item in node.slots):
        return
    fields = dict(node.symbol)
    symbol = definitions.symbols[int(fields["SmC"])]
    for key, cue in constant_parameters(symbol, int(fields.get("mP", "0"))).items():
        try:
            validate_constant_literal(fields[key])
        except ValueError as exc:
            raise DeviceConstructionError("DEVICE-PARAMETERS", f"{key} {cue} of device {dict(node.device)['DvC']}: {exc}") from None


def _lay_out(tree: DeviceNodeConstruction) -> tuple[list[RawBlock], list[RawBlock], list[RawBlock]]:
    """Match the editor's handle order, grouping empty slots of the same kind in one block."""

    devices: list[tuple[int, RawBlock]] = []
    symbols: list[RawBlock] = []
    records: list[RawBlock] = []
    counters = {"Dv": int(_SLOT), "Sm": 1, **{kind: 0 for _, kind in _RECORD_FIELDS}}

    def take(kind: str) -> int:
        counters[kind] += 1
        return counters[kind]

    def place(node: DeviceNodeConstruction, parent_slot: int, parent_symbol: int) -> int:
        handle, symbol_handle = take("Dv"), take("Sm") if node.symbol else 0
        fields = list(node.device)
        _after(fields, "Nm", [("H", str(handle)), ("PrH", str(parent_slot))])
        if node.symbol:
            _after(fields, "Ad", [("SmH", str(symbol_handle))])
        for field, kind in _RECORD_FIELDS:
            if kind in node.records:
                number = take(kind)
                fields.append((field, str(number)))
                head, *rest = node.records[kind]
                records.append(RawBlock([head, ("H", str(number)), ("DvH", str(handle)), *rest]))
        block = RawBlock(fields)
        devices.append((handle, block))
        symbol_block = RawBlock(list(node.symbol))
        if node.symbol:
            _after(symbol_block.pairs, "ObjTp", [("H", str(symbol_handle))])
            _after(symbol_block.pairs, "SmVr", [("DvH", str(handle)), ("PrH", str(parent_symbol))])
            symbols.append(symbol_block)
        slot_handles: list[int] = []
        child_symbols: list[int] = []
        empty: dict[tuple[tuple[str, str], ...], list[tuple[int, str]]] = {}
        for item in node.slots:
            slot_handle = take("Dv")
            slot_handles.append(slot_handle)
            if item.occupant is None:
                empty.setdefault(item.fields, []).append((slot_handle, item.address))
                continue
            head, *rest = item.fields
            name = rest.pop(0)
            if item.occupant.symbol:
                child_symbols.append(counters["Sm"] + 1)
            child = place(item.occupant, slot_handle, symbol_handle)
            devices.append((slot_handle, RawBlock([
                head, name, ("H", str(slot_handle)), ("PrH", str(handle)), *rest, ("Ad", item.address),
                ("mC", "1"), ("C1", str(child))])))
        for fields_of_kind, members in empty.items():
            head, name, *rest = fields_of_kind
            for start in range(0, len(members), SLOT_RUN):
                run = members[start:start + SLOT_RUN]
                devices.append((run[0][0], RawBlock([
                    head, name, ("H", encode_handles([h for h, _ in run])), ("PrH", str(handle)), *rest,
                    ("Ad", ",".join(address for _, address in run))])))
        if slot_handles:
            block.pairs.extend([("mC", str(len(slot_handles))), *((f"C{n}", str(h)) for n, h in enumerate(slot_handles, 1))])
        if child_symbols:
            position = [key for key, _ in symbol_block.pairs].index("Cmn1") + 1
            symbol_block.pairs[position:position] = [
                ("mC", str(len(child_symbols))), *((f"C{n}", str(h)) for n, h in enumerate(child_symbols, 1))]
        return handle

    place(tree, int(_SLOT), 1)
    return [block for _, block in sorted(devices, key=lambda item: item[0])], symbols, records


def insert_ethernet_device(
    document: RawDocument, op: InsertDeviceOperationV20, definitions: DeviceDefinitions, floors: Mapping[str, int],
) -> dict[str, Any]:
    ip_id = normalize_ip_id(op.ip_id)
    card = ethernet_card(document)
    slot, _ = _find_slot(card, ip_id)
    if op.address is not None:
        validate_address(op.address)
    signals = _Signals()
    root = EthernetDeviceChoices(
        op.code, op.model, op.name, ip_id, slot.get("Nm") or "", op.input_lists, op.output_lists,
        address=op.address, pins=signals.bind(op.inputs, op.outputs), parameters=op.parameters, records=op.records,
        type_label=op.type_label)
    if declares_slots(definitions, op.code):
        tree = construct_device_tree(
            definitions, root,
            {path: _node_choices(item, signals) for path, item in sorted(op.children.items())},
            {path: None if item is None else PortDeviceChoices(item.code, item.model, _node_choices(item.node, signals), item.port)
             for path, item in sorted(op.slots.items())})
        stated = {(): (op.inputs, op.outputs), **{path: (item.inputs, item.outputs) for path, item in op.children.items()},
                  **{path: (item.node.inputs, item.node.outputs) for path, item in op.slots.items() if item is not None}}
        nodes, pending = 0, [tree]
        while pending:
            node = pending.pop()
            nodes += 1
            inputs, outputs = stated.get(node.path, ({}, {}))
            signals.check({**inputs, **outputs}, node.pin_types)
            _check_constants(definitions, node)
            pending.extend(item.occupant for item in node.slots if item.occupant is not None)
        devices, symbols, records = _lay_out(tree)
    else:
        if op.children or op.slots:
            raise DeviceConstructionError("DEVICE-CHILD-UNKNOWN", f"device {op.code} declares no slot")
        built = construct_ethernet_device(definitions, root)
        signals.check({**op.inputs, **op.outputs}, built.pin_types)
        nodes = 1
        device = [pair for pair in built.device if pair[0] != "SbObjRev"]
        _after(device, "Nm", [("H", _DEVICE), ("PrH", _SLOT)])
        _after(device, "Ad", [("SmH", _SYMBOL)])
        records = []
        for field, kind in _RECORD_FIELDS:
            if kind in built.records:
                device.append((field, "1"))
                head, *rest = built.records[kind]
                records.append(RawBlock([head, ("H", "1"), ("DvH", _DEVICE), *rest]))
        device += [pair for pair in built.device if pair[0] == "SbObjRev"]
        symbol = list(built.symbol)
        _after(symbol, "ObjTp", [("H", _SYMBOL)])
        _after(symbol, "SmVr", [("DvH", _DEVICE), ("PrH", "1")])
        devices, symbols = [RawBlock(device)], [RawBlock(symbol)]
    donor = RawDocument(blocks=[
        RawBlock([("ObjTp", "Dv"), ("H", _CARD), ("SmH", "1"), ("mC", "1"), ("C1", _SLOT)]),
        RawBlock([("ObjTp", "Dv"), ("Nm", slot.get("Nm") or ""), ("H", _SLOT), ("PrH", _CARD), ("SlC", slot.get("SlC") or ""),
                  ("DvF", "Sl"), ("Ad", ip_id), ("mC", "1"), ("C1", _DEVICE)]),
        *devices,
        RawBlock([("ObjTp", "Sm"), ("H", "1"), ("DvH", _CARD), ("mC", "1"), ("C1", _SYMBOL)]),
        *symbols,
        *records,
        *signals.blocks(),
    ], newline=document.newline, encoding=document.encoding)
    report = import_subtrees(
        document, donor,
        devices=[EthernetDeviceRoot(int(_SYMBOL), ip_id, op.model, ip_id, op.name)],
        unmapped="same-name", reuse_existing_signals=True, keep_donor_addresses=True, handle_floors=floors,
    )
    return {**report, "definitions": {"device_release": definitions.device_release,
                                      "symbol_release": definitions.symbol_release, "device_code": op.code,
                                      **({"devices_constructed": nodes} if nodes > 1 else {})},
            "donor_program_consulted": False}
