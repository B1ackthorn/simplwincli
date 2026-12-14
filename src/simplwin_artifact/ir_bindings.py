from __future__ import annotations

import re
import struct
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
from typing import TYPE_CHECKING, Any

from smw_parser.parse_smw import SIG_TYPE_MAP, RawDocument

from .diff import _parse_bin, _parse_sig

if TYPE_CHECKING:
    from simplwin_toolchain.ir_inputs import IrExpectation

MAX_BYTES = 64 * 1024 * 1024
PORT_FIELDS = (4, 15, 18, 6, 7, 1, 0, 22)
PORT_WIDTHS = (None, 4, 1, 4, 4, 2, 1, 4)


class IrBindingError(ValueError):
    code = "VA-IR-BINDING"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise IrBindingError(message)


def port_ordinals(record) -> tuple[int, ...]:
    fields = record.fields
    _require(record.kind in (-202, -319) and tuple(f.type_id for f in fields[:8]) == PORT_FIELDS
             and all(width is None or len(f.payload) == width for f, width in zip(fields, PORT_WIDTHS))
             and not record.extra1, "IR port record layout is unsupported")
    count, flag, port, _, timeout, mode, profile = [int.from_bytes(f.payload, "little") for f in fields[1:8]]
    _require((flag, timeout, mode, profile) == (1, 65535, 0, 9471744) and port < 255
             and record.name == f"Port-{port + 1:02d}", "IR port record constants are unsupported")
    tail = fields[8:]
    if record.kind == -319 and tail:
        number = tail[0]
        _require(number.type_id == 50 and len(number.payload) == 4
                 and len(tail) == 1 + 2 * int.from_bytes(number.payload, "little")
                 and all(f.type_id == 49 and len(f.payload) == 16 for f in tail[2::2]),
                 "extended IR port command metadata differs")
        tail = tail[1::2]
    tag = 48 if record.kind == -319 else 2
    _require(all(f.type_id == tag and len(f.payload) == 4 for f in tail)
             and count == (2 if record.kind == -319 else 2 + len(tail))
             and len(record.extra2) == 4 * (2 + len(tail)) and record.extra2[:8] == struct.pack("<II", 1, 0),
             "IR port input or command-reference framing differs")
    return tuple(int.from_bytes(f.payload, "little") for f in tail)


def _integer(row: dict[str, str], key: str) -> int:
    value = row.get(key, "")
    _require(re.fullmatch(r"[1-9][0-9]{0,8}", value) is not None,
             f"IR source {key} requires a positive decimal integer")
    return int(value)


def _table(document: RawDocument, kind: str) -> dict[int, dict[str, str]]:
    result = {}
    ranges = []
    for block in document.blocks:
        if block.obj_type != kind:
            continue
        row = dict(block.pairs)
        _require(len(row) == len(block.pairs), "IR source fields are ambiguous")
        if kind == "Dv" and not row.get("H", "").isdigit():
            for part in row.get("H", "").split(","):
                match = re.fullmatch(r"([1-9][0-9]{0,8})(?:\.([1-9][0-9]{0,8}))?", part)
                _require(match is not None, "IR device handle range is unsupported")
                low, high = int(match[1]), int(match[2] or match[1])
                _require(low <= high, "IR device handle range is unsupported")
                ranges.append((low, high))
            continue
        handle = _integer(row, "H")
        _require(handle not in result, "IR source handle is ambiguous")
        result[handle] = row
    handles = sorted(result)
    for low, high in ranges:
        index = bisect_left(handles, low)
        _require(index == len(handles) or handles[index] > high,
                 "IR device handle overlaps a range")
    return result


def _address(row: dict[str, str]) -> int:
    value = row.get("Ad", "")
    _require(re.fullmatch(r"[0-9A-F]{2}", value) is not None,
             "IR device address is unsupported")
    return int(value, 16)


def _field(record: Any, tag: int) -> int:
    fields = [field for field in record.fields if field.type_id == tag]
    _require(len(fields) == 1 and len(fields[0].payload) == 4,
             "IR parent record field is absent or ambiguous")
    return int.from_bytes(fields[0].payload, "little")


def _child(parent: dict[str, str], handle: int) -> None:
    count = _integer(parent, "mC")
    _require(count <= 65535, "IR source device child count exceeds its bound")
    _require(sum(parent.get(f"C{i}") == str(handle) for i in range(1, count + 1)) == 1,
             "IR source device parent does not uniquely declare its child")


def verify_ir_bindings(
    expectation: IrExpectation, *, compiled_bin: bytes, signal_table: bytes,
    commands: tuple[bytes, ...], device_map: bytes | None = None,
) -> dict[str, Any]:
    """Verify command links and leaf addresses; device routing remains unproved."""
    source = expectation.source
    _require(all(0 < len(blob) <= MAX_BYTES for blob in (source, compiled_bin, signal_table)),
             "IR binding input is empty or exceeds its bound")
    _require(sha256(source).hexdigest() == expectation.source_sha256,
             "IR binding source differs from the locked expectation")
    document = RawDocument.parse_bytes(source)
    symbols = _table(document, "Sm")
    signals = _table(document, "Sg")
    devices = _table(document, "Dv")
    names = Counter(row.get("Nm") for row in signals.values())
    runtime = defaultdict(list)
    addresses = Counter()
    for name, low, high, marker in _parse_sig(signal_table):
        address = low | high << 16
        runtime[name].append((address, marker))
        addresses[address] += 1
    records = _parse_bin(compiled_bin)
    _require(records[0].kind == 31 and records[0].name == "LeadingREM",
             "IR BIN leading record is unsupported")
    ports = {}
    by_inputs = defaultdict(list)
    for record in records:
        if record.kind not in (-202, -319):
            continue
        references = port_ordinals(record)
        port, parent = (_field(record, tag) for tag in (6, 7))
        _require(0 < parent < record.index and records[parent].kind == -203,
                 "IR port parent is not an earlier IR slot record")
        inputs = struct.unpack(f"<{len(references) + 2}I", record.extra2)
        _require(all(index < len(commands) for index in references),
                 "IR port command reference is out of range")
        port_row = (record, port + 1, parent, inputs[2:], references)
        ports[record.index] = port_row
        by_inputs[(port + 1, inputs[2:])].append(port_row)
    grouped = defaultdict(list)
    for command in expectation.commands:
        grouped[command.symbol_handle].append(command)
    for handle in expectation.active_symbols:
        grouped.setdefault(handle, [])
    indices_by_symbol = {}
    mapping = defaultdict(list)
    if device_map is not None:
        _require(len(device_map) <= MAX_BYTES and len(device_map) % 8 == 0, "invalid IR device map")
        for handle, index in struct.iter_unpack("<II", device_map):
            mapping[handle].append(index)
            if handle in grouped:
                _require(handle not in indices_by_symbol and index in ports, "ambiguous IR device map")
                indices_by_symbol[handle] = index
        _require(indices_by_symbol.keys() == grouped.keys(), "IR device map lacks a declared symbol")
    used, references, verified = set(), [], []
    for handle, selected in grouped.items():
        selected.sort(key=lambda command: command.input_pin)
        symbol = symbols.get(handle, {})
        _require(symbol.get("SmC") == "107", "IR source symbol is absent")
        device = devices.get(_integer(symbol, "DvH"), {})
        _require(device.get("SmH") == str(handle), "IR source device binding differs")
        port_address = _address(device)
        expected_inputs = []
        for command in selected:
            signal = signals.get(_integer(symbol, f"I{command.input_pin}"), {})
            name = signal.get("Nm", "")
            _require(bool(name) and not name.startswith("::") and names[name] == 1
                     and SIG_TYPE_MAP.get(signal.get("SgTp")) == "digital",
                     "IR source signal is absent, ambiguous or not digital")
            matches = runtime[sha256(name.encode("utf-8")).hexdigest()]
            _require(len(matches) == 1 and matches[0][0] >= 32
                     and matches[0][1] & 255 == 0 and addresses[matches[0][0]] == 1,
                     "IR runtime signal is absent, ambiguous or not digital")
            expected_inputs.append(matches[0][0])
        matches = by_inputs[(port_address, tuple(expected_inputs))]
        if device_map is not None:
            matches = [row for row in matches if row[0].index == indices_by_symbol[handle]]
        _require(len(matches) == 1 and matches[0][0].index not in used,
                 "IR source signals do not identify one compiled port")
        record, _, parent_index, _, indices = matches[0]
        parent_symbol = symbols.get(_integer(symbol, "PrH"), {})
        parent_device = devices.get(_integer(parent_symbol, "DvH"), {})
        _require(parent_device.get("SmH") == parent_symbol.get("H"),
                 "IR source slot binding differs")
        container = devices.get(_integer(device, "PrH"), {})
        _require(_integer(container, "PrH") == _integer(parent_device, "H")
                 and _address(container) == port_address,
                 f"IR-PORT-ADDRESS-CONFLICT: H{handle}, device address {port_address}, container address {_address(container)}")
        _child(container, _integer(device, "H"))
        _child(parent_device, _integer(container, "H"))
        slot = records[parent_index]
        slot_address = _address(parent_device)
        _require(_field(slot, 6) == slot_address and slot.name == f"Slot-{slot_address:02d}",
                 "IR compiled slot address differs from source")
        onboard = parent_symbol.get("PrH") == "1"
        nvx = parent_symbol.get("SmC") == "16379"
        if nvx:
            owner = symbols.get(_integer(parent_symbol, "PrH"), {})
            _require(not onboard and owner.get("SmC") == "16467"
                     and slot_address == 9 and _field(slot, 17) == 2,
                     "IR NVX slot source or constants are unsupported")
        elif not onboard and device_map is not None and _field(slot, 22) == 8409376:
            child_count = _integer(parent_symbol, "mC")
            _require(child_count <= 255, "IR slot child list exceeds its bound")
            child_addresses = []
            for i in range(1, child_count + 1):
                child = symbols.get(_integer(parent_symbol, f"C{i}"), {})
                child_addresses.append(_address(devices.get(_integer(child, "DvH"), {})))
            _require(slot_address == 9 and mapping[_integer(parent_symbol, "H")] == [parent_index]
                     and mapping[_integer(parent_symbol, "PrH")] == [_field(slot, 7)]
                     and _field(slot, 17) == 1 + max(child_addresses),
                     "IR remote slot or child extent differs from source and device map")
            nvx = True
        slot_fields = (4, 6, 17, 22, 36, 37, 7) if onboard else (4, 6, 17, 22, 7)
        profile = 9477889 if onboard else (8409376 if nvx else 9477888)
        _require(tuple(field.type_id for field in slot.fields) == slot_fields
                 and all(len(field.payload) == 4 for field in slot.fields[1:])
                 and not slot.extra1 and not slot.extra2
                 and _field(slot, 22) == profile
                 and 0 <= _field(slot, 7) < slot.index,
                 "IR compiled slot layout is unsupported")
        if onboard:
            _require(_field(slot, 7) == 0, "IR onboard slot has a different compiled parent")
            _require((_field(slot, 36), _field(slot, 37)) == (1, 0),
                     "IR onboard slot constants are unsupported")
        else:
            _require(records[_field(slot, 7)].kind == -12,
                     "IR remote slot parent layout is unsupported")
        _require(len(indices) == len(selected)
                 and all(commands[index] == command.payload for index, command in zip(indices, selected)),
                 "IR compiled reference selects the wrong source command")
        used.add(record.index)
        references.extend(indices)
        verified.append({
            "symbol_handle": handle, "record_index": record.index,
            "port_address": port_address, "slot_address": slot_address,
            "commands": len(selected), "record_sha256": sha256(record.raw).hexdigest(),
        })
    _require(used == ports.keys(), "IR BIN contains an unexplained port record")
    _require(set(references) == set(range(len(commands))),
             "IR command references leave unused records")
    return {
        "schema_version": "simplwin.compiled-ir-bindings/v1",
        "profile": "flat-smc107-extended" if any(row[0].kind == -319 for row in ports.values()) else "flat-smc107-kind-minus202",
        "compiled_commands_verified": True,
        "leaf_addresses_verified": True,
        "device_routing_verified": False,
        "physical_emission_verified": False,
        "bin_executable_sha256": sha256(b"".join(record.raw for record in records[1:])).hexdigest(),
        "sig_sha256": sha256(signal_table).hexdigest(),
        "verified_commands": len(references), "ports": verified,
    }
