"""The frozen prefix contract admits SmC7051 and SmC5206 only as the complete retained three-record prefix."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from smw_parser.parse_smw import Device, Program, Symbol


EXACT_PREFIX_RECORD_SMCS = frozenset({5206, 7051})
_CHILD_INPUT_PINS = (1, 2, 3)
_CHILD_OUTPUT_PINS = (1, 2, 3, 5)


@dataclass(frozen=True)
class ExactPrefixDevice:
    label: str
    address: int


@dataclass(frozen=True)
class ExactSmc7051Prefix:
    carrier: Symbol
    children: tuple[Symbol, Symbol]
    carrier_device: ExactPrefixDevice
    child_devices: tuple[ExactPrefixDevice, ExactPrefixDevice]

    @property
    def record_symbols(self) -> tuple[Symbol, Symbol, Symbol]:
        return (self.carrier, *self.children)


@dataclass(frozen=True)
class ExactPrefixMatch:
    admission: ExactSmc7051Prefix | None
    candidate_handles: frozenset[int]
    reasons: tuple[str, ...]


def _integer(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _children(symbol: Symbol) -> tuple[int, ...] | None:
    count = _integer(symbol.extras.get("mC"))
    if count is None or count < 0:
        return None
    result = tuple(_integer(symbol.extras.get(f"C{index}")) for index in range(1, count + 1))
    if any(handle is None for handle in result):
        return None
    return tuple(handle for handle in result if handle is not None)


def _device(program: Program, symbol: Symbol, code: int) -> Device | None:
    if symbol.device_handle is None:
        return None
    device = program.devices.get(str(symbol.device_handle))
    if (
        device is None
        or _integer(device.dvc) != code
        or _integer(device.extras.get("SmH")) != symbol.handle
    ):
        return None
    matches = [
        item
        for item in program.devices.values()
        if _integer(item.dvc) == code
        and _integer(item.extras.get("SmH")) == symbol.handle
    ]
    return device if matches == [device] else None


def _address(program: Program, device: Device) -> ExactPrefixDevice | None:
    current: Device | None = device
    visited: set[str] = set()
    while current is not None and current.handle not in visited:
        visited.add(current.handle)
        if current.extras.get("DvF") == "Sl":
            raw = current.address
            if raw is None:
                return None
            if current.name == "P4Cresnet":
                try:
                    value = int(raw, 16)
                except ValueError:
                    return None
                return ExactPrefixDevice(f"ID-{value:02X}", value)
            try:
                value = int(raw, 10)
            except ValueError:
                return None
            return ExactPrefixDevice(f"Slot-{value:02d}", value)
        current = (
            program.devices.get(str(current.parent))
            if current.parent is not None
            else None
        )
    return None


def _extras_equal(symbol: Symbol, expected: Mapping[str, int]) -> bool:
    return all(_integer(symbol.extras.get(key)) == value for key, value in expected.items())


def match_exact_smc7051_prefix(program: Program) -> ExactPrefixMatch:
    candidates = frozenset(
        symbol.handle
        for symbol in program.symbols.values()
        if symbol.smc in EXACT_PREFIX_RECORD_SMCS
    )
    if not candidates:
        return ExactPrefixMatch(None, candidates, ())

    reasons: list[str] = []
    carriers = [symbol for symbol in program.symbols.values() if symbol.smc == 7051]
    if len(carriers) != 1:
        return ExactPrefixMatch(None, candidates, ("carrier_population",))
    if sum(symbol.smc == 5206 for symbol in program.symbols.values()) != 2:
        reasons.append("child_population")
    carrier = carriers[0]
    root = program.symbols.get(carrier.parent or -1)
    if root is None or root.smc != 157:
        reasons.append("structural_parent")
    root_children = _children(root) if root is not None else None
    second_root_child = (
        program.symbols.get(root_children[1])
        if root_children is not None and len(root_children) >= 2
        else None
    )
    if (
        root_children is None
        or len(root_children) < 2
        or root_children[0] != carrier.handle
        or second_root_child is None
        or second_root_child.smc != 7052
    ):
        reasons.append("root_child_order")

    child_handles = _children(carrier)
    children: tuple[Symbol, Symbol] | None = None
    if child_handles is not None and len(child_handles) == 2:
        child_values = tuple(program.symbols.get(handle) for handle in child_handles)
        if all(child is not None and child.smc == 5206 for child in child_values):
            children = (child_values[0], child_values[1])  # type: ignore[arg-type]
    if children is None:
        reasons.append("ordered_child_profile")

    if (
        carrier.inputs
        or carrier.outputs
        or carrier.params
        or not _extras_equal(
            carrier,
            {"ObjVer": 1, "SmVr": 1234, "CF": 2, "mC": 2},
        )
    ):
        reasons.append("carrier_declaration")
    carrier_raw_device = _device(program, carrier, 6424)
    carrier_device = (
        _address(program, carrier_raw_device) if carrier_raw_device is not None else None
    )
    if carrier_device != ExactPrefixDevice("Slot-01", 1):
        reasons.append("carrier_device_address")

    admitted_child_devices: list[ExactPrefixDevice] = []
    if children is not None:
        expected_addresses = (224, 225)
        for ordinal, (child, expected_address) in enumerate(
            zip(children, expected_addresses, strict=True), 1
        ):
            if child.parent != carrier.handle:
                reasons.append(f"child_{ordinal}_parent")
            if (
                tuple(sorted(child.inputs)) != _CHILD_INPUT_PINS
                or tuple(sorted(child.outputs)) != _CHILD_OUTPUT_PINS
                or child.params
                or not _extras_equal(
                    child,
                    {
                        "ObjVer": 1,
                        "SmVr": 1234,
                        "CF": 2,
                        "n1I": 4,
                        "n2I": 1,
                        "n1O": 4,
                        "mI": 5,
                        "mO": 5,
                        "tO": 5,
                    },
                )
                or any(key in child.extras for key in ("n3I", "n2O", "n3O", "mP"))
                or any(key.endswith("G") for key in child.extras)
            ):
                reasons.append(f"child_{ordinal}_declaration")
            expected_types = {
                **{handle: "digital" for handle in child.inputs.values()},
                **{
                    handle: ("analog" if pin == 5 else "digital")
                    for pin, handle in child.outputs.items()
                },
            }
            if any(
                handle not in program.signals
                or program.signals[handle].sig_type != signal_type
                for handle, signal_type in expected_types.items()
            ):
                reasons.append(f"child_{ordinal}_signal_roles")
            raw_device = _device(program, child, 4857)
            device = _address(program, raw_device) if raw_device is not None else None
            if device != ExactPrefixDevice(f"ID-{expected_address:02X}", expected_address):
                reasons.append(f"child_{ordinal}_device_address")
            elif device is not None:
                admitted_child_devices.append(device)

    if reasons or children is None or carrier_device is None or len(admitted_child_devices) != 2:
        return ExactPrefixMatch(None, candidates, tuple(dict.fromkeys(reasons)))
    return ExactPrefixMatch(
        ExactSmc7051Prefix(
            carrier,
            children,
            carrier_device,
            (admitted_child_devices[0], admitted_child_devices[1]),
        ),
        candidates,
        (),
    )
