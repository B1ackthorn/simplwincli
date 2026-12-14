"""Exact retained SmC7052 Ethernet carrier admission."""

from __future__ import annotations

from dataclasses import dataclass

from smw_parser.parse_smw import Device, Program, Symbol


_CHILD_CLASSES = (
    6458,
    6458,
    6458,
    15315,
    15315,
    15315,
    15433,
    15433,
    6972,
    6972,
    6972,
    15433,
    15433,
    15433,
    15508,
    15508,
    15508,
)


@dataclass(frozen=True)
class ExactSmc7052Admission:
    carrier: Symbol

    @property
    def record_symbols(self) -> tuple[Symbol]:
        return (self.carrier,)


@dataclass(frozen=True)
class ExactSmc7052Match:
    admission: ExactSmc7052Admission | None
    candidate_handles: frozenset[int]
    reasons: tuple[str, ...]


def _integer(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def children(program: Program, symbol: Symbol) -> tuple[Symbol, ...] | None:
    count = _integer(symbol.extras.get("mC", 0))
    if count is None or count < 0:
        return None
    handles = tuple(
        _integer(symbol.extras.get(f"C{index}")) for index in range(1, count + 1)
    )
    if any(handle is None for handle in handles):
        return None
    result = tuple(program.symbols.get(handle) for handle in handles)
    if any(child is None for child in result):
        return None
    return result  # type: ignore[return-value]


def _device(program: Program, carrier: Symbol) -> Device | None:
    if carrier.device_handle is None:
        return None
    device = program.devices.get(str(carrier.device_handle))
    matches = [
        row
        for row in program.devices.values()
        if _integer(row.dvc) == 6425
        and _integer(row.extras.get("SmH")) == carrier.handle
    ]
    if (
        device is None
        or matches != [device]
        or _integer(device.dvc) != 6425
        or device.address != "02"
        or _integer(device.extras.get("SmH")) != carrier.handle
    ):
        return None
    return device


def match_exact_smc7052(program: Program) -> ExactSmc7052Match:
    """Admit only the retained root-owned 17-child Ethernet carrier."""

    candidates = tuple(symbol for symbol in program.symbols.values() if symbol.smc == 7052)
    handles = frozenset(symbol.handle for symbol in candidates)
    if not candidates:
        return ExactSmc7052Match(None, handles, ())
    if len(candidates) != 1:
        return ExactSmc7052Match(None, handles, ("population",))
    carrier = candidates[0]
    reasons: list[str] = []
    parent = program.symbols.get(carrier.parent or -1)
    parent_children = children(program, parent) if parent is not None else None
    if (
        parent is None
        or parent.smc != 157
        or parent_children is None
        or len(parent_children) < 2
        or parent_children[1].handle != carrier.handle
    ):
        reasons.append("root_relation")
    owned = children(program, carrier)
    if owned is None or tuple(child.smc for child in owned) != _CHILD_CLASSES:
        reasons.append("child_profile")
    expected_extras = {"ObjVer": 1, "SmVr": 1234, "mC": 17}
    actual_extras = {
        key: value
        for key, value in carrier.extras.items()
        if not key.startswith("C") and not key.startswith("_native_")
    }
    if (
        carrier.name != "CP4N Ethernet Devices"
        or carrier.comment != "Ethernet Devices"
        or carrier.inputs
        or carrier.outputs
        or carrier.params
        or set(actual_extras) != set(expected_extras)
        or any(
            _integer(actual_extras.get(key)) != value
            for key, value in expected_extras.items()
        )
    ):
        reasons.append("declaration")
    if _device(program, carrier) is None:
        reasons.append("device_relation")
    if reasons:
        return ExactSmc7052Match(None, handles, tuple(dict.fromkeys(reasons)))
    return ExactSmc7052Match(ExactSmc7052Admission(carrier), handles, ())
