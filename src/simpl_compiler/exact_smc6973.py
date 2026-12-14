"""Exact retained SmC6973 TS-770 Buttons admission."""

from __future__ import annotations

from dataclasses import dataclass

from smw_parser.parse_smw import Device, Program, Symbol


EXACT_SMC6973_RECORD_SMCS = frozenset({6973})
_EXPECTED_PARENT_ADDRESSES = (161, 162, 163)


@dataclass(frozen=True)
class ExactSmc6973Record:
    symbol: Symbol
    parent: Symbol
    parent_address: int
    label: str
    address: int
    output_handles: tuple[int, int, int, int]


@dataclass(frozen=True)
class ExactSmc6973Admission:
    records: tuple[ExactSmc6973Record, ExactSmc6973Record, ExactSmc6973Record]

    @property
    def record_symbols(self) -> tuple[Symbol, Symbol, Symbol]:
        return tuple(record.symbol for record in self.records)  # type: ignore[return-value]


@dataclass(frozen=True)
class ExactSmc6973Match:
    admission: ExactSmc6973Admission | None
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
    values = tuple(
        _integer(symbol.extras.get(f"C{index}")) for index in range(1, count + 1)
    )
    if any(value is None for value in values):
        return None
    return tuple(value for value in values if value is not None)


def _parent_device(program: Program, parent: Symbol) -> Device | None:
    if parent.device_handle is None:
        return None
    device = program.devices.get(str(parent.device_handle))
    if (
        device is None
        or _integer(device.dvc) != 6409
        or _integer(device.extras.get("SmH")) != parent.handle
    ):
        return None
    matches = [
        item
        for item in program.devices.values()
        if _integer(item.dvc) == 6409
        and _integer(item.extras.get("SmH")) == parent.handle
    ]
    return device if matches == [device] else None


def _ethernet_address(program: Program, device: Device) -> int | None:
    current: Device | None = device
    visited: set[str] = set()
    while current is not None and current.handle not in visited:
        visited.add(current.handle)
        if current.extras.get("DvF") == "Sl":
            if current.name != "P4Ethernet" or current.address is None:
                return None
            try:
                return int(current.address, 16)
            except ValueError:
                return None
        current = (
            program.devices.get(str(current.parent))
            if current.parent is not None
            else None
        )
    return None


def _exact_device(program: Program, symbol: Symbol) -> bool:
    if symbol.device_handle is None:
        return False
    device = program.devices.get(str(symbol.device_handle))
    if (
        device is None
        or device.name != "TS-770 Buttons"
        or _integer(device.dvc) != 6410
        or device.address != "01"
        or _integer(device.extras.get("SmH")) != symbol.handle
        or set(device.extras) != {"ObjVer", "SlC", "DvVr", "SmH", "RelStat"}
        or _integer(device.extras.get("ObjVer")) != 1
        or _integer(device.extras.get("SlC")) != 144
        or _integer(device.extras.get("DvVr")) != 1234
        or device.extras.get("RelStat") != "Release"
    ):
        return False
    slot = program.devices.get(str(device.parent))
    return bool(
        slot is not None
        and slot.name == "FixedSlot"
        and slot.dvc is None
        and slot.address == "01"
        and set(slot.extras) == {"ObjVer", "SlC", "DvF", "DvVr", "mC", "C1"}
        and _integer(slot.extras.get("ObjVer")) == 1
        and _integer(slot.extras.get("SlC")) == 144
        and slot.extras.get("DvF") == "Sl"
        and _integer(slot.extras.get("DvVr")) == 1234
        and _integer(slot.extras.get("mC")) == 1
        and _integer(slot.extras.get("C1")) == _integer(device.handle)
    )


def _exact_declaration(symbol: Symbol) -> bool:
    expected = {
        "ObjVer": 1,
        "SmVr": 1234,
        "CF": 2,
        "n1I": 6,
        "n1O": 6,
        "mI": 6,
        "mO": 6,
        "tO": 6,
    }
    return (
        symbol.name == "TS-770 Buttons"
        and symbol.comment == "TS-770 Buttons"
        and not symbol.inputs
        and tuple(symbol.outputs) == (1, 2, 4, 5)
        and not symbol.params
        and {key for key in symbol.extras if not key.startswith("_native_")}
        == set(expected)
        and all(
            _integer(symbol.extras.get(key)) == value for key, value in expected.items()
        )
    )


def match_exact_smc6973(program: Program) -> ExactSmc6973Match:
    """Admit only the three retained device-6410 child-1 records."""

    candidates = tuple(
        symbol for symbol in program.symbols.values() if symbol.smc == 6973
    )
    handles = frozenset(symbol.handle for symbol in candidates)
    if not candidates:
        return ExactSmc6973Match(None, handles, ())
    if len(candidates) != 3:
        return ExactSmc6973Match(None, handles, ("population",))

    reasons: list[str] = []
    admitted: list[ExactSmc6973Record] = []
    addresses: set[int] = set()
    output_handles: set[int] = set()
    for symbol in candidates:
        parent = program.symbols.get(symbol.parent or -1)
        if parent is None or parent.smc != 6972:
            reasons.append("parent_class")
            continue
        grandparent = program.symbols.get(parent.parent or -1)
        if grandparent is None or grandparent.smc != 7052:
            reasons.append("grandparent_class")
        children = _children(parent)
        if children is None or not children or children[0] != symbol.handle:
            reasons.append("child_ordinal")
        if not _exact_declaration(symbol):
            reasons.append("declaration")
        if not _exact_device(program, symbol):
            reasons.append("device_relation")

        signal_handles = tuple(symbol.outputs.values())
        signals = [program.signals.get(handle) for handle in signal_handles]
        if len(signal_handles) != 4 or any(
            signal is None or signal.sig_type != "digital" for signal in signals
        ):
            reasons.append("output_roles")

        device = _parent_device(program, parent)
        address = _ethernet_address(program, device) if device is not None else None
        if address not in _EXPECTED_PARENT_ADDRESSES:
            reasons.append("parent_device_address")
        if address is not None and len(signal_handles) == 4:
            addresses.add(address)
            output_handles.update(signal_handles)
            admitted.append(
                ExactSmc6973Record(
                    symbol=symbol,
                    parent=parent,
                    parent_address=address,
                    label="Slot-01",
                    address=1,
                    output_handles=(
                        signal_handles[0],
                        signal_handles[1],
                        signal_handles[2],
                        signal_handles[3],
                    ),
                )
            )

    if addresses != set(_EXPECTED_PARENT_ADDRESSES):
        reasons.append("parent_address_set")
    if len(output_handles) != 12:
        reasons.append("distinct_outputs")
    if reasons or len(admitted) != 3:
        return ExactSmc6973Match(None, handles, tuple(dict.fromkeys(reasons)))
    admitted.sort(key=lambda record: record.parent_address)
    return ExactSmc6973Match(
        ExactSmc6973Admission((admitted[0], admitted[1], admitted[2])),
        handles,
        (),
    )
