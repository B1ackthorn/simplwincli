"""Exact retained SmC633 Ethernet Offline Manager admission."""

from __future__ import annotations

from dataclasses import dataclass

from smw_parser.parse_smw import Device, Program, Symbol


EXACT_SMC633_RECORD_SMCS = frozenset({633})
_EXPECTED_ADDRESSES = (161, 162, 163)
_RESERVED_INPUT_NAME = "//__digital_reserved__"


@dataclass(frozen=True)
class ExactSmc633Record:
    symbol: Symbol
    parent: Symbol
    label: str
    address: int
    reserved_input_handle: int
    output_handle: int


@dataclass(frozen=True)
class ExactSmc633Admission:
    records: tuple[ExactSmc633Record, ExactSmc633Record, ExactSmc633Record]

    @property
    def record_symbols(self) -> tuple[Symbol, Symbol, Symbol]:
        return tuple(record.symbol for record in self.records)  # type: ignore[return-value]


@dataclass(frozen=True)
class ExactSmc633Match:
    admission: ExactSmc633Admission | None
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


def _device(program: Program, parent: Symbol) -> Device | None:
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


def _exact_declaration(symbol: Symbol) -> bool:
    expected = {
        "ObjVer": 1,
        "SmVr": 1234,
        "CF": 2,
        "n1I": 2,
        "n1O": 1,
        "mI": 2,
        "mO": 1,
        "tO": 1,
    }
    return (
        tuple(symbol.inputs) == (2,)
        and tuple(symbol.outputs) == (1,)
        and not symbol.params
        and symbol.device_handle is None
        and {
            key for key in symbol.extras if not key.startswith("_native_")
        }
        == set(expected)
        and all(_integer(symbol.extras.get(key)) == value for key, value in expected.items())
    )


def match_exact_smc633(program: Program) -> ExactSmc633Match:
    """Admit only the three retained A1–A3 SmC633 child-2 records."""

    candidates = tuple(
        symbol for symbol in program.symbols.values() if symbol.smc == 633
    )
    handles = frozenset(symbol.handle for symbol in candidates)
    if not candidates:
        return ExactSmc633Match(None, handles, ())
    if len(candidates) != 3:
        return ExactSmc633Match(None, handles, ("population",))

    reasons: list[str] = []
    admitted: list[ExactSmc633Record] = []
    seen_addresses: set[int] = set()
    reserved_handles: set[int] = set()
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
        first_child = (
            program.symbols.get(children[0]) if children is not None and children else None
        )
        if (
            children is None
            or len(children) < 2
            or first_child is None
            or first_child.smc != 6973
            or children[1] != symbol.handle
        ):
            reasons.append("child_ordinal")
        if not _exact_declaration(symbol):
            reasons.append("declaration")

        input_handle = symbol.inputs.get(2)
        output_handle = symbol.outputs.get(1)
        input_signal = program.signals.get(input_handle or -1)
        output_signal = program.signals.get(output_handle or -1)
        if (
            input_signal is None
            or input_signal.sig_type != "digital"
            or input_signal.name != _RESERVED_INPUT_NAME
        ):
            reasons.append("reserved_input_role")
        if output_signal is None or output_signal.sig_type != "digital":
            reasons.append("output_role")

        raw_device = _device(program, parent)
        address = (
            _ethernet_address(program, raw_device) if raw_device is not None else None
        )
        if address not in _EXPECTED_ADDRESSES:
            reasons.append("parent_device_address")
        if (
            input_handle is not None
            and output_handle is not None
            and address is not None
        ):
            reserved_handles.add(input_handle)
            output_handles.add(output_handle)
            seen_addresses.add(address)
            admitted.append(
                ExactSmc633Record(
                    symbol=symbol,
                    parent=parent,
                    label=f"IP-ID-{address:02X}.2",
                    address=address,
                    reserved_input_handle=input_handle,
                    output_handle=output_handle,
                )
            )

    if seen_addresses != set(_EXPECTED_ADDRESSES):
        reasons.append("address_set")
    if len(reserved_handles) != 1:
        reasons.append("shared_reserved_input")
    if len(output_handles) != 3:
        reasons.append("distinct_outputs")
    if reasons or len(admitted) != 3:
        return ExactSmc633Match(None, handles, tuple(dict.fromkeys(reasons)))
    admitted.sort(key=lambda record: record.address)
    return ExactSmc633Match(
        ExactSmc633Admission((admitted[0], admitted[1], admitted[2])),
        handles,
        (),
    )
