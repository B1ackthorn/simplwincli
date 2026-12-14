"""Exact retained SmC6972 TS-770 parent admission."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json

from smw_parser.parse_smw import Device, Program, Symbol

from .exact_smc7052 import children


_EXPECTED_ADDRESSES = (161, 162, 163)
_PROFILE_HASHES = frozenset(
    {
        "bc51af1965714228ab02f7ac8b03398bbf8313672004ba6de23b06cb17d324ba",
        "df963470c6e3ef49c9904e19a38e781e29ddc33a66ef425bb7e46ce0ac68a64c",
    }
)


@dataclass(frozen=True)
class ExactSmc6972Record:
    symbol: Symbol
    address: int
    label: str
    output_handles: tuple[int, ...]
    input_handles: tuple[int, ...]


@dataclass(frozen=True)
class ExactSmc6972Admission:
    records: tuple[ExactSmc6972Record, ExactSmc6972Record, ExactSmc6972Record]

    @property
    def record_symbols(self) -> tuple[Symbol, Symbol, Symbol]:
        return tuple(record.symbol for record in self.records)  # type: ignore[return-value]


@dataclass(frozen=True)
class ExactSmc6972Match:
    admission: ExactSmc6972Admission | None
    candidate_handles: frozenset[int]
    reasons: tuple[str, ...]


def _integer(value: object) -> int | None:
    try:
        text = str(value)
        return int(text[:-1] if text.endswith("d") else text)
    except (TypeError, ValueError):
        return None


def _markers(symbol: Symbol, prefix: str) -> tuple[tuple[int, int], ...] | None:
    result = []
    for key, value in symbol.extras.items():
        if not key.startswith(prefix):
            continue
        index = _integer(key[len(prefix) :])
        marker = _integer(value)
        if index is None or marker is None:
            return None
        result.append((index, marker))
    return tuple(sorted(result))


def _extents(symbol: Symbol) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    values = tuple(
        _integer(symbol.extras.get(key, 0))
        for key in ("n1I", "n2I", "mI", "n1O", "mO", "tO")
    )
    if any(value is None for value in values):
        return None
    n1i, n2i, mi, n1o, mo, to = values  # type: ignore[misc]
    if min(n1i, n2i, mi, n1o, mo, to) < 0 or n1i + n2i > mi or n1o > mo or mo > to:
        return None
    return (n1i, n2i, mi - n1i - n2i), (n1o, mo - n1o, to - mo)


def _emitted(
    extents: tuple[int, int, int],
    pins: dict[int, int],
    markers: tuple[tuple[int, int], ...],
) -> tuple[int, int, tuple[int, ...]]:
    marker_indices = {index for index, _ in markers}
    sections = []
    start = 1
    for length in extents:
        end = start + length - 1
        connected = [pin for pin in pins if start <= pin <= end]
        sections.append(
            tuple(
                pins.get(pin, 0)
                for pin in range(start, max(connected) + 1)
                if pin not in marker_indices
            )
            if connected
            else ()
        )
        start = end + 1
    return len(sections[0]), len(sections[0]) + len(sections[1]), sum(sections, ())


def _device_address(program: Program, symbol: Symbol) -> int | None:
    if symbol.device_handle is None:
        return None
    device = program.devices.get(str(symbol.device_handle))
    matches = [
        row
        for row in program.devices.values()
        if _integer(row.dvc) == 6409 and _integer(row.extras.get("SmH")) == symbol.handle
    ]
    if (
        device is None
        or matches != [device]
        or _integer(device.dvc) != 6409
        or _integer(device.extras.get("SmH")) != symbol.handle
    ):
        return None
    current: Device | None = device
    seen: set[str] = set()
    while current is not None and current.handle not in seen:
        seen.add(current.handle)
        if current.extras.get("DvF") == "Sl":
            if current.name != "P4Ethernet" or current.address is None:
                return None
            try:
                return int(current.address, 16)
            except ValueError:
                return None
        current = program.devices.get(str(current.parent)) if current.parent is not None else None
    return None


def _profile(symbol: Symbol, child_classes: tuple[int, ...]) -> str | None:
    extents = _extents(symbol)
    input_markers = _markers(symbol, "GrpStI")
    output_markers = _markers(symbol, "GrpStO")
    parameter = _integer(symbol.params.get(1))
    if extents is None or input_markers is None or output_markers is None or parameter is None:
        return None
    profile = {
        "smc": 6972,
        "parent_smc": 7052,
        "device_code": 6409,
        "input_extents": list(extents[0]),
        "output_extents": list(extents[1]),
        "input_positions": sorted(symbol.inputs),
        "output_positions": sorted(symbol.outputs),
        "input_markers": [list(item) for item in input_markers],
        "output_markers": [list(item) for item in output_markers],
        "parameters": [[1, parameter]],
        "children": [str(value) for value in child_classes],
    }
    return sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def match_exact_smc6972(program: Program) -> ExactSmc6972Match:
    """Admit only the three retained A1-A3 TS-770 carrier profiles."""

    candidates = tuple(symbol for symbol in program.symbols.values() if symbol.smc == 6972)
    handles = frozenset(symbol.handle for symbol in candidates)
    if not candidates:
        return ExactSmc6972Match(None, handles, ())
    if len(candidates) != 3:
        return ExactSmc6972Match(None, handles, ("population",))
    reasons: list[str] = []
    admitted: list[ExactSmc6972Record] = []
    profiles: set[str] = set()
    for symbol in candidates:
        parent = program.symbols.get(symbol.parent or -1)
        owned = children(program, symbol)
        if parent is None or parent.smc != 7052 or owned is None:
            reasons.append("parent_or_children")
            continue
        child_classes = tuple(child.smc for child in owned)
        if child_classes not in {
            (6973, 633, *(2942,) * 7),
            (6973, 633, *(2942,) * 8),
        }:
            reasons.append("child_profile")
        profile = _profile(symbol, child_classes)
        if profile not in _PROFILE_HASHES:
            reasons.append("declaration_profile")
        else:
            profiles.add(profile)
        address = _device_address(program, symbol)
        if address not in _EXPECTED_ADDRESSES:
            reasons.append("device_relation")
            continue
        extents = _extents(symbol)
        input_markers = _markers(symbol, "GrpStI")
        output_markers = _markers(symbol, "GrpStO")
        if extents is None or input_markers is None or output_markers is None:
            reasons.append("geometry")
            continue
        tag10, tag12, input_handles = _emitted(extents[0], symbol.inputs, input_markers)
        tag11, tag13, output_handles = _emitted(extents[1], symbol.outputs, output_markers)
        if (tag10, tag11, tag12, tag13) != (351, 353, 701, 463):
            reasons.append("geometry")
        missing = {
            handle
            for handle in (*output_handles, *input_handles)
            if handle and handle not in program.signals
        }
        reserved = symbol.inputs.get(10)
        if missing != {reserved} or reserved is None:
            reasons.append("reserved_input")
        output_handles = tuple(
            0
            if handle
            and handle in program.signals
            and program.signals[handle].name == "//__digital_reserved__"
            else handle
            for handle in output_handles
        )
        input_handles = tuple(
            0
            if handle
            and handle in program.signals
            and program.signals[handle].name == "//__digital_reserved__"
            else handle
            for handle in input_handles
        )
        admitted.append(
            ExactSmc6972Record(
                symbol,
                address,
                f"IP-ID-{address:02X}",
                output_handles,
                input_handles,
            )
        )
    if profiles != _PROFILE_HASHES:
        reasons.append("profile_set")
    if {record.address for record in admitted} != set(_EXPECTED_ADDRESSES):
        reasons.append("address_set")
    if reasons or len(admitted) != 3:
        return ExactSmc6972Match(None, handles, tuple(dict.fromkeys(reasons)))
    admitted.sort(key=lambda record: record.address)
    return ExactSmc6972Match(
        ExactSmc6972Admission((admitted[0], admitted[1], admitted[2])), handles, ()
    )
