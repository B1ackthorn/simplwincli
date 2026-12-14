"""Exact retained lateral base-shape device-record admission."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from smw_parser.parse_smw import Device, Program, Symbol


CATALOG_COMPILER_WORD1_MASK = 0x00800000
BASE_DEVICE_SMCS = frozenset(
    {
        6095,
        6461,
        6462,
        6463,
        6465,
        6684,
        7049,
        7050,
        15308,
        15311,
        15312,
        15423,
        15425,
        15428,
        15766,
        15769,
        16671,
        16704,
        16705,
    }
)


@dataclass(frozen=True)
class BaseDeviceProfile:
    device_code: int
    parent_smc: int
    address: int
    symbol_extras: tuple[tuple[str, int], ...]
    device_object_version: int
    release_status: str
    catalog_words_3_2_1: tuple[int, int, int]


def _extras(**values: int | None) -> tuple[tuple[str, int], ...]:
    return tuple((key, value) for key, value in values.items() if value is not None)


BASE_DEVICE_PROFILES: Mapping[int, BaseDeviceProfile] = {
    6095: BaseDeviceProfile(
        5671,
        6094,
        1,
        _extras(ObjVer=2, SmVr=1234, CF=2, n2I=51, mI=6568, mO=51, tO=6568),
        1,
        "Release",
        (65, 196864, 1335072),
    ),
    6461: BaseDeviceProfile(
        6036,
        6458,
        4,
        _extras(ObjVer=1, SmVr=1234, CF=2, n1I=7, n2I=9, mI=18, n1O=7, mO=16, tO=18),
        1,
        "Release",
        (576, 213312, 1335040),
    ),
    6462: BaseDeviceProfile(
        6037,
        6458,
        5,
        _extras(ObjVer=4, SmVr=1234, CF=2, n1I=10, n2I=17, mI=34, n1O=10, mO=27, tO=34),
        1,
        "Release",
        (576, 213312, 1335040),
    ),
    6463: BaseDeviceProfile(
        6038,
        6458,
        8,
        _extras(ObjVer=2, SmVr=1234, CF=2, n1I=3, n2I=4, mI=8, n1O=3, mO=7, tO=8),
        1,
        "Release",
        (576, 213312, 1335040),
    ),
    6465: BaseDeviceProfile(
        6040,
        6464,
        2,
        _extras(
            ObjVer=3, SmVr=1234, CF=2, n1I=86, n2I=86, mI=254, n1O=86, mO=172, tO=254
        ),
        1,
        "Release",
        (576, 213312, 1335040),
    ),
    6684: BaseDeviceProfile(
        6243,
        6464,
        3,
        _extras(ObjVer=2, SmVr=1234, CF=2, n1I=32, n2I=28, mI=60, n1O=32, mO=60, tO=60),
        1,
        "Release",
        (576, 213312, 1335040),
    ),
    7049: BaseDeviceProfile(
        6421,
        7048,
        33,
        _extras(
            ObjVer=2, SmVr=1234, CF=2, n1I=39, n2I=134, mI=390, n1O=39, mO=173, tO=390
        ),
        2,
        "Ignore",
        (80, 213312, 20768),
    ),
    7050: BaseDeviceProfile(
        6422,
        7048,
        1,
        _extras(
            ObjVer=6, SmVr=1234, CF=2, n1I=50, n2I=133, mI=400, n1O=50, mO=183, tO=400
        ),
        2,
        "Ignore",
        (80, 213312, 20768),
    ),
    15308: BaseDeviceProfile(
        15312,
        15315,
        1,
        _extras(
            ObjVer=4, SmVr=1234, CF=2, n1I=158, n2I=114, mI=274, n1O=158, mO=272, tO=274
        ),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    15311: BaseDeviceProfile(
        15315,
        15315,
        10,
        _extras(ObjVer=2, SmVr=1234, CF=2, n1I=32, n2I=56, mI=92, n1O=32, mO=88, tO=92),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    15312: BaseDeviceProfile(
        15316,
        15315,
        15,
        _extras(
            ObjVer=1, SmVr=1234, CF=2, n1I=13, n2I=101, mI=185, n1O=13, mO=114, tO=185
        ),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    15423: BaseDeviceProfile(
        15425,
        15433,
        2,
        _extras(ObjVer=1, SmVr=1234, CF=2, n1I=4, n2I=13, mI=19, n1O=4, mO=17, tO=19),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    15425: BaseDeviceProfile(
        15427,
        15424,
        1,
        _extras(ObjVer=1, SmVr=1234, CF=2, n1I=22, mI=22, n1O=22, mO=22, tO=22),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    15428: BaseDeviceProfile(
        15430,
        15433,
        15,
        _extras(
            ObjVer=1, SmVr=1234, CF=2, n1I=13, n2I=101, mI=143, n1O=13, mO=114, tO=143
        ),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    15766: BaseDeviceProfile(
        15768,
        15765,
        1,
        _extras(ObjVer=1, SmVr=1234, CF=2, n2I=101, mI=101, mO=101, tO=101),
        1,
        "Release",
        (80, 213312, 20768),
    ),
    15769: BaseDeviceProfile(
        15771,
        15765,
        2,
        _extras(
            ObjVer=1, SmVr=1234, CF=2, n1I=201, n2I=205, mI=640, n1O=201, mO=406, tO=640
        ),
        1,
        "Release",
        (80, 213312, 20768),
    ),
    16671: BaseDeviceProfile(
        16644,
        15315,
        12,
        _extras(ObjVer=1, SmVr=1234, CF=2, n2I=207, mI=207, mO=207, tO=207),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    16704: BaseDeviceProfile(
        16672,
        16703,
        1,
        _extras(
            ObjVer=1, SmVr=1234, CF=2, n1I=121, n2I=201, mI=523, n1O=121, mO=322, tO=523
        ),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
    16705: BaseDeviceProfile(
        16673,
        16703,
        2,
        _extras(
            ObjVer=1, SmVr=1234, CF=2, n1I=204, n2I=202, mI=707, n1O=204, mO=406, tO=707
        ),
        1,
        "Ignore",
        (80, 213312, 20768),
    ),
}


_TREE_A = (
    6458,
    (
        (6459, ((6301, ()),)),
        (6460, ()),
        (6461, ()),
        (6462, ()),
        (6463, ()),
        (6464, ((6465, ()), (6684, ()))),
    ),
)
_TREE_B = (
    15315,
    (
        (15308, ()),
        (15311, ()),
        (16671, ()),
        (15312, ()),
        (7048, ((7050, ()), (7049, ()))),
        (15765, ((15766, ()), (15769, ()))),
    ),
)
_TREE_C = (
    15433,
    (
        (15423, ()),
        (15424, ((15425, ()), (16703, ((16704, ()), (16705, ()))))),
        (15426, ((6301, ()),)),
        (15427, ((107, ()),)),
        (15428, ()),
        (7048, ((7050, ()), (7049, ()))),
        (6094, ((6095, ()),)),
        (15765, ((15766, ()), (15769, ()))),
    ),
)
_EXPECTED_BRANCH_TREES = (
    _TREE_A,
    _TREE_A,
    _TREE_A,
    _TREE_B,
    _TREE_B,
    _TREE_B,
    _TREE_C,
    _TREE_C,
)
_EXPECTED_BRANCH_COUNTS = (5, 5, 5, 8, 8, 8, 10, 10)


@dataclass(frozen=True)
class ExactLateralBaseRecord:
    symbol: Symbol
    parent: Symbol
    branch: int
    label: str
    address: int
    device_code: int
    catalog_words_3_2_1: tuple[int, int, int]
    partition_offsets: tuple[int, int, int, int]
    output_handles: tuple[int, ...]
    input_handles: tuple[int, ...]


@dataclass(frozen=True)
class ExactLateralBaseAdmission:
    records: tuple[ExactLateralBaseRecord, ...]

    @property
    def record_symbols(self) -> tuple[Symbol, ...]:
        return tuple(record.symbol for record in self.records)


@dataclass(frozen=True)
class ExactLateralBaseMatch:
    admission: ExactLateralBaseAdmission | None
    candidate_handles: frozenset[int]
    reasons: tuple[str, ...]


def compiled_capabilities(device_code: int) -> tuple[int, int, int]:
    rows = {
        profile.device_code: profile.catalog_words_3_2_1
        for profile in BASE_DEVICE_PROFILES.values()
    }
    if len(rows) != len(BASE_DEVICE_PROFILES):
        raise ValueError("lateral base device-code mapping is not unique")
    try:
        raw = rows[device_code]
    except KeyError as exc:
        raise ValueError(
            "device code is outside the exact lateral base profile"
        ) from exc
    return (raw[0], raw[1], raw[2] | CATALOG_COMPILER_WORD1_MASK)


def _integer(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _children(program: Program, symbol: Symbol) -> tuple[Symbol, ...] | None:
    count = _integer(symbol.extras.get("mC", 0))
    if count is None or count < 0:
        return None
    handles = tuple(
        _integer(symbol.extras.get(f"C{index}")) for index in range(1, count + 1)
    )
    if any(handle is None for handle in handles):
        return None
    children = tuple(program.symbols.get(handle) for handle in handles)
    if any(child is None for child in children):
        return None
    return children  # type: ignore[return-value]


def _tree(
    program: Program, symbol: Symbol, seen: frozenset[int] = frozenset()
) -> tuple | None:
    if symbol.handle in seen:
        return None
    children = _children(program, symbol)
    if children is None:
        return None
    subtrees = tuple(
        _tree(program, child, seen | {symbol.handle}) for child in children
    )
    if any(subtree is None for subtree in subtrees):
        return None
    return (symbol.smc, subtrees)


def _device(
    program: Program,
    symbol: Symbol,
    parent: Symbol,
    profile: BaseDeviceProfile,
    branch: int,
) -> Device | None:
    if symbol.device_handle is None:
        return None
    device = program.devices.get(str(symbol.device_handle))
    expected_extras: dict[str, object] = {
        "ObjVer": profile.device_object_version,
        "SlC": 144,
        "DvVr": 1234,
        "SmH": symbol.handle,
        "RelStat": profile.release_status,
    }
    if symbol.smc == 15311 and branch == 4:
        expected_extras["DbH"] = 9
    if (
        device is None
        or _integer(device.dvc) != profile.device_code
        or device.address != f"{profile.address:02d}"
        or set(device.extras) != set(expected_extras)
        or any(
            str(device.extras[key]) != str(value)
            for key, value in expected_extras.items()
        )
    ):
        return None
    matches = [
        item
        for item in program.devices.values()
        if _integer(item.dvc) == profile.device_code
        and _integer(item.extras.get("SmH")) == symbol.handle
    ]
    if matches != [device] or device.parent is None:
        return None
    slot = program.devices.get(str(device.parent))
    slot_extras = {
        "ObjVer": 1,
        "SlC": 144,
        "DvF": "Sl",
        "DvVr": 1234,
        "mC": 1,
        "C1": _integer(device.handle),
    }
    if (
        slot is None
        or slot.name != "FixedSlot"
        or slot.dvc is not None
        or slot.address != device.address
        or set(slot.extras) != set(slot_extras)
        or any(
            str(slot.extras[key]) != str(value) for key, value in slot_extras.items()
        )
        or slot.parent != str(parent.device_handle)
    ):
        return None
    return device


def _emitted_list(start: int, end: int, pins: Mapping[int, int]) -> tuple[int, ...]:
    connected = tuple(pin for pin in pins if start <= pin <= end)
    if not connected:
        return ()
    return tuple(pins.get(pin, 0) for pin in range(start, max(connected) + 1))


def _geometry(
    symbol: Symbol,
) -> tuple[tuple[int, int, int, int], tuple[int, ...], tuple[int, ...]] | None:
    try:
        n1i = int(symbol.extras.get("n1I", 0))
        n2i = int(symbol.extras.get("n2I", 0))
        total_i = int(symbol.extras.get("mI", n1i + n2i))
        n1o = int(symbol.extras.get("n1O", 0))
        middle_o = int(symbol.extras.get("mO", n1o))
        total_o = int(symbol.extras.get("tO", middle_o))
    except (TypeError, ValueError):
        return None
    if min(n1i, n2i, total_i, n1o, middle_o, total_o) < 0:
        return None
    if n1i + n2i > total_i or n1o > middle_o or middle_o > total_o:
        return None
    input_lists = (
        _emitted_list(1, n1i, symbol.inputs),
        _emitted_list(n1i + 1, n1i + n2i, symbol.inputs),
        _emitted_list(n1i + n2i + 1, total_i, symbol.inputs),
    )
    output_lists = (
        _emitted_list(1, n1o, symbol.outputs),
        _emitted_list(n1o + 1, middle_o, symbol.outputs),
        _emitted_list(middle_o + 1, total_o, symbol.outputs),
    )
    offsets = (
        len(input_lists[0]),
        len(output_lists[0]),
        len(input_lists[0]) + len(input_lists[1]),
        len(output_lists[0]) + len(output_lists[1]),
    )
    return offsets, sum(output_lists, ()), sum(input_lists, ())


def match_exact_lateral_base(program: Program) -> ExactLateralBaseMatch:
    candidates = frozenset(
        symbol.handle
        for symbol in program.symbols.values()
        if symbol.smc in BASE_DEVICE_SMCS
    )
    carriers = [symbol for symbol in program.symbols.values() if symbol.smc == 7052]
    if not carriers:
        return ExactLateralBaseMatch(None, candidates, ())
    if len(carriers) != 1:
        return ExactLateralBaseMatch(None, candidates, ("carrier_population",))
    carrier = carriers[0]
    branches = _children(program, carrier)
    if branches is None or len(branches) != 17:
        return ExactLateralBaseMatch(None, candidates, ("carrier_children",))
    if (
        tuple(_tree(program, branch) for branch in branches[:8])
        != _EXPECTED_BRANCH_TREES
    ):
        return ExactLateralBaseMatch(None, candidates, ("lateral_topology",))
    if tuple(branch.smc for branch in branches[8:11]) != (6972, 6972, 6972):
        return ExactLateralBaseMatch(None, candidates, ("target_boundary",))

    reasons: list[str] = []
    admitted: list[ExactLateralBaseRecord] = []
    for branch_number, branch in enumerate(branches[:8], 1):
        stack = [branch]
        branch_records: list[ExactLateralBaseRecord] = []
        while stack:
            symbol = stack.pop()
            children = _children(program, symbol)
            if children is None:
                reasons.append("lateral_topology")
                break
            stack.extend(reversed(children))
            profile = BASE_DEVICE_PROFILES.get(symbol.smc)
            if profile is None:
                continue
            parent = program.symbols.get(symbol.parent or -1)
            if parent is None or parent.smc != profile.parent_smc:
                reasons.append("parent_class")
                continue
            actual_extras = {
                key: value
                for key, value in symbol.extras.items()
                if not key.startswith("_native_")
            }
            expected_extras = dict(profile.symbol_extras)
            if (
                set(actual_extras) != set(expected_extras)
                or any(
                    str(actual_extras[key]) != str(value)
                    for key, value in expected_extras.items()
                )
                or symbol.params
                or symbol.outputs
            ):
                reasons.append("declaration")
                continue
            expected_inputs = (
                {89: "serial"}
                if symbol.smc == 15311
                else (
                    {388: "serial"} if symbol.smc == 7050 and branch_number <= 6 else {}
                )
            )
            if set(symbol.inputs) != set(expected_inputs) or any(
                handle not in program.signals
                or program.signals[handle].sig_type != signal_type
                for pin, signal_type in expected_inputs.items()
                for handle in (symbol.inputs[pin],)
            ):
                reasons.append("signal_roles")
                continue
            if _device(program, symbol, parent, profile, branch_number) is None:
                reasons.append("device_relation")
                continue
            geometry = _geometry(symbol)
            if geometry is None or geometry[0] != (0, 0, 0, 0):
                reasons.append("geometry")
                continue
            offsets, outputs, inputs = geometry
            expected_input_words = (
                1
                if symbol.smc == 15311
                else (205 if symbol.smc == 7050 and branch_number <= 6 else 0)
            )
            if outputs or len(inputs) != expected_input_words:
                reasons.append("array_profile")
                continue
            branch_records.append(
                ExactLateralBaseRecord(
                    symbol,
                    parent,
                    branch_number,
                    f"Slot-{profile.address:02d}",
                    profile.address,
                    profile.device_code,
                    profile.catalog_words_3_2_1,
                    offsets,
                    outputs,
                    inputs,
                )
            )
        if len(branch_records) != _EXPECTED_BRANCH_COUNTS[branch_number - 1]:
            reasons.append("branch_population")
        admitted.extend(branch_records)

    if reasons or len(admitted) != 59:
        return ExactLateralBaseMatch(None, candidates, tuple(dict.fromkeys(reasons)))
    admitted_handles = {record.symbol.handle for record in admitted}
    if len(admitted_handles) != 59 or not admitted_handles <= candidates:
        return ExactLateralBaseMatch(None, candidates, ("admission_identity",))
    return ExactLateralBaseMatch(
        ExactLateralBaseAdmission(tuple(admitted)), candidates, ()
    )
