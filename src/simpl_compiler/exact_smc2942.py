"""Exact retained SmC2942 profile admission and source-array derivation."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json

from smw_parser.parse_smw import Program, Symbol

from .exact_smc7052 import children


HISTORICAL_PROFILE_SHA256 = frozenset(
    {
        "1f8f8194d7dc660f0f6f5b70aedb5a94b8c931b79c147a81f482e1717455a1d9",
        "25225edc6bce996066643c912f863041a9f05fd9406db3850ccc4fa78d457268",
        "3c20e5e156e0205c48dc0565a60081556da30c90b5b17e2348e5fc8b947eae0d",
        "4534b8ffccea1e765b014167e70b27f6c825b121d1f3906f9f56c787881ccec3",
        "6900289591088cf37938baa4ec5f332d53dc66fc054f8acd2b38aba1333e3e89",
        "6f0e42613a93fed2c055d65325ef81c980eda27e8baf28aee3ce9596681c372d",
        "74d19cc6c4b002cc55bf2c40be01b233ff1e20cdd4b6107ec88d69f0f89e6f37",
        "786ba43cab83b2ef2bff05e1ee92d6051a95660571bf34eadbcb03410f660b44",
        "901b57d14190f16e27b838583c2274211d7af48d50137241e3b68dbd1a89a7c5",
        "91ac12659c8ce5fc3a3dd83d4734c5b107d453109bedb4588b9b2356cb3b0192",
        "95ac5e7843f0d3530e801290cc361d29f034bb4fc51dea84c135b9469955c7f9",
        "9d14763114a464762190e86a3cd499d7909efdd3e3c1d6d6d0594cb71e398f2c",
        "a7c6911676a91ec383d9b040a4754cafde33edabe407878e624076d527a4af4a",
        "acf905ecee1ef57b08d06dd04a65e1fc6ad14ec526deb7ecc87639103e19a5f7",
        "b63929cd9c1c059f5382f979a5a70de57f410f9436ed47b63925a7dae496e576",
        "bf2cf8ac43ccd8de7ebcfdbff5598c5f034fce9625953c3808d73a42e08f7f68",
        "c0dba671b2dd5be656e2ae1231295f5ba87119d812a8663edc6eea063d68b2a9",
        "c670c1970ee56969e3caaf6650fa8dd8a77272a92a1b509af9fef39f5c1f0ae1",
        "caffe1d28419104f54e54c4f3665816fbb3b936e49402f09b41a1208c3d6b43c",
        "d0934a06c52ad6cb6001747f020f75fa6a9b15cd3ce92a3f25ce137ef3a31ec8",
        "f77374ea6b05f132e8a0b3e93ceadffca1029ec97952d3ccd48c98c6db93a3f3",
        "fd802ccc4410ec55da6cbfd35bbb915236c860b1778e19f2a14858be90c56844",
    }
)
FLAT_PROFILE_SHA256 = "cd2a658645fa7b8220d2cae603f9c9287e3475421bd19959ea858c803c669ecd"
EXACT_PROFILE_SHA256 = HISTORICAL_PROFILE_SHA256 | {FLAT_PROFILE_SHA256}


@dataclass(frozen=True)
class ExactSmc2942Record:
    symbol: Symbol
    parent: Symbol
    label: str
    param1: int
    offsets: tuple[int, int, int, int]
    output_handles: tuple[int, ...]
    input_handles: tuple[int, ...]
    flat: bool


@dataclass(frozen=True)
class ExactSmc2942Admission:
    records: tuple[ExactSmc2942Record, ...]
    suppressed: tuple[Symbol, ...]

    @property
    def record_symbols(self) -> tuple[Symbol, ...]:
        return tuple(record.symbol for record in self.records)


@dataclass(frozen=True)
class ExactSmc2942Match:
    admission: ExactSmc2942Admission | None
    candidate_handles: frozenset[int]
    reasons: tuple[str, ...]


def _integer(value: object) -> int | None:
    try:
        text = str(value)
        return int(text[:-1] if text.endswith("d") else text)
    except (TypeError, ValueError):
        return None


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


def profile_sha256(symbol: Symbol) -> str | None:
    extents = _extents(symbol)
    in_groups = _markers(symbol, "GrpStI")
    out_groups = _markers(symbol, "GrpStO")
    param1 = _integer(symbol.params.get(1))
    if (
        extents is None
        or in_groups is None
        or out_groups is None
        or param1 is None
        or set(symbol.params) != {1}
    ):
        return None
    profile = (
        param1,
        *extents[0],
        *extents[1],
        tuple(sorted(symbol.inputs)),
        tuple(sorted(symbol.outputs)),
        in_groups,
        out_groups,
    )
    return sha256(json.dumps(profile, separators=(",", ":")).encode()).hexdigest()


def _side(
    extents: tuple[int, int, int],
    pins: dict[int, int],
    marker_indices: frozenset[int],
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    result = []
    start = 1
    for length in extents:
        end = start + length - 1
        connected = [pin for pin in pins if start <= pin <= end]
        result.append(
            tuple(
                pins.get(pin, 0)
                for pin in range(start, max(connected) + 1)
                if pin not in marker_indices
            )
            if connected
            else ()
        )
        start = end + 1
    return tuple(result)  # type: ignore[return-value]


def _record(program: Program, symbol: Symbol, profile: str) -> ExactSmc2942Record | None:
    parent = program.symbols.get(symbol.parent or -1)
    owned = children(program, parent) if parent is not None else None
    if parent is None or parent.smc != 6972 or owned is None:
        return None
    try:
        ordinal = next(index for index, child in enumerate(owned, 1) if child.handle == symbol.handle)
    except StopIteration:
        return None
    if parent.device_handle is None:
        return None
    device = program.devices.get(str(parent.device_handle))
    if device is None or device.address not in {"A1", "A2", "A3"}:
        return None
    extents = _extents(symbol)
    in_groups = _markers(symbol, "GrpStI")
    out_groups = _markers(symbol, "GrpStO")
    param1 = _integer(symbol.params.get(1))
    if extents is None or in_groups is None or out_groups is None or param1 is None:
        return None
    flat = profile == FLAT_PROFILE_SHA256
    inputs = _side(
        extents[0],
        symbol.inputs,
        frozenset() if flat else frozenset(index for index, _ in in_groups),
    )
    outputs = _side(
        extents[1],
        symbol.outputs,
        frozenset() if flat else frozenset(index for index, _ in out_groups),
    )
    handles = (*sum(outputs, ()), *sum(inputs, ()))
    if any(handle and handle not in program.signals for handle in handles):
        return None
    def runtime_handles(values: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(
            0
            if handle
            and program.signals[handle].name == "//__digital_reserved__"
            else handle
            for handle in values
        )

    return ExactSmc2942Record(
        symbol,
        parent,
        f"IP-ID-{device.address}.{ordinal}",
        param1,
        (
            len(inputs[0]),
            len(outputs[0]),
            len(inputs[0]) + len(inputs[1]),
            len(outputs[0]) + len(outputs[1]),
        ),
        runtime_handles(sum(outputs, ())),
        runtime_handles(sum(inputs, ())),
        flat,
    )


def match_exact_smc2942(program: Program) -> ExactSmc2942Match:
    """Admit complete exact profiles and suppress only the coupled flag state."""

    candidates = tuple(symbol for symbol in program.symbols.values() if symbol.smc == 2942)
    handles = frozenset(symbol.handle for symbol in candidates)
    if not candidates:
        return ExactSmc2942Match(None, handles, ())
    records: list[ExactSmc2942Record] = []
    suppressed: list[Symbol] = []
    reasons: list[str] = []
    for symbol in candidates:
        profile = profile_sha256(symbol)
        if profile not in EXACT_PROFILE_SHA256:
            reasons.append("profile")
            continue
        flags = (symbol.extras.get("OpF"), symbol.extras.get("SysF"))
        if flags == ("0", "1"):
            suppressed.append(symbol)
            continue
        if flags != (None, None):
            reasons.append("flag_relation")
            continue
        record = _record(program, symbol, profile)
        if record is None:
            reasons.append("parent_or_signal_relation")
        else:
            records.append(record)
    if reasons:
        return ExactSmc2942Match(None, handles, tuple(dict.fromkeys(reasons)))
    source_order = {symbol.handle: index for index, symbol in enumerate(program.symbols.values())}
    records.sort(key=lambda record: source_order[record.symbol.handle])
    suppressed.sort(key=lambda symbol: source_order[symbol.handle])
    return ExactSmc2942Match(
        ExactSmc2942Admission(tuple(records), tuple(suppressed)), handles, ()
    )
