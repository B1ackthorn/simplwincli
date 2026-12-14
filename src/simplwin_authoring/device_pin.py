from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Any, Mapping, Sequence

from simplwin_assets import canonical_json

from simpl_compiler.device_symbol_lock import (
    DeviceSymbolLibraryError,
    ResolvedDeviceSymbolLibrary,
)
from simplwin_authoring.group_state import (
    GROUP_STATE_COUNT_FIELDS,
    GROUP_STATE_SLOT_PREFIX,
    public_cue_group_marker,
)
from smw_parser.parse_smw import RawBlock

__all__ = [
    "DEVICE_PIN_REASON_CODES",
    "DEVICE_SYMBOL_CONTRACT_SCHEMA",
    "DeclaredPinList",
    "DevicePin",
    "DevicePinContract",
    "DevicePinContractError",
    "DeviceSymbolShape",
    "derive_device_symbol_shape",
    "device_instance_type_agreement",
    "device_pin_contract",
    "select_device_pin",
    "validate_device_instance_carriage",
    "validate_device_instance_fields",
    "validate_device_instance_identity",
    "validate_device_instance_pin_fields",
]

DEVICE_SYMBOL_CONTRACT_SCHEMA = "simplwin.device-symbol-contract/v1"

DEVICE_PIN_REASON_CODES = (
    "library-unresolvable",
    "library-row-declares-no-device-model-code",
    "library-row-declares-parameters",
    "library-row-declares-a-fixed-and-variable-pin-split",
    "library-list-declares-cues-without-a-count",
    "library-list-cardinality-is-variable",
    "library-list-is-not-enumerated-to-its-count",
    "library-list-cue-indexes-are-not-dense",
    "library-list-declares-no-signal-type",
    "library-list-signal-type-declaration-is-partial",
    "library-signal-type-is-not-one-type",
    "library-views-disagree",
    "device-block-does-not-name-this-symbol",
    "device-model-code-disagrees-with-the-library-row",
    "instance-is-not-device-carried",
    "instance-declares-no-pin-counts",
    "instance-carries-an-unmodeled-field",
    "instance-is-suppressed",
    "instance-declares-parameters",
    "instance-duplicate-pin-field",
    "instance-pin-field-outside-the-declared-range",
    "instance-declared-counts-disagree-with-the-library-row",
    "materialized-pin-is-not-declared",
    "materialized-pin-binds-a-reserved-cue",
    "materialized-pin-binds-a-group-marker",
    "materialized-pin-type-disagrees-with-the-library-row",
    "pin-is-not-declared",
    "pin-cue-disagrees-with-the-library-row",
    "pin-cue-is-reserved",
    "pin-cue-is-a-group-marker",
    "pin-cue-is-ambiguous-in-its-direction",
    "contract-identity-disagrees",
)

#: The first pin list has no numeric suffix.
_LISTS = (1, 2, 3)

#: A composite library type cannot establish a single signal type for rebinding.
_SIGNAL_TYPES = {"Digital": "digital", "Analog": "analog", "Serial": "serial"}

#: Bracketed cues such as [enable] are wireable unless they match a reserved spelling.
_RESERVED_CUE = re.compile(r"\[~.*~\]|\[RESERVED\]", re.IGNORECASE)

#: The library's fixed/variable split does not establish the raw index of the fixed pins.
_REFUSED_ROW_FIELDS = {
    "NumFixedParams": "library-row-declares-parameters",
    "MinVariableParams": "library-row-declares-parameters",
    "MaxVariableParams": "library-row-declares-parameters",
    "MPp": "library-row-declares-parameters",
    "NumFixedInputs": "library-row-declares-a-fixed-and-variable-pin-split",
    "NumFixedOutputs": "library-row-declares-a-fixed-and-variable-pin-split",
}
_PARAMETER_CUE = re.compile(r"ParamCue[0-9]+")

#: An unknown instance field could qualify a pin. Editor group state needs its own carriage proof.
_ALLOWED_INSTANCE_FIELDS = frozenset(
    {
        "ObjTp",
        "H",
        "SmC",
        "Nm",
        "ObjVer",
        "SmVr",
        "DvH",
        "PrH",
        "CF",
        "n1I",
        "n2I",
        "n1O",
        "mI",
        "mO",
        "tO",
        "mC",
    }
)
_ALLOWED_INSTANCE_FAMILIES = ("I", "O", "C", "Cmn")
_NUMBERED_FIELD = re.compile(r"([A-Za-z]+)([1-9][0-9]*)")

#: A suppressed declaration omits its descendants from the compiled artifacts.
_SUPPRESSION_FIELD = "OpF"

_FORBIDDEN_INSTANCE_FIELDS = {
    *GROUP_STATE_COUNT_FIELDS,
    f"{GROUP_STATE_SLOT_PREFIX}I",
    f"{GROUP_STATE_SLOT_PREFIX}O",
}


class DevicePinContractError(ValueError):
    """Only the refusal code is safe for publication."""

    def __init__(self, code: str, message: str) -> None:
        if code not in DEVICE_PIN_REASON_CODES:
            raise ValueError("a device pin refusal carries an unregistered reason code")
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class DeclaredPinList:
    index: int
    count: int
    #: A single list-wide type expands to one entry per declared pin.
    signal_types: tuple[str, ...]
    cues: tuple[str, ...]

    def to_evidence(self) -> dict[str, Any]:
        return {"list": self.index, "count": self.count}


@dataclass(frozen=True)
class DeviceSymbolShape:
    symbol_code: int
    library_release: str
    device_model_code: str
    inputs: tuple[DeclaredPinList, ...]
    outputs: tuple[DeclaredPinList, ...]

    def lists(self, direction: str) -> tuple[DeclaredPinList, ...]:
        return self.inputs if direction == "input" else self.outputs

    def declared(self, direction: str) -> int:
        return sum(item.count for item in self.lists(direction))

    def counts(self, direction: str) -> tuple[int, int, int]:
        lists = self.lists(direction)
        return (lists[0].count, lists[1].count, lists[2].count)

    def locate(self, direction: str, pin: int) -> tuple[str, str] | None:
        """``(signal_type, cue)`` for one 1-based global pin index, or ``None``."""

        base = 0
        for item in self.lists(direction):
            if base < pin <= base + item.count:
                offset = pin - base - 1
                return item.signal_types[offset], item.cues[offset]
            base += item.count
        return None

    def to_document(self) -> dict[str, Any]:
        """The exact document whose digest a plan pins."""

        return {
            "schema_version": DEVICE_SYMBOL_CONTRACT_SCHEMA,
            "symbol_code": self.symbol_code,
            "library_release": self.library_release,
            "device_model_code": self.device_model_code,
            "input": [
                {
                    "list": item.index,
                    "count": item.count,
                    "signal_types": list(item.signal_types),
                    "cues": list(item.cues),
                }
                for item in self.inputs
            ],
            "output": [
                {
                    "list": item.index,
                    "count": item.count,
                    "signal_types": list(item.signal_types),
                    "cues": list(item.cues),
                }
                for item in self.outputs
            ],
        }

    @property
    def contract_sha256(self) -> str:
        return sha256(canonical_json(self.to_document())).hexdigest()

    def to_evidence(self) -> dict[str, Any]:
        """Counts and identities only: never a cue, a name, or a customer fact."""

        return {
            "symbol_code": self.symbol_code,
            "library_release": self.library_release,
            "device_model_code": self.device_model_code,
            "contract_sha256": self.contract_sha256,
            "declared_input_pins": self.declared("input"),
            "declared_output_pins": self.declared("output"),
            "input_lists": [item.to_evidence() for item in self.inputs],
            "output_lists": [item.to_evidence() for item in self.outputs],
        }


@dataclass(frozen=True)
class DevicePin:
    direction: str
    pin: int
    cue: str
    signal_type: str


@dataclass(frozen=True)
class DevicePinContract:
    library: dict[str, Any]
    shape: DeviceSymbolShape
    device_handle: str
    device_address: str | None
    pin: DevicePin

    def to_evidence(self) -> dict[str, Any]:
        """Publish only address presence. The untouched-block ledger covers the pinned address bytes."""

        return {
            "library": dict(self.library),
            "symbol": self.shape.to_evidence(),
            "device_handle": self.device_handle,
            "device_address_declared": self.device_address is not None,
        }


def _one(row: Mapping[str, Sequence[str]], key: str) -> str | None:
    values = row.get(key)
    if not values or len(values) != 1:
        return None
    return values[0]


def _count(row: Mapping[str, Sequence[str]], key: str) -> int | None:
    value = _one(row, key)
    if value is None:
        return None
    if not re.fullmatch(r"(0|[1-9][0-9]{0,6})", value):
        return None
    return int(value)


def _list_prefix(direction: str, index: int) -> str:
    base = "Input" if direction == "input" else "Output"
    return base if index == 1 else f"{base}List{index}"


def _cardinality_key(direction: str, index: int, bound: str) -> str:
    plural = "Inputs" if direction == "input" else "Outputs"
    suffix = "" if index == 1 else f"List{index}"
    return f"{bound}Variable{plural}{suffix}"


def _declared_list(
    row: Mapping[str, Sequence[str]], direction: str, index: int
) -> DeclaredPinList:
    prefix = _list_prefix(direction, index)
    maximum = _count(row, _cardinality_key(direction, index, "Max"))
    minimum = _count(row, _cardinality_key(direction, index, "Min"))
    cue_indexes = sorted(
        int(key[len(prefix) + 3 :])
        for key in row
        if re.fullmatch(re.escape(prefix) + r"Cue[1-9][0-9]*", key)
    )
    if maximum is None or maximum == 0:
        # A stray type on a zero-length list has no reachable index.
        if cue_indexes:
            raise DevicePinContractError(
                "library-list-declares-cues-without-a-count",
                f"{prefix} declares cues without a declared pin count",
            )
        return DeclaredPinList(index, 0, (), ())
    if minimum is not None and minimum != maximum:
        raise DevicePinContractError(
            "library-list-cardinality-is-variable",
            f"{prefix} declares a variable pin count",
        )
    if len(cue_indexes) != maximum:
        raise DevicePinContractError(
            "library-list-is-not-enumerated-to-its-count",
            f"{prefix} declares {maximum} pins and enumerates "
            f"{len(cue_indexes)} cues",
        )
    if cue_indexes != list(range(1, maximum + 1)):
        raise DevicePinContractError(
            "library-list-cue-indexes-are-not-dense",
            f"{prefix} cue indexes are not dense over 1..{maximum}",
        )
    cues: list[str] = []
    for position in range(1, maximum + 1):
        cue = _one(row, f"{prefix}Cue{position}")
        if cue is None:
            raise DevicePinContractError(
                "library-list-is-not-enumerated-to-its-count",
                f"{prefix} cue {position} is absent or declared more than once",
            )
        cues.append(cue)
    return DeclaredPinList(
        index, maximum, _declared_types(row, prefix, maximum), tuple(cues)
    )


def _declared_types(
    row: Mapping[str, Sequence[str]], prefix: str, count: int
) -> tuple[str, ...]:
    """Fixed rows type either the entire list once or every pin densely."""

    indexes = sorted(
        int(key[len(prefix) + 7 :])
        for key in row
        if re.fullmatch(re.escape(prefix) + r"SigType[1-9][0-9]*", key)
    )
    if not indexes:
        raise DevicePinContractError(
            "library-list-declares-no-signal-type",
            f"{prefix} declares {count} pins and no signal type",
        )
    if indexes == [1]:
        declared = [_one(row, f"{prefix}SigType1")] * count
    elif indexes == list(range(1, count + 1)):
        declared = [_one(row, f"{prefix}SigType{position}") for position in indexes]
    else:
        raise DevicePinContractError(
            "library-list-signal-type-declaration-is-partial",
            f"{prefix} types neither the whole list once nor every one of its "
            f"{count} pins",
        )
    types: list[str] = []
    for value in declared:
        resolved = _SIGNAL_TYPES.get(value) if value is not None else None
        if resolved is None:
            raise DevicePinContractError(
                "library-signal-type-is-not-one-type",
                f"{prefix} declares a signal type that is not exactly one of "
                "digital, analog or serial",
            )
        types.append(resolved)
    return tuple(types)


def _refuse_unusable_row(row: Mapping[str, Sequence[str]]) -> None:
    for key, code in _REFUSED_ROW_FIELDS.items():
        if key in row:
            raise DevicePinContractError(
                code, f"the library row declares {key}, which this contract does not model"
            )
    if any(_PARAMETER_CUE.fullmatch(key) for key in row):
        raise DevicePinContractError(
            "library-row-declares-parameters",
            "the library row enumerates parameter cues, which this contract does "
            "not model",
        )


def derive_device_symbol_shape(
    enumerated: Mapping[str, Sequence[str]],
    compact: Mapping[str, Sequence[str]],
    *,
    symbol_code: int,
    library_release: str,
) -> DeviceSymbolShape:
    """Require the compact and enumerated library views to agree wherever their declarations overlap."""

    _refuse_unusable_row(enumerated)
    _refuse_unusable_row(compact)
    model = _one(enumerated, "DeviceCode")
    if model is None or not re.fullmatch(r"[1-9][0-9]{0,9}", model):
        raise DevicePinContractError(
            "library-row-declares-no-device-model-code",
            "the library row declares no single device model code",
        )
    if _one(compact, "DeviceCode") != model:
        raise DevicePinContractError(
            "library-views-disagree",
            "the two library views disagree about the device model code",
        )
    derived: dict[str, tuple[DeclaredPinList, ...]] = {}
    for direction in ("input", "output"):
        full = tuple(_declared_list(enumerated, direction, index) for index in _LISTS)
        for index in _LISTS:
            prefix = _list_prefix(direction, index)
            item = full[index - 1]
            if (_count(compact, _cardinality_key(direction, index, "Max")) or 0) != item.count:
                raise DevicePinContractError(
                    "library-views-disagree",
                    f"the two library views disagree about {prefix}'s pin count",
                )
            if item.count == 0:
                continue
            if _declared_types(compact, prefix, item.count) != item.signal_types:
                raise DevicePinContractError(
                    "library-views-disagree",
                    f"the two library views disagree about a {prefix} signal type",
                )
            for position in range(1, item.count + 1):
                declared = _one(compact, f"{prefix}Cue{position}")
                if declared is not None and declared != item.cues[position - 1]:
                    raise DevicePinContractError(
                        "library-views-disagree",
                        f"the two library views disagree about a {prefix} cue",
                    )
        derived[direction] = full
    return DeviceSymbolShape(
        symbol_code=symbol_code,
        library_release=library_release,
        device_model_code=model,
        inputs=derived["input"],
        outputs=derived["output"],
    )


def validate_device_instance_identity(block: RawBlock, *, subject: str) -> None:
    if any(
        len(block.get_all(key)) != 1
        for key in ("ObjTp", "H", "SmC", "Nm", "PrH", "DvH")
    ):
        raise DevicePinContractError(
            "instance-carries-an-unmodeled-field",
            f"{subject}: device symbol identity fields are malformed",
        )


def validate_device_instance_fields(
    block: RawBlock, *, subject: str, allow_parameters: bool = False
) -> None:
    """Parameter fields are admissible only when the caller separately proves their carriage."""

    if block.get(_SUPPRESSION_FIELD) is not None:
        raise DevicePinContractError(
            "instance-is-suppressed",
            f"{subject}: declaration carries the suppression flag "
            f"{_SUPPRESSION_FIELD}, whose only understood value emits no record",
        )
    for key, _value in block.pairs:
        if key in _FORBIDDEN_INSTANCE_FIELDS:
            raise DevicePinContractError(
                "instance-carries-an-unmodeled-field",
                f"{subject}: device symbol carries editor group state, which is "
                "derived from a module interface and not from a library row",
            )
        if key in _ALLOWED_INSTANCE_FIELDS:
            continue
        match = _NUMBERED_FIELD.fullmatch(key)
        if allow_parameters and (
            key == "mP" or (match is not None and match.group(1) == "P")
        ):
            continue
        if match is not None and match.group(1) in _ALLOWED_INSTANCE_FAMILIES:
            continue
        if match is not None and match.group(1) == "P":
            raise DevicePinContractError(
                "instance-declares-parameters",
                f"{subject}: device symbol declares a parameter, which a device "
                "pin rebind does not model",
            )
        raise DevicePinContractError(
            "instance-carries-an-unmodeled-field",
            f"{subject}: device symbol raw carriage carries an unmodeled field "
            f"{key!r}",
        )
    if not allow_parameters and block.get("mP") is not None:
        raise DevicePinContractError(
            "instance-declares-parameters",
            f"{subject}: device symbol declares a parameter count",
        )


def validate_device_instance_pin_fields(
    block: RawBlock,
    *,
    declared_inputs: int,
    declared_outputs: int,
    subject: str,
) -> None:
    for prefix, declared in (("I", declared_inputs), ("O", declared_outputs)):
        indexes = [
            int(key[1:])
            for key, _value in block.pairs
            if re.fullmatch(rf"{prefix}[1-9][0-9]*", key)
        ]
        if len(indexes) != len(set(indexes)):
            raise DevicePinContractError(
                "instance-duplicate-pin-field",
                f"{subject}: duplicate raw {prefix} pin field",
            )
        if any(not 1 <= index <= declared for index in indexes):
            raise DevicePinContractError(
                "instance-pin-field-outside-the-declared-range",
                f"{subject}: raw {prefix} pin field outside the declared range",
            )


def validate_device_instance_carriage(
    block: RawBlock, shape: DeviceSymbolShape, *, subject: str
) -> None:
    """Match all three declared list lengths per direction to recover library indices from sparse wiring."""

    validate_device_instance_identity(block, subject=subject)
    if any(
        len(block.get_all(key)) != 1 for key in ("n1I", "n1O", "mI", "mO", "tO")
    ):
        raise DevicePinContractError(
            "instance-declares-no-pin-counts",
            f"{subject}: device symbol declares no complete pin-count set",
        )
    validate_device_instance_fields(block, subject=subject)
    observed = {
        "input": (
            block.get_int("n1I") or 0,
            block.get_int("n2I") or 0,
            (block.get_int("mI") or 0)
            - (block.get_int("n1I") or 0)
            - (block.get_int("n2I") or 0),
        ),
        "output": (
            block.get_int("n1O") or 0,
            (block.get_int("mO") or 0) - (block.get_int("n1O") or 0),
            (block.get_int("tO") or 0) - (block.get_int("mO") or 0),
        ),
    }
    for direction in ("input", "output"):
        if observed[direction] != shape.counts(direction):
            raise DevicePinContractError(
                "instance-declared-counts-disagree-with-the-library-row",
                f"{subject}: declared {direction} pin counts disagree with the "
                "locked library row",
            )
    validate_device_instance_pin_fields(
        block,
        declared_inputs=shape.declared("input"),
        declared_outputs=shape.declared("output"),
        subject=subject,
    )


def select_device_pin(
    shape: DeviceSymbolShape, *, direction: str, pin: int, cue: str, subject: str
) -> DevicePin:
    located = shape.locate(direction, pin)
    if located is None:
        raise DevicePinContractError(
            "pin-is-not-declared",
            f"{subject}: {direction} pin {pin} is outside the library row's "
            "declared pin space",
        )
    signal_type, declared_cue = located
    if declared_cue != cue:
        raise DevicePinContractError(
            "pin-cue-disagrees-with-the-library-row",
            f"{subject}: {direction} pin {pin} cue disagrees with the library row",
        )
    if public_cue_group_marker(declared_cue) is not None:
        raise DevicePinContractError(
            "pin-cue-is-a-group-marker",
            f"{subject}: {direction} pin {pin} is a pin-group marker, not a "
            "wireable pin",
        )
    if _RESERVED_CUE.fullmatch(declared_cue):
        raise DevicePinContractError(
            "pin-cue-is-reserved",
            f"{subject}: {direction} pin {pin} is a reserved placeholder in the "
            "library row",
        )
    occurrences = sum(
        1 for item in shape.lists(direction) for value in item.cues if value == cue
    )
    if occurrences != 1:
        raise DevicePinContractError(
            "pin-cue-is-ambiguous-in-its-direction",
            f"{subject}: {direction} pin cue is ambiguous in the library row",
        )
    return DevicePin(direction, pin, cue, signal_type)


def device_instance_type_agreement(
    shape: DeviceSymbolShape,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    signal_types: Mapping[int, str],
) -> tuple[int, int]:
    """A type disagreement anywhere in the instance invalidates the derived index space."""

    checked = 0
    skipped = 0
    for direction, bindings in (("input", inputs), ("output", outputs)):
        for index, handle in sorted(bindings.items()):
            located = shape.locate(direction, index)
            if located is None:
                raise DevicePinContractError(
                    "materialized-pin-is-not-declared",
                    f"materialized {direction} pin {index} is outside the library "
                    "row's declared pin space",
                )
            declared_type, cue = located
            if public_cue_group_marker(cue) is not None:
                raise DevicePinContractError(
                    "materialized-pin-binds-a-group-marker",
                    f"materialized {direction} pin {index} binds a signal to a "
                    "pin-group marker, which no real instance does",
                )
            if _RESERVED_CUE.fullmatch(cue):
                raise DevicePinContractError(
                    "materialized-pin-binds-a-reserved-cue",
                    f"materialized {direction} pin {index} binds a signal to a "
                    "reserved placeholder, which no real instance does",
                )
            observed = signal_types.get(handle)
            if observed is None:
                skipped += 1
                continue
            if observed != declared_type:
                raise DevicePinContractError(
                    "materialized-pin-type-disagrees-with-the-library-row",
                    f"materialized {direction} pin {index} binds a {observed} "
                    f"signal where the library row declares {declared_type}",
                )
            checked += 1
    return checked, skipped


def device_pin_contract(
    library: ResolvedDeviceSymbolLibrary,
    block: RawBlock,
    device_block: RawBlock,
    *,
    symbol_code: int,
    symbol_handle: int,
    expected_device_model_code: str,
    expected_contract_sha256: str,
    direction: str,
    pin: int,
    cue: str,
    subject: str,
) -> DevicePinContract:
    try:
        enumerated, compact = library.rows(symbol_code)
    except DeviceSymbolLibraryError as exc:
        raise DevicePinContractError(
            "library-unresolvable", f"{subject}: {exc}"
        ) from exc
    shape = derive_device_symbol_shape(
        enumerated,
        compact,
        symbol_code=symbol_code,
        library_release=library.declared_release,
    )
    if device_block.get("SmH") != str(symbol_handle):
        raise DevicePinContractError(
            "device-block-does-not-name-this-symbol",
            f"{subject}: the device block does not name this symbol back",
        )
    model = device_block.get("DvC")
    if model != shape.device_model_code or model != expected_device_model_code:
        raise DevicePinContractError(
            "device-model-code-disagrees-with-the-library-row",
            f"{subject}: the device's declared model code disagrees with the "
            "library row or with the plan",
        )
    if shape.contract_sha256 != expected_contract_sha256:
        raise DevicePinContractError(
            "contract-identity-disagrees",
            f"{subject}: the derived device symbol contract identity disagrees "
            "with the one the plan pins",
        )
    validate_device_instance_carriage(block, shape, subject=subject)
    selected = select_device_pin(
        shape, direction=direction, pin=pin, cue=cue, subject=subject
    )
    return DevicePinContract(
        library=library.to_evidence(),
        shape=shape,
        device_handle=str(device_block.get("H")),
        device_address=device_block.get("Ad"),
        pin=selected,
    )
