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
from simplwin_authoring.device_pin import (
    DevicePinContractError,
    validate_device_instance_fields,
    validate_device_instance_identity,
    validate_device_instance_pin_fields,
)
from simplwin_authoring.group_state import public_cue_group_marker
from smw_parser.parse_smw import RawBlock

__all__ = [
    "EXPANDABLE_DEVICE_PIN_REASON_CODES",
    "EXPANDABLE_DEVICE_SYMBOL_CONTRACT_SCHEMA",
    "ExpandableDevicePinContract",
    "ExpandableDevicePinContractError",
    "ExpandableDeviceSymbolShape",
    "ExpandablePinList",
    "InstancePinSpace",
    "derive_expandable_device_symbol_shape",
    "expandable_device_pin_contract",
    "expandable_instance_type_agreement",
    "resolve_instance_pin_space",
    "select_expandable_device_pin",
    "validate_expandable_instance_carriage",
]

EXPANDABLE_DEVICE_SYMBOL_CONTRACT_SCHEMA = (
    "simplwin.expandable-device-symbol-contract/v1"
)

EXPANDABLE_DEVICE_PIN_REASON_CODES = (
    "library-unresolvable",
    "library-row-declares-no-device-model-code",
    "library-row-declares-no-expandable-list",
    "library-row-declares-an-unmodeled-expansion-rule",
    "library-row-carries-an-unmodeled-field",
    "library-row-selects-an-ordinal-remapping-method",
    "library-row-declares-a-parameter-expansion-outside-list-one",
    "library-list-declares-a-fixed-count-outside-list-one",
    "library-list-cue-indexes-are-not-dense",
    "library-list-declares-a-count-without-any-cue",
    "library-list-cardinality-bounds-are-malformed",
    "library-list-has-more-than-one-template-cue",
    "library-list-template-is-not-its-last-cue",
    "library-list-template-carries-no-single-placeholder",
    "library-list-fixed-count-disagrees-with-its-enumerated-cues",
    "library-list-is-variable-without-a-template",
    "library-list-carries-an-unmodeled-index-offset",
    "library-list-signal-type-index-is-outside-its-cue-range",
    "library-list-signal-type-declaration-is-ambiguous",
    "library-list-slot-declares-no-signal-type",
    "library-signal-type-is-not-one-type",
    "library-views-disagree",
    "device-block-does-not-name-this-symbol",
    "device-model-code-disagrees-with-the-library-row",
    "instance-is-not-device-carried",
    "instance-declares-no-pin-counts",
    "instance-carries-an-unmodeled-field",
    "instance-is-suppressed",
    "instance-duplicate-pin-field",
    "instance-pin-field-outside-the-declared-range",
    "instance-pin-counts-are-not-monotonic",
    "instance-extent-is-below-the-declared-fixed-count",
    "instance-extent-is-outside-the-declared-cardinality-bounds",
    "instance-extent-disagrees-with-a-fully-enumerated-list",
    "instance-violates-the-declared-expansion-coupling",
    "instance-parameter-carriage-disagrees-with-the-library-row",
    "instance-extents-disagree-with-the-plan",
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

_LISTS = (1, 2, 3)
_DIRECTIONS = ("input", "output")

#: A composite library type does not identify one rebindable signal type.
_SIGNAL_TYPES = {"Digital": "digital", "Analog": "analog", "Serial": "serial"}

#: Materialized pins corroborate digital list 1 and serial list 3. Untyped list 2 has no corroborated default.
_POSITIONAL_TYPE: dict[int, str | None] = {1: "digital", 2: None, 3: "serial"}

_RESERVED_CUE = re.compile(r"\[~.*~\]|\[RESERVED\]", re.IGNORECASE)

_PLACEHOLDER = "#"

#: A register base or list offset changes the origin used to render join numbers.
_INDEX_OFFSET_FIELDS = re.compile(
    r"(Input|Output)(List[123])?RegOffset|Offset(Input|Output)(s|List[123])"
)

_COUPLE_LISTS = "expand_inputs_with_outputs"
_COUPLE_PARAMETERS = "expand_parameters_with_total_inputs_and_outputs"
_EXPAND_FREE = "expand_randomly"

#: CompilerInput and CompilerOutput select the vendor's AddOther Visible remapping table. Only unremapped ordinals are supported.
_ORDINAL_REMAP_FIELDS = re.compile(
    r"(Stub|Relocated)?Compiler(Input|Output)(List[123])?[0-9]*"
)

#: Unclassified fields may introduce a partition, a second pin space or a different origin.
_MODELED_ROW_FIELDS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"ObjTp",
        r"Code",
        r"DeviceCode",
        r"Expand[23]?",
        r"(Input|Output)(List[23])?Cue[1-9][0-9]*",
        r"(Input|Output)(List[23])?SigType[1-9][0-9]*",
        r"NumFixed(Inputs|Outputs)(List[23])?",
        r"(Min|Max)Variable(Inputs|Outputs)(List[23])?",
        r"NumFixedParams",
        r"(Min|Max)VariableParams",
        r"Name",
        r"InstanceName",
        r"Hint",
        r"Label",
        r"FriendlyLabel",
        r"HardwareLabel",
        r"(SC)?HelpID",
        r"ProgramTree",
        r"SymbolTree",
        r"SymbolIcon",
        r"IsVisible",
        r"NoDetail",
        r"Render",
        r"CDSRender",
        r"User",
        r"ObjVer",
        r"CD[AS]ObjVer",
        r"SMWRev",
        r"TIORev",
        r"SysRev[0-9]*",
        r"MinSysRev[A-Za-z]*",
        r"SoftVersion",
        r"CDSReleaseStatus",
        r"CDSProdLine",
        r"CDSName",
        r"CDSDvcType",
        r"CDSRole",
        r"Compatibility",
        r"SymbolCompatibility",
        r"DeviceCompatibility",
        # Alternate compiler cue names refer to the same ordinal.
        r"SmplC(Input|Output)(List[23])?Cue[1-9][0-9]*",
        r"SmplCName",
        r"Smpl-C",
        r"DefVal[1-9][0-9]*",
        r"ParamCue[1-9][0-9]*",
        r"ParamSigType[1-9][0-9]*",
        r"ParamIsGuid[1-9][0-9]*",
        r"DefaultScaleConstant",
        # Editor growth increments do not change the extents saved on the instance.
        r"Expand_by[23]?",
        r"CDSExpand[0-9]*",
        r"CDSImportSimplC",
        r"CheckCnx",
        r"CheckLightingLevelCues",
        r"MoveableFixed",
        r"Helpers[0-9]*",
        r"DfltHelpers[0-9]*",
        r"CDSDefaultHelpers",
        r"Exclusions",
        r"ParentCode",
        r"AllowChild",
        r"MPp",
        r"Pp[1-9][0-9]*",
        r"CompilerCode[0-9]*",
        r"CompilerParamCode[0-9]*",
        r"CompilerType",
        r"CompilerTimePrecision",
        r"StubCompilerCode[0-9]*",
        r"StubCompilerParamCode[0-9]*",
        r"Analyzable[0-9]*",
        r"Convertable[0-9]*",
        r"PPRFConvert",
        r"ConvertIdTo16Bit",
        r"NVRAMByteIsEmpty",
        r"UsesNVRAMByte",
        r"NVStorage",
        r"CompilerMultNVRAM[0-9]*",
        r"SymJam",
        r"CanBeMaster",
        r"IsSlave",
        r"SlaveType",
        r"XioType",
        r"CardNumber",
        r"IsVisible",
        r"IsFake",
        r"IsShareable",
        r"IsCountedObj",
        r"IsDvcExt",
        r"IsDMEndPoint",
        r"IsDM(Input|Output)Card(Stream)?",
        r"IsDMSwitcher",
        r"IsAFrontPanel",
        r"IsClockDriver",
        r"IsIrDriver",
        r"AllowLowRFID",
        r"VNetOk",
        r"VirtualCnx",
        r"TimeSymbol",
        r"NumShaftPositions",
        r"ForceOOSCompute",
        r"BacnetOb[a-z]*ectType",
        r"BacnetObjectName",
        r"DevNameID",
        r"DevSpecialID",
        r"IgnoreBlockedAddresses",
        r"IgnoreEmptyPorts[0-9]*",
        r"TbTreeVis",
        r"SupportsRSD",
        r"CardCageSupport3Series",
        r"GenerateXioJson",
        r"MultiCodeIR",
        r"RFIRFreq",
    )
)
# Is*ToCompiler flags can select symbol-specific numbering.


class ExpandableDevicePinContractError(ValueError):
    """Only the refusal code is safe for publication."""

    def __init__(self, code: str, message: str) -> None:
        if code not in EXPANDABLE_DEVICE_PIN_REASON_CODES:
            raise ValueError(
                "an expandable device pin refusal carries an unregistered reason code"
            )
        super().__init__(message)
        self.code = code


def _one(row: Mapping[str, Sequence[str]], key: str) -> str | None:
    values = row.get(key)
    if not values or len(values) != 1:
        return None
    return values[0]


def _count(row: Mapping[str, Sequence[str]], key: str) -> int | None:
    value = _one(row, key)
    if value is None or not re.fullmatch(r"(0|[1-9][0-9]{0,6})", value):
        return None
    return int(value)


def _list_prefix(direction: str, index: int) -> str:
    base = "Input" if direction == "input" else "Output"
    return base if index == 1 else f"{base}List{index}"


def _cardinality_key(direction: str, index: int, bound: str) -> str:
    plural = "Inputs" if direction == "input" else "Outputs"
    suffix = "" if index == 1 else f"List{index}"
    return f"{bound}Variable{plural}{suffix}"


def _fixed_key(direction: str, index: int) -> str:
    plural = "Inputs" if direction == "input" else "Outputs"
    return f"NumFixed{plural}" if index == 1 else f"NumFixed{plural}List{index}"


@dataclass(frozen=True)
class ExpandablePinList:
    """Fixed cues precede the variable suffix rendered from the template."""

    index: int
    fixed: tuple[tuple[str, str], ...]
    template: tuple[str, str] | None
    minimum: int
    maximum: int

    @property
    def expandable(self) -> bool:
        return self.template is not None

    def extent_bounds(self) -> tuple[int, int]:
        base = len(self.fixed)
        if self.template is None:
            return (base, base)
        return (base + self.minimum, base + self.maximum)

    def slot(self, offset: int) -> tuple[str, str] | None:
        """``(signal_type, cue)`` for a 1-based offset inside this list."""

        if offset < 1:
            return None
        if offset <= len(self.fixed):
            cue, signal_type = self.fixed[offset - 1]
            return signal_type, cue
        if self.template is None:
            return None
        cue, signal_type = self.template
        return signal_type, cue.replace(_PLACEHOLDER, str(offset - len(self.fixed)))

    def to_document(self) -> dict[str, Any]:
        return {
            "list": self.index,
            "fixed": [
                {"cue": cue, "signal_type": signal_type}
                for cue, signal_type in self.fixed
            ],
            "template": (
                None
                if self.template is None
                else {"cue": self.template[0], "signal_type": self.template[1]}
            ),
            "minimum_variable": self.minimum,
            "maximum_variable": self.maximum,
        }

    def to_evidence(self) -> dict[str, Any]:
        return {
            "list": self.index,
            "fixed_pins": len(self.fixed),
            "expandable": self.expandable,
            "minimum_variable": self.minimum,
            "maximum_variable": self.maximum,
        }


@dataclass(frozen=True)
class ExpandableDeviceSymbolShape:
    symbol_code: int
    library_release: str
    device_model_code: str
    inputs: tuple[ExpandablePinList, ...]
    outputs: tuple[ExpandablePinList, ...]
    coupled_lists: tuple[int, ...]
    parameter_bounds: tuple[int, int]
    parameter_expansion: bool

    def lists(self, direction: str) -> tuple[ExpandablePinList, ...]:
        return self.inputs if direction == "input" else self.outputs

    def to_document(self) -> dict[str, Any]:
        return {
            "schema_version": EXPANDABLE_DEVICE_SYMBOL_CONTRACT_SCHEMA,
            "symbol_code": self.symbol_code,
            "library_release": self.library_release,
            "device_model_code": self.device_model_code,
            "coupled_lists": list(self.coupled_lists),
            "parameter_fixed": self.parameter_bounds[0],
            "parameter_maximum_variable": self.parameter_bounds[1],
            "parameter_expansion": self.parameter_expansion,
            "input": [item.to_document() for item in self.inputs],
            "output": [item.to_document() for item in self.outputs],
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
            "coupled_lists": list(self.coupled_lists),
            "parameter_expansion": self.parameter_expansion,
            "input_lists": [item.to_evidence() for item in self.inputs],
            "output_lists": [item.to_evidence() for item in self.outputs],
        }


@dataclass(frozen=True)
class InstancePinSpace:
    shape: ExpandableDeviceSymbolShape
    input_extents: tuple[int, int, int]
    output_extents: tuple[int, int, int]
    parameters: int

    def extents(self, direction: str) -> tuple[int, int, int]:
        return self.input_extents if direction == "input" else self.output_extents

    def declared(self, direction: str) -> int:
        return sum(self.extents(direction))

    def locate(self, direction: str, pin: int) -> tuple[str, str] | None:
        """``(signal_type, cue)`` for one 1-based raw pin index, or ``None``."""

        base = 0
        for item, extent in zip(self.shape.lists(direction), self.extents(direction)):
            if base < pin <= base + extent:
                return item.slot(pin - base)
            base += extent
        return None

    def cue_occurrences(self, direction: str, cue: str) -> int:
        found = 0
        for index in range(1, self.declared(direction) + 1):
            located = self.locate(direction, index)
            if located is not None and located[1] == cue:
                found += 1
        return found

    def to_evidence(self) -> dict[str, Any]:
        return {
            "input_extents": list(self.input_extents),
            "output_extents": list(self.output_extents),
            "declared_input_pins": self.declared("input"),
            "declared_output_pins": self.declared("output"),
            "declared_parameters": self.parameters,
        }


@dataclass(frozen=True)
class ExpandableDevicePin:
    direction: str
    pin: int
    cue: str
    signal_type: str
    #: The join number inside its own list, or ``None`` for a fixed cue.
    join: int | None


@dataclass(frozen=True)
class ExpandableDevicePinContract:
    library: dict[str, Any]
    space: InstancePinSpace
    device_handle: str
    device_address: str | None
    pin: ExpandableDevicePin

    @property
    def shape(self) -> ExpandableDeviceSymbolShape:
        return self.space.shape

    def to_evidence(self) -> dict[str, Any]:
        """Report only address presence. The plan pins the address itself."""

        return {
            "library": dict(self.library),
            "symbol": self.shape.to_evidence(),
            "instance": self.space.to_evidence(),
            "pin": {
                "direction": self.pin.direction,
                "signal_type": self.pin.signal_type,
                "join": self.pin.join,
            },
            "device_handle": self.device_handle,
            "device_address_declared": self.device_address is not None,
        }


def _declared_types(
    row: Mapping[str, Sequence[str]], prefix: str, list_index: int, cues: int
) -> tuple[str, ...]:
    """Serial driver rows type individual slots differently. A lone SigType1 is ambiguous on a multi-cue list."""

    indexes = sorted(
        int(key[len(prefix) + 7 :])
        for key in row
        if re.fullmatch(re.escape(prefix) + r"SigType[1-9][0-9]*", key)
    )
    if any(index > cues for index in indexes):
        raise ExpandableDevicePinContractError(
            "library-list-signal-type-index-is-outside-its-cue-range",
            f"{prefix} types a slot it does not enumerate",
        )
    if indexes == [1] and cues > 1:
        raise ExpandableDevicePinContractError(
            "library-list-signal-type-declaration-is-ambiguous",
            f"{prefix} types only its first slot of {cues}, which reads as either "
            "one typed slot or a whole typed list",
        )
    positional = _POSITIONAL_TYPE[list_index]
    types: list[str] = []
    for position in range(1, cues + 1):
        declared = _one(row, f"{prefix}SigType{position}")
        if declared is None:
            if positional is None:
                raise ExpandableDevicePinContractError(
                    "library-list-slot-declares-no-signal-type",
                    f"{prefix} slot {position} declares no signal type and this "
                    "list's positional type is not established",
                )
            types.append(positional)
            continue
        resolved = _SIGNAL_TYPES.get(declared)
        if resolved is None:
            raise ExpandableDevicePinContractError(
                "library-signal-type-is-not-one-type",
                f"{prefix} declares a signal type that is not exactly one of "
                "digital, analog or serial",
            )
        types.append(resolved)
    return tuple(types)


def _declared_list(
    row: Mapping[str, Sequence[str]], direction: str, index: int
) -> ExpandablePinList:
    prefix = _list_prefix(direction, index)
    if index != 1 and _fixed_key(direction, index) in row:
        raise ExpandableDevicePinContractError(
            "library-list-declares-a-fixed-count-outside-list-one",
            f"{prefix} declares a fixed pin count, which only list 1 does",
        )
    cue_indexes = sorted(
        int(key[len(prefix) + 3 :])
        for key in row
        if re.fullmatch(re.escape(prefix) + r"Cue[1-9][0-9]*", key)
    )
    maximum = _count(row, _cardinality_key(direction, index, "Max")) or 0
    minimum = _count(row, _cardinality_key(direction, index, "Min"))
    if minimum is None:
        minimum = 0
    if minimum > maximum:
        raise ExpandableDevicePinContractError(
            "library-list-cardinality-bounds-are-malformed",
            f"{prefix} declares a minimum above its maximum",
        )
    if not cue_indexes:
        if maximum:
            raise ExpandableDevicePinContractError(
                "library-list-declares-a-count-without-any-cue",
                f"{prefix} declares up to {maximum} pins and names none of them",
            )
        return ExpandablePinList(index, (), None, 0, 0)
    if cue_indexes != list(range(1, len(cue_indexes) + 1)):
        raise ExpandableDevicePinContractError(
            "library-list-cue-indexes-are-not-dense",
            f"{prefix} cue indexes are not dense over 1..{len(cue_indexes)}",
        )
    cues: list[str] = []
    for position in cue_indexes:
        cue = _one(row, f"{prefix}Cue{position}")
        if cue is None:
            raise ExpandableDevicePinContractError(
                "library-list-cue-indexes-are-not-dense",
                f"{prefix} cue {position} is declared more than once",
            )
        cues.append(cue)
    types = _declared_types(row, prefix, index, len(cues))
    placeholders = [
        position for position, cue in enumerate(cues, start=1) if _PLACEHOLDER in cue
    ]
    fixed_declared = _count(row, _fixed_key(direction, index)) if index == 1 else None
    if not placeholders:
        if fixed_declared is not None and fixed_declared != len(cues):
            raise ExpandableDevicePinContractError(
                "library-list-fixed-count-disagrees-with-its-enumerated-cues",
                f"{prefix} declares {fixed_declared} fixed pins and enumerates "
                f"{len(cues)} cues with no template",
            )
        if maximum != 0 and (minimum, maximum) != (len(cues), len(cues)):
            raise ExpandableDevicePinContractError(
                "library-list-is-variable-without-a-template",
                f"{prefix} declares a variable pin count and names no template cue",
            )
        return ExpandablePinList(
            index, tuple(zip(cues, types)), None, 0, 0
        )
    if len(placeholders) > 1:
        raise ExpandableDevicePinContractError(
            "library-list-has-more-than-one-template-cue",
            f"{prefix} carries {len(placeholders)} placeholder cues",
        )
    if placeholders[0] != len(cues):
        raise ExpandableDevicePinContractError(
            "library-list-template-is-not-its-last-cue",
            f"{prefix} carries its placeholder cue before its last enumerated cue",
        )
    template = cues[-1]
    if template.count(_PLACEHOLDER) != 1:
        raise ExpandableDevicePinContractError(
            "library-list-template-carries-no-single-placeholder",
            f"{prefix} template cue carries {template.count(_PLACEHOLDER)} "
            "placeholders",
        )
    fixed = len(cues) - 1
    if (fixed_declared or 0) != fixed:
        raise ExpandableDevicePinContractError(
            "library-list-fixed-count-disagrees-with-its-enumerated-cues",
            f"{prefix} declares {fixed_declared or 0} fixed pins and enumerates "
            f"{fixed} cues before its template",
        )
    if maximum < 1:
        raise ExpandableDevicePinContractError(
            "library-list-cardinality-bounds-are-malformed",
            f"{prefix} names a template cue and declares no variable pin count",
        )
    return ExpandablePinList(
        index,
        tuple(zip(cues[:-1], types[:-1])),
        (template, types[-1]),
        minimum,
        maximum,
    )


def _expansion(row: Mapping[str, Sequence[str]]) -> tuple[tuple[int, ...], bool]:
    """Expand is the rule for list 1. Only modeled spellings establish a coupling."""

    coupled: list[int] = []
    parameters = False
    for index, key in ((1, "Expand"), (2, "Expand2"), (3, "Expand3")):
        value = _one(row, key)
        if value is None or value == _EXPAND_FREE:
            continue
        if value == _COUPLE_LISTS:
            coupled.append(index)
            continue
        if value == _COUPLE_PARAMETERS:
            if index != 1:
                raise ExpandableDevicePinContractError(
                    "library-row-declares-a-parameter-expansion-outside-list-one",
                    f"{key} declares the parameter expansion rule, which is a "
                    "property of the whole row",
                )
            parameters = True
            continue
        raise ExpandableDevicePinContractError(
            "library-row-declares-an-unmodeled-expansion-rule",
            f"{key} declares an expansion rule this contract does not model",
        )
    return tuple(coupled), parameters


def _validate_row_fields(row: Mapping[str, Sequence[str]], *, view: str) -> None:
    for key in sorted(row):
        if _ORDINAL_REMAP_FIELDS.fullmatch(key):
            raise ExpandableDevicePinContractError(
                "library-row-selects-an-ordinal-remapping-method",
                f"the {view} library row selects a compiler ordinal-to-join "
                f"remapping method in {key!r}, and this contract reads no such "
                "method",
            )
    for key in sorted(row):
        if _INDEX_OFFSET_FIELDS.fullmatch(key):
            raise ExpandableDevicePinContractError(
                "library-list-carries-an-unmodeled-index-offset",
                f"the {view} library row declares {key!r}, which states an index "
                "origin this contract has not established",
            )
    for key in sorted(row):
        if any(pattern.fullmatch(key) for pattern in _MODELED_ROW_FIELDS):
            continue
        raise ExpandableDevicePinContractError(
            "library-row-carries-an-unmodeled-field",
            f"the {view} library row carries {key!r}, which this contract has "
            "not classified and which may state an index origin, a partition or "
            "a second pin space",
        )


def _row_declares_a_template(row: Mapping[str, Sequence[str]]) -> bool:
    prefixes = tuple(
        _list_prefix(direction, index) for direction in _DIRECTIONS for index in _LISTS
    )
    return any(
        _PLACEHOLDER in value
        for key, values in row.items()
        if any(
            re.fullmatch(re.escape(prefix) + r"Cue[1-9][0-9]*", key)
            for prefix in prefixes
        )
        for value in values
    )


def derive_expandable_device_symbol_shape(
    enumerated: Mapping[str, Sequence[str]],
    compact: Mapping[str, Sequence[str]],
    *,
    symbol_code: int,
    library_release: str,
) -> ExpandableDeviceSymbolShape:
    """Require the compact and enumerated library views to agree on the template's shape."""

    if not _row_declares_a_template(enumerated):
        raise ExpandableDevicePinContractError(
            "library-row-declares-no-expandable-list",
            "the library row enumerates every pin it declares; an edit-plan/v8 "
            "device-pin rebind is the contract for it",
        )
    _validate_row_fields(enumerated, view="enumerated")
    _validate_row_fields(compact, view="compact")
    model = _one(enumerated, "DeviceCode")
    if model is None or not re.fullmatch(r"[1-9][0-9]{0,9}", model):
        raise ExpandableDevicePinContractError(
            "library-row-declares-no-device-model-code",
            "the library row declares no single device model code",
        )
    if _one(compact, "DeviceCode") != model:
        raise ExpandableDevicePinContractError(
            "library-views-disagree",
            "the two library views disagree about the device model code",
        )
    coupled, parameter_expansion = _expansion(enumerated)
    if (coupled, parameter_expansion) != _expansion(compact):
        raise ExpandableDevicePinContractError(
            "library-views-disagree",
            "the two library views disagree about an expansion rule",
        )
    derived: dict[str, tuple[ExpandablePinList, ...]] = {}
    for direction in _DIRECTIONS:
        full = tuple(_declared_list(enumerated, direction, index) for index in _LISTS)
        second = tuple(_declared_list(compact, direction, index) for index in _LISTS)
        if full != second:
            raise ExpandableDevicePinContractError(
                "library-views-disagree",
                f"the two library views disagree about a {direction} pin list",
            )
        derived[direction] = full
    fixed_parameters = _count(enumerated, "NumFixedParams") or 0
    maximum_parameters = _count(enumerated, "MaxVariableParams") or 0
    if (fixed_parameters, maximum_parameters) != (
        _count(compact, "NumFixedParams") or 0,
        _count(compact, "MaxVariableParams") or 0,
    ):
        raise ExpandableDevicePinContractError(
            "library-views-disagree",
            "the two library views disagree about the parameter bounds",
        )
    return ExpandableDeviceSymbolShape(
        symbol_code=symbol_code,
        library_release=library_release,
        device_model_code=model,
        inputs=derived["input"],
        outputs=derived["output"],
        coupled_lists=coupled,
        parameter_bounds=(fixed_parameters, maximum_parameters),
        parameter_expansion=parameter_expansion,
    )


def _instance_extents(block: RawBlock) -> dict[str, tuple[int, int, int]]:
    def value(key: str) -> int:
        return block.get_int(key) or 0

    if (
        value("n1I") + value("n2I") > value("mI")
        or value("n1O") > value("mO")
        or value("mO") > value("tO")
    ):
        raise ExpandableDevicePinContractError(
            "instance-pin-counts-are-not-monotonic",
            "the instance's declared pin counts do not nest",
        )
    return {
        "input": (
            value("n1I"),
            value("n2I"),
            value("mI") - value("n1I") - value("n2I"),
        ),
        "output": (
            value("n1O"),
            value("mO") - value("n1O"),
            value("tO") - value("mO"),
        ),
    }


def resolve_instance_pin_space(
    block: RawBlock, shape: ExpandableDeviceSymbolShape, *, subject: str
) -> InstancePinSpace:
    try:
        validate_device_instance_identity(block, subject=subject)
    except DevicePinContractError as exc:
        raise ExpandableDevicePinContractError(exc.code, str(exc)) from exc
    if any(len(block.get_all(key)) > 1 for key in ("n1I", "n2I", "n1O", "mI", "mO", "tO")):
        raise ExpandableDevicePinContractError(
            "instance-carries-an-unmodeled-field",
            f"{subject}: device symbol declares a pin count more than once",
        )
    if block.get("mI") is None and block.get("tO") is None:
        raise ExpandableDevicePinContractError(
            "instance-declares-no-pin-counts",
            f"{subject}: device symbol declares no pin extents at all",
        )
    extents = _instance_extents(block)
    for direction in _DIRECTIONS:
        for item, extent in zip(shape.lists(direction), extents[direction]):
            low, high = item.extent_bounds()
            if not item.expandable:
                if extent != low:
                    raise ExpandableDevicePinContractError(
                        "instance-extent-disagrees-with-a-fully-enumerated-list",
                        f"{subject}: {direction} list {item.index} is enumerated to "
                        f"{low} pins and the instance declares {extent}",
                    )
                continue
            if extent < len(item.fixed):
                raise ExpandableDevicePinContractError(
                    "instance-extent-is-below-the-declared-fixed-count",
                    f"{subject}: {direction} list {item.index} declares fewer pins "
                    "than the library row's fixed part",
                )
            if not low <= extent <= high:
                raise ExpandableDevicePinContractError(
                    "instance-extent-is-outside-the-declared-cardinality-bounds",
                    f"{subject}: {direction} list {item.index} is expanded outside "
                    "the library row's declared bounds",
                )
    for index in shape.coupled_lists:
        if extents["input"][index - 1] != extents["output"][index - 1]:
            raise ExpandableDevicePinContractError(
                "instance-violates-the-declared-expansion-coupling",
                f"{subject}: the library row couples input and output list "
                f"{index}, and the instance's own counts disagree",
            )
    parameters = block.get_int("mP") or 0
    fixed_parameters, maximum_parameters = shape.parameter_bounds
    variable = sum(
        extent - len(item.fixed)
        for direction in _DIRECTIONS
        for item, extent in zip(shape.lists(direction), extents[direction])
        if item.expandable
    )
    if shape.parameter_expansion:
        if parameters != fixed_parameters + variable:
            raise ExpandableDevicePinContractError(
                "instance-parameter-carriage-disagrees-with-the-library-row",
                f"{subject}: the library row expands parameters with its variable "
                "pins and the instance's parameter count disagrees",
            )
    elif not fixed_parameters <= parameters <= fixed_parameters + maximum_parameters:
        raise ExpandableDevicePinContractError(
            "instance-parameter-carriage-disagrees-with-the-library-row",
            f"{subject}: the instance declares a parameter count outside the "
            "library row's declared bounds",
        )
    declared_parameters = sorted(
        int(key[1:])
        for key, _value in block.pairs
        if re.fullmatch(r"P[1-9][0-9]*", key)
    )
    if declared_parameters != list(range(1, parameters + 1)):
        raise ExpandableDevicePinContractError(
            "instance-parameter-carriage-disagrees-with-the-library-row",
            f"{subject}: the instance's parameter fields are not dense over its "
            "own declared parameter count",
        )
    return InstancePinSpace(shape, extents["input"], extents["output"], parameters)


def validate_expandable_instance_carriage(
    block: RawBlock, space: InstancePinSpace, *, subject: str
) -> None:
    """Changing a join preserves the parameter carriage coupled to the instance's existing extents."""

    try:
        validate_device_instance_fields(block, subject=subject, allow_parameters=True)
        validate_device_instance_pin_fields(
            block,
            declared_inputs=space.declared("input"),
            declared_outputs=space.declared("output"),
            subject=subject,
        )
    except DevicePinContractError as exc:
        if exc.code not in EXPANDABLE_DEVICE_PIN_REASON_CODES:
            raise ExpandableDevicePinContractError(
                "instance-carries-an-unmodeled-field", str(exc)
            ) from exc
        raise ExpandableDevicePinContractError(exc.code, str(exc)) from exc


def select_expandable_device_pin(
    space: InstancePinSpace, *, direction: str, pin: int, cue: str, subject: str
) -> ExpandableDevicePin:
    located = space.locate(direction, pin)
    if located is None:
        raise ExpandableDevicePinContractError(
            "pin-is-not-declared",
            f"{subject}: {direction} pin {pin} is outside this instance's declared "
            "pin space",
        )
    signal_type, declared_cue = located
    if declared_cue != cue:
        raise ExpandableDevicePinContractError(
            "pin-cue-disagrees-with-the-library-row",
            f"{subject}: {direction} pin {pin} cue disagrees with the library row",
        )
    if public_cue_group_marker(declared_cue) is not None:
        raise ExpandableDevicePinContractError(
            "pin-cue-is-a-group-marker",
            f"{subject}: {direction} pin {pin} is a pin-group marker, not a "
            "wireable pin",
        )
    if _RESERVED_CUE.fullmatch(declared_cue):
        raise ExpandableDevicePinContractError(
            "pin-cue-is-reserved",
            f"{subject}: {direction} pin {pin} is a reserved placeholder in the "
            "library row",
        )
    if space.cue_occurrences(direction, cue) != 1:
        raise ExpandableDevicePinContractError(
            "pin-cue-is-ambiguous-in-its-direction",
            f"{subject}: {direction} pin cue is ambiguous across this instance's "
            "own pin space",
        )
    base = 0
    join: int | None = None
    for item, extent in zip(space.shape.lists(direction), space.extents(direction)):
        if base < pin <= base + extent:
            offset = pin - base
            if offset > len(item.fixed):
                join = offset - len(item.fixed)
            break
        base += extent
    return ExpandableDevicePin(direction, pin, cue, signal_type, join)


def expandable_instance_type_agreement(
    space: InstancePinSpace,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    signal_types: Mapping[int, str],
) -> tuple[int, int]:
    """Any disagreement in materialized wiring invalidates the inferred correspondence for the whole direction."""

    checked = 0
    skipped = 0
    for direction, bindings in (("input", inputs), ("output", outputs)):
        for index, handle in sorted(bindings.items()):
            located = space.locate(direction, index)
            if located is None:
                raise ExpandableDevicePinContractError(
                    "materialized-pin-is-not-declared",
                    f"materialized {direction} pin {index} is outside this "
                    "instance's declared pin space",
                )
            declared_type, cue = located
            if public_cue_group_marker(cue) is not None:
                raise ExpandableDevicePinContractError(
                    "materialized-pin-binds-a-group-marker",
                    f"materialized {direction} pin {index} binds a signal to a "
                    "pin-group marker, which no real instance does",
                )
            if _RESERVED_CUE.fullmatch(cue):
                raise ExpandableDevicePinContractError(
                    "materialized-pin-binds-a-reserved-cue",
                    f"materialized {direction} pin {index} binds a signal to a "
                    "reserved placeholder, which no real instance does",
                )
            observed = signal_types.get(handle)
            if observed is None:
                skipped += 1
                continue
            if observed != declared_type:
                raise ExpandableDevicePinContractError(
                    "materialized-pin-type-disagrees-with-the-library-row",
                    f"materialized {direction} pin {index} binds a {observed} "
                    f"signal where the derived pin space declares {declared_type}",
                )
            checked += 1
    return checked, skipped


def expandable_device_pin_contract(
    library: ResolvedDeviceSymbolLibrary,
    block: RawBlock,
    device_block: RawBlock,
    *,
    symbol_code: int,
    symbol_handle: int,
    expected_device_model_code: str,
    expected_contract_sha256: str,
    expected_input_extents: Sequence[int],
    expected_output_extents: Sequence[int],
    direction: str,
    pin: int,
    cue: str,
    subject: str,
) -> ExpandableDevicePinContract:
    try:
        enumerated, compact = library.rows(symbol_code)
    except DeviceSymbolLibraryError as exc:
        raise ExpandableDevicePinContractError(
            "library-unresolvable", f"{subject}: {exc}"
        ) from exc
    shape = derive_expandable_device_symbol_shape(
        enumerated,
        compact,
        symbol_code=symbol_code,
        library_release=library.declared_release,
    )
    if device_block.get("SmH") != str(symbol_handle):
        raise ExpandableDevicePinContractError(
            "device-block-does-not-name-this-symbol",
            f"{subject}: the device block does not name this symbol back",
        )
    model = device_block.get("DvC")
    if model != shape.device_model_code or model != expected_device_model_code:
        raise ExpandableDevicePinContractError(
            "device-model-code-disagrees-with-the-library-row",
            f"{subject}: the device's declared model code disagrees with the "
            "library row or with the plan",
        )
    if shape.contract_sha256 != expected_contract_sha256:
        raise ExpandableDevicePinContractError(
            "contract-identity-disagrees",
            f"{subject}: the derived device symbol contract identity disagrees "
            "with the one the plan pins",
        )
    space = resolve_instance_pin_space(block, shape, subject=subject)
    if (
        list(space.input_extents) != list(expected_input_extents)
        or list(space.output_extents) != list(expected_output_extents)
    ):
        raise ExpandableDevicePinContractError(
            "instance-extents-disagree-with-the-plan",
            f"{subject}: this instance is expanded to a different pin space than "
            "the plan was authored against",
        )
    validate_expandable_instance_carriage(block, space, subject=subject)
    selected = select_expandable_device_pin(
        space, direction=direction, pin=pin, cue=cue, subject=subject
    )
    return ExpandableDevicePinContract(
        library=library.to_evidence(),
        space=space,
        device_handle=str(device_block.get("H")),
        device_address=device_block.get("Ad"),
        pin=selected,
    )
