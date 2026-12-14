from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping, Protocol, Sequence

if __package__:
    from .lint_findings import Finding
    from .parse_smw import PIN_RE, RawBlock, RawDocument
else:  # Preserve direct `python lint_smw.py` use.
    from lint_findings import Finding
    from parse_smw import PIN_RE, RawBlock, RawDocument

__all__ = [
    "ARITY_CLASSES",
    "COUPLED_VARIABLE_IO",
    "PIN_DECLARED_UNWIRED_RULE",
    "SYMBOL_PIN_WIRING_SCHEMA",
    "SymbolArityProfile",
    "SymbolLibraryView",
    "arity_census",
    "classify_symbol_arity",
    "pin_declared_unwired_findings",
]

SYMBOL_PIN_WIRING_SCHEMA = "simplwin.lint-symbol-pin-wiring/v1"
PIN_DECLARED_UNWIRED_RULE = "sm.pin_declared_unwired"
PIN_WIRING_STATS_RULE = "stats.symbol_pin_wiring"

FIXED = "fixed"
VARIABLE_INPUTS = "variable-inputs"
VARIABLE_OUTPUTS = "variable-outputs"
INDEPENDENT_VARIABLE_IO = "independent-variable-io"
COUPLED_VARIABLE_IO = "coupled-variable-io"
UNCLASSIFIED = "unclassified"

ARITY_CLASSES = (
    FIXED,
    VARIABLE_INPUTS,
    VARIABLE_OUTPUTS,
    INDEPENDENT_VARIABLE_IO,
    COUPLED_VARIABLE_IO,
    UNCLASSIFIED,
)

#: The join placeholder that makes a list's trailing cue a template.
_PLACEHOLDER = "#"

#: The one expansion rule read here; parameter-coupled and free rules state other extent relations.
_COUPLE_LISTS = "expand_inputs_with_outputs"

#: Rows selecting a compiler ordinal remapping reorder pins; they are refused, as in expandable_device_pin.
_ORDINAL_REMAP_FIELDS = re.compile(
    r"(Stub|Relocated)?Compiler(Input|Output)(List[123])?[0-9]*"
)

#: Only the OffsetOutputs index origin is read, re-proved against the row's fixed input count.
_INDEX_OFFSET_FIELDS = re.compile(
    r"(Input|Output)(List[123])?RegOffset|Offset(Inputs|Params|"
    r"(Input|Output)List[123])"
)

#: Row field families read or inert; a row with any other (list partition, second pin space, reported extent) is unclassified.
_MODELED_ROW_FIELDS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"ObjTp",
        r"Code",
        r"DeviceCode",
        r"Expand[23]?",
        r"(Input|Output)(List[23])?Cue[1-9][0-9]*",
        r"NumFixed(Inputs|Outputs)(List[23])?",
        r"(Min|Max)Variable(Inputs|Outputs)(List[23])?",
        r"OffsetOutputs",
        # -- inert: per-slot signal types; this rule asks only whether a pin is bound.
        r"(Input|Output)(List[23])?SigType[1-9][0-9]*",
        r"MatchVL1Types",
        r"NumFixedParams",
        r"(Min|Max)VariableParams",
        r"ParamCue[1-9][0-9]*",
        r"ParamSigType[1-9][0-9]*",
        r"ParamIsGuid[1-9][0-9]*",
        r"DefaultScaleConstant",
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
        r"IDMap",
        # -- inert: where the editor draws a fixed pin and list growth; extents come from the instance, the offset from OffsetOutputs.
        r"FixedInputPosition",
        r"Expand_by[23]?",
        r"CDSExpand[0-9]*",
        r"CDSImportSimplC",
        r"CheckCnx",
        r"CheckLightingLevelCues",
        r"MoveableFixed",
        r"DefVal[1-9][0-9]*",
        # -- inert: the newer compiler's alternative *name* for an ordinal
        r"SmplC(Input|Output)(List[23])?Cue[1-9][0-9]*",
        r"SmplCParamCue[1-9][0-9]*",
        r"SmplCName",
        r"Smpl-C",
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
        # -- inert: record kind, not ordinal; remap selectors are matched by _ORDINAL_REMAP_FIELDS first.
        r"CompilerCode[0-9]*",
        r"CompilerParamCode[0-9]*",
        r"CompilerType",
        r"CompilerTimePrecision",
        r"Analyzable[0-9]*",
        r"Convertable[0-9]*",
        r"PPRFConvert",
        r"ConvertIdTo16Bit",
        r"Helpers[0-9]*",
        r"DfltHelpers[0-9]*",
        r"CDSDefaultHelpers",
        r"Exclusions",
        r"ParentCode",
        r"AllowChild",
        r"MPp",
        r"Pp[1-9][0-9]*",
        r"NVRAMByteIsEmpty",
        r"UsesNVRAMByte",
        r"NVStorage",
        r"UsesPhantomOutputs[0-9]*",
        r"CompilerMultNVRAM[0-9]*",
        r"SymJam",
        r"AllowLowRFID",
        r"VNetOk",
        r"VirtualCnx",
        r"TimeSymbol",
        r"NumShaftPositions",
        r"ForceOOSCompute",
        r"IsFake",
        r"IsShareable",
        r"IsCountedObj",
        r"IsClockDriver",
        r"IsIrDriver",
        r"TbTreeVis",
        r"SupportsRSD",
        r"MultiCodeIR",
        r"RFIRFreq",
    )
)


class SymbolLibraryView(Protocol):
    """The caller supplies both verified views from one locked release."""

    @property
    def declared_release(self) -> str: ...

    def rows(
        self, code: int
    ) -> tuple[Mapping[str, Sequence[str]], Mapping[str, Sequence[str]]]: ...

    def to_evidence(self) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class _PinList:
    """A variable list may declare a count without naming a template cue."""

    fixed: int
    expandable: bool
    template: str | None
    fixed_cues: tuple[str, ...]

    def cue(self, pin: int) -> str:
        """The cue one 1-based pin of this list renders, or ``'?'``."""

        if 1 <= pin <= len(self.fixed_cues):
            return self.fixed_cues[pin - 1]
        if self.template is None or pin <= self.fixed:
            return "?"
        return self.template.replace(_PLACEHOLDER, str(pin - self.fixed))


@dataclass(frozen=True)
class SymbolArityProfile:
    """One symbol code's arity class, and the shape behind an eligible one."""

    symbol_code: int
    library_release: str
    arity_class: str
    #: Why the row is ``unclassified``; ``None`` for every other class.
    reason: str | None = None
    inputs: _PinList | None = None
    outputs: _PinList | None = None
    output_offset: int = 0

    @property
    def eligible(self) -> bool:
        return self.arity_class == COUPLED_VARIABLE_IO

    def to_evidence(self) -> dict[str, Any]:
        """Counts and identities only: never a customer fact."""

        evidence: dict[str, Any] = {
            "symbol_code": self.symbol_code,
            "library_release": self.library_release,
            "arity_class": self.arity_class,
        }
        if self.reason is not None:
            evidence["reason"] = self.reason
        if self.inputs is not None and self.outputs is not None:
            evidence["fixed_inputs"] = self.inputs.fixed
            evidence["fixed_outputs"] = self.outputs.fixed
            evidence["output_offset"] = self.output_offset
        return evidence


def _unclassified(code: int, release: str, reason: str) -> SymbolArityProfile:
    return SymbolArityProfile(code, release, UNCLASSIFIED, reason)


def _one(row: Mapping[str, Sequence[str]], key: str) -> str | None:
    values = row.get(key)
    if not values or len(values) != 1:
        return None
    return values[0]


def _count(row: Mapping[str, Sequence[str]], key: str) -> int | None:
    value = _one(row, key)
    if value is None or not re.fullmatch(r"[0-9]{1,9}", value):
        return None
    return int(value)


def _cue_indexes(row: Mapping[str, Sequence[str]], prefix: str) -> list[int]:
    pattern = re.compile(re.escape(prefix) + r"Cue([1-9][0-9]*)")
    return sorted(
        int(match.group(1))
        for match in (pattern.fullmatch(key) for key in row)
        if match is not None
    )


def _declared_anything(row: Mapping[str, Sequence[str]], prefix: str) -> bool:
    if _cue_indexes(row, prefix):
        return True
    plural = "Inputs" if prefix.startswith("Input") else "Outputs"
    suffix = prefix[len("Input") if plural == "Inputs" else len("Output") :]
    for bound in ("NumFixed", "MinVariable", "MaxVariable"):
        key = f"{bound}{plural}{suffix}"
        if key in row:
            return True
    return False


def _list_one(
    row: Mapping[str, Sequence[str]], direction: str
) -> tuple[_PinList | None, str | None]:
    """List 1's shape for one direction, or a reason it cannot be read."""

    prefix = "Input" if direction == "input" else "Output"
    plural = "Inputs" if direction == "input" else "Outputs"
    maximum = _count(row, f"MaxVariable{plural}") or 0
    minimum = _count(row, f"MinVariable{plural}") or 0
    if minimum > maximum:
        return None, "row-list-cardinality-bounds-are-malformed"
    indexes = _cue_indexes(row, prefix)
    if indexes and indexes != list(range(1, len(indexes) + 1)):
        return None, "row-list-cue-indexes-are-not-dense"
    cues: list[str] = []
    for index in indexes:
        cue = _one(row, f"{prefix}Cue{index}")
        if cue is None:
            return None, "row-list-cue-indexes-are-not-dense"
        cues.append(cue)
    placeholders = [
        position for position, cue in enumerate(cues, start=1) if _PLACEHOLDER in cue
    ]
    if len(placeholders) > 1:
        return None, "row-list-has-more-than-one-template-cue"
    if placeholders and placeholders[0] != len(cues):
        return None, "row-list-template-is-not-its-last-cue"
    declared_fixed = _count(row, f"NumFixed{plural}")
    if placeholders:
        template = cues[-1]
        if template.count(_PLACEHOLDER) != 1:
            return None, "row-list-template-carries-no-single-placeholder"
        fixed_cues = tuple(cues[:-1])
        if maximum < 1:
            return None, "row-list-names-a-template-and-no-variable-count"
        expandable = True
    elif not cues:
        # A logic gate's inputs are interchangeable: a variable count with no cue is a real declaration, so every pin renders no cue.
        template = None
        fixed_cues = ()
        expandable = maximum > 0
    else:
        template = None
        fixed_cues = tuple(cues)
        expandable = False
        if maximum and (minimum, maximum) != (len(cues), len(cues)):
            return None, "row-list-is-variable-without-a-template"
    if fixed_cues:
        fixed = len(fixed_cues)
        if declared_fixed is not None and declared_fixed != fixed:
            return None, "row-list-fixed-count-disagrees-with-its-enumerated-cues"
    elif cues:
        # One template cue and nothing before it: the list has no fixed head.
        fixed = 0
        if declared_fixed not in (None, 0):
            return None, "row-list-fixed-count-disagrees-with-its-enumerated-cues"
    else:
        fixed = declared_fixed or 0
    return _PinList(fixed, expandable, template, fixed_cues), None


def _classify_one_view(
    row: Mapping[str, Sequence[str]], code: int, release: str
) -> SymbolArityProfile:
    for key in sorted(row):
        if _ORDINAL_REMAP_FIELDS.fullmatch(key):
            return _unclassified(code, release, "row-selects-an-ordinal-remapping-method")
    for key in sorted(row):
        if _INDEX_OFFSET_FIELDS.fullmatch(key):
            return _unclassified(code, release, "row-carries-an-unmodeled-index-offset")
    for key in sorted(row):
        if not any(pattern.fullmatch(key) for pattern in _MODELED_ROW_FIELDS):
            return _unclassified(code, release, "row-carries-an-unmodeled-field")

    model = _one(row, "DeviceCode")
    if model is None:
        return _unclassified(code, release, "row-declares-no-single-device-model-code")
    if model != "0":
        # A real program can leave most of a device's declared join space unwired.
        return _unclassified(code, release, "row-is-device-carried")

    for direction in ("Input", "Output"):
        for index in (2, 3):
            if _declared_anything(row, f"{direction}List{index}"):
                return _unclassified(
                    code, release, "row-declares-a-second-or-third-pin-list"
                )

    inputs, reason = _list_one(row, "input")
    if inputs is None:
        return _unclassified(code, release, f"input-{reason}")
    outputs, reason = _list_one(row, "output")
    if outputs is None:
        return _unclassified(code, release, f"output-{reason}")

    for key in ("Expand2", "Expand3"):
        if key in row:
            return _unclassified(code, release, "row-expands-a-list-it-does-not-declare")
    expand = _one(row, "Expand")
    offset = _count(row, "OffsetOutputs") or 0

    if not inputs.expandable and not outputs.expandable:
        if expand is not None:
            return _unclassified(
                code, release, "row-declares-an-expansion-rule-and-no-variable-list"
            )
        return SymbolArityProfile(code, release, FIXED, None, inputs, outputs, offset)
    if expand is None:
        if inputs.expandable and outputs.expandable:
            return SymbolArityProfile(
                code, release, INDEPENDENT_VARIABLE_IO, None, inputs, outputs, offset
            )
        klass = VARIABLE_INPUTS if inputs.expandable else VARIABLE_OUTPUTS
        return SymbolArityProfile(code, release, klass, None, inputs, outputs, offset)
    if expand != _COUPLE_LISTS:
        return _unclassified(code, release, "row-declares-an-unmodeled-expansion-rule")
    if not (inputs.expandable and outputs.expandable):
        return _unclassified(
            code, release, "row-couples-a-list-that-does-not-expand"
        )
    if offset != inputs.fixed:
        return _unclassified(
            code, release, "row-output-offset-disagrees-with-its-fixed-input-count"
        )
    return SymbolArityProfile(
        code, release, COUPLED_VARIABLE_IO, None, inputs, outputs, offset
    )


def classify_symbol_arity(
    library: SymbolLibraryView, code: int
) -> SymbolArityProfile:
    """Require the compact and enumerated library views to agree on counts and template cues."""

    release = library.declared_release
    try:
        enumerated, compact = library.rows(code)
    except ValueError as exc:  # DeviceSymbolLibraryError: absent or ambiguous
        return _unclassified(code, release, getattr(exc, "code", "row-unreadable"))
    first = _classify_one_view(enumerated, code, release)
    second = _classify_one_view(compact, code, release)
    if first != second:
        if first.arity_class == UNCLASSIFIED:
            return first
        if second.arity_class == UNCLASSIFIED:
            return second
        return _unclassified(code, release, "library-views-disagree")
    return first


def _instance_extents(block: RawBlock) -> dict[str, tuple[int, int, int]] | None:
    """The expandable_device_pin evidence uses tO to close the output space because mO bounds only its first band."""

    def value(key: str) -> int:
        return block.get_int(key) or 0

    if (
        value("n1I") + value("n2I") > value("mI")
        or value("n1O") > value("mO")
        or value("mO") > value("tO")
    ):
        return None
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


def _bound_pins(block: RawBlock) -> dict[str, set[int]]:
    bound: dict[str, set[int]] = {"input": set(), "output": set()}
    for key, _value in block.pairs:
        match = PIN_RE.fullmatch(key)
        if match is None:
            continue
        bound["input" if match.group(1) == "I" else "output"].add(int(match.group(2)))
    return bound


def _instance_findings(
    profile: SymbolArityProfile,
    block: RawBlock,
    block_index: int,
    handle: str | None,
) -> tuple[list[Finding], bool]:
    """This instance's findings, and whether its shape could be carried."""

    assert profile.inputs is not None and profile.outputs is not None
    extents = _instance_extents(block)
    if extents is None:
        return [], False
    # The row declares one pin list per direction; a second or third extent is a shape this profile did not derive.
    if extents["input"][1:] != (0, 0) or extents["output"][1:] != (0, 0):
        return [], False
    variable_inputs = extents["input"][0] - profile.inputs.fixed
    variable_outputs = extents["output"][0] - profile.outputs.fixed
    if variable_inputs < 0 or variable_outputs < 0:
        return [], False

    bound = _bound_pins(block)
    subject = f"Sm H={handle}"
    findings: list[Finding] = []
    for slot in range(1, max(variable_inputs, variable_outputs) + 1):
        output_pin = profile.outputs.fixed + slot
        input_pin = profile.output_offset + slot
        if output_pin not in bound["output"]:
            # An expanded input can be wired without a consumer on its paired output.
            continue
        if input_pin in bound["input"]:
            continue
        declared = ""
        if input_pin > extents["input"][0]:
            declared = (
                f"; the instance declares only {extents['input'][0]} input pin(s)"
            )
        findings.append(
            Finding(
                "ERROR",
                PIN_DECLARED_UNWIRED_RULE,
                f"{subject} expanded slot {slot} drives output pin O{output_pin} "
                f"(cue={profile.outputs.cue(output_pin)!r}) from input pin "
                f"I{input_pin} (cue={profile.inputs.cue(input_pin)!r}), which "
                f"binds no signal{declared}. Symbol code {profile.symbol_code} "
                f"is {COUPLED_VARIABLE_IO} in the locked symbol library "
                f"(release {profile.library_release!r}, "
                f"{SYMBOL_PIN_WIRING_SCHEMA})",
                block_index,
                "Sm",
                handle,
            )
        )
    return findings, True


def pin_declared_unwired_findings(
    doc: RawDocument, library: SymbolLibraryView
) -> list[Finding]:
    profiles: dict[int, SymbolArityProfile] = {}
    findings: list[Finding] = []
    checked = 0
    unclassified = 0
    skipped = 0

    for block_index, block in enumerate(doc.blocks):
        if block.obj_type != "Sm":
            continue
        code = block.get_int("SmC")
        if code is None or code <= 0:
            unclassified += 1
            continue
        profile = profiles.get(code)
        if profile is None:
            profile = classify_symbol_arity(library, code)
            profiles[code] = profile
        if not profile.eligible:
            unclassified += 1
            continue
        block_findings, carried = _instance_findings(
            profile, block, block_index, block.get("H")
        )
        if not carried:
            skipped += 1
            continue
        checked += 1
        findings.extend(block_findings)

    identity = library.to_evidence()
    enumerated = identity.get("enumerated", {})
    compact = identity.get("compact", {})
    findings.append(
        Finding(
            "INFO",
            PIN_WIRING_STATS_RULE,
            f"Expandable pin wiring: {checked} instance(s) of "
            f"{COUPLED_VARIABLE_IO} symbols checked against the locked symbol "
            f"library (release {library.declared_release!r}, enumerated="
            f"{enumerated.get('filename')!r}:{enumerated.get('sha256')!r}, "
            f"compact={compact.get('filename')!r}:{compact.get('sha256')!r}), "
            f"{unclassified} symbol(s) of another arity class and {skipped} "
            f"whose declared shape the library does not carry.",
            None,
            "Sm",
            None,
        )
    )
    return findings


def arity_census(doc: RawDocument, library: SymbolLibraryView) -> dict[str, Any]:
    profiles: dict[int, SymbolArityProfile] = {}
    classes: dict[str, int] = {name: 0 for name in ARITY_CLASSES}
    reasons: dict[str, int] = {}
    for block in doc.blocks:
        if block.obj_type != "Sm":
            continue
        code = block.get_int("SmC")
        if code is None or code <= 0:
            classes[UNCLASSIFIED] += 1
            reasons["instance-declares-no-symbol-code"] = (
                reasons.get("instance-declares-no-symbol-code", 0) + 1
            )
            continue
        profile = profiles.get(code)
        if profile is None:
            profile = classify_symbol_arity(library, code)
            profiles[code] = profile
        classes[profile.arity_class] += 1
        if profile.reason is not None:
            reasons[profile.reason] = reasons.get(profile.reason, 0) + 1
    return {
        "schema_version": SYMBOL_PIN_WIRING_SCHEMA,
        "library_release": library.declared_release,
        "instances_by_arity_class": classes,
        "unclassified_reasons": dict(sorted(reasons.items())),
        "symbol_codes": len(profiles),
    }
