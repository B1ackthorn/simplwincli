from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Iterable

if __package__:
    from .lint_findings import Finding
    from .parse_smw import PIN_RE, RawBlock, RawDocument
else:  # Preserve direct `python splus_interface_lint.py` use.
    from lint_findings import Finding
    from parse_smw import PIN_RE, RawBlock, RawDocument

__all__ = [
    "SPLUS_INTERFACE_LINT_SCHEMA",
    "SPLUS_SMC",
    "SPLUS_EXTENT_FIELD_MALFORMED_RULE",
    "SPLUS_EXTENT_FIELD_UNMODELED_RULE",
    "SPLUS_EXTENT_NOT_CLOSED_RULE",
    "SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE",
    "SPLUS_PIN_TYPE_MISMATCH_RULE",
    "SPLUS_PIN_TYPE_STATS_RULE",
    "SPLUS_INTERFACE_UNRESOLVED_RULE",
    "SPLUS_INTERFACE_STATS_RULE",
    "USP_MISSING",
    "USP_AMBIGUOUS",
    "INTERFACE_AUTHORITY_PAIRING_ONLY",
    "INTERFACE_AUTHORITY_OPERATOR_ATTESTED",
    "INTERFACE_AUTHORITY_VALUES",
    "TIER_A_RULES",
    "TIER_B_RULES",
    "splus_extent_findings",
    "splus_interface_findings",
    "SPlusFixedInterfaceError",
    "SPlusFixedPin",
    "SPlusFixedInterface",
    "fixed_splus_interface",
]

SPLUS_INTERFACE_LINT_SCHEMA = "simplwin.lint-splus-interface/v1"

#: A SIMPL+ instance's record family; its Nm is its .usp filename.
SPLUS_SMC = 103

_SUPPRESSION_FIELD = ("OpF", "0")

SPLUS_EXTENT_FIELD_MALFORMED_RULE = "sm.splus_extent_field_malformed"
SPLUS_EXTENT_FIELD_UNMODELED_RULE = "sm.splus_extent_field_unmodeled"
SPLUS_EXTENT_NOT_CLOSED_RULE = "sm.splus_extent_not_closed"
SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE = "sm.splus_list_extent_out_of_range"
SPLUS_PIN_TYPE_MISMATCH_RULE = "sm.splus_pin_type_mismatch"
SPLUS_INTERFACE_UNRESOLVED_RULE = "sm.splus_interface_unresolved"
SPLUS_INTERFACE_STATS_RULE = "stats.splus_interface"
SPLUS_PIN_TYPE_STATS_RULE = "stats.splus_pin_type"

USP_MISSING = "USP-MISSING"
USP_AMBIGUOUS = "USP-AMBIGUOUS"

#: Default authority: the interface is paired by stem/name, never asserted to be the revision that authored the extents.
INTERFACE_AUTHORITY_PAIRING_ONLY = "pairing-only"
#: Operator declaration that the locked pair authored the extents; never inferred, only caller-supplied.
INTERFACE_AUTHORITY_OPERATOR_ATTESTED = "operator-attested-authored"
INTERFACE_AUTHORITY_VALUES = frozenset(
    {INTERFACE_AUTHORITY_PAIRING_ONLY, INTERFACE_AUTHORITY_OPERATOR_ATTESTED}
)

#: Interface-independent, unconditional ERROR rules; see splus_extent_findings.
TIER_A_RULES = frozenset(
    {
        SPLUS_EXTENT_FIELD_UNMODELED_RULE,
        SPLUS_EXTENT_NOT_CLOSED_RULE,
        SPLUS_EXTENT_FIELD_MALFORMED_RULE,
    }
)
#: Interface-dependent rules; WARN unless interface_authority="operator-attested-authored".
TIER_B_RULES = frozenset(
    {SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE, SPLUS_PIN_TYPE_MISMATCH_RULE}
)

#: This class's row has two input lists and one declared output list; any other count field has nowhere to go.
_UNMODELED_INPUT_FIELDS = tuple(f"n{i}I" for i in range(3, 10))
_UNMODELED_OUTPUT_FIELDS = tuple(f"n{i}O" for i in range(2, 10))

#: Vendor suffix of a list's trailing expandable template cue (splus_ush._EXPANDABLE).
_EXPANDABLE = "[#]"

#: (.smw field, .ush list, whether a lower bound applies); mP is handled separately, in a different unit.
_LIST_CHECKS = (
    ("n1I", "Input", True),
    ("n2I", "InputList2", True),
    ("n1O", "Output", True),
    ("tO-n1O", "OutputList2", True),
)

#: The .ush's reserved parameter-1 cue (splus_ush._RESERVED_PARAM_CUE).
_RESERVED_PARAM_CUE = "[Reference Name]"

#: Vendor placeholder for a reserved slot (splus_ush.UNUSED_CUE), duplicated so Tier A needs no simpl_compiler import.
_UNUSED_CUE = "[~UNUSED~]"

#: SgTp -> .ush SigType; absent is digital as in parse_smw.SIG_TYPE_MAP, any other code is an unrecognized type.
_WIRED_SIGNAL_TYPES = {None: "Digital", "": "Digital", "2": "Analog", "4": "Serial"}

#: Fields read as extents; a duplicate or non-integer occurrence is refused by name, not read as 0 or the first.
_EXTENT_FIELDS = ("n1I", "n2I", "mI", "n1O", "mO", "tO", "mP")

_FIXED_SIGNAL_TYPES = {
    "Digital": "digital",
    "Analog": "analog",
    "Serial": "serial",
}


class SPlusFixedInterfaceError(ValueError):
    """A locked USH cannot describe one total fixed SmC=103 insertion."""


@dataclass(frozen=True)
class SPlusFixedPin:
    index: int
    cue: str
    signal_type: str
    list_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "cue": self.cue,
            "signal_type": self.signal_type,
            "list": self.list_name,
        }


@dataclass(frozen=True)
class SPlusFixedInterface:
    inputs: tuple[SPlusFixedPin, ...]
    outputs: tuple[SPlusFixedPin, ...]
    parameters: tuple[str, ...]
    n1i: int
    n2i: int
    n1o: int
    to: int
    mp: int
    interface_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "inputs": [pin.to_dict() for pin in self.inputs],
            "outputs": [pin.to_dict() for pin in self.outputs],
            "parameters": list(self.parameters),
            "fields": {
                "n1I": self.n1i,
                "n2I": self.n2i,
                "mI": self.n1i + self.n2i,
                "n1O": self.n1o,
                "mO": self.to,
                "tO": self.to,
                "mP": self.mp,
            },
        }


def fixed_splus_interface(ush: Any) -> SPlusFixedInterface:
    """Return a fixed insertion contract only when every slot has a unique, typed cue."""

    non_trailing = _non_trailing_expandable_list(ush)
    if non_trailing is not None:
        raise SPlusFixedInterfaceError(
            f"{non_trailing} carries a non-trailing expandable cue"
        )
    for list_name in ("Input", "InputList2", "Output", "OutputList2", "Param"):
        fixed, ceiling = _list_bounds(ush, list_name)
        if fixed != ceiling:
            raise SPlusFixedInterfaceError(
                f"{list_name} is expandable; edit-plan/v13 accepts only fixed interfaces"
            )

    def pins(list_names: tuple[str, str]) -> tuple[SPlusFixedPin, ...]:
        result: list[SPlusFixedPin] = []
        for list_name in list_names:
            for slot in ush.slots(list_name):
                if not slot.cue.strip() or slot.cue == _UNUSED_CUE:
                    raise SPlusFixedInterfaceError(
                        f"{list_name} carries a blank or unused slot"
                    )
                signal_type = _FIXED_SIGNAL_TYPES.get(slot.signal_type)
                if signal_type is None:
                    raise SPlusFixedInterfaceError(
                        f"{list_name} cue {slot.cue!r} has no supported signal type"
                    )
                result.append(
                    SPlusFixedPin(len(result) + 1, slot.cue, signal_type, list_name)
                )
        cues = [pin.cue for pin in result]
        if len(cues) != len({cue.casefold() for cue in cues}):
            raise SPlusFixedInterfaceError(
                f"{list_names[0]}/{list_names[1]} cue names are not unique"
            )
        return tuple(result)

    inputs = pins(("Input", "InputList2"))
    outputs = pins(("Output", "OutputList2"))
    if not getattr(ush, "parameter_reference_declared", False):
        raise SPlusFixedInterfaceError(
            f"ParamCue1 must declare {_RESERVED_PARAM_CUE!r}"
        )
    user_parameters = tuple(slot.cue for slot in ush.slots("Param"))
    if any(not cue.strip() or cue == _UNUSED_CUE for cue in user_parameters):
        raise SPlusFixedInterfaceError("Param carries a blank or unused slot")
    parameters = (_RESERVED_PARAM_CUE, *user_parameters)
    if len(parameters) != len({cue.casefold() for cue in parameters}):
        raise SPlusFixedInterfaceError("parameter cue names are not unique")

    n1i = len(ush.slots("Input"))
    n2i = len(ush.slots("InputList2"))
    n1o = len(ush.slots("Output"))
    to = n1o + len(ush.slots("OutputList2"))
    core = {
        "inputs": [pin.to_dict() for pin in inputs],
        "outputs": [pin.to_dict() for pin in outputs],
        "parameters": list(parameters),
        "fields": {
            "n1I": n1i,
            "n2I": n2i,
            "mI": n1i + n2i,
            "n1O": n1o,
            "mO": to,
            "tO": to,
            "mP": len(parameters),
        },
    }
    digest = sha256(
        json.dumps(
            core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    return SPlusFixedInterface(
        inputs,
        outputs,
        parameters,
        n1i,
        n2i,
        n1o,
        to,
        len(parameters),
        digest,
    )


def _is_suppressed(block: RawBlock) -> bool:
    # Lint checks the instance's own OpF. Compilation separately suppresses the enclosing subtree.
    key, value = _SUPPRESSION_FIELD
    return block.get(key) == value


def _field_value(block: RawBlock, key: str) -> tuple[int | None, bool]:
    """Distinguish an absent field from a duplicated or nonnumeric one."""

    values = block.get_all(key)
    if len(values) > 1:
        return None, True
    if not values:
        return None, False
    try:
        return int(values[0]), False
    except ValueError:
        return None, True


@dataclass(frozen=True)
class _Extents:
    n1i: int | None
    n2i: int | None
    mi: int | None
    n1o: int | None
    mo: int | None
    to: int | None
    mp: int | None
    malformed: frozenset[str]


@dataclass(frozen=True)
class _PinBindings:
    inputs: dict[int, int]
    outputs: dict[int, int]
    ambiguous_inputs: frozenset[int]
    ambiguous_outputs: frozenset[int]


@dataclass(frozen=True)
class _SignalTypes:
    resolved: dict[int, str | None]
    ambiguous: frozenset[int]


def _extents(block: RawBlock) -> _Extents:
    values: dict[str, int | None] = {}
    malformed: set[str] = set()
    for field in _EXTENT_FIELDS:
        value, is_malformed = _field_value(block, field)
        values[field] = value
        if is_malformed:
            malformed.add(field)

    return _Extents(
        n1i=values["n1I"],
        n2i=values["n2I"],
        mi=values["mI"],
        n1o=values["n1O"],
        mo=values["mO"],
        to=values["tO"],
        mp=values["mP"],
        malformed=frozenset(malformed),
    )


def _list_bounds(ush: Any, list_name: str) -> tuple[int, int]:
    """``(fixed, ceiling)`` for one of the interface's five cue lists."""

    slots = ush.slots(list_name)
    count = len(slots)
    # A trailing [#] is one declaration of a variable tail, so only preceding cues are fixed.
    fixed = count - 1 if slots and slots[-1].cue.endswith(_EXPANDABLE) else count
    ceiling = max(ush.maxima.get(list_name, 0), count)
    return fixed, ceiling


def _non_trailing_expandable_list(ush: Any) -> str | None:
    for list_name in ("Input", "Output", "InputList2", "OutputList2", "Param"):
        slots = ush.slots(list_name)
        for slot in slots[:-1]:
            if slot.cue.endswith(_EXPANDABLE):
                return list_name
    return None


def _resolve_pin_slot(slots: tuple, index: int) -> Any | None:
    """A trailing expandable cue supplies the slot for every materialized position beyond the fixed head."""

    count = len(slots)
    if count == 0 or index < 1:
        return None
    expandable = slots[-1].cue.endswith(_EXPANDABLE)
    fixed = count - 1 if expandable else count
    if index <= fixed:
        return slots[index - 1]
    return slots[-1] if expandable else None


def _wired_pins(block: RawBlock) -> _PinBindings:
    declarations: dict[tuple[str, int], list[str]] = {}
    for key, value in block.pairs:
        match = PIN_RE.fullmatch(key)
        if match is None:
            continue
        declarations.setdefault((match.group(1), int(match.group(2))), []).append(value)

    inputs: dict[int, int] = {}
    outputs: dict[int, int] = {}
    ambiguous_inputs: set[int] = set()
    ambiguous_outputs: set[int] = set()
    for (direction, pin), values in declarations.items():
        if len(values) != 1:
            (ambiguous_inputs if direction == "I" else ambiguous_outputs).add(pin)
            continue
        try:
            handle = int(values[0])
        except ValueError:
            continue
        (inputs if direction == "I" else outputs)[pin] = handle
    return _PinBindings(
        inputs=inputs,
        outputs=outputs,
        ambiguous_inputs=frozenset(ambiguous_inputs),
        ambiguous_outputs=frozenset(ambiguous_outputs),
    )


def _signal_types(doc: RawDocument) -> _SignalTypes:
    types: dict[int, str | None] = {}
    seen: set[int] = set()
    ambiguous: set[int] = set()
    for block in doc.blocks:
        if block.obj_type != "Sg":
            continue
        raw_handles = block.get_all("H")
        parsed_handles: set[int] = set()
        for raw_handle in raw_handles:
            try:
                parsed_handles.add(int(raw_handle))
            except ValueError:
                pass
        if len(raw_handles) != 1 or len(parsed_handles) != 1:
            ambiguous.update(parsed_handles)
            continue
        handle = next(iter(parsed_handles))
        if handle in seen:
            ambiguous.add(handle)
            types.pop(handle, None)
            continue
        seen.add(handle)
        signal_type_fields = block.get_all("SgTp")
        if len(signal_type_fields) > 1:
            ambiguous.add(handle)
            continue
        raw_type = signal_type_fields[0] if signal_type_fields else None
        types[handle] = _WIRED_SIGNAL_TYPES.get(raw_type)
    for handle in ambiguous:
        types.pop(handle, None)
    return _SignalTypes(resolved=types, ambiguous=frozenset(ambiguous))


def _pin_type_direction_findings(
    pins: dict[int, int],
    *,
    ambiguous_pins: frozenset[int],
    pin_prefix: str,
    extent_out_of_range: bool,
    fixed: int,
    fixed_malformed: bool,
    second: int,
    second_malformed: bool,
    list1: str,
    list2: str,
    ush: Any,
    signal_types: _SignalTypes,
    severity: str,
    subject: str,
    identity: str,
    block_index: int,
    handle: str | None,
) -> tuple[list[Finding], Counter[str]]:
    """Count uncertain mappings separately so a mismatch requires an unambiguous slot and signal type."""

    findings: list[Finding] = []
    unmapped: Counter[str] = Counter()
    for pin in sorted(set(pins) | ambiguous_pins):
        # A wrong split boundary makes every slot in the direction ambiguous, even a pin within the declared range.
        if extent_out_of_range:
            unmapped["extent-out-of-range"] += 1
            continue
        if pin in ambiguous_pins:
            unmapped["pin-binding-ambiguous"] += 1
            continue
        sh = pins[pin]
        if fixed_malformed:
            unmapped["extent-field-malformed"] += 1
            continue
        if pin <= fixed:
            list_name, index = list1, pin
        elif second_malformed:
            unmapped["extent-field-malformed"] += 1
            continue
        elif pin <= fixed + max(second, 0):
            list_name, index = list2, pin - fixed
        else:
            unmapped["pin-outside-declared-extent"] += 1
            continue
        slot = _resolve_pin_slot(ush.slots(list_name), index)
        if slot is None:
            unmapped["pin-outside-interface-list"] += 1
            continue
        # A signal wired to a declared-unused slot cannot establish the type of that slot.
        if slot.cue == _UNUSED_CUE:
            unmapped["unused-slot"] += 1
            continue
        if not slot.signal_type:
            unmapped["interface-type-unknown"] += 1
            continue
        if sh in signal_types.ambiguous:
            unmapped["signal-type-ambiguous"] += 1
            continue
        if sh not in signal_types.resolved:
            unmapped["missing-signal"] += 1
            continue
        wired_type = signal_types.resolved[sh]
        if wired_type is None:
            unmapped["signal-type-unknown"] += 1
            continue
        if wired_type == slot.signal_type:
            continue
        findings.append(
            Finding(
                severity,
                SPLUS_PIN_TYPE_MISMATCH_RULE,
                f"{subject} pin {pin_prefix}{pin} (cue={slot.cue!r}) is wired "
                f"to a {wired_type} signal, but {identity} declares "
                f"{list_name!r} slot {index} as {slot.signal_type} "
                f"({SPLUS_INTERFACE_LINT_SCHEMA})",
                block_index,
                "Sm",
                handle,
            )
        )
    return findings, unmapped


def _candidate_usp_names(usp_filename: str, mangle_stem) -> tuple[str, ...]:
    """Accept the source stem and its compiler-mangled filename as the locked resolver does."""

    stem = Path(usp_filename).stem
    names = [f"{stem}.usp"]
    mangled = f"{mangle_stem(stem)}.usp"
    if mangled.casefold() != names[0].casefold():
        names.append(mangled)
    return tuple(names)


def _resolve_usp_bytes(
    usp_filename: str,
    search_roots: Iterable[str | Path],
    *,
    mangle_stem,
    error_cls,
    usp_missing: str,
    usp_ambiguous: str,
) -> bytes:
    found: dict[str, list[str]] = {}
    for root in search_roots:
        base = Path(root).expanduser()
        for name in _candidate_usp_names(usp_filename, mangle_stem):
            candidate = base / name
            if not candidate.is_file():
                continue
            payload = candidate.read_bytes()
            found.setdefault(sha256(payload).hexdigest(), []).append(str(candidate))
    if not found:
        raise error_cls(
            usp_missing,
            f".usp for {usp_filename!r} was not found under any supplied search root",
        )
    if len(found) > 1:
        raise error_cls(
            usp_ambiguous,
            f".usp for {usp_filename!r} resolves to {len(found)} byte-different files",
        )
    _digest, paths = next(iter(found.items()))
    return Path(paths[0]).read_bytes()


def _tier_a_instance_findings(block: RawBlock, block_index: int) -> list[Finding]:
    handle = block.get("H")
    subject = f"Sm H={handle}"
    name = block.get("Nm")
    identity = f"module {name!r}" if name else "this un-named SmC=103 instance"
    findings: list[Finding] = []

    for field in _UNMODELED_INPUT_FIELDS + _UNMODELED_OUTPUT_FIELDS:
        if block.get(field) is None:
            continue
        findings.append(
            Finding(
                "ERROR",
                SPLUS_EXTENT_FIELD_UNMODELED_RULE,
                f"{subject} declares {field}={block.get(field)}, but "
                f"SmC={SPLUS_SMC} ({identity}) names exactly two input "
                "lists (Input, InputList2) and one declared output list "
                f"(Output/OutputList2); {field} names a list this model does "
                f"not have ({SPLUS_INTERFACE_LINT_SCHEMA})",
                block_index,
                "Sm",
                handle,
            )
        )

    ex = _extents(block)
    for field in _EXTENT_FIELDS:
        if field not in ex.malformed:
            continue
        occurrences = block.get_all(field)
        if len(occurrences) > 1:
            reason = f"declares it {len(occurrences)} times ({occurrences!r})"
        else:
            reason = f"declares it as {occurrences[0]!r}, not an integer"
        findings.append(
            Finding(
                "ERROR",
                SPLUS_EXTENT_FIELD_MALFORMED_RULE,
                f"{subject} {reason} for {field}; on {identity} its "
                f"extent cannot be trusted ({SPLUS_INTERFACE_LINT_SCHEMA})",
                block_index,
                "Sm",
                handle,
            )
        )

    # A malformed field's value is untrusted, so every check reading it is skipped; absent-but-well-formed still reads 0.
    n1i = ex.n1i if ex.n1i is not None else 0
    n2i = ex.n2i if ex.n2i is not None else 0
    mi = ex.mi if ex.mi is not None else 0
    mo = ex.mo if ex.mo is not None else 0
    to = ex.to if ex.to is not None else 0

    # SmC=103 instances have two input lists even though the class library entry declares neither.
    if not ({"n1I", "n2I", "mI"} & ex.malformed) and n1i + n2i != mi:
        findings.append(
            Finding(
                "ERROR",
                SPLUS_EXTENT_NOT_CLOSED_RULE,
                f"{subject} declares mI={mi} but n1I({n1i}) + "
                f"n2I({n2i}) = {n1i + n2i}; on {identity} the "
                f"input extent does not close ({SPLUS_INTERFACE_LINT_SCHEMA})",
                block_index,
                "Sm",
                handle,
            )
        )
    if not ({"mO", "tO"} & ex.malformed) and mo != to:
        findings.append(
            Finding(
                "ERROR",
                SPLUS_EXTENT_NOT_CLOSED_RULE,
                f"{subject} declares mO={mo} but tO={to}; on "
                f"{identity} the output extent does not close "
                f"({SPLUS_INTERFACE_LINT_SCHEMA})",
                block_index,
                "Sm",
                handle,
            )
        )
    return findings


def splus_extent_findings(doc: RawDocument) -> list[Finding]:
    findings: list[Finding] = []
    for block_index, block in enumerate(doc.blocks):
        if block.obj_type != "Sm" or block.get_int("SmC") != SPLUS_SMC:
            continue
        if _is_suppressed(block):
            continue
        findings.extend(_tier_a_instance_findings(block, block_index))
    return findings


def _tier_b_instance_findings(
    block: RawBlock,
    block_index: int,
    resolved: Any,
    ush: Any,
    signal_types: _SignalTypes,
    *,
    severity: str,
) -> tuple[list[Finding], Counter[str]]:
    """Exclude malformed fields already diagnosed by the raw extent checks."""

    handle = block.get("H")
    subject = f"Sm H={handle}"
    identity = (
        f"module {resolved.stem!r} (usp_sha256={resolved.usp_sha256}, "
        f"ush_sha256={resolved.ush_sha256})"
    )
    findings: list[Finding] = []

    ex = _extents(block)
    n1i = ex.n1i if ex.n1i is not None else 0
    n2i = ex.n2i if ex.n2i is not None else 0
    n1o = ex.n1o if ex.n1o is not None else 0
    to = ex.to if ex.to is not None else 0

    values: dict[str, tuple[int, bool]] = {
        "n1I": (n1i, "n1I" in ex.malformed),
        "n2I": (n2i, "n2I" in ex.malformed),
        "n1O": (n1o, "n1O" in ex.malformed),
        "tO-n1O": (to - n1o, bool({"tO", "n1O"} & ex.malformed)),
    }
    range_invalid_lists: set[str] = set()
    for field_name, list_name, has_lower_bound in _LIST_CHECKS:
        value, skip = values[field_name]
        if skip:
            continue
        fixed, ceiling = _list_bounds(ush, list_name)
        lower = fixed if has_lower_bound else 0
        if value < lower or value > ceiling:
            range_invalid_lists.add(list_name)
            findings.append(
                Finding(
                    severity,
                    SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE,
                    f"{subject} declares {field_name}={value}, outside the "
                    f"admitted range [{lower}, {ceiling}] for {identity}'s "
                    f"{list_name!r} list ({SPLUS_INTERFACE_LINT_SCHEMA})",
                    block_index,
                    "Sm",
                    handle,
                )
            )

    # SMW mP counts the reserved reference-name slot that MaxVariableParams excludes; there is no floor.
    if ex.mp is not None and "mP" not in ex.malformed:
        mp_raw = ex.mp
        mp_units = max(mp_raw - 1, 0)
        _fixed, ceiling = _list_bounds(ush, "Param")
        if mp_units > ceiling:
            findings.append(
                Finding(
                    severity,
                    SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE,
                    f"{subject} declares mP={mp_raw}, which is {mp_units} "
                    f"user parameter(s) after excluding the reserved "
                    f"{_RESERVED_PARAM_CUE!r} slot, outside the admitted "
                    f"range [0, {ceiling}] for {identity}'s 'Param' list "
                    f"({SPLUS_INTERFACE_LINT_SCHEMA})",
                    block_index,
                    "Sm",
                    handle,
                )
            )

    bindings = _wired_pins(block)
    input_findings, unmapped = _pin_type_direction_findings(
        bindings.inputs,
        ambiguous_pins=bindings.ambiguous_inputs,
        pin_prefix="I",
        extent_out_of_range=bool({"Input", "InputList2"} & range_invalid_lists),
        fixed=n1i,
        fixed_malformed="n1I" in ex.malformed,
        second=n2i,
        second_malformed="n2I" in ex.malformed,
        list1="Input",
        list2="InputList2",
        ush=ush,
        signal_types=signal_types,
        severity=severity,
        subject=subject,
        identity=identity,
        block_index=block_index,
        handle=handle,
    )
    output_findings, output_unmapped = _pin_type_direction_findings(
        bindings.outputs,
        ambiguous_pins=bindings.ambiguous_outputs,
        pin_prefix="O",
        extent_out_of_range=bool({"Output", "OutputList2"} & range_invalid_lists),
        fixed=n1o,
        fixed_malformed="n1O" in ex.malformed,
        second=to - n1o,
        second_malformed="tO" in ex.malformed,
        list1="Output",
        list2="OutputList2",
        ush=ush,
        signal_types=signal_types,
        severity=severity,
        subject=subject,
        identity=identity,
        block_index=block_index,
        handle=handle,
    )
    findings.extend(input_findings)
    findings.extend(output_findings)
    unmapped.update(output_unmapped)
    return findings, unmapped


def splus_interface_findings(
    doc: RawDocument,
    *,
    managed_lock_path: str | Path,
    interface_search_roots: Iterable[str | Path],
    entrypoint_sha256: str | None = None,
    interface_authority: str = INTERFACE_AUTHORITY_PAIRING_ONLY,
) -> list[Finding]:
    if interface_authority not in INTERFACE_AUTHORITY_VALUES:
        raise ValueError(
            "interface_authority must be one of "
            f"{sorted(INTERFACE_AUTHORITY_VALUES)}, not {interface_authority!r}"
        )

    from simpl_compiler.splus_interface import (
        SPlusInterfaceError,
        load_locked_interfaces,
        resolve_locked_interface,
    )
    from simpl_compiler.splus_translate import mangle_stem
    from simpl_compiler.splus_ush import UshError, parse_ush

    search_roots = tuple(interface_search_roots)
    lock_path = Path(managed_lock_path)

    findings: list[Finding] = []

    def _tier_a_over_all_blocks() -> list[Finding]:
        collected: list[Finding] = []
        for block_index, block in enumerate(doc.blocks):
            if block.obj_type != "Sm" or block.get_int("SmC") != SPLUS_SMC:
                continue
            if _is_suppressed(block):
                continue
            collected.extend(_tier_a_instance_findings(block, block_index))
        return collected

    try:
        lock_bytes = lock_path.read_bytes()
        lock_sha256 = sha256(lock_bytes).hexdigest()
        interfaces = load_locked_interfaces(lock_path)
    except (OSError, SPlusInterfaceError) as exc:
        code = getattr(exc, "code", "VLP-USH-LOCK-SCHEMA-INVALID")
        # Tier A needs no usable lock; a broken lock leaves every instance's own extents checkable.
        findings.extend(_tier_a_over_all_blocks())
        findings.append(
            Finding(
                "INFO",
                SPLUS_INTERFACE_UNRESOLVED_RULE,
                f"managed lock {lock_path} is unusable ({code}): {exc}",
                None,
                None,
                None,
            )
        )
        return findings

    resolved_cache: dict[str, tuple[Any, Any] | str] = {}

    def resolve(name: str) -> tuple[Any, Any] | str:
        if name in resolved_cache:
            return resolved_cache[name]
        try:
            usp_bytes = _resolve_usp_bytes(
                name,
                search_roots,
                mangle_stem=mangle_stem,
                error_cls=SPlusInterfaceError,
                usp_missing=USP_MISSING,
                usp_ambiguous=USP_AMBIGUOUS,
            )
            resolved = resolve_locked_interface(
                name,
                usp_bytes,
                interfaces=interfaces,
                search_roots=search_roots,
            )
            ush = parse_ush(resolved.payload)
            non_trailing = _non_trailing_expandable_list(ush)
            if non_trailing is not None:
                result: tuple[Any, Any] | str = (
                    f"non-trailing-expandable-cue:{non_trailing}"
                )
            else:
                result = (resolved, ush)
        except SPlusInterfaceError as exc:
            result = exc.code
        except UshError:
            result = "VLP-USH-LOCK-UNPARSEABLE"
        resolved_cache[name] = result
        return result

    tier_a_checked = 0
    checked = 0
    admitted = 0
    suppressed = 0
    unnamed = 0
    unresolved: Counter[str] = Counter()
    pin_type_unmapped: Counter[str] = Counter()
    pin_type_checked = 0
    pin_type_mismatches = 0
    signal_types = _signal_types(doc)
    tier_b_severity = (
        "ERROR"
        if interface_authority == INTERFACE_AUTHORITY_OPERATOR_ATTESTED
        else "WARN"
    )

    for block_index, block in enumerate(doc.blocks):
        if block.obj_type != "Sm" or block.get_int("SmC") != SPLUS_SMC:
            continue
        if _is_suppressed(block):
            suppressed += 1
            continue
        tier_a_checked += 1
        findings.extend(_tier_a_instance_findings(block, block_index))

        handle = block.get("H")
        name = block.get("Nm")
        if not name:
            unnamed += 1
            findings.append(
                Finding(
                    "INFO",
                    SPLUS_INTERFACE_UNRESOLVED_RULE,
                    f"Sm H={handle} declares SmC={SPLUS_SMC} but no Nm; its "
                    "module stem cannot be resolved",
                    block_index,
                    "Sm",
                    handle,
                )
            )
            continue
        checked += 1
        outcome = resolve(name)
        if isinstance(outcome, str):
            unresolved[outcome] += 1
            findings.append(
                Finding(
                    "INFO",
                    SPLUS_INTERFACE_UNRESOLVED_RULE,
                    f"Sm H={handle} ({name!r}) interface unresolved ({outcome})",
                    block_index,
                    "Sm",
                    handle,
                )
            )
            continue
        admitted += 1
        resolved, ush = outcome
        bindings = _wired_pins(block)
        instance_pins = (
            len(bindings.inputs)
            + len(bindings.outputs)
            + len(bindings.ambiguous_inputs)
            + len(bindings.ambiguous_outputs)
        )
        tier_b_findings, tier_b_unmapped = _tier_b_instance_findings(
            block, block_index, resolved, ush, signal_types, severity=tier_b_severity
        )
        findings.extend(tier_b_findings)
        pin_type_unmapped.update(tier_b_unmapped)
        pin_type_checked += instance_pins - sum(tier_b_unmapped.values())
        pin_type_mismatches += sum(
            1 for f in tier_b_findings if f.rule == SPLUS_PIN_TYPE_MISMATCH_RULE
        )

    stats = (
        f"SIMPL+ interface extents: {admitted} of {checked} SmC={SPLUS_SMC} "
        f"instance(s) admitted against managed lock {lock_path.name!r} "
        f"(sha256={lock_sha256}), {suppressed} suppressed, {unnamed} "
        f"unnamed, unresolved: {dict(sorted(unresolved.items()))}, "
        f"tier_a_checked={tier_a_checked}, authority={interface_authority}"
    )
    if entrypoint_sha256:
        stats += f", entrypoint sha256={entrypoint_sha256}"
    findings.append(
        Finding(
            "INFO",
            SPLUS_INTERFACE_STATS_RULE,
            f"{stats} ({SPLUS_INTERFACE_LINT_SCHEMA})",
            None,
            "Sm",
            None,
        )
    )
    findings.append(
        Finding(
            "INFO",
            SPLUS_PIN_TYPE_STATS_RULE,
            f"SIMPL+ pin types: {pin_type_checked} wired pin(s) compared "
            f"across {admitted} admitted SmC={SPLUS_SMC} instance(s), "
            f"{pin_type_mismatches} {SPLUS_PIN_TYPE_MISMATCH_RULE} "
            f"finding(s), unmapped: {dict(sorted(pin_type_unmapped.items()))} "
            f"({SPLUS_INTERFACE_LINT_SCHEMA})",
            None,
            "Sm",
            None,
        )
    )
    return findings
