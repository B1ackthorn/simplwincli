"""Check translated public slots against the vendor-generated interface pinned by the lock."""

from __future__ import annotations

from dataclasses import dataclass
import re

from .splus_translate import Module, ObjectVar


class UshError(ValueError):
    """The ``.ush`` is not the shape this reader knows how to read."""


#: The vendor's placeholder for a ``_SKIP_`` slot.
UNUSED_CUE = "[~UNUSED~]"
#: ``ParamCue1`` is always the symbol's reference name, not a user parameter.
_RESERVED_PARAM_CUE = "[Reference Name]"

_ENTRY = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
_SLOT = re.compile(r"^(InputList2|OutputList2|Input|Output|Param)(Cue|SigType)(\d+)$")

# .ush slot type and cue list per declaration kind; List2 holds every non-digital signal, a parameter's SigType is its unit.
_DECL_SLOT = {
    "digital_input": ("Input", "Digital"),
    "digital_output": ("Output", "Digital"),
    "analog_input": ("InputList2", "Analog"),
    "analog_output": ("OutputList2", "Analog"),
    "string_input": ("InputList2", "Serial"),
    "buffer_input": ("InputList2", "Serial"),
    "string_output": ("OutputList2", "Serial"),
    "integer_parameter": ("Param", None),
    "long_integer_parameter": ("Param", None),
    "signed_integer_parameter": ("Param", None),
    "signed_long_integer_parameter": ("Param", None),
    "string_parameter": ("Param", "String"),
}
# The vendor's suffix for a list's one expandable trailing array: a single Name[#] slot, the total in MaxVariable*.
_EXPANDABLE = "[#]"
_MAX_FIELD = {
    "Input": "MaxVariableInputs",
    "Output": "MaxVariableOutputs",
    "InputList2": "MaxVariableInputsList2",
    "OutputList2": "MaxVariableOutputsList2",
    "Param": "MaxVariableParams",
}
_LIST_NAMES = ("Input", "Output", "InputList2", "OutputList2", "Param")


@dataclass(frozen=True)
class UshSlot:
    cue: str
    signal_type: str


@dataclass(frozen=True)
class UshInterface:
    symbol_name: str
    lists: dict  # 'Input' | 'Output' | 'InputList2' | 'OutputList2' | 'Param'
    maxima: dict  # same keys -> declared MaxVariable* total, when present
    simplsharp_libraries: tuple
    # ``SmplCName``: the .usp filename this interface was generated from; empty when the block lacks it.
    source_filename: str = ""
    parameter_reference_declared: bool = False
    header_filename: str = ""

    def slots(self, list_name: str) -> tuple:
        return self.lists.get(list_name, ())


def parse_ush(data: bytes | str) -> UshInterface:
    """Reject duplicate Symbol blocks or fields because either could hide a different interface."""

    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    fields: dict[str, str] = {}
    in_symbol = False
    symbol_blocks = 0
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "[BEGIN]":
            in_symbol = False
            continue
        if stripped == "[END]":
            in_symbol = False
            continue
        hit = _ENTRY.match(line)
        if not hit:
            continue
        key, value = hit.group(1), hit.group(2).strip()
        if key == "ObjTp":
            if value == "Symbol":
                symbol_blocks += 1
                if symbol_blocks > 1:
                    raise UshError("more than one ObjTp=Symbol block")
                in_symbol = True
            else:
                in_symbol = False
            continue
        if in_symbol:
            if key in fields:
                raise UshError(f"duplicate field {key!r} in Symbol block")
            fields[key] = value

    if not fields:
        raise UshError("no Symbol block found")

    cues: dict[str, dict[int, str]] = {}
    types: dict[str, dict[int, str]] = {}
    for key, value in fields.items():
        hit = _SLOT.match(key)
        if not hit:
            continue
        list_name, part, index = hit.group(1), hit.group(2), int(hit.group(3))
        (cues if part == "Cue" else types).setdefault(list_name, {})[index] = value

    lists: dict[str, tuple] = {}
    for list_name, by_index in cues.items():
        ordered = []
        for index in sorted(by_index):
            if list_name == "Param" and index == 1:
                # Slot 1 is the reference name the vendor always reserves.
                if by_index[index] != _RESERVED_PARAM_CUE:
                    raise UshError(
                        f"ParamCue1 is {by_index[index]!r}, not {_RESERVED_PARAM_CUE!r}"
                    )
                continue
            ordered.append(
                UshSlot(by_index[index], types.get(list_name, {}).get(index, ""))
            )
        lists[list_name] = tuple(ordered)

    libraries = tuple(
        fields[key]
        for key in sorted(
            (k for k in fields if re.fullmatch(r"clz\d+", k)),
            key=lambda k: int(k[3:]),
        )
    )
    maxima = {}
    for list_name, key in _MAX_FIELD.items():
        if key in fields and fields[key].isdigit():
            maxima[list_name] = int(fields[key])
    return UshInterface(
        symbol_name=fields.get("Name", ""),
        lists=lists,
        maxima=maxima,
        simplsharp_libraries=libraries,
        source_filename=fields.get("SmplCName", ""),
        parameter_reference_declared=(fields.get("ParamCue1") == _RESERVED_PARAM_CUE),
        header_filename=fields.get("FileName", ""),
    )


@dataclass(frozen=True)
class SourceSlot:
    cue: str
    signal_type: str | None
    #: Name of the array this slot belongs to, or ``None`` for a scalar/skip.
    array_name: str | None = None

    def disagrees_with_type(self, declared: str) -> bool:
        """An integer parameter fixes no USH unit, but a string type still contradicts it."""

        if not declared:
            return False
        if self.signal_type is None:
            return declared == "String"
        return self.signal_type != declared


def module_slots(module: Module) -> dict:
    """Expand array elements positionally and preserve skipped slots."""

    lists: dict[str, list] = {name: [] for name in _LIST_NAMES}
    for slot in module.public_slots:
        list_name, signal_type = _DECL_SLOT[slot.kind]
        for index in range(slot.count):
            if slot.name is None:
                lists[list_name].append(SourceSlot(UNUSED_CUE, signal_type))
            elif slot.array:
                lists[list_name].append(
                    SourceSlot(f"{slot.name}[{index + 1}]", signal_type, slot.name)
                )
            else:
                lists[list_name].append(SourceSlot(slot.name, signal_type))
    return {name: tuple(slots) for name, slots in lists.items()}


def _reconcile_list(list_name: str, mine: tuple, theirs: tuple, maximum) -> list:
    problems: list[str] = []
    for index, theirs_slot in enumerate(theirs):
        mine_slot = mine[index] if index < len(mine) else None
        if theirs_slot.cue.endswith(_EXPANDABLE):
            base = theirs_slot.cue[: -len(_EXPANDABLE)]
            tail = mine[index:]
            if not tail:
                problems.append(
                    f"{list_name}{index + 1}: .ush expands {base!r} but the source "
                    "has no slots left"
                )
                break
            wrong = [
                s for s in tail if (s.array_name or "").casefold() != base.casefold()
            ]
            if wrong:
                problems.append(
                    f"{list_name}{index + 1}: .ush expands {base!r}, source has "
                    f"{wrong[0].cue!r} in that run"
                )
            if maximum is not None and maximum != len(mine):
                problems.append(
                    f"{list_name}: .ush expands to {maximum} slot(s), source "
                    f"declares {len(mine)}"
                )
            return problems
        if mine_slot is None:
            problems.append(
                f"{list_name}{index + 1}: .ush declares {theirs_slot.cue!r}, "
                "source has no such slot"
            )
            continue
        their_cue = theirs_slot.cue
        if list_name == "Param" and "," in their_cue:
            # A ``propList`` parameter carries its enumerated values after the cue name, comma-separated.
            their_cue = their_cue.split(",", 1)[0]
        if mine_slot.cue.casefold() != their_cue.casefold():
            problems.append(
                f"{list_name}{index + 1}: source cue {mine_slot.cue!r} != "
                f".ush {their_cue!r}"
            )
            continue
        if mine_slot.disagrees_with_type(theirs_slot.signal_type):
            problems.append(
                f"{list_name}{index + 1} ({mine_slot.cue}): source type "
                f"{mine_slot.signal_type!r} != .ush {theirs_slot.signal_type!r}"
            )
    if len(mine) > len(theirs):
        problems.append(
            f"{list_name}: source declares {len(mine)} slot(s), .ush declares "
            f"{len(theirs)}"
        )
    return problems


def reconcile(module: Module, ush: UshInterface) -> list:
    problems: list[str] = []
    ours = module_slots(module)
    for list_name in _LIST_NAMES:
        problems.extend(
            _reconcile_list(
                list_name,
                ours[list_name],
                ush.slots(list_name),
                ush.maxima.get(list_name),
            )
        )

    declared = {name.casefold() for name in module.simplsharp_libraries}
    required = {name.casefold() for name in ush.simplsharp_libraries}
    for name in sorted(required - declared):
        problems.append(f".ush requires SIMPL# library {name!r}; source does not")
    for name in sorted(declared - required):
        problems.append(f"source requests SIMPL# library {name!r}; .ush does not")
    if required and not any(isinstance(item, ObjectVar) for item in module.field_items):
        problems.append(
            ".ush names a SIMPL# library but the source declares no object of one"
        )
    return problems
