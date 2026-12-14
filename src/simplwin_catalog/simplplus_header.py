from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Mapping

from .construction import (
    MAX_PINS, ConstructionError, ConstructionParameter, ConstructionPin, _domains, _list_parameter,
)

REFERENCE_NAME_CUE = "[Reference Name]"
_UNUSED_CUE = "[~UNUSED~]"
_EXPANDABLE = "[#]"
_ELEMENT = re.compile(r"(.*)\[([1-9][0-9]*)\]")
_LISTS = (("Input", "Inputs"), ("InputList2", "InputsList2"), ("Output", "Outputs"), ("OutputList2", "OutputsList2"))
_LIST_TYPES = {"Input": {"Digital": "digital"}, "Output": {"Digital": "digital"},
               "InputList2": {"Analog": "analog", "Serial": "serial"},
               "OutputList2": {"Analog": "analog", "Serial": "serial"}}


@dataclass(frozen=True)
class _CueList:
    """One header list: the positions every instance names, and the array whose elements may follow them."""

    head: tuple[tuple[str, str], ...]
    array: tuple[str, str] | None
    minimum: int
    maximum: int

    def count(self, named: Iterable[str]) -> int:
        if self.array is None:
            return len(self.head)
        base = self.array[0].casefold()
        elements = [int(found[2]) for found in map(_ELEMENT.fullmatch, named) if found and found[1].casefold() == base]
        return max(len(self.head) + max(elements, default=0), self.minimum)

    def expanded(self, count: int) -> tuple[tuple[str, str], ...]:
        if not self.minimum <= count <= self.maximum:
            raise ConstructionError("LIBRARY-SHAPE", f"list accepts {self.minimum}..{self.maximum} positions")
        if self.array is None:
            return self.head
        base, kind = self.array
        return (*self.head, *((f"{base}[{element}]", kind) for element in range(1, count - len(self.head) + 1)))


@dataclass(frozen=True)
class SimplPlusHeader:
    name: str
    lists: Mapping[str, _CueList]
    parameters: _CueList

    @property
    def fixed_shape(self) -> bool:
        return all(item.minimum == item.maximum for item in (self.parameters, *self.lists.values()))


@dataclass(frozen=True)
class SimplPlusInstanceContract:
    """Per direction, pin numbers span both header lists. List counts preserve their boundary."""

    inputs: tuple[ConstructionPin, ...]
    outputs: tuple[ConstructionPin, ...]
    parameters: tuple[ConstructionParameter, ...]
    list_counts: Mapping[str, int]


def _symbol_fields(header: bytes) -> dict[str, str]:
    blocks: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] | None = None
    for line in header.decode("latin-1").splitlines():
        text = line.strip()
        if text == "[BEGIN]":
            current = []
        elif text == "[END]":
            if current is not None:
                blocks.append(current)
            current = None
        elif current is not None and "=" in text:
            key, value = text.split("=", 1)
            current.append((key.strip(), value))
    symbols = [block for block in blocks if ("ObjTp", "Symbol") in block]
    if len(symbols) != 1:
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "header requires one symbol definition")
    # A header may place its cue fields ahead of the block's type field.
    fields = dict(symbols[0])
    if len(fields) != len(symbols[0]):
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "header fields repeat")
    return fields


def _number(fields: Mapping[str, str], key: str) -> int | None:
    value = fields.get(key)
    if value is None:
        return None
    if not value.isascii() or not value.isdecimal() or int(value) > MAX_PINS:
        raise ConstructionError("LIBRARY-SHAPE", f"{key} is not a supported cardinality")
    return int(value)


def _slots(fields: Mapping[str, str], prefix: str) -> list[tuple[str, str]]:
    cue = re.compile(re.escape(prefix) + r"Cue([1-9][0-9]*)")
    indexes = sorted(int(found[1]) for found in map(cue.fullmatch, fields) if found)
    if indexes != list(range(1, len(indexes) + 1)):
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", f"{prefix} cue positions are not contiguous")
    return [(fields[f"{prefix}Cue{index}"], fields.get(f"{prefix}SigType{index}", "")) for index in indexes]


def _cue_list(label: str, slots: list[tuple[str, str]], minimum: int | None, maximum: int | None) -> _CueList:
    """Headers spell a repeating tail as a placeholder or as the numbered elements of one array."""

    cues = [cue for cue, _ in slots]
    declared = len(cues)
    if any(cue.endswith(_EXPANDABLE) for cue in cues[:-1]):
        raise ConstructionError("LIBRARY-MODULE-VARIABLE", f"{label} repeats a position that is not its last")
    if minimum is None or maximum is None or minimum > maximum:
        raise ConstructionError("LIBRARY-MODULE-VARIABLE", f"{label} does not state its bounds")
    if cues and cues[-1].endswith(_EXPANDABLE):
        if minimum >= declared:
            return _CueList(tuple(slots[:-1]), (cues[-1][: -len(_EXPANDABLE)], slots[-1][1]), minimum, maximum)
    elif minimum == maximum == declared:
        return _CueList(tuple(slots), None, minimum, maximum)
    elif 1 <= minimum < declared == maximum:
        first = _ELEMENT.fullmatch(cues[minimum - 1])
        tail = slots[minimum - 1:]
        if first and first[2] == "1" and tail == [(f"{first[1]}[{element}]", tail[0][1]) for element in range(1, len(tail) + 1)]:
            return _CueList(tuple(slots[: minimum - 1]), (first[1], tail[0][1]), minimum, maximum)
    raise ConstructionError("LIBRARY-MODULE-VARIABLE", f"{label} bounds disagree with its declared positions")


def read_simplplus_header(name: str, header: bytes) -> SimplPlusHeader:
    # Saved instances number outputs from one even when OffsetOutputs moves them on the drawing.
    fields = _symbol_fields(header)
    lists = {}
    for prefix, plural in _LISTS:
        lists[prefix] = _cue_list(prefix, _slots(fields, prefix), _number(fields, "MinVariable" + plural),
                                  _number(fields, "MaxVariable" + plural))
    parameters = _slots(fields, "Param")
    if not parameters or parameters[0] != (REFERENCE_NAME_CUE, "String") or fields.get("NumFixedParams", "1") != "1":
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "header does not reserve parameter 1 for the reference name")
    user = len(parameters) - 1
    minimum, maximum = _number(fields, "MinVariableParams"), _number(fields, "MaxVariableParams")
    if minimum is None and maximum is None:
        minimum = maximum = user
    return SimplPlusHeader(name, lists, _cue_list("Param", parameters[1:], minimum, maximum))


def _pins(direction: str, header: SimplPlusHeader, counts: Mapping[str, int]) -> tuple[ConstructionPin, ...]:
    result: list[ConstructionPin] = []
    names: set[str] = set()
    for prefix in (direction, direction + "List2"):
        for cue, declared in header.lists[prefix].expanded(counts[prefix]):
            index = len(result) + 1
            if cue == _UNUSED_CUE:
                result.append(ConstructionPin(index, cue, (), "absent"))
                continue
            kind = _LIST_TYPES[prefix].get(declared)
            if kind is None:
                raise ConstructionError("LIBRARY-PIN-TYPE", f"{prefix} {cue!r} declares an unsupported signal type")
            if not cue.strip() or cue.casefold() in names:
                raise ConstructionError("LIBRARY-MODULE-INTERFACE", f"{direction} cues are blank or repeat")
            names.add(cue.casefold())
            result.append(ConstructionPin(index, cue, (kind,), "required"))
    return tuple(result)


def named_counts(header: SimplPlusHeader, *, inputs: Iterable[str] = (), outputs: Iterable[str] = (),
                 parameters: Iterable[str] = ()) -> dict[str, int]:
    named = {"Input": list(inputs), "Output": list(outputs)}
    counts = {prefix: header.lists[prefix].count(named[prefix.removesuffix("List2")]) for prefix, _ in _LISTS}
    return {**counts, "Param": header.parameters.count(parameters) + 1}


def simplplus_instance_contract(header: SimplPlusHeader, counts: Mapping[str, int] | None = None) -> SimplPlusInstanceContract:
    """The instance contract at ``counts`` positions per list (``Param`` counts the reference name)."""

    counts = dict(named_counts(header) if counts is None else counts)
    result = [ConstructionParameter(1, REFERENCE_NAME_CUE, ("string",))]
    names = {REFERENCE_NAME_CUE.casefold()}
    for index, (cue, declared) in enumerate(header.parameters.expanded(counts["Param"] - 1), start=2):
        if cue == _UNUSED_CUE:
            continue
        choices: tuple[str, ...] = ()
        if declared == "List":
            cue, choices = _list_parameter(cue)
        if not cue.strip() or cue.casefold() in names:
            raise ConstructionError("LIBRARY-MODULE-INTERFACE", "parameter cues are blank or repeat")
        names.add(cue.casefold())
        result.append(ConstructionParameter(index, cue, ("list",) if choices else _domains(declared), choices=choices))
    inputs, outputs = _pins("Input", header, counts), _pins("Output", header, counts)
    if all(pin.policy == "absent" for pin in (*inputs, *outputs)):
        raise ConstructionError("LIBRARY-MODULE-NO-PIN", "library SIMPL+ module without a pin")
    return SimplPlusInstanceContract(inputs, outputs, tuple(result), counts)
