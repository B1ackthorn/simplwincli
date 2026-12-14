"""Editor-authored SmC=155 records carry dense group state determined by cue markers and each group's expansion bit."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from simplwin_catalog import ModuleInterface

from smw_parser.parse_smw import RawBlock

GROUP_STATE_SLOT_PREFIX = "GrpSt"
GROUP_STATE_COUNT_FIELDS = ("NGrpStI", "NGrpStO")

_COUNT_FIELD = {"input": "NGrpStI", "output": "NGrpStO"}
_SLOT_FIELD = {
    "input": re.compile(r"GrpStI([1-9][0-9]*)"),
    "output": re.compile(r"GrpStO([1-9][0-9]*)"),
}

_BEGIN_MARKER = "[~begingroup~]"
_END_MARKER = "[~endgroup~]"

_OPEN_VALUES = {"4": "expanded", "3": "collapsed"}
_CLOSE_VALUES = {"6": "expanded", "5": "collapsed"}
_MEMBER_VALUES = {"expanded": "2", "collapsed": "1"}
_UNGROUPED_VALUE = "0"


GROUP_STATE_REASON_CODES = (
    "duplicate-extent-field",
    "duplicate-slot",
    "missing-declared-group-state",
    "undeclared-group-state",
    "slots-without-extent",
    "extent-disagreement",
    "sparse-slots",
    "slot-without-declared-pin",
    "nested-group",
    "unmodeled-open-value",
    "close-without-open",
    "close-state-disagreement",
    "member-not-derived",
    "group-left-open",
)


class ModuleGroupStateError(ValueError):
    """Only the refusal code is safe for publication."""

    def __init__(self, code: str, message: str) -> None:
        if code not in GROUP_STATE_REASON_CODES:
            raise ValueError("group-state refusal carries an unregistered reason code")
        super().__init__(message)
        self.code = code


def public_cue_group_marker(cue: str) -> str | None:
    """Editor group headings occupy pin indices but cannot be wired."""

    folded = cue.strip().casefold()
    if folded.startswith(_BEGIN_MARKER):
        return "begin"
    if folded.startswith(_END_MARKER):
        return "end"
    return None


@dataclass(frozen=True)
class DirectionGroupState:
    direction: str
    present: bool
    slots: int
    groups: int
    collapsed_groups: int

    def to_evidence(self) -> dict[str, Any]:
        return {
            "slots": self.slots,
            "groups": self.groups,
            "collapsed_groups": self.collapsed_groups,
        }


@dataclass(frozen=True)
class ModuleGroupState:
    inputs: DirectionGroupState
    outputs: DirectionGroupState

    @property
    def present(self) -> bool:
        return self.inputs.present or self.outputs.present

    def to_evidence(self) -> dict[str, Any] | None:
        """Omit absent group state to preserve the evidence shape of ungrouped instances."""

        if not self.present:
            return None
        return {
            "input": self.inputs.to_evidence(),
            "output": self.outputs.to_evidence(),
        }


def _slot_values(
    block: RawBlock, direction: str, *, subject: str
) -> dict[int, str]:
    pattern = _SLOT_FIELD[direction]
    values: dict[int, str] = {}
    for key, value in block.pairs:
        match = pattern.fullmatch(key)
        if match is None:
            continue
        index = int(match.group(1))
        if index in values:
            raise ModuleGroupStateError(
                "duplicate-slot",
                f"{subject}: duplicate {direction} group-state slot {index}",
            )
        values[index] = value
    return values


def _validate_direction(
    block: RawBlock,
    interface: ModuleInterface,
    direction: str,
    *,
    subject: str,
) -> DirectionGroupState:
    pins = interface.input_pins if direction == "input" else interface.output_pins
    declares_groups = any(public_cue_group_marker(pin.cue) is not None for pin in pins)
    count_values = block.get_all(_COUNT_FIELD[direction])
    if len(count_values) > 1:
        raise ModuleGroupStateError(
            "duplicate-extent-field",
            f"{subject}: instance carries more than one "
            f"{_COUNT_FIELD[direction]} field",
        )
    slots = _slot_values(block, direction, subject=subject)
    present = bool(count_values) or bool(slots)
    if not present:
        if declares_groups:
            raise ModuleGroupStateError(
                "missing-declared-group-state",
                f"{subject}: locked interface declares {direction} pin groups but "
                "the instance carries no group state for them",
            )
        return DirectionGroupState(direction, False, 0, 0, 0)
    if not declares_groups:
        raise ModuleGroupStateError(
            "undeclared-group-state",
            f"{subject}: instance carries {direction} group state for a locked "
            "interface that declares no pin group",
        )
    if not count_values:
        raise ModuleGroupStateError(
            "slots-without-extent",
            f"{subject}: instance carries {direction} group-state slots with no "
            f"{_COUNT_FIELD[direction]} extent",
        )
    try:
        extent = int(count_values[0])
    except ValueError:
        extent = -1
    if extent != len(pins):
        raise ModuleGroupStateError(
            "extent-disagreement",
            f"{subject}: {direction} group-state extent disagrees with the "
            "locked interface's declared pin count",
        )
    if sorted(slots) != list(range(1, extent + 1)):
        raise ModuleGroupStateError(
            "sparse-slots",
            f"{subject}: {direction} group-state slots are not exactly the "
            f"declared 1..{extent}",
        )

    by_index = {pin.index: pin for pin in pins}
    open_state: str | None = None
    groups = 0
    collapsed = 0
    for index in range(1, extent + 1):
        value = slots[index]
        pin = by_index.get(index)
        if pin is None:
            raise ModuleGroupStateError(
                "slot-without-declared-pin",
                f"{subject}: {direction} group-state slot {index} has no declared pin",
            )
        marker = public_cue_group_marker(pin.cue)
        if marker == "begin":
            if open_state is not None:
                raise ModuleGroupStateError(
                    "nested-group",
                    f"{subject}: {direction} pin {index} opens a group inside "
                    "another one, and nested pin groups are not modeled",
                )
            if value not in _OPEN_VALUES:
                raise ModuleGroupStateError(
                    "unmodeled-open-value",
                    f"{subject}: {direction} pin {index} opens a group with the "
                    "unmodeled group-state value it carries",
                )
            open_state = _OPEN_VALUES[value]
            groups += 1
            collapsed += int(open_state == "collapsed")
            continue
        if marker == "end":
            if open_state is None:
                raise ModuleGroupStateError(
                    "close-without-open",
                    f"{subject}: {direction} pin {index} closes a group that was "
                    "never opened",
                )
            if _CLOSE_VALUES.get(value) != open_state:
                raise ModuleGroupStateError(
                    "close-state-disagreement",
                    f"{subject}: {direction} pin {index} closes a group with a "
                    "collapsed/expanded state that disagrees with how it opened",
                )
            open_state = None
            continue
        expected = _MEMBER_VALUES[open_state] if open_state else _UNGROUPED_VALUE
        if value != expected:
            raise ModuleGroupStateError(
                "member-not-derived",
                f"{subject}: {direction} pin {index} carries a group-state value "
                "its own enclosing group does not derive",
            )
    if open_state is not None:
        raise ModuleGroupStateError(
            "group-left-open",
            f"{subject}: {direction} pin group is left open by the declared cues",
        )
    return DirectionGroupState(direction, True, extent, groups, collapsed)


def validate_group_state_carriage(
    block: RawBlock, interface: ModuleInterface, *, subject: str
) -> ModuleGroupState:
    return ModuleGroupState(
        inputs=_validate_direction(block, interface, "input", subject=subject),
        outputs=_validate_direction(block, interface, "output", subject=subject),
    )


__all__ = [
    "GROUP_STATE_COUNT_FIELDS",
    "GROUP_STATE_REASON_CODES",
    "GROUP_STATE_SLOT_PREFIX",
    "DirectionGroupState",
    "ModuleGroupState",
    "ModuleGroupStateError",
    "public_cue_group_marker",
    "validate_group_state_carriage",
]
