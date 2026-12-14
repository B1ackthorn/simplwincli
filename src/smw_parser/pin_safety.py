"""Compact only stock input lists whose positions are interchangeable and must remain dense."""

from __future__ import annotations

import re
from collections import Counter
from typing import Sequence


class PinRemovalError(ValueError):
    """A pin cannot be removed without an unproved change to its interface."""


class PinShapeError(ValueError):
    """A pin index lies outside the symbol's declared pin shape."""


DENSE_INPUT_SYMBOLS = {"3": "OR", "4": "NOR", "6": "Transition Gate"}

#: Declared extent bounding each direction; tO, not mO, bounds outputs, as lint's sm.tO_too_low does.
_PIN_EXTENT_FIELD = {"I": "mI", "O": "tO"}


def require_pin_within_shape(pairs: Sequence[tuple[str, str]], pin: str) -> None:
    subject = f"Sm H={_one(pairs, 'H')}"
    match = re.fullmatch(r"([IO])([1-9][0-9]{0,8})", pin)
    if match is None:
        raise PinShapeError(f"{subject}: {pin!r} is not a pin index")
    field = _PIN_EXTENT_FIELD[match.group(1)]
    index = int(match.group(2))
    declared = _one(pairs, field)
    if declared is None or not re.fullmatch(r"[0-9]{1,9}", declared):
        raise PinShapeError(
            f"{subject}: refusing {pin}: index {index} has no declared {field} extent"
        )
    if index > int(declared):
        raise PinShapeError(
            f"{subject}: refusing {pin}: index {index} is past the declared "
            f"shape {field}={declared}"
        )


def _one(pairs: Sequence[tuple[str, str]], key: str) -> str | None:
    values = [value for name, value in pairs if name == key]
    return values[0] if len(values) == 1 else None


def _extent(pairs: Sequence[tuple[str, str]]) -> int | None:
    if _one(pairs, "ObjTp") != "Sm" or _one(pairs, "SmC") not in DENSE_INPUT_SYMBOLS:
        return None
    for key, value in pairs:
        if key in {"DvH", "NGrpStI"} or re.fullmatch(r"GrpStI\d+", key):
            return None
        if re.fullmatch(r"n[2-9]I", key) and value != "0":
            return None
    maximum = _one(pairs, "mI")
    if maximum is None or not re.fullmatch(r"[0-9]{1,9}", maximum):
        return None
    if _one(pairs, "n1I") != maximum:
        return None
    return int(maximum)


def input_pin_hole(pairs: Sequence[tuple[str, str]]) -> int | None:
    """First empty required index, without allocating the declared extent."""
    extent = _extent(pairs)
    if extent is None:
        return None
    bound = set()
    for key, value in pairs:
        match = re.fullmatch(r"I([1-9][0-9]*)", key)
        if match and value.strip():
            bound.add(int(match.group(1)))
    expected = 1
    for index in sorted(bound):
        if index > extent or index != expected:
            break
        expected += 1
    return expected if expected <= extent else None


def require_no_input_hole(pairs: Sequence[tuple[str, str]]) -> None:
    missing = input_pin_hole(pairs)
    if missing is not None:
        raise PinRemovalError(
            f"Sm H={_one(pairs, 'H')} input pin I{missing} is empty in a "
            "required dense list; compact the list and its n1I/mI counters"
        )


def remove_input_pin(
    pairs: Sequence[tuple[str, str]], index: int
) -> list[tuple[str, str]]:
    """Refuse unknown positional metadata before moving any pins."""
    if isinstance(index, bool) or not isinstance(index, int) or index < 1:
        raise PinRemovalError("input pin index must be a positive integer")
    subject = f"Sm H={_one(pairs, 'H')}"

    def refuse(reason: str) -> None:
        raise PinRemovalError(
            f"{subject}: refusing removal of I{index}; index I{index} would "
            f"be left empty without safe compaction ({reason})"
        )

    extent = _extent(pairs)
    if extent is None:
        refuse("unsupported input-list semantics")
    assert extent is not None
    allowed = {
        "ObjTp", "H", "Nm", "SmC", "PrH", "n1I", "n2I", "mI",
        "n1O", "n2O", "mO", "tO", "ObjVer", "SmVr", "CF",
    }
    for key, count in Counter(key for key, _ in pairs).items():
        if count != 1:
            refuse(f"duplicate field {key}")
        if key not in allowed and not re.fullmatch(r"(?:I|O|Cmn)[1-9][0-9]*", key):
            refuse(f"unclassified field {key}")
    require_no_input_hole(pairs)
    if not 1 <= index <= extent:
        raise PinRemovalError(f"{subject}: input pin I{index} is outside 1..{extent}")
    if extent <= 1:
        refuse("cannot remove the last required input")
    for key, value in pairs:
        match = re.fullmatch(r"I([1-9][0-9]*)", key)
        if match and (
            int(match.group(1)) > extent or not re.fullmatch(r"[0-9]+", value)
        ):
            refuse(f"malformed binding {key}")

    result = []
    for key, value in pairs:
        if key == f"I{index}":
            continue
        match = re.fullmatch(r"I([1-9][0-9]*)", key)
        if match and int(match.group(1)) > index:
            key = f"I{int(match.group(1)) - 1}"
        if key in {"n1I", "mI"}:
            value = str(extent - 1)
        result.append((key, value))
    return result
