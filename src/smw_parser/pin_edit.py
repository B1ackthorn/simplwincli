from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from .device_tree import (
    BINDABLE_RESERVED_ROLES,
    SIGNAL_TYPE_CODES,
    DeviceTreeError,
    _bounded_label,
    _Index,
    _type_name,
)
from .module_inline import RESERVED_SIGNAL_NAMES, reserved_signal_role
from .parse_smw import PIN_RE, RawBlock, RawDocument
from .pin_safety import (
    DENSE_INPUT_SYMBOLS,
    PinRemovalError,
    PinShapeError,
    input_pin_hole,
    remove_input_pin,
    require_pin_within_shape,
)

#: Symbol codes whose pins may be sparse: user module and SIMPL+ instances.
SPARSE_SYMBOL_CODES = frozenset({"155", "103"})


@dataclass(frozen=True)
class PinEdit:
    symbol_handle: int
    symbol_name: str
    pin: str
    current_signal: str | None
    signal: str | None
    signal_type: str | None = None


PinTypeOf = Callable[[RawDocument, RawBlock, str], tuple[str, dict[str, Any]]]


def edit_pins(
    doc: RawDocument, edits: Sequence[PinEdit], *, pin_type_of: PinTypeOf, signal_floor: int = 0
) -> dict[str, Any]:
    """New signal handles must clear both the document's existing handles and the caller's floor."""

    if not edits:
        raise DeviceTreeError("DT-EMPTY", "no pin edits")
    trial = copy.deepcopy(doc)
    _apply(trial, edits, pin_type_of, signal_floor)
    return _apply(doc, edits, pin_type_of, signal_floor)


def _signal_refs(doc: RawDocument) -> dict[int, list[tuple[int, str]]]:
    refs: dict[int, list[tuple[int, str]]] = {}
    for block in doc.blocks:
        if block.obj_type == "Sm":
            for key, value in block.pairs:
                if PIN_RE.fullmatch(key) and value.isdigit():
                    refs.setdefault(int(value), []).append((int(block.get("H") or 0), key))
    return refs


def _apply(doc: RawDocument, edits: Sequence[PinEdit], pin_type_of: PinTypeOf, signal_floor: int) -> dict[str, Any]:
    applied: list[dict[str, Any]] = []
    created: list[dict[str, Any]] = []
    deleted: list[dict[str, Any]] = []
    for edit in edits:
        # Each edit consumes the preceding edit's numbering, including any dense-list compaction.
        index = _Index(doc)
        block = index.sm.get(edit.symbol_handle)
        subject = f"Sm H={edit.symbol_handle}"
        if block is None:
            raise DeviceTreeError("DT-PIN-EDIT-MISSING", f"{subject} does not exist")
        if block.get("Nm") != edit.symbol_name:
            raise DeviceTreeError(
                "DT-PIN-EDIT-MISMATCH", f"{subject} is a {block.get('Nm')!r}, not {edit.symbol_name!r}"
            )
        if PIN_RE.fullmatch(edit.pin) is None:
            raise DeviceTreeError("DT-PIN-SHAPE", f"{subject}: {edit.pin!r} is not a pin index")
        if len(block.get_all(edit.pin)) > 1:
            raise DeviceTreeError("DT-PIN-SHAPE", f"{subject} repeats {edit.pin}")
        wired = block.get(edit.pin)
        current = None
        if wired is not None:
            reserved = index.reserved_nodes()
            if wired.isdigit() and int(wired) in reserved:
                current = RESERVED_SIGNAL_NAMES[reserved[int(wired)]]
            elif not wired.isdigit() or int(wired) not in index.sg:
                raise DeviceTreeError("DT-PIN-EDIT-STALE", f"{subject} {edit.pin}={wired!r} names no signal")
            else:
                current = index.sg[int(wired)].get("Nm")
        if current != edit.current_signal:
            raise DeviceTreeError(
                "DT-PIN-EDIT-STALE", f"{subject} {edit.pin} carries {current!r}, not {edit.current_signal!r}"
            )
        entry: dict[str, Any] = {
            "symbol_handle": edit.symbol_handle,
            "symbol_name": edit.symbol_name,
            "pin": edit.pin,
            "before": None if wired is None else {"handle": int(wired), "name": current},
        }
        if edit.signal is None:
            if wired is None:
                raise DeviceTreeError("DT-PIN-EDIT-NOOP", f"{subject} {edit.pin} is already unwired")
            entry.update(_remove(block, edit.pin, subject))
        else:
            if edit.signal_type not in SIGNAL_TYPE_CODES:
                raise DeviceTreeError("DT-SIGNAL-TYPE", f"unknown signal type {edit.signal_type!r}")
            _bounded_label(edit.signal, "signal name")
            try:
                require_pin_within_shape(block.pairs, edit.pin)
            except PinShapeError as exc:
                raise DeviceTreeError("DT-PIN-SHAPE", str(exc)) from exc
            code, evidence = pin_type_of(doc, block, edit.pin)
            if code != SIGNAL_TYPE_CODES[edit.signal_type]:
                raise DeviceTreeError(
                    "DT-PIN-TYPE", f"{subject} pin {edit.pin} is {_type_name(code)}, not {edit.signal_type}"
                )
            handle, is_new = resolve_signal(doc, index, edit.signal, code, signal_floor=signal_floor)
            if wired is not None and int(wired) == handle:
                raise DeviceTreeError("DT-PIN-EDIT-NOOP", f"{subject} {edit.pin} already carries {edit.signal!r}")
            if edit.pin[0] == "O":
                refuse_second_driver(doc, handle, edit.signal, (edit.symbol_handle, edit.pin))
            if is_new:
                _append_signal(doc, _signal_block(handle, edit.signal, code))
                created.append({"handle": handle, "name": edit.signal, "signal_type": edit.signal_type})
            block.set(edit.pin, str(handle))
            entry.update(
                {"action": "bind" if wired is None else "rebind",
                 "after": {"handle": handle, "name": edit.signal, "created": is_new},
                 "signal_type": edit.signal_type, "pin_type_evidence": evidence}
            )
        if wired is not None and int(wired) not in _signal_refs(doc) and int(wired) not in _Index(doc).reserved_nodes():
            gone = int(wired)
            doc.blocks = [b for b in doc.blocks if not (b.obj_type == "Sg" and b.get("H") == str(gone))]
            deleted.append({"handle": gone, "name": current})
        applied.append(entry)
    return {"edits": applied, "created_signals": created, "deleted_signals": deleted}


def resolve_signal(
    doc: RawDocument, index: _Index, name: str, code: str, *, signal_floor: int = 0
) -> tuple[int, bool]:
    """Return the proposed handle without creating a signal until the binding has passed validation."""

    role = reserved_signal_role(name)
    if role is not None:
        handle = next((h for h, r in index.reserved_nodes().items() if r == role), None)
        if handle is None or role not in BINDABLE_RESERVED_ROLES:
            raise DeviceTreeError(
                "DT-SIGNAL-RESERVED",
                f"{name!r} is a SIMPL reserved signal; of those a pin binds only to '1', on a digital input",
            )
        if code != SIGNAL_TYPE_CODES["digital"]:
            raise DeviceTreeError("DT-SIGNAL-TYPE", f"reserved signal {name!r} is digital")
        return handle, False
    matches = [h for h, b in index.sg.items() if (b.get("Nm") or "").casefold() == name.casefold()]
    if len(matches) > 1:
        raise DeviceTreeError("DT-SIGNAL-AMBIGUOUS", f"signal name {name!r} is not unique")
    if matches:
        handle = matches[0]
        if (index.sg[handle].get("SgTp") or "") != code:
            raise DeviceTreeError("DT-SIGNAL-TYPE", f"signal {name!r} has a different type")
        return handle, False
    reserved = set(index.reserved_nodes())
    handle = max(max(index.sg, default=0), signal_floor) + 1
    while handle in reserved:
        handle += 1
    return handle, True


def add_signal(doc: RawDocument, handle: int, name: str, code: str) -> None:
    _append_signal(doc, _signal_block(handle, name, code))


def refuse_second_driver(doc: RawDocument, handle: int, name: str, pin: tuple[int, str] | None = None) -> None:
    """Skip the pin being rebound and preserve the existing exemption for // names."""

    if handle in _Index(doc).reserved_nodes():
        raise DeviceTreeError("DT-SIGNAL-RESERVED", f"an output may not drive the reserved signal {name!r}")
    if name.startswith("//"):
        return
    drivers = [ref for ref in _signal_refs(doc).get(handle, []) if ref[1][0] == "O" and ref != pin]
    if drivers:
        raise DeviceTreeError(
            "DT-SIGNAL-DRIVERS", f"signal {name!r} is already driven by Sm H={drivers[0][0]} {drivers[0][1]}"
        )


def _signal_block(handle: int, name: str, code: str) -> RawBlock:
    pairs = [("ObjTp", "Sg"), ("H", str(handle)), ("Nm", name)]
    if code:
        pairs.append(("SgTp", code))
    return RawBlock(pairs)


def _remove(block: RawBlock, pin: str, subject: str) -> dict[str, Any]:
    if pin[0] == "O" or block.get("DvH") is not None or block.get("SmC") in SPARSE_SYMBOL_CODES:
        block.pairs = [(k, v) for k, v in block.pairs if k != pin]
        return {"action": "unwire", "renumbered": []}
    index = int(pin[1:])
    if block.get("SmC") in DENSE_INPUT_SYMBOLS:
        try:
            block.pairs = remove_input_pin(block.pairs, index)
        except PinRemovalError as exc:
            raise DeviceTreeError("DT-PIN-HOLE", str(exc)) from exc
        extent = int(block.get("mI") or "0") + 1
        return {
            "action": "compact",
            "renumbered": [{"from": f"I{n}", "to": f"I{n - 1}"} for n in range(index + 1, extent + 1)],
            "counts": {"n1I": block.get("n1I"), "mI": block.get("mI")},
        }
    if input_pin_hole(block.pairs) is not None:
        raise DeviceTreeError("DT-PIN-HOLE", f"{subject} already has a hole")
    raise DeviceTreeError(
        "DT-PIN-HOLE",
        f"{subject} ({block.get('Nm')}) input {pin} would be left as a hole: its input list is not one "
        f"this writer may compact ({', '.join(sorted(DENSE_INPUT_SYMBOLS.values()))})",
    )


def _append_signal(doc: RawDocument, block: RawBlock) -> None:
    positions = [i for i, b in enumerate(doc.blocks) if b.obj_type == "Sg"]
    doc.blocks.insert(positions[-1] + 1 if positions else len(doc.blocks), block)
