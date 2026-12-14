from __future__ import annotations

import copy
from dataclasses import dataclass
import re
from typing import Any, Iterator, Sequence

from .device_tree import (
    C_RE,
    RECORD_FIELDS,
    VIEW_STATE_RECORDS,
    DeviceTreeError,
    _children,
    _dv_closure,
    _Index,
    _int_handle,
    _owned_controls,
    _set_children,
    _sm_closure,
    _type_name,
    donor_slot_device,
    encode_handles,
    expand_handles,
    slot_family,
)
from .parse_smw import PIN_RE, RawBlock, RawDocument

OWNED_RECORD_FIELDS = {**RECORD_FIELDS, "EthUpl": "EtU"}
OWNED_RECORD_KINDS = frozenset(OWNED_RECORD_FIELDS.values())


_KNOWN_EDGES = {
    "Sm": {"PrH": "Sm", "DvH": "Dv", "CedH": "CED"},
    "Dv": {"PrH": "Dv", "SmH": "Sm", **OWNED_RECORD_FIELDS},
    "CED": {"SmH": "Sm"},
    "Bw": {"SH": "Sm", "P": "Sm"},
    **{kind: {"DvH": "Dv"} for kind in OWNED_RECORD_KINDS},
}
_HANDLE_FIELD = re.compile(r"[A-Za-z]+H[0-9]*")
_NOT_REFERENCES = {"Hd", "FSgntr", ""}


@dataclass(frozen=True)
class RemovalRoot:
    symbol_handle: int
    model: str


def _edges(block: RawBlock) -> Iterator[tuple[str, str | None, list[int]]]:
    """An unclassified field can reference either the symbol or the device namespace."""

    kind = block.obj_type
    if kind in _NOT_REFERENCES:
        return
    known = _KNOWN_EDGES.get(kind, {})
    for key, value in block.pairs:
        if key == "H" or not value:
            continue
        if kind in {"Sm", "Dv"} and C_RE.fullmatch(key):
            yield key, kind, expand_handles(value)
        elif kind == "Sm" and PIN_RE.fullmatch(key):
            if value.isdigit():
                yield key, "Sg", [int(value)]
        elif key in known:
            if re.fullmatch(r"[0-9]+(?:[.,][0-9]+)*", value):
                yield key, known[key], expand_handles(value)
        elif _HANDLE_FIELD.fullmatch(key) and value.isdigit():
            yield key, None, [int(value)]


def _universe(doc: RawDocument) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for block in doc.blocks:
        value = block.get("H")
        if block.obj_type in _NOT_REFERENCES or not value:
            continue
        try:
            handles = expand_handles(value)
        except DeviceTreeError:
            continue
        out.setdefault(block.obj_type, set()).update(handles)
    return out


def reference_audit(doc: RawDocument) -> list[dict[str, Any]]:
    """Header-declared reserved nodes satisfy pin references without a signal record."""

    universe = _universe(doc)
    reserved = set(_Index(doc).reserved_nodes())
    universe.setdefault("Sg", set()).update(reserved)
    either = universe.get("Sm", set()) | universe.get("Dv", set())
    out = []
    for block in doc.blocks:
        for field, namespace, handles in _edges(block):
            pool = either if namespace is None else universe.get(namespace, set())
            missing = [h for h in handles if h not in pool]
            if missing:
                out.append(
                    {"obj_type": block.obj_type, "handle": block.get("H"), "field": field,
                     "namespace": namespace, "missing": missing}
                )
    return out


def _audit_keys(findings: Sequence[dict[str, Any]]) -> set[tuple]:
    return {
        (f["obj_type"], f["handle"], f["field"], tuple(f["missing"])) for f in findings
    }


def remove_subtrees(doc: RawDocument, roots: Sequence[RemovalRoot]) -> dict[str, Any]:
    """Remove each root symbol's whole subtree; refuse anything shared or referenced."""

    if not roots:
        raise DeviceTreeError("DT-EMPTY", "nothing to remove")
    if len({root.symbol_handle for root in roots}) != len(roots):
        raise DeviceTreeError("DT-SUBTREE-OVERLAP", "a removal root is named twice")
    plan = _plan_removal(doc, roots)
    before = _audit_keys(reference_audit(doc))
    trial = copy.deepcopy(doc)
    _apply_removal(trial, plan)
    after = _audit_keys(reference_audit(trial))
    introduced = sorted(after - before)
    if introduced:
        raise DeviceTreeError(
            "DT-REMOVE-DANGLING", f"removal would leave {len(introduced)} reference(s) unresolved, first {introduced[0]}"
        )
    _apply_removal(doc, plan)
    return plan["report"]


def _plan_removal(doc: RawDocument, roots: Sequence[RemovalRoot]) -> dict[str, Any]:
    index = _Index(doc)
    sm_set: set[int] = set()
    dv_blocks: list[RawBlock] = []
    root_entries: list[dict[str, Any]] = []
    slots: dict[int, RawBlock] = {}
    root_parents: dict[int, int] = {}
    for root in roots:
        block = index.sm.get(root.symbol_handle)
        if block is None:
            raise DeviceTreeError("DT-REMOVE-MISSING", f"Sm H={root.symbol_handle} does not exist")
        if block.get("Nm") != root.model:
            raise DeviceTreeError(
                "DT-REMOVE-MISMATCH", f"Sm H={root.symbol_handle} is a {block.get('Nm')!r}, not {root.model!r}"
            )
        parent_handle = block.get("PrH")
        parent = index.sm.get(int(parent_handle)) if parent_handle and parent_handle.isdigit() else None
        if parent is None or root.symbol_handle not in _children(parent):
            raise DeviceTreeError(
                "DT-REMOVE-STRUCTURAL", f"Sm H={root.symbol_handle} is not listed by a parent symbol"
            )
        entry: dict[str, Any] = {"symbol_handle": root.symbol_handle, "model": root.model,
                                 "comment": block.get("Cmn1"), "parent_handle": int(parent_handle)}
        if block.get("DvH") is not None:
            try:
                _, device, slot = donor_slot_device(index, root.symbol_handle, root.model)
            except DeviceTreeError as exc:
                raise DeviceTreeError(
                    "DT-REMOVE-STRUCTURAL", f"Sm H={root.symbol_handle} is not a device root in a slot: {exc}"
                ) from exc
            entry["kind"] = "device"
            entry["device_handle"] = _int_handle(device)
            entry["slot_handle"] = _int_handle(slot)
            entry["slot_family"] = slot_family(slot)
            entry["address"] = (slot.get("Ad") or "").upper()
            dv_blocks.extend(_dv_closure(index, _int_handle(device)))
            slots[_int_handle(slot)] = slot
        else:
            if parent.get("SmC") != "156":
                raise DeviceTreeError(
                    "DT-REMOVE-STRUCTURAL", f"logic Sm H={root.symbol_handle} does not sit in a SmC=156 folder"
                )
            entry["kind"] = "logic"
        closure = _sm_closure(index, root.symbol_handle)
        if sm_set & set(closure):
            raise DeviceTreeError("DT-SUBTREE-OVERLAP", f"removal roots overlap at Sm H={root.symbol_handle}")
        sm_set.update(closure)
        root_parents[root.symbol_handle] = int(parent_handle)
        root_entries.append(entry)
    if len({id(b) for b in dv_blocks}) != len(dv_blocks):
        raise DeviceTreeError("DT-SUBTREE-OVERLAP", "removal device trees overlap")
    dv_set = {h for b in dv_blocks for h in expand_handles(b.get("H"))}

    for handle in sorted(sm_set):
        carried = index.sm[handle].get("DvH")
        if carried is not None and (not carried.isdigit() or int(carried) not in dv_set):
            raise DeviceTreeError(
                "DT-REMOVE-SHARED", f"Sm H={handle} is carried by Dv H={carried}, which this removal keeps"
            )
    for block in dv_blocks:
        owner = block.get("SmH")
        if owner is not None and (not owner.isdigit() or int(owner) not in sm_set):
            raise DeviceTreeError(
                "DT-REMOVE-SHARED", f"Dv H={block.get('H')} carries Sm H={owner}, which this removal keeps"
            )

    records: dict[str, dict[int, RawBlock]] = {kind: {} for kind in OWNED_RECORD_KINDS}
    by_kind: dict[str, dict[int, RawBlock]] = {kind: {} for kind in OWNED_RECORD_KINDS}
    for block in doc.blocks:
        if block.obj_type in OWNED_RECORD_KINDS:
            by_kind[block.obj_type][_int_handle(block)] = block
    for block in dv_blocks:
        for field, kind in OWNED_RECORD_FIELDS.items():
            value = block.get(field)
            if value is None:
                continue
            record = by_kind[kind].get(int(value)) if value.isdigit() else None
            if record is None or record.get("DvH") != block.get("H"):
                raise DeviceTreeError(
                    "DT-SUBTREE-INCONSISTENT", f"Dv H={block.get('H')} {field}={value} is unresolved"
                )
            records[kind][int(value)] = record
    for kind, items in by_kind.items():
        for handle, record in items.items():
            owner = record.get("DvH") or ""
            if owner.isdigit() and int(owner) in dv_set and handle not in records[kind]:
                raise DeviceTreeError(
                    "DT-SUBTREE-INCONSISTENT",
                    f"{kind} H={handle} names removed Dv H={owner}, which does not name it back",
                )
    controls = {_int_handle(b): b for b in _owned_controls(index, sorted(sm_set))}

    removed: dict[str, set[int]] = {"Sm": sm_set, "Dv": dv_set, "CED": set(controls)}
    for kind, items in records.items():
        removed[kind] = set(items)
    doomed = {id(index.sm[h]) for h in sm_set} | {id(b) for b in dv_blocks}
    doomed |= {id(b) for items in records.values() for b in items.values()}
    doomed |= {id(b) for b in controls.values()}

    root_handles = set(root_parents)
    root_devices = {e["device_handle"]: e["slot_handle"] for e in root_entries if e["kind"] == "device"}
    views: list[RawBlock] = []
    parents: dict[int, list[int]] = {}
    for block in doc.blocks:
        if id(block) in doomed:
            continue
        hits = []
        for field, namespace, handles in _edges(block):
            if namespace == "Sg":
                continue
            pool = removed.get("Sm", set()) | removed.get("Dv", set()) if namespace is None else removed.get(namespace, set())
            hits.extend((field, namespace, h) for h in handles if h in pool)
        if not hits:
            continue
        if block.obj_type in VIEW_STATE_RECORDS:
            views.append(block)
            continue
        for field, namespace, target in hits:
            kind, handle = block.obj_type, block.get("H")
            if (
                kind == "Sm" and namespace == "Sm" and C_RE.fullmatch(field)
                and target in root_handles and root_parents[target] == int(handle or 0)
            ):
                parents.setdefault(int(handle or 0), []).append(target)
                continue
            if (
                kind == "Dv" and namespace == "Dv" and C_RE.fullmatch(field)
                and root_devices.get(target) == int(handle or 0)
            ):
                continue
            raise DeviceTreeError(
                "DT-REMOVE-EXTERNAL",
                f"surviving {kind} H={handle} references removed {namespace or 'Sm/Dv'} H={target} through {field}",
            )

    reserved = set(index.reserved_nodes())
    removed_pins: dict[int, list[str]] = {}
    kept_pins: dict[int, list[str]] = {}
    for block in doc.blocks:
        if block.obj_type != "Sm":
            continue
        side = removed_pins if id(block) in doomed else kept_pins
        for key, value in block.pairs:
            if PIN_RE.fullmatch(key) and value.isdigit():
                side.setdefault(int(value), []).append(key[0])
    orphans = sorted(h for h in removed_pins if h not in kept_pins and h in index.sg and h not in reserved)
    undriven = sorted(
        h for h, directions in kept_pins.items()
        if h in index.sg and "O" in removed_pins.get(h, []) and "O" not in directions
    )
    unconsumed = sorted(
        h for h, directions in kept_pins.items()
        if h in index.sg and "I" in removed_pins.get(h, []) and "I" not in directions
    )
    doomed |= {id(index.sg[h]) for h in orphans}

    def signal(handle: int) -> dict[str, Any]:
        block = index.sg[handle]
        code = block.get("SgTp") or ""
        try:
            kind = _type_name(code)
        except StopIteration:
            kind = f"SgTp={code}"
        return {"handle": handle, "name": block.get("Nm"), "signal_type": kind}

    report = {
        "roots": root_entries,
        "removed": {
            "Sm": sorted(sm_set),
            "Dv": encode_handles(sorted(dv_set)),
            "Dv_count": len(dv_set),
            **{kind: sorted(handles) for kind, handles in sorted(removed.items()) if kind not in {"Sm", "Dv"}},
            "Sg": [signal(h) for h in orphans],
        },
        "parents": [
            {"symbol_handle": parent, "removed_children": sorted(children)}
            for parent, children in sorted(parents.items())
        ],
        "slots_cleared": sorted(
            ({"slot_handle": e["slot_handle"], "family": e["slot_family"], "address": e["address"]}
             for e in root_entries if e["kind"] == "device"),
            key=lambda item: item["slot_handle"],
        ),
        "views_closed": [dict(block.pairs) for block in views],
        "signals_touched": sorted(h for h in removed_pins if h in kept_pins and h in index.sg),
        "signals_left_undriven": [signal(h) for h in undriven],
        "signals_left_unconsumed": [signal(h) for h in unconsumed],
    }
    return {
        "doomed": doomed | {id(b) for b in views},
        "parents": parents,
        "slots": sorted(root_devices.values()),
        "report": report,
        "positions": {id(b): i for i, b in enumerate(doc.blocks)},
    }


def _apply_removal(doc: RawDocument, plan: dict[str, Any]) -> None:
    """Apply a planned removal to ``doc`` or to an identical deep copy of it."""

    positions = plan["positions"]
    original = list(doc.blocks)
    if len(original) != len(positions):
        raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", "document changed after the removal was planned")
    doomed_positions = {positions[i] for i in plan["doomed"]}
    by_position = dict(enumerate(original))
    sm = {b.get("H"): b for b in original if b.obj_type == "Sm"}
    for parent, children in plan["parents"].items():
        block = sm[str(parent)]
        _set_children(block, [c for c in _children(block) if c not in set(children)])
    for slot_handle in plan["slots"]:
        slot = next(b for b in original if b.obj_type == "Dv" and b.get("H") == str(slot_handle))
        _set_children(slot, [])
    doc.blocks = [by_position[i] for i in range(len(original)) if i not in doomed_positions]
