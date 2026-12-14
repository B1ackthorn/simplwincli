from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import Iterable

from smw_parser.parse_smw import PIN_RE, RawBlock, RawDocument
from smw_parser.pin_safety import remove_input_pin as _remove_input_pin
from smw_parser.roundtrip_lint import SEGMENT_ORDER


C_RE = re.compile(r"^C(\d+)$")


def remove_sm_input(block: RawBlock, index: int) -> None:
    """Compact an evidenced input list, refusing unknown positional semantics."""
    block.pairs = _remove_input_pin(block.pairs, index)


class HandleAllocator:
    """Allocate above the full extent of occupied handles, including device ranges."""

    def __init__(self, doc: RawDocument):
        sm_max = sg_max = dv_max = 0
        for b in doc.blocks:
            ot = b.obj_type
            if ot == "Sm":
                h = b.get_int("H")
                if h is not None:
                    sm_max = max(sm_max, h)
            elif ot == "Sg":
                h = b.get_int("H")
                if h is not None:
                    sg_max = max(sg_max, h)
            elif ot == "Dv":
                hstr = b.get("H") or ""
                for part in hstr.split(","):
                    m = re.match(r"^(\d+)(?:\.(\d+))?$", part)
                    if m:
                        hi = int(m.group(2) or m.group(1))
                        dv_max = max(dv_max, hi)
        self._next_sm = sm_max + 1
        self._next_sg = sg_max + 1
        self._next_dv = dv_max + 1

    def next_sm(self) -> int:
        h = self._next_sm
        self._next_sm += 1
        return h

    def next_sg(self) -> int:
        h = self._next_sg
        self._next_sg += 1
        return h

    def next_dv(self) -> int:
        h = self._next_dv
        self._next_dv += 1
        return h


@dataclass
class HandleRemap:
    """Remap references in their own namespaces even when the numeric handles coincide."""

    sm_map: dict[int, int] = field(default_factory=dict)
    sg_map: dict[int, int] = field(default_factory=dict)
    dv_map: dict[int, int] = field(default_factory=dict)

    def apply_to_sm(self, b: RawBlock) -> None:
        new_pairs: list[tuple[str, str]] = []
        for k, v in b.pairs:
            if k == "H":
                h = self._safe_int(v)
                if h in self.sm_map:
                    new_pairs.append((k, str(self.sm_map[h])))
                    continue
            elif k == "PrH":
                h = self._safe_int(v)
                if h in self.sm_map:
                    new_pairs.append((k, str(self.sm_map[h])))
                    continue
            elif k == "DvH":
                h = self._safe_int(v)
                if h in self.dv_map:
                    new_pairs.append((k, str(self.dv_map[h])))
                    continue
            elif C_RE.fullmatch(k):
                h = self._safe_int(v)
                if h in self.sm_map:
                    new_pairs.append((k, str(self.sm_map[h])))
                    continue
            elif PIN_RE.fullmatch(k):
                h = self._safe_int(v)
                if h in self.sg_map:
                    new_pairs.append((k, str(self.sg_map[h])))
                    continue
            new_pairs.append((k, v))
        b.pairs = new_pairs

    @staticmethod
    def _safe_int(v: str) -> int | None:
        try:
            return int(v)
        except ValueError:
            return None


def collect_sm_subtree(doc: RawDocument, root_handle: int) -> list[RawBlock]:
    children: dict[int, list[int]] = {}
    sm_blocks: dict[int, RawBlock] = {}
    for b in doc.blocks:
        if b.obj_type != "Sm":
            continue
        h = b.get_int("H")
        if h is None:
            continue
        sm_blocks[h] = b
        prh = b.get_int("PrH")
        if prh is not None:
            children.setdefault(prh, []).append(h)

    out: list[RawBlock] = []
    seen: set[int] = set()
    stack = [root_handle]
    while stack:
        h = stack.pop()
        if h in seen or h not in sm_blocks:
            continue
        seen.add(h)
        out.append(sm_blocks[h])
        for kid in children.get(h, []):
            stack.append(kid)
    return out


def collect_signals_referenced(blocks: Iterable[RawBlock]) -> set[int]:
    refs: set[int] = set()
    for b in blocks:
        if b.obj_type != "Sm":
            continue
        for k, v in b.pairs:
            if PIN_RE.fullmatch(k):
                try:
                    refs.add(int(v))
                except ValueError:
                    pass
    return refs


def clone_sm_subtree(
    doc: RawDocument,
    alloc: HandleAllocator,
    root_handle: int,
    *,
    new_parent_handle: int | None = None,
    signal_filter: callable | None = None,
    name_rewriter: callable | None = None,
    comment_rewriter: callable | None = None,
    existing_remap: HandleRemap | None = None,
) -> tuple[int, HandleRemap, list[RawBlock]]:
    """Clone signals accepted by the filter and retain the other bindings to their original handles."""
    subtree_sm = collect_sm_subtree(doc, root_handle)
    if not subtree_sm:
        raise ValueError(f"no Sm with H={root_handle} found")

    referenced_sg = collect_signals_referenced(subtree_sm)
    sg_blocks_by_h: dict[int, RawBlock] = {}
    for b in doc.blocks:
        if b.obj_type == "Sg":
            h = b.get_int("H")
            if h is not None:
                sg_blocks_by_h[h] = b

    remap = HandleRemap()
    if existing_remap is not None:
        remap.sg_map.update(existing_remap.sg_map)
        remap.sm_map.update(existing_remap.sm_map)
        remap.dv_map.update(existing_remap.dv_map)
    seeded_sg = set(remap.sg_map.keys())   # don't emit duplicate Sg blocks for these

    for sh in sorted(referenced_sg):
        if sh in remap.sg_map:
            continue
        sg = sg_blocks_by_h.get(sh)
        if sg is None:
            continue
        sg_name = sg.get("Nm") or ""
        if signal_filter is None or signal_filter(sh, sg_name):
            remap.sg_map[sh] = alloc.next_sg()

    for sm in subtree_sm:
        h = sm.get_int("H")
        if h is None or h in remap.sm_map:
            continue
        remap.sm_map[h] = alloc.next_sm()

    new_root_handle = remap.sm_map[root_handle]
    new_blocks: list[RawBlock] = []

    for old_h, new_h in sorted(remap.sg_map.items()):
        if old_h in seeded_sg:
            continue
        src = sg_blocks_by_h[old_h]
        clone = RawBlock(list(src.pairs))
        for i, (k, v) in enumerate(clone.pairs):
            if k == "H":
                clone.pairs[i] = (k, str(new_h))
            elif k == "Nm" and name_rewriter is not None:
                clone.pairs[i] = (k, name_rewriter(v))
        new_blocks.append(clone)

    for sm in subtree_sm:
        clone = RawBlock(list(sm.pairs))
        remap.apply_to_sm(clone)
        old_h = sm.get_int("H")
        if old_h == root_handle and new_parent_handle is not None:
            clone.set("PrH", str(new_parent_handle))
        if name_rewriter is not None:
            old_nm = clone.get("Nm")
            if old_nm:
                clone.set("Nm", name_rewriter(old_nm))
        if comment_rewriter is not None:
            old_cmn = clone.get("Cmn1")
            if old_cmn:
                clone.set("Cmn1", comment_rewriter(old_cmn))
        new_blocks.append(clone)

    return new_root_handle, remap, new_blocks


def collect_dv_subtree(doc: RawDocument, root_handle: str) -> list[RawBlock]:
    """Device range handles denote a single block and have no individually traversable children."""
    dv_by_h = {b.get("H"): b for b in doc.blocks if b.obj_type == "Dv"}
    out: list[RawBlock] = []
    seen: set[str] = set()
    stack = [root_handle]
    while stack:
        h = stack.pop()
        if h in seen or h not in dv_by_h:
            continue
        seen.add(h)
        b = dv_by_h[h]
        out.append(b)
        for k, v in b.pairs:
            if C_RE.fullmatch(k):
                stack.append(v)
    return out


def clone_dv_subtree(
    doc: RawDocument,
    alloc: HandleAllocator,
    root_handle: str,
    *,
    new_parent_handle: str | None = None,
    name_rewriter: callable | None = None,
    root_address: str | None = None,
) -> tuple[str, dict[str, str], list[RawBlock]]:
    subtree = collect_dv_subtree(doc, root_handle)
    if not subtree:
        raise ValueError(f"no Dv with H={root_handle} found")

    dv_remap: dict[str, str] = {}
    for b in subtree:
        old_h = b.get("H") or ""
        if not old_h.isdigit():
            raise ValueError(f"Dv handle ranges not supported in clone: {old_h!r}")
        dv_remap[old_h] = str(alloc.next_dv())

    new_blocks: list[RawBlock] = []
    for orig in subtree:
        clone = RawBlock(list(orig.pairs))
        old_h = orig.get("H") or ""
        clone.set("H", dv_remap[old_h])

        prh = clone.get("PrH")
        if prh in dv_remap:
            clone.set("PrH", dv_remap[prh])
        elif old_h == root_handle and new_parent_handle is not None:
            clone.set("PrH", new_parent_handle)

        new_pairs: list[tuple[str, str]] = []
        for k, v in clone.pairs:
            if C_RE.fullmatch(k) and v in dv_remap:
                new_pairs.append((k, dv_remap[v]))
            else:
                new_pairs.append((k, v))
        clone.pairs = new_pairs

        if name_rewriter and clone.get("Nm"):
            clone.set("Nm", name_rewriter(clone.get("Nm") or ""))
        if old_h == root_handle and root_address is not None:
            clone.set("Ad", root_address)

        new_blocks.append(clone)

    return dv_remap[root_handle], dv_remap, new_blocks


def clone_panel_records(
    doc: RawDocument,
    panel_dv_orig_handle: str,
    panel_dv_new_handle: str,
) -> tuple[dict[str, str], list[RawBlock]]:
    orig_dv = next(
        (b for b in doc.blocks if b.obj_type == "Dv" and b.get("H") == panel_dv_orig_handle),
        None,
    )
    if orig_dv is None:
        raise ValueError(f"no Dv with H={panel_dv_orig_handle}")

    new_handles: dict[str, str] = {}
    new_blocks: list[RawBlock] = []

    for handle_field, obj_tp in [
        ("DbH", "Db"),
        ("CsH", "Cs"),
        ("EtH", "Et"),
        ("VtpH", "VTP"),
    ]:
        old_h = orig_dv.get(handle_field)
        if not old_h:
            continue
        rec = next(
            (b for b in doc.blocks if b.obj_type == obj_tp and b.get("H") == old_h),
            None,
        )
        if rec is None:
            continue

        existing = sorted(
            int(b.get("H") or "0")
            for b in doc.blocks
            if b.obj_type == obj_tp and (b.get("H") or "").isdigit()
        )
        new_h = (max(existing) if existing else 0) + 1

        clone = RawBlock(list(rec.pairs))
        clone.set("H", str(new_h))
        clone.set("DvH", panel_dv_new_handle)
        new_blocks.append(clone)
        new_handles[handle_field] = str(new_h)

    return new_handles, new_blocks


def add_sm_child(parent: RawBlock, child_handle: int) -> None:
    if parent.obj_type != "Sm":
        raise ValueError("add_sm_child requires an Sm block")
    indices = []
    for k, _ in parent.pairs:
        m = C_RE.fullmatch(k)
        if m:
            indices.append(int(m.group(1)))
    next_idx = max(indices, default=0) + 1
    parent.set(f"C{next_idx}", str(child_handle))
    new_mC = next_idx
    parent.set("mC", str(new_mC))


# The IDE crashes on blocks out of segment order; call canonicalize_block_order() after appending.
CANONICAL_OBJ_TP_ORDER = list(SEGMENT_ORDER)


def canonicalize_block_order(doc: RawDocument) -> None:
    """Preserve relative order within record types and among unknown types."""
    order_index: dict[str, int] = {tp: i for i, tp in enumerate(CANONICAL_OBJ_TP_ORDER)}
    fallback = len(CANONICAL_OBJ_TP_ORDER)

    doc.blocks.sort(key=lambda b: order_index.get(b.obj_type, fallback))


def set_filename_group(doc: RawDocument, *, filename: str, mc_name: str | None = None) -> None:
    """Keep the filename fields that SIMPL Windows writes together in sync."""
    if mc_name is None:
        mc_name = filename.rsplit(".", 1)[0]
    for b in doc.blocks:
        if b.obj_type == "Hd":
            b.set("PrNm", filename)
            if b.get("McNm") is not None:
                b.set("McNm", mc_name)
        elif b.obj_type == "Symbol":
            if b.get("Name") is not None:
                b.set("Name", mc_name)
            if b.get("SmplCName") is not None:
                b.set("SmplCName", filename)
            if b.get("FileName") is not None:
                b.set("FileName", filename)
