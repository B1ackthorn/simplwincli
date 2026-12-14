from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

if __package__:
    from .lint_findings import Finding
    from .semantic_ir import DeviceIR, SemanticProgramIR, SymbolIR
    from .stock_class import label_contradiction
else:  # Preserve direct `python lint_semantic.py` use.
    sys.path.insert(0, str(Path(__file__).parent))
    from lint_findings import Finding
    from semantic_ir import DeviceIR, SemanticProgramIR, SymbolIR
    from stock_class import label_contradiction


FOLDER_SMC = {155, 156, 157}

# Dv handles can be ranges ("7.258") or comma lists of them; the delimiter is '.', not '-'.
DV_RANGE_PART = re.compile(r"^(\d+)(?:\.(\d+))?$")
DV_ROOT_HANDLE = "1"   # implicit program/workspace root; no Dv block exists for it

_ENTITY_KIND = {"Sm": "symbol", "Sg": "signal", "Dv": "device"}
_NO_HANDLE_MESSAGE = {
    "Sm": "Sm block has no integer H= field",
    "Sg": "Sg block has no integer H= field",
    "Dv": "Dv block has no H= field",
}


def expand_dv_handle(h: str) -> set[int]:
    out: set[int] = set()
    if not h:
        return out
    for part in h.split(","):
        m = DV_RANGE_PART.match(part)
        if not m:
            continue
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if hi < lo:
            lo, hi = hi, lo
        out.update(range(lo, hi + 1))
    return out


def _typed_indices(ir: SemanticProgramIR, object_type: str) -> dict[str, list[int]]:
    """Keep every raw block index for a handle so duplicate records remain distinguishable."""
    entity_kind = _ENTITY_KIND[object_type]
    groups: dict[str, list[int]] = {}
    for record in ir.records:
        if (
            record.object_type == object_type
            and record.coverage == "typed-entity"
            and record.entity_kind == entity_kind
        ):
            groups.setdefault(record.entity_id, []).append(record.index)
    return groups


def _handle_integrity(ir: SemanticProgramIR) -> list[Finding]:
    """Unresolved coverage identifies a missing handle, while shared entity IDs expose duplicates."""
    findings: list[Finding] = []
    groups: dict[str, dict[str, list[int]]] = {"Sm": {}, "Sg": {}, "Dv": {}}
    for record in ir.records:
        if record.object_type not in groups:
            continue
        entity_kind = _ENTITY_KIND[record.object_type]
        if record.coverage == "typed-entity" and record.entity_kind == entity_kind:
            groups[record.object_type].setdefault(record.entity_id, []).append(record.index)
        else:
            findings.append(Finding(
                "ERROR", f"{record.object_type.lower()}.no_handle",
                _NO_HANDLE_MESSAGE[record.object_type],
                record.index, record.object_type))
    for object_type in ("Sm", "Sg", "Dv"):
        for handle_str, idxs in groups[object_type].items():
            if len(idxs) > 1:
                display = handle_str if object_type == "Dv" else str(int(handle_str))
                findings.append(Finding(
                    "ERROR", f"{object_type.lower()}.handle_dup",
                    f"{object_type} handle {display} appears in {len(idxs)} blocks: {idxs}",
                    idxs[0], object_type, display))
    return findings


def symbol_pin_findings(block_index: int, symbol: SymbolIR) -> list[Finding]:
    findings: list[Finding] = []
    for prefix, bindings in (("I", symbol.inputs), ("O", symbol.outputs)):
        for binding in bindings:
            if binding.resolution == "dangling":
                findings.append(Finding(
                    "ERROR", "sm.pin_unresolved",
                    f"Sm H={symbol.handle} pin {prefix}{binding.pin} = "
                    f"{binding.signal_handle} but no Sg with that handle",
                    block_index, "Sm", str(symbol.handle)))
    return findings


def symbol_class_name_findings(block_index: int, symbol: SymbolIR) -> list[Finding]:
    contradiction = label_contradiction(symbol.symbol_class, symbol.name)
    if contradiction is None:
        return []
    label, canonical = contradiction
    return [Finding(
        "WARN", "sm.class_name_contradiction",
        f"Sm H={symbol.handle} is labelled {label!r} but declares "
        f"SmC={symbol.symbol_class}, whose evidenced identity is "
        f"{canonical!r}; the class is what the compiler dispatches on, so this "
        f"symbol behaves as {canonical!r}",
        block_index, "Sm", str(symbol.handle))]


def symbol_parent_findings(
    block_index: int, symbol: SymbolIR, symbols_by_handle: dict[int, SymbolIR]
) -> list[Finding]:
    prh = symbol.parent_handle
    if prh is not None and prh not in symbols_by_handle:
        return [Finding(
            "ERROR", "sm.prh_unresolved",
            f"Sm H={symbol.handle} PrH={prh} but no parent Sm with that handle",
            block_index, "Sm", str(symbol.handle))]
    return []


def symbol_device_findings(
    block_index: int, symbol: SymbolIR, devices_by_handle: dict[str, DeviceIR]
) -> list[Finding]:
    dvh = symbol.device_handle
    if dvh is not None and str(dvh) not in devices_by_handle:
        return [Finding(
            "ERROR", "sm.dvh_unresolved",
            f"Sm H={symbol.handle} DvH={dvh} but no Dv with that handle",
            block_index, "Sm", str(symbol.handle))]
    return []


def symbol_tree_findings(ir: SemanticProgramIR) -> list[Finding]:
    findings: list[Finding] = []
    symbols_by_handle = {s.handle: s for s in ir.symbols}
    groups = _typed_indices(ir, "Sm")
    order = list(groups.keys())
    last_index = {handle_str: idxs[-1] for handle_str, idxs in groups.items()}

    for handle_str in order:
        symbol = symbols_by_handle[int(handle_str)]
        parent_h = symbol.parent_handle
        if parent_h is None:
            continue
        parent = symbols_by_handle.get(parent_h)
        declared = parent.declared_children if parent is not None else ()
        if symbol.handle not in declared:
            findings.append(Finding(
                "ERROR", "sm.tree_inconsistent",
                f"Sm H={symbol.handle} claims PrH={parent_h}, but parent does "
                f"not list {symbol.handle} in C1..CN",
                last_index[handle_str], "Sm", str(symbol.handle)))

    for handle_str in order:
        parent = symbols_by_handle[int(handle_str)]
        for kid in parent.declared_children:
            child = symbols_by_handle.get(kid)
            if child is None:
                findings.append(Finding(
                    "ERROR", "sm.tree_dangling_child",
                    f"Sm H={parent.handle} lists child {kid} but no Sm with "
                    f"that handle exists",
                    last_index[handle_str], "Sm", str(parent.handle)))
            elif child.parent_handle != parent.handle:
                findings.append(Finding(
                    "ERROR", "sm.tree_orphan_claim",
                    f"Sm H={parent.handle} lists child {kid}, but "
                    f"{kid}.PrH = {child.parent_handle}",
                    last_index[handle_str], "Sm", str(parent.handle)))
    return findings


def ced_findings(ir: SemanticProgramIR, symbols_by_handle: dict[int, SymbolIR]) -> list[Finding]:
    findings: list[Finding] = []
    controls_by_handle = {c.handle: c for c in ir.controls}
    for record in ir.records:
        if record.object_type != "CED":
            continue
        if record.coverage == "typed-entity" and record.entity_kind == "control":
            control = controls_by_handle[int(record.entity_id)]
            if control.symbol_handle not in symbols_by_handle:
                findings.append(Finding(
                    "ERROR", "ced.smh_unresolved",
                    f"CED H={control.handle} SmH={control.symbol_handle} but "
                    f"no Sm with that handle",
                    record.index, "CED", str(control.handle)))
        else:
            # A CED record without integer H and SmH has no entity_id in the IR, so its displayed handle is None.
            findings.append(Finding(
                "ERROR", "ced.no_smh",
                f"CED H={record.entity_id} has no SmH field",
                record.index, "CED", record.entity_id))
    return findings


def device_parent_findings(
    block_index: int, device: DeviceIR, devices_by_handle: dict[str, DeviceIR]
) -> list[Finding]:
    prh = device.parent_handle
    if prh and prh != DV_ROOT_HANDLE and prh not in devices_by_handle:
        return [Finding(
            "ERROR", "dv.prh_unresolved",
            f"Dv H={device.handle} PrH={prh} but no Dv with that handle "
            f"(and not the root)",
            block_index, "Dv", device.handle)]
    return []


def device_tree_findings(ir: SemanticProgramIR) -> list[Finding]:
    findings: list[Finding] = []
    devices_by_handle = {d.handle: d for d in ir.devices}
    groups = _typed_indices(ir, "Dv")
    order = list(groups.keys())
    last_index = {handle_str: idxs[-1] for handle_str, idxs in groups.items()}
    ranges = {handle: expand_dv_handle(handle) for handle in devices_by_handle}

    for child_h in order:
        device = devices_by_handle[child_h]
        parent_h = device.parent_handle
        if not parent_h or parent_h == DV_ROOT_HANDLE:
            continue
        parent_kids = (
            set(devices_by_handle[parent_h].declared_children)
            if parent_h in devices_by_handle else set()
        )
        child_range = ranges.get(child_h, set())
        if not (child_range & parent_kids):
            findings.append(Finding(
                "ERROR", "dv.tree_inconsistent",
                f"Dv H={child_h} claims PrH={parent_h}, but parent's C# list "
                f"contains none of the handles {sorted(child_range)[:5]}"
                f"{'...' if len(child_range) > 5 else ''}",
                last_index[child_h], "Dv", child_h))

    for parent_h in order:
        device = devices_by_handle[parent_h]
        for kid in device.declared_children:
            kid_block_h = None
            for h_str, h_set in ranges.items():
                if kid in h_set:
                    kid_block_h = h_str
                    break
            if kid_block_h is None:
                findings.append(Finding(
                    "ERROR", "dv.tree_dangling_child",
                    f"Dv H={parent_h} lists C={kid} but no Dv block covers "
                    f"that handle",
                    last_index[parent_h], "Dv", parent_h))
                continue
            kid_prh = devices_by_handle[kid_block_h].parent_handle
            if kid_prh != parent_h:
                ok = False
                if kid_prh:
                    for part in parent_h.split(","):
                        m = DV_RANGE_PART.match(part)
                        if m and kid_prh.isdigit():
                            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
                            if lo <= int(kid_prh) <= hi:
                                ok = True
                                break
                if not ok:
                    findings.append(Finding(
                        "ERROR", "dv.tree_orphan_claim",
                        f"Dv H={parent_h} lists child {kid} (in block "
                        f"{kid_block_h}), but {kid_block_h}.PrH={kid_prh} "
                        f"(mismatch)",
                        last_index[parent_h], "Dv", parent_h))
    return findings


def orphan_signal_findings(ir: SemanticProgramIR) -> list[Finding]:
    orphan_count = sum(1 for s in ir.signals if not s.drivers and not s.consumers)
    if not orphan_count:
        return []
    return [Finding(
        "WARN", "sg.orphan",
        f"{orphan_count} Sg signals are not referenced by any Sm pin "
        f"(out of {len(ir.signals)} total). May be intentional (group "
        f"markers, future-use, or comment-only).",
        None, "Sg", None)]


def no_io_findings(ir: SemanticProgramIR) -> list[Finding]:
    count = 0
    for symbol in ir.symbols:
        if symbol.symbol_class in FOLDER_SMC:
            continue
        has_io = bool(symbol.inputs) or bool(symbol.outputs)
        has_children = bool(symbol.declared_children)
        if not has_io and not has_children:
            count += 1
    if not count:
        return []
    return [Finding(
        "WARN", "sm.no_io",
        f"{count} Sm symbols have no I*/O* pins and no children "
        f"(may be parameter-only modules or annotation symbols).",
        None, "Sm", None)]


def block_type_stats(ir: SemanticProgramIR) -> Finding:
    type_counts: Counter = Counter(record.object_type for record in ir.records)
    return Finding(
        "INFO", "stats.block_types",
        "Block-type distribution: " +
        ", ".join(f"{k}={v}" for k, v in type_counts.most_common()),
        None, None, None)


def lint_semantic(ir: SemanticProgramIR) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_handle_integrity(ir))

    symbols_by_handle = {s.handle: s for s in ir.symbols}
    devices_by_handle = {d.handle: d for d in ir.devices}

    for handle_str, idxs in _typed_indices(ir, "Sm").items():
        symbol = symbols_by_handle[int(handle_str)]
        block_index = idxs[-1]
        findings.extend(symbol_pin_findings(block_index, symbol))
        findings.extend(symbol_class_name_findings(block_index, symbol))
        findings.extend(symbol_parent_findings(block_index, symbol, symbols_by_handle))
        findings.extend(symbol_device_findings(block_index, symbol, devices_by_handle))

    findings.extend(symbol_tree_findings(ir))
    findings.extend(ced_findings(ir, symbols_by_handle))

    for handle_str, idxs in _typed_indices(ir, "Dv").items():
        device = devices_by_handle[handle_str]
        block_index = idxs[-1]
        findings.extend(device_parent_findings(block_index, device, devices_by_handle))

    findings.extend(device_tree_findings(ir))
    findings.extend(orphan_signal_findings(ir))
    findings.extend(no_io_findings(ir))
    findings.append(block_type_stats(ir))
    return findings
