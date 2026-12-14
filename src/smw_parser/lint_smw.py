from __future__ import annotations
import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

if not __package__:  # Preserve direct `python lint_smw.py` use.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "smw_parser"

from . import lint_semantic as ls
from .bounded_io import read_bounded
from .dead_logic_lint import dead_logic_findings
from .integrity import lint_integrity
from .lint_findings import Finding
from .organization_lint import lint_organization
from .parse_smw import PIN_RE, Program, RawDocument
from .pin_safety import DENSE_INPUT_SYMBOLS, input_pin_hole
from .semantic_ir import SemanticProgramIR
from .stock_class import label_contradiction

_MAX_SYMBOL_LIBRARY_LOCK_BYTES = 1024 * 1024


__all__ = [
    "Finding", "lint", "main",
    "RAW_FORMAT_SUPPLEMENT_SCHEMA", "RAW_FORMAT_RULES",
    "LOSSLESS_FIDELITY_FALLBACK_SCHEMA", "LOSSLESS_FIDELITY_FALLBACK_RULES",
]

RAW_FORMAT_SUPPLEMENT_SCHEMA = "simplwin.lint-raw-format-supplement/v1"

# Raw counters such as Sm.mC and the auxiliary Db/Cs/Et/VTP links have no representation in the semantic IR.
RAW_FORMAT_RULES = frozenset({
    "sm.mC_mismatch", "sm.mI_too_low", "sm.tO_too_low", "sm.input_pin_hole",
    "dv.mC_mismatch",
    "sm.dbh_unresolved", "sm.csh_unresolved", "sm.eth_unresolved", "sm.vtph_unresolved",
    "dv.dbh_unresolved", "dv.csh_unresolved", "dv.eth_unresolved", "dv.vtph_unresolved",
    "db.dvh_unresolved", "cs.dvh_unresolved", "et.dvh_unresolved", "vtp.dvh_unresolved",
    "vtp.graphics_file_required",
})

LOSSLESS_FIDELITY_FALLBACK_SCHEMA = "simplwin.lint-lossless-fidelity-fallback/v1"

# Program dictionaries retain the last block for a handle, while IR child lookup retains the first.
LOSSLESS_FIDELITY_FALLBACK_RULES = frozenset({
    "sm.pin_unresolved", "sm.prh_unresolved", "sm.dvh_unresolved",
    "sm.tree_inconsistent", "sm.tree_dangling_child", "sm.tree_orphan_claim",
    "dv.prh_unresolved",
    "dv.tree_inconsistent", "dv.tree_dangling_child", "dv.tree_orphan_claim",
    "ced.no_smh", "ced.smh_unresolved",
    "sm.class_name_contradiction",
    "sm.no_io", "sg.orphan",
})


def _symbol_raw_bounds_findings(block_index: int, block) -> list[Finding]:
    findings: list[Finding] = []
    h = block.get_int("H")
    max_in = 0
    max_out = 0
    c_entries: list[int] = []
    m_c = block.get_int("mC")
    m_i = block.get_int("mI")
    t_o = block.get_int("tO")

    for k, v in block.pairs:
        mp = PIN_RE.fullmatch(k)
        if mp:
            pin = int(mp.group(2))
            if mp.group(1) == "I":
                max_in = max(max_in, pin)
            else:
                max_out = max(max_out, pin)
        elif re.fullmatch(r"C\d+", k):
            try:
                c_entries.append(int(v))
            except ValueError:
                pass

    if m_c is not None and m_c != len(c_entries):
        findings.append(Finding(
            "ERROR", "sm.mC_mismatch",
            f"Sm H={h} declares mC={m_c} but has {len(c_entries)} C# entries",
            block_index, "Sm", str(h)))
    if m_i is not None and max_in > m_i:
        findings.append(Finding(
            "ERROR", "sm.mI_too_low",
            f"Sm H={h} mI={m_i} but uses pin I{max_in}",
            block_index, "Sm", str(h)))
    # Multi-band symbols routinely wire outputs above mO. Only tO bounds the full output index.
    if t_o is not None and max_out > t_o:
        findings.append(Finding(
            "ERROR", "sm.tO_too_low",
            f"Sm H={h} tO={t_o} but uses pin O{max_out}",
            block_index, "Sm", str(h)))
    # Missing interior inputs are legal on modules and devices with sparse lists.
    missing = input_pin_hole(block.pairs)
    if missing is not None:
        findings.append(Finding(
            "ERROR", "sm.input_pin_hole",
            f"Sm H={h} input pin I{missing} is empty in a required dense "
            f"{DENSE_INPUT_SYMBOLS[block.get('SmC')]} list (n1I=mI={m_i}); compact the list and counters",
            block_index, "Sm", str(h)))
    return findings


def _device_raw_bounds_findings(block_index: int, block) -> list[Finding]:
    h = block.get("H")
    m_c = block.get_int("mC")
    c_count = sum(1 for k, _ in block.pairs if re.fullmatch(r"C\d+", k))
    if m_c is not None and m_c != c_count:
        return [Finding(
            "ERROR", "dv.mC_mismatch",
            f"Dv H={h} declares mC={m_c} but has {c_count} C# entries",
            block_index, "Dv", h)]
    return []


def _cross_reference_findings(doc: RawDocument) -> list[Finding]:
    findings: list[Finding] = []

    db_handles = {b.get("H") for b in doc.blocks if b.obj_type == "Db"}
    cs_handles = {b.get("H") for b in doc.blocks if b.obj_type == "Cs"}
    et_handles = {b.get("H") for b in doc.blocks if b.obj_type == "Et"}
    vtp_handles = {b.get("H") for b in doc.blocks if b.obj_type == "VTP"}
    ref_check = [
        ("DbH", db_handles, "Db"),
        ("CsH", cs_handles, "Cs"),
        ("EtH", et_handles, "Et"),
        ("VtpH", vtp_handles, "VTP"),
    ]
    for i, b in enumerate(doc.blocks):
        if b.obj_type not in ("Sm", "Dv"):
            continue
        for field, target_set, target_name in ref_check:
            v = b.get(field)
            if v is None:
                continue
            if v not in target_set:
                findings.append(Finding(
                    "ERROR", f"{b.obj_type.lower()}.{field.lower()}_unresolved",
                    f"{b.obj_type} H={b.get('H')} {field}={v} but no {target_name} block "
                    f"has that handle",
                    i, b.obj_type, b.get("H")))

    dv_handles = {b.get("H") for b in doc.blocks if b.obj_type == "Dv" and b.get("H")}
    dv_handle_ranges = {h: ls.expand_dv_handle(h) for h in dv_handles}
    for i, b in enumerate(doc.blocks):
        if b.obj_type not in ("Db", "Cs", "Et", "VTP"):
            continue
        dvh = b.get("DvH")
        if dvh is None:
            continue
        try:
            dvh_int = int(dvh)
        except ValueError:
            continue
        ok = any(dvh_int in h_set for h_set in dv_handle_ranges.values())
        if not ok:
            findings.append(Finding(
                "ERROR", f"{b.obj_type.lower()}.dvh_unresolved",
                f"{b.obj_type} H={b.get('H')} DvH={dvh} but no Dv covers that handle",
                i, b.obj_type, b.get("H")))
    return findings


def _symbol_pin_findings_raw(
    block_index: int, block, signal_handles: set[int], sentinel_max: int
) -> list[Finding]:
    findings: list[Finding] = []
    h = block.get_int("H")
    for k, v in block.pairs:
        mp = PIN_RE.fullmatch(k)
        if not mp:
            continue
        try:
            target = int(v)
        except ValueError:
            continue
        if target > sentinel_max and target not in signal_handles:
            findings.append(Finding(
                "ERROR", "sm.pin_unresolved",
                f"Sm H={h} pin {k} = {target} but no Sg with that handle",
                block_index, "Sm", str(h)))
    return findings


def _symbol_class_name_findings_raw(block_index: int, block) -> list[Finding]:
    """Duplicate symbol handles need a separate class/label finding for each raw occurrence."""

    contradiction = label_contradiction(block.get_int("SmC"), block.get("Nm"))
    if contradiction is None:
        return []
    label, canonical = contradiction
    return [Finding(
        "WARN", "sm.class_name_contradiction",
        f"Sm H={block.get_int('H')} is labelled {label!r} but declares "
        f"SmC={block.get_int('SmC')}, whose evidenced identity is "
        f"{canonical!r}; the class is what the compiler dispatches on, so this "
        f"symbol behaves as {canonical!r}",
        block_index, "Sm", str(block.get_int("H")))]


def _symbol_parent_findings_raw(
    block_index: int, block, sm_handles: set[int]
) -> list[Finding]:
    h = block.get_int("H")
    prh = block.get_int("PrH")
    if prh is not None and prh not in sm_handles:
        return [Finding(
            "ERROR", "sm.prh_unresolved",
            f"Sm H={h} PrH={prh} but no parent Sm with that handle",
            block_index, "Sm", str(h))]
    return []


def _symbol_device_findings_raw(
    block_index: int, block, dv_handles: set[str]
) -> list[Finding]:
    """Compare the original DvH spelling so normalization cannot hide an invalid reference."""
    h = block.get_int("H")
    dvh = block.get("DvH")
    if dvh and dvh not in dv_handles:
        return [Finding(
            "ERROR", "sm.dvh_unresolved",
            f"Sm H={h} DvH={dvh} but no Dv with that handle",
            block_index, "Sm", str(h))]
    return []


def _sm_tree_findings_raw(doc: RawDocument) -> list[Finding]:
    """Hierarchy uses the last block for a handle, as Program does."""
    findings: list[Finding] = []
    sm_parents: dict[int, int | None] = {}
    sm_declared_children: dict[int, list[int]] = {}
    sm_last_index: dict[int, int] = {}
    order: list[int] = []

    for i, b in enumerate(doc.blocks):
        if b.obj_type != "Sm":
            continue
        h = b.get_int("H")
        if h is None:
            continue
        if h not in sm_parents:
            order.append(h)
        sm_parents[h] = b.get_int("PrH")
        c_entries: list[int] = []
        for k, v in b.pairs:
            if re.fullmatch(r"C\d+", k):
                try:
                    c_entries.append(int(v))
                except ValueError:
                    pass
        sm_declared_children[h] = c_entries
        sm_last_index[h] = i

    for h in order:
        parent_h = sm_parents[h]
        if parent_h is None:
            continue
        decl_children = sm_declared_children.get(parent_h, [])
        if h not in decl_children:
            findings.append(Finding(
                "ERROR", "sm.tree_inconsistent",
                f"Sm H={h} claims PrH={parent_h}, but parent does not list {h} in C1..CN",
                sm_last_index.get(h), "Sm", str(h)))

    for parent_h in order:
        for kid in sm_declared_children.get(parent_h, []):
            if kid not in sm_parents:
                findings.append(Finding(
                    "ERROR", "sm.tree_dangling_child",
                    f"Sm H={parent_h} lists child {kid} but no Sm with that handle exists",
                    sm_last_index.get(parent_h), "Sm", str(parent_h)))
            elif sm_parents[kid] != parent_h:
                findings.append(Finding(
                    "ERROR", "sm.tree_orphan_claim",
                    f"Sm H={parent_h} lists child {kid}, but {kid}.PrH = {sm_parents[kid]}",
                    sm_last_index.get(parent_h), "Sm", str(parent_h)))
    return findings


def _dv_parent_findings_raw(
    block_index: int, block, dv_handles: set[str]
) -> list[Finding]:
    h = block.get("H")
    prh = block.get("PrH")
    if prh and prh != ls.DV_ROOT_HANDLE and prh not in dv_handles:
        return [Finding(
            "ERROR", "dv.prh_unresolved",
            f"Dv H={h} PrH={prh} but no Dv with that handle (and not the root)",
            block_index, "Dv", h)]
    return []


def _dv_tree_findings_raw(doc: RawDocument) -> list[Finding]:
    """Match the symbol-tree rule's last-block-wins handling of duplicate handles."""
    findings: list[Finding] = []
    dv_parents: dict[str, str | None] = {}
    dv_declared_children: dict[str, set[int]] = {}
    dv_last_index: dict[str, int] = {}
    order: list[str] = []

    for i, b in enumerate(doc.blocks):
        if b.obj_type != "Dv":
            continue
        h = b.get("H")
        if not h:
            continue
        if h not in dv_parents:
            order.append(h)
        prh = b.get("PrH")
        dv_parents[h] = prh if prh else None
        kids: set[int] = set()
        for k, v in b.pairs:
            if re.fullmatch(r"C\d+", k):
                try:
                    kids.add(int(v))
                except ValueError:
                    pass
        dv_declared_children[h] = kids
        dv_last_index[h] = i

    dv_handle_ranges = {h: ls.expand_dv_handle(h) for h in dv_parents}

    for child_h in order:
        parent_h = dv_parents[child_h]
        if parent_h is None or parent_h == ls.DV_ROOT_HANDLE:
            continue
        parent_kids = dv_declared_children.get(parent_h, set())
        child_range = dv_handle_ranges.get(child_h, set())
        if not (child_range & parent_kids):
            findings.append(Finding(
                "ERROR", "dv.tree_inconsistent",
                f"Dv H={child_h} claims PrH={parent_h}, but parent's C# list "
                f"contains none of the handles {sorted(child_range)[:5]}"
                f"{'...' if len(child_range) > 5 else ''}",
                dv_last_index.get(child_h), "Dv", child_h))

    for parent_h in order:
        for kid in dv_declared_children.get(parent_h, set()):
            kid_block_h = None
            for h_str, h_set in dv_handle_ranges.items():
                if kid in h_set:
                    kid_block_h = h_str
                    break
            if kid_block_h is None:
                findings.append(Finding(
                    "ERROR", "dv.tree_dangling_child",
                    f"Dv H={parent_h} lists C={kid} but no Dv block covers that handle",
                    dv_last_index.get(parent_h), "Dv", parent_h))
                continue
            kid_prh = dv_parents.get(kid_block_h)
            if kid_prh != parent_h:
                ok = False
                if kid_prh:
                    for part in parent_h.split(","):
                        m = ls.DV_RANGE_PART.match(part)
                        if m and kid_prh.isdigit():
                            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
                            if lo <= int(kid_prh) <= hi:
                                ok = True
                                break
                if not ok:
                    findings.append(Finding(
                        "ERROR", "dv.tree_orphan_claim",
                        f"Dv H={parent_h} lists child {kid} (in block {kid_block_h}), "
                        f"but {kid_block_h}.PrH={kid_prh} (mismatch)",
                        dv_last_index.get(parent_h), "Dv", parent_h))
    return findings


def _ced_findings_raw(doc: RawDocument, sm_handles: set[int]) -> list[Finding]:
    """A repeated CED handle still contributes a separate SmH reference."""
    findings: list[Finding] = []
    for i, b in enumerate(doc.blocks):
        if b.obj_type != "CED":
            continue
        sm = b.get_int("SmH")
        h = b.get_int("H")
        if sm is None:
            findings.append(Finding(
                "ERROR", "ced.no_smh",
                f"CED H={h} has no SmH field",
                i, "CED", str(h) if h else None))
            continue
        if sm not in sm_handles:
            findings.append(Finding(
                "ERROR", "ced.smh_unresolved",
                f"CED H={h} SmH={sm} but no Sm with that handle",
                i, "CED", str(h) if h else None))
    return findings


def _panel_graphics_findings_raw(doc: RawDocument) -> list[Finding]:
    findings: list[Finding] = []
    for i, block in enumerate(doc.blocks):
        if block.obj_type != "VTP" or block.get("GuiExtType") != "1":
            continue
        files = [value for key, value in block.pairs if key == "SGDFile"]
        if len(files) == 1 and files[0].strip():
            continue
        handle = block.get("H")
        findings.append(Finding(
            "ERROR", "vtp.graphics_file_required",
            f"Smart Graphics VTP H={handle} for Dv H={block.get('DvH')} requires "
            "one nonempty SGDFile; map it to the target project's .sgd file "
            "before compiling (VTPFile alone does not supply the graphics definition)",
            i, "VTP", handle,
        ))
    return findings


def _no_io_findings_raw(doc: RawDocument) -> list[Finding]:
    """The declared mC count controls leaf status even when the child list disagrees."""
    no_io_count = 0
    for b in doc.blocks:
        if b.obj_type != "Sm":
            continue
        smc = b.get_int("SmC")
        if smc in ls.FOLDER_SMC:
            continue
        has_io = any(PIN_RE.fullmatch(k) for k, _ in b.pairs)
        has_children = b.get_int("mC") not in (None, 0)
        if not has_io and not has_children:
            no_io_count += 1
    if not no_io_count:
        return []
    return [Finding(
        "WARN", "sm.no_io",
        f"{no_io_count} Sm symbols have no I*/O* pins and no children "
        f"(may be parameter-only modules or annotation symbols).",
        None, "Sm", None)]


def _orphan_signal_findings_raw(doc: RawDocument, signal_handles: set[int]) -> list[Finding]:
    """A duplicate pin occurrence still counts as a reference to its signal."""
    sg_referenced: set[int] = set()
    for b in doc.blocks:
        if b.obj_type != "Sm":
            continue
        for k, v in b.pairs:
            if PIN_RE.fullmatch(k):
                try:
                    sg_referenced.add(int(v))
                except ValueError:
                    pass

    orphan_count = sum(1 for h in signal_handles if h not in sg_referenced)
    if not orphan_count:
        return []
    return [Finding(
        "WARN", "sg.orphan",
        f"{orphan_count} Sg signals are not referenced by any Sm pin "
        f"(out of {len(signal_handles)} total). May be intentional (group "
        f"markers, future-use, or comment-only).",
        None, "Sg", None)]


def lint(
    doc: RawDocument,
    ir: SemanticProgramIR | None = None,
    program: Program | None = None,
    *,
    rule_set: str = "structural",
) -> list[Finding]:
    """Merge raw and semantic rules in stable diagnostic order, reusing an existing program or IR when supplied."""
    if rule_set == "integrity":
        return lint_integrity(doc)
    if rule_set == "organization":
        return lint_organization(doc)
    if rule_set != "structural":
        raise ValueError("rule_set must be structural, integrity or organization")
    if program is None:
        program = Program.from_raw(doc)
    if ir is None:
        ir = SemanticProgramIR.from_program(program)

    symbols_by_handle = {s.handle: s for s in ir.symbols}
    devices_by_handle = {d.handle: d for d in ir.devices}
    sm_handle_set = set(symbols_by_handle)
    dv_handle_set = set(devices_by_handle)
    signal_handle_set = {s.handle for s in ir.signals}
    sentinel_max = (min(signal_handle_set) if signal_handle_set else 1) - 1

    findings: list[Finding] = []

    # Record coverage retains every occurrence of a duplicated handle.
    findings.extend(ls._handle_integrity(ir))

    for i, b in enumerate(doc.blocks):
        if b.obj_type != "Sm":
            continue
        h = b.get_int("H")
        if h is None:
            continue
        findings.extend(_symbol_pin_findings_raw(i, b, signal_handle_set, sentinel_max))
        findings.extend(_symbol_class_name_findings_raw(i, b))
        findings.extend(_symbol_raw_bounds_findings(i, b))
        findings.extend(_symbol_parent_findings_raw(i, b, sm_handle_set))
        findings.extend(_symbol_device_findings_raw(i, b, dv_handle_set))

    findings.extend(_sm_tree_findings_raw(doc))

    findings.extend(_ced_findings_raw(doc, sm_handle_set))
    findings.extend(_panel_graphics_findings_raw(doc))

    for i, b in enumerate(doc.blocks):
        if b.obj_type != "Dv":
            continue
        h = b.get("H")
        if not h:
            continue
        findings.extend(_dv_parent_findings_raw(i, b, dv_handle_set))
        findings.extend(_device_raw_bounds_findings(i, b))

    findings.extend(_dv_tree_findings_raw(doc))

    findings.extend(_cross_reference_findings(doc))

    findings.extend(_orphan_signal_findings_raw(doc, signal_handle_set))

    findings.extend(_no_io_findings_raw(doc))

    findings.append(ls.block_type_stats(ir))

    return findings


def _splus_interface_findings(
    doc: RawDocument,
    path: str,
    managed_lock: str,
    search_roots: list[str],
    interface_authority: str,
) -> list[Finding]:
    from .splus_interface_lint import splus_interface_findings

    entrypoint_sha256 = sha256(Path(path).read_bytes()).hexdigest()
    return splus_interface_findings(
        doc,
        managed_lock_path=managed_lock,
        interface_search_roots=search_roots,
        entrypoint_sha256=entrypoint_sha256,
        interface_authority=interface_authority,
    )


def _symbol_library_findings(
    doc: RawDocument, lock_path: str, search_roots: list[str]
) -> list[Finding]:
    """Import library-backed pin checks lazily so ordinary lint can run without the compiler."""

    from simpl_compiler.device_symbol_lock import (
        DeviceSymbolLibrarySelector,
        resolve_device_symbol_library,
    )

    from .pin_wiring_lint import pin_declared_unwired_findings

    selector = DeviceSymbolLibrarySelector.from_dict(
        json.loads(read_bounded(lock_path, maximum=_MAX_SYMBOL_LIBRARY_LOCK_BYTES))
    )
    library = resolve_device_symbol_library(selector, search_roots=search_roots)
    return pin_declared_unwired_findings(doc, library)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lint a SIMPL Windows .smw/.umc")
    ap.add_argument("path")
    ap.add_argument("--rule-set", choices=("structural", "integrity", "organization"), default="structural")
    ap.add_argument("--json", action="store_true",
                    help="emit findings as JSON instead of human text")
    ap.add_argument(
        "--symbol-library-lock", metavar="PATH",
        help="a simpl-compiler.device-symbol-lock/v1 selector -- the same "
             "{enumerated, compact, release} object an edit-plan/v8 or v9 "
             "pins. Supplying it, with at least one --symbol-library-search-"
             "root, additionally reports sm.pin_declared_unwired against that "
             "content-locked symbol library.")
    ap.add_argument(
        "--symbol-library-search-root", metavar="DIR", action="append",
        default=[],
        help="a directory to resolve the pinned symbol library under; repeat "
             "for more than one.")
    ap.add_argument(
        "--managed-lock", metavar="PATH",
        help="a simpl-compiler.splus-managed-lock/v1 document. The three "
             "interface-independent sm.splus_extent_* ERRORs run on every "
             "SmC=103 instance regardless of this flag. Supplying it, with "
             "at least one --interface-search-root, additionally compares "
             "each instance's declared pin-list extents to its locked "
             ".usp/.ush interface (sm.splus_list_extent_out_of_range) and, "
             "for every wired pin whose slot-to-cue mapping and declared "
             "type are uniquely established, its wired signal type "
             "(sm.splus_pin_type_mismatch).")
    ap.add_argument(
        "--interface-search-root", metavar="DIR", action="append",
        default=[],
        help="a directory to resolve the locked .usp/.ush pair under; repeat "
             "for more than one.")
    ap.add_argument(
        "--interface-authority",
        choices=("pairing-only", "operator-attested-authored"),
        default=None,
        help="declares whether the locked .usp/.ush pair is the revision "
             "that authored this program's SIMPL+ extents "
             "('operator-attested-authored') or merely paired by name "
             "('pairing-only', the default). Only 'operator-attested-"
             "authored' promotes sm.splus_list_extent_out_of_range and "
             "sm.splus_pin_type_mismatch from WARN to ERROR; the three "
             "other sm.splus_extent_* rules are unconditional ERROR either "
             "way. Valid only alongside "
             "--managed-lock.")
    args = ap.parse_args(argv)

    if bool(args.symbol_library_lock) != bool(args.symbol_library_search_root):
        ap.error(
            "--symbol-library-lock and --symbol-library-search-root must be "
            "supplied together"
        )
    if bool(args.managed_lock) != bool(args.interface_search_root):
        ap.error(
            "--managed-lock and --interface-search-root must be supplied "
            "together"
        )
    if args.interface_authority is not None and not args.managed_lock:
        ap.error("--interface-authority requires --managed-lock")

    doc = RawDocument.parse(args.path)
    findings = lint(doc, rule_set=args.rule_set)
    if args.rule_set == "structural":
        findings += dead_logic_findings(doc)
    if args.rule_set == "structural" and args.symbol_library_lock:
        findings = findings + _symbol_library_findings(
            doc, args.symbol_library_lock, args.symbol_library_search_root
        )
    if args.rule_set == "structural" and args.managed_lock:
        findings = findings + _splus_interface_findings(
            doc, args.path, args.managed_lock, args.interface_search_root,
            args.interface_authority or "pairing-only",
        )
    elif args.rule_set == "structural":
        from .splus_interface_lint import splus_extent_findings
        findings = findings + splus_extent_findings(doc)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        sev_counts: Counter = Counter(f.severity for f in findings)
        for f in findings:
            loc = ""
            if f.block_index is not None:
                loc = f" [block #{f.block_index}]"
            severity = f"IDE {f.ide_severity}" if args.rule_set == "integrity" else f.severity
            print(f"  {severity:<5}  {f.rule:<25}  {f.message}{loc}")
        print()
        print(f"Summary: {sev_counts.get('ERROR', 0)} errors, "
              f"{sev_counts.get('WARN', 0)} warnings, "
              f"{sev_counts.get('INFO', 0)} info  "
              f"({len(doc.blocks)} blocks total)")

    return 1 if any(f.severity == "ERROR" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
