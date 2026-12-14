from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from smw_parser.lint_semantic import lint_semantic
from smw_parser.lint_smw import RAW_FORMAT_RULES, lint
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.semantic_ir import SemanticProgramIR


def _write(tmp_path: Path, name: str, blocks: list[dict[str, str]]) -> Path:
    parts = []
    for block in blocks:
        parts.append("[\r\n")
        for key, value in block.items():
            parts.append(f"{key}={value}\r\n")
        parts.append("]\r\n")
    path = tmp_path / name
    path.write_bytes("".join(parts).encode("latin-1"))
    return path


def _write_pairs(
    tmp_path: Path, name: str, blocks: list[list[tuple[str, str]]]
) -> Path:
    parts = []
    for block in blocks:
        parts.append("[\r\n")
        for key, value in block:
            parts.append(f"{key}={value}\r\n")
        parts.append("]\r\n")
    path = tmp_path / name
    path.write_bytes("".join(parts).encode("latin-1"))
    return path


def _findings(doc: RawDocument) -> list[dict]:
    return [asdict(item) for item in lint(doc)]


def test_lint_semantic_has_no_raw_document_dependency() -> None:
    import smw_parser.lint_semantic as ls

    assert "RawDocument" not in ls.__dict__
    assert "RawBlock" not in ls.__dict__


def test_raw_format_supplement_owns_declared_count_and_cross_record_rules(
    tmp_path: Path,
) -> None:
    path = _write(
        tmp_path,
        "raw_supplement.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "SigA"},
            {"ObjTp": "Sm", "H": "1", "SmC": "1", "mC": "2", "C1": "2"},
            {
                "ObjTp": "Sm",
                "H": "2",
                "SmC": "1",
                "PrH": "1",
                "mI": "0",
                "I1": "10",
                "tO": "0",
                "O1": "10",
                "DbH": "999",
            },
            {"ObjTp": "Dv", "H": "5", "mC": "1"},
            {"ObjTp": "Db", "H": "20", "DvH": "999"},
        ],
    )
    doc = RawDocument.parse(path)
    program = Program.from_raw(doc, str(path))
    ir = SemanticProgramIR.from_program(program)

    semantic_rules = {item.rule for item in lint_semantic(ir)}
    assert not semantic_rules & RAW_FORMAT_RULES

    merged_rules = {item.rule: item for item in lint(doc, ir=ir, program=program)}
    expected_raw = {
        "sm.mC_mismatch",
        "sm.mI_too_low",
        "sm.tO_too_low",
        "sm.dbh_unresolved",
        "dv.mC_mismatch",
        "db.dvh_unresolved",
    }
    assert expected_raw <= RAW_FORMAT_RULES
    assert expected_raw <= merged_rules.keys()

    assert merged_rules["sm.mC_mismatch"].message == (
        "Sm H=1 declares mC=2 but has 1 C# entries"
    )
    assert merged_rules["sm.mI_too_low"].message == "Sm H=2 mI=0 but uses pin I1"
    assert merged_rules["sm.tO_too_low"].message == "Sm H=2 tO=0 but uses pin O1"
    assert merged_rules["dv.mC_mismatch"].message == (
        "Dv H=5 declares mC=1 but has 0 C# entries"
    )
    assert merged_rules["db.dvh_unresolved"].message == (
        "Db H=20 DvH=999 but no Dv covers that handle"
    )


def test_lint_accepts_prebuilt_program_and_ir_without_changing_output(
    tmp_path: Path,
) -> None:
    path = _write(
        tmp_path,
        "prebuilt.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "SigA"},
            {"ObjTp": "Sm", "H": "1", "SmC": "1", "I1": "10"},
        ],
    )
    doc = RawDocument.parse(path)
    program = Program.from_raw(doc, str(path))
    ir = SemanticProgramIR.from_program(program)

    rebuilt = [asdict(item) for item in lint(doc)]
    prebuilt = [asdict(item) for item in lint(doc, ir=ir, program=program)]
    assert rebuilt == prebuilt


def test_ced_h_smh_presence_and_validity_combinations(tmp_path: Path) -> None:
    path = _write_pairs(
        tmp_path,
        "ced_variants.smw",
        [
            [("ObjTp", "Sg"), ("H", "10"), ("Nm", "SigA")],
            [("ObjTp", "Sm"), ("H", "1"), ("SmC", "1")],
            [("ObjTp", "CED"), ("H", "5")],
            [("ObjTp", "CED"), ("H", "6"), ("SmH", "abc")],
            [("ObjTp", "CED"), ("SmH", "1")],
            [("ObjTp", "CED"), ("H", "xyz"), ("SmH", "1")],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "ced.no_smh",
         "message": "CED H=5 has no SmH field",
         "block_index": 2, "obj_type": "CED", "handle": "5"},
        {"severity": "ERROR", "rule": "ced.no_smh",
         "message": "CED H=6 has no SmH field",
         "block_index": 3, "obj_type": "CED", "handle": "6"},
        {"severity": "WARN", "rule": "sg.orphan",
         "message": "1 Sg signals are not referenced by any Sm pin "
                     "(out of 1 total). May be intentional (group markers, "
                     "future-use, or comment-only).",
         "block_index": None, "obj_type": "Sg", "handle": None},
        {"severity": "WARN", "rule": "sm.no_io",
         "message": "1 Sm symbols have no I*/O* pins and no children "
                     "(may be parameter-only modules or annotation symbols).",
         "block_index": None, "obj_type": "Sm", "handle": None},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: CED=4, Sg=1, Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_duplicate_ced_handle_differing_smh(tmp_path: Path) -> None:
    path = _write_pairs(
        tmp_path,
        "dup_ced.smw",
        [
            [("ObjTp", "Sm"), ("H", "1"), ("SmC", "1")],
            [("ObjTp", "CED"), ("H", "50"), ("SmH", "1")],
            [("ObjTp", "CED"), ("H", "50"), ("SmH", "999")],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "ced.smh_unresolved",
         "message": "CED H=50 SmH=999 but no Sm with that handle",
         "block_index": 2, "obj_type": "CED", "handle": "50"},
        {"severity": "WARN", "rule": "sm.no_io",
         "message": "1 Sm symbols have no I*/O* pins and no children "
                     "(may be parameter-only modules or annotation symbols).",
         "block_index": None, "obj_type": "Sm", "handle": None},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: CED=2, Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_interleaved_and_duplicate_dangling_pins_preserve_raw_order(
    tmp_path: Path,
) -> None:
    path = _write_pairs(
        tmp_path,
        "dangling_order.smw",
        [
            [("ObjTp", "Sg"), ("H", "10"), ("Nm", "SigA")],
            [
                ("ObjTp", "Sm"), ("H", "8"), ("SmC", "1"),
                ("O5", "999"), ("I3", "10"), ("O2", "998"),
                ("I7", "997"), ("I3", "996"),
            ],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "sm.pin_unresolved",
         "message": "Sm H=8 pin O5 = 999 but no Sg with that handle",
         "block_index": 1, "obj_type": "Sm", "handle": "8"},
        {"severity": "ERROR", "rule": "sm.pin_unresolved",
         "message": "Sm H=8 pin O2 = 998 but no Sg with that handle",
         "block_index": 1, "obj_type": "Sm", "handle": "8"},
        {"severity": "ERROR", "rule": "sm.pin_unresolved",
         "message": "Sm H=8 pin I7 = 997 but no Sg with that handle",
         "block_index": 1, "obj_type": "Sm", "handle": "8"},
        {"severity": "ERROR", "rule": "sm.pin_unresolved",
         "message": "Sm H=8 pin I3 = 996 but no Sg with that handle",
         "block_index": 1, "obj_type": "Sm", "handle": "8"},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Sg=1, Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_duplicate_sm_handle_independently_differing_facts(
    tmp_path: Path,
) -> None:
    path = _write_pairs(
        tmp_path,
        "dup_sm_handle.smw",
        [
            [("ObjTp", "Sg"), ("H", "10"), ("Nm", "SigA")],
            [("ObjTp", "Dv"), ("H", "100"), ("Nm", "DevA")],
            [("ObjTp", "Sm"), ("H", "1"), ("SmC", "1")],
            [("ObjTp", "Sm"), ("H", "3"), ("SmC", "1"), ("PrH", "2")],
            [("ObjTp", "Sm"), ("H", "4"), ("SmC", "1"), ("PrH", "2")],
            [
                ("ObjTp", "Sm"), ("H", "2"), ("SmC", "5"), ("PrH", "1"),
                ("DvH", "100"), ("C1", "3"),
                ("O5", "10"), ("I3", "10"), ("O2", "10"), ("I7", "10"),
            ],
            [
                ("ObjTp", "Sm"), ("H", "2"), ("SmC", "6"), ("PrH", "999"),
                ("DvH", "200"), ("C1", "4"), ("I3", "555"), ("O9", "10"),
            ],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "sm.handle_dup",
         "message": "Sm handle 2 appears in 2 blocks: [5, 6]",
         "block_index": 5, "obj_type": "Sm", "handle": "2"},
        {"severity": "ERROR", "rule": "sm.pin_unresolved",
         "message": "Sm H=2 pin I3 = 555 but no Sg with that handle",
         "block_index": 6, "obj_type": "Sm", "handle": "2"},
        {"severity": "ERROR", "rule": "sm.prh_unresolved",
         "message": "Sm H=2 PrH=999 but no parent Sm with that handle",
         "block_index": 6, "obj_type": "Sm", "handle": "2"},
        {"severity": "ERROR", "rule": "sm.dvh_unresolved",
         "message": "Sm H=2 DvH=200 but no Dv with that handle",
         "block_index": 6, "obj_type": "Sm", "handle": "2"},
        {"severity": "ERROR", "rule": "sm.tree_inconsistent",
         "message": "Sm H=3 claims PrH=2, but parent does not list 3 in C1..CN",
         "block_index": 3, "obj_type": "Sm", "handle": "3"},
        {"severity": "ERROR", "rule": "sm.tree_inconsistent",
         "message": "Sm H=2 claims PrH=999, but parent does not list 2 in C1..CN",
         "block_index": 6, "obj_type": "Sm", "handle": "2"},
        {"severity": "WARN", "rule": "sm.no_io",
         "message": "3 Sm symbols have no I*/O* pins and no children "
                     "(may be parameter-only modules or annotation symbols).",
         "block_index": None, "obj_type": "Sm", "handle": None},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Sm=5, Sg=1, Dv=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_duplicate_sg_and_range_dv_handles_with_differing_hierarchy(
    tmp_path: Path,
) -> None:
    path = _write_pairs(
        tmp_path,
        "dup_sg_and_dv.smw",
        [
            [("ObjTp", "Sg"), ("H", "10"), ("Nm", "SigA")],
            [("ObjTp", "Sg"), ("H", "10"), ("Nm", "SigA-dup")],
            [("ObjTp", "Sm"), ("H", "1"), ("SmC", "1")],
            [("ObjTp", "Dv"), ("H", "5.7"), ("Nm", "Range"), ("C1", "6")],
            [("ObjTp", "Dv"), ("H", "6"), ("Nm", "Child"), ("PrH", "5.7")],
            [("ObjTp", "Dv"), ("H", "20"), ("Nm", "First"), ("PrH", "1")],
            [("ObjTp", "Dv"), ("H", "20"), ("Nm", "Second-dup"), ("PrH", "6")],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "sg.handle_dup",
         "message": "Sg handle 10 appears in 2 blocks: [0, 1]",
         "block_index": 0, "obj_type": "Sg", "handle": "10"},
        {"severity": "ERROR", "rule": "dv.handle_dup",
         "message": "Dv handle 20 appears in 2 blocks: [5, 6]",
         "block_index": 5, "obj_type": "Dv", "handle": "20"},
        {"severity": "ERROR", "rule": "dv.tree_inconsistent",
         "message": "Dv H=20 claims PrH=6, but parent's C# list contains "
                     "none of the handles [20]",
         "block_index": 6, "obj_type": "Dv", "handle": "20"},
        {"severity": "ERROR", "rule": "dv.tree_orphan_claim",
         "message": "Dv H=5.7 lists child 6 (in block 5.7), but "
                     "5.7.PrH=None (mismatch)",
         "block_index": 3, "obj_type": "Dv", "handle": "5.7"},
        {"severity": "WARN", "rule": "sg.orphan",
         "message": "1 Sg signals are not referenced by any Sm pin "
                     "(out of 1 total). May be intentional (group markers, "
                     "future-use, or comment-only).",
         "block_index": None, "obj_type": "Sg", "handle": None},
        {"severity": "WARN", "rule": "sm.no_io",
         "message": "1 Sm symbols have no I*/O* pins and no children "
                     "(may be parameter-only modules or annotation symbols).",
         "block_index": None, "obj_type": "Sm", "handle": None},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Dv=4, Sg=2, Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_sm_mc_nonzero_with_zero_c_entries_is_not_no_io(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "mc_nonzero_no_children.smw",
        [{"ObjTp": "Sm", "H": "9", "SmC": "1", "mC": "3"}],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "sm.mC_mismatch",
         "message": "Sm H=9 declares mC=3 but has 0 C# entries",
         "block_index": 0, "obj_type": "Sm", "handle": "9"},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]
    assert not any(item["rule"] == "sm.no_io" for item in findings)


def test_missing_invalid_handles_combined_with_other_fields(
    tmp_path: Path,
) -> None:
    path = _write_pairs(
        tmp_path,
        "missing_handles.smw",
        [
            [("ObjTp", "Sm"), ("PrH", "1"), ("SmC", "1"), ("I1", "10")],
            [("ObjTp", "Sg"), ("Nm", "NoHandle")],
            [("ObjTp", "Dv"), ("Nm", "NoHandleDv")],
            [("ObjTp", "Sm"), ("H", "1"), ("SmC", "1")],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "sm.no_handle",
         "message": "Sm block has no integer H= field",
         "block_index": 0, "obj_type": "Sm", "handle": None},
        {"severity": "ERROR", "rule": "sg.no_handle",
         "message": "Sg block has no integer H= field",
         "block_index": 1, "obj_type": "Sg", "handle": None},
        {"severity": "ERROR", "rule": "dv.no_handle",
         "message": "Dv block has no H= field",
         "block_index": 2, "obj_type": "Dv", "handle": None},
        {"severity": "WARN", "rule": "sm.no_io",
         "message": "1 Sm symbols have no I*/O* pins and no children "
                     "(may be parameter-only modules or annotation symbols).",
         "block_index": None, "obj_type": "Sm", "handle": None},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Sm=2, Sg=1, Dv=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_orphan_signal_referenced_only_via_shadowed_duplicate_pin(
    tmp_path: Path,
) -> None:
    path = _write_pairs(
        tmp_path,
        "orphan_shadow.smw",
        [
            [("ObjTp", "Sg"), ("H", "77"), ("Nm", "SigA")],
            [("ObjTp", "Sg"), ("H", "88"), ("Nm", "SigB")],
            [("ObjTp", "Sm"), ("H", "60"), ("SmC", "1"), ("I1", "77"), ("I1", "88")],
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Sg=2, Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]
    assert not any(item["rule"] == "sg.orphan" for item in findings)


def test_sm_dvh_compares_raw_string_not_int_round_tripped_value(
    tmp_path: Path,
) -> None:
    path = _write(
        tmp_path,
        "dvh_leading_zero.smw",
        [
            {"ObjTp": "Dv", "H": "7", "Nm": "DevSeven"},
            {"ObjTp": "Sm", "H": "70", "SmC": "1", "DvH": "007"},
        ],
    )
    doc = RawDocument.parse(path)
    findings = _findings(doc)
    assert findings == [
        {"severity": "ERROR", "rule": "sm.dvh_unresolved",
         "message": "Sm H=70 DvH=007 but no Dv with that handle",
         "block_index": 1, "obj_type": "Sm", "handle": "70"},
        {"severity": "WARN", "rule": "sm.no_io",
         "message": "1 Sm symbols have no I*/O* pins and no children "
                     "(may be parameter-only modules or annotation symbols).",
         "block_index": None, "obj_type": "Sm", "handle": None},
        {"severity": "INFO", "rule": "stats.block_types",
         "message": "Block-type distribution: Dv=1, Sm=1",
         "block_index": None, "obj_type": None, "handle": None},
    ]


def test_a_label_contradicting_its_class_is_reported(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "mislabelled.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "A"},
            {"ObjTp": "Sm", "H": "20", "SmC": "1", "Nm": "OR", "I1": "10"},
        ],
    )
    findings = [f for f in _findings(RawDocument.parse(path))
                if f["rule"] == "sm.class_name_contradiction"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "WARN"
    assert findings[0]["handle"] == "20"
    assert "'OR'" in findings[0]["message"]
    assert "SmC=1" in findings[0]["message"]
    assert "'AND'" in findings[0]["message"]


def test_an_agreeing_label_is_not_a_finding(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "agreeing.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "A"},
            {"ObjTp": "Sm", "H": "20", "SmC": "3", "Nm": "OR", "I1": "10"},
        ],
    )
    assert not [f for f in _findings(RawDocument.parse(path))
                if f["rule"] == "sm.class_name_contradiction"]


def test_an_unevidenced_class_and_a_missing_label_are_both_silent(tmp_path: Path) -> None:

    path = _write(
        tmp_path,
        "unknown.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "A"},
            {"ObjTp": "Sm", "H": "20", "SmC": "7777", "Nm": "OR", "I1": "10"},
            {"ObjTp": "Sm", "H": "21", "SmC": "1", "I1": "10"},
            {"ObjTp": "Sm", "H": "22", "Nm": "OR", "I1": "10"},
        ],
    )
    assert not [f for f in _findings(RawDocument.parse(path))
                if f["rule"] == "sm.class_name_contradiction"]


def test_both_lint_layers_agree_about_the_contradiction(tmp_path: Path) -> None:

    path = _write(
        tmp_path,
        "mislabelled.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "A"},
            {"ObjTp": "Sm", "H": "20", "SmC": "1", "Nm": "OR", "I1": "10"},
        ],
    )
    doc = RawDocument.parse(path)
    ir = SemanticProgramIR.from_program(Program.from_raw(doc))
    raw_layer = [asdict(f) for f in lint(doc)
                 if f.rule == "sm.class_name_contradiction"]
    ir_layer = [asdict(f) for f in lint_semantic(ir)
                if f.rule == "sm.class_name_contradiction"]
    assert raw_layer == ir_layer


def test_a_duplicate_sm_handle_is_reported_per_occurrence(tmp_path: Path) -> None:

    path = _write(
        tmp_path,
        "duplicate.smw",
        [
            {"ObjTp": "Sg", "H": "10", "Nm": "A"},
            {"ObjTp": "Sm", "H": "20", "SmC": "1", "Nm": "OR", "I1": "10"},
            {"ObjTp": "Sm", "H": "20", "SmC": "4", "Nm": "OR", "I1": "10"},
        ],
    )
    findings = [f for f in _findings(RawDocument.parse(path))
                if f["rule"] == "sm.class_name_contradiction"]
    assert [f["block_index"] for f in findings] == [1, 2]
    assert "'AND'" in findings[0]["message"]
    assert "'NOR'" in findings[1]["message"]


def test_the_rule_is_declared_in_the_layer_that_computes_it() -> None:

    from smw_parser.lint_smw import (
        LOSSLESS_FIDELITY_FALLBACK_RULES,
        RAW_FORMAT_RULES,
    )

    assert "sm.class_name_contradiction" in LOSSLESS_FIDELITY_FALLBACK_RULES
    assert "sm.class_name_contradiction" not in RAW_FORMAT_RULES
