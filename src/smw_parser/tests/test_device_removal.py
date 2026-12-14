from __future__ import annotations

import pytest

from smw_parser.device_removal import RemovalRoot, reference_audit, remove_subtrees
from smw_parser.device_tree import DeviceTreeError
from smw_parser.lint_smw import lint
from smw_parser.parse_smw import RawDocument
from smw_parser.tests.slot_fixture import slots_program

PANEL = RemovalRoot(30, "TSW-770")
KEYPAD = RemovalRoot(20, "C2N-CBD")
SUBSYSTEM = RemovalRoot(50, "SUBSYSTEM")


def _doc(**options) -> RawDocument:
    return RawDocument.parse_bytes(slots_program(**options))


def _kinds(doc: RawDocument, kind: str) -> list[str]:
    return [b.get("H") for b in doc.blocks if b.obj_type == kind]


def _block(doc: RawDocument, kind: str, handle: str):
    return next(b for b in doc.blocks if b.obj_type == kind and b.get("H") == handle)


def _errors(doc: RawDocument) -> list[str]:
    return sorted(f.rule for f in lint(doc) if f.severity == "ERROR")


def _refused(code: str, roots, **options) -> None:
    doc = _doc(**options)
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        remove_subtrees(doc, roots)
    assert caught.value.code == code, str(caught.value)
    assert doc.to_bytes() == before


def test_removing_a_panel_sweeps_every_record_namespace_and_its_control() -> None:
    doc = _doc()
    report = remove_subtrees(doc, [PANEL])
    for kind in ("Db", "Cs"):
        assert _kinds(doc, kind) == ["1"]
    for kind in ("Et", "VTP", "Cm", "EtU", "CED"):
        assert _kinds(doc, kind) == []
    assert "30" not in _kinds(doc, "Sm") and "31" not in _kinds(doc, "Sm")
    assert "25" not in _kinds(doc, "Dv")
    removed = report["removed"]
    assert removed["Sm"] == [30, 31] and removed["Dv"] == "25"
    assert {k: removed[k] for k in ("CED", "Cm", "Cs", "Db", "Et", "EtU", "VTP")} == {
        "CED": [1], "Cm": [1], "Cs": [2], "Db": [2], "Et": [1], "EtU": [1], "VTP": [1],
    }
    assert [s["name"] for s in removed["Sg"]] == ["Panel_In"]
    assert [s["name"] for s in report["signals_left_undriven"]] == ["Panel_Fb"]
    assert reference_audit(doc) == reference_audit(_doc())
    assert _errors(doc) == []


def test_parent_and_slot_child_lists_are_maintained() -> None:
    doc = _doc()
    report = remove_subtrees(doc, [PANEL, KEYPAD])
    ethernet, cresnet = _block(doc, "Sm", "7"), _block(doc, "Sm", "6")
    assert ethernet.get("mC") is None and ethernet.get("C1") is None
    assert cresnet.get("mC") is None and cresnet.get("C1") is None
    for slot in ("10", "24"):
        assert _block(doc, "Dv", slot).get("mC") is None and _block(doc, "Dv", slot).get("C1") is None
    assert report["parents"] == [
        {"symbol_handle": 6, "removed_children": [20]}, {"symbol_handle": 7, "removed_children": [30]},
    ]
    assert report["slots_cleared"] == [
        {"slot_handle": 10, "family": "cresnet", "address": "09"},
        {"slot_handle": 24, "family": "ethernet", "address": "04"},
    ]


def test_prh_closure_reaches_range_and_unlisted_children() -> None:
    doc = _doc(unlisted_child=True)
    report = remove_subtrees(doc, [KEYPAD])
    assert report["removed"]["Dv"] == "11.16"
    assert report["removed"]["Dv_count"] == 6
    assert not [b for b in doc.blocks if b.obj_type == "Dv" and b.get("PrH") in {"11", "12"}]
    assert reference_audit(doc) == reference_audit(_doc())


def test_logic_subtree_removal_deletes_only_signals_nothing_else_uses() -> None:
    doc = _doc()
    report = remove_subtrees(doc, [SUBSYSTEM])
    assert report["roots"][0]["kind"] == "logic"
    assert report["removed"]["Sm"] == [50, 51, 52, 53]
    assert {s["name"] for s in report["removed"]["Sg"]} == {"Shared", "Or_Out", "Nor_Out", "Buf_Out"}
    assert {s["name"] for s in report["signals_left_unconsumed"]} == {"Key_Fb", "Panel_Fb", "Button_Fb"}
    logic = _block(doc, "Sm", "4")
    assert logic.get("mC") is None
    assert reference_audit(doc) == reference_audit(_doc())


def test_no_dangling_reference_after_removing_everything_removable() -> None:
    doc = _doc(unlisted_child=True, display=True)
    remove_subtrees(doc, [PANEL, KEYPAD, SUBSYSTEM, RemovalRoot(40, "Crestron DB IR-controlled device")])
    assert reference_audit(doc) == reference_audit(_doc())
    assert _kinds(doc, "Db") == [] and _kinds(doc, "Cs") == []
    assert _kinds(doc, "Sg") == []
    assert _block(doc, "Dv", "42").get("C1") is None


@pytest.mark.parametrize(
    ("code", "roots", "options"),
    [
        ("DT-EMPTY", [], {}),
        ("DT-SUBTREE-OVERLAP", [PANEL, PANEL], {}),
        ("DT-REMOVE-MISSING", [RemovalRoot(99, "TSW-770")], {}),
        ("DT-REMOVE-MISMATCH", [RemovalRoot(30, "TSW-1070")], {}),
        ("DT-REMOVE-STRUCTURAL", [RemovalRoot(7, "CP4N Ethernet Devices")], {}),
        ("DT-REMOVE-STRUCTURAL", [RemovalRoot(31, "T-01 Panel_[Home] Sources_List.ced")], {}),
        ("DT-REMOVE-STRUCTURAL", [RemovalRoot(21, "C2N-CBD Buttons")], {}),
        ("DT-SUBTREE-OVERLAP", [SUBSYSTEM, RemovalRoot(51, "OR")], {}),
        ("DT-REMOVE-EXTERNAL", [PANEL], {"logic_fields": [("LSymH", "30")]}),
        ("DT-REMOVE-EXTERNAL", [PANEL], {"logic_fields": [("DvH", "25")]}),
    ],
)
def test_refusals_name_the_cause_and_leave_the_document_unchanged(code, roots, options) -> None:
    _refused(code, roots, **options)


def test_a_record_naming_a_removed_device_that_does_not_name_it_back_is_refused() -> None:
    stray = [("ObjTp", "Cs"), ("H", "9"), ("DvH", "25")]
    _refused("DT-SUBTREE-INCONSISTENT", [PANEL], extra_blocks=[stray])


def test_a_device_carrying_a_kept_symbol_is_refused_as_shared() -> None:
    doc = _doc()
    _block(doc, "Dv", "16").set("SmH", "53")
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        remove_subtrees(doc, [KEYPAD])
    assert caught.value.code in {"DT-REMOVE-SHARED", "DT-SUBTREE-INCONSISTENT"}
    assert doc.to_bytes() == before


def test_a_symbol_carried_by_a_kept_device_is_refused_as_shared() -> None:
    doc = _doc()
    _block(doc, "Sm", "21").set("DvH", "46")
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        remove_subtrees(doc, [KEYPAD])
    assert caught.value.code == "DT-REMOVE-SHARED"
    assert "Sm H=21" in str(caught.value)
    assert doc.to_bytes() == before


def test_a_surviving_symbol_parented_inside_the_removal_is_refused() -> None:
    orphan = [("ObjTp", "Sm"), ("H", "70"), ("SmC", "3"), ("Nm", "OR"), ("PrH", "50"), ("CF", "2")]
    _refused("DT-SUBTREE-INCONSISTENT", [SUBSYSTEM], extra_blocks=[orphan])


def test_an_ide_view_open_on_a_removed_symbol_is_closed() -> None:
    view = [("ObjTp", "Bw"), ("H", "1"), ("Lx", "0"), ("Ly", "0"), ("SH", "30"), ("Z", "100")]
    doc = _doc(extra_blocks=[view])
    report = remove_subtrees(doc, [PANEL])
    assert _kinds(doc, "Bw") == []
    assert report["views_closed"] == [dict(view)]


def test_a_root_its_parent_does_not_list_is_refused() -> None:
    unlisted = [("ObjTp", "Sm"), ("H", "70"), ("SmC", "3"), ("Nm", "OR"), ("PrH", "4"), ("CF", "2")]
    _refused("DT-REMOVE-STRUCTURAL", [RemovalRoot(70, "OR")], extra_blocks=[unlisted])


def test_a_device_naming_another_devices_record_is_refused() -> None:
    doc = _doc()
    _block(doc, "Dv", "25").set("CsH", "1")
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        remove_subtrees(doc, [PANEL])
    assert caught.value.code == "DT-SUBTREE-INCONSISTENT" and "CsH=1" in str(caught.value)
    assert doc.to_bytes() == before


def test_the_trial_audit_refuses_a_removal_that_would_leave_a_reference_unresolved(monkeypatch) -> None:
    import smw_parser.device_removal as removal

    real = removal._apply_removal

    def overreaching(doc, plan):
        real(doc, plan)
        doc.blocks = [b for b in doc.blocks if not (b.obj_type == "Sg" and b.get("H") == "60")]

    monkeypatch.setattr(removal, "_apply_removal", overreaching)
    _refused("DT-REMOVE-DANGLING", [PANEL])
