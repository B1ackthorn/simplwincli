from __future__ import annotations

import pytest

from smw_parser.device_tree import DeviceTreeError
from smw_parser.lint_smw import lint
from smw_parser.parse_smw import RawDocument
from smw_parser.pin_edit import PinEdit, edit_pins
from smw_parser.tests.slot_fixture import slots_program


def _doc(**options) -> RawDocument:
    return RawDocument.parse_bytes(slots_program(**options))


def _sm(doc: RawDocument, handle: int):
    return next(b for b in doc.blocks if b.obj_type == "Sm" and b.get("H") == str(handle))


def _digital(doc, block, pin):
    return "", {"source": "test"}


def _edit(doc, *edits):
    return edit_pins(doc, list(edits), pin_type_of=_digital)


def _input_list(block) -> list[tuple[str, str]]:
    return [(k, v) for k, v in block.pairs if k in {"n1I", "mI"} or (k.startswith("I") and k[1:].isdigit())]


def _hole_rules(doc) -> list[str]:
    return [f.rule for f in lint(doc) if f.severity == "ERROR"]


def test_removing_an_or_input_renumbers_the_survivors_and_drops_the_counts() -> None:
    doc = _doc()
    report = _edit(doc, PinEdit(51, "OR", "I2", "Panel_Fb", None))
    assert _input_list(_sm(doc, 51)) == [("n1I", "2"), ("mI", "2"), ("I1", "60"), ("I2", "64")]
    assert report["edits"][0]["action"] == "compact"
    assert report["edits"][0]["renumbered"] == [{"from": "I3", "to": "I2"}]
    assert report["edits"][0]["counts"] == {"n1I": "2", "mI": "2"}
    assert _hole_rules(doc) == []


def test_removing_a_nor_input_compacts_and_a_now_unused_signal_is_deleted() -> None:
    doc = _doc(panel=False, keypad=False)
    report = _edit(doc, PinEdit(52, "NOR", "I1", "Key_Fb", None))
    assert _input_list(_sm(doc, 52)) == [("n1I", "1"), ("mI", "1"), ("I1", "64")]
    assert report["deleted_signals"] == [{"handle": 61, "name": "Key_Fb"}]
    assert not [b for b in doc.blocks if b.obj_type == "Sg" and b.get("Nm") == "Key_Fb"]


def test_an_input_of_a_list_this_writer_may_not_compact_is_refused_by_index() -> None:
    doc = _doc()
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        _edit(doc, PinEdit(53, "Buffer", "I1", "Or_Out", None))
    assert caught.value.code == "DT-PIN-HOLE"
    assert "input I1 would be left as a hole" in str(caught.value)
    assert doc.to_bytes() == before


def test_device_and_output_pins_are_unwired_not_compacted() -> None:
    doc = _doc()
    report = _edit(
        doc,
        PinEdit(30, "TSW-770", "I1", "Panel_In", None),
        PinEdit(51, "OR", "O1", "Or_Out", None),
    )
    assert [e["action"] for e in report["edits"]] == ["unwire", "unwire"]
    assert _sm(doc, 30).get("I1") is None and _sm(doc, 30).get("mI") == "2"
    assert _sm(doc, 51).get("O1") is None and _sm(doc, 51).get("mI") == "3"


@pytest.mark.parametrize(("code", "name"), [("103", "Room Logic.usp"), ("155", "Room Macro")], ids=["simplplus", "module"])
def test_a_sparse_module_input_is_unwired_in_place(code, name) -> None:
    module = [("ObjTp", "Sm"), ("H", "54"), ("SmC", code), ("Nm", name), ("ObjVer", "1"), ("PrH", "50"),
              ("CF", "2"), ("n1I", "3"), ("mI", "3"), ("I1", "60"), ("I2", "63"), ("I3", "64")]
    doc = RawDocument.parse_bytes(slots_program(extra_blocks=[module]))
    report = _edit(doc, PinEdit(54, name, "I2", "Panel_Fb", None))
    assert report["edits"][0]["action"] == "unwire"
    assert _input_list(_sm(doc, 54)) == [("n1I", "3"), ("mI", "3"), ("I1", "60"), ("I3", "64")]


def test_bind_and_rebind_reuse_by_name_or_create() -> None:
    doc = _doc()
    report = _edit(
        doc,
        PinEdit(30, "TSW-770", "I2", None, "Room_On", "digital"),
        PinEdit(51, "OR", "I3", "Shared", "New_Signal", "digital"),
    )
    assert [e["action"] for e in report["edits"]] == ["bind", "rebind"]
    assert report["edits"][0]["after"] == {"handle": 60, "name": "Room_On", "created": False}
    assert report["created_signals"] == [{"handle": 70, "name": "New_Signal", "signal_type": "digital"}]
    assert _sm(doc, 51).get("I3") == "70"


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (PinEdit(99, "OR", "I1", "Room_On", None), "DT-PIN-EDIT-MISSING"),
        (PinEdit(51, "NOR", "I1", "Room_On", None), "DT-PIN-EDIT-MISMATCH"),
        (PinEdit(51, "OR", "X1", "Room_On", None), "DT-PIN-SHAPE"),
        (PinEdit(51, "OR", "I1", "Panel_Fb", None), "DT-PIN-EDIT-STALE"),
        (PinEdit(51, "OR", "I4", None, None), "DT-PIN-EDIT-NOOP"),
        (PinEdit(51, "OR", "I1", "Room_On", "Room_On", "digital"), "DT-PIN-EDIT-NOOP"),
        (PinEdit(51, "OR", "I4", None, "Room_On", "digital"), "DT-PIN-SHAPE"),
        (PinEdit(51, "OR", "I1", "Room_On", "Level", "analog"), "DT-PIN-TYPE"),
        (PinEdit(51, "OR", "I1", "Room_On", "Level", "bogus"), "DT-SIGNAL-TYPE"),
        (PinEdit(52, "NOR", "O1", "Nor_Out", "Or_Out", "digital"), "DT-SIGNAL-DRIVERS"),
    ],
)
def test_refusals_leave_the_document_unchanged(edit, code) -> None:
    doc = _doc()
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        _edit(doc, edit)
    assert caught.value.code == code, str(caught.value)
    assert doc.to_bytes() == before


def test_a_later_refusal_rolls_back_earlier_edits_in_the_same_call() -> None:
    doc = _doc()
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError, match="DT-PIN-HOLE"):
        _edit(doc, PinEdit(51, "OR", "I2", "Panel_Fb", None), PinEdit(53, "Buffer", "I2", "Button_Fb", None))
    assert doc.to_bytes() == before


def test_a_feedback_output_may_join_an_existing_slash_signal() -> None:
    doc = _doc()
    _edit(doc, PinEdit(52, "NOR", "O1", "Nor_Out", "//Fb", "digital"))
    _edit(doc, PinEdit(51, "OR", "O1", "Or_Out", "//Fb", "digital"))
    assert _sm(doc, 51).get("O1") == _sm(doc, 52).get("O1")


@pytest.mark.parametrize(("handle", "pin"), [(51, "I2"), (52, "I1")])
def test_a_hole_in_a_wired_or_nor_list_is_a_lint_error(handle, pin) -> None:
    doc = _doc()
    block = _sm(doc, handle)
    block.pairs = [(k, v) for k, v in block.pairs if k != pin]
    findings = [f for f in lint(doc) if f.rule == "sm.input_pin_hole"]
    assert [(f.severity, f.handle) for f in findings] == [("ERROR", str(handle))]
    assert ("OR" if handle == 51 else "NOR") in findings[0].message


def test_joining_an_existing_signal_of_another_type_is_refused() -> None:
    doc = RawDocument.parse_bytes(slots_program(extra_blocks=[[("ObjTp", "Sg"), ("H", "80"), ("Nm", "Level"), ("SgTp", "2")]]))
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-TYPE: signal 'Level' has a different type"):
        _edit(doc, PinEdit(51, "OR", "I1", "Room_On", "Level", "digital"))
    assert doc.to_bytes() == before


def test_a_digital_input_binds_by_name_to_the_header_constant_1_and_rebinds_away() -> None:
    doc = _doc()
    report = _edit(doc, PinEdit(51, "OR", "I3", "Shared", "1", "digital"))
    assert _sm(doc, 51).get("I3") == "2"
    assert report["created_signals"] == []
    assert report["edits"][0]["after"] == {"handle": 2, "name": "1", "created": False}
    assert not [b for b in doc.blocks if b.obj_type == "Sg" and b.get("Nm") == "1"]
    report = _edit(doc, PinEdit(51, "OR", "I3", "1", "Shared", "digital"))
    assert report["edits"][0]["before"] == {"handle": 2, "name": "1"}
    assert report["deleted_signals"] == []


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (PinEdit(51, "OR", "I3", "Shared", "0", "digital"), "DT-SIGNAL-RESERVED"),
        (PinEdit(51, "OR", "I3", "Shared", "Local", "digital"), "DT-SIGNAL-RESERVED"),
        (PinEdit(51, "OR", "I3", "Shared", "LOCAL", "digital"), "DT-SIGNAL-RESERVED"),
        (PinEdit(52, "NOR", "O1", "Nor_Out", "1", "digital"), "DT-SIGNAL-RESERVED"),
    ],
    ids=["zero", "local", "local-case", "output-onto-1"],
)
def test_a_reserved_name_is_never_created_and_only_1_binds(edit, code) -> None:
    doc = _doc()
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        _edit(doc, edit)
    assert caught.value.code == code, str(caught.value)
    assert doc.to_bytes() == before


def test_the_constant_1_does_not_bind_an_analog_pin_or_a_header_without_it() -> None:
    doc = _doc()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-TYPE: reserved signal '1' is digital"):
        edit_pins(doc, [PinEdit(51, "OR", "I3", "Shared", "1", "analog")], pin_type_of=lambda d, b, p: ("2", {}))
    headless = _doc()
    header = next(b for b in headless.blocks if b.obj_type == "Hd")
    header.pairs = [(k, v) for k, v in header.pairs if k != "S1Nd"]
    before = headless.to_bytes()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-RESERVED"):
        _edit(headless, PinEdit(51, "OR", "I3", "Shared", "1", "digital"))
    assert headless.to_bytes() == before
