from __future__ import annotations

import pytest

from smw_parser.device_tree import DeviceTreeError
from smw_parser.parse_smw import RawBlock, RawDocument
from smw_parser.relabel import (
    HEADER_FIELDS,
    LABEL_BOUNDS,
    PROJECT_NAME_BOUND,
    LabelEdit,
    SmartObjectProjectRename,
    set_labels,
)
from smw_parser.tests.device_tree_fixture import _dv, _sm, _vtp

from smw_parser.tests.slot_fixture import slots_program

MODULE = _sm(("H", "54"), ("SmC", "155"), ("Nm", "Room Control v1.5.3.umc"), ("ObjVer", "1"), ("PrH", "50"),
             ("CF", "2"), ("Cmn1", "R-01 [South]\\\\"))
PANEL = SmartObjectProjectRename((31,), "T-01 Panel", "Room 265 Panel")
KEYPAD = LabelEdit("Dv", 11, "Nm", "K-01 Keypad", "K-01 [265 Keypad]")
KEYPAD_COMMENT = LabelEdit("Sm", 20, "Cmn1", "K-01 Keypad", "K-01 [265 Keypad]")


def _doc(extra=(), **kwargs) -> RawDocument:
    return RawDocument.parse_bytes(slots_program(extra_blocks=[MODULE, *extra], **kwargs), label="slots.smw")


def _refused(code: str, labels=(), panels=(), doc=None) -> DeviceTreeError:
    doc = doc or _doc()
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        set_labels(doc, list(labels), list(panels))
    assert caught.value.code == code, caught.value
    assert doc.to_bytes() == before
    return caught.value


def _block(doc: RawDocument, kind: str, handle: str | None = None):
    return next(b for b in doc.blocks if b.obj_type == kind and (handle is None or b.get("H") == handle))


def _smart(handle: int, name: str, owner: int, control: str, record: int) -> list:
    return [
        _sm(("H", str(handle)), ("SmC", "2942"), ("Nm", name), ("ObjVer", "1"), ("PrH", str(owner)), ("CF", "2"),
            ("Cmn1", "v1"), ("CedH", str(record))),
        [("ObjTp", "CED"), ("H", str(record)), ("SmH", str(handle)), ("GUID", "x"), ("Hint", "h"),
         ("SGControlType", "t"), ("SGControlName", control)],
    ]


def _second_panel(project_file: str = "Lobby.vtp", guid: str = "00000000-0000-0000-0000-0000000000b1") -> list:
    record = [(key, guid if key == "VtpGuid" else f"..\\Interface\\{project_file}" if key == "VTPFile" else value)
              for key, value in _vtp(2, 27, "05")]
    return [
        _dv(Nm="T-02 Panel", H="27", PrH="22", DvC="6395", ObjVer="1", DvVr="1234", Ad="03", SmH="35",
            RelStat="Ignore", VtpH="2"),
        record,
        _sm(("H", "35"), ("SmC", "6840"), ("Nm", "TSW-770"), ("ObjVer", "4"), ("DvH", "27"), ("PrH", "7"),
            ("CF", "2"), ("Cmn1", "T-02 Panel")),
    ]


def test_relabels_comments_device_names_header_and_smart_object_project() -> None:
    doc = _doc()
    report = set_labels(
        doc,
        [
            KEYPAD,
            KEYPAD_COMMENT,
            LabelEdit("Sm", 54, "Cmn1", "R-01 [South]\\\\", "R-01 [265]\\\\"),
            LabelEdit("Hd", None, "PgmNm", "Device Tree Fixture", "JW"),
            LabelEdit("Hd", None, "PrNm", "slots.smw", "Room 265.smw"),
        ],
        [PANEL],
    )
    assert _block(doc, "Dv", "11").get("Nm") == "K-01 [265 Keypad]"
    assert _block(doc, "Sm", "54").get("Cmn1") == "R-01 [265]\\\\"
    assert _block(doc, "Sm", "31").get("Nm") == "Room 265 Panel_[Home] Sources_List.ced"
    assert _block(doc, "Hd").get("PgmNm") == "JW" and _block(doc, "Hd").get("PrNm") == "Room 265.smw"
    assert [item["field"] for item in report["labels"]] == ["Nm", "Cmn1", "Cmn1", "PgmNm", "PrNm", "Nm"]
    assert report["smart_object_projects"] == [{
        "current": "T-01 Panel", "new": "Room 265 Panel",
        "symbols": [{"handle": 31, "before": "T-01 Panel_[Home] Sources_List.ced", "after": "Room 265 Panel_[Home] Sources_List.ced"}],
    }]
    RawDocument.parse_bytes(doc.to_bytes(), label="slots.smw")


def test_stale_current_is_refused() -> None:
    _refused("DT-LABEL-STALE", [LabelEdit("Sm", 50, "Cmn1", "Old Logic", "New Logic")])
    _refused("DT-LABEL-STALE", [LabelEdit("Dv", 11, "Nm", "K-02 Keypad", "K-01 [265]")])
    _refused("DT-LABEL-STALE", [LabelEdit("Hd", None, "PgmNm", "Someone", "JW")])
    _refused("DT-LABEL-STALE", panels=[SmartObjectProjectRename((31,), "t-01 panel", "Room")])
    doc = _doc()
    _block(doc, "Sm", "31").set("Nm", "Other Panel_[Home] Sources_List.ced")
    _refused("DT-LABEL-STALE", panels=[PANEL], doc=doc)


def test_a_symbol_name_that_names_its_implementation_is_refused() -> None:
    for handle, kind in ((54, "module"), (51, "stock"), (30, "device")):
        with pytest.raises(DeviceTreeError, match=f"names the {kind} symbol") as caught:
            set_labels(_doc(), [LabelEdit("Sm", handle, "Nm", "x", "y")])
        assert caught.value.code == "DT-LABEL-IMPLEMENTATION"
    _refused("DT-LABEL-SMART-OBJECT", [LabelEdit("Sm", 31, "Nm", "T-01 Panel_[Home] Sources_List.ced", "X_[Home] Sources_List.ced")])


def test_unknown_or_unlabelled_fields_are_refused() -> None:
    assert HEADER_FIELDS == ("PrNm", "PgmNm", "DlrNm", "CltNm")
    _refused("DT-LABEL-FIELD", [LabelEdit("Hd", None, "DbVr", "228.25.001.00", "228.65.001.00")])
    _refused("DT-LABEL-FIELD", [LabelEdit("Dv", 25, "Ad", "04", "05")])
    _refused("DT-LABEL-ABSENT", [LabelEdit("Hd", None, "CltNm", "x", "y")])
    _refused("DT-LABEL-ABSENT", [LabelEdit("Sm", 51, "Cmn1", "x", "y")])
    _refused("DT-LABEL-ABSENT", [LabelEdit("Sm", 99, "Cmn1", "x", "y")])
    _refused("DT-LABEL-UNCHANGED", [LabelEdit("Sm", 50, "Cmn1", "Room Logic", "Room Logic")])


def test_only_a_user_added_device_in_a_slot_is_renamed() -> None:
    _refused("DT-LABEL-SLOT", [LabelEdit("Dv", 24, "Nm", "P4Ethernet", "Panel Slot")])
    _refused("DT-LABEL-SLOT", [LabelEdit("Dv", 3, "Nm", "CresnetCard", "Bus")])
    for handle, name, reason in (
        (2, "CP4N", "no parent device"),
        (4, "Cresnet Devices", "slot class 568"),
        (21, "Ethernet Devices", "slot class 567"),
    ):
        error = _refused("DT-LABEL-DEVICE", [LabelEdit("Dv", handle, "Nm", name, "Renamed")])
        assert reason in str(error)
    inner = _dv(Nm="Inner", H="17", PrH="11", DvC="1", ObjVer="1", DvVr="1234", Ad="01")
    error = _refused("DT-LABEL-DEVICE", [LabelEdit("Dv", 17, "Nm", "Inner", "Renamed")], doc=_doc([inner]))
    assert "does not occupy a slot" in str(error)
    built_in = _doc()
    _block(built_in, "Dv", "11").pairs.insert(3, ("SlC", "566"))
    _refused("DT-LABEL-DEVICE", [KEYPAD, KEYPAD_COMMENT], doc=built_in)
    serial = _doc()
    _block(serial, "Dv", "11").pairs.append(("CmH", "1"))
    error = _refused("DT-LABEL-DEVICE", [KEYPAD, KEYPAD_COMMENT], doc=serial)
    assert "port driver" in str(error)
    ir = RawDocument.parse_bytes(slots_program(display=True), label="slots.smw")
    error = _refused("DT-LABEL-DEVICE", [LabelEdit("Dv", 46, "Nm", "Display", "X-81 Display")], doc=ir)
    assert "port driver" in str(error)
    set_labels(RawDocument.parse_bytes(slots_program(display=True, ir_driver=None), label="slots.smw"),
               [LabelEdit("Dv", 46, "Nm", "Display", "X-81 Display"),
                LabelEdit("Sm", 40, "Cmn1", "Display", "X-81 Display")])


def test_new_values_are_printable_ascii_within_the_field_bound() -> None:
    for value in ("A\tB", "A\x85C", "A\x1aB", "Caf\xe9", "A’B", "A\x7fB"):
        _refused("DT-LABEL-INVALID", [LabelEdit("Hd", None, "PgmNm", "Device Tree Fixture", value)])
    for (kind, field), bound in LABEL_BOUNDS.items():
        assert bound <= 128
    assert LABEL_BOUNDS[("Sm", "Cmn1")] == 128 and LABEL_BOUNDS[("Dv", "Nm")] == 80
    _refused("DT-LABEL-INVALID", [LabelEdit("Sm", 50, "Cmn1", "Room Logic", "x" * 129)])
    set_labels(_doc(), [LabelEdit("Sm", 50, "Cmn1", "Room Logic", "x" * 128)])
    _refused("DT-LABEL-INVALID", [LabelEdit("Dv", 11, "Nm", "K-01 Keypad", "k" * 81),
                                  LabelEdit("Sm", 20, "Cmn1", "K-01 Keypad", "k" * 81)])
    set_labels(_doc(), [LabelEdit("Dv", 11, "Nm", "K-01 Keypad", "k" * 80),
                        LabelEdit("Sm", 20, "Cmn1", "K-01 Keypad", "k" * 80)])
    for field, current in (("PgmNm", "Device Tree Fixture"),):
        _refused("DT-LABEL-INVALID", [LabelEdit("Hd", None, field, current, "p" * 65)])
        set_labels(_doc(), [LabelEdit("Hd", None, field, current, "p" * 64)])


def test_program_file_name_is_a_plain_smw_name() -> None:
    for value in ("slots.txt", "C:evil.smw", "a/b.smw", "...smw", ".smw", " .smw", "x .smw",
                  "x..smw", " x.smw", "CON.smw", "lpt1.smw", "COM0.smw", "conin$.smw", "NUL .x.smw", "a:b.smw",
                  'a"b.smw', "a|b.smw", "a?.smw",
                  "n" * 61 + ".smw"):
        _refused("DT-LABEL-INVALID", [LabelEdit("Hd", None, "PrNm", "slots.smw", value)])
    _refused("DT-LABEL-ESCAPE", [LabelEdit("Hd", None, "PrNm", "slots.smw", "a\\b.smw")])
    for value in ("Room 265.smw", "Office Building v1.0.SMW", "n" * 60 + ".smw", "Console.smw"):
        set_labels(_doc(), [LabelEdit("Hd", None, "PrNm", "slots.smw", value)])


def test_a_repeated_field_or_header_is_refused() -> None:
    doc = _doc()
    _block(doc, "Sm", "54").pairs.append(("Cmn1", "R-01 [North]\\\\"))
    _refused("DT-LABEL-ABSENT", [LabelEdit("Sm", 54, "Cmn1", "R-01 [South]\\\\", "R-01 [265]\\\\")], doc=doc)
    doc = _doc()
    doc.blocks.append(RawBlock(list(_block(doc, "Hd").pairs)))
    _refused("DT-LABEL-HEADER", [LabelEdit("Hd", None, "PgmNm", "Device Tree Fixture", "JW")], doc=doc)


def test_backslash_structure_must_hold() -> None:
    _refused("DT-LABEL-ESCAPE", [LabelEdit("Sm", 54, "Cmn1", "R-01 [South]\\\\", "R-01 [265]")])
    _refused("DT-LABEL-ESCAPE", [LabelEdit("Sm", 50, "Cmn1", "Room Logic", "Room\\\\Logic")])
    _refused("DT-LABEL-INVALID", [LabelEdit("Sm", 54, "Cmn1", "R-01 [South]\\\\", "  \\\\")])


def test_a_project_is_every_smart_object_under_its_panels() -> None:
    pad = _smart(32, "T-01 Panel_[Room] Pad_DPad.ced", 30, "DPad", 2)
    doc = _doc(pad)
    _refused("DT-PANEL-DANGLING", panels=[PANEL], doc=doc)
    _refused("DT-PANEL-DANGLING", panels=[SmartObjectProjectRename((32,), "T-01 Panel_[Room] Pad", "Other")],
             doc=doc)
    _refused("DT-LABEL-STALE", panels=[SmartObjectProjectRename((31, 32), "T-01 Panel_[Room] Pad", "Other")],
             doc=doc)
    report = set_labels(doc, [], [SmartObjectProjectRename((31, 32), "T-01 Panel", "Room 265 Panel")])
    assert [item["after"] for item in report["smart_object_projects"][0]["symbols"]] == [
        "Room 265 Panel_[Home] Sources_List.ced", "Room 265 Panel_[Room] Pad_DPad.ced"]


def test_a_second_panel_of_the_same_project_file_belongs_to_the_project() -> None:
    doc = _doc([*_second_panel("Panel.vtp", "00000000-0000-0000-0000-0000000000a1"),
                *_smart(36, "T-01 Panel_[Home] Sources_List.ced", 35, "List", 3)])
    _refused("DT-PANEL-DANGLING", panels=[PANEL], doc=doc)
    set_labels(doc, [], [SmartObjectProjectRename((31, 36), "T-01 Panel", "Room 265 Panel")])
    copied = _doc([*_second_panel("Lobby.vtp", "00000000-0000-0000-0000-0000000000a1"),
                   *_smart(36, "Lobby_[Home] Sources_List.ced", 35, "List", 3)])
    set_labels(copied, [], [PANEL])


def test_a_project_name_that_prefixes_another_is_refused() -> None:
    mixed = _doc([*_smart(32, "T-01 Panel_2_[Device] Camera_DPad.ced", 30, "DPad", 2)])
    _refused("DT-PANEL-INCONSISTENT", panels=[SmartObjectProjectRename((31, 32), "T-01 Panel", "Lobby")], doc=mixed)
    _refused("DT-PANEL-DANGLING", panels=[PANEL], doc=mixed)
    two = _doc([*_second_panel(), *_smart(36, "T-01 Panel_2_[Home] Sources_List.ced", 35, "List", 3)])
    _refused("DT-PANEL-AMBIGUOUS", panels=[PANEL], doc=two)
    _refused("DT-PANEL-AMBIGUOUS", panels=[SmartObjectProjectRename((36,), "T-01 Panel_2", "Lobby")], doc=two)
    unrelated = _doc([*_second_panel(), *_smart(36, "T-01 Panelette_[Home] Sources_List.ced", 35, "List", 3)])
    set_labels(unrelated, [], [PANEL])


def test_a_new_name_that_collides_with_another_project_is_refused() -> None:
    lobby = [*_second_panel(), *_smart(36, "Lobby_[Home] Sources_List.ced", 35, "List", 3)]
    for new in ("Lobby", "LOBBY", "lobby_2", "Lobby_[Home]"):
        _refused("DT-PANEL-COLLISION", panels=[SmartObjectProjectRename((31,), "T-01 Panel", new)], doc=_doc(lobby))
    lobby_east = [*_second_panel(), *_smart(36, "Lobby_East_[Home] Sources_List.ced", 35, "List", 3)]
    _refused("DT-PANEL-COLLISION", panels=[SmartObjectProjectRename((31,), "T-01 Panel", "lobby")],
             doc=_doc(lobby_east))
    stray = [*_second_panel(), _smart(36, "Lobby_[Home] Sources_List.ced", 35, "List", 3)[0]]
    _refused("DT-PANEL-COLLISION", panels=[SmartObjectProjectRename((31,), "T-01 Panel", "lobby")], doc=_doc(stray))
    set_labels(_doc(lobby), [], [SmartObjectProjectRename((31,), "T-01 Panel", "Lobbyist")])


def test_a_smart_object_outside_a_panel_project_is_refused() -> None:
    _refused("DT-PANEL-OWNER", panels=[SmartObjectProjectRename((32,), "Loose", "Bound")],
             doc=_doc(_smart(32, "Loose_[Home] Sources_List.ced", 50, "List", 2)))
    unrecorded = _doc()
    _block(unrecorded, "VTP", "1").set("DvH", "11")
    _refused("DT-PANEL-OWNER", panels=[PANEL], doc=unrecorded)


def test_smart_object_project_names_are_bounded_and_plain() -> None:
    assert PROJECT_NAME_BOUND == 64
    set_labels(_doc(), [], [SmartObjectProjectRename((31,), "T-01 Panel", "p" * 64)])
    for new in ("p" * 65, "Room\\265", "Room/265", " Room", "Room ", "Room\t265", "Caf\xe9", "Room:265"):
        _refused("DT-LABEL-INVALID", panels=[SmartObjectProjectRename((31,), "T-01 Panel", new)])
    long_page = _doc()
    _block(long_page, "Sm", "31").set("Nm", "T-01 Panel_[" + "h" * 200 + "]_List.ced")
    _refused("DT-LABEL-INVALID", panels=[SmartObjectProjectRename((31,), "T-01 Panel", "p" * 64)], doc=long_page)
    set_labels(long_page, [], [SmartObjectProjectRename((31,), "T-01 Panel", "p" * 43)])


def test_smart_object_rename_refuses_strangers_and_one_way_links() -> None:
    _refused("DT-LABEL-SMART-OBJECT", panels=[SmartObjectProjectRename((31, 50), "T-01 Panel", "Room 265 Panel")])
    doc = _doc()
    _block(doc, "CED", "1").set("SmH", "30")
    _refused("DT-SUBTREE-INCONSISTENT", panels=[PANEL], doc=doc)
    _refused("DT-LABEL-UNCHANGED", panels=[SmartObjectProjectRename((31,), "T-01 Panel", "T-01 Panel")])
    _refused("DT-PANEL-COLLISION", panels=[SmartObjectProjectRename((31,), "T-01 Panel", "T-01 PANEL")])


def test_a_device_name_and_its_mirrored_comment_must_move_together() -> None:
    _refused("DT-LABEL-MIRROR", [KEYPAD])
    _refused("DT-LABEL-MIRROR", [KEYPAD_COMMENT])
    _refused("DT-LABEL-MIRROR", [KEYPAD, LabelEdit("Sm", 20, "Cmn1", "K-01 Keypad", "K-01 [266 Keypad]")])
    doc = _doc()
    _block(doc, "Sm", "20").set("Cmn1", "K-01 Keypad\\\\")
    set_labels(doc, [KEYPAD, LabelEdit("Sm", 20, "Cmn1", "K-01 Keypad\\\\", "K-01 [265 Keypad]\\\\")])
    doc = _doc()
    _block(doc, "Sm", "20").set("Cmn1", "K-01 Keypad\\\\")
    _refused("DT-LABEL-MIRROR", [KEYPAD], doc=doc)


def test_an_empty_relabel_is_refused() -> None:
    _refused("DT-EMPTY")


def test_a_smart_object_listed_twice_is_refused_by_the_writer() -> None:
    error = _refused("DT-LABEL-INVALID", panels=[SmartObjectProjectRename((31, 31), "T-01 Panel", "Room 265 Panel")])
    assert "Sm H=31 is listed more than once" in str(error)


@pytest.mark.parametrize("slot", ["NotUsed", "Not_Used"])
def test_a_device_in_a_reserved_slot_is_built_into_its_parent(slot: str) -> None:
    dante = [
        _dv(Nm=slot, H="60", PrH="25", ObjVer="1", SlC="15", DvF="Sl", DvVr="1234", Ad="05", mC="1", C1="61"),
        _dv(Nm="Dante", H="61", PrH="60", DvC="4425", ObjVer="1", DvVr="1234", Ad="05", RelStat="Release"),
    ]
    error = _refused("DT-LABEL-DEVICE", [LabelEdit("Dv", 61, "Nm", "Dante", "Room 265 Dante")], doc=_doc(dante))
    assert f"reserved {slot} slot is built into its parent" in str(error)


def test_a_symbol_owns_a_smart_object_only_as_its_devices_own_symbol() -> None:
    impostor = _sm(("H", "37"), ("SmC", "6840"), ("Nm", "TSW-770"), ("ObjVer", "4"), ("DvH", "25"), ("PrH", "7"),
                   ("CF", "2"), ("Cmn1", "T-01 Panel"))
    doc = _doc([impostor, *_smart(38, "T-01 Panel_[Room] Pad_DPad.ced", 37, "DPad", 2)])
    _refused("DT-PANEL-OWNER", panels=[SmartObjectProjectRename((31, 38), "T-01 Panel", "Room 265 Panel")], doc=doc)


def test_a_project_file_shared_under_another_guid_is_another_project() -> None:
    doc = _doc([*_second_panel("Panel.vtp", "00000000-0000-0000-0000-0000000000b2"),
                *_smart(36, "Lobby_[Home] Sources_List.ced", 35, "List", 3)])
    report = set_labels(doc, [], [PANEL])
    assert [s["handle"] for s in report["smart_object_projects"][0]["symbols"]] == [31]


def test_a_smart_object_with_an_empty_page_name_does_not_name_the_project() -> None:
    doc = _doc(_smart(32, "T-01 Panel__DPad.ced", 30, "DPad", 2))
    _refused("DT-LABEL-STALE", panels=[SmartObjectProjectRename((31, 32), "T-01 Panel", "Room 265 Panel")], doc=doc)


def test_a_symbol_that_does_not_name_its_device_back_is_no_mirror() -> None:
    doc = _doc()
    _block(doc, "Sm", "20").set("DvH", "16")
    report = set_labels(doc, [KEYPAD])
    assert report["labels"] == [
        {"kind": "Dv", "handle": 11, "field": "Nm", "before": "K-01 Keypad", "after": "K-01 [265 Keypad]"}
    ]
