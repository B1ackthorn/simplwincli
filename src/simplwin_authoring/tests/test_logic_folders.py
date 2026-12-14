import re

import pytest

from simplwin_authoring.engine import AuthoringError
from simplwin_authoring.logic_folders import list_logic, organize_logic
from smw_parser.parse_smw import RawDocument

_STRUCTURAL = re.compile(r"PrH|mC|C[0-9]+")


def _sm(handle, smc, nm, *, parent=None, label=None, children=(), extra=()):
    lines = ["ObjTp=Sm", f"H={handle}", f"SmC={smc}", f"Nm={nm}", "ObjVer=1", "SmVr=1234"]
    if parent is not None:
        lines.append(f"PrH={parent}")
    lines.append("CF=2")
    if label is not None:
        lines.append(f"Cmn1={label}\\\\")
    lines.extend(extra)
    if children:
        lines.append(f"mC={len(children)}")
        lines.extend(f"C{n}={child}" for n, child in enumerate(children, 1))
    return lines


def _folder(handle, parent, label, children=()):
    return _sm(handle, 156, "SUBSYSTEM", parent=parent, label=label, children=children)


def _symbol(handle, parent, label=None):
    return _sm(handle, 105, "AND", parent=parent, label=label, extra=("n1I=1", "n1O=1", "mI=1", "I1=30", "mO=1", "O1=31"))


def _doc(*blocks):
    text = "".join("[\r\n" + "".join(line + "\r\n" for line in block) + "]\r\n" for block in blocks)
    return RawDocument.parse_bytes(text.encode("latin-1"))


def _vendor(overrides=None, root_children=(10, 11, 12, 13)):
    """Device tree at H=1, Logic at H=4: Hall(20, 21), Lobby(22), a symbol and an empty Spare folder."""
    blocks = {
        1: _sm(1, 157, "Central Control Modules", children=(6,)),
        4: _sm(4, 156, "Logic", children=root_children),
        6: _sm(6, 7051, "Cresnet Devices", parent=1, label="Cresnet"),
        10: _folder(10, 4, "Hall", (20, 21)),
        11: _folder(11, 4, "Lobby", (22,)),
        12: _symbol(12, 4, "Panel bridge"),
        13: _folder(13, 4, "Spare"),
        20: _symbol(20, 10),
        21: _symbol(21, 10),
        22: _symbol(22, 11),
    }
    blocks.update(overrides or {})
    header = ["ObjTp=Hd", "SmVr=1234"]
    signal = ["ObjTp=Sg", "H=30", "Nm=go", "SgTp=1"]
    return _doc(header, *(block for block in blocks.values() if block), signal)


def _sms(doc):
    return {int(block.get("H")): block for block in doc.blocks if block.obj_type == "Sm"}


def _children(block):
    return [int(block.get(f"C{n}")) for n in range(1, int(block.get("mC") or 0) + 1)]


def _dfs(doc, root=4, originals=None):
    sms, order, stack = _sms(doc), [], [root]
    while stack:
        handle = stack.pop()
        if originals is None or handle in originals:
            order.append(handle)
        stack.extend(reversed(_children(sms[handle])))
    return order


def _assert_preserved(before, after):
    """Every original block keeps its relative order and every non-structural field. Raw sibling order follows C."""
    old, new = _sms(before), _sms(after)
    assert _dfs(after, originals=set(old)) == _dfs(before)
    positions = {int(b.get("H")): i for i, b in enumerate(after.blocks) if b.obj_type == "Sm"}
    original_blocks = [b for b in after.blocks if b.obj_type != "Sm" or int(b.get("H")) in old]
    assert [b.pairs for b in original_blocks if b.obj_type != "Sm"] == [b.pairs for b in before.blocks if b.obj_type != "Sm"]
    assert [int(b.get("H")) for b in original_blocks if b.obj_type == "Sm"] == list(old)
    for handle, block in old.items():
        keep = [(k, v) for k, v in block.pairs if not _STRUCTURAL.fullmatch(k) and k != "Cmn1"]
        assert [(k, v) for k, v in new[handle].pairs if not _STRUCTURAL.fullmatch(k) and k != "Cmn1"] == keep
    for handle in _dfs(after):
        kids = _children(new[handle])
        assert [positions[k] for k in kids] == sorted(positions[k] for k in kids)
        assert all(new[k].get("PrH") == str(handle) for k in kids)
    assert RawDocument.parse_bytes(after.to_bytes()).to_bytes() == after.to_bytes()


def test_list_logic_describes_root_and_folder_children():
    doc = _vendor()
    page = list_logic(doc)
    assert page == {
        "logic_root": 4,
        "parent_handle": 4,
        "total": 4,
        "children": [
            {"handle": 10, "kind": "folder", "name": "SUBSYSTEM", "label": "Hall", "child_count": 2},
            {"handle": 11, "kind": "folder", "name": "SUBSYSTEM", "label": "Lobby", "child_count": 1},
            {"handle": 12, "kind": "symbol", "name": "AND", "label": "Panel bridge", "child_count": 0},
            {"handle": 13, "kind": "folder", "name": "SUBSYSTEM", "label": "Spare", "child_count": 0},
        ],
        "next_offset": None,
    }
    assert [c["handle"] for c in list_logic(doc, 10)["children"]] == [20, 21]


def test_list_logic_pages_eighty_children():
    handles = tuple(range(10, 95))
    doc = _doc(_sm(1, 156, "Logic", children=handles), *(_symbol(h, 1) for h in handles))
    first = list_logic(doc)
    assert (first["logic_root"], first["total"], len(first["children"]), first["next_offset"]) == (1, 85, 80, 80)
    second = list_logic(doc, offset=80)
    assert [c["handle"] for c in second["children"]] == list(range(90, 95)) and second["next_offset"] is None
    for kwargs, message in (
        ({"offset": 86}, "past the 85 children"),
        ({"offset": True}, "offset"),
        ({"offset": -1}, "offset"),
        ({"parent_handle": True}, "positive integer"),
        ({"parent_handle": 10}, "not a folder"),
    ):
        with pytest.raises(AuthoringError, match=message):
            list_logic(doc, **kwargs)


def test_list_logic_refuses_device_tree_parents():
    with pytest.raises(AuthoringError, match="not a folder in the Logic tree"):
        list_logic(_vendor(), 1)


def test_groups_wrap_rooms_and_group_inside_them_in_one_plan():
    before, doc = _vendor(), _vendor()
    result = organize_logic(doc, {"groups": [
        {"first": 10, "last": 11, "path": ["Rooms", "Floor 1"]},
        {"first": 20, "last": 21, "path": ["Audio"]},
    ]})
    assert result == {
        "logic_root": 4,
        "folders": [
            {"handle": 23, "parent_handle": 4, "label": "Rooms", "created": True},
            {"handle": 24, "parent_handle": 23, "label": "Floor 1", "created": True},
            {"handle": 25, "parent_handle": 10, "label": "Audio", "created": True},
        ],
        "moved": 4,
        "group_handles": [24, 25],
        "folder_handles": [],
        "renamed": 0,
        "commented": 0,
    }
    sms = _sms(doc)
    assert sms[23].pairs == [
        ("ObjTp", "Sm"), ("H", "23"), ("SmC", "156"), ("Nm", "SUBSYSTEM"), ("ObjVer", "1"), ("SmVr", "1234"),
        ("PrH", "4"), ("CF", "2"), ("Cmn1", "Rooms\\\\"), ("mC", "1"), ("C1", "24"),
    ]
    assert [_children(sms[h]) for h in (4, 23, 24, 10, 25)] == [[23, 12, 13], [24], [10, 11], [25], [20, 21]]
    order = [int(b.get("H")) for b in doc.blocks if b.obj_type == "Sm"]
    assert order == [1, 4, 6, 23, 24, 10, 11, 12, 13, 25, 20, 21, 22]
    _assert_preserved(before, doc)


def test_adjacent_groups_sharing_a_prefix_coalesce():
    before, doc = _vendor(), _vendor()
    result = organize_logic(doc, {"groups": [
        {"first": 11, "path": ["Rooms", "Lobby"]},
        {"first": 10, "path": ["Rooms", "Hall"]},
        {"first": 12, "path": ["Rooms"]},
    ]})
    assert [(f["handle"], f["parent_handle"], f["label"]) for f in result["folders"]] == [
        (23, 4, "Rooms"), (24, 23, "Hall"), (25, 23, "Lobby"),
    ]
    sms = _sms(doc)
    assert _children(sms[4]) == [23, 13] and _children(sms[23]) == [24, 25, 12]
    assert result["moved"] == 3
    _assert_preserved(before, doc)


def test_template_and_folders_create_then_reuse():
    before, doc = _vendor(), _vendor()
    layout = {"template": "standard", "folders": [["Locations", "Lobby"], ["spare"]]}
    first = organize_logic(doc, layout)
    assert [(f["label"], f["parent_handle"], f["created"]) for f in first["folders"]] == [
        ("System", 4, True), ("Components", 4, True), ("Sources", 4, True), ("Locations", 4, True),
        ("Interfaces", 4, True), ("Lobby", 26, True), ("Spare", 4, False),
    ]
    assert first["folders"][-1]["handle"] == 13 and first["moved"] == 0
    sms = _sms(doc)
    assert _children(sms[4]) == [10, 11, 12, 13, 23, 24, 25, 26, 27]
    assert sms[27].get("mC") is None and _children(sms[26]) == [28]
    assert [b.obj_type for b in doc.blocks][-1] == "Sg"
    _assert_preserved(before, doc)
    again = organize_logic(doc, layout)
    assert not any(f["created"] for f in again["folders"])
    assert len(_sms(doc)) == len(sms)


def test_equal_leaf_names_resolve_to_the_requested_room_in_input_order():
    doc = _vendor()
    paths = [["Hall", "Local HDMI"], ["Lobby", "Local HDMI"], ["Hall", "Local HDMI"]]
    report = organize_logic(doc, {"template": "standard", "folders": paths})
    a, b, c = report["folder_handles"]
    assert a == c != b
    assert _sms(doc)[a].get("PrH") == "10"
    assert _sms(doc)[b].get("PrH") == "11"
    reuse = organize_logic(doc, {"folders": paths[::-1]})
    assert reuse["folder_handles"] == [c, b, a]


def test_missing_root_version_uses_header_only_when_unambiguous():
    root = [line for line in _sm(4, 156, "Logic") if not line.startswith("SmVr=")]
    doc = _doc(["ObjTp=Hd", "SmVr=1234"], root)
    result = organize_logic(doc, {"folders": [["Startup"]]})
    assert _sms(doc)[result["folder_handles"][0]].get("SmVr") == "1234"
    for header in (["ObjTp=Hd"], ["ObjTp=Hd", "SmVr=1", "SmVr=2"]):
        with pytest.raises(AuthoringError, match="SmVr"):
            organize_logic(_doc(header, root), {"template": "standard"})


def test_listing_caps_the_text_in_each_row():
    doc = _vendor({12: _sm(12, 105, "A" * 1024, parent=4, label="é" * 200)})
    listed = list_logic(doc)["children"][2]
    assert listed["truncated"] and len(listed["name"]) == len(listed["label"]) == 126


def test_template_reuses_a_folder_grouped_in_the_same_plan():
    doc = _vendor()
    result = organize_logic(doc, {"template": "standard", "groups": [{"first": 10, "last": 11, "path": ["Locations"]}]})
    locations = [f for f in result["folders"] if f["label"] == "Locations"]
    assert len(locations) == 1 and _children(_sms(doc)[locations[0]["handle"]]) == [10, 11]


def test_minimal_logic_root_at_handle_one():
    before = _doc(_sm(1, 156, "Logic", children=(20,)), _symbol(20, 1))
    doc = _doc(_sm(1, 156, "Logic", children=(20,)), _symbol(20, 1))
    result = organize_logic(doc, {"groups": [{"first": 20, "path": ["Logic Block"]}]})
    assert result["logic_root"] == 1 and _children(_sms(doc)[1]) == [21]
    assert _dfs(doc, root=1, originals={1, 20}) == _dfs(before, root=1)


def test_labels_edit_folder_comment_and_keep_its_terminator():
    before, doc = _vendor(), _vendor()
    result = organize_logic(doc, {"labels": [{"handle": 10, "text": "Café – Hall"}, {"handle": 11, "text": "Lobby"}]})
    assert result["renamed"] == 1 and result["moved"] == 0 and result["folders"] == []
    assert _sms(doc)[10].get("Cmn1") == "Caf\xe9 \x96 Hall\\\\"
    assert b"Cmn1=Caf\xe9 \x96 Hall\\\\\r\n" in doc.to_bytes()
    assert list_logic(doc)["children"][0]["label"] == "Café – Hall"
    _assert_preserved(before, doc)


@pytest.mark.parametrize(
    ("layout", "message"),
    [
        ([], "JSON object"),
        ({}, "no action"),
        ({"groups": [], "folders": []}, "no action"),
        ({"bogus": 1, "template": "standard"}, "unknown field"),
        ({"groups": "x"}, "must be a list"),
        ({"template": "fancy"}, "template must be one of"),
        ({"template": None}, "template must be one of"),
        ({"groups": [{"first": True, "path": ["X"]}]}, "positive integer"),
        ({"groups": [{"first": 10, "last": 11.0, "path": ["X"]}]}, "positive integer"),
        ({"groups": [{"first": 10, "path": ["X"], "extra": 1}]}, "unknown \\['extra'\\]"),
        ({"groups": [{"first": 10}]}, "missing \\['path'\\]"),
        ({"groups": [{"first": 10, "last": 20, "path": ["X"]}]}, "not a sibling"),
        ({"groups": [{"first": 11, "last": 10, "path": ["X"]}]}, "before first"),
        ({"groups": [{"first": 4, "path": ["X"]}]}, "not a child in the Logic tree"),
        ({"groups": [{"first": 6, "path": ["X"]}]}, "not a child in the Logic tree"),
        ({"groups": [{"first": 10, "last": 11, "path": ["A"]}, {"first": 11, "last": 12, "path": ["B"]}]}, "overlaps"),
        ({"groups": [{"first": 10, "path": ["A"]}, {"first": 11, "path": ["B"]}, {"first": 12, "path": ["a"]}]},
         "non-contiguous"),
        ({"groups": [{"first": 12, "path": ["hall"]}]}, "collides with sibling H=10"),
        ({"groups": [{"first": 12, "last": 13, "path": ["Rooms"]}], "labels": [{"handle": 10, "text": "Rooms"}]},
         "collides"),
        ({"labels": [{"handle": 10, "text": "Lobby"}]}, "collides with sibling H=11"),
        ({"labels": [{"handle": 4, "text": "X"}]}, "Logic root label"),
        ({"labels": [{"handle": 12, "text": "X"}]}, "already has a symbol comment"),
        ({"labels": [{"handle": 6, "text": "X"}]}, "outside Logic"),
        ({"labels": [{"handle": 10, "text": "X"}, {"handle": 10, "text": "Y"}]}, "relabelled twice"),
        ({"labels": [{"handle": 10, "text": "A\\B"}]}, "backslash"),
        ({"labels": [{"handle": 10, "text": "A\r\nmC=0"}]}, "printable single-line"),
        ({"labels": [{"handle": 10, "text": " Hall"}]}, "surrounding spaces"),
        ({"labels": [{"handle": 10, "text": "x" * 127}]}, "1-126 characters"),
        ({"labels": [{"handle": 10, "text": "Hall → Lobby"}]}, "Windows-1252"),
        ({"folders": [[]]}, "list of 1-8"),
        ({"folders": [["x"] * 9]}, "list of 1-8"),
        ({"folders": ["Locations"]}, "list of 1-8"),
        ({"folders": [["Ok"]] * 65}, "at most 64"),
    ],
)
def test_refusals_leave_the_document_unchanged(layout, message):
    doc = _vendor()
    original = doc.to_bytes()
    with pytest.raises(AuthoringError, match=message):
        organize_logic(doc, layout)
    assert doc.to_bytes() == original


def test_labels_fill_missing_comments_and_missing_folder_labels():
    doc = _vendor({10: _folder(10, 4, None, (20, 21))})
    layout = {"labels": [{"handle": 10, "text": "Hall"}, {"handle": 20, "text": "Entry request"}]}
    result = organize_logic(doc, layout)
    assert result["renamed"] == result["commented"] == 1
    for handle, text, following in ((10, "Hall", "mC"), (20, "Entry request", "mI")):
        pairs = _sms(doc)[handle].pairs
        assert pairs[pairs.index(("Cmn1", text + "\\\\")) + 1][0] == following
    saved = doc.to_bytes()
    again = organize_logic(doc, layout)
    assert again["commented"] == again["renamed"] == 0
    assert saved == doc.to_bytes()


def test_device_and_ambiguous_children_cannot_be_grouped():
    for job in (_vendor({20: _sm(20, 1, "Device", parent=10, extra=("DvH=4",))}),
                _vendor({10: _folder(10, 4, "Hall", (21, 20))}),
                _vendor({10: _sm(10, 157, "Slots", parent=4, children=(20, 21))})):
        source = job.to_bytes()
        with pytest.raises(AuthoringError):
            organize_logic(job, {"groups": [{"first": 20, "path": ["New"]}]})
        assert job.to_bytes() == source


def test_ambiguous_folder_path_and_multiline_label_refuse():
    doc = _vendor({14: _folder(14, 4, "SPARE")}, root_children=(10, 11, 12, 13, 14))
    with pytest.raises(AuthoringError, match="matches folders \\[13, 14\\]"):
        organize_logic(doc, {"folders": [["Spare"]]})
    multiline = _vendor({10: _sm(10, 156, "SUBSYSTEM", parent=4, extra=("Cmn1=one\\two\\\\",), children=(20, 21))})
    with pytest.raises(AuthoringError, match="no single-line label"):
        organize_logic(multiline, {"labels": [{"handle": 10, "text": "Hall"}]})


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({11: _folder(11, 4, "Lobby", (22, 10))}, "listed twice"),
        ({11: _folder(11, 4, "Lobby", (22, 20))}, "listed twice"),
        ({21: _symbol(21, 11)}, "PrH does not name"),
        ({10: _folder(10, 4, "Hall", (20,))}, "no C list includes it"),
        ({10: _folder(10, 4, "Hall", (20, 21, 99))}, "missing child H=99"),
        ({10: _folder(10, 4, "Hall", (20, 21))[:-1]}, "C1..C2 directly after mC"),
        ({10: [*_folder(10, 4, "Hall", (20, 21)), "C3=22"]}, "C1..C2 directly after mC"),
        ({10: [*_folder(10, 4, "Hall"), "mC=999999", "C1=20"]}, "plausible count"),
        ({13: _sm(13, 156, "Logic", children=())}, "exactly one Logic root"),
        ({12: _symbol(11, 4)}, "duplicate Sm handle"),
    ],
)
def test_malformed_logic_trees_refuse(overrides, message):
    doc = _vendor(overrides)
    with pytest.raises(AuthoringError, match=message):
        list_logic(doc)
    with pytest.raises(AuthoringError, match=message):
        organize_logic(doc, {"template": "standard"})


def _spare_doc(name="Future", pins=("I1=30",), *, extra=(), signal_fields=(), other="Other"):
    return _doc(
        ["ObjTp=Hd", "SmVr=1234", "S0Nd=1"],
        _sm(4, 156, "Logic", children=(10,)),
        _sm(10, 105, "Gate", parent=4, extra=pins),
        ["ObjTp=Sg", "H=30", "Nm=" + name, *signal_fields],
        ["ObjTp=Sg", "H=31", "Nm=" + other],
        *extra,
    )


@pytest.mark.parametrize("kind", [(), ("SgTp=2",), ("SgTp=4",)])
def test_marking_a_spare_only_prefixes_its_name(kind):
    doc = _spare_doc("Caf\xe9 \x96 Future\x85", signal_fields=kind)
    before = doc.to_bytes()
    result = organize_logic(doc, {"spare_signals": [{"handle": 30, "name": "Café – Future…"}]})
    assert result["spare_signals"] == [{
        "handle": 30, "before": "Café – Future…", "after": "//Café – Future…",
        "owner": "Sm", "owner_handle": "10", "pin": "I1", "missing": "driver",
    }]
    assert doc.to_bytes() == before.replace(b"Nm=Caf", b"Nm=//Caf")


def test_spare_on_a_device_and_combined_folder_request():
    doc = _spare_doc(pins=(), extra=(["ObjTp=Dv", "H=7", "O5=30"],))
    result = organize_logic(doc, {"folders": [["Sources"]], "spare_signals": [{"handle": 30, "name": "Future"}]})
    assert result["folders"][0]["label"] == "Sources"
    assert result["spare_signals"] == [{
        "handle": 30, "before": "Future", "after": "//Future",
        "owner": "Dv", "owner_handle": "7", "pin": "O5", "missing": "destination",
    }]


@pytest.mark.parametrize(("kwargs", "match"), [
    ({"pins": ()}, "no pin"),
    ({"pins": ("I1=30", "O1=30")}, "exactly one"),
    ({"pins": ("O1=30", "O2=30")}, "exactly one"),
    ({"pins": ("I1=30", "I2=30")}, "exactly one"),
    ({"pins": ("I1=30", "I1=31")}, "unambiguous"),
    ({"pins": ("I1=030",)}, "unambiguous"),
    ({"pins": ("I01=30",)}, "unambiguous"),
    ({"pins": (), "extra": (["ObjTp=Dv", "O1=30"],)}, "unambiguous"),
    ({"pins": (), "extra": (["ObjTp=Dv", "H=2", "H=3", "O1=30"],)}, "unambiguous"),
    ({"extra": (["ObjTp=Dv", "H=20", "O3=30"],)}, "exactly one"),
    ({"other": "//fUtUrE"}, "collision"),
    ({"other": "FUTURE"}, "collision"),
    ({"signal_fields": ("Nm=Future",)}, "does not match"),
    ({"signal_fields": ("H=30",)}, "ambiguous"),
    ({"signal_fields": ("SgTp=31",)}, "reserved"),
    ({"signal_fields": ("SgTp=2", "SgTp=4")}, "unsupported"),
    ({"name": "//Future"}, "prefixed"),
    ({"name": "[~UNUSED~]"}, "reserved"),
    ({"name": "__digital_reserved__"}, "reserved"),
    ({"name": "local"}, "reserved"),
    ({"name": "1"}, "reserved"),
    ({"name": "x" * 254}, "printable"),
])
def test_do_not_suppress_an_ambiguous_or_connected_signal(kwargs, match):
    doc = _spare_doc(**kwargs)
    before = doc.to_bytes()
    item = {"handle": 30, "name": kwargs.get("name", "Future")}
    with pytest.raises(AuthoringError, match=match):
        organize_logic(doc, {"folders": [["New"]], "spare_signals": [item]})
    assert doc.to_bytes() == before


@pytest.mark.parametrize("spares", [
    None, [], True, [False], [{}], [{"handle": True, "name": "Future"}],
    [{"handle": 30, "name": 42}], [{"handle": 30, "name": "Wrong"}],
    [{"handle": 99, "name": "Future"}], [{"handle": 30, "name": "Future", "all": True}],
    [{"handle": 30, "name": "Future"}] * 2, [{"handle": 30, "name": "Future"}] * 257,
    [{"handle": 30, "name": "Future"}, {"handle": 31, "name": "Other"}],
])
def test_bad_spare_request_is_atomic(spares):
    doc = _spare_doc()
    before = doc.to_bytes()
    with pytest.raises(AuthoringError):
        organize_logic(doc, {"spare_signals": spares})
    assert doc.to_bytes() == before
