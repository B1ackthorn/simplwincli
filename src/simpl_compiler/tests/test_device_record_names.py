"""Device record names on a synthetic device tree, symbol library and device library."""

from __future__ import annotations

import pytest

from simpl_compiler.dataset import snapshot
from simpl_compiler.table_route import devices, flatten, tables
from simpl_compiler.table_route.io_library import parse_io_library
from simpl_compiler.table_route.library import parse_library

CONTROL_SYSTEM = 2
DEVICE_ROOT = 30
EMPTY_METHODS = b"[General]\nNumMethods=1\n[BEGIN]\n[END]\n"


def _entry(kind: str, **pairs) -> str:
    return "[BEGIN]\n  ObjTp=" + kind + "\n" + "".join(f"  {key}={value}\n" for key, value in pairs.items()) + "[END]\n"


LIBRARY = (
    _entry("FSgntr", RelVrs=9001)
    + _entry("ProgramTree", Name="Racks", Code=1, Tag="Rack")
    + _entry("Symbol", Name="Logic Root", Code=905, **{"Smpl-C": 7}, AllowChild="Yes")
    + _entry("Symbol", Name="Device Root", Code=910, **{"Smpl-C": 7})
    + _entry("Symbol", Name="Unit", Code=920, CompilerCode6=-50)
    + _entry("Symbol", Name="Part", Code=921)
    + _entry("Symbol", Name="Homed", Code=922, CompilerCode6=-50, ProgramTree="Racks")
    + _entry("Symbol", Name="Lamp Unit", Code=923, CompilerCode6=-50, DeviceCode=101)
    + _entry("Symbol", Name="Far End", Code=924, CompilerCode6=-50, RelocateChildrenEx=1)
)

IODEV = (
    _entry("Slot", Name="Bay", Code=10, Label="Bay")
    + _entry("Slot", Name="Wire", Code=11, Label="Wire", AddressFormat="HEX")
    + _entry("Slot", Name="Lamp", Code=12, Label="Lamp")
    + _entry("Slot", Name="Plain", Code=13)
    + _entry("IoDevice", Name="Frame", Code=100)
    + _entry("IoDevice", Name="Lamp Unit", Code=101, Occupy1="Lamp", Occupy2="Wire")
    + _entry("IoDevice", Name="Bare", Code=102)
    + _entry("IoDevice", Name="Plain Unit", Code=103, Occupy1="Plain")
    + _entry("IoDevice", Name="Twisted", Code=104, Occupy1="Wire", IsHDBT="True")
    + _entry("IoDevice", Name="Lost", Code=105, Occupy1="Nowhere")
    + _entry("IoDevice", Name="Net", Code=106, Occupy1="Bay", NetDevice="ethernet")
    + _entry(
        "IoDevice",
        Name="Matrix",
        Code=110,
        Occupy1="Wire",
        RequiresOverrides="True",
        RelocationRole="dmoutputmaster",
        MaxSlots=3,
        StreamParent1="True",
        OverrideLabel1="Feed",
        OverrideStart1=1,
        OverrideEnd1=1,
        StreamParent2="true",
        OverrideLabel2="Lines",
        OverrideStart2=1,
        OverrideEnd2=4,
        StreamParent3="True",
        OverrideLabel3="Pairs",
        OverrideStart3=5,
        OverrideEnd3=6,
    )
    + _entry("IoDevice", Name="Blade", Code=111, Occupy1="Bay", RequiresOverrides="TRUE", RelocationRole="dmoutputmaster")
    + _entry("IoDevice", Name="Far End", Code=112, Occupy1="Wire", RelocationRole="dmendpoint")
    # The fourth slot lies beyond the stated count, so it gives no label.
    + _entry("IoDevice", Name="Short", Code=113, Occupy1="Wire", MaxSlots=1, StreamParent2="True", OverrideLabel2="Gone", OverrideStart2=1, OverrideEnd2=1)
)


def _block(**pairs) -> str:
    return "[\r\n" + "".join(f"{key}={value}\r\n" for key, value in pairs.items()) + "]\r\n"


class _Source:
    """A device tree: each device sits in a slot block of its own, numbered a hundred above it."""

    def __init__(self) -> None:
        self.devices: dict[int, dict] = {CONTROL_SYSTEM: {"ObjTp": "Dv", "Nm": "Frame", "H": CONTROL_SYSTEM, "PrH": 1, "DvC": 100, "Ad": "00"}}
        self.symbols: dict[int, dict] = {
            1: {"ObjTp": "Sm", "H": 1, "SmC": 905, "Nm": "Logic"},
            DEVICE_ROOT: {"ObjTp": "Sm", "H": DEVICE_ROOT, "SmC": 910, "Nm": "Devices"},
        }
        self.listed: dict[int, list[int]] = {CONTROL_SYSTEM: [], 1: [], DEVICE_ROOT: []}
        self.held: dict[int, dict[int, int]] = {CONTROL_SYSTEM: {}}

    def device(self, handle: int, holder: int, place: int, slot_class: int, address: str, code: int | None, symbol: int = 920, beneath: int | None = None) -> int:
        slot = handle + 100
        self.devices[slot] = {"ObjTp": "Dv", "Nm": "Slot", "H": slot, "PrH": holder, "SlC": slot_class, "DvF": "Sl", "Ad": address, "mC": 1, "C1": handle}
        self.devices[handle] = {"ObjTp": "Dv", "Nm": "Device", "H": handle, "PrH": slot, "Ad": address, "SmH": handle}
        if code is not None:
            self.devices[handle]["DvC"] = code
        self.held.setdefault(holder, {})[place] = slot
        self.held[handle] = {}
        above = beneath if beneath is not None else (DEVICE_ROOT if holder == CONTROL_SYSTEM else holder)
        self.symbols[handle] = {"ObjTp": "Sm", "H": handle, "SmC": symbol, "DvH": handle, "PrH": above}
        self.listed[above].append(handle)
        self.listed[handle] = []
        return handle

    def part(self, handle: int, above: int) -> int:
        self.symbols[handle] = {"ObjTp": "Sm", "H": handle, "SmC": 921, "PrH": above}
        self.listed[above].append(handle)
        self.listed[handle] = []
        return handle

    def document(self) -> flatten.Document:
        text = _block(ObjTp="Hd", S0Nd=1, S1Nd=2, SLNd=3)
        for handle, pairs in self.devices.items():
            held = self.held.get(handle, {})
            if held:
                pairs = {**pairs, "mC": max(held), **{f"C{place}": slot for place, slot in sorted(held.items())}}
            text += _block(**pairs)
        for handle, pairs in self.symbols.items():
            listed = self.listed[handle]
            text += _block(**pairs, mC=len(listed), **{f"C{index}": child for index, child in enumerate(listed, 1)})
        return flatten.document_from_bytes("synthetic.smw", text.encode("latin-1"))


def _names(source: _Source, given: bool = True, iodev: str = IODEV) -> dict[int, str]:
    document = source.document()
    library = parse_library(LIBRARY.encode("latin-1"))
    io = parse_io_library(iodev.encode("latin-1"))
    found = devices.device_instances(document, library, io, set(flatten._logic_roots(document, library)), given)
    return {item.block.number("H"): item.path for item in found if not item.device.stub}


def _instances(source: _Source):
    document = source.document()
    library = parse_library(LIBRARY.encode("latin-1"))
    io = parse_io_library(IODEV.encode("latin-1"))
    return devices.device_instances(document, library, io, set(flatten._logic_roots(document, library)))


def test_a_device_is_tagged_by_the_first_slot_class_its_own_entry_occupies():
    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "05", 101)
    # The slot is of the class labelled Wire; the device's entry lists the class labelled Lamp first.
    assert _names(source) == {4: "Lamp-05"}


def test_the_symbols_device_stands_in_for_a_block_that_names_none():
    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "05", None, symbol=923)
    assert _names(source) == {4: "Lamp-05"}


def test_a_symbol_without_any_device_takes_the_tag_of_its_program_tree_entry():
    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "05", None, symbol=922)
    assert _names(source) == {4: "Rack-05"}


def test_tags_the_library_fixes_or_leaves_out():
    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "01", 103)
    source.device(5, CONTROL_SYSTEM, 2, 11, "02", 104)
    # An entry that occupies nothing is tagged as an unlabelled class; one whose first class is unknown and a symbol
    # outside the tree keep the slot's label.
    source.device(6, CONTROL_SYSTEM, 3, 11, "03", 102)
    source.device(7, CONTROL_SYSTEM, 4, 11, "04", 105)
    source.device(8, CONTROL_SYSTEM, 5, 13, "05", None)
    assert _names(source) == {4: "Port-01", 5: "Slot-02", 6: "Port-03", 7: "Wire-04", 8: "Slot-05"}


def _matrix() -> _Source:
    """A matrix at Wire 05 that labels the three slots beneath it, with blades two and three deep under the second."""

    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "05", 110)
    source.device(5, 4, 1, 10, "01", 111)
    source.device(6, 5, 1, 10, "01", 111)
    source.device(7, 4, 2, 10, "02", 111)
    source.device(8, 7, 1, 10, "01", 111)
    source.device(9, 7, 2, 10, "02", 111)
    source.device(10, 9, 1, 10, "01", 111)
    source.device(11, 9, 2, 10, "02", 111)
    source.device(12, 4, 3, 10, "03", 111)
    source.device(13, 12, 1, 10, "01", 111)
    source.device(14, 12, 2, 10, "02", 111)
    source.device(15, 12, 3, 10, "03", 111)
    return source


def test_a_device_that_takes_its_label_from_above_is_named_by_it():
    assert _names(_matrix()) == {
        # The matrix gives labels and takes none.
        4: "Wire-05",
        5: "Feed 1",
        6: "Feed 1",
        7: "Lines 1 - 4",
        8: "Lines 1 - 2",
        9: "Lines 3 - 4",
        10: "Line 3",
        11: "Line 4",
        12: "Pairs 5 - 6",
        13: "Pair 5",
        14: "Pair 6",
        # A third device under a pair has no number of its own.
        15: "",
    }


def test_labels_are_not_given_beyond_three_slots_or_past_the_control_system():
    source = _matrix()
    source.device(16, 11, 1, 10, "01", 111)
    source.device(17, CONTROL_SYSTEM, 2, 10, "06", 111)
    names = _names(source)
    assert names[16] == "" and names[17] == ""


def test_a_slot_beyond_the_stated_count_gives_no_label():
    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "05", 113)
    source.device(5, 4, 2, 10, "02", 111)
    assert _names(source) == {4: "Wire-05", 5: ""}


def test_the_settings_switch_names_devices_in_place_by_tag_and_address():
    names = _names(_matrix(), given=False)
    assert names[5] == "Bay-01" and names[7] == "Bay-02" and names[10] == "Bay-01"


def test_a_symbol_listed_beneath_a_device_is_named_by_its_cut_name_and_position():
    source = _matrix()
    source.part(40, 5)
    source.part(41, 40)
    source.part(42, 4)
    source.part(43, 15)
    names = _names(source)
    # The device's name ends at its first space; a device without a name leaves its symbols numbered alone.
    assert names[40] == "Feed.2" and names[41] == "Feed.2.1" and names[42] == "Wire-05.4" and names[43] == "S-1"


def test_a_moved_device_is_named_by_the_labelled_names_down_to_it():
    source = _Source()
    source.device(3, CONTROL_SYSTEM, 1, 10, "02", 106)
    source.device(4, 3, 1, 11, "05", 110)
    source.device(7, 4, 2, 10, "02", 111)
    source.device(9, 7, 2, 10, "02", 111)
    source.device(10, 9, 1, 10, "01", 111)
    source.device(20, 10, 1, 11, "1A", 112, symbol=924)
    source.part(40, 20)
    for given in (True, False):
        names = _names(source, given)
        assert names[20] == "Wire-05.Lines 1 - 4.Lines 3 - 4.Line 3.Wire-1A"
        # What is listed beneath the moved device is named after the device alone.
        assert names[40] == "Wire-1A.1"
    stub = next(item for item in _instances(source) if item.device.stub)
    assert stub.path == "Wire-1A" and stub.device.label == "Wire"


def test_a_tree_that_never_reaches_the_control_system_is_refused():
    source = _Source()
    source.device(4, CONTROL_SYSTEM, 1, 11, "05", 110)
    source.device(5, 4, 4, 10, "04", 111)
    source.devices[104]["PrH"] = 99
    instance = next(item for item in _instances(source) if item.block.number("H") == 5)
    assert instance.device.problems == ["device-name-underived: no control system above device 5"]


@pytest.mark.parametrize(
    "depth, place, above, first, last, expected",
    [
        (1, 9, 0, 3, 3, "Lines 3"),
        (1, 9, 0, 3, 8, "Lines 3 - 8"),
        (2, 1, 0, 3, 3, "Lines 3"),
        (2, 1, 0, 3, 4, "Line 3"),
        (2, 2, 0, 3, 4, "Line 4"),
        (2, 3, 0, 3, 4, ""),
        (2, 1, 0, 1, 8, "Lines 1 - 2"),
        (2, 2, 0, 1, 8, "Lines 5 - 8"),
        (2, 2, 0, 1, 7, "Lines 4 - 7"),
        (2, 3, 0, 1, 8, ""),
        (3, 2, 1, 4, 4, "Line 4"),
        (3, 2, 1, 1, 8, "Line 2"),
        (3, 2, 2, 1, 8, "Line 6"),
        (3, 1, 3, 1, 8, ""),
        (4, 1, 1, 1, 8, ""),
    ],
)
def test_given_label_forms(depth, place, above, first, last, expected):
    assert devices.given_label(depth, place, above, "Lines", first, last) == expected
    assert devices.given_label(1, 1, 0, "Bus", 2, 2) == "Bus 2" and devices.given_label(3, 1, 1, "Bus", 2, 3) == "Bu 2"


@pytest.mark.parametrize(
    "above, expected",
    [("Wire-05", "Wire-05.2"), ("Feed 1", "Feed.2"), (" Feed", " Feed.2"), ("In/Out 3", "Out.2"), ("ab*cdef", "def.2"), ("a/b", "S-2"), ("", "S-2")],
)
def test_listed_name_cuts(above, expected):
    assert devices.listed_name(above, 2) == expected


@pytest.mark.parametrize(
    "settings, expected",
    [
        (b"", True),
        (b"[LGCMCVTBIN]\r\n;WriteSymbolNameUsingOverride=FALSE\r\n", True),
        (b"[LGCMCVTBIN]\r\nWriteSymbolNameUsingOverride=FALSE\r\n", False),
        (b"[lgcmcvtbin]\r\n writesymbolnameusingoverride = \"true\" \r\n", True),
        (b"[LGCMCVTBIN]\r\nWriteSymbolNameUsingOverride=Yes\r\n", False),
        # Another compiler's section does not decide, and the first statement in the right one does.
        (b"[RLCMCVTBIN]\r\nWriteSymbolNameUsingOverride=FALSE\r\n[LGCMCVTBIN]\r\nOther=1\r\n", True),
        (b"[LGCMCVTBIN]\r\nWriteSymbolNameUsingOverride=FALSE\r\nWriteSymbolNameUsingOverride=TRUE\r\n", False),
    ],
)
def test_the_settings_state_whether_given_labels_name_devices(settings, expected):
    assert devices.given_names(settings) is expected


def test_the_table_set_carries_the_settings_switch():
    blobs = {
        snapshot.SYMLIB2_ROLE: LIBRARY.encode("latin-1"),
        snapshot.IODEV_ROLE: IODEV.encode("latin-1"),
        snapshot.INS_G6_ROLE: EMPTY_METHODS,
        snapshot.OUTS_G6_ROLE: EMPTY_METHODS,
        snapshot.PARM_G6_ROLE: EMPTY_METHODS,
        snapshot.CVT_CONFIG_ROLE: b"[VERSION]\r\nVersion=22\r\n[LGCMCVTBIN]\r\nWriteSymbolNameUsingOverride=FALSE\r\n",
    }
    assert tables.from_bytes(blobs, snapshot.SYMLIB2_ROLE).given_names is False
    blobs[snapshot.CVT_CONFIG_ROLE] = b"[VERSION]\r\nVersion=22\r\n"
    assert tables.from_bytes(blobs, snapshot.SYMLIB2_ROLE).given_names is True
