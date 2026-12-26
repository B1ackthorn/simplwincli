"""An empty program is created from synthetic definition tables that share no model, slot or tree name with the vendor's."""

from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import json
from zipfile import ZipFile

import pytest

from simpl_compiler import project_build
from simpl_compiler.dataset import snapshot as snap
from simpl_compiler.tests.table_route_fixtures import ROLE_PATHS, TABLE_BYTES
from simplwin_assets import AssetRef, AssetSnapshot, AssetStore
from simplwin_authoring import program_creation as creation
from simplwin_authoring.contracts import InsertDeviceOperationV20
from simplwin_authoring.device_insertion import insert_ethernet_device
from simplwin_catalog.device_construction import DeviceConstructionError
from simplwin_catalog.tests.test_device_construction import DEVICE, SYMBOL, _table
from simplwin_project.adopt import adopt_program_project
from smw_parser.device_tree import ethernet_devices
from smw_parser.parse_smw import RawDocument
from smw_parser.roundtrip_lint import lint_roundtrip

VERSIONS = creation.EditorVersions("9.1234.56", "6.7", "8.9")
TABLES = ("synthetic/programming-tables", "1.0")
GATES = {"integrity": "passed", "provenance": "passed", "license": "passed"}

SLOTS = (
    {"ObjTp": "Slot", "Name": "RackBay", "Code": "1", "Transport": "Processor"},
    {"ObjTp": "Slot", "Name": "OptionBay", "Code": "2", "ObjVer": "3"},
    {"ObjTp": "Slot", "Name": "BuiltIn", "Code": "3", "Fixed": "Yes"},
    {"ObjTp": "Slot", "Name": "NotUsed", "Code": "4", "AddressFormat": "HEX"},
    # Device insertion knows its slots by this name and code.
    {"ObjTp": "Slot", "Name": "P4Ethernet", "Code": "565", "AddressFormat": "HEX", "Transport": "Ethernet"},
    {"ObjTp": "Slot", "Name": "Wire_Port", "Code": "6", "AddressFormat": "DECIMALCOMPM1", "Transport": "COM",
     "Property1": "Baud,9600,9600,19200,", "Property2": "Parity,N,N,E,"},
    {"ObjTp": "Slot", "Name": "ContactPort", "Code": "7", "Fixed": "Yes"},
    {"ObjTp": "Slot", "Name": "ZeroBased", "Code": "8", "AddressFormat": "HEXM1"},
    {"ObjTp": "Slot", "Name": "Supply", "Code": "9", "AddressFormat": "None", "AllowChild": "Yes"},
)
RACK = {"ObjTp": "IoDevice", "Name": "SP-9", "Code": "100", "ObjVer": "4", "Occupy1": "RackBay", "SMWRev": "9.05.00", "TIORev": "70",
        "FirmwareName": "SP-9", "MaxSlots": "5", "Expand1": "OptionBay", "Expand3": "BuiltIn", "Fixed3": "SP-9 Net", "Expand4": "BuiltIn",
        "Fixed4": "SP-9 Ports", "Expand5": "NotUsed", "CDSProdLine": "Synthetic", "CDSReleaseStatus": "Beta"}
DEVICES = (
    RACK,
    {"ObjTp": "IoDevice", "Name": "SP-1", "Code": "101", "Occupy1": "RackBay", "MaxSlots": "0"},
    {"ObjTp": "IoDevice", "Name": "SP-9 Net", "Code": "110", "InstanceName": "Network", "Occupy1": "SomethingElse", "SymbolCode": "210",
     "MaxSlots": "4", "Expand1": "NotUsed", "Expand3": "P4Ethernet", "Expand5": "P4Ethernet"},
    {"ObjTp": "IoDevice", "Name": "SP-9 Ports", "Code": "111", "SymbolCode": "211", "SMWRev": "9.10.00", "TIORev": "68", "MaxSlots": "6",
     "Expand1": "Wire_Port", "DefDev1": "Wire Driver", "Expand2": "ContactPort", "Fixed2": "Contact", "Expand4": "ZeroBased", "Expand6": "Supply"},
    {"ObjTp": "IoDevice", "Name": "Contact", "Code": "112", "SymbolCode": "0"},
    {"ObjTp": "IoDevice", "Name": "Wire Driver", "Code": "113", "Occupy1": "Wire_Port", "SymbolCode": "213"},
)
ENVIRONMENTS = (
    {"ObjTp": "CompilerEnv", "RackCode": "100", "CompilerType": "3", "CompilerRackType": "7", "MaxPITSize": "8", "MinSysRev": "1.000.0021", "OpsSuffix": "SP9"},
    {"ObjTp": "CompilerEnv", "RackCode": "101", "CompilerType": "2", "CompilerRackType": "5", "MaxPITSize": "8"},
)
FOLDER = {"ObjTp": "Symbol", "Name": "Branch", "Code": "300", "Smpl-C": "7", "AllowChild": "Yes", "ProgramTree": "Program", "DeviceCode": "0"}
NODE = {"ObjTp": "Symbol", "Name": "Stem", "Code": "301", "Smpl-C": "7", "ProgramTree": "Program", "DeviceCode": "0",
        "MinVariableInputs": "0", "MaxVariableInputs": "9", "MinVariableOutputs": "0", "MaxVariableOutputs": "9",
        "MinVariableParams": "0", "MaxVariableParams": "9"}
SYMBOLS = (
    {"ObjTp": "ProgramTree", "Code": "1", "Name": "Cards", "Tag": "Slot"},
    {"ObjTp": "ProgramTree", "Code": "2", "Name": "Links", "Tag": "ID"},
    {"ObjTp": "ProgramTree", "Code": "4", "Name": "Program", "Tag": "S"},
    FOLDER, NODE,
    {**FOLDER, "Name": "Link Branch", "Code": "302", "ProgramTree": "Links"},
    {"ObjTp": "Symbol", "Name": "Stand-in", "Code": "303", "Smpl-C": "7", "VirtualCnx": "True", "ProgramTree": "Program", "DeviceCode": "0"},
    {"ObjTp": "Symbol", "Name": "Net Card", "Code": "210", "DeviceCode": "110", "Smpl-C": "1", "ProgramTree": "Cards", "CompilerCode6": "-12"},
    {"ObjTp": "Symbol", "Name": "Port Card", "Code": "211", "DeviceCode": "109,111", "Smpl-C": "3", "ProgramTree": "Cards",
     "MinVariableInputs": "2", "MaxVariableInputs": "2", "MinVariableOutputsList2": "1", "MaxVariableOutputsList2": "1", "CompilerCode6": "-12"},
    {"ObjTp": "Symbol", "Name": "Wire Driver", "Code": "213", "DeviceCode": "113", "Smpl-C": "1", "NumFixedInputs": "2", "NumFixedOutputs": "1",
     "MaxVariableInputs": "9", "MaxVariableOutputs": "9", "NumFixedParams": "1", "MaxVariableParams": "9", "Pp1": "41", "CompilerCode6": "-12",
     "Expand": "expand_parameters_with_total_inputs_and_outputs"},
    {"ObjTp": "Dp", "H": "41", "DV": "0Dh"},
)


def _definitions(devices=DEVICES, symbols=SYMBOLS, slots=SLOTS, environments=ENVIRONMENTS, versions=VERSIONS):
    return creation.ProgramDefinitions.from_tables(_table("77", *slots, *devices, *environments), _table("78", *symbols), versions)


def _changed(blocks, name: str, *drop: str, **fields: str):
    assert any(block.get("Name") == name for block in blocks)
    return tuple({k: v for k, v in {**block, **fields}.items() if k not in drop} if block.get("Name") == name else block for block in blocks)


def _blocks(source: bytes, kind: str) -> list[str]:
    return [" ".join(f"{key}={value}" for key, value in block.pairs[1:]) for block in RawDocument.parse_bytes(source).of_type(kind)]


def test_a_program_is_created_block_for_block_from_the_definitions() -> None:
    built = creation.construct_program(_definitions(), "SP-9", "Hall.smw", programmer="A. Writer", system="Hall")
    assert _blocks(built.source, "FSgntr") == ["Sgntr=SimplWindow RelVrs=9.12.56 IntStrVrs=2 MinSMWVrs=9.10.0 MinTIOVrs=70 SavedBy=SMW9.1234.56"]
    assert _blocks(built.source, "Hd") == [
        "CnC=100 CnH=2 S0Nd=1 S1Nd=2 SLNd=3 PrNm=Hall.smw CmVr=3.03 DbVr=6.7 DvcDbVr=8.9 PgmNm=A. Writer CltNm=Hall SmVr=78 DvVr=77 "
        "TpN1=1 TpN2=2 TpN4=4 APg=1 FltTmp=1 FpCS=0 EnType=0 ZeroOnIoOk=0 PIT=Main SGMethod=1 Cmn1=\\\\"]
    assert _blocks(built.source, "Dv") == [
        "Nm=SP-9 H=2 PrH=1 DvC=100 ObjVer=4 DvVr=77 Ad=00 RelStat=Beta ProdLine=Synthetic mC=5 C1=3 C2=4 C3=5 C4=11 C5=22",
        "Nm=OptionBay H=3.4 PrH=2 ObjVer=3 SlC=2 DvF=Sl DvVr=77 Ad=01,02",
        "Nm=BuiltIn H=5 PrH=2 ObjVer=1 SlC=3 DvF=Sl DvVr=77 Ad=03 mC=1 C1=6",
        "Nm=Network H=6 PrH=5 DvC=110 ObjVer=1 SlC=3 DvVr=77 Ad=03 SmH=5 RelStat=Release mC=4 C1=7 C2=8 C3=9 C4=10",
        "Nm=NotUsed H=7.8 PrH=6 ObjVer=1 SlC=4 DvF=Sl DvVr=77 Ad=01,02",
        "Nm=P4Ethernet H=9.10 PrH=6 ObjVer=1 SlC=565 DvF=Sl DvVr=77 Ad=03,04",
        "Nm=BuiltIn H=11 PrH=2 ObjVer=1 SlC=3 DvF=Sl DvVr=77 Ad=04 mC=1 C1=12",
        "Nm=SP-9 Ports H=12 PrH=11 DvC=111 ObjVer=1 SlC=3 DvVr=77 Ad=04 SmH=6 RelStat=Release mC=6 C1=13 C2=15 C3=17 C4=19 C5=20 C6=21",
        "Nm=Wire_Port H=13 PrH=12 ObjVer=1 SlC=6 DvF=Sl DvVr=77 Ad=01 mC=1 C1=14",
        "Nm=Wire Driver H=14 PrH=13 DvC=113 ObjVer=1 SlC=6 DvVr=77 Ad=01 SmH=7 RelStat=Release CmH=1",
        "Nm=ContactPort H=15 PrH=12 ObjVer=1 SlC=7 DvF=Sl DvVr=77 Ad=02 mC=1 C1=16",
        "Nm=Contact H=16 PrH=15 DvC=112 ObjVer=1 SlC=7 DvVr=77 Ad=02 RelStat=Release",
        "Nm=ContactPort H=17 PrH=12 ObjVer=1 SlC=7 DvF=Sl DvVr=77 Ad=03 mC=1 C1=18",
        "Nm=Contact H=18 PrH=17 DvC=112 ObjVer=1 SlC=7 DvVr=77 Ad=03 RelStat=Release",
        "Nm=ZeroBased H=19.20 PrH=12 ObjVer=1 SlC=8 DvF=Sl DvVr=77 Ad=03,04",
        "Nm=Supply H=21 PrH=12 ObjVer=1 SlC=9 DvF=Sl SlF=Ex DvVr=77 Ad=None",
        "Nm=NotUsed H=22 PrH=2 ObjVer=1 SlC=4 DvF=Sl DvVr=77 Ad=05",
    ]
    assert _blocks(built.source, "Cm") == ["H=1 DvH=14 Tis=1 BRt=9600 Pty=N"]
    root = "ObjVer=1 SmVr=78 CF=2"
    assert _blocks(built.source, "Sm") == [
        f"H=1 SmC=301 Nm=Cards {root} n1I=1 n1O=1 mC=2 C1=5 C2=6 mI=1 mO=1 tO=1 mP=1 P1=",
        f"H=2 SmC=301 Nm=Links {root} n1I=1 n1O=1 mI=1 mO=1 tO=1 mP=1 P1=",
        f"H=4 SmC=300 Nm=Program {root}",
        "H=5 SmC=210 Nm=Net Card ObjVer=1 SmVr=78 DvH=6 PrH=1 CF=2 Cmn1=Network",
        "H=6 SmC=211 Nm=Port Card ObjVer=1 SmVr=78 DvH=12 PrH=1 CF=2 n1I=2 Cmn1=SP-9 Ports mC=1 C1=7 mI=2 mO=1 tO=1",
        "H=7 SmC=213 Nm=Wire Driver ObjVer=1 SmVr=78 DvH=14 PrH=6 CF=2 n1I=2 n1O=1 Cmn1=Wire Driver mI=2 mO=1 tO=1 mP=1 P1=0Dh",
    ]
    assert _blocks(built.source, "Sg") == [] and lint_roundtrip(built.source) == []


def test_the_report_names_each_value_no_table_states() -> None:
    built = creation.construct_program(_definitions(), "SP-9", "Hall.smw")
    assert built.report["unproven"] == {
        "variable-list-size": ["4/1"], "slot-address-format": ["4/4", "4/5"], "signature-field": ["RelVrs", "IntStrVrs"],
        "header-field": ["APg", "FltTmp", "FpCS", "EnType", "ZeroOnIoOk", "SGMethod", "PIT"]}
    assert built.report["donor_program_consulted"] is False
    assert built.report["definitions"] == {"device_release": "77", "symbol_release": "78"}
    assert (built.report["devices_constructed"], built.report["symbols_constructed"]) == (6, 6)
    stated = creation.construct_program(_definitions(), "SP-9", "Hall.smw", program_id="Hall_2")
    assert "PIT" not in stated.report["unproven"]["header-field"] and "PIT=Hall_2 " in _blocks(stated.source, "Hd")[0]
    defaulted = _definitions(environments=({**ENVIRONMENTS[0], "DefaultProgramIdTag": "AV"}, ENVIRONMENTS[1]))
    assert "PIT=AV " in _blocks(creation.construct_program(defaulted, "SP-9", "Hall.smw").source, "Hd")[0]


def test_selection_and_creation_repeat_and_the_file_reloads_as_written(tmp_path) -> None:
    definitions = _definitions()
    assert [(item.model, item.code, item.series, item.refusal is None) for item in creation.control_systems(definitions)] == [
        ("SP-1", 101, None, False), ("SP-9", 100, 4, True)]
    assert creation.select_control_system(definitions, "SP-9") == creation.select_control_system(_definitions(), "SP-9")
    path = tmp_path / "Hall.smw"
    built = creation.create_program(definitions, "SP-9", path, dealer="Dealer")
    assert path.read_bytes() == built.source == creation.construct_program(_definitions(), "SP-9", "Hall.smw", dealer="Dealer").source
    assert RawDocument.parse(path).to_bytes() == built.source
    with pytest.raises(FileExistsError):
        creation.create_program(definitions, "SP-9", path)
    assert path.read_bytes() == built.source


@pytest.mark.parametrize(("changes", "code"), [
    ({"devices": (*DEVICES, {**RACK, "Code": "105"})}, "PROGRAM-MODEL-AMBIGUOUS"),
    ({"environments": ENVIRONMENTS[1:]}, "PROGRAM-MODEL-UNSUPPORTED"),
    ({"environments": ({**ENVIRONMENTS[0], "CompilerRackType": "9"},)}, "PROGRAM-MODEL-UNSUPPORTED"),
    ({"environments": ({**ENVIRONMENTS[0], "CompilerType": "2"},)}, "PROGRAM-MODEL-UNSUPPORTED"),
    ({"slots": SLOTS[1:]}, "PROGRAM-RACK-SLOT"),
    ({"slots": (*SLOTS, {**SLOTS[0], "Name": "OtherBay"})}, "PROGRAM-RACK-SLOT"),
    ({"devices": _changed(DEVICES, "SP-9", SbObjRev="2")}, "DEVICE-TREE-UNPROVEN"),
    ({"devices": _changed(DEVICES, "SP-9", SymbolCode="210")}, "DEVICE-SYMBOL"),
    ({"devices": _changed(DEVICES, "SP-9", SymbolCode="211"), "symbols": _changed(SYMBOLS, "Port Card", DeviceCode="0")}, "DEVICE-TREE-UNPROVEN"),
    ({"devices": _changed(DEVICES, "SP-9", MaxSlots="3")}, "DEVICE-SLOTS"),
    ({"devices": _changed(DEVICES, "SP-9", "Expand1")}, "DEVICE-SLOTS"),
    ({"devices": _changed(DEVICES, "SP-9", Expand1="Elsewhere")}, "DEVICE-SLOT-UNRESOLVED"),
    ({"slots": (*SLOTS, SLOTS[1])}, "DEVICE-SLOT-UNRESOLVED"),
    ({"slots": _changed(SLOTS, "ZeroBased", AddressFormat="OCTAL")}, "DEVICE-SLOT-ADDRESS"),
    ({"devices": _changed(DEVICES, "SP-9", "Fixed3")}, "DEVICE-SLOT-OCCUPANT"),
    ({"devices": _changed(DEVICES, "SP-9", "Fixed4")}, "DEVICE-SLOT-OCCUPANT"),
    ({"devices": _changed(DEVICES, "SP-9", DefDev3="Contact")}, "DEVICE-SLOT-OCCUPANT"),
    ({"devices": _changed(DEVICES, "SP-9", Fixed3="SP-9 Gone")}, "DEVICE-CHILD-UNRESOLVED"),
    ({"devices": (*DEVICES, {**DEVICES[4], "Code": "119"})}, "DEVICE-CHILD-UNRESOLVED"),
    ({"devices": _changed(DEVICES, "SP-9 Ports", Fixed3="SP-9 Ports")}, "DEVICE-TREE-SIZE"),
    ({"devices": _changed(DEVICES, "Wire Driver", Occupy1="ZeroBased")}, "DEVICE-SLOT-INCOMPATIBLE"),
    ({"devices": _changed(DEVICES, "SP-9 Net", Fixed3="Contact")}, "DEVICE-SLOT-TRANSPORT"),
    ({"devices": _changed(DEVICES, "SP-9 Net", SymbolCode="999")}, "DEVICE-SYMBOL"),
    ({"symbols": _changed(SYMBOLS, "Port Card", DeviceCode="109")}, "DEVICE-SYMBOL"),
    ({"devices": _changed(DEVICES, "SP-9 Ports", SymbolCode="0")}, "DEVICE-SYMBOL"),
    ({"symbols": _changed(SYMBOLS, "Port Card", ReportMaxVariableInputs="4")}, "DEVICE-LIST-SIZE"),
    ({"symbols": _changed(SYMBOLS, "Port Card", ReportMaxVariableInputsList3="1")}, "DEVICE-LIST-SIZE"),
    ({"symbols": _changed(SYMBOLS, "Wire Driver", ReportMaxVariableOutputs="1")}, "DEVICE-LIST-SIZE"),
    ({"symbols": _changed(SYMBOLS, "Port Card", NumFixedInputs="4")}, "DEVICE-LIST-SIZE"),
    ({"symbols": _changed(SYMBOLS, "Port Card", MinVariableOutputsList2="2")}, "DEVICE-LIST-SIZE"),
    ({"symbols": _changed(SYMBOLS, "Wire Driver", "Expand")}, "DEVICE-PARAMETERS"),
    ({"symbols": _changed(SYMBOLS, "Net Card", ProgramTree="Nowhere")}, "PROGRAM-TREE-ROOT"),
    ({"symbols": _changed(SYMBOLS, "Branch", ProgramTree="Nowhere")}, "PROGRAM-TREE-ROOT"),
    ({"symbols": (*SYMBOLS, {**NODE, "Code": "305"})}, "PROGRAM-TREE-ROOT"),
    ({"symbols": (*SYMBOLS, {**FOLDER, "Code": "306"})}, "PROGRAM-TREE-ROOT"),
    ({"symbols": SYMBOLS[3:]}, "PROGRAM-TREE-ROOT"),
    ({"versions": creation.EditorVersions()}, "PROGRAM-VERSIONS"),
    ({"versions": creation.EditorVersions("9.1234.56", None, "8.9")}, "PROGRAM-VERSIONS"),
    ({"versions": creation.EditorVersions("9.1234", "6.7", "8.9")}, "PROGRAM-VERSIONS"),
    ({"versions": creation.EditorVersions("9.1234.56", "6.7", "")}, "PROGRAM-VERSIONS"),
    ({"devices": _changed(DEVICES, "SP-9 Ports", SMWRev="new")}, "PROGRAM-VERSIONS"),
    ({"devices": _changed(_changed(DEVICES, "SP-9 Ports", "TIORev"), "SP-9", "TIORev")}, "PROGRAM-VERSIONS"),
])
def test_inconsistent_or_unproven_definitions_are_refused(changes, code) -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        creation.construct_program(_definitions(**changes), "SP-9", "Hall.smw")
    assert refusal.value.code == code


def _in_series(series: int, **changes) -> creation.ProgramConstruction:
    environment = {**ENVIRONMENTS[0], "CompilerRackType": {3: "6", 4: "7"}[series]}
    built = creation.construct_program(_definitions(environments=(environment,), **changes), "SP-9", "Hall.smw")
    assert built.control_system.series == series
    return built


def _spare(device: str, **fields: str) -> tuple[dict[str, str], ...]:
    """The symbols, and one more like the network card's that names ``device``."""

    return (*SYMBOLS, {**SYMBOLS[7], "Name": "Spare Card", "Code": "220", "DeviceCode": device, **fields})


@pytest.mark.parametrize(("stated", "third", "fourth"), [
    ({"SymbolCode": "210"}, "210", "210"),
    ({"SymbolCode": "210", "SymbolCode5": "220"}, "220", "220"),
    ({"SymbolCode5": "210", "SymbolCode6": "220"}, "220", "220"),
    ({"SymbolCode": "210", "SymbolCode7": "220"}, "210", "220"),
    ({"SymbolCode6": "210", "SymbolCode7": "220"}, "210", "220"),
    ({"SymbolCode": "0", "SymbolCode5": "0", "SymbolCode6": "210", "SymbolCode8": "220"}, "210", "210"),
])
def test_an_onboard_card_takes_the_symbol_and_tree_of_the_selected_series(stated, third, fourth) -> None:
    devices = _changed(DEVICES, "SP-9 Net", *({"SymbolCode"} - set(stated)), **stated)
    for series, code in ((3, third), (4, fourth)):
        source = _in_series(series, devices=devices, symbols=_spare("110", ProgramTree="Links")).source
        symbols = [dict(block.pairs) for block in RawDocument.parse_bytes(source).of_type("Sm")]
        card = next(symbol for symbol in symbols if symbol.get("Cmn1") == "Network")
        root = {"210": "Cards", "220": "Links"}[code]
        assert (card["SmC"], card["PrH"]) == (code, {"Cards": "1", "Links": "2"}[root])
        assert [symbol["Nm"] for symbol in symbols if card["H"] in (symbol.get("C1"), symbol.get("C2"))] == [root]


@pytest.mark.parametrize("stated", ["0", "", "00", "999", "-1", "220"])
@pytest.mark.parametrize(("series", "key"), [(3, "SymbolCode5"), (3, "SymbolCode6"), (4, "SymbolCode5"), (4, "SymbolCode6"), (4, "SymbolCode7")])
def test_an_older_key_never_stands_in_for_an_unusable_newer_one(series, key, stated) -> None:
    """The network card's unsuffixed key names its own symbol; symbol 220 is another device's."""

    changes = {"devices": _changed(DEVICES, "SP-9 Net", **{key: stated}), "symbols": _spare("109")}
    with pytest.raises(creation.ProgramCreationError, match="^DEVICE-SYMBOL: device 110 at slot 3 "):
        _in_series(series, **changes)
    if key == "SymbolCode7":
        assert _in_series(3, **changes).source == _in_series(3).source


@pytest.mark.parametrize("series", [3, 4])
@pytest.mark.parametrize(("listed", "reason"), [
    ("109", "do not name each other"), ("0,109", "do not name each other"), ("", "do not name each other"),
    ("0", "a symbol it does not name is for that device"),
])
@pytest.mark.parametrize(("device", "code", "slot"), [("SP-9 Net", "110", "3"), ("Wire Driver", "113", "4/1")])
def test_a_device_is_not_given_a_symbol_the_tables_do_not_confirm(device, code, slot, listed, reason, series) -> None:
    """The device names symbol 220, while the symbol it would otherwise name still names the device."""

    changes = {"devices": _changed(DEVICES, device, SymbolCode="220"), "symbols": _spare(listed)}
    with pytest.raises(creation.ProgramCreationError, match=f"^DEVICE-SYMBOL: device {code} at slot {slot} .*{reason}$"):
        _in_series(series, **changes)


def _symbol_codes(built: creation.ProgramConstruction, comment: str) -> list[str]:
    symbols = [dict(block.pairs) for block in RawDocument.parse_bytes(built.source).of_type("Sm")]
    return [symbol["SmC"] for symbol in symbols if symbol.get("Cmn1") == comment]


def test_a_symbol_for_no_one_device_serves_where_no_other_symbol_is_a_rival() -> None:
    general = _spare("0")
    unclaimed = {"devices": _changed(DEVICES, "SP-9 Net", SymbolCode="220"), "symbols": _changed(general, "Net Card", DeviceCode="109")}
    ports = {"devices": _changed(DEVICES, "Contact", SymbolCode="220"), "symbols": general}
    for series in (3, 4):
        assert _symbol_codes(_in_series(series, **unclaimed), "Network") == ["220"]
        assert _symbol_codes(_in_series(series, **ports), "Contact") == ["220", "220"]
    by_series = {"devices": _changed(DEVICES, "SP-9 Net", SymbolCode7="220"), "symbols": general}
    assert [_symbol_codes(_in_series(series, **by_series), "Network") for series in (3, 4)] == [["210"], ["220"]]
    unclaimed["symbols"] = _changed(general, "Net Card", DeviceCode="109, 110")
    with pytest.raises(creation.ProgramCreationError, match="a symbol it does not name is for that device$"):
        _in_series(4, **unclaimed)


@pytest.mark.parametrize("series", [3, 4])
def test_a_port_without_a_symbol_key_is_one_whose_key_is_zero(series) -> None:
    built = _in_series(series, devices=_changed(DEVICES, "Contact", "SymbolCode"))
    assert built.source == _in_series(series).source and _symbol_codes(built, "Contact") == []


@pytest.mark.parametrize(("series", "changes"), [
    (3, {"devices": _changed(DEVICES, "SP-9 Net", SymbolCode="0")}),
    (4, {"devices": _changed(DEVICES, "SP-9 Net", "SymbolCode")}),
    (3, {"devices": _changed(DEVICES, "SP-9 Net", "SymbolCode", SymbolCode7="210")}),
    (4, {"symbols": _spare("112")}),
    (3, {"symbols": _spare("109, 112")}),
    (4, {"symbols": _spare("112"), "devices": _changed(DEVICES, "Contact", "SymbolCode")}),
    (4, {"symbols": _spare("100")}),
    (3, {"symbols": _spare("0"), "devices": _changed(DEVICES, "Contact", SymbolCode7="220")}),
    (4, {"symbols": _spare("0"), "devices": _changed(DEVICES, "Contact", SymbolCode="220", SymbolCode7="0")}),
])
def test_a_device_whose_missing_symbol_the_tables_contradict_is_refused(series, changes) -> None:
    with pytest.raises(creation.ProgramCreationError, match="^DEVICE-SYMBOL: .* names no symbol for this control system's series"):
        _in_series(series, **changes)


def test_no_device_counts_as_having_no_symbol_while_the_devices_symbols_name_are_unknown() -> None:
    definitions = _definitions()
    unknown = replace(definitions, devices=replace(definitions.devices, symbol_devices=None))
    with pytest.raises(creation.ProgramCreationError, match="names no symbol for this control system's series"):
        creation.construct_program(unknown, "SP-9", "Hall.smw")


def test_a_card_without_a_symbol_cannot_hold_those_of_its_slots() -> None:
    changes = {"devices": _changed(DEVICES, "SP-9 Ports", SymbolCode="0"), "symbols": _changed(SYMBOLS, "Port Card", DeviceCode="109")}
    with pytest.raises(creation.ProgramCreationError, match="^DEVICE-SYMBOL: slot 4 has no symbol to hold those of its own slots$"):
        creation.construct_program(_definitions(**changes), "SP-9", "Hall.smw")


def test_only_the_symbol_of_the_selected_series_must_report_the_sizes_it_declares() -> None:
    agreeing = _changed(SYMBOLS, "Port Card", ReportMaxVariableInputs="2")
    assert _in_series(4, symbols=agreeing).source == _in_series(4).source
    changes = {"devices": _changed(DEVICES, "SP-9 Net", SymbolCode7="220"), "symbols": _spare("110", ReportMaxVariableOutputs="4")}
    assert _in_series(3, **changes).source == _in_series(3).source
    with pytest.raises(creation.ProgramCreationError, match="^DEVICE-LIST-SIZE: the symbol of device 110 at slot 3 reports"):
        _in_series(4, **changes)
    changes["devices"] = _changed(DEVICES, "SP-9 Net", SymbolCode="220", SymbolCode7="210")
    assert _in_series(4, **changes).source == _in_series(4).source
    with pytest.raises(creation.ProgramCreationError, match="^DEVICE-LIST-SIZE: the symbol of device 110 at slot 3 reports"):
        _in_series(3, **changes)


@pytest.mark.parametrize(("symbol", "drop", "fields", "open_lists"), [
    ("Port Card", (), {}, ["4/1"]),
    ("Port Card", ("MaxVariableInputs",), {}, ["4", "4/1"]),
    ("Port Card", (), {"MaxVariableInputs": "many"}, ["4", "4/1"]),
    ("Port Card", ("MaxVariableOutputsList2",), {}, ["4", "4/1"]),
    ("Net Card", (), {"MaxVariableOutputsList3": "5"}, ["3", "4/1"]),
    ("Net Card", (), {"MinVariableInputs": "0", "MaxVariableInputs": "0"}, ["4/1"]),
])
def test_a_list_the_definition_leaves_open_is_reported_at_its_least_size(symbol, drop, fields, open_lists) -> None:
    built = creation.construct_program(_definitions(symbols=_changed(SYMBOLS, symbol, *drop, **fields)), "SP-9", "Hall.smw")
    assert built.report["unproven"]["variable-list-size"] == open_lists
    assert built.source == creation.construct_program(_definitions(), "SP-9", "Hall.smw").source


@pytest.mark.parametrize(("model", "code"), [
    ("SP-1", "PROGRAM-MODEL-UNSUPPORTED"), ("SP-9 Net", "PROGRAM-MODEL-UNKNOWN"), ("", "PROGRAM-MODEL-UNKNOWN")])
def test_a_model_the_native_route_has_no_target_for_is_refused(model, code) -> None:
    with pytest.raises(creation.ProgramCreationError) as refusal:
        creation.select_control_system(_definitions(), model)
    assert refusal.value.code == code


def test_an_unknown_model_is_answered_with_near_names() -> None:
    with pytest.raises(creation.ProgramCreationError, match="no control system 'sp9'; near names: SP-9$"):
        creation.select_control_system(_definitions(), "sp9")


@pytest.mark.parametrize(("file_name", "choices", "code"), [
    ("Hall.umc", {}, "PROGRAM-FILE-NAME"), (".smw", {}, "PROGRAM-FILE-NAME"), ("jobs/Hall.smw", {}, "PROGRAM-FILE-NAME"),
    ("..\\Hall.smw", {}, "PROGRAM-FILE-NAME"), ("CON.smw", {}, "PROGRAM-FILE-NAME"), ("H\u00e4ll.smw", {}, "DT-LABEL-INVALID"),
    ("Hall.smw", {"system": "Hall\r\n]"}, "DT-LABEL-INVALID"), ("Hall.smw", {"dealer": ""}, "DT-LABEL-INVALID"),
    ("Hall.smw", {"programmer": "x" * 65}, "DT-LABEL-INVALID"), ("Hall.smw", {"program_id": "Hall 2"}, "PROGRAM-ID-TAG"),
    ("Hall.smw", {"program_id": "Hall_2345"}, "PROGRAM-ID-TAG"), ("Hall.smw", {"program_id": ""}, "PROGRAM-ID-TAG"),
])
def test_unusable_names_are_refused(file_name, choices, code) -> None:
    with pytest.raises(ValueError) as refusal:
        creation.construct_program(_definitions(), "SP-9", file_name, **choices)
    assert refusal.value.code == code


def test_a_class_named_past_the_slot_count_is_no_slot() -> None:
    """The network card names a fifth slot but counts four."""

    sources = [creation.construct_program(_definitions(devices=devices), "SP-9", "Hall.smw").source
               for devices in (DEVICES, _changed(DEVICES, "SP-9 Net", "Expand5"))]
    assert sources[0] == sources[1]


def test_a_device_stated_for_an_open_slot_fills_only_that_slot() -> None:
    devices = _changed(DEVICES, "SP-9", Fixed1="Contact")
    placed = _blocks(creation.construct_program(_definitions(devices=devices), "SP-9", "Hall.smw").source, "Dv")
    assert placed[1:4] == [
        "Nm=OptionBay H=3 PrH=2 ObjVer=3 SlC=2 DvF=Sl DvVr=77 Ad=01 mC=1 C1=4",
        "Nm=Contact H=4 PrH=3 DvC=112 ObjVer=1 SlC=2 DvVr=77 Ad=01 RelStat=Release",
        "Nm=OptionBay H=5 PrH=2 ObjVer=3 SlC=2 DvF=Sl DvVr=77 Ad=02",
    ]


def test_a_device_inserts_into_the_created_program() -> None:
    definitions = _definitions(devices=(*DEVICES, DEVICE), symbols=(*SYMBOLS, SYMBOL))
    document = RawDocument.parse_bytes(creation.construct_program(definitions, "SP-9", "Hall.smw").source)
    operation = InsertDeviceOperationV20.from_dict({
        "op": "insert-device", "operation_id": "add", "device": {"code": 700, "model": "Peer Link"}, "name": "Lobby link", "ip_id": "04",
        "address": None, "input_lists": [4, 2, 1], "output_lists": [4, 1, 0], "inputs": {}, "outputs": {}, "parameters": {"P1": "5d"},
        "records": ["Db", "Cs"], "type_label": None})
    insert_ethernet_device(document, operation, definitions.devices, {})
    assert [(item["ip_id"], item["model"], item["name"]) for item in ethernet_devices(document)] == [("04", "Peer Link", "Lobby link")]
    assert lint_roundtrip(document.to_bytes()) == []


def test_a_program_created_from_locked_tables_is_adopted_and_built_from_them(tmp_path) -> None:
    central = AssetStore(tmp_path / "central", create=True)
    tables = {**TABLE_BYTES, "iodev": _table("77", *SLOTS, *DEVICES, *ENVIRONMENTS), "symlib2": _table("78", *SYMBOLS)}
    refs = []
    for role, data in tables.items():
        source = tmp_path / role
        source.write_bytes(data)
        asset = central.import_file(source, asset_id=f"synthetic/{role}", version=TABLES[1], kind="database", logical_path=ROLE_PATHS[role],
                                    source_uri="test://tables", license_class="organization-licensed", distribution="full-mirror", metadata={})
        refs.append(AssetRef(asset.asset_id, asset.version, asset.sha256))
    central.create_snapshot(AssetSnapshot(*TABLES, tuple(refs), state="validated", created_utc="2000-01-01T00:00:00Z", compatibility={
        snap.ARCHIVE_WRITER_VERSION_KEY: "9.1234.56", snap.SOURCE_ENVIRONMENT_VERSION_KEY: "9.1234", snap.INCLUDE_DAT_VERSION_KEY: "1.2.3",
        snap.CRESTRON_DATABASE_KEY: "6.7", snap.DEVICE_DATABASE_KEY: "8.9", snap.SNIPPET_LISTS_KEY: json.dumps([[], []])}))
    central.mark_validated(*TABLES, GATES)
    definitions = creation.ProgramDefinitions.from_snapshot(snap.DatasetSnapshot.open(central.root, *TABLES))
    program = tmp_path / "job" / "Hall.smw"
    program.parent.mkdir()
    (program.parent / "smpwin.ini").write_text("[CompilerSettings]\nGenerateCrosspointRouteFile=False\n")
    built = creation.create_program(definitions, "SP-9", program)
    assert built.source == creation.construct_program(_definitions(), "SP-9", "Hall.smw").source
    adopted = adopt_program_project(program, tmp_path / "project", tmp_path / "store", gates=GATES, library_store=central.root, tables=TABLES)
    result = project_build.compile_locked_project(adopted["manifest"], adopted["lock"], adopted["store"], compiled_on="3/8/2026 2:30 AM")
    with ZipFile(BytesIO(result.artifacts["Hall.lpz"])) as archive:
        boot = archive.read("boot.bt").decode("latin-1")
    assert "RackType=SP9\r\n" in boot and "CresDBVersion=6.7\r\n" in boot
