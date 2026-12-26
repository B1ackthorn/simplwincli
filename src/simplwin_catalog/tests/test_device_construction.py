from __future__ import annotations

from dataclasses import replace

import pytest

from simplwin_catalog.device_construction import (
    DeviceConstructionError,
    DeviceDefinitions,
    EthernetDeviceChoices,
    NodeChoices,
    PortDeviceChoices,
    constant_parameters,
    construct_device_tree,
    construct_ethernet_device,
    device_symbol,
    devices_named_by_symbols,
    least_device_choices,
    pin_cues,
    saved_list_sizes,
)


def _table(release: str, *blocks: dict[str, str]) -> bytes:
    text = f"[BEGIN]\nObjTp=FSgntr\nRelVrs={release}\n[END]\n"
    for block in blocks:
        text += "[BEGIN]\n" + "".join(f"{key}={value}\n" for key, value in block.items()) + "[END]\n"
    return text.encode("ascii")


DEVICE = {"ObjTp": "IoDevice", "Name": "Peer Link", "Code": "700", "ObjVer": "2", "Occupy1": "P4Ethernet",
          "SymbolCode": "900", "Hint": "Peer link device", "CDSProdLine": "Synthetic", "DefaultIP": "192.0.2.9"}
SYMBOL = {"ObjTp": "Symbol", "Name": "Peer Link", "Code": "900", "DeviceCode": "700", "MaxVariableInputs": "64",
          "MinVariableInputsList2": "2", "MaxVariableInputsList2": "8", "InputList3Cue1": "text#",
          "InputList3SigType1": "Serial", "MaxVariableOutputs": "64", "OutputList2Cue1": "level#",
          "NumFixedParams": "1"}
CHOICES = EthernetDeviceChoices(700, "Peer Link", "Lobby link", "0A", "P4Ethernet", (4, 2, 1), (4, 1, 0),
                                pins={"I2": 31, "I7": 33, "O5": 32}, parameters={"P1": "5d"})


def _definitions(device: dict | None = None, symbol: dict | None = None) -> DeviceDefinitions:
    return DeviceDefinitions.from_tables(_table("77", {**DEVICE, **(device or {})}), _table("78", {**SYMBOL, **(symbol or {})}))


def test_a_leaf_device_is_constructed_from_its_two_definitions() -> None:
    built = construct_ethernet_device(_definitions(), CHOICES)
    assert built.device == (
        ("ObjTp", "Dv"), ("Nm", "Lobby link"), ("DvC", "700"), ("ObjVer", "2"), ("DvVr", "77"), ("Ad", "0A"),
        ("RelStat", "Release"), ("ProdLine", "Synthetic"))
    assert built.symbol == (
        ("ObjTp", "Sm"), ("SmC", "900"), ("Nm", "Peer Link"), ("ObjVer", "1"), ("SmVr", "78"), ("CF", "2"),
        ("n1I", "4"), ("n2I", "2"), ("n1O", "4"), ("Cmn1", "Lobby link"), ("mI", "7"), ("I2", "31"), ("I7", "33"),
        ("mO", "5"), ("tO", "5"), ("O5", "32"), ("mP", "1"), ("P1", "5d"))
    assert built.records == {
        "Et": (("ObjTp", "Et"), ("IPM", "255.255.255.0"), ("IPA", "192.0.2.9")),
        "Db": (("ObjTp", "Db"), ("Whc", "3"), ("Mnf", "Crestron"), ("Mdl", "Peer Link")),
        "Cs": (("ObjTp", "Cs"),)}
    assert built.pin_types == {"I2": "digital", "I7": "serial", "O5": "analog"}
    assert saved_list_sizes(dict(built.symbol)) == (CHOICES.inputs, CHOICES.outputs)


@pytest.mark.parametrize(("device", "symbol", "changes", "code"), [
    ({}, {}, {"slot_name": "P3Ethernet"}, "DEVICE-SLOT-INCOMPATIBLE"),
    ({}, {}, {"code": 701}, "DEVICE-UNKNOWN"),
    ({}, {}, {"model": "Other"}, "DEVICE-MODEL"),
    ({"Fixed1": "Port"}, {}, {}, "DEVICE-CHILD-SLOTS"),
    ({}, {"DeviceCode": "9"}, {}, "DEVICE-SYMBOL"),
    ({"SymbolCode6": "901"}, {}, {}, "DEVICE-SYMBOL"),
    ({"SymbolCode7": "901"}, {}, {}, "DEVICE-SYMBOL"),
    ({}, {"InputCue1": "[~BeginGroup~]Keys"}, {}, "DEVICE-CUE-GROUPS"),
    ({}, {"InputCue2": "[~EndGroup~]Keys"}, {}, "DEVICE-CUE-GROUPS"),
    ({}, {"InputSigType2": "Analog"}, {}, "DEVICE-PIN-TYPES"),
    ({}, {"ReportMaxVariableInputs": "9"}, {}, "DEVICE-LIST-SIZE"),
    ({}, {}, {"inputs": (65, 2, 1)}, "DEVICE-LIST-SIZE"),
    ({}, {}, {"inputs": (4, 1, 1)}, "DEVICE-LIST-SIZE"),
    ({}, {}, {"outputs": (4, 1, 1)}, "DEVICE-LIST-SIZE"),
    ({}, {}, {"pins": {"I8": 1}}, "DEVICE-PIN"),
    ({}, {}, {"parameters": {}}, "DEVICE-PARAMETERS"),
    ({}, {}, {"records": ("Db", "Cm")}, "DEVICE-RECORDS"),
    ({}, {}, {"type_label": "Anything"}, "DEVICE-TYPE-LABEL"),
])
def test_an_unproven_definition_or_choice_is_refused_by_code(device, symbol, changes, code) -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        construct_ethernet_device(_definitions(device, symbol), replace(CHOICES, **changes))
    assert refusal.value.code == code


def test_a_parameter_refusal_states_each_key_with_its_name_and_default() -> None:
    symbols = _table("78", {**SYMBOL, "ParamCue1": "Size", "Pp1": "3"}, {"ObjTp": "Dp", "H": "3", "DV": "255d"})
    with pytest.raises(DeviceConstructionError, match=r'state "parameters": \{"P1": "255d"\} \(P1 Size\)$'):
        construct_ethernet_device(DeviceDefinitions.from_tables(_table("77", DEVICE), symbols), replace(CHOICES, parameters={}))


def test_a_list_size_refusal_names_every_list_the_device_takes() -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        construct_ethernet_device(_definitions(), replace(CHOICES, inputs=(4, 1, 1)))
    assert str(refusal.value) == (
        "DEVICE-LIST-SIZE: Input list 2 holds at least 2 positions; device 700 takes "
        "input_lists [0-64, 2-8, any] and output_lists [0-64, any, 0]")


@pytest.mark.parametrize(("records", "label", "needed"), [
    ((), "Peer Link", '"records": ["Db", "Cs"]'),
    (("Db", "Cs"), "Anything", "its name 'Peer Link' or hint 'Peer link device', or null"),
])
def test_a_type_label_refusal_names_what_it_needs(records, label, needed) -> None:
    with pytest.raises(DeviceConstructionError, match="DEVICE-TYPE-LABEL") as refusal:
        construct_ethernet_device(_definitions(), replace(CHOICES, records=records, type_label=label))
    assert needed in str(refusal.value)


def test_a_cue_group_is_written_expanded_over_every_position_of_its_direction() -> None:
    grouped = {"InputCue2": "[~BeginGroup~]Keys", "InputCue4": "[~EndGroup~]Keys"}
    symbol = dict(construct_ethernet_device(_definitions(symbol=grouped), CHOICES).symbol)
    assert symbol["NGrpStI"] == "7" and "NGrpStO" not in symbol
    assert [symbol[f"GrpStI{n}"] for n in range(1, 8)] == ["0", "4", "2", "6", "0", "0", "0"]
    assert list(symbol)[-8:] == ["NGrpStI", *(f"GrpStI{n}" for n in range(1, 8))]


SLOTS = (
    {"ObjTp": "Slot", "Name": "FixedSlot", "Code": "144"},
    {"ObjTp": "Slot", "Name": "NotUsed", "Code": "15"},
    {"ObjTp": "Slot", "Name": "Serial_Port", "Code": "604", "AddressFormat": "DECIMALCOMPM1", "Transport": "COM",
     "Property1": "Baud,9600,9600,19200,", "Property2": "Parity,N,N,E,", "Property3": "Protocol,(RS232),(RS232),"},
    {"ObjTp": "Slot", "Name": "Ir_Port", "Code": "535", "AllowChild": "Yes", "Transport": "IR"},
    {"ObjTp": "Slot", "Name": "Hex_Port", "Code": "536", "AddressFormat": "HEX", "Transport": "COM"},
)
TREE_DEVICES = (
    {"ObjTp": "IoDevice", "Name": "Tree Link", "Code": "710", "ObjVer": "4", "Occupy1": "P4Ethernet", "SymbolCode": "910",
     "MaxSlots": "6", "Expand1": "FixedSlot", "Expand2": "NotUsed", "Expand4": "FixedSlot", "Expand5": "NotUsed",
     "Fixed1": "Tree Link Stream", "Fixed4": "Tree Link Ports", "CDSReleaseStatus": "Ignore"},
    {"ObjTp": "IoDevice", "Name": "Tree Link Stream", "Code": "711", "Occupy1": "FixedSlot", "SymbolCode": "911",
     "InstanceName": "Stream", "CDSReleaseStatus": "Ignore"},
    {"ObjTp": "IoDevice", "Name": "Tree Link Ports", "Code": "712", "ObjVer": "4", "Occupy1": "FixedSlot", "SymbolCode": "912",
     "MaxSlots": "3", "Expand1": "Serial_Port", "Expand2": "Ir_Port"},
    {"ObjTp": "IoDevice", "Name": "Serial Driver", "Code": "720", "Occupy1": "Serial_Port", "Occupy2": "Hex_Port",
     "SymbolCode": "920", "MaxSlots": "0", "CDSProdLine": "Synthetic", "CDSReleaseStatus": "Beta"},
)
TREE_SYMBOLS = (
    {"ObjTp": "Symbol", "Name": "Tree Link", "Code": "910", "ObjVer": "4", "DeviceCode": "710",
     "MinVariableInputs": "2", "MaxVariableInputs": "2", "MinVariableOutputs": "2", "MaxVariableOutputs": "2",
     "MinVariableInputsList2": "1", "MaxVariableInputsList2": "1"},
    {"ObjTp": "Symbol", "Name": "Tree Link Stream", "Code": "911", "DeviceCode": "0",
     "MinVariableOutputsList2": "3", "MaxVariableOutputsList2": "3"},
    {"ObjTp": "Symbol", "Name": "Tree Link Ports", "Code": "912", "DeviceCode": "712"},
    {"ObjTp": "Symbol", "Name": "Serial Driver", "Code": "920", "DeviceCode": "720", "NumFixedInputs": "2",
     "NumFixedOutputs": "1", "NumFixedParams": "1", "MaxVariableInputs": "9", "MaxVariableOutputs": "9",
     "MaxVariableParams": "9", "Expand": "expand_parameters_with_total_inputs_and_outputs",
     "InputSigType1": "Serial", "InputSigType2": "Digital", "OutputSigType1": "Serial"},
)
TREE = EthernetDeviceChoices(710, "Tree Link", "Rack link", "0B", "P4Ethernet", (2, 1, 0), (2, 0, 0), pins={"O2": 7},
                             records=("Db",))
DRIVER = PortDeviceChoices(720, "Serial Driver", NodeChoices(inputs=(3, 0, 0), outputs=(1, 0, 0), pins={"I1": 8, "O1": 9},
                                                             parameters={"P1": "", "P2": ""}), {"BRt": "19200"})
PORTS = {(4, 1): DRIVER, (4, 2): None, (4, 3): None}


def _tree_definitions(devices=TREE_DEVICES, symbols=TREE_SYMBOLS, slots=SLOTS) -> DeviceDefinitions:
    return DeviceDefinitions.from_tables(_table("77", *slots, *devices), _table("78", *symbols))


def _changed(blocks, name: str, **fields: str):
    return tuple({**block, **fields} if block["Name"] == name else block for block in blocks)


def test_a_device_tree_is_constructed_to_full_depth_from_the_definitions() -> None:
    tree = construct_device_tree(_tree_definitions(), TREE, {(1,): NodeChoices(pins={"O3": 5})}, PORTS)
    assert tree.device == (("ObjTp", "Dv"), ("Nm", "Rack link"), ("DvC", "710"), ("ObjVer", "4"), ("DvVr", "77"),
                           ("Ad", "0B"), ("RelStat", "Ignore"))
    assert tree.symbol == (("ObjTp", "Sm"), ("SmC", "910"), ("Nm", "Tree Link"), ("ObjVer", "4"), ("SmVr", "78"), ("CF", "2"),
                           ("n1I", "2"), ("n2I", "1"), ("n1O", "2"), ("Cmn1", "Rack link"), ("mI", "3"), ("mO", "2"),
                           ("tO", "2"), ("O2", "7"))
    assert set(tree.records) == {"Et", "Db"}
    assert [(slot.number, slot.address, dict(slot.fields)["Nm"], slot.occupant is not None) for slot in tree.slots] == [
        (1, "01", "FixedSlot", True), (2, "02", "NotUsed", False), (3, "03", "NotUsed", False),
        (4, "04", "FixedSlot", True), (5, "05", "NotUsed", False), (6, "06", "NotUsed", False)]
    assert tree.slots[0].fields == (("ObjTp", "Dv"), ("Nm", "FixedSlot"), ("ObjVer", "1"), ("SlC", "144"), ("DvF", "Sl"),
                                    ("DvVr", "77"))
    stream = tree.slots[0].occupant
    assert stream.path == (1,) and stream.pin_types == {"O3": "analog"}
    assert stream.device == (("ObjTp", "Dv"), ("Nm", "Stream"), ("DvC", "711"), ("ObjVer", "1"), ("SlC", "144"),
                             ("DvVr", "77"), ("Ad", "01"), ("RelStat", "Ignore"))
    assert stream.symbol == (("ObjTp", "Sm"), ("SmC", "911"), ("Nm", "Tree Link Stream"), ("ObjVer", "1"), ("SmVr", "78"),
                             ("CF", "2"), ("Cmn1", "Stream"), ("mO", "3"), ("tO", "3"), ("O3", "5"))
    ports = tree.slots[3].occupant
    assert ports.symbol == (("ObjTp", "Sm"), ("SmC", "912"), ("Nm", "Tree Link Ports"), ("ObjVer", "1"), ("SmVr", "78"),
                            ("CF", "2"), ("Cmn1", "Tree Link Ports"))
    serial, first_ir, second_ir = ports.slots
    assert dict(first_ir.fields)["SlF"] == "Ex" and first_ir.occupant is None and second_ir.address == "03"
    driver = serial.occupant
    assert driver.device == (("ObjTp", "Dv"), ("Nm", "Serial Driver"), ("DvC", "720"), ("ObjVer", "1"), ("SlC", "604"),
                             ("DvVr", "77"), ("Ad", "01"), ("RelStat", "Beta"), ("ProdLine", "Synthetic"))
    assert driver.records == {"Cm": (("ObjTp", "Cm"), ("Ptl", "(RS232)"), ("Tis", "1"), ("BRt", "19200"), ("Pty", "N"))}
    assert driver.pin_types == {"I1": "serial", "O1": "serial"}
    assert dict(driver.symbol)["mP"] == "2" and [key for key, _ in driver.symbol][6:9] == ["n1I", "n1O", "Cmn1"]


@pytest.mark.parametrize(("devices", "symbols", "children", "slots", "code"), [
    (TREE_DEVICES, TREE_SYMBOLS, {}, {(4, 1): DRIVER, (4, 2): None}, "DEVICE-SLOT-UNCHOSEN"),
    (TREE_DEVICES, TREE_SYMBOLS, {(2,): NodeChoices()}, PORTS, "DEVICE-CHILD-UNKNOWN"),
    (TREE_DEVICES, TREE_SYMBOLS, {(4, 1): NodeChoices()}, PORTS, "DEVICE-CHILD-UNKNOWN"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (1,): None}, "DEVICE-SLOT-UNKNOWN"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 2): DRIVER}, "DEVICE-SLOT-TRANSPORT"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, code=712, model="Tree Link Ports")},
     "DEVICE-SLOT-INCOMPATIBLE"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, model="Other")}, "DEVICE-MODEL"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, port={"BRt": "300"})}, "DEVICE-PORT-SETTING"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, port={"DBt": "8"})}, "DEVICE-PORT-SETTING"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, node=NodeChoices(parameters={"P1": ""}))},
     "DEVICE-LIST-SIZE"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, node=replace(DRIVER.node, parameters={"P1": ""}))},
     "DEVICE-PARAMETERS"),
    (TREE_DEVICES, TREE_SYMBOLS, {}, {**PORTS, (4, 1): replace(DRIVER, node=replace(DRIVER.node, pins={"I3": 8}))},
     "DEVICE-PIN-TYPES"),
    (TREE_DEVICES, TREE_SYMBOLS, {(1,): NodeChoices(pins={"O4": 5})}, PORTS, "DEVICE-PIN"),
    (_changed(TREE_DEVICES, "Tree Link", Fixed1="Missing Stream"), TREE_SYMBOLS, {}, PORTS, "DEVICE-CHILD-UNRESOLVED"),
    ((*TREE_DEVICES, {**TREE_DEVICES[1], "Code": "719"}), TREE_SYMBOLS, {}, PORTS, "DEVICE-CHILD-UNRESOLVED"),
    (_changed(TREE_DEVICES, "Tree Link Stream", Occupy1="Serial_Port"), TREE_SYMBOLS, {}, PORTS, "DEVICE-SLOT-INCOMPATIBLE"),
    (_changed(TREE_DEVICES, "Tree Link", Expand2="Unknown_Slot"), TREE_SYMBOLS, {}, PORTS, "DEVICE-SLOT-UNRESOLVED"),
    (_changed(TREE_DEVICES, "Tree Link Ports", Expand1="Hex_Port"), TREE_SYMBOLS, {}, PORTS, "DEVICE-SLOT-ADDRESS"),
    (_changed(TREE_DEVICES, "Tree Link", MaxSlots="3"), TREE_SYMBOLS, {}, PORTS, "DEVICE-SLOTS"),
    (_changed(TREE_DEVICES, "Tree Link Stream", SbObjRev="2"), TREE_SYMBOLS, {}, PORTS, "DEVICE-TREE-UNPROVEN"),
    (TREE_DEVICES, _changed(TREE_SYMBOLS, "Tree Link Stream", DeviceCode="9"), {}, PORTS, "DEVICE-SYMBOL"),
    (TREE_DEVICES, _changed(TREE_SYMBOLS, "Tree Link Stream", MaxVariableOutputsList2="4"), {}, PORTS, "DEVICE-LIST-SIZE"),
])
def test_an_unproven_tree_or_choice_is_refused_by_code(devices, symbols, children, slots, code) -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        construct_device_tree(_tree_definitions(devices, symbols), TREE, children, slots)
    assert refusal.value.code == code


def test_a_tree_root_is_refused_in_a_slot_it_does_not_occupy() -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        construct_device_tree(_tree_definitions(), replace(TREE, slot_name="P3Ethernet"), {}, PORTS)
    assert refusal.value.code == "DEVICE-SLOT-INCOMPATIBLE"


def test_the_least_choices_state_what_the_route_asks_and_meet_its_first_other_refusal() -> None:
    symbols = _changed(TREE_SYMBOLS, "Tree Link Stream", MinVariableOutputsList2="1")
    root, children, slots, pin_types = least_device_choices(_tree_definitions(symbols=symbols), 710, "Tree Link", "P4Ethernet")
    assert (root.inputs, root.outputs, pin_types) == ((2, 1, 0), (2, 0, 0), {"I1": "digital", "O1": "digital"})
    assert (children, slots) == ({(1,): NodeChoices(outputs=(0, 1, 0))}, {(4, 1): None, (4, 2): None, (4, 3): None})
    with pytest.raises(DeviceConstructionError) as refusal:
        least_device_choices(_tree_definitions(_changed(TREE_DEVICES, "Tree Link Ports", Expand2="Hex_Port")),
                             710, "Tree Link", "P4Ethernet")
    assert refusal.value.code == "DEVICE-SLOT-ADDRESS"


#: A device that states its slot's one occupant as a default, not a fixed child. The occupant has no symbol, and the device
#: names another symbol for a 3- or 4-Series control system than for the older ones.
CLIENT_SLOTS = ({"ObjTp": "Slot", "Name": "Client_Slot", "Code": "80", "Transport": "TCP",
                 "Property1": "Format,Client,Client", "Property2": "Port,0-65535,0-65535"},)
CLIENT_DEVICES = (
    {"ObjTp": "IoDevice", "Name": "Peer Client", "Code": "760", "Occupy1": "P4Ethernet", "SymbolCode": "960",
     "SymbolCode6": "961", "MaxSlots": "1", "Expand1": "Client_Slot", "DefDev1": "Client Port"},
    {"ObjTp": "IoDevice", "Name": "Client Port", "Code": "761", "Occupy1": "Client_Slot", "CDSReleaseStatus": "None"},
)
CLIENT_SYMBOLS = (
    {"ObjTp": "Symbol", "Name": "Peer Client", "Code": "960", "DeviceCode": "760", "NumFixedInputs": "1", "InputCue1": "go",
     "MinVariableInputsList3": "1", "MaxVariableInputsList3": "1", "InputList3Cue1": "text$", "NumFixedOutputs": "1"},
    {"ObjTp": "Symbol", "Name": "Peer_Client", "Code": "961", "DeviceCode": "760", "MinVariableInputs": "2",
     "MaxVariableInputs": "2", "InputCue1": "go", "InputCue2": "[~UNUSED~]", "MinVariableInputsList3": "2",
     "MaxVariableInputsList3": "2", "InputList3Cue1": "[~UNUSED~]", "InputList3Cue2": "text$", "MinVariableOutputs": "1",
     "MaxVariableOutputs": "1", "OutputCue1": "up", "MinVariableOutputsList2": "1", "MaxVariableOutputsList2": "1",
     "OutputList2Cue1": "state", "MinVariableOutputsList3": "1", "MaxVariableOutputsList3": "1", "OutputList3Cue1": "reply$",
     "NumFixedParams": "1", "ParamCue1": "Port", "ParamSigType1": "Constant"},
)
UNRELATED = {"ObjTp": "Symbol", "Name": "Unrelated", "Code": "970", "DeviceCode": "5"}
CLIENT = EthernetDeviceChoices(760, "Peer_Client", "Lobby client", "0C", "P4Ethernet", (2, 0, 2), (1, 1, 1),
                               pins={"I1": 3, "I4": 4, "O1": 5, "O2": 6, "O3": 7}, parameters={"P1": "41794d"})
FIXED_CLIENT = _changed(CLIENT_DEVICES, "Peer Client", Fixed1="Client Port")


def _client_definitions(devices=CLIENT_DEVICES, symbols=CLIENT_SYMBOLS, slots=CLIENT_SLOTS) -> DeviceDefinitions:
    return _tree_definitions(devices, symbols, slots)


@pytest.mark.parametrize("devices", [CLIENT_DEVICES, FIXED_CLIENT], ids=["default", "fixed"])
def test_a_child_without_a_symbol_fills_the_slot_its_device_declares_it_for(devices) -> None:
    tree = construct_device_tree(_client_definitions(devices), CLIENT)
    assert tree.symbol == (
        ("ObjTp", "Sm"), ("SmC", "961"), ("Nm", "Peer_Client"), ("ObjVer", "1"), ("SmVr", "78"), ("CF", "2"), ("n1I", "2"),
        ("n1O", "1"), ("Cmn1", "Lobby client"), ("mI", "4"), ("I1", "3"), ("I4", "4"), ("mO", "2"), ("tO", "3"),
        ("O1", "5"), ("O2", "6"), ("O3", "7"), ("mP", "1"), ("P1", "41794d"))
    assert tree.pin_types == {"I1": "digital", "I4": "serial", "O1": "digital", "O2": "analog", "O3": "serial"}
    slot, = tree.slots
    assert (slot.number, slot.address) == (1, "01")
    assert slot.fields == (("ObjTp", "Dv"), ("Nm", "Client_Slot"), ("ObjVer", "1"), ("SlC", "80"), ("DvF", "Sl"), ("DvVr", "77"))
    assert slot.occupant.device == (
        ("ObjTp", "Dv"), ("Nm", "Client Port"), ("DvC", "761"), ("ObjVer", "1"), ("SlC", "80"), ("DvVr", "77"), ("Ad", "01"),
        ("RelStat", "None"))
    assert (slot.occupant.symbol, slot.occupant.records, slot.occupant.pin_types, slot.occupant.slots) == ((), {}, {}, ())
    renamed = construct_device_tree(_client_definitions(devices), CLIENT, {(1,): NodeChoices("Line 1")})
    assert dict(renamed.slots[0].occupant.device)["Nm"] == "Line 1"


@pytest.mark.parametrize(("devices", "symbols", "slots", "code"), [
    # The child is some symbol's device after all, or names a symbol that is not its own.
    (CLIENT_DEVICES, (*CLIENT_SYMBOLS, {**UNRELATED, "DeviceCode": "761"}), CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (CLIENT_DEVICES, (*CLIENT_SYMBOLS, {**UNRELATED, "DeviceCode": "5, 761"}), CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (_changed(FIXED_CLIENT, "Client Port", SymbolCode="970"), (*CLIENT_SYMBOLS, UNRELATED), CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (_changed(FIXED_CLIENT, "Client Port", SymbolCode5="970"), (*CLIENT_SYMBOLS, UNRELATED), CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (_changed(FIXED_CLIENT, "Client Port", SymbolCode="999"), CLIENT_SYMBOLS, CLIENT_SLOTS, "DEVICE-SYMBOL"),
    # The device's own symbol does not name it back; its older symbol, which does, is no substitute.
    (CLIENT_DEVICES, _changed(CLIENT_SYMBOLS, "Peer_Client", DeviceCode="700"), CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (CLIENT_DEVICES, _changed(CLIENT_SYMBOLS, "Peer_Client", DeviceCode="0"), CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (CLIENT_DEVICES, CLIENT_SYMBOLS[:1], CLIENT_SLOTS, "DEVICE-SYMBOL"),
    # The slot class does not admit the child, admits another device too, or does not settle which device it is.
    (_changed(CLIENT_DEVICES, "Client Port", Occupy1="Other_Slot"), CLIENT_SYMBOLS, CLIENT_SLOTS, "DEVICE-SLOT-INCOMPATIBLE"),
    (_changed(FIXED_CLIENT, "Client Port", Occupy1="Other_Slot"), CLIENT_SYMBOLS, CLIENT_SLOTS, "DEVICE-SLOT-INCOMPATIBLE"),
    ((*CLIENT_DEVICES, {**CLIENT_DEVICES[1], "Name": "Other Port", "Code": "762"}), CLIENT_SYMBOLS, CLIENT_SLOTS,
     "DEVICE-SLOT-UNCHOSEN"),
    ((*CLIENT_DEVICES, {**CLIENT_DEVICES[1], "Code": "762"}), CLIENT_SYMBOLS, CLIENT_SLOTS, "DEVICE-CHILD-UNRESOLVED"),
    (_changed(CLIENT_DEVICES, "Peer Client", DefDev1="Missing Port"), CLIENT_SYMBOLS, CLIENT_SLOTS, "DEVICE-SLOT-UNCHOSEN"),
    (_changed(CLIENT_DEVICES, "Client Port", MaxSlots="1", Expand1="Client_Slot"), CLIENT_SYMBOLS, CLIENT_SLOTS, "DEVICE-SYMBOL"),
    (CLIENT_DEVICES, CLIENT_SYMBOLS, (), "DEVICE-SLOT-UNRESOLVED"),
    # A setting of the slot takes a value that nothing states.
    (CLIENT_DEVICES, CLIENT_SYMBOLS, _changed(CLIENT_SLOTS, "Client_Slot", Property1="Format,Client,Client,Server"),
     "DEVICE-PORT-SETTING"),
    (CLIENT_DEVICES, CLIENT_SYMBOLS, _changed(CLIENT_SLOTS, "Client_Slot", Property3="Current,0-1000"), "DEVICE-PORT-SETTING"),
    (CLIENT_DEVICES, CLIENT_SYMBOLS, _changed(CLIENT_SLOTS, "Client_Slot", Property2="Port,1024-65535,1024-65535"),
     "DEVICE-PORT-SETTING"),
    (CLIENT_DEVICES, _changed(CLIENT_SYMBOLS, "Peer_Client", ParamCue1="Retries"), CLIENT_SLOTS, "DEVICE-PORT-SETTING"),
    (CLIENT_DEVICES, _changed(CLIENT_SYMBOLS, "Peer_Client", ParamSigType1="String"), CLIENT_SLOTS, "DEVICE-PORT-SETTING"),
])
def test_a_child_without_a_symbol_is_refused_where_the_definitions_disagree(devices, symbols, slots, code) -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        construct_device_tree(_client_definitions(devices, symbols, slots), CLIENT)
    assert refusal.value.code == code


@pytest.mark.parametrize(("changes", "children", "slots", "code"), [
    ({"slot_name": "P3Ethernet"}, {}, {}, "DEVICE-SLOT-INCOMPATIBLE"),
    ({"model": "Peer Client"}, {}, {}, "DEVICE-MODEL"),
    ({"inputs": (1, 0, 1)}, {}, {}, "DEVICE-LIST-SIZE"),
    ({"outputs": (1, 0, 1)}, {}, {}, "DEVICE-LIST-SIZE"),
    ({"pins": {"I5": 3}}, {}, {}, "DEVICE-PIN"),
    ({"parameters": {}}, {}, {}, "DEVICE-PARAMETERS"),
    ({"parameters": {"P1": "41794d", "P2": "1d"}}, {}, {}, "DEVICE-PARAMETERS"),
    ({}, {(1,): NodeChoices(parameters={"P1": "41794d"})}, {}, "DEVICE-SYMBOL"),
    ({}, {(1,): NodeChoices(pins={"I1": 3})}, {}, "DEVICE-SYMBOL"),
    ({}, {(1,): NodeChoices(inputs=(1, 0, 0))}, {}, "DEVICE-SYMBOL"),
    ({}, {}, {(1,): None}, "DEVICE-SLOT-UNKNOWN"),
])
def test_a_choice_the_client_does_not_take_is_refused_by_code(changes, children, slots, code) -> None:
    with pytest.raises(DeviceConstructionError) as refusal:
        construct_device_tree(_client_definitions(), replace(CLIENT, **changes), children, slots)
    assert refusal.value.code == code


@pytest.mark.parametrize(("stated", "code"), [
    ({"SymbolCode": "961"}, "961"),
    ({"SymbolCode": "960", "SymbolCode5": "961"}, "961"),
    ({"SymbolCode": "960", "SymbolCode5": "960", "SymbolCode6": "961"}, "961"),
    ({"SymbolCode": "960", "SymbolCode6": "961", "SymbolCode7": "961"}, "961"),
    ({"SymbolCode": "961", "SymbolCode7": "960"}, None),
    ({"SymbolCode7": "961"}, None),
    ({}, None),
])
def test_a_device_is_placed_where_3_and_4_series_name_one_symbol(stated, code) -> None:
    device = {key: value for key, value in CLIENT_DEVICES[0].items() if not key.startswith("SymbolCode")}
    definitions = _client_definitions(({**device, **stated}, CLIENT_DEVICES[1]))
    assert (device_symbol(definitions, 760) or {}).get("Code") == code
    if code is not None:
        assert dict(construct_device_tree(definitions, CLIENT).symbol)["SmC"] == code
        return
    with pytest.raises(DeviceConstructionError, match="DEVICE-SYMBOL"):
        construct_device_tree(definitions, CLIENT)


@pytest.mark.parametrize(("stated", "refused"), [
    ({"ReportMaxVariableInputs": "2", "ReportMaxVariableOutputsList3": "1"}, False),
    ({"ReportMaxVariableInputs": "4"}, True),
    ({"ReportMaxVariableInputs": "2", "ReportMaxVariableOutputsList3": "4"}, True),
])
def test_a_reported_list_size_is_taken_only_where_it_is_the_declared_one(stated, refused) -> None:
    definitions = _client_definitions(symbols=_changed(CLIENT_SYMBOLS, "Peer_Client", **stated))
    if not refused:
        assert construct_device_tree(definitions, CLIENT) == construct_device_tree(_client_definitions(), CLIENT)
        return
    with pytest.raises(DeviceConstructionError, match="DEVICE-LIST-SIZE: the symbol of device 760 reports"):
        construct_device_tree(definitions, CLIENT)


#: Ports without a symbol in a run of fixed slots that states its device once, their pins on the symbol of the box.
BOX_SLOTS = ({"ObjTp": "Slot", "Name": "Port_Slot", "Code": "57", "Fixed": "Yes", "Transport": "IO",
              "Property1": "Format,Port,Port"},)
BOX_DEVICES = (
    {"ObjTp": "IoDevice", "Name": "Port Box", "Code": "780", "Occupy1": "P4Ethernet", "SymbolCode": "990", "MaxSlots": "4",
     "Expand1": "Port_Slot", "Fixed1": "Box Port"},
    {"ObjTp": "IoDevice", "Name": "Box Port", "Code": "781", "Occupy1": "Port_Slot", "MaxSlots": "0"},
)
BOX_SYMBOLS = ({"ObjTp": "Symbol", "Name": "Port Box", "Code": "990", "DeviceCode": "780", "MinVariableOutputs": "4",
                "MaxVariableOutputs": "4", "OutputCue1": "i#"},)
BOX = EthernetDeviceChoices(780, "Port Box", "Lobby box", "0D", "P4Ethernet", (0, 0, 0), (4, 0, 0), pins={"O4": 3}, parameters={})


def _box_definitions(devices=BOX_DEVICES) -> DeviceDefinitions:
    return _tree_definitions(devices, BOX_SYMBOLS, BOX_SLOTS)


def test_a_run_of_fixed_slots_holds_the_device_it_states_once() -> None:
    tree = construct_device_tree(_box_definitions(), BOX)
    assert [(slot.number, slot.address, dict(slot.occupant.device)["DvC"], dict(slot.occupant.device)["Ad"], slot.occupant.symbol)
            for slot in tree.slots] == [(n, f"0{n}", "781", f"0{n}", ()) for n in range(1, 5)]
    root, children, slots, _ = least_device_choices(_box_definitions(), 780, "Port Box", "P4Ethernet")
    assert (children, slots, pin_cues(BOX_SYMBOLS[0], root.inputs, root.outputs)) == (
        {}, {}, {"O1": "i1", "O2": "i2", "O3": "i3", "O4": "i4"})
    with pytest.raises(DeviceConstructionError, match="DEVICE-SLOT-UNKNOWN"):
        construct_device_tree(_box_definitions(), BOX, {}, {(2,): None})


@pytest.mark.parametrize("devices", [
    _changed(BOX_DEVICES, "Port Box", Expand3="Port_Slot"),
    ({**{key: value for key, value in BOX_DEVICES[0].items() if key != "Fixed1"}, "DefDev1": "Box Port"}, BOX_DEVICES[1]),
], ids=["class restated", "device a default"])
def test_a_fixed_slot_that_no_run_covers_is_refused_not_left_empty(devices) -> None:
    with pytest.raises(DeviceConstructionError, match="DEVICE-SLOT-OCCUPANT: device 780 states no device for slot [23]"):
        construct_device_tree(_box_definitions(devices), BOX)


def test_a_cue_names_the_pins_after_it_up_to_the_next_one() -> None:
    symbol = {"InputCue1": "go", "InputCue2": "[~UNUSED~]", "InputCue4": "key#", "InputList3Cue2": "text#$",
              "OutputCue1": "[~BeginGroup~]Keys", "OutputCue2": "[RESERVED]", "OutputCue3": "i#"}
    assert pin_cues(symbol, (5, 0, 3), (4, 0, 0)) == {
        "I1": "go", "I4": "key1", "I5": "key2", "I7": "text1$", "I8": "text2$", "O3": "i1", "O4": "i2"}


def test_no_device_counts_as_having_no_symbol_while_the_devices_symbols_name_are_unknown() -> None:
    definitions = _client_definitions(symbols=(*CLIENT_SYMBOLS, {**UNRELATED, "DeviceCode": "5, 0,771"}))
    assert definitions.symbol_devices == {5, 760, 771}
    assert devices_named_by_symbols(_table("78", {"ObjTp": "Symbol", "Code": "1"})) == frozenset()
    with pytest.raises(DeviceConstructionError, match="DEVICE-SYMBOL"):
        construct_device_tree(replace(definitions, symbol_devices=None), CLIENT)


def test_a_default_child_that_has_a_symbol_stays_a_choice() -> None:
    definitions = _tree_definitions(_changed(TREE_DEVICES, "Tree Link Ports", DefDev1="Serial Driver"))
    with pytest.raises(DeviceConstructionError, match="DEVICE-SLOT-UNCHOSEN: slot 4/1"):
        construct_device_tree(definitions, TREE)
    assert construct_device_tree(definitions, TREE, {}, PORTS) == construct_device_tree(_tree_definitions(), TREE, {}, PORTS)


def test_the_least_choices_of_a_client_leave_its_port_open_and_name_its_real_pins() -> None:
    root, children, slots, _ = least_device_choices(_client_definitions(), 760, "Peer_Client", "P4Ethernet")
    assert (root.inputs, root.outputs, root.parameters, children, slots) == ((2, 0, 2), (1, 1, 1), {"P1": ""}, {}, {})
    assert pin_cues(CLIENT_SYMBOLS[1], root.inputs, root.outputs) == {
        "I1": "go", "I4": "text$", "O1": "up", "O2": "state", "O3": "reply$"}


def test_the_last_declared_parameter_type_covers_the_parameters_after_it() -> None:
    symbol = {"ParamSigType1": "Constant", "ParamCue2": "Retries", "ParamSigType3": "String", "ParamCue3": "Host"}
    assert constant_parameters(symbol, 4) == {"P1": "", "P2": "Retries"}
