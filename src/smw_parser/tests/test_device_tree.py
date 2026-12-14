from __future__ import annotations

import re

import pytest

from smw_parser.device_tree import (
    DeviceTreeError,
    EthernetDeviceRoot,
    LogicRoot,
    PinBinding,
    encode_handles,
    ethernet_devices,
    expand_handles,
    import_subtrees,
    normalize_ip_id,
    set_ethernet_address,
    set_ethernet_ip_id,
    validate_address,
)
from smw_parser.lint_smw import lint
from smw_parser.parse_smw import RawDocument
from smw_parser.pin_safety import PinShapeError, require_pin_within_shape
from smw_parser.tests.device_tree_fixture import donor_program, target_program


pytestmark = pytest.mark.usefixtures("installed_device_cues")


def _targets(**options):
    return RawDocument.parse_bytes(target_program(**options))

SWITCHER = EthernetDeviceRoot(30, "B1", "HD-PS622", "04", "X-51 Switcher")
BINDINGS = {
    "Src_Select": "Room1_Src",
    "Src_Fb": None,
    "Sync_Fb": "Room1_Sync",
    "Room_On": "Existing_In",
    "Room_Ready": "Room1_Ready",
}


def _docs(**donor_options):
    return (
        RawDocument.parse_bytes(target_program()),
        RawDocument.parse_bytes(donor_program(**donor_options)),
    )


def _blocks(doc, obj_type, **fields):
    return [
        block
        for block in doc.blocks
        if block.obj_type == obj_type and all(block.get(k) == v for k, v in fields.items())
    ]


def _errors(doc):
    return sorted(f.rule for f in lint(doc) if f.severity == "ERROR")


def test_handle_lists_round_trip_and_refuse_malformed() -> None:
    assert expand_handles("263.264,267,270.271") == [263, 264, 267, 270, 271]
    assert encode_handles([263, 264, 267, 270, 271]) == "263.264,267,270.271"
    assert encode_handles([5, 6, 7]) == "5.7"
    for bad in ("", "3.1", "1,1", "a", "1..2"):
        with pytest.raises(DeviceTreeError):
            expand_handles(bad)


@pytest.mark.parametrize("value", ["02", "FF", "1G", "3", 4])
def test_ip_id_outside_assignable_range_is_refused(value) -> None:
    with pytest.raises(DeviceTreeError, match="DT-IP-ID-INVALID"):
        normalize_ip_id(value)


def test_address_accepts_ipv4_and_hostname_only() -> None:
    assert validate_address("203.0.113.5") == "203.0.113.5"
    assert validate_address("nvx-01.example.com") == "nvx-01.example.com"
    for bad in ("203.0.113.256", "10.0.0", "01.2.3.4", "-bad.example", "a b"):
        with pytest.raises(DeviceTreeError, match="DT-ADDRESS-INVALID"):
            validate_address(bad)


def test_import_remaps_every_namespace_and_splits_the_slot_range() -> None:
    target, donor = _docs()
    donor_before = donor.to_bytes()
    report = import_subtrees(
        target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS
    )

    assert donor.to_bytes() == donor_before
    assert report["devices"] == [
        {
            "ip_id": "04", "name": "X-51 Switcher", "model": "HD-PS622", "symbol_handle": 9,
            "device_handle": 12, "slot_handle": 7, "slot_materialised": True,
            "donor_symbol_handle": 30, "donor_device_handle": 20, "donor_address": "127.0.0.1",
        }
    ]
    assert report["handle_maps"]["Dv"] == [[20, 12], [21, 13], [23, 14], [24, 15], [25, 16]]
    assert report["handle_maps"]["Et"] == [[1, 2]]
    assert [s["name"] for s in report["signals"]["created"]] == ["Room1_Src", "Room1_Sync", "Room1_Ready"]
    assert report["signals"]["reused"] == [{"handle": 40, "name": "Existing_In", "signal_type": "digital"}]
    assert report["signals"]["reserved"] == [{"role": "S0Nd", "donor_handle": 1, "handle": 1}]
    assert report["signals"]["unbound_pins"] == [{"symbol_handle": 9, "pin": "O5", "donor_signal": 51}]

    (range_block,) = _blocks(target, "Dv", Nm="P4Ethernet", Ad="03,05")
    assert range_block.get("H") == "6,8"
    (slot,) = _blocks(target, "Dv", H="7")
    assert (slot.get("Ad"), slot.get("C1")) == ("04", "12")
    order = [b.get("H") for b in target.blocks if b.obj_type == "Dv" and b.get("PrH") == "3"]
    assert order == ["4.5", "6,8", "7", "9", "10"]
    (root,) = _blocks(target, "Dv", H="12")
    assert (root.get("PrH"), root.get("Ad"), root.get("Nm"), root.get("EtH")) == ("7", "04", "X-51 Switcher", "2")
    assert _blocks(target, "Dv", H="15.16")[0].get("PrH") == "13"
    (card,) = _blocks(target, "Sm", H="7")
    assert [card.get("C1"), card.get("C2"), card.get("mC")] == ["9", "8", "2"]
    (symbol,) = _blocks(target, "Sm", H="9")
    assert (symbol.get("Cmn1"), symbol.get("I3"), symbol.get("O5")) == ("X-51 Switcher", "1", None)
    assert _blocks(target, "Sm", H="4")[0].get("C1") == "11"
    assert _errors(target) == []


def test_import_is_deterministic() -> None:
    outputs = []
    for _ in range(2):
        target, donor = _docs()
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS)
        outputs.append(target.to_bytes())
    assert outputs[0] == outputs[1]


def test_unmapped_and_unused_signal_bindings_are_refused() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-UNMAPPED"):
        import_subtrees(target, donor, devices=[SWITCHER], signal_bindings={"Src_Select": None})
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-BINDING-UNUSED"):
        import_subtrees(target, donor, devices=[SWITCHER], signal_bindings={"Nope": None}, unmapped="unbind")
    assert target.to_bytes() == target_program()


def test_signal_type_mismatch_and_second_driver_are_refused() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-TYPE"):
        import_subtrees(target, donor, devices=[SWITCHER], signal_bindings={"Src_Select": "Existing_In"}, unmapped="unbind")
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-DRIVERS"):
        import_subtrees(target, donor, devices=[SWITCHER], signal_bindings={"Sync_Fb": "Existing_Fb"}, unmapped="unbind")


@pytest.mark.parametrize("name", ["1", "0", "Local", "LOCAL"])
def test_an_imported_signal_may_not_be_created_under_a_reserved_name(name) -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match=f"DT-SIGNAL-RESERVED: signal: '{name}' is a SIMPL reserved signal name"):
        import_subtrees(target, donor, devices=[SWITCHER], signal_bindings={"Src_Select": name}, unmapped="unbind")
    assert target.to_bytes() == target_program()


def test_pin_binding_past_declared_shape_is_refused_naming_the_index() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match=r"DT-PIN-SHAPE.*I7: index 7 is past the declared shape mI=6"):
        import_subtrees(
            target, donor, devices=[SWITCHER], unmapped="unbind",
            pin_bindings=[PinBinding(30, "I7", "X-52_[Input]", "analog")],
        )
    with pytest.raises(DeviceTreeError, match=r"O7: index 7 is past the declared shape tO=6"):
        import_subtrees(
            target, donor, devices=[SWITCHER], unmapped="unbind",
            pin_bindings=[PinBinding(30, "O7", "X-52_[Output]", "analog")],
        )
    report = import_subtrees(
        target, donor, devices=[SWITCHER], unmapped="unbind",
        pin_bindings=[PinBinding(30, "O6", "X-52_[Output]", "serial")],
    )
    assert report["pin_bindings"][0]["pin"] == "O6"


def test_pin_shape_guard_bounds_inputs_by_mI_and_outputs_by_tO() -> None:
    pairs = [("H", "5"), ("mI", "3"), ("mO", "2"), ("tO", "4")]
    require_pin_within_shape(pairs, "I3")
    require_pin_within_shape(pairs, "O4")
    with pytest.raises(PinShapeError, match="I4: index 4"):
        require_pin_within_shape(pairs, "I4")
    with pytest.raises(PinShapeError, match="O5: index 5"):
        require_pin_within_shape(pairs, "O5")
    with pytest.raises(PinShapeError, match="no declared tO"):
        require_pin_within_shape([("H", "5")], "O1")
    with pytest.raises(PinShapeError, match="not a pin index"):
        require_pin_within_shape(pairs, "P1")


@pytest.mark.parametrize(
    ("ip_id", "code"),
    [("20", "DT-IP-ID-OCCUPIED"), ("01", "DT-IP-ID-INVALID"), ("30", "DT-IP-ID-UNAVAILABLE")],
)
def test_unusable_target_ip_id_is_refused(ip_id, code) -> None:
    target, donor = _docs()
    root = EthernetDeviceRoot(30, "B1", "HD-PS622", ip_id, "X")
    with pytest.raises(DeviceTreeError, match=code):
        import_subtrees(target, donor, devices=[root], unmapped="unbind")
    assert target.to_bytes() == target_program()


def test_donor_device_identity_must_agree() -> None:
    target, donor = _docs()
    for root in (
        EthernetDeviceRoot(30, "B1", "HD-PS621", "04", "X"),
        EthernetDeviceRoot(31, "B1", "HD-PS622", "04", "X"),
        EthernetDeviceRoot(30, "B2", "HD-PS622", "04", "X"),
    ):
        with pytest.raises(DeviceTreeError, match="DT-DONOR-DEVICE-MISMATCH|DT-IP-ID-VACANT"):
            import_subtrees(target, donor, devices=[root], unmapped="unbind")


def test_unsupported_records_and_dependencies_are_refused() -> None:
    target, donor = _docs(extra_device_fields=[("VtpH", "1")])
    with pytest.raises(DeviceTreeError, match="DT-SUBTREE-INCONSISTENT.*VtpH=1 is unresolved"):
        import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind")
    target, donor = _docs(module_in_logic=True)
    with pytest.raises(DeviceTreeError, match="DT-MODULE-DEPENDENCY"):
        import_subtrees(target, donor, logic=[LogicRoot(60, 4)], unmapped="unbind")
    report = import_subtrees(
        target, donor, logic=[LogicRoot(60, 4)], unmapped="same-name",
        dependency_check=lambda block: {"asset_id": "fixture/" + (block.get("Nm") or "")},
    )
    assert report["dependencies"] == [{"donor_symbol_handle": 62, "asset_id": "fixture/Room Helper.umc"}]


def test_unwiring_a_logic_symbol_pin_is_refused_but_a_device_pin_is_not() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-PIN-REQUIRED.*I1 of logic symbol 'OR'"):
        import_subtrees(target, donor, logic=[LogicRoot(60, 4)], unmapped="unbind")
    report = import_subtrees(
        target, donor, logic=[LogicRoot(60, 4)], unmapped="unbind",
        pin_bindings=[PinBinding(61, "I1", "Room1_On", "digital"), PinBinding(61, "I2", "Room1_Sync", "digital"),
                      PinBinding(61, "O1", "Room1_Ready", "digital")],
    )
    assert report["signals"]["unbound_pins"] == []


def test_driver_file_dependency_is_refused() -> None:
    target, donor = _docs(ir_driver=True)
    with pytest.raises(DeviceTreeError, match="DT-FILE-DEPENDENCY.*DrF"):
        import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind")


def test_donor_shared_drivers_copy_but_joining_a_driven_target_signal_is_refused() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-DRIVERS"):
        import_subtrees(
            target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name",
            signal_bindings={"Sync_Fb": "Room1_Out", "Room_Ready": "Room1_Out"},
        )
    target, donor = _docs(shared_driver=True)
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name")
    shared = next(s for s in report["signals"]["created"] if s["name"] == "Sync_Fb")
    assert sum(b.get("O1") == str(shared["handle"]) or b.get("O2") == str(shared["handle"]) for b in target.blocks) == 2
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-DRIVERS"):
        import_subtrees(
            target, donor, devices=[SWITCHER], unmapped="unbind",
            pin_bindings=[PinBinding(30, "O2", "Existing_Fb", "digital")],
        )


def test_device_carried_logic_outside_the_import_is_refused() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-DEVICE-OUTSIDE-IMPORT"):
        import_subtrees(target, donor, logic=[LogicRoot(30, 4)], unmapped="unbind")
    with pytest.raises(DeviceTreeError, match="DT-PARENT-INVALID"):
        import_subtrees(target, donor, logic=[LogicRoot(60, 7)], unmapped="unbind")


def test_ip_id_move_vacates_the_old_slot_and_keeps_card_order() -> None:
    target, _ = _docs()
    report = set_ethernet_ip_id(target, "20", "05")
    assert report["from"] == {"ip_id": "20", "slot_handle": 10}
    assert report["to"] == {"ip_id": "05", "slot_handle": 8, "slot_materialised": True}
    (old,) = _blocks(target, "Dv", H="10")
    assert old.get("mC") is None and old.get("C1") is None
    (device,) = _blocks(target, "Dv", H="11")
    assert (device.get("PrH"), device.get("Ad")) == ("8", "05")
    assert [d["ip_id"] for d in ethernet_devices(target)] == ["05"]
    assert _errors(target) == []
    with pytest.raises(DeviceTreeError, match="DT-IP-ID-VACANT"):
        set_ethernet_ip_id(target, "20", "06")
    with pytest.raises(DeviceTreeError, match="DT-IP-ID-UNAVAILABLE"):
        set_ethernet_ip_id(target, "05", "06")


def test_address_edit_replaces_only_the_device_et_record() -> None:
    target, _ = _docs()
    with pytest.raises(DeviceTreeError, match="DT-ADDRESS-STALE"):
        set_ethernet_address(target, "20", "203.0.113.1", "203.0.113.2")
    report = set_ethernet_address(target, "20", "127.0.0.1", "panel-01.example.com")
    assert report["record_handle"] == 1
    assert _blocks(target, "Et", H="1")[0].get("IPA") == "panel-01.example.com"
    assert ethernet_devices(target)[0]["address"] == "panel-01.example.com"


@pytest.mark.parametrize(
    ("binding", "error"),
    [
        (PinBinding(30, "I1", "Pin_Type", "analog"), "pin I1 of donor Sm H=30 is digital, not analog"),
        (PinBinding(30, "I6", "Pin_Type", "digital"), "pin I6 of donor Sm H=30 is serial, not digital"),
        (PinBinding(30, "O5", "Pin_Type", "serial"), "pin O5 of donor Sm H=30 is analog, not serial"),
        (PinBinding(61, "I1", "Pin_Type", "serial"), "pin I1 of donor Sm H=61 is digital, not serial"),
        (PinBinding(61, "O1", "Pin_Type", "analog"), "pin O1 of donor Sm H=61 is digital, not analog"),
        (PinBinding(31, "I1", "Pin_Type", "digital"), "DT-PIN-TYPE-UNKNOWN"),
    ],
)
def test_pin_binding_must_carry_the_pins_own_type(binding, error) -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match=re.escape(error)):
        import_subtrees(
            target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name",
            pin_bindings=[binding],
        )
    report = import_subtrees(
        target, donor, devices=[SWITCHER], unmapped="unbind",
        pin_bindings=[PinBinding(30, "I1", "Pin_Digital", "digital"), PinBinding(30, "I6", "Pin_Serial", "serial")],
    )
    assert [b["pin"] for b in report["pin_bindings"]] == ["I1", "I6"]


@pytest.mark.parametrize(
    "block",
    [
        [("ObjTp", "DSJ"), ("H", "1"), ("DspSymH1", "61")],
        [("ObjTp", "VTP"), ("H", "1"), ("DvH", "20"), ("SGDFile", "Panel.sgd")],
        [("ObjTp", "EtU"), ("H", "1"), ("DvH", "20")],
        [("ObjTp", "Cs"), ("H", "9"), ("DvH", "23")],
    ],
)
def test_any_record_linking_into_the_import_is_refused(block) -> None:
    target, donor = _docs(extra_blocks=[block])
    key = next(k for k, _ in block if k not in {"ObjTp", "H"})
    with pytest.raises(DeviceTreeError, match=f"DT-UNSUPPORTED-RECORD.*through {key}="):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name")


def test_donor_address_must_be_replaced_or_explicitly_kept() -> None:
    target, donor = _docs(device_address="198.51.100.3")
    with pytest.raises(DeviceTreeError, match="DT-DONOR-ADDRESS.*'198.51.100.3'"):
        import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind")
    report = import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind", readdressed_ip_ids=frozenset({"04"}))
    assert report["devices"][0]["donor_address"] == "198.51.100.3"
    target, donor = _docs(device_address="198.51.100.3")
    kept = import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind", keep_donor_addresses=True)
    assert kept["devices"][0]["donor_address"] == "198.51.100.3"


def test_rebinding_a_pin_does_not_create_its_donor_signal() -> None:
    target, donor = _docs()
    report = import_subtrees(
        target, donor, devices=[SWITCHER], unmapped="same-name",
        pin_bindings=[PinBinding(30, "O5", "Room1_Out", "analog")],
    )
    assert {s["name"] for s in report["signals"]["created"]} == {"Room1_Out", "Sync_Fb", "Src_Select"}
    assert report["pin_bindings"][0]["replaced_donor_signal"] == 51
    target, donor = _docs()
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-BINDING-UNUSED"):
        import_subtrees(
            target, donor, devices=[SWITCHER], unmapped="same-name", signal_bindings={"Src_Fb": "Kept"},
            pin_bindings=[PinBinding(30, "O5", "Room1_Out", "analog")],
        )


def test_same_name_reuse_of_an_existing_target_signal_needs_opt_in() -> None:
    target = _targets(extra_signals=[(46, "Room_On")])
    donor = RawDocument.parse_bytes(donor_program())
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-EXISTS.*'Room_On'"):
        import_subtrees(target, donor, logic=[LogicRoot(60, 4)], unmapped="same-name")
    report = import_subtrees(target, donor, logic=[LogicRoot(60, 4)], unmapped="same-name", reuse_existing_signals=True)
    assert [s["name"] for s in report["signals"]["reused"]] == ["Room_On"]
    target = _targets(extra_signals=[(46, "Room_On")])
    explicit = import_subtrees(target, donor, logic=[LogicRoot(60, 4)], unmapped="same-name", signal_bindings={"Room_On": "Room_On"})
    assert [s["name"] for s in explicit["signals"]["reused"]] == ["Room_On"]


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"logic_fields": [("CedH", "1")]}, "DT-SUBTREE-INCONSISTENT: donor Sm H=61 CedH=1 is unresolved"),
        ({"logic_fields": [("I3", "53")]}, "DT-PIN-SHAPE.*I3: index 3 is past the declared shape mI=2"),
        ({"dense_gate_hole": True}, "DT-PIN-HOLE: Sm H=12 would leave required input I2 empty"),
        ({"logo": True}, "DT-FILE-DEPENDENCY.*LgF"),
    ],
)
def test_malformed_or_unsupported_donor_shapes_are_refused(options, error) -> None:
    target, donor = _docs(**options)
    with pytest.raises(DeviceTreeError, match=error):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name")


def test_reserved_node_without_a_target_role_is_refused() -> None:
    target = _targets(roles=("S1Nd", "SLNd"))
    donor = RawDocument.parse_bytes(donor_program())
    with pytest.raises(DeviceTreeError, match="DT-RESERVED-NODE.*S0Nd"):
        import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind")


from smw_parser.device_tree import subtree_footprint  # noqa: E402

HELPER_PARAMETERS = (("mP", "2"), ("P1", "Lobby"), ("P2", "203.0.113.5"))


def _logic_import(target, donor, **options):
    return import_subtrees(
        target, donor, logic=[LogicRoot(60, 4)], unmapped="same-name",
        dependency_check=lambda block: {}, **options,
    )


def test_import_replaces_comments_and_module_parameters_on_the_copies_only() -> None:
    target, donor = _docs(module_in_logic=True, module_parameters=HELPER_PARAMETERS)
    report = _logic_import(
        target, donor, symbol_comments={60: "Room 07 Logic"}, parameter_values={(62, 1): "Room 07"},
    )
    folder, helper = (dict(report["handle_maps"]["Sm"])[h] for h in (60, 62))
    assert _blocks(target, "Sm", H=str(folder))[0].get("Cmn1") == "Room 07 Logic"
    copy = _blocks(target, "Sm", H=str(helper))[0]
    assert (copy.get("P1"), copy.get("P2")) == ("Room 07", "203.0.113.5")
    assert _blocks(donor, "Sm", H="60")[0].get("Cmn1") == "Room Logic"
    assert report["symbol_comments"] == [
        {"donor_symbol_handle": 60, "symbol_handle": folder, "before": "Room Logic", "after": "Room 07 Logic"}
    ]
    assert report["module_parameters"] == [
        {"donor_symbol_handle": 62, "symbol_handle": helper, "parameter": 1, "before": "Lobby", "after": "Room 07"}
    ]


def test_import_without_comment_or_parameter_maps_reports_neither() -> None:
    target, donor = _docs(module_in_logic=True, module_parameters=HELPER_PARAMETERS)
    report = _logic_import(target, donor)
    assert "symbol_comments" not in report and "module_parameters" not in report


@pytest.mark.parametrize(
    ("options", "code"),
    [
        ({"symbol_comments": {99: "x"}}, "DT-LABEL-OUTSIDE"),
        ({"symbol_comments": {61: "x"}}, "DT-LABEL-ABSENT"),
        ({"symbol_comments": {60: "two\nlines"}}, "DT-LABEL-INVALID"),
        ({"parameter_values": {(61, 1): "x"}}, "DT-PARAMETER-UNSUPPORTED"),
        ({"parameter_values": {(62, 3): "x"}}, "DT-PARAMETER-ABSENT"),
        ({"parameter_values": {(62, 1): ""}}, "DT-PARAMETER-INVALID"),
        ({"parameter_values": {(99, 1): "x"}}, "DT-PARAMETER-OUTSIDE"),
    ],
)
def test_comment_and_parameter_refusals_leave_the_target_untouched(options, code) -> None:
    target, donor = _docs(module_in_logic=True, module_parameters=HELPER_PARAMETERS)
    before = target.to_bytes()
    with pytest.raises(DeviceTreeError) as caught:
        _logic_import(target, donor, **options)
    assert caught.value.code == code
    assert target.to_bytes() == before


def test_device_root_comment_is_its_name_and_cannot_be_replaced() -> None:
    target, donor = _docs()
    with pytest.raises(DeviceTreeError) as caught:
        import_subtrees(
            target, donor, devices=[SWITCHER], signal_bindings=BINDINGS, symbol_comments={30: "x"},
        )
    assert caught.value.code == "DT-LABEL-ROOT"


def test_footprint_lists_symbols_and_named_signals_apart_from_reserved_roles() -> None:
    donor = RawDocument.parse_bytes(donor_program())
    footprint = subtree_footprint(donor, [30, 60])
    assert footprint["symbols"] == [30, 31, 60, 61]
    assert [s["name"] for s in footprint["signals"]] == [
        "Src_Select", "Src_Fb", "Sync_Fb", "Room_On", "Room_Ready",
    ]
    assert footprint["signals"][0]["signal_type"] == "analog"
    assert footprint["reserved_roles"] == ["S0Nd"]
    with pytest.raises(DeviceTreeError) as caught:
        subtree_footprint(donor, [60, 61])
    assert caught.value.code == "DT-SUBTREE-OVERLAP"


def test_outside_parent_link_is_read_in_the_blocks_own_namespace() -> None:
    stray_device = [("ObjTp", "Dv"), ("Nm", "Elsewhere"), ("H", "90"), ("PrH", "61"), ("ObjVer", "1")]
    target, donor = _docs(extra_blocks=[stray_device])
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name")
    assert report["logic"][0]["donor_symbol_handle"] == 60


def test_parent_link_from_a_block_of_unknown_kind_is_still_refused() -> None:
    target, donor = _docs(extra_blocks=[[("ObjTp", "XYZ"), ("H", "1"), ("PrH", "61")]])
    with pytest.raises(DeviceTreeError, match="DT-UNSUPPORTED-RECORD.*through PrH=61"):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], unmapped="same-name")


def test_parameter_literal_must_be_one_line() -> None:
    target, donor = _docs(module_in_logic=True, module_parameters=HELPER_PARAMETERS)
    with pytest.raises(DeviceTreeError) as caught:
        _logic_import(target, donor, parameter_values={(62, 1): "two\nlines"})
    assert caught.value.code == "DT-PARAMETER-INVALID"


def test_footprint_counts_drivers_and_consumers_inside_and_outside() -> None:
    donor = RawDocument.parse_bytes(donor_program())
    by_name = {s["name"]: s for s in subtree_footprint(donor, [60])["signals"]}
    assert by_name["Sync_Fb"] == {
        "handle": 52, "name": "Sync_Fb", "signal_type": "digital", "drivers_inside": 0,
        "drivers_outside": 1, "consumers_inside": 1, "consumers_outside": 0,
    }
    assert by_name["Room_Ready"]["drivers_inside"] == 1


def test_only_commented_signals_may_gain_a_second_driver() -> None:
    def joined(name):
        target, donor = _docs()
        bindings = {**BINDINGS, "Sync_Fb": name, "Room_Ready": name}
        return import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)],
                               signal_bindings=bindings)

    assert joined("//Room1_Joined")["signals"]["created"]
    with pytest.raises(DeviceTreeError, match="DT-SIGNAL-DRIVERS"):
        joined("Room1_Joined")


CED_BLOCK = [
    ("ObjTp", "CED"), ("H", "1"), ("SmH", "61"), ("CedVer", "1"), ("CedMod", ""),
    ("GUID", "00000000-0000-0000-0000-000000000001"), ("Hint", "List (Smart Object ID=5)"),
    ("SGControlType", "Subpage Reference List Horizontal"), ("SGControlName", "List"),
]
VTP_BLOCK = [
    ("ObjTp", "VTP"), ("H", "1"), ("DvH", "20"), ("GuiExtType", "1"),
    ("VtpGuid", "00000000-0000-0000-0000-000000000002"), ("VTPFile", "..\\Interface\\Panel.vtp"),
    ("SGDFile", "..\\Interface\\Panel.sgd"), ("VtpVer", "3"), ("TSAddr", "B1"),
]


def _owned_docs(ced=CED_BLOCK, vtp=VTP_BLOCK):
    return _docs(
        logic_fields=[("CedH", "1")], extra_device_fields=[("VtpH", "1")], extra_blocks=[ced, vtp]
    )


def test_ced_and_vtp_records_are_remapped_with_their_owners() -> None:
    target, donor = _owned_docs()
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                            keep_panel_projects=True)
    ced_new = dict(report["handle_maps"]["CED"])[1]
    vtp_new = dict(report["handle_maps"]["VTP"])[1]
    gate = dict(report["handle_maps"]["Sm"])[61]
    device = dict(report["handle_maps"]["Dv"])[20]
    copied_ced = _blocks(target, "CED", H=str(ced_new))[0]
    assert copied_ced.get("SmH") == str(gate) and copied_ced.get("GUID") == dict(CED_BLOCK)["GUID"]
    assert _blocks(target, "Sm", H=str(gate))[0].get("CedH") == str(ced_new)
    copied_vtp = _blocks(target, "VTP", H=str(vtp_new))[0]
    assert (copied_vtp.get("DvH"), copied_vtp.get("TSAddr")) == (str(device), "04")
    assert copied_vtp.get("VTPFile") == dict(VTP_BLOCK)["VTPFile"]
    assert _blocks(target, "Dv", H=str(device))[0].get("VtpH") == str(vtp_new)
    assert _errors(target) == []


def test_v14_reports_without_controls_keep_their_handle_map_keys() -> None:
    target, donor = _docs()
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS)
    assert sorted(report["handle_maps"]) == ["Cm", "Cs", "Db", "Dv", "Et", "Sm"]


@pytest.mark.parametrize(
    ("ced", "vtp", "error"),
    [
        ([*CED_BLOCK, ("CedExtra", "1")], VTP_BLOCK, "DT-UNSUPPORTED-FIELD: donor CED H=1 carries \\['CedExtra'\\]"),
        ([*CED_BLOCK[:2], ("SmH", "62"), *CED_BLOCK[3:]], VTP_BLOCK, "DT-SUBTREE-INCONSISTENT.*CedH=1 is unresolved"),
        (CED_BLOCK, [*VTP_BLOCK[:-1], ("TSAddr", "B2")], "DT-UNSUPPORTED-RECORD.*TSAddr='B2'"),
        (CED_BLOCK, [*VTP_BLOCK, ("VtpLinkH", "3")], "DT-UNSUPPORTED-FIELD: donor VTP H=1 carries a handle field"),
    ],
)
def test_malformed_controls_and_panel_records_are_refused(ced, vtp, error) -> None:
    target, donor = _owned_docs(ced, vtp)
    before = target.to_bytes()
    with pytest.raises(DeviceTreeError, match=error):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS)
    assert target.to_bytes() == before


def test_a_control_naming_an_imported_symbol_that_does_not_own_it_is_refused() -> None:
    stray = [("ObjTp", "CED"), ("H", "2"), ("SmH", "61"), ("SGControlType", "x")]
    target, donor = _docs(logic_fields=[("CedH", "1")], extra_blocks=[CED_BLOCK, stray])
    with pytest.raises(DeviceTreeError, match="CED H=2 names Sm H=61, which does not name it back"):
        import_subtrees(target, donor, logic=[LogicRoot(60, 4)], unmapped="same-name")


from smw_parser.tests.device_tree_fixture import panels_program  # noqa: E402


def test_controls_and_panel_records_are_numbered_past_the_targets_own() -> None:
    target = RawDocument.parse_bytes(panels_program())
    _, donor = _owned_docs()
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                            keep_panel_projects=True)
    assert report["handle_maps"]["CED"] == [[1, 3]] and report["handle_maps"]["VTP"] == [[1, 3]]
    gate = dict(report["handle_maps"]["Sm"])[61]
    assert _blocks(target, "Sm", H=str(gate))[0].get("CedH") == "3"
    assert _blocks(target, "CED", H="3")[0].get("SmH") == str(gate)
    assert _blocks(target, "CED", H="1")[0].get("SmH") == "12"
    assert _errors(target) == []


def test_each_imported_panel_takes_its_own_ip_id() -> None:
    target = _targets()
    donor = RawDocument.parse_bytes(panels_program())
    report = import_subtrees(
        target, donor,
        devices=[EthernetDeviceRoot(8, "20", "TSW-1070", "03", "P1"), EthernetDeviceRoot(9, "10", "TSW-1070", "05", "P2")],
        unmapped="unbind", keep_panel_projects=True,
    )
    by_device = {d["device_handle"]: d["ip_id"] for d in report["devices"]}
    for _, new in report["handle_maps"]["VTP"]:
        record = _blocks(target, "VTP", H=str(new))[0]
        assert record.get("TSAddr") == by_device[int(record.get("DvH"))]
    assert sorted(by_device.values()) == ["03", "05"]


def test_vtp_address_matches_its_device_case_insensitively() -> None:
    target, donor = _owned_docs(vtp=[*VTP_BLOCK[:-1], ("TSAddr", "b1")])
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                            keep_panel_projects=True)
    assert _blocks(target, "VTP", H=str(report["handle_maps"]["VTP"][0][1]))[0].get("TSAddr") == "04"


def test_a_repeated_ced_field_is_refused() -> None:
    target, donor = _owned_docs(ced=[*CED_BLOCK, ("Hint", "again")])
    with pytest.raises(DeviceTreeError, match="DT-UNSUPPORTED-FIELD: donor CED H=1 carries a repeated field"):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS)


def test_moving_a_panel_whose_vtp_address_disagrees_is_refused() -> None:
    doc = RawDocument.parse_bytes(panels_program())
    _blocks(doc, "VTP", H="1")[0].set("TSAddr", "21")
    before = doc.to_bytes()
    with pytest.raises(DeviceTreeError, match="DT-SUBTREE-INCONSISTENT: VTP H=1 TSAddr disagrees"):
        set_ethernet_ip_id(doc, "20", "03")
    assert doc.to_bytes() == before
    moved = RawDocument.parse_bytes(panels_program())
    assert set_ethernet_ip_id(moved, "20", "03")["panel_record_handle"] == 1
    assert _blocks(moved, "VTP", H="1")[0].get("TSAddr") == "03"


def test_a_panel_record_on_a_non_root_device_is_refused() -> None:
    target, donor = _docs(extra_blocks=[[("ObjTp", "VTP"), ("H", "1"), ("DvH", "23"), ("TSAddr", "01")]])
    _blocks(donor, "Dv", H="23")[0].set("VtpH", "1")
    with pytest.raises(DeviceTreeError, match="DT-UNSUPPORTED-RECORD: donor VTP H=1 TSAddr='01'"):
        import_subtrees(target, donor, devices=[SWITCHER], unmapped="unbind")


def test_an_outside_block_linking_to_an_imported_control_is_refused() -> None:
    target, donor = _docs(
        logic_fields=[("CedH", "1")], extra_device_fields=[("VtpH", "1")],
        extra_blocks=[CED_BLOCK, VTP_BLOCK, [("ObjTp", "XYZ"), ("H", "1"), ("CedH", "1")]],
    )
    with pytest.raises(DeviceTreeError, match="DT-UNSUPPORTED-RECORD.*through CedH=1"):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS)


def test_a_donor_panel_project_path_requires_mapping_and_may_clear_vtp() -> None:
    target, donor = _owned_docs()
    with pytest.raises(DeviceTreeError, match="DT-FILE-DEPENDENCY: donor VTP H=1 names panel-project files"):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS)
    mapped = {30: {"VTPFile": None, "SGDFile": "..\\Interface\\Target.sgd"}}
    report = import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                             panel_projects=mapped)
    record = _blocks(target, "VTP", H=str(report["handle_maps"]["VTP"][0][1]))[0]
    assert (record.get("VTPFile"), record.get("SGDFile")) == ("", "..\\Interface\\Target.sgd")
    assert report["panel_projects"][0]["fields"] == {"SGDFile": "..\\Interface\\Target.sgd", "VTPFile": ""}


@pytest.mark.parametrize("vtp_file", [None, "..\\Interface\\Target.vtp"])
def test_clearing_sgd_is_refused_before_mutating_the_target(vtp_file) -> None:
    target, donor = _owned_docs()
    before = target.to_bytes()
    with pytest.raises(DeviceTreeError, match="DT-PANEL-GRAPHICS-REQUIRED.*Sm H=30.*VTP H=1"):
        import_subtrees(
            target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
            panel_projects={30: {"VTPFile": vtp_file, "SGDFile": None}},
        )
    assert target.to_bytes() == before


def test_retaining_an_already_empty_sgd_is_refused() -> None:
    vtp = [(key, "" if key == "SGDFile" else value) for key, value in VTP_BLOCK]
    target, donor = _owned_docs(vtp=vtp)
    before = target.to_bytes()
    with pytest.raises(DeviceTreeError, match="DT-PANEL-GRAPHICS-REQUIRED"):
        import_subtrees(
            target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
            keep_panel_projects=True,
        )
    assert target.to_bytes() == before


def test_legacy_vtp_without_smart_graphics_may_clear_project_paths() -> None:
    vtp = [(key, value) for key, value in VTP_BLOCK if key not in {"GuiExtType", "SGDFile"}]
    target, donor = _owned_docs(vtp=vtp)
    report = import_subtrees(
        target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
        panel_projects={30: {"VTPFile": None, "SGDFile": None}},
    )
    record = _blocks(target, "VTP", H=str(report["handle_maps"]["VTP"][0][1]))[0]
    assert record.get("VTPFile") == record.get("SGDFile") == ""


@pytest.mark.parametrize(
    ("projects", "code"),
    [
        ({30: {"VTPFile": None}}, "DT-PANEL-PROJECT"),
        ({31: {"VTPFile": None, "SGDFile": None}}, "DT-PANEL-PROJECT-UNUSED"),
        ({30: {"VTPFile": "two\nlines", "SGDFile": None}}, "DT-LABEL-INVALID"),
    ],
)
def test_malformed_panel_project_mappings_are_refused(projects, code) -> None:
    target, donor = _owned_docs()
    with pytest.raises(DeviceTreeError) as caught:
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                        panel_projects=projects)
    assert caught.value.code == code


def test_every_unknown_vtp_field_is_refused() -> None:
    target, donor = _owned_docs(vtp=[*VTP_BLOCK, ("PanelColour", "blue")])
    with pytest.raises(DeviceTreeError, match="DT-UNSUPPORTED-FIELD: donor VTP H=1 carries \\['PanelColour'\\]"):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                        keep_panel_projects=True)


@pytest.mark.parametrize("field", ["VTPFile", "SGDFile", "TSAddr"])
def test_a_repeated_vtp_field_is_refused(field) -> None:
    target, donor = _owned_docs(vtp=[*VTP_BLOCK, (field, dict(VTP_BLOCK)[field])])
    with pytest.raises(DeviceTreeError, match="DT-UNSUPPORTED-FIELD: donor VTP H=1 carries a repeated field"):
        import_subtrees(target, donor, devices=[SWITCHER], logic=[LogicRoot(60, 4)], signal_bindings=BINDINGS,
                        panel_projects={30: {"VTPFile": "T.vtp", "SGDFile": None}})
