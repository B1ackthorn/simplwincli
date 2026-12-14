from __future__ import annotations

import pytest

from simplwin_authoring.room_template import RoomTemplateError, apply_rename_rules


def _module_instance(number: int, address: str, port: str) -> dict:
    return {
        "instance_id": f"room-{number:02d}",
        "room_name": f"Room {number:02d}",
        "rename_rules": [{"kind": "prefix", "from": "Ipv4 ", "to": f"Room{number:02d} "}],
        "signal_bindings": {},
        "devices": {},
        "parameters": {"address": {"literal": address}, "port": {"literal": port}},
    }


MODULE_MAP = {
    "schema_version": "simplwin.room-template-map/v1",
    "template": {
        "source": {"kind": "target"},
        "room_name": "Fourth instance",
        "logic_subtrees": [{"donor_symbol_handle": 24, "parent_handle": 4}],
        "ethernet_devices": [],
        "module_parameters": [
            {"key": "address", "donor_symbol_handle": 24, "parameter": 1, "domain": "ipv4-address-literal"},
            {"key": "port", "donor_symbol_handle": 24, "parameter": 2, "domain": "tcp-port-literal"},
        ],
        "invariant_parameters": [],
        "uniqueness_domains": [],
        "shared_signals": ["Ipv4 Trig A", "Ipv4 Trig B", "Ipv4 Trig C", "Ipv4 Trig D"],
        "placeholders": ["Ipv4 Go A", "Ipv4 Go B", "Ipv4 Go C"],
        "unmatched_signals": "refuse",
    },
    "instances": [
        _module_instance(1, "192.0.2.21", "5001"),
        _module_instance(2, "192.0.2.22", "5002"),
    ],
}


def _args(fx: dict) -> tuple:
    return fx["manifest"], fx["lock"], fx["store"]


def test_rename_rules_take_the_first_match_and_keep_comment_markers() -> None:
    rules = [
        {"kind": "prefix", "from": "x-51", "to": "X-151"},
        {"kind": "substring", "from": "South", "to": "Room 7"},
    ]
    assert apply_rename_rules("//X-51_[Source~]", rules) == "//X-151_[Source~]"
    assert apply_rename_rules("X-51_South", rules) == "X-151_South"
    assert apply_rename_rules("M-01 [south mics]", rules) == "M-01 [Room 7 mics]"
    assert apply_rename_rules("Z-00_[System_Initialized]", rules) is None


def test_parameter_kinds_name_why_a_symbol_cannot_be_mapped() -> None:
    from simplwin_authoring.room_template import _parameter_kind
    from smw_parser.parse_smw import RawBlock

    assert _parameter_kind(RawBlock([("SmC", "155")])) is None
    assert _parameter_kind(RawBlock([("SmC", "103")])) == "simpl+"
    assert _parameter_kind(RawBlock([("SmC", "155"), ("DvH", "4")])) == "device"
    assert _parameter_kind(RawBlock([("SmC", "98")])) == "stock"


def test_room_name_is_replaced_only_as_a_whole_token() -> None:
    from simplwin_authoring.room_template import _relabel

    assert _relabel("Classroom Room", [], "Room", "Lab 03") == "Classroom Lab 03"
    assert _relabel("Room 10 [Room 1]", [], "Room 1", "Room 3") == "Room 10 [Room 3]"


def test_module_versions_share_one_family() -> None:
    from simplwin_authoring.room_template import _module_family, _normalised

    assert _module_family("Room Switcher v1.2.0.umc") == _module_family("Room Switcher v1.2.1.umc")
    assert _module_family("Room Control v1.5.3.umc") != _module_family("Room Switcher v1.2.1.umc")
    assert _normalised(" roomLevel1 ") == _normalised("ROOMLEVEL1") and _normalised("b1") == _normalised("B1")


def test_values_compare_by_domain_through_quotes_padding_and_number_forms() -> None:
    from simplwin_authoring.room_template import _normalised

    assert _normalised('"62"') == _normalised("62") == _normalised(" 062 ")
    assert _normalised("01") == _normalised("1") and _normalised('"B1"') == _normalised("b1")
    assert _normalised("502d", "tcp-port-literal") == _normalised("502", "tcp-port-literal")
    assert _normalised("192.0.2.05", "ipv4-address-literal") == _normalised("192.0.2.5", "ipv4-address-literal")
    assert _normalised("synRoom01Level") != _normalised("synRoom1Level")
    assert _normalised("3s", "tcp-port-literal", existing=True) != _normalised("3", "tcp-port-literal")
    for ambiguous in ('"62', '62"', '6"2', '"6"2"'):
        with pytest.raises(RoomTemplateError) as caught:
            _normalised(ambiguous)
        assert caught.value.code == "RT-VALUE-AMBIGUOUS"


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("Example Rooms Controller v4.0.X.umc", "Example Rooms Controller v3.1.0.umc"),
        ("Example Rooms Controller v4.0.X.umc", "Example Rooms Controller v4.0.1.umc"),
        ("Simple Touchscreen v1.4.0.umc", "Simple Touchscreen v1.5.4.umc"),
        ("Room Switcher V1.2.1.umc", "Room Switcher v1.2.0.umc"),
    ],
)
def test_version_names_of_any_shape_share_a_family(left, right) -> None:
    from simplwin_authoring.room_template import _module_family

    assert _module_family(left) == _module_family(right)
    assert _module_family(left) != _module_family("Room Control v1.5.3.umc")
