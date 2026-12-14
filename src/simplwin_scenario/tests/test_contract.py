from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_scenario.contract import (
    ScenarioError,
    encode_value,
    load_contract,
    normalize_value,
    parse_value,
)
from simplwin_scenario.tests import _build as build


def test_a_source_that_yields_no_signal_table_is_refused_by_name(tmp_path: Path):
    bogus = tmp_path / "not-a-program.smw"
    bogus.write_bytes(b"this is not a SIMPL Windows document")
    with pytest.raises(ScenarioError) as excinfo:
        load_contract(bogus)
    assert excinfo.value.code == "SCN-SOURCE-NOT-ANALYZABLE"


def _resolve(contract, name, *, for_stimulus=False, **overrides):
    reference = dict(build.ref(contract, name)) if _has(contract, name) else dict(overrides)
    reference.update(overrides)
    return contract.resolve(reference, where="test", for_stimulus=for_stimulus)


def _has(contract, name) -> bool:
    return any(entry.name == name for entry in contract.entries)


def test_a_name_the_locked_source_does_not_declare_is_missing():
    contract = build.contract()
    with pytest.raises(ScenarioError) as excinfo:
        contract.resolve(
            {"name": "Nonexistent", "signum": 99, "type": "digital"},
            where="test",
            for_stimulus=False,
        )
    assert excinfo.value.code == "SCN-SIGNAL-MISSING"


def test_an_ambiguous_name_resolves_to_neither_signal():
    contract = build.contract(ambiguous=["In_A"])
    with pytest.raises(ScenarioError) as excinfo:
        _resolve(contract, "In_A")
    assert excinfo.value.code == "SCN-SIGNAL-AMBIGUOUS"


def test_a_signum_below_the_reserved_floor_belongs_to_the_firmware():
    contract = build.contract((("Low", 7, "digital", "input"),))
    with pytest.raises(ScenarioError) as excinfo:
        _resolve(contract, "Low")
    assert excinfo.value.code == "SCN-SIGNAL-RESERVED"


def test_a_driven_signal_refuses_stimulus_but_allows_observation():
    contract = build.contract()
    assert _resolve(contract, "Out").signum == 35
    with pytest.raises(ScenarioError) as excinfo:
        _resolve(contract, "Out", for_stimulus=True)
    assert excinfo.value.code == "SCN-SIGNAL-OUTPUT-ONLY"


def test_a_pinned_signum_or_type_that_moved_under_the_scenario_is_a_mismatch():
    contract = build.contract()
    with pytest.raises(ScenarioError) as excinfo:
        _resolve(contract, "In_A", signum=999)
    assert excinfo.value.code == "SCN-SIGNAL-MISMATCH"
    with pytest.raises(ScenarioError) as excinfo:
        _resolve(contract, "In_A", type="analog")
    assert excinfo.value.code == "SCN-SIGNAL-MISMATCH"


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("digital", True, 1),
        ("digital", 0, 0),
        ("analog", 65535, 65535),
        ("serial", "hello", "hello"),
    ],
)
def test_declared_values_normalize_to_their_type(kind, value, expected):
    assert normalize_value(kind, value, where="t") == expected


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("digital", 2),
        ("digital", "1"),
        ("analog", True),
        ("analog", 65536),
        ("analog", -1),
        ("serial", 1),
        ("serial", "Ā"),
        ("serial", "x" * 256),
    ],
)
def test_a_value_of_the_wrong_type_is_refused(kind, value):
    with pytest.raises(ScenarioError) as excinfo:
        normalize_value(kind, value, where="t")
    assert excinfo.value.code == "SCN-VALUE-TYPE"


def test_values_encode_the_way_this_console_accepts_them():
    assert encode_value("digital", 1) == "1"
    assert encode_value("analog", 4096) == "4096"
    assert encode_value("serial", "AB") == '"\\x41\\x42"'


@pytest.mark.parametrize(
    ("kind", "raw", "expected"),
    [
        ("digital", "1", 1),
        ("analog", "4096d", 4096),
        ("analog", "0x1000", 4096),
        ("analog", "-1", 0xFFFF),
        ("serial", "<empty>", ""),
        ("serial", "", ""),
        ("serial", "[54][34][45][2D][41]", "T4E-A"),
        ("serial", "[68][65][6c][6C][6F]", "hello"),
        ("serial", "[00][FF]", "\x00\xff"),
    ],
)
def test_a_readback_is_read_as_its_declared_type(kind, raw, expected):
    assert parse_value(kind, raw, where="t") == expected


def test_a_serial_readback_in_no_known_form_is_refused_not_taken_literally():
    with pytest.raises(ScenarioError) as excinfo:
        parse_value("serial", "hello", where="t")
    assert excinfo.value.code == "SCN-READBACK-UNPARSEABLE"
    with pytest.raises(ScenarioError) as excinfo:
        parse_value("serial", "[54][3]", where="t")
    assert excinfo.value.code == "SCN-READBACK-UNPARSEABLE"


def test_a_readback_that_does_not_parse_under_its_type_is_named_not_coerced():
    with pytest.raises(ScenarioError) as excinfo:
        parse_value("digital", "4096d", where="t")
    assert excinfo.value.code == "SCN-READBACK-UNPARSEABLE"
    with pytest.raises(ScenarioError) as excinfo:
        parse_value("analog", "banana", where="t")
    assert excinfo.value.code == "SCN-READBACK-UNPARSEABLE"
