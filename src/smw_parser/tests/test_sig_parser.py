import json
import struct

import pytest

from smw_parser.sig_parser import HEADER, main, parse_sig, to_json_dict


def write_sig(path, entries):
    data = bytearray(HEADER)
    for name, address, marker in entries:
        encoded = name.encode("utf-16le")
        data.extend(struct.pack("<H", len(encoded) + 8) + encoded + struct.pack("<IH", address, marker))
    path.write_bytes(data)
    return path


def test_internal_addresses_do_not_alias_lower_top_level_signals(tmp_path):
    path = write_sig(tmp_path / "program.sig", [
        ("Control", 32, 0x0000), ("::Internal:S-1.2.00010020", 0x10020, 0x0701),
        ("::Internal:S-1.3.00020020", 0x20020, 0x0701),
    ])
    document = parse_sig(path)
    assert set(document.by_signum) == {32, 0x10020, 0x20020}
    assert document.by_signum[32].name == "Control"
    assert document.by_signum[0x10020].inner_name == "Internal"
    assert document.by_signum[0x20020].typepath == "S-1.3"
    assert document.unique_top_by_name("Control").signum == 32
    result = to_json_dict(document)
    assert result["Internal@S-1.2"]["signum"] == 0x10020
    assert result["Internal@S-1.3"]["signum"] == 0x20020


@pytest.mark.parametrize("address", [0, 0xFFFF, 0x10000, 0x1FFFF, 0xFFFFFFFF])
def test_full_unsigned_address_is_read_from_trailer(tmp_path, address):
    path = write_sig(tmp_path / "program.sig", [("Value", address, 0x0402)])
    row = parse_sig(path).entries[0]
    assert row.signum == address
    assert row.type == "serial" and row.type_marker == 0x0402


def test_cli_can_lookup_a_wide_runtime_address(tmp_path, capsys):
    path = write_sig(tmp_path / "program.sig", [("::Value:S-1.00010020", 0x10020, 0x0701)])
    assert main([str(path), "--signum", "0x10020"]) == 0
    assert json.loads(capsys.readouterr().out)["signum"] == 0x10020


def test_scenario_keeps_wide_addresses_and_internals_out_of_stimulus(tmp_path):
    from simplwin_scenario.contract import load_vendor_sig_contract

    source = tmp_path / "program.smw"
    source.write_bytes(b"locked source identity")
    path = write_sig(tmp_path / "program.sig", [
        ("Control", 32, 0x0000), ("Wide", 0x10020, 0x0000),
        ("::Internal:S-1.2.00020020", 0x20020, 0x0000),
    ])
    contract = load_vendor_sig_contract(path, source)
    rows = {row.name: row for row in contract.entries}
    assert set(rows) == {"Control", "Wide"}
    assert rows["Control"].settable
    assert rows["Wide"].signum == 0x10020 and not rows["Wide"].settable
