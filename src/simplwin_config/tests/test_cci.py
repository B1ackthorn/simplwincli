from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path

import pytest

from simplwin_config import cci
from simplwin_config.report import build_config_report
from smw_parser.parse_smw import Program


pytestmark = pytest.mark.usefixtures("installed_device_cues")


def write_program(root: Path, *, password: str = "0d", optional: str = "0d") -> Path:
    root.mkdir(exist_ok=True)
    source = root / "test.smw"
    source.write_text(
        "[\nObjTp=Sm\nH=10\nSmC=103\nNm=CCI Config Processor.usp\nP4=1d\nP5=Config.ccp\n]\n"
        "[\nObjTp=Sm\nH=20\nSmC=103\nNm=CCI Config Item String.usp\n"
        "P1=Source name\nP2=0d\nP3=1d\nP4=source-04\nP5=1d\nP6=Source label\n"
        f"P7=DVD\nP8={optional}\nP9={password}\nP10=100d\nO1=100\n]\n"
        "[\nObjTp=Sm\nH=30\nSmC=5\nNm=Panel\nI1=100\nP1=Independent default\n]\n"
        "[\nObjTp=Sg\nH=100\nNm=Source_04_Name\nSgTp=4\n]\n"
    )
    for filename, name, cues in (
        (cci.PROCESSOR_MODULE, "CCI_ConfigProcessor v1.0.5", {
            2: "[~UNUSED~]", 3: "[~UNUSED~]", 4: "ProcessorID", 5: "FilePath",
        }),
        (cci.STRING_MODULE, "CCI_ConfigItem_String v1.0.5", {
            2: "[~UNUSED~]", 3: "ProcessorID", 4: "UniqueID", 5: "Category",
            6: "Description", 7: "DefaultValue", 8: "IsOptional,0d,1d",
            9: "IsPassword,0d,1d", 10: "MaxStringSize",
        }),
    ):
        lines = ["[BEGIN]", "ObjTp=Symbol", f"Name={name}", f"SmplCName={filename}",
                 "ParamCue1=[Reference Name]"]
        lines.extend(f"ParamCue{index}={cue}" for index, cue in cues.items())
        if filename == cci.STRING_MODULE:
            lines.extend(["OutputList2Cue1=Value", "OutputList2SigType1=Serial"])
        lines.append("[END]")
        (root / Path(filename).with_suffix(".ush")).write_text("\n".join(lines) + "\n")
    return source


def snapshot_document(*, value="HDMI", password=False):
    return {"CategoryList": [{"Id": "sources", "ItemList": [{
        "$type": "CCI_ConfigSupport.Data.ConfigStringItem, CCI_ConfigSupport",
        "Id": "source-04", "Description": "Source label", "IsPassword": password,
        "IsValueOptional": False, "Value": value, "DefaultValue": "Old file default",
    }]}]}


def snapshot(**kwargs):
    return cci.parse_snapshot(json.dumps(snapshot_document(**kwargs)).encode())


def report(root, **kwargs):
    return build_config_report(Program.load(root / "test.smw"), root, **kwargs)


def test_source_defaults_and_consumers_are_marked_without_claiming_runtime_values(tmp_path):
    write_program(tmp_path)
    result = report(tmp_path)
    item, = result["cci_configuration"]["items"]
    assert item["interface"]["status"] == "matched"
    assert item["source_default"] == "DVD"
    assert item["comparison"] == "snapshot-not-supplied"
    assert item["runtime_verified"] is False
    assert item["outputs"][0]["consumers"] == [{"handle": 30, "pin": 1}]
    rows = {row["handle"]: row for row in result["instances"]}
    default = next(row for row in rows[20]["parameters"] if row["index"] == 7)
    assert "may override" in default["value_authority"]
    assert rows[30]["cci_inputs"][0]["item_handle"] == 20
    assert "value_authority" not in rows[30]["parameters"][0]


@pytest.mark.parametrize("value, optional, expected", [
    ("HDMI", "0d", "saved-value-differs"), ("DVD", "0d", "same-text"),
    ("", "0d", "source-default-fallback"), (None, "0d", "source-default-fallback"),
    ("", "1d", "saved-value-differs"), (None, "1d", "saved-value-differs"),
])
def test_saved_value_comparison_uses_program_default_not_snapshot_default(tmp_path, value, optional, expected):
    write_program(tmp_path, optional=optional)
    result = report(tmp_path, cci_snapshot=snapshot(value=value), cci_processor_handle=10)
    item, = result["cci_configuration"]["items"]
    assert item["comparison"] == expected
    assert item["saved_value"] == value
    assert result["cci_configuration"]["snapshot"]["items"][0]["snapshot_default"] == "Old file default"
    assert result["report_sha256"] != report(tmp_path)["report_sha256"]


@pytest.mark.parametrize("source_secret, snapshot_secret", [(True, False), (False, True), (True, True)])
def test_password_values_are_redacted_everywhere(tmp_path, source_secret, snapshot_secret):
    path = write_program(tmp_path, password="1d" if source_secret else "0d")
    path.write_text(path.read_text().replace("P7=DVD", "P7=private-source-value"))
    parsed = snapshot(value="private-saved-value", password=snapshot_secret)
    before = deepcopy(parsed)
    result = report(tmp_path, cci_snapshot=parsed, cci_processor_handle=10)
    encoded = json.dumps(result)
    assert "private-source-value" not in encoded
    assert "private-saved-value" not in encoded
    assert "Old file default" not in encoded
    assert result["cci_configuration"]["items"][0]["comparison"] == "redacted"
    assert parsed == before


def test_source_password_default_is_masked_without_snapshot(tmp_path):
    write_program(tmp_path, password="1d")
    assert "DVD" not in json.dumps(report(tmp_path))


@pytest.mark.parametrize("interface_change", ["missing", "version", "cue", "duplicate", "symlink"])
def test_unverified_interface_does_not_label_parameters_as_verified_values(tmp_path, interface_change):
    write_program(tmp_path)
    header = tmp_path / "CCI Config Item String.ush"
    if interface_change == "missing":
        header.unlink()
    elif interface_change == "version":
        header.write_text(header.read_text().replace("v1.0.5", "v9.0.0"))
    elif interface_change == "cue":
        header.write_text(header.read_text().replace("ParamCue7=DefaultValue", "ParamCue7=Other"))
    elif interface_change == "duplicate":
        header.write_text(header.read_text().replace("ParamCue7=DefaultValue", "ParamCue7=DefaultValue\nParamCue7=Other"))
    else:
        target = tmp_path / "outside.ush"
        header.rename(target)
        header.symlink_to(target)
    result = report(tmp_path)
    assert result["cci_configuration"]["items"][0]["interface"]["status"] != "matched"
    assert "DVD" not in json.dumps(result)


def test_case_insensitive_header_and_crlf_are_supported(tmp_path):
    write_program(tmp_path)
    path = tmp_path / "CCI Config Item String.ush"
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    path.rename(path.with_name(path.name.upper()))
    assert report(tmp_path)["cci_configuration"]["items"][0]["interface"]["status"] == "matched"


@pytest.mark.parametrize("handle", [None, True, "10", 999])
def test_snapshot_requires_an_explicit_valid_processor_handle(tmp_path, handle):
    write_program(tmp_path)
    with pytest.raises(cci.CciConfigError):
        report(tmp_path, cci_snapshot=snapshot(), cci_processor_handle=handle)


@pytest.mark.parametrize("duplicate", ["processor", "item"])
def test_ambiguous_source_identity_refuses_comparison(tmp_path, duplicate):
    path = write_program(tmp_path)
    program = Program.load(path)
    block = next(block for block in program.raw.blocks if block.get("H") == ("10" if duplicate == "processor" else "20"))
    text = "[\n" + "\n".join(f"{key}={'40' if key == 'H' else value}" for key, value in block.pairs) + "\n]\n"
    path.write_text(path.read_text() + text)
    with pytest.raises(cci.CciConfigError, match="ambiguous|duplicate"):
        report(tmp_path, cci_snapshot=snapshot(), cci_processor_handle=10)


def test_encoded_source_default_is_not_silently_decoded(tmp_path):
    path = write_program(tmp_path)
    path.write_text(path.read_text().replace("P7=DVD", r"P7=\x44VD"))
    result = report(tmp_path, cci_snapshot=snapshot(), cci_processor_handle=10)
    assert result["cci_configuration"]["items"][0]["comparison"] == "encoded-source-default"


@pytest.mark.parametrize("kind, value", [
    ("ConfigBooleanItem", True), ("ConfigIntegerRangeItem", -3),
    ("ConfigIPAddressItem", {"IPAddress": "192.0.2.1", "IPPort": 22}),
    ("ConfigListItem", {"Value": "HDMI", "Index": 4}),
])
def test_other_snapshot_types_are_preserved_without_inventing_source_bindings(kind, value):
    data = snapshot_document()
    item = data["CategoryList"][0]["ItemList"][0]
    item.update({"$type": f"CCI_ConfigSupport.Data.{kind}, CCI_ConfigSupport", "Value": value, "DefaultValue": value})
    parsed = cci.parse_snapshot(json.dumps(data).encode())
    assert parsed["items"][0]["saved_value"] == value


def test_decimal_snapshot_values_keep_exact_precision():
    data = json.dumps(snapshot_document()).replace("ConfigStringItem", "ConfigDecimalRangeItem")
    data = data.replace('"HDMI"', "1.1234567890123456789012345678").replace('"Old file default"', "0.0000000000000000000000000001")
    item, = cci.parse_snapshot(data.encode())["items"]
    assert item["saved_value"] == "1.1234567890123456789012345678"
    assert item["value_encoding"] == "decimal-text"


@pytest.mark.parametrize("change", ["type", "duplicate-id", "missing-value", "bad-password", "bad-value"])
def test_invalid_snapshot_shapes_refuse_without_echoing_values(change):
    data = snapshot_document(value="do-not-echo-this")
    item = data["CategoryList"][0]["ItemList"][0]
    if change == "type":
        item["$type"] = "System.Diagnostics.Process, System"
    elif change == "duplicate-id":
        data["CategoryList"][0]["ItemList"].append(deepcopy(item))
    elif change == "missing-value":
        del item["Value"]
    elif change == "bad-password":
        item["IsPassword"] = "false"
    else:
        item["Value"] = {"secret": "do-not-echo-this"}
    with pytest.raises(cci.CciConfigError) as exc:
        cci.parse_snapshot(json.dumps(data).encode())
    assert "do-not-echo-this" not in str(exc.value)


@pytest.mark.parametrize("payload", [b'{"CategoryList":[],"CategoryList":[]}', b'\xff', b'[]', b'{"CategoryList":[],"unused":NaN}', b'[' * 1200])
def test_malformed_json_and_nonfinite_metadata_refuse(payload):
    with pytest.raises(cci.CciConfigError):
        cci.parse_snapshot(payload)


def test_snapshot_resource_limits(monkeypatch):
    data = json.dumps(snapshot_document()).encode()
    monkeypatch.setattr(cci, "MAX_SNAPSHOT_BYTES", len(data) - 1)
    with pytest.raises(cci.CciConfigError, match="byte limit"):
        cci.parse_snapshot(data)
    monkeypatch.setattr(cci, "MAX_SNAPSHOT_BYTES", len(data))
    monkeypatch.setattr(cci, "MAX_ITEMS", 0)
    with pytest.raises(cci.CciConfigError, match="bound"):
        cci.parse_snapshot(data)


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_snapshot_under_an_aliased_folder_is_read(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "Config.ccp").write_text(json.dumps(snapshot_document()))
    (tmp_path / "linked").symlink_to(real, target_is_directory=True)
    assert cci.load_snapshot(tmp_path / "linked" / "Config.ccp") == cci.load_snapshot(real / "Config.ccp")


@pytest.mark.parametrize("kind", ["leaf-symlink", pytest.param(
    "fifo", marks=pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs require POSIX"))])
def test_snapshot_file_reads_reject_links_and_special_files(tmp_path, kind):
    real = tmp_path / "real"
    real.mkdir()
    source = real / "Config.ccp"
    source.write_text(json.dumps(snapshot_document()))
    if kind == "leaf-symlink":
        candidate = tmp_path / "Config.ccp"
        candidate.symlink_to(source)
    else:
        candidate = tmp_path / "Config.ccp"
        os.mkfifo(candidate)
    with pytest.raises(cci.CciConfigError, match="regular non-symlink"):
        cci.load_snapshot(candidate)


def test_cli_and_controller_return_the_shared_snapshot_report(tmp_path, capsys):
    from simplwin_config.cli import main
    from simplwin_controller.adapters import build_program_config_report

    path = write_program(tmp_path)
    config = tmp_path / "Config.ccp"
    config.write_text(json.dumps(snapshot_document()))
    assert main(["config", str(path), "--cci-config", str(config), "--cci-processor-handle", "10", "--json"]) == 0
    cli = json.loads(capsys.readouterr().out)
    controlled = build_program_config_report({"path": str(path), "cci_config": str(config), "cci_processor_handle": 10})
    assert cli == controlled.data
