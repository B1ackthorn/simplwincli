from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from simplwin_scenario import cli
from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.document import parse_scenario
from simplwin_scenario.draft import draft_scenario
from simplwin_scenario.tests import _build as build

REPO_ROOT = Path(__file__).resolve().parents[3]
EXAMPLE = REPO_ROOT / "examples" / "and-gate" / "AndGate.smw"


def _package(root: Path, *, boot: str | None = None) -> Path:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("boot.bt", boot if boot is not None else (
            "[LG_BOOT_DATA]\r\nBinFileName=chain.bin\r\nSMWFileName=Chain Or Not.smw\r\n"
            "CompileDateTime=8/15/2026 12:00 AM\r\n"))
        bundle.writestr("chain.bin", b"program")
    path = root / "chain.lpz"
    path.write_bytes(archive.getvalue())
    return path


def _draft(tmp_path, *checks, **options):
    return parse_scenario(draft_scenario(build.contract(), package=_package(tmp_path), requests=list(checks),
                                         host="192.0.2.10", port=22, slot=1, **options))


def test_a_draft_binds_the_package_identity_and_keeps_the_typed_order(tmp_path):
    scenario = _draft(tmp_path, ("record", "Out"), ("set", "In_A=1"), ("set", "Level=0x10"), ("wait", "200"),
                      ("expect", "Out=1"), ("eventually", "Echo=hello"), ("never", "Mid=1"))
    assert scenario.identity_fields == (("Program File", "Chain Or Not.smw"), ("Compiled On", "8/15/2026 12:00 AM"))
    assert [step.kind for step in scenario.steps] == [
        "snapshot", "stimulus", "stimulus", "sleep", "assert_exact", "assert_eventual", "assert_never"]
    assert scenario.steps[2].value == 16 and scenario.steps[5].value == "hello"
    assert [ref["name"] for ref in scenario.snapshot] == ["Out"]
    assert scenario.scenario_id == "chain-or-not/check"
    assert (scenario.target.host, scenario.target.port, scenario.target.slot) == ("192.0.2.10", 22, 1)


def test_a_scenario_that_drives_nothing_is_a_valid_draft(tmp_path):
    scenario = _draft(tmp_path, ("expect", "Out=0"))
    assert [step.kind for step in scenario.steps] == ["assert_exact"] and scenario.snapshot == ()


@pytest.mark.parametrize("flag, name", [("expect", "Echo"), ("never", "Echo"), ("set", "Label")])
def test_a_step_that_reads_a_serial_signal_back_is_refused(tmp_path, flag, name):
    with pytest.raises(ScenarioError) as refused:
        _draft(tmp_path, (flag, f"{name}=x"), ("expect", "Out=0"))
    assert refused.value.code == "SCN-DRAFT-SERIAL-READBACK"


@pytest.mark.parametrize("checks, code", [
    ([("set", "In_A=1")], "SCN-DRAFT-NO-CHECK"),
    ([("set", "Out=1"), ("expect", "Out=1")], "SCN-SIGNAL-OUTPUT-ONLY"),
    ([("expect", "Nope=1")], "SCN-SIGNAL-MISSING"),
    ([("expect", "In_A=high")], "SCN-DRAFT-VALUE"),
    ([("expect", "In_A")], "SCN-DRAFT-VALUE"),
    ([("wait", "soon"), ("expect", "In_A=0")], "SCN-DRAFT-VALUE"),
])
def test_a_draft_that_could_not_check_anything_is_refused(tmp_path, checks, code):
    with pytest.raises(ScenarioError) as refused:
        _draft(tmp_path, *checks)
    assert refused.value.code == code


def test_a_package_without_a_program_identity_is_refused(tmp_path):
    package = _package(tmp_path, boot="[LG_BOOT_DATA]\r\nBinFileName=chain.bin\r\n")
    with pytest.raises(ScenarioError) as refused:
        draft_scenario(build.contract(), package=package, requests=[("expect", "Out=0")],
                       host="192.0.2.10", port=22, slot=1)
    assert refused.value.code == "SCN-DRAFT-PACKAGE"


def test_the_command_writes_a_new_file_that_validates_and_never_replaces_one(tmp_path, capsys):
    policy = tmp_path / "target.json"
    policy.write_text(json.dumps({
        "schema_version": "simplwin.target-policy/v1", "target_id": "lab/processor-1",
        "target_profile": "crestron/4-series/fixture", "endpoint": {"host": "192.0.2.10", "port": 22},
        "identity_sha256": "c" * 64, "classification": "lab", "allowed_slots": [1],
        "transactional_deploy": True, "runtime_truth_table_required": False}))
    argv = ["draft", "--source", str(EXAMPLE), "--package", str(_package(tmp_path)), "--target-policy", str(policy),
            "--slot", "1", "--output", str(tmp_path / "check.json"),
            "--set", "Input_1=1", "--set", "Input_2=1", "--eventually", "Output_1=1"]
    assert cli.main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["output"] == str(tmp_path / "check.json") and report["target"]["host"] == "192.0.2.10"
    assert cli.main(["validate", str(tmp_path / "check.json"), "--source", str(EXAMPLE)]) == 0
    capsys.readouterr()
    before = (tmp_path / "check.json").read_bytes()
    assert cli.main(argv) == 2
    assert "SCN-DRAFT-OUTPUT-EXISTS" in capsys.readouterr().err
    assert (tmp_path / "check.json").read_bytes() == before
    assert cli.main([*argv[:7], "--slot", "2", "--output", str(tmp_path / "other.json"), "--expect", "Output_1=0"]) == 2
    assert "allows slots [1]" in capsys.readouterr().err
