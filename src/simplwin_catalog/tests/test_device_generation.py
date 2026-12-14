from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from unittest.mock import Mock
from pathlib import Path

import pytest

from simplwin_assets import AssetStore
from simplwin_catalog import cli
from simplwin_catalog import device_generation as dg
from simplwin_controller.adapters import (
    AdapterInputError,
    lookup_device_catalog,
    refresh_device_catalog,
)

GENERATION = "999.01.001.00"

IODEV = """\
     ;Copyright
[BEGIN]
     ObjTp=FSgntr
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=TSW-9000
     Code=100
     SymbolCode=200
     FirmwareName=TSW-9000
     Hint=9" panel
     Fixed1=TSW-9000 Buttons
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=TSW-9000 Buttons
     Code=101
     SymbolCode=201
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=HD-PS999
     Code=110
     SymbolCode=210
     FirmwareName=HD-PS999
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=HD-PS999 (Deprecated)
     Code=111
     SymbolCode=211
     FirmwareName=HD-PS999
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=DM-NVX-36xC
     Code=120
     SymbolCode=220
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=DM-NVX-E20-2G
     Code=130
     SymbolCode=230
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=DM-NAX-BTIO-1G-Commercial
     Code=140
     SymbolCode=240
     FirmwareName=DM-NAX-BTIO-1G
[END]
[BEGIN]
     ObjTp=IoDevice
     Name=CP9N
     Code=150
     FirmwareName=CP9N
[END]
"""

SYMLIB = """\
[BEGIN]
     ObjTp=Symbol
     Name=TSW-9000
     Code=200
     MaxVariableInputs=4000
     MaxVariableOutputs=4000
     Expand=expand_inputs_with_outputs
     InputCue1=digital_o#
     OutputCue1=digital_i#
     ParamCue1=Setting,Opt1,Opt2,
[END]
[BEGIN]
     ObjTp=Symbol
     Name=TSW-9000 Buttons
     Code=201
     MinVariableInputs=2
     MaxVariableInputs=2
     MinVariableOutputs=2
     MaxVariableOutputs=2
     InputCue1=Press1
     InputCue2=Press2
     OutputCue1=Press1_Fb
     OutputCue2=Press2_Fb
[END]
[BEGIN]
     ObjTp=Symbol
     Name=HD-PS999
     Code=210
     MinVariableInputs=3
     MaxVariableInputs=3
     MinVariableOutputs=3
     MaxVariableOutputs=3
     MinVariableInputsList2=2
     MaxVariableInputsList2=2
     MinVariableOutputsList2=2
     MaxVariableOutputsList2=2
     InputList2SigType1=Analog
     OutputList2SigType1=Analog
     InputSigType1=Digital
     OutputSigType1=Digital
     InputCue1=Enable
     InputCue2=Raise
     InputCue3=[~UNUSED~]
     OutputCue1=Enable_Fb
     OutputCue2=Sensed
     OutputCue3=[~UNUSED~]
     InputList2Cue1=Level
     InputList2Cue2=Trim
     OutputList2Cue1=Level_Fb
     OutputList2Cue2=Trim_Fb
[END]
[BEGIN]
     ObjTp=Symbol
     Name=HD-PS999 (Deprecated)
     Code=211
     NumFixedInputs=1
     InputCue1=Old
     OutputCue1=Old_Fb
[END]
[BEGIN]
     ObjTp=Symbol
     Name=DM-NVX-36xC
     Code=220
     MinVariableInputs=2
     MaxVariableInputs=2
     MinVariableOutputs=2
     MaxVariableOutputs=2
     InputSigType1=Digital
     InputSigType2=Digital|Analog
     InputCue1=A
     InputCue2=B
     OutputCue1=A_Fb
     OutputCue2=B_Fb
[END]
[BEGIN]
     ObjTp=Symbol
     Name=DM-NVX-E20-2G
     Code=230
     MinVariableInputs=1
     MaxVariableInputs=1
     InputCue1=Mode
[END]
[BEGIN]
     ObjTp=Symbol
     Name=DM-NAX-BTIO-1G-Commercial
     Code=240
     MinVariableInputs=1
     MaxVariableInputs=1
     InputCue1=Gain
[END]
[BEGIN]
     ObjTp=Symbol
     Name=Not In Pinned
     Code=299
     MinVariableInputs=1
     MaxVariableInputs=1
     InputCue1=x
[END]
"""

PINNED = {
    "_cresdb": "999.00.001.00",
    "_libver": "1",
    "symbols": {
        "200": {"nDigital": 3, "nAnalog": 0, "nSerial": 0, "digital": ["a", "b", "c"], "analog": [], "serial": [], "params": {}},
        "201": {"nDigital": 2, "nAnalog": 0, "nSerial": 0, "digital": ["Press1", "Press2"], "analog": [], "serial": [], "params": {}},
        "210": {"nDigital": 3, "nAnalog": 2, "nSerial": 0, "digital": ["Enable", "Lift", "[~UNUSED~]"], "analog": ["Level", "Trim"], "serial": [], "params": {}},
        "220": {"nDigital": 2, "nAnalog": 1, "nSerial": 0, "digital": ["A", "B"], "analog": ["B"], "serial": [], "params": {}},
        "777": {"nDigital": 1, "nAnalog": 0, "nSerial": 0, "digital": ["gone"], "analog": [], "serial": [], "params": {}},
    },
}


def _tree(root: Path, *, ncw: list[str] | None = None) -> Path:
    programming = root / "app" / "Programming"
    programming.mkdir(parents=True)
    (programming / "iodev.tio").write_bytes(IODEV.replace("\n", "\r\n").encode("cp1252"))
    (programming / "symlib.tio").write_bytes(SYMLIB.replace("\n", "\r\n").encode("cp1252"))
    if ncw is not None:
        images = root / "app" / "Images" / "Network Config Wizard"
        images.mkdir(parents=True)
        for name in ncw:
            (images / f"{name}_130x130.png").write_bytes(b"png")
    return root


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "tree")


@pytest.fixture()
def document(tree: Path) -> dict:
    return dg.build_name_index(tree, generation=GENERATION)


def test_parse_tio_keeps_first_value_and_skips_comments() -> None:
    blocks = dg.parse_tio(b"[BEGIN]\r\n  Name=A\r\n  ;Name=B\r\n  Name=C\r\n  Odd\r\n[END]\r\n")
    assert blocks == [{"Name": "A"}]


def test_index_flags_sub_devices_and_keeps_missing_smc(document: dict) -> None:
    by_name = {d["name"]: d for d in document["devices"]}
    assert by_name["TSW-9000"]["top_level"] is True
    assert by_name["TSW-9000 Buttons"]["top_level"] is False
    assert by_name["CP9N"]["smc"] is None
    assert by_name["HD-PS999 (Deprecated)"]["deprecated"] is True
    assert document["generation"]["crestron_database"] == GENERATION


def test_generation_must_be_well_formed(tree: Path) -> None:
    with pytest.raises(dg.DeviceGenerationError):
        dg.build_name_index(tree, generation="228.35")


def test_exact_match_reports_smc_code_and_shape(document: dict) -> None:
    result = dg.lookup_model(document, " hd-ps999 ")
    assert result["status"] == "present" and result["match"] == "exact"
    assert (result["smc"], result["device_code"]) == (210, 110)
    assert result["pin_shape"]["inputs"] == {"digital": 3, "analog": 2, "serial": 0}
    assert result["pin_shape"]["outputs"] == {"digital": 3, "analog": 2, "serial": 0}
    assert result["generation"] == GENERATION
    assert [r["relation"] for r in result["related"]] == ["deprecated-variant"]
    assert result["related"][0]["smc"] == 211


def test_expandable_symbol_reports_capacity_not_literal_cues(document: dict) -> None:
    shape = dg.lookup_model(document, "TSW-9000")["pin_shape"]
    assert shape["expandable"] is True
    assert shape["max_variable"]["in"][0] == 4000
    assert shape["parameters"] == 1
    assert "expandable: up to" in shape["summary"]


def test_dual_type_input_occupies_both_lists(document: dict) -> None:
    shape = dg.lookup_model(document, "DM-NVX-363C")["pin_shape"]
    assert shape["inputs"] == {"digital": 2, "analog": 1, "serial": 0}


def test_firmware_name_match_is_labelled(document: dict) -> None:
    result = dg.lookup_model(document, "DM-NAX-BTIO-1G")
    assert (result["match"], result["matched_name"], result["smc"]) == (
        "firmware-name",
        "DM-NAX-BTIO-1G-Commercial",
        240,
    )
    assert result["evidence_strength"] == "authoritative"


def test_family_wildcard_and_ordering_suffix_are_inferred(document: dict) -> None:
    family = dg.lookup_model(document, "DM-NVX-363C")
    assert (family["match"], family["matched_name"], family["evidence_strength"]) == (
        "family-wildcard",
        "DM-NVX-36xC",
        "inferred",
    )
    suffix = dg.lookup_model(document, "DM-NVX-E20-2G-W-T")
    assert (suffix["match"], suffix["matched_name"], suffix["evidence_strength"]) == (
        "sku-suffix",
        "DM-NVX-E20-2G",
        "inferred",
    )


@pytest.mark.parametrize(
    "model",
    ["DM-NVX-E20-2GX", "TSW", "DM-NVX-36C", "DM-NVX-3633C", "TSW-9001", "HD-PS99"],
)
def test_near_misses_are_absent_not_matched(document: dict, model: str) -> None:
    result = dg.lookup_model(document, model)
    assert result["status"] == "absent"
    assert result["message"] == f"absent from generation {GENERATION}"
    assert result["smc"] is None and "unknown" not in json.dumps(result).casefold()


def test_processor_without_symbol_code_says_so(document: dict) -> None:
    result = dg.lookup_model(document, "CP9N")
    assert result["status"] == "present" and result["smc"] is None
    assert "no symbol code" in result["smc_note"]


def test_empty_model_is_refused(document: dict) -> None:
    with pytest.raises(dg.DeviceGenerationError):
        dg.lookup_model(document, "   ")


def test_presence_only_index_never_supplies_an_smc_and_caveats_negatives(tmp_path: Path) -> None:
    root = _tree(tmp_path / "t", ncw=["CCC-110", "HD-PS999"])
    document = dg.build_name_index(root, generation=GENERATION)
    present = dg.lookup_model(document, "CCC-110")
    assert present["status"] == "present"
    assert present["evidence_strength"] == "presence-only"
    assert present["smc"] is None and present["pin_shape"] is None
    assert "presence-only" in present["source_index"]
    primary = dg.lookup_model(document, "HD-PS999")
    assert primary["smc"] == 210 and "presence-only" not in primary["source_index"]
    absent = dg.lookup_model(document, "ZZZ-1")
    assert absent["status"] == "absent"
    assert "does not show a model is absent" in absent["caveat"]
    assert any("presence-only" in item for item in absent["searched"])


def test_no_presence_index_means_no_caveat(document: dict) -> None:
    assert "caveat" not in dg.lookup_model(document, "ZZZ-1")


def test_regenerated_cues_classify_every_pinned_symbol(tree: Path) -> None:
    candidate, report = dg.regenerate_cues(
        (tree / "app/Programming/symlib.tio").read_bytes(), PINNED, generation=GENERATION
    )
    assert report["from_generation"] == "999.00.001.00" and report["to_generation"] == GENERATION
    assert report["carried_forward_expandable"] == [200]
    assert report["absent_from_new_generation"] == [777]
    assert [c["smc"] for c in report["changed"]] == [210]
    assert report["unchanged"] == 2
    assert candidate["_cresdb"] == GENERATION
    assert candidate["symbols"]["200"] == PINNED["symbols"]["200"]
    assert candidate["symbols"]["777"] == PINNED["symbols"]["777"]
    assert candidate["symbols"]["210"]["digital"] == ["Enable", "Raise", "[~UNUSED~]"]
    assert candidate["symbols"]["210"]["digital_out"] == ["Enable_Fb", "Sensed", "[~UNUSED~]"]
    assert "299" not in candidate["symbols"]
    assert 210 in report["output_names_differ_smcs"]


def test_cues_diff_annotates_a_named_model(document: dict, tree: Path) -> None:
    _, report = dg.regenerate_cues(
        (tree / "app/Programming/symlib.tio").read_bytes(), PINNED, generation=GENERATION
    )
    note = dg.annotate_gls_part_cn(document, report, name="HD-PS999")
    assert note["smcs"] == [210, 211]
    assert [c["smc"] for c in note["input_cues_changed_in_candidate"]] == [210]
    assert note["output_names_differ_from_input_names"] == [210]


def _pinned_file(tmp_path: Path) -> Path:
    path = tmp_path / "pinned.json"
    path.write_text(json.dumps(PINNED), encoding="utf-8")
    return path


def test_refresh_stages_unpromoted_candidate_and_lookup_reads_it(tmp_path: Path, tree: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    receipt = dg.refresh_generation(
        out_dir=tmp_path / "out",
        pinned_cues=_pinned_file(tmp_path),
        tree=tree,
        generation=GENERATION,
        store=store,
    )
    assert receipt["promoted"] is False and receipt["store"]["state"] == "candidate"
    assert {a.asset_id for a in store.list_assets()} == {
        dg.NAME_INDEX_ASSET,
        dg.CUES_CANDIDATE_ASSET,
        dg.CUES_DIFF_ASSET,
    }
    with pytest.raises(Exception):
        store.resolve_channel(dg.GENERATION_SNAPSHOT)
    answer = dg.lookup_in_store(AssetStore(tmp_path / "store", read_only=True), ["HD-PS999", "NOPE-1"])
    assert answer["generation"] == GENERATION
    assert answer["provenance"]["snapshot_state"] == "candidate"
    assert answer["provenance"]["promoted"] is False
    assert [r["status"] for r in answer["results"]] == ["present", "absent"]
    diff = json.loads((tmp_path / "out" / GENERATION / "device-cues-diff.json").read_text())
    assert diff["gls_part_cn"]["model"] == "GLS-PART-CN"


def test_refresh_never_writes_the_pinned_cues_and_refuses_reuse(tmp_path: Path, tree: Path) -> None:
    pinned = _pinned_file(tmp_path)
    before = pinned.read_bytes()
    kwargs = dict(out_dir=tmp_path / "out", pinned_cues=pinned, tree=tree, generation=GENERATION)
    dg.refresh_generation(**kwargs)
    assert pinned.read_bytes() == before
    with pytest.raises(dg.DeviceGenerationError, match="already exists"):
        dg.refresh_generation(**kwargs)


@pytest.mark.parametrize("kind", ["file", "empty-directory", "directory"])
def test_racing_generation_destination_survives_publication(tmp_path, tree, monkeypatch, kind):
    out = tmp_path / "out"
    target = out / GENERATION
    publish = dg.publish_new

    def race(source, destination):
        if kind == "file":
            target.write_bytes(b"existing")
        else:
            target.mkdir()
            if kind == "directory":
                (target / "marker").touch()
        return publish(source, destination)

    monkeypatch.setattr(dg, "publish_new", race)
    with pytest.raises(dg.DeviceGenerationError, match="could not move"):
        dg.refresh_generation(out_dir=out, pinned_cues=_pinned_file(tmp_path), tree=tree, generation=GENERATION)
    assert list(out.iterdir()) == [target]
    if kind == "file":
        assert target.read_bytes() == b"existing"
    else:
        assert list(target.iterdir()) == ([target / "marker"] if kind == "directory" else [])


def test_generation_scan_and_overlay_refuse_a_junction(tmp_path, monkeypatch):
    base = tmp_path / "base"
    overlay = tmp_path / "overlay"
    base.mkdir()
    (overlay / "linked").mkdir(parents=True)
    (overlay / "linked" / "data").write_bytes(b"input")
    monkeypatch.setattr(Path, "is_junction", lambda path: path == overlay / "linked")
    with pytest.raises(dg.DeviceGenerationError, match="junction"):
        dg.find_generation_files(overlay)
    with pytest.raises(dg.DeviceGenerationError, match="junction"):
        dg.overlay_tree(base, overlay)
    assert list(base.iterdir()) == []


def test_overlay_preserves_a_file_created_during_publication(tmp_path, monkeypatch):
    base, overlay = tmp_path / "base", tmp_path / "overlay"
    base.mkdir()
    overlay.mkdir()
    (overlay / "data").write_bytes(b"incoming")
    publish = dg.publish_new

    def race(source, target):
        target.write_bytes(b"existing")
        return publish(source, target)

    monkeypatch.setattr(dg, "publish_new", race)
    assert dg.overlay_tree(base, overlay)["differing"] == ["data"]
    assert (base / "data").read_bytes() == b"existing"


def test_refresh_needs_a_source_and_a_generation(tmp_path: Path, tree: Path) -> None:
    pinned = _pinned_file(tmp_path)
    with pytest.raises(dg.DeviceGenerationError):
        dg.refresh_generation(out_dir=tmp_path / "o1", pinned_cues=pinned, tree=tree)
    with pytest.raises(dg.DeviceGenerationError):
        dg.refresh_generation(out_dir=tmp_path / "o2", pinned_cues=pinned, generation=GENERATION)


def test_refresh_refuses_a_tree_without_definitions(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(dg.DeviceGenerationError, match="not a Crestron Database payload"):
        dg.refresh_generation(
            out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), tree=empty, generation=GENERATION
        )


def _fake_extractor(monkeypatch, packages):
    from simplwin_assets import sources

    def run(argv, **kwargs):
        assert argv[:4] == [sys.executable, "--extract", "--silent", "--output-dir"]
        output, installer = map(Path, argv[4:])
        tree = packages.get(installer.read_text().strip())
        if tree is None:
            return subprocess.CompletedProcess(argv, 3, stderr=b"unknown package")
        shutil.copytree(tree, output, dirs_exist_ok=True)
        return subprocess.CompletedProcess(argv, 0, stderr=b"")

    monkeypatch.setattr(sources, "subprocess", Mock(wraps=subprocess, run=run))
    return sys.executable


def test_refresh_from_installer_extracts_without_running_it(tmp_path: Path, tree: Path, monkeypatch) -> None:
    installer = tmp_path / f"crestron_database_{GENERATION}.exe"
    installer.write_bytes(b"synthetic package")
    fake = _fake_extractor(monkeypatch, {"synthetic package": tree})
    receipt = dg.refresh_generation(
        out_dir=tmp_path / "out",
        pinned_cues=_pinned_file(tmp_path),
        installer=installer,
        innoextract=str(fake),
    )
    assert receipt["generation"] == GENERATION
    assert receipt["tree_source"] == "installer"
    assert receipt["installer"]["filename"] == installer.name and len(receipt["installer"]["sha256"]) == 64


def test_installer_without_a_generation_in_its_name_is_refused(tmp_path: Path) -> None:
    installer = tmp_path / "setup.exe"
    installer.write_bytes(b"x")
    with pytest.raises(dg.DeviceGenerationError, match="carries no generation"):
        dg.refresh_generation(out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), installer=installer)


def test_lookup_without_an_index_points_at_the_refresh_command(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    with pytest.raises(dg.DeviceGenerationError, match=r"device-refresh.*--tree, --installer or --from-store"):
        dg.lookup_in_store(store, ["TSW-1070"])


def test_unknown_generation_is_refused_with_the_available_ones(tmp_path: Path, tree: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    dg.refresh_generation(
        out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), tree=tree, generation=GENERATION, store=store
    )
    with pytest.raises(dg.DeviceGenerationError, match=GENERATION):
        dg.lookup_in_store(store, ["HD-PS999"], generation="111.11.111.11")


def test_tampered_index_blob_fails_its_content_lock(tmp_path: Path, tree: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    dg.refresh_generation(
        out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), tree=tree, generation=GENERATION, store=store
    )
    descriptor = store.get_asset(dg.NAME_INDEX_ASSET, GENERATION)
    blob = store.blob_path(descriptor.sha256)
    os.chmod(blob, 0o644)
    blob.write_bytes(blob.read_bytes() + b" ")
    with pytest.raises(dg.DeviceGenerationError, match="content lock"):
        dg.lookup_in_store(store, ["HD-PS999"])


@pytest.fixture()
def staged_store(tmp_path: Path, tree: Path) -> Path:
    store = AssetStore(tmp_path / "store", create=True)
    dg.refresh_generation(
        out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), tree=tree, generation=GENERATION, store=store
    )
    return tmp_path / "store"


def test_cli_lookup_equals_core_and_controller_adapter(
    staged_store: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    models = ["TSW-9000", "NOPE-1", "DM-NVX-E20-2G-W-T"]
    assert cli.main(["lookup", "--store", str(staged_store), *models]) == 0
    printed = json.loads(capsys.readouterr().out)
    core = dg.lookup_in_store(AssetStore(staged_store, read_only=True), models)
    adapter = lookup_device_catalog({"store": str(staged_store), "models": models, "generation": None})
    assert printed == json.loads(json.dumps(core))
    assert adapter.success and json.loads(json.dumps(adapter.data)) == printed


def test_cli_lookup_from_index_file(
    tmp_path: Path, document: dict, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "index.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert cli.main(["lookup", "--index", str(path), "HD-PS999"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["results"][0]["smc"] == 210 and printed["provenance"]["promoted"] is False


def test_cli_lookup_refuses_cleanly_without_an_index(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    AssetStore(tmp_path / "store", create=True)
    assert cli.main(["lookup", "--store", str(tmp_path / "store"), "TSW-1070"]) == 2
    assert "device-refresh" in capsys.readouterr().err


def test_cli_device_refresh_from_tree(
    tmp_path: Path, tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    AssetStore(tmp_path / "store", create=True)
    argv = [
        "device-refresh", "--tree", str(tree), "--generation", GENERATION,
        "--out", str(tmp_path / "out"), "--store", str(tmp_path / "store"),
        "--pinned-cues", str(_pinned_file(tmp_path)),
    ]
    assert cli.main(argv) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["promoted"] is False and receipt["generation"] == GENERATION


def test_cli_device_refresh_from_store_needs_an_acquired_installer(tmp_path: Path) -> None:
    AssetStore(tmp_path / "store", create=True)
    with pytest.raises(SystemExit, match="update-candidate"):
        cli.main(["device-refresh", "--from-store", "--store", str(tmp_path / "store"), "--out", str(tmp_path / "o")])


@pytest.mark.parametrize(
    "payload",
    [
        {"models": [], "generation": None},
        {"models": ["ok", 3], "generation": None},
        {"models": ["x"] * 65, "generation": None},
        {"models": ["ok"], "generation": 5},
    ],
)
def test_adapter_rejects_malformed_payloads(staged_store: Path, payload: dict) -> None:
    with pytest.raises(AdapterInputError):
        lookup_device_catalog({"store": str(staged_store), **payload})


def test_refresh_adapter_takes_exactly_one_source(tmp_path: Path) -> None:
    with pytest.raises(AdapterInputError):
        refresh_device_catalog({"out": str(tmp_path), "pinned_cues": str(tmp_path), "store": str(tmp_path)})
    with pytest.raises(AdapterInputError):
        refresh_device_catalog(
            {"out": "o", "pinned_cues": "p", "store": "s", "tree": "t", "installer": "i"}
        )


def test_container_device_lists_its_fixed_slot_components(tmp_path: Path) -> None:
    root = _tree(tmp_path / "t")
    programming = root / "app" / "Programming"
    extra = (
        "[BEGIN]\r\n     ObjTp=IoDevice\r\n     Name=Box-1\r\n     Code=300\r\n     SymbolCode=400\r\n"
        "     Fixed2=Box-1 Inputs\r\n     Fixed1=TSW-9000 Buttons\r\n     Fixed3=Missing Part\r\n[END]\r\n"
    )
    with (programming / "iodev.tio").open("ab") as handle:
        handle.write(extra.encode("cp1252"))
    document = dg.build_name_index(root, generation=GENERATION)
    result = dg.lookup_model(document, "Box-1")
    assert result["components_total"] == 3
    names = [c["name"] for c in result["components"]]
    assert names == ["TSW-9000 Buttons", "Box-1 Inputs", "Missing Part"]
    assert result["components"][0]["smc"] == 201
    assert result["components"][0]["pin_shape"].startswith("in d2/a0/s0")
    assert result["components"][2]["smc"] is None


DEVICE_VERSION = "200.001.001.00"


@pytest.fixture
def split_extractor(tmp_path: Path, tree: Path, monkeypatch) -> str:
    crestron = tmp_path / "pkg-crestron"
    (crestron / "app" / "Access Files").mkdir(parents=True)
    (crestron / "app" / "Access Files" / "cnctrldb22000.mdb").write_bytes(b"mdb")
    (crestron / "app" / "Images").mkdir()
    (crestron / "app" / "Images" / "shared.png").write_bytes(b"from-crestron")
    (crestron / "app" / "Images" / "same.png").write_bytes(b"same")
    device = tmp_path / "pkg-device"
    (device / "app" / "Programming").mkdir(parents=True)
    for name in ("iodev.tio", "symlib.tio"):
        (device / "app" / "Programming" / name).write_bytes((tree / "app" / "Programming" / name).read_bytes())
    (device / "app" / "images").mkdir()
    (device / "app" / "images" / "SHARED.png").write_bytes(b"from-device")
    (device / "app" / "images" / "only-device.png").write_bytes(b"d")
    (device / "app" / "images" / "SAME.png").write_bytes(b"same")
    return _fake_extractor(monkeypatch, {"crestron": crestron, "device": device})


def _installers(tmp_path: Path) -> tuple[Path, Path]:
    control = tmp_path / f"crestron_database_{GENERATION}.exe"
    control.write_text("crestron\n")
    device = tmp_path / f"device_database_{DEVICE_VERSION}.exe"
    device.write_text("device\n")
    return control, device


def test_refresh_overlays_the_device_database_onto_the_crestron_database(tmp_path: Path, split_extractor) -> None:
    control, device = _installers(tmp_path)
    receipt = dg.refresh_generation(
        out_dir=tmp_path / "out",
        pinned_cues=_pinned_file(tmp_path),
        installer=control,
        device_installer=device,
        innoextract=split_extractor,
    )
    assert receipt["generation"] == GENERATION and receipt["device_database"] == DEVICE_VERSION
    assert receipt["installer"]["filename"] == control.name
    assert receipt["device_database_installer"]["filename"] == device.name
    assert receipt["overlay"] == {
        "kept": "crestron-database",
        "identical": 1,
        "differing": ["app/images/SHARED.png"],
    }
    extracted = tmp_path / "out" / GENERATION / "extracted" / "app"
    assert (extracted / "Programming" / "iodev.tio").is_file()
    assert (extracted / "Images" / "only-device.png").is_file()
    assert (extracted / "Images" / "shared.png").read_bytes() == b"from-crestron"
    assert "images" not in {entry.name for entry in extracted.iterdir()}
    assert not (tmp_path / "out" / GENERATION / "device-extracted").exists()
    index = json.loads((tmp_path / "out" / GENERATION / "device-name-index.json").read_text())
    assert index["generation"]["device_database"] == DEVICE_VERSION
    assert index["generation"]["device_database_installer"]["sha256"] == receipt["device_database_installer"]["sha256"]
    assert any(d["name"] == "TSW-9000" for d in index["devices"])


def test_crestron_database_alone_has_no_device_definitions(tmp_path: Path, split_extractor) -> None:
    control, _ = _installers(tmp_path)
    with pytest.raises(dg.DeviceGenerationError, match="iodev.tio"):
        dg.refresh_generation(
            out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), installer=control, innoextract=split_extractor
        )


def test_failed_refresh_leaves_nothing_and_a_retry_succeeds(tmp_path: Path, split_extractor) -> None:
    control, device = _installers(tmp_path)
    kwargs = dict(out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), installer=control, innoextract=split_extractor)
    with pytest.raises(dg.DeviceGenerationError):
        dg.refresh_generation(**kwargs)
    assert list((tmp_path / "out").iterdir()) == []
    receipt = dg.refresh_generation(**kwargs, device_installer=device)
    assert (tmp_path / "out" / GENERATION / "generation.json").is_file()
    assert [p.name for p in (tmp_path / "out").iterdir()] == [GENERATION]
    assert receipt["files"]["name_index"]["path"] == str(tmp_path / "out" / GENERATION / "device-name-index.json")


def test_extractor_failure_midway_is_cleaned_up(tmp_path: Path, split_extractor) -> None:
    control, _ = _installers(tmp_path)
    broken = tmp_path / f"device_database_{DEVICE_VERSION}.exe"
    broken.write_text("unknown\n")
    with pytest.raises(dg.DeviceGenerationError, match="innoextract failed"):
        dg.refresh_generation(
            out_dir=tmp_path / "out",
            pinned_cues=_pinned_file(tmp_path),
            installer=control,
            device_installer=broken,
            innoextract=split_extractor,
        )
    assert list((tmp_path / "out").iterdir()) == []


def test_missing_extractor_names_the_flag_and_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control, _ = _installers(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.delenv(dg.INNOEXTRACT_ENV, raising=False)
    with pytest.raises(dg.DeviceGenerationError, match=dg.INNOEXTRACT_ENV):
        dg.refresh_generation(out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), installer=control)
    assert not (tmp_path / "out" / GENERATION).exists()


def _store_with_snapshot(tmp_path: Path, control: Path, device: Path) -> AssetStore:
    from simplwin_assets.models import AssetRef, AssetSnapshot

    store = AssetStore(tmp_path / "store", create=True)
    refs = []
    for path, asset_id, version, kind in (
        (control, dg.INSTALLER_ASSET, GENERATION, "crestron-database"),
        (device, dg.DEVICE_INSTALLER_ASSET, DEVICE_VERSION, "device-database"),
    ):
        descriptor = store.import_file(
            path,
            asset_id=asset_id,
            version=version,
            kind=kind,
            logical_path=f"upstream/{kind}/{version}/{path.name}",
            source_uri="test:installer",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    store.create_snapshot(AssetSnapshot(dg.DATABASES_SNAPSHOT, f"{GENERATION}+abc", tuple(refs), state="candidate"))
    return store


def test_cli_from_store_takes_both_installers_of_the_snapshot(
    tmp_path: Path, split_extractor, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    control, device = _installers(tmp_path)
    _store_with_snapshot(tmp_path, control, device)
    monkeypatch.setenv(dg.INNOEXTRACT_ENV, split_extractor)
    argv = [
        "device-refresh", "--from-store", "--store", str(tmp_path / "store"),
        "--out", str(tmp_path / "out"), "--pinned-cues", str(_pinned_file(tmp_path)),
    ]
    assert cli.main(argv) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["generation"] == GENERATION and receipt["device_database"] == DEVICE_VERSION
    assert receipt["installer"]["filename"] == control.name
    assert receipt["device_database_installer"]["filename"] == device.name
    answer = dg.lookup_in_store(AssetStore(tmp_path / "store", read_only=True), ["TSW-9000"])
    assert answer["results"][0]["status"] == "present"
    assert answer["generation"] == GENERATION
    assert cli.main(argv) == 2
    assert "already exists" in capsys.readouterr().err


def test_from_store_without_a_device_database_is_refused(tmp_path: Path) -> None:
    control, _ = _installers(tmp_path)
    store = AssetStore(tmp_path / "store", create=True)
    store.import_file(
        control,
        asset_id=dg.INSTALLER_ASSET,
        version=GENERATION,
        kind="crestron-database",
        logical_path=f"upstream/{control.name}",
        source_uri="test:installer",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    with pytest.raises(dg.DeviceGenerationError, match="Device Database"):
        dg.select_store_installers(store)


def _released_symlib(tree: Path) -> bytes:
    signature = b"[BEGIN]\r\n     ObjTp=FSgntr\r\n     RelVrs=1999\r\n[END]\r\n"
    path = tree / "app/Programming/symlib.tio"
    path.write_bytes(signature + path.read_bytes())
    return path.read_bytes()


def _promotable() -> dict:
    symbols = {k: v for k, v in PINNED["symbols"].items() if k != "777"}
    return {**PINNED, "_output_cues_generation": "999.00.001.00", "symbols": symbols}


def test_promoted_cues_take_the_generation_inputs_and_outputs(tree: Path) -> None:
    document, report = dg.promote_cues(
        _released_symlib(tree), _promotable(), generation=GENERATION, device_database="200.9.1.00", add_smcs=[299, 201]
    )
    assert {k: v for k, v in document.items() if k != "symbols"} == {
        "_cresdb": GENERATION,
        "_device_db": "200.9.1.00",
        "_libver": "1999",
        "_carried_forward": {
            "generation": "999.00.001.00",
            "reason": "expandable: the symbol library synthesises these names; the definition text does not carry them",
            "smcs": [200],
        },
    }
    assert document["symbols"]["200"] == PINNED["symbols"]["200"]
    assert document["symbols"]["210"]["digital"] == ["Enable", "Raise", "[~UNUSED~]"]
    assert document["symbols"]["210"]["digital_out"] == ["Enable_Fb", "Sensed", "[~UNUSED~]"]
    assert document["symbols"]["299"]["digital"] == ["x"]
    assert report["added"] == [299]
    assert [c["smc"] for c in report["input_cues_changed"]] == [210]
    assert report["carried_forward"] == {"generation": "999.00.001.00", "count": 1}


def test_a_second_promotion_keeps_where_carried_names_came_from(tree: Path) -> None:
    symlib = _released_symlib(tree)
    first, _ = dg.promote_cues(symlib, _promotable(), generation=GENERATION, device_database=None)
    second, report = dg.promote_cues(symlib, first, generation="999.02.001.00", device_database=None)
    assert second["_carried_forward"]["generation"] == "999.00.001.00"
    assert report["from_generation"] == GENERATION


@pytest.mark.parametrize("smc", [4242, 200])
def test_promotion_refuses_an_smc_it_cannot_regenerate(tree: Path, smc: int) -> None:
    pinned = _promotable()
    if smc == 200:
        pinned["symbols"].pop("200")
    with pytest.raises(dg.DeviceGenerationError, match=f"cannot regenerate SmC {smc}"):
        dg.promote_cues(_released_symlib(tree), pinned, generation=GENERATION, device_database=None, add_smcs=[smc])


def test_promotion_refuses_a_pinned_symbol_the_generation_dropped(tree: Path) -> None:
    with pytest.raises(dg.DeviceGenerationError, match="absent from generation .*777"):
        dg.promote_cues(_released_symlib(tree), PINNED, generation=GENERATION, device_database=None)


def test_promotion_needs_one_symbol_library_release(tree: Path) -> None:
    with pytest.raises(dg.DeviceGenerationError, match="single RelVrs"):
        dg.promote_cues(
            (tree / "app/Programming/symlib.tio").read_bytes(), _promotable(), generation=GENERATION, device_database=None
        )


def test_dump_cues_keeps_the_pinned_byte_form() -> None:
    assert dg.dump_cues({"a": ["x'<y>&", "é"]}) == b'{"a":["x\\u0027\\u003cy\\u003e\\u0026","\\u00e9"]}'


def _cues_promote_args(tmp_path: Path, tree: Path) -> list[str]:
    pinned = tmp_path / "pinned.json"
    pinned.write_text(json.dumps(_promotable()), encoding="utf-8")
    return [
        "cues-promote", "--store", str(tmp_path / "store"), "--tree", str(tree),
        "--pinned-cues", str(pinned), "--output", str(tmp_path / "promoted.json"),
    ]


def test_cues_promote_reads_the_tree_the_store_indexed(tmp_path: Path, tree: Path, capsys) -> None:
    _released_symlib(tree)
    dg.refresh_generation(
        out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), tree=tree,
        generation=GENERATION, device_database="200.9.1.00", store=AssetStore(tmp_path / "store", create=True),
    )
    assert cli.main(_cues_promote_args(tmp_path, tree)) == 0
    report = json.loads(capsys.readouterr().out)
    written = (tmp_path / "promoted.json").read_bytes()
    assert report["output"]["sha256"] == dg.hashlib.sha256(written).hexdigest()
    assert json.loads(written)["_device_db"] == "200.9.1.00"
    assert report["name_index"] == f"{dg.NAME_INDEX_ASSET}@{GENERATION}"


def test_cues_promote_refuses_a_tree_the_store_did_not_index(tmp_path: Path, tree: Path, capsys) -> None:
    _released_symlib(tree)
    dg.refresh_generation(
        out_dir=tmp_path / "out", pinned_cues=_pinned_file(tmp_path), tree=tree,
        generation=GENERATION, store=AssetStore(tmp_path / "store", create=True),
    )
    symlib = tree / "app/Programming/symlib.tio"
    symlib.write_bytes(symlib.read_bytes().replace(b"Name=TSW-9000 Buttons", b"Name=TSW-9000 Keys"))
    assert cli.main(_cues_promote_args(tmp_path, tree)) == 2
    assert "is not the one indexed" in capsys.readouterr().err
    assert not (tmp_path / "promoted.json").exists()


def _program_using(tmp_path: Path, *smcs: int) -> Path:
    from smw_parser.tests.device_tree_fixture import _header, _sm, render

    path = tmp_path / "Uses.smw"
    path.write_bytes(render([
        *_header("Uses.smw"),
        *(_sm(("H", str(10 + i)), ("SmC", str(smc)), ("Nm", f"S{smc}"), ("ObjVer", "1")) for i, smc in enumerate(smcs)),
    ]))
    return path


def _index(tmp_path: Path, tree: Path, generation: str = GENERATION) -> None:
    dg.refresh_generation(
        out_dir=tmp_path / f"out-{generation}", pinned_cues=_pinned_file(tmp_path), tree=tree,
        generation=generation, device_database="200.9.1.00", store=AssetStore(tmp_path / "store", create=True),
    )


def test_cues_promote_pins_the_symbols_a_named_program_uses(tmp_path: Path, tree: Path, capsys) -> None:
    _released_symlib(tree)
    _index(tmp_path, tree)
    program = _program_using(tmp_path, 299, 201)
    assert cli.main([*_cues_promote_args(tmp_path, tree), "--program", str(program)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["added"] == [299]
    assert report["programs"] == {str(program): 2}
    written = json.loads((tmp_path / "promoted.json").read_bytes())
    assert written["symbols"]["299"]["digital"] == ["x"]

    capsys.readouterr()
    (tmp_path / "promoted.json").unlink()
    assert cli.main(_cues_promote_args(tmp_path, tree)) == 0
    assert json.loads(capsys.readouterr().out)["added"] == []
    assert "299" not in json.loads((tmp_path / "promoted.json").read_bytes())["symbols"]


def test_cues_promote_reads_the_named_generation_not_the_latest(tmp_path: Path, tree: Path, capsys) -> None:
    _released_symlib(tree)
    _index(tmp_path, tree)
    newer = _tree(tmp_path / "newer")
    _released_symlib(newer)
    symlib = newer / "app/Programming/symlib.tio"
    symlib.write_bytes(symlib.read_bytes().replace(b"Name=Not In Pinned", b"Name=Renamed Later"))
    _index(tmp_path, newer, "999.02.001.00")

    assert cli.main([*_cues_promote_args(tmp_path, tree), "--generation", GENERATION]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["name_index"] == f"{dg.NAME_INDEX_ASSET}@{GENERATION}"
    assert json.loads((tmp_path / "promoted.json").read_bytes())["_cresdb"] == GENERATION

    (tmp_path / "promoted.json").unlink()
    assert cli.main([*_cues_promote_args(tmp_path, tree), "--generation", "999.02.001.00"]) == 2
    assert "is not the one indexed for generation 999.02.001.00" in capsys.readouterr().err
    assert not (tmp_path / "promoted.json").exists()


_TRICKY_SYMBOL = {
    "ObjTp": "Symbol", "Code": "300", "Name": "Tricky", "NumFixedInputs": "3", "MinVariableInputs": "0",
    "MaxVariableInputs": "9", "InputCue1": "first", "InputCue01": "padded", "InputCue4": "fourth",
    "InputList1Cue2": "not list one", "InputList2Cue3": "second list", "InputList3Cue1": "third list",
    "InputList23Cue1": "not a list", "InputSigType2": "analog|serial", "InputSigType02": "serial",
    "InputSigType0": "analog", "InputSigType5": "bogus", "InputSigType7": " Any ", "InputList2SigType2": "Digital",
    "InputList3SigType3": "", "MaxVariableInputsList2": "5", "MinVariableInputsList2": "2",
    "OutputCue2": "out", "OutputSigType1": "serial|analog", "NumFixedOutputs": "4", "OutputList2Cue6": "late",
    "ParamCue1": "p,1", "ParamCue2": "UNUSED", "ParamCue03": "third", "Paramcue4": "lower",
}


def _reference_cue_map(fields, direction, list_no):
    suffix = "" if list_no == 1 else f"List{list_no}"
    cue = re.compile(rf"^{direction}{suffix}Cue(\d+)$")
    return {int(m.group(1)): v for k, v in fields.items() for m in [cue.match(k)] if m}


def _reference_typed_cues(record, direction):
    result = {"digital": [], "analog": [], "serial": []}
    for list_no in (1, 2, 3):
        suffix = "" if list_no == 1 else f"List{list_no}"
        cues = _reference_cue_map(record.fields, direction, list_no)
        count = max(max(cues, default=0), record._declared(direction, list_no))
        kinds = ()
        for index in range(1, count + 1):
            raw = record.fields.get(f"{direction}{suffix}SigType{index}")
            stated = ()
            if raw is not None:
                stated = tuple(k for k in (p.strip().casefold() for p in raw.split("|")) if k in dg._SIG_KINDS)
                if raw.strip().casefold() == "any":
                    stated = dg._SIG_KINDS
            kinds = stated or kinds or (("digital",) if list_no == 1 else (("analog",) if list_no == 2 else ("serial",)))
            for kind in kinds:
                result[kind].append(cues.get(index))
    return result


@pytest.mark.parametrize("fields", [
    _TRICKY_SYMBOL,
    {**_TRICKY_SYMBOL, "Expand": "expand_inputs"},
    {"ObjTp": "Symbol", "Code": "301", "Name": "Plain", "InputCue1": "a", "InputCue2": "b", "OutputCue1": "c"},
    {"ObjTp": "Symbol", "Code": "302", "Name": "Empty"},
])
def test_one_pass_symbol_lists_match_the_per_key_and_per_position_forms(fields):
    record = dg.SymbolRecord(int(fields["Code"]), fields["Name"], fields)
    for direction in ("Input", "Output"):
        for list_no in (1, 2, 3):
            assert record._cue_map(direction, list_no) == _reference_cue_map(fields, direction, list_no)
        expected = _reference_typed_cues(record, direction)
        assert record.typed_cues(direction) == expected
        assert record.typed_cues(direction) is not record.typed_cues(direction)
    fresh = dg.SymbolRecord(record.smc, record.name, dict(fields))
    inputs, outputs = (_reference_typed_cues(fresh, d) for d in ("Input", "Output"))
    params = {m[1]: v.split(",", 1)[0] for k, v in fields.items() for m in [re.fullmatch(r"ParamCue(\d+)", k)]
              if m and "UNUSED" not in v}
    assert fresh.param_cues() == params
    assert fresh.regenerable() == (not fresh.expandable and all(n is not None for v in inputs.values() for n in v))
    assert fresh.literal_entry() == {**{f"n{k.title()}": len(v) for k, v in inputs.items()}, **inputs,
                                     **{k + "_out": v for k, v in outputs.items()}, "params": params}
    shape = fresh.shape()
    assert (shape["in"], shape["out"]) == ([len(inputs[k]) for k in dg._SIG_KINDS], [len(outputs[k]) for k in dg._SIG_KINDS])


def test_shared_tables_parse_each_content_once_inside_the_block_only(monkeypatch):
    calls = []
    original = dg._parse_tio
    monkeypatch.setattr(dg, "_parse_tio", lambda data: calls.append(data) or original(data))
    data = IODEV.encode()
    expected = original(data)
    assert dg.parse_tio(data) == dg.parse_tio(data) == expected and len(calls) == 2
    with dg.shared_tables():
        first = dg.parse_tio(data)
        assert dg.parse_tio(bytes(bytearray(data))) is first and first == expected
        assert dg.parse_tio(SYMLIB.encode()) == original(SYMLIB.encode())
    assert len(calls) == 4
    dg.parse_tio(data)
    assert len(calls) == 5
