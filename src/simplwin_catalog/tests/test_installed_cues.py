from dataclasses import replace
import json
import re

import pytest

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore
from simplwin_catalog.cli import main
from simplwin_catalog.device_cues import DeviceCueError, DeviceCues, _series, import_device_cues, installed_rows
from simplwin_project.contracts import ProjectLock
from smw_parser.pin_names import PinNameResolver
from smw_parser.tests.device_tree_fixture import install_fixture_cues
from smw_parser.tests.test_render_smw import _sym


def test_existing_tables_import_is_idempotent_and_readers_check_the_lock(tmp_path, monkeypatch, capsys):
    store = AssetStore(tmp_path / "store", create=True)
    imported = install_fixture_cues(store)
    assert main(["cues-promote", "--store", str(store.root), "--from-store", "fixture/tables@1"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    ref, = imported.assets
    assert receipt == {"version": imported.version, "snapshot_id": imported.snapshot_id, "sha256": ref.sha256}
    source, = store.get_snapshot("fixture/tables", "1").assets
    asset = store.get_asset(ref.asset_id, ref.version)
    assert asset.metadata["symlib_sha256"] == source.sha256
    monkeypatch.setenv("SIMPLWIN_ASSET_STORE", str(store.root))
    lock = ProjectLock("test/program", "0" * 64, "test/target", (), (ref,), {})
    (tmp_path / "simplwin.lock.json").write_text(json.dumps(lock.to_dict()))
    sym = _sym("Fixture", dvh=2)
    sym.smc = 18840
    names = PinNameResolver(tmp_path)(sym)
    assert names.inputs == names.outputs == {
        1: "Switch1", 2: "Switch2", 3: "Switch3", 4: "Switch4", 5: "Amount", 6: "Text",
    }
    stale = replace(lock, assets=(replace(ref, sha256="0" * 64),))
    with pytest.raises(DeviceCueError, match="differ from the project lock"):
        DeviceCues(store=store, lock=stale).get(sym.smc)


def test_different_generations_need_an_exact_selection(installed_device_cues, monkeypatch, tmp_path):
    store = installed_device_cues
    path = tmp_path / "other.tio"
    path.write_text("[BEGIN]\nObjTp=Symbol\nCode=18840\nInputCue1=Next\nOutputCue1=Done\n[END]\n")
    source = store.import_file(path, asset_id="test/symlib", version="2", kind="component-definitions",
                               logical_path="symlib.tio", source_uri="fixture:second",
                               license_class="public", distribution="full-mirror")
    tables = AssetSnapshot("test/tables", "2", (AssetRef(source.asset_id, source.version, source.sha256),))
    store.create_snapshot(tables)
    with pytest.raises(DeviceCueError, match="validated"):
        import_device_cues(store, tables)
    store.mark_validated("test/tables", "2", {"license": "passed", "integrity": "passed", "provenance": "passed"})
    second = import_device_cues(store, tables)
    monkeypatch.delenv("SIMPLWIN_DEVICE_CUES_VERSION")
    with pytest.raises(DeviceCueError, match="SIMPLWIN_DEVICE_CUES_VERSION"):
        DeviceCues(store=store).get(18840)
    monkeypatch.setenv("SIMPLWIN_DEVICE_CUES_VERSION", second.version)
    row = DeviceCues(store=store).get(18840)
    assert row["digital"] == ["Next"] and row["digital_out"] == ["Done"]


def test_expansion_preserves_offsets_escaped_numbers_and_parameter_positions():
    rows = dict(installed_rows(b"[BEGIN]\nObjTp=Symbol\nCode=17\nMaxVariableInputs=4\n"
                               b"InputCue1=tag/#\nInputCue2=tag#:9\nMaxVariableParams=2\n[END]"))
    assert rows["17"]["digital"] == ["tag#", "tag10", "tag11", "tag12"]
    assert rows["17"]["params"] == {"1": "p2", "2": "p3"}


def test_conflicting_symbol_definitions_refuse_the_affected_code():
    blocks = ["[BEGIN]\nObjTp=Symbol\nCode=1\nInputCue1=" + cue + "\n[END]" for cue in ("First", "Other")]
    row = dict(installed_rows("\n".join(blocks).encode()))["1"]
    assert row == {"refusal": "ambiguous symbol definitions"}


def _reference_series(cues, count, default):
    start, template = 1, default
    for position in range(1, count + 1):
        if position in cues:
            start, template = position, cues[position]
        ordinal = position - start + 1
        yield re.sub(r"/#|#(?::(\d+))?", lambda t: "#" if t[0] == "/#" else str(ordinal + int(t[1] or 0)), template)


@pytest.mark.parametrize("cues", [
    {}, {1: "plain"}, {1: "a#", 3: "b#c#"}, {2: "x/#y#"}, {1: "n#:4"}, {1: "n#:z#"}, {2: "#,#"}, {1: "#:"},
])
def test_series_matches_the_per_token_substitution(cues):
    assert list(_series(cues, 6, "i#")) == list(_reference_series(cues, 6, "i#"))


def test_cue_rows_are_derived_once_per_symbol_library_inside_shared_tables(monkeypatch):
    from simplwin_catalog import device_cues, device_generation

    symlib = (b"[BEGIN]\nObjTp=FSgntr\nRelVrs=1247\n[END]\n[BEGIN]\nObjTp=Symbol\nCode=17\nMaxVariableInputs=3\nInputCue1=tag#\n[END]\n"
              b"[BEGIN]\nObjTp=Symbol\nCode=18\nInputCue1=a\nOutputCue1=b\n[END]\n")
    calls = []
    original = device_cues._installed_rows
    monkeypatch.setattr(device_cues, "_installed_rows", lambda data: calls.append(1) or original(data))
    expected = list(original(symlib))
    with device_generation.shared_tables():
        assert list(installed_rows(symlib)) == expected
        assert dict(installed_rows(symlib)) == device_generation.discover_cues(symlib + b"", "228.70.002.00", None)["symbols"]
    assert calls == [1]
    assert list(installed_rows(symlib)) == expected and calls == [1, 1]
