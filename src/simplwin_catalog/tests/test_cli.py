from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_catalog import cli
from simplwin_project import ProjectManifest, ProjectResolver, SnapshotSelector


def _or_entry() -> dict[str, object]:
    return {
        "role": "stock-symbol",
        "code": 3,
        "canonical_name": "or",
        "display_name": "OR",
        "database_version": "228.35.001.00",
        "device_database_version": "200.435.001.00",
        "encoder_profile": "simpl-native/logic-micro-v1",
        "shape": {"fixed_inputs": 4, "fixed_outputs": 1, "fixed_parameters": 0},
        "inputs": [{"cue": f"I{i}", "signal_type": "digital"} for i in range(1, 5)],
        "outputs": [{"cue": "O1", "signal_type": "digital"}],
        "parameters": [],
    }


def _store_and_lock(tmp_path: Path) -> tuple[Path, Path]:
    store_path = tmp_path / "assets"
    store = AssetStore(store_path, create=True)
    catalog_path = tmp_path / "catalog-user.json"
    catalog_path.write_bytes(
        canonical_json(
            {"schema_version": "simplwin.stock-symbol-catalog/v1", "entries": [_or_entry()]}
        )
    )
    descriptor = store.import_file(
        catalog_path,
        asset_id="example/catalog/stock-symbols-user",
        version="v1",
        kind="stock-symbol-catalog",
        logical_path="catalog/user.json",
        source_uri="forgejo://crestron/cleanroom-fixtures",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    store.create_snapshot(
        AssetSnapshot(
            "example/user-stock-symbols",
            "v1",
            (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
            state="validated",
        )
    )
    (tmp_path / "Program.smw").write_text("[\nVersion=1\n]\n")
    manifest = ProjectManifest(
        project_id="example/stock-symbol-cli-test",
        project_type="smw",
        entrypoints=("Program.smw",),
        target_profile="crestron/cp4n/logic-micro-v1",
        snapshots=(SnapshotSelector("user", "example/user-stock-symbols", version="v1"),),
    )
    lock = ProjectResolver(store).resolve(manifest, project_root=tmp_path)
    lock_path = tmp_path / "simplwin.lock.json"
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    return store_path, lock_path


def test_search_stock_symbol_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store_path, lock_path = _store_and_lock(tmp_path)
    exit_code = cli.main(
        ["search-stock-symbol", "--store", str(store_path), "--lock", str(lock_path), "or"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "simplwin.stock-symbol-search/v1"
    assert [item["entry"]["code"] for item in payload["results"]] == [3]
    assert payload["donor_program_consulted"] is False


def test_resolve_stock_symbol_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store_path, lock_path = _store_and_lock(tmp_path)
    exit_code = cli.main(
        ["resolve-stock-symbol", "--store", str(store_path), "--lock", str(lock_path), "3"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "simplwin.stock-symbol-resolution/v1"
    assert payload["entry"]["code"] == 3
    assert payload["donor_program_consulted"] is False


def test_resolve_stock_symbol_cli_not_found(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store_path, lock_path = _store_and_lock(tmp_path)
    with pytest.raises(RuntimeError):
        cli.main(
            [
                "resolve-stock-symbol",
                "--store",
                str(store_path),
                "--lock",
                str(lock_path),
                "nor",
            ]
        )
