from __future__ import annotations

import json
import os
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest

from simplwin_assets import AssetStore
from simplwin_catalog import ModuleChangeError, classify_module_change
from simplwin_catalog.cli import main as catalog_main


BASE = (
    b"Name=Router\r\n"
    b"InputCue1='Start'\r\n"
    b"InputCue2='Enable'\r\n"
    b"OutputCue1='Done'\r\n"
    b"ParameterCue1='Delay'\r\n"
    b"NumFixedInputs=2\r\n"
    b"NumFixedOutputs=1\r\n"
    b"NumFixedParams=1\r\n"
    b"MinVariableInputs=0\r\n"
    b"MinVariableInputsList2=0\r\n"
    b"MinVariableInputsList3=0\r\n"
    b"MinVariableOutputs=0\r\n"
    b"MinVariableOutputsList2=0\r\n"
    b"MinVariableOutputsList3=0\r\n"
    b"MinVariableParams=0\r\n"
    b"Incl=core/one\r\n"
    b"DbVr=228.55.001.00\r\n"
    b"DvcDbVr=200.459.001.00\r\n"
    b"InternalBody=one\r\n"
)


def _import(
    store: AssetStore,
    root: Path,
    version: str,
    body: bytes,
    *,
    asset_id: str = "example/modules/router",
    kind: str = "simplplus-module",
    logical_path: str = "Modules/Router.usp",
    source_relative_path: str | None = None,
    compatibility: dict[str, str] | None = None,
) -> None:
    path = root / f"module-{version.replace('.', '-')}.bin"
    path.write_bytes(body)
    store.import_file(
        path,
        asset_id=asset_id,
        version=version,
        kind=kind,
        logical_path=logical_path,
        source_uri="forgejo://crestron/modules",
        license_class="organization-licensed",
        distribution="full-mirror",
        compatibility=compatibility,
        metadata={
            "module_name": "Router",
            **(
                {"source_relative_path": source_relative_path}
                if source_relative_path is not None
                else {}
            ),
        },
    )


def _classify(
    store: AssetStore,
    before: str,
    after: str,
    *,
    before_id: str = "example/modules/router",
    after_id: str = "example/modules/router",
):
    return classify_module_change(
        store,
        before_asset_id=before_id,
        before_version=before,
        after_asset_id=after_id,
        after_version=after,
    )


def test_same_asset_is_content_identical_and_schema_valid(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    result = _classify(store, "1.0", "1.0").to_dict()
    assert result["classification"] == "content-identical"
    assert result["binding_compatibility"] == "exact"
    assert result["changes"] == []
    assert result["requirements"] == {
        "lock_update": False,
        "native_rebuild": False,
        "instance_migration": False,
        "explicit_review": False,
    }
    assert result["claims"] == {
        "positional_binding_preserved": True,
        "behavioral_equivalence_proven": False,
        "runtime_equivalence_proven": False,
        "automatic_promotion_allowed": False,
    }
    assert result["donor_program_consulted"] is False
    schema = json.loads(
        (
            Path(__file__).parents[1]
            / "schemas/module-change-v1.schema.json"
        ).read_text(encoding="utf-8")
    )
    Draft202012Validator(schema).validate(result)


def test_change_scan_uses_authoritative_source_format_over_opaque_store_path(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(
        store,
        tmp_path,
        "1.0",
        BASE,
        logical_path="objects/content-addressed.blob",
        source_relative_path="Modules/Router.usp",
    )

    result = _classify(store, "1.0", "1.0").to_dict()

    assert result["classification"] == "content-identical"
    assert result["binding_compatibility"] == "exact"


def test_opaque_store_suffix_drift_does_not_change_authoritative_format(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(
        store,
        tmp_path,
        "1.0",
        BASE,
        logical_path="objects/content-addressed.blob",
        source_relative_path="Modules/Router.usp",
    )
    _import(
        store,
        tmp_path,
        "1.1",
        BASE,
        logical_path="objects/content-addressed.dat",
        source_relative_path="Modules/Router.usp",
    )

    result = _classify(store, "1.0", "1.1").to_dict()

    assert result["classification"] == "content-identical"
    assert result["changes"] == ["asset-reference"]


def test_new_version_with_same_bytes_requires_lock_and_rebuild(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    _import(store, tmp_path, "1.1", BASE)
    result = _classify(store, "1.0", "1.1").to_dict()
    assert result["classification"] == "content-identical"
    assert result["changes"] == ["asset-reference"]
    assert result["requirements"] == {
        "lock_update": True,
        "native_rebuild": True,
        "instance_migration": False,
        "explicit_review": True,
    }


def test_implementation_only_change_preserves_exact_public_binding(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    _import(store, tmp_path, "1.1", BASE.replace(b"InternalBody=one", b"InternalBody=two"))
    result = _classify(store, "1.0", "1.1").to_dict()
    assert result["classification"] == "implementation-only"
    assert result["binding_compatibility"] == "exact"
    assert result["changes"] == ["asset-reference", "content"]
    assert result["requirements"]["instance_migration"] is False
    assert result["requirements"]["explicit_review"] is True


def test_unproven_simplplus_cue_change_requires_migration(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    _import(store, tmp_path, "1.1", BASE.replace(b"'Enable'", b"'Gate'"))
    result = _classify(store, "1.0", "1.1").to_dict()
    assert result["classification"] == "migration-required"
    assert result["changes"] == ["asset-reference", "content", "input-cue"]


@pytest.mark.parametrize(
    ("body", "expected_change"),
    [
        (BASE.replace(b"InputCue2", b"InputList2Cue1"), "input-order-or-type"),
        (BASE.replace(b"InputCue2='Enable'\r\n", b""), "input-count"),
        (BASE.replace(b"ParameterCue1='Delay'", b"ParameterCue1='Time'"), "parameter-cue-or-count"),
        (BASE.replace(b"MinVariableInputs=0", b"MinVariableInputs=1"), "shape"),
        (BASE.replace(b"Incl=core/one", b"Incl=core/two"), "dependencies"),
        (BASE.replace(b"DbVr=228.55.001.00", b"DbVr=229.00.000.00"), "database-profile"),
    ],
)
def test_public_contract_changes_require_migration(
    tmp_path: Path, body: bytes, expected_change: str
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    _import(store, tmp_path, "1.1", body)
    result = _classify(store, "1.0", "1.1").to_dict()
    assert result["classification"] == "migration-required"
    assert result["binding_compatibility"] == "requires-migration"
    assert expected_change in result["changes"]
    assert result["requirements"]["instance_migration"] is True


def test_descriptor_policy_change_requires_migration_even_for_same_interface(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE, compatibility={"processor": "4-series"})
    _import(store, tmp_path, "1.1", BASE, compatibility={"processor": "5-series"})
    result = _classify(store, "1.0", "1.1").to_dict()
    assert result["classification"] == "migration-required"
    assert "descriptor-policy" in result["changes"]


def test_binary_interface_is_unverifiable_not_compatible(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(
        store,
        tmp_path,
        "1.0",
        b"binary\x00one",
        kind="simplsharp-module",
        logical_path="Modules/Router.clz",
    )
    _import(
        store,
        tmp_path,
        "1.1",
        b"binary\x00two",
        kind="simplsharp-module",
        logical_path="Modules/Router.clz",
    )
    result = _classify(store, "1.0", "1.1").to_dict()
    assert result["classification"] == "unverifiable"
    assert result["binding_compatibility"] == "unverifiable"
    assert result["changes"] == [
        "asset-reference",
        "content",
        "interface-unavailable",
    ]
    assert result["requirements"]["instance_migration"] is True


def test_blob_tamper_and_nonmodule_asset_fail_closed(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    descriptor = store.get_asset("example/modules/router", "1.0")
    blob = store.blob_path(descriptor.sha256)
    os.chmod(blob, 0o600)
    blob.write_bytes(b"tampered")
    with pytest.raises(ModuleChangeError, match="size|integrity"):
        _classify(store, "1.0", "1.0")

    clean = AssetStore(tmp_path / "other", create=True)
    _import(clean, tmp_path, "2.0", BASE, kind="compiler-sdk")
    with pytest.raises(ModuleChangeError, match="module kind"):
        _classify(clean, "2.0", "2.0")


def test_comparison_is_deterministic_and_has_no_path_or_cue_values(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    _import(store, tmp_path, "1.1", BASE.replace(b"'Enable'", b"'Private Cue'"))
    first = _classify(store, "1.0", "1.1").to_dict()
    second = _classify(store, "1.0", "1.1").to_dict()
    assert first == second
    rendered = json.dumps(first, sort_keys=True)
    assert str(tmp_path) not in rendered
    assert "Private Cue" not in rendered


def test_catalog_cli_classifies_exact_asset_references(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tmp_path, "1.0", BASE)
    _import(store, tmp_path, "1.1", BASE.replace(b"InternalBody=one", b"InternalBody=two"))
    assert (
        catalog_main(
            [
                "classify-change",
                "--store",
                str(store.root),
                "--before-asset",
                "example/modules/router",
                "--before-version",
                "1.0",
                "--after-asset",
                "example/modules/router",
                "--after-version",
                "1.1",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["classification"] == "implementation-only"
    assert report["donor_program_consulted"] is False
