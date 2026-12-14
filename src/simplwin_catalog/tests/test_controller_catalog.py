from __future__ import annotations

import copy
from hashlib import sha256
import os
from pathlib import Path

import pytest

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_catalog.controller_catalog import (
    CATALOG_SCHEMA_VERSION,
    CONTROLLER_CATALOG_KIND,
    REFERENCE_CHECK_NAMES,
    ROLE_SPECS,
    ControllerCatalog,
    ControllerCatalogAmbiguityError,
    ControllerCatalogError,
    ControllerCatalogMalformedError,
    ControllerCatalogNotFoundError,
    ControllerCatalogResolver,
    compute_reference_integrity,
    diff_controller_catalogs,
    load_controller_catalog,
    parse_controller_catalog,
)
from simplwin_project import ProjectLock, ProjectManifest, ProjectResolver, SnapshotSelector


def _role_records() -> dict[str, list[dict]]:
    return {
        "device_families": [
            {"family_id": 1, "name": "Amplifiers", "description": "Audio amps", "default_type_id": 10},
            {"family_id": 2, "name": "Displays", "description": None, "default_type_id": None},
        ],
        "device_types": [
            {"type_id": 10, "family_id": 1, "name": "Amp-Standard", "caption": "Standard Amp", "description": "desc"},
            {"type_id": 20, "family_id": None, "name": "Display-Generic", "caption": None, "description": None},
        ],
        "models": [
            {
                "model_id": 100, "type_id": 10, "make_id": 5, "name": "AMP-100",
                "discontinued": False, "hidden": False,
            },
            {
                "model_id": 200, "type_id": 999, "make_id": None, "name": "DISP-200",
                "discontinued": False, "hidden": True,
            },
        ],
        "control_formats": [
            {
                "control_format_id": 1000, "name": "RS232", "description": "desc",
                "io_device_code": 5000, "common": True,
            },
        ],
        "control_entries": [
            {
                "control_entry_id": 1, "model_id": 100, "name": "Entry-A", "quantity": 1,
                "control_format_id": 1000, "logic_module": "Logic1",
                "remote_logic_module": "RLogic1", "release_version": "1.0",
                "wizard_excluded": False, "simpl_excluded": False, "cs_excluded": False,
            },
            {
                "control_entry_id": 2, "model_id": 100, "name": "Entry-B", "quantity": 2,
                "control_format_id": None, "logic_module": None,
                "remote_logic_module": None, "release_version": None,
                "wizard_excluded": False, "simpl_excluded": False, "cs_excluded": False,
            },
        ],
        "control_entry_relationships": [
            {"parent_control_entry_id": 1, "child_control_entry_id": 2, "child_order": 0},
        ],
        "control_systems": [
            {
                "io_device_code": 5000, "model_id": 100, "name": "System-A",
                "version_suffix": "v1", "logic_module": "SysLogic",
                "hidden": False, "discontinued": False,
            },
        ],
        "connection_point_classes": [
            {"class_id": 1, "name": "Digital", "description": "desc", "bit_code": 1, "category": 0},
        ],
        "connection_points": [
            {
                "connection_point_id": 1, "control_entry_id": 1, "key": "in1",
                "hardware_label": "Input 1", "point_type_id": 3, "class_id": 1,
                "direction_id": 1, "type_from_cue": "cue-type",
            },
        ],
        "module_parameters": [
            {"control_entry_id": 1, "cue": "duration", "default_value": "500"},
        ],
    }


def _build_document(
    roles: dict[str, list[dict]] | None = None,
    *,
    catalog_id: str = "example/controller-catalog",
    catalog_version: str = "1.0.0",
    source_tables: int = 12,
    source_rows: int = 20,
    source_columns: int = 70,
) -> dict:
    roles = roles if roles is not None else _role_records()
    role_meta = {
        name: {
            "count": len(roles[name]),
            "digest": sha256(canonical_json(roles[name])).hexdigest(),
        }
        for name in roles
    }
    mapped_columns = sum(len(role_spec.fields) for role_spec in ROLE_SPECS)
    coverage = {
        "source_tables": source_tables,
        "source_rows": source_rows,
        "source_columns": source_columns,
        "mapped_tables": len(ROLE_SPECS),
        "mapped_rows": sum(len(records) for records in roles.values()),
        "mapped_columns": mapped_columns,
        "unmapped_tables": source_tables - len(ROLE_SPECS),
        "unmapped_columns": source_columns - mapped_columns,
    }
    identity_material = {
        "schema_version": CATALOG_SCHEMA_VERSION,
        "catalog_id": catalog_id,
        "catalog_version": catalog_version,
        "source": {
            "projection_merkle_sha256": "0" * 64,
            "jet_generation": "jet4",
            "binding_id": "example/test-binding",
            "binding_version": "1.0.0",
            "binding_sha256": "1" * 64,
        },
        "roles": roles,
        "role_meta": role_meta,
        "coverage": coverage,
        "reference_integrity": compute_reference_integrity(roles),
    }
    document = dict(identity_material)
    document["catalog_sha256"] = sha256(canonical_json(identity_material)).hexdigest()
    return document


def _write_catalog(path: Path, document: dict) -> Path:
    path.write_bytes(canonical_json(document))
    return path


def test_load_controller_catalog_round_trip(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)

    assert catalog.catalog_id == "example/controller-catalog"
    assert dict(catalog.family(1))["name"] == "Amplifiers"
    assert dict(catalog.model(100))["make_id"] == 5
    assert dict(catalog.control_entry(1))["name"] == "Entry-A"
    assert dict(catalog.control_format(1000))["io_device_code"] == 5000
    assert dict(catalog.control_system(5000))["name"] == "System-A"
    assert repr(catalog).startswith("ControllerCatalog(")
    assert "TFam" not in repr(catalog)


def test_reference_integrity_null_resolved_dangling_and_traversal(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)

    assert catalog.reference_integrity["device_type_family"] == {
        "null": 1, "resolved": 1, "dangling": 0
    }
    assert catalog.reference_integrity["model_type"] == {
        "null": 0, "resolved": 1, "dangling": 1
    }


def test_model_ambiguity_narrowing_and_search(tmp_path: Path) -> None:
    roles = _role_records()
    roles["models"].append(
        {
            "model_id": 300, "type_id": 20, "make_id": 5, "name": "AMP-100",
            "discontinued": False, "hidden": False,
        }
    )
    destination = _write_catalog(tmp_path / "catalog.json", _build_document(roles))
    catalog = load_controller_catalog(destination)

    with pytest.raises(ControllerCatalogAmbiguityError):
        catalog.resolve_model_by_name("amp-100")
    assert catalog.resolve_model_by_name("amp-100", type_id=10)["model_id"] == 100
    assert catalog.resolve_model_by_name("amp-100", type_id=20)["model_id"] == 300
    with pytest.raises(ControllerCatalogNotFoundError):
        catalog.resolve_model_by_name("does-not-exist")
    assert [record["model_id"] for record in catalog.search_models("amp", limit=1)] == [100]


def test_child_control_entries_are_returned_in_declared_order(tmp_path: Path) -> None:
    roles = _role_records()
    roles["control_entries"].append(
        {
            "control_entry_id": 3, "model_id": 100, "name": "Entry-C", "quantity": 1,
            "control_format_id": None, "logic_module": None, "remote_logic_module": None,
            "release_version": None, "wizard_excluded": False, "simpl_excluded": False,
            "cs_excluded": False,
        }
    )
    roles["control_entry_relationships"] = [
        {"parent_control_entry_id": 1, "child_control_entry_id": 2, "child_order": 1},
        {"parent_control_entry_id": 1, "child_control_entry_id": 3, "child_order": 0},
    ]
    destination = _write_catalog(tmp_path / "catalog.json", _build_document(roles))
    catalog = load_controller_catalog(destination)
    assert [record["control_entry_id"] for record in catalog.child_control_entries(1)] == [3, 2]


def test_diff_reports_value_free_added_removed_changed_unchanged(tmp_path: Path) -> None:
    old_roles = _role_records()
    new_roles = copy.deepcopy(old_roles)
    new_roles["device_families"][0]["description"] = "Audio amps v2"
    new_roles["device_families"].append(
        {"family_id": 3, "name": "New Family", "description": None, "default_type_id": None}
    )
    del new_roles["control_formats"][:]

    old = load_controller_catalog(_write_catalog(tmp_path / "old.json", _build_document(old_roles)))
    new = load_controller_catalog(_write_catalog(tmp_path / "new.json", _build_document(new_roles)))
    diff = diff_controller_catalogs(old, new)

    assert diff["roles"]["device_families"] == {"added": 1, "removed": 0, "changed": 1, "unchanged": 1}
    assert diff["roles"]["control_formats"] == {"added": 0, "removed": 1, "changed": 0, "unchanged": 0}
    assert diff["roles"]["models"] == {"added": 0, "removed": 0, "changed": 0, "unchanged": 2}
    payload = str(diff)
    assert "Amplifiers" not in payload
    assert "Audio amps" not in payload


@pytest.mark.parametrize(
    "mutate,match",
    [
        (lambda doc: doc.update(schema_version="bogus"), "schema_version"),
        (lambda doc: doc["roles"]["device_families"].reverse(), "sorted"),
        (
            lambda doc: doc["roles"]["device_families"].insert(
                1, dict(doc["roles"]["device_families"][0])
            ),
            "duplicate",
        ),
        (lambda doc: doc["role_meta"]["models"].update(count=999), "count"),
        (lambda doc: doc["role_meta"]["models"].update(digest="0" * 64), "digest"),
        (lambda doc: doc["coverage"].update(mapped_rows=0), "mapped_rows"),
        (lambda doc: doc["coverage"].update(unmapped_tables=999), "unmapped_tables"),
        (
            lambda doc: doc["reference_integrity"]["model_type"].update(dangling=0, resolved=2),
            "reference_integrity",
        ),
        (lambda doc: doc.update(catalog_sha256="f" * 64), "identity digest"),
        (
            lambda doc: doc["coverage"].update(source_tables=1 << 53),
            "bounded non-negative integer",
        ),
        (
            lambda doc: doc["reference_integrity"]["model_type"].update(dangling=1 << 53),
            "bounded non-negative integer",
        ),
        (
            lambda doc: doc["roles"]["device_families"][0].update(default_type_id=1 << 31),
            "32-bit domain",
        ),
        (
            lambda doc: doc["roles"]["device_families"][0].update(default_type_id=-(1 << 31) - 1),
            "32-bit domain",
        ),
        (lambda doc: doc["source"].update(jet_generation="jet5"), "jet3 or jet4"),
    ],
)
def test_tampered_catalog_is_refused(tmp_path: Path, mutate, match) -> None:
    document = _build_document()
    mutate(document)
    destination = tmp_path / "tampered.json"
    destination.write_bytes(canonical_json(document))
    with pytest.raises(ControllerCatalogMalformedError, match=match):
        load_controller_catalog(destination)


def test_non_canonical_and_duplicate_key_bytes_are_refused(tmp_path: Path) -> None:
    document = _build_document()
    non_canonical = canonical_json(document).replace(b'"schema_version"', b'"schema_version" ')
    destination = tmp_path / "spaced.json"
    destination.write_bytes(non_canonical)
    with pytest.raises(ControllerCatalogMalformedError, match="canonical"):
        load_controller_catalog(destination)

    duplicate_key_payload = (
        b'{"a":1,"a":2}\n'
    )
    with pytest.raises(ControllerCatalogMalformedError, match="duplicate"):
        parse_controller_catalog(duplicate_key_payload)


def test_symlinked_or_missing_catalog_is_refused(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(ControllerCatalogMalformedError, match="regular non-symlink"):
        load_controller_catalog(missing)

    real = _write_catalog(tmp_path / "real.json", _build_document())
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ControllerCatalogMalformedError, match="regular non-symlink"):
        load_controller_catalog(link)


def _asset_store_and_lock(
    tmp_path: Path,
    *,
    document: dict | None = None,
    kind: str = CONTROLLER_CATALOG_KIND,
    role: str = "device-database",
    extra_asset: tuple[str, bytes] | None = None,
) -> tuple[AssetStore, ProjectLock, AssetStore]:
    store = AssetStore(tmp_path / "assets", create=True)
    document = document if document is not None else _build_document()
    payload_path = tmp_path / "catalog-payload.json"
    payload_path.write_bytes(canonical_json(document))
    catalog_ref = store.import_file(
        payload_path,
        asset_id="example/controller-catalog",
        version="1.0.0",
        kind=kind,
        logical_path="Catalogs/controller-catalog.json",
        source_uri="https://example.invalid/controller-catalog",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    refs = [AssetRef(catalog_ref.asset_id, catalog_ref.version, catalog_ref.sha256)]
    if extra_asset is not None:
        extra_kind, extra_body = extra_asset
        extra_path = tmp_path / "extra-payload.json"
        extra_path.write_bytes(extra_body)
        extra_ref = store.import_file(
            extra_path,
            asset_id="example/controller-catalog-extra",
            version="1.0.0",
            kind=extra_kind,
            logical_path="Catalogs/controller-catalog-extra.json",
            source_uri="https://example.invalid/controller-catalog-extra",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        refs.append(AssetRef(extra_ref.asset_id, extra_ref.version, extra_ref.sha256))
    store.create_snapshot(
        AssetSnapshot("example/device-database", "2026.07.29", tuple(refs), state="validated")
    )
    manifest = ProjectManifest(
        project_id="example/test",
        project_type="smw",
        entrypoints=("Test.smw",),
        target_profile="crestron/cp4/test",
        snapshots=(
            SnapshotSelector(role, "example/device-database", version="2026.07.29"),
        ),
    )
    lock = ProjectResolver(store).resolve(manifest)
    read_only_store = AssetStore(tmp_path / "assets", read_only=True)
    return store, lock, read_only_store


def test_resolver_selects_exact_locked_snapshot_and_is_read_only_safe(tmp_path: Path) -> None:
    store, lock, read_only_store = _asset_store_and_lock(tmp_path)
    resolver = ControllerCatalogResolver(read_only_store, lock)
    assert resolver.catalog.catalog_id == "example/controller-catalog"
    assert resolver.family(1)["name"] == "Amplifiers"
    assert resolver.model(100)["make_id"] == 5
    assert resolver.resolve_model_by_name("amp-100")["model_id"] == 100
    assert [record["model_id"] for record in resolver.search_models("amp")] == [100]
    assert [record["control_entry_id"] for record in resolver.control_entries_for_model(100)] == [1, 2]
    assert [record["control_entry_id"] for record in resolver.child_control_entries(1)] == [2]
    assert resolver.connection_points_for_control_entry(1)[0]["key"] == "in1"
    assert resolver.module_parameters_for_control_entry(1)[0]["cue"] == "duration"


def test_resolver_missing_role_fails_closed(tmp_path: Path) -> None:
    _, lock, read_only_store = _asset_store_and_lock(tmp_path)
    with pytest.raises(ControllerCatalogNotFoundError, match="no-such-role"):
        ControllerCatalogResolver(read_only_store, lock, role="no-such-role")


def test_resolver_wrong_kind_fails_closed(tmp_path: Path) -> None:
    _, lock, read_only_store = _asset_store_and_lock(tmp_path, kind="stock-symbol-catalog")
    with pytest.raises(ControllerCatalogNotFoundError):
        ControllerCatalogResolver(read_only_store, lock)


def test_resolver_ambiguous_kind_fails_closed(tmp_path: Path) -> None:
    document = _build_document()
    _, lock, read_only_store = _asset_store_and_lock(
        tmp_path,
        document=document,
        extra_asset=(CONTROLLER_CATALOG_KIND, canonical_json(document)),
    )
    with pytest.raises(ControllerCatalogAmbiguityError):
        ControllerCatalogResolver(read_only_store, lock)


def test_resolver_locked_snapshot_digest_drift_fails_closed(tmp_path: Path) -> None:
    store, lock, read_only_store = _asset_store_and_lock(tmp_path)
    from simplwin_project.contracts import ResolvedSnapshot

    tampered_snapshot = ResolvedSnapshot(
        role="device-database",
        snapshot_id=lock.snapshots[0].snapshot_id,
        version=lock.snapshots[0].version,
        sha256="0" * 64,
    )
    drifted_lock = lock.__class__(
        project_id=lock.project_id,
        project_sha256=lock.project_sha256,
        target_profile=lock.target_profile,
        snapshots=(tampered_snapshot,),
        assets=lock.assets,
        overrides=lock.overrides,
        source_digests=lock.source_digests,
        created_utc=lock.created_utc,
    )
    with pytest.raises(ControllerCatalogError, match="digest disagrees"):
        ControllerCatalogResolver(read_only_store, drifted_lock)


def test_resolver_descriptor_reference_drift_fails_closed(tmp_path: Path) -> None:
    store, lock, read_only_store = _asset_store_and_lock(tmp_path)
    catalog_asset = next(
        asset for asset in lock.assets if asset.asset_id == "example/controller-catalog"
    )
    other_assets = tuple(asset for asset in lock.assets if asset is not catalog_asset)
    drifted_asset = AssetRef(catalog_asset.asset_id, catalog_asset.version, "1" * 64)
    drifted_lock = lock.__class__(
        project_id=lock.project_id,
        project_sha256=lock.project_sha256,
        target_profile=lock.target_profile,
        snapshots=lock.snapshots,
        assets=(*other_assets, drifted_asset),
        overrides=lock.overrides,
        source_digests=lock.source_digests,
        created_utc=lock.created_utc,
    )
    with pytest.raises(ControllerCatalogError, match="digests disagree"):
        ControllerCatalogResolver(read_only_store, drifted_lock)


def test_module_source_never_names_donor_or_native_extractor_search() -> None:
    import simplwin_catalog.controller_catalog as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for forbidden in ("mdb_native", "subprocess"):
        assert forbidden not in source


def test_false_control_format_to_control_system_relation_is_removed() -> None:
    assert "control_format_device_code" not in REFERENCE_CHECK_NAMES
    assert not hasattr(ControllerCatalog, "resolve_control_format_device_code")
    for role_spec in ROLE_SPECS:
        assert "device_code" not in role_spec.field_names


def test_io_device_code_fields_are_independent_external_facts(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)
    assert dict(catalog.control_format(1000))["io_device_code"] == 5000
    assert dict(catalog.control_system(5000))["io_device_code"] == 5000


def test_catalog_records_and_indexes_are_deeply_frozen(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)

    with pytest.raises(TypeError):
        catalog.roles["device_families"][0]["name"] = "mutated"
    with pytest.raises(TypeError):
        catalog.family(1)["name"] = "mutated"
    with pytest.raises(TypeError):
        catalog.roles["device_families"] = ()
    with pytest.raises(TypeError):
        catalog.search_models("amp")[0]["name"] = "mutated"
    with pytest.raises(TypeError):
        catalog.child_control_entries(1)[0]["name"] = "mutated"

    assert catalog._index["device_families"][1] is catalog.roles["device_families"][0]


def test_caller_mutation_of_source_document_does_not_alter_loaded_catalog(
    tmp_path: Path,
) -> None:
    document = _build_document()
    destination = _write_catalog(tmp_path / "catalog.json", document)
    catalog = load_controller_catalog(destination)

    document["roles"]["device_families"][0]["name"] = "mutated-after-load"
    document["coverage"]["source_tables"] = 999999

    assert catalog.family(1)["name"] == "Amplifiers"
    assert catalog.coverage["source_tables"] == 12


def test_stable_read_rejects_a_symlink(tmp_path: Path) -> None:
    real = _write_catalog(tmp_path / "real.json", _build_document())
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ControllerCatalogMalformedError, match="regular non-symlink"):
        load_controller_catalog(link)


def test_stable_read_detects_a_short_read(tmp_path: Path, monkeypatch) -> None:
    import simplwin_catalog.controller_catalog as module

    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    monkeypatch.setattr(module.os, "read", lambda fd, n: b"")
    with pytest.raises(ControllerCatalogMalformedError, match="ended before its declared length"):
        load_controller_catalog(destination)


class _MutatedStat:
    def __init__(self, base: os.stat_result) -> None:
        self.st_mode = base.st_mode
        self.st_dev = base.st_dev
        self.st_ino = base.st_ino
        self.st_size = base.st_size
        self.st_mtime_ns = base.st_mtime_ns + 1
        self.st_ctime_ns = base.st_ctime_ns


def test_stable_read_detects_a_change_during_the_read(tmp_path: Path, monkeypatch) -> None:
    import simplwin_catalog.controller_catalog as module

    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    real_fstat = os.fstat
    state = {"count": 0}

    def _fake_fstat(fd):
        state["count"] += 1
        result = real_fstat(fd)
        if state["count"] == 2:
            return _MutatedStat(result)
        return result

    monkeypatch.setattr(module.os, "fstat", _fake_fstat)
    with pytest.raises(ControllerCatalogMalformedError, match="changed while being read"):
        load_controller_catalog(destination)


def test_parse_controller_catalog_enforces_the_byte_ceiling_independently(monkeypatch) -> None:
    import simplwin_catalog.controller_catalog as module

    monkeypatch.setattr(module, "MAX_CATALOG_BYTES", 10)
    payload = canonical_json(_build_document())
    assert len(payload) > 10
    with pytest.raises(ControllerCatalogMalformedError, match="byte ceiling"):
        parse_controller_catalog(payload)


def test_records_per_role_ceiling_is_enforced(tmp_path: Path, monkeypatch) -> None:
    import simplwin_catalog.controller_catalog as module

    monkeypatch.setattr(module, "MAX_RECORDS_PER_ROLE", 1)
    document = _build_document()
    destination = tmp_path / "over.json"
    destination.write_bytes(canonical_json(document))
    with pytest.raises(ControllerCatalogMalformedError, match="records-per-role"):
        load_controller_catalog(destination)


def test_total_records_ceiling_is_enforced(tmp_path: Path, monkeypatch) -> None:
    import simplwin_catalog.controller_catalog as module

    total = sum(len(records) for records in _role_records().values())
    monkeypatch.setattr(module, "MAX_TOTAL_RECORDS", total - 1)
    document = _build_document()
    destination = tmp_path / "over.json"
    destination.write_bytes(canonical_json(document))
    with pytest.raises(ControllerCatalogMalformedError, match="total-records"):
        load_controller_catalog(destination)


def test_jet_generation_is_closed_to_jet3_or_jet4(tmp_path: Path) -> None:
    document = _build_document()
    document["source"]["jet_generation"] = "jet5"
    destination = tmp_path / "bad-jet.json"
    destination.write_bytes(canonical_json(document))
    with pytest.raises(ControllerCatalogMalformedError, match="jet3 or jet4"):
        load_controller_catalog(destination)


def test_model_query_rejects_over_ceiling_bytes(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)
    huge = "a" * 5000
    with pytest.raises(ControllerCatalogError, match="byte ceiling"):
        catalog.resolve_model_by_name(huge)
    with pytest.raises(ControllerCatalogError, match="byte ceiling"):
        catalog.search_models(huge)


def test_model_query_rejects_control_characters(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)
    with pytest.raises(ControllerCatalogError, match="control character"):
        catalog.resolve_model_by_name("amp\x07100")
    with pytest.raises(ControllerCatalogError, match="control character"):
        catalog.search_models("amp\x07100")


def test_model_query_rejects_an_unpaired_surrogate_without_leaking_it(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)
    canary = "amp\ud800100"

    with pytest.raises(ControllerCatalogError) as excinfo:
        catalog.resolve_model_by_name(canary)
    assert "invalid Unicode" in str(excinfo.value)
    assert canary not in str(excinfo.value)

    with pytest.raises(ControllerCatalogError) as excinfo2:
        catalog.search_models(canary)
    assert canary not in str(excinfo2.value)


def test_model_search_and_exact_lookup_share_nfc_casefold_normalization(tmp_path: Path) -> None:
    roles = _role_records()
    roles["models"][0]["name"] = "Café-100"  # decomposed (NFD) form of "Café-100"
    destination = _write_catalog(tmp_path / "catalog.json", _build_document(roles))
    catalog = load_controller_catalog(destination)

    composed_query = "café-100"  # precomposed (NFC) form
    assert catalog.resolve_model_by_name(composed_query)["model_id"] == 100
    assert [record["model_id"] for record in catalog.search_models("café")] == [100]


def test_model_lookup_errors_do_not_echo_the_query_string(tmp_path: Path) -> None:
    destination = _write_catalog(tmp_path / "catalog.json", _build_document())
    catalog = load_controller_catalog(destination)
    canary = "definitely-not-a-real-model-name-canary"

    with pytest.raises(ControllerCatalogNotFoundError) as excinfo:
        catalog.resolve_model_by_name(canary)
    assert canary not in str(excinfo.value)
    assert canary not in repr(excinfo.value)

    roles = _role_records()
    roles["models"].append(dict(roles["models"][0], model_id=300))
    ambiguous_destination = _write_catalog(tmp_path / "ambiguous.json", _build_document(roles))
    ambiguous_catalog = load_controller_catalog(ambiguous_destination)
    ambiguous_canary = roles["models"][0]["name"]
    with pytest.raises(ControllerCatalogAmbiguityError) as excinfo2:
        ambiguous_catalog.resolve_model_by_name(ambiguous_canary)
    assert ambiguous_canary not in str(excinfo2.value)


def test_missing_and_symlinked_catalog_errors_do_not_echo_host_path(tmp_path: Path) -> None:
    canary_dir = tmp_path / "private-canary-directory"
    canary_dir.mkdir()
    missing = canary_dir / "missing-catalog.json"
    with pytest.raises(ControllerCatalogMalformedError) as excinfo:
        load_controller_catalog(missing)
    assert "private-canary-directory" not in str(excinfo.value)

    real = _write_catalog(canary_dir / "real.json", _build_document())
    link = canary_dir / "link.json"
    link.symlink_to(real)
    with pytest.raises(ControllerCatalogMalformedError) as excinfo2:
        load_controller_catalog(link)
    assert "private-canary-directory" not in str(excinfo2.value)


def test_duplicate_json_key_error_does_not_echo_the_key_name() -> None:
    payload = b'{"private_canary_key":1,"private_canary_key":2}\n'
    with pytest.raises(ControllerCatalogMalformedError) as excinfo:
        parse_controller_catalog(payload)
    assert "private_canary_key" not in str(excinfo.value)


def test_catalog_with_unpaired_surrogate_is_rejected_without_a_raw_unicode_error() -> None:
    raw = b'{"schema_version":"simplwin.controller-catalog/v1","canary":"x-\\ud800-y"}\n'
    with pytest.raises(ControllerCatalogMalformedError, match="canonical"):
        parse_controller_catalog(raw)


def test_resolver_role_must_be_a_normalized_token(tmp_path: Path) -> None:
    _, lock, read_only_store = _asset_store_and_lock(tmp_path)
    with pytest.raises(ControllerCatalogError, match="normalized token"):
        ControllerCatalogResolver(read_only_store, lock, role="Not A Token!")


def test_resolver_blob_content_tamper_same_size_is_detected_by_hash(tmp_path: Path) -> None:
    store, lock, read_only_store = _asset_store_and_lock(tmp_path)
    catalog_asset = next(
        asset for asset in lock.assets if asset.asset_id == "example/controller-catalog"
    )
    blob_path = store.blob_path(catalog_asset.sha256)
    original = blob_path.read_bytes()

    tampered_roles = _role_records()
    tampered_roles["device_families"][0]["description"] = "Audio ampz"
    tampered_payload = canonical_json(_build_document(tampered_roles))
    assert len(tampered_payload) == len(original)
    assert tampered_payload != original

    blob_path.chmod(0o644)
    try:
        blob_path.write_bytes(tampered_payload)
        with pytest.raises(ControllerCatalogError, match="digest"):
            ControllerCatalogResolver(read_only_store, lock)
    finally:
        blob_path.chmod(0o444)


def test_resolver_blob_size_drift_is_detected(tmp_path: Path) -> None:
    store, lock, read_only_store = _asset_store_and_lock(tmp_path)
    catalog_asset = next(
        asset for asset in lock.assets if asset.asset_id == "example/controller-catalog"
    )
    blob_path = store.blob_path(catalog_asset.sha256)
    original = blob_path.read_bytes()

    blob_path.chmod(0o644)
    try:
        blob_path.write_bytes(original + b" ")
        with pytest.raises(ControllerCatalogError, match="size disagrees"):
            ControllerCatalogResolver(read_only_store, lock)
    finally:
        blob_path.chmod(0o444)


def test_resolver_blob_changed_during_read_fails_closed(tmp_path: Path, monkeypatch) -> None:
    import simplwin_catalog.controller_catalog as module

    store, lock, read_only_store = _asset_store_and_lock(tmp_path)
    real_fstat = os.fstat
    state = {"count": 0}

    def _fake_fstat(fd):
        state["count"] += 1
        result = real_fstat(fd)
        if state["count"] == 2:
            return _MutatedStat(result)
        return result

    monkeypatch.setattr(module.os, "fstat", _fake_fstat)
    with pytest.raises(ControllerCatalogError, match="changed while being read"):
        ControllerCatalogResolver(read_only_store, lock)
