from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_catalog import (
    STOCK_SYMBOL_CATALOG_SCHEMA_V2,
    StockSymbolAmbiguityError,
    StockSymbolCatalogError,
    StockSymbolCatalogResolver,
    StockSymbolNotFoundError,
)
from simplwin_project import ProjectManifest, ProjectResolver, SnapshotSelector


def _or_entry(**overrides: object) -> dict[str, object]:
    entry = {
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
    entry.update(overrides)
    return entry


def _nor1_entry(**overrides: object) -> dict[str, object]:
    entry = {
        "role": "stock-symbol",
        "code": 4,
        "canonical_name": "nor-1",
        "display_name": "NOR",
        "database_version": "228.35.001.00",
        "device_database_version": "200.435.001.00",
        "encoder_profile": "simpl-native/logic-micro-v1",
        "shape": {"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 0},
        "inputs": [{"cue": "I1", "signal_type": "digital"}],
        "outputs": [{"cue": "O1", "signal_type": "digital"}],
        "parameters": [],
    }
    entry.update(overrides)
    return entry


def _catalog(*entries: dict[str, object]) -> dict[str, object]:
    return {
        "schema_version": "simplwin.stock-symbol-catalog/v1",
        "entries": list(entries),
    }


def _resolver_for(
    tmp_path: Path,
    documents: dict[str, dict[str, object] | bytes],
    *,
    override_documents: dict[str, dict[str, object]] | None = None,
) -> StockSymbolCatalogResolver:
    store = AssetStore(tmp_path / "assets", create=True)
    snapshots = []
    for index, (role, document) in enumerate(documents.items()):
        path = tmp_path / f"catalog-{role}-{index}.json"
        path.write_bytes(document if isinstance(document, bytes) else canonical_json(document))
        descriptor = store.import_file(
            path,
            asset_id=f"example/catalog/stock-symbols-{role}",
            version="v1",
            kind="stock-symbol-catalog",
            logical_path=f"catalog/{role}.json",
            source_uri="forgejo://crestron/cleanroom-fixtures",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        snapshot_id = f"example/{role}-stock-symbols"
        store.create_snapshot(
            AssetSnapshot(
                snapshot_id,
                "v1",
                (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
                state="validated",
            )
        )
        snapshots.append(SnapshotSelector(role, snapshot_id, version="v1"))

    overrides: dict[str, AssetRef] = {}
    for index, (identity, document) in enumerate((override_documents or {}).items()):
        path = tmp_path / f"catalog-override-{index}.json"
        path.write_bytes(canonical_json(document))
        descriptor = store.import_file(
            path,
            asset_id=f"example/catalog/stock-symbols-override-{index}",
            version="v1",
            kind="stock-symbol-catalog",
            logical_path=f"catalog/override-{index}.json",
            source_uri="forgejo://crestron/cleanroom-fixtures",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        overrides[identity] = AssetRef(
            descriptor.asset_id, descriptor.version, descriptor.sha256
        )

    (tmp_path / "Program.smw").write_text("[\nVersion=1\n]\n")
    manifest = ProjectManifest(
        project_id="example/stock-symbol-catalog-test",
        project_type="smw",
        entrypoints=("Program.smw",),
        target_profile="crestron/cp4n/logic-micro-v1",
        snapshots=tuple(snapshots),
        overrides=overrides,
    )
    lock = ProjectResolver(store).resolve(manifest, project_root=tmp_path)
    return StockSymbolCatalogResolver(store, lock)


def test_resolve_by_name_and_by_code(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry())})
    by_name = resolver.resolve("OR")
    by_code = resolver.resolve("3")
    assert by_name.entry.code == 3
    assert by_name.entry.entry_digest == by_code.entry.entry_digest
    assert by_name.role == "user"
    assert by_name.to_dict()["donor_program_consulted"] is False


def test_resolve_by_display_name(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {"user": _catalog(_or_entry(display_name="Four Input OR"))},
    )
    assert resolver.resolve("four input or").entry.code == 3


def test_search_finds_by_name_substring_and_code(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry())})
    by_name = resolver.search("or")
    by_code = resolver.search("3")
    assert [item.entry.code for item in by_name] == [3]
    assert [item.entry.code for item in by_code] == [3]
    assert by_name[0].to_dict()["donor_program_consulted"] is False


def test_search_empty_query_returns_every_entry(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry())})
    results = resolver.search()
    assert [item.entry.code for item in results] == [3]


def test_search_no_match_returns_empty(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry())})
    assert resolver.search("nonexistent-symbol") == ()


def test_noncanonical_decimal_code_query_rejected(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry())})
    for bad in ("03", "+3", " 3", "3 ", "3.0"):
        with pytest.raises(StockSymbolCatalogError):
            resolver.resolve_by_code(bad)


def test_not_found(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry())})
    with pytest.raises(StockSymbolNotFoundError):
        resolver.resolve("nor")
    with pytest.raises(StockSymbolNotFoundError):
        resolver.resolve_by_code("404")


def test_duplicate_codes_in_one_catalog_document_fail_closed(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {
            "user": _catalog(
                _or_entry(),
                _or_entry(canonical_name="or-2", display_name="OR-2"),
            )
        },
    )
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("OR")


def test_duplicate_canonical_names_in_one_catalog_document_fail_closed(
    tmp_path: Path,
) -> None:
    resolver = _resolver_for(
        tmp_path,
        {"user": _catalog(_or_entry(), _or_entry(code=4))},
    )
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("OR")


def test_duplicate_json_key_fails_closed(tmp_path: Path) -> None:
    payload = canonical_json(_catalog(_or_entry())).replace(
        b'"code":3', b'"code":3,"code":4'
    )
    resolver = _resolver_for(tmp_path, {"user": payload})
    with pytest.raises(StockSymbolCatalogError, match="duplicate stock-symbol catalog key"):
        resolver.resolve("OR")


def test_incomplete_lower_bound_shape_fails_closed(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {
            "user": _catalog(
                _or_entry(shape={"fixed_inputs": 4, "fixed_outputs": 1, "fixed_parameters": 1})
            )
        },
    )
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("OR")


def test_missing_database_identity_fails_closed(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry(database_version=""))})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("OR")


def test_unexpected_role_fails_closed(tmp_path: Path) -> None:
    resolver = _resolver_for(tmp_path, {"user": _catalog(_or_entry(role="device"))})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("OR")


def test_ambiguous_entries_within_one_role_fail_closed(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "assets", create=True)
    refs = []
    for index, name in enumerate(("or-a", "or-b")):
        path = tmp_path / f"catalog-{name}.json"
        document = _catalog(_or_entry(display_name=f"OR variant {index}", canonical_name=f"or variant {index}"))
        path.write_bytes(canonical_json(document))
        descriptor = store.import_file(
            path,
            asset_id=f"example/catalog/{name}",
            version="v1",
            kind="stock-symbol-catalog",
            logical_path=f"catalog/{name}.json",
            source_uri="forgejo://crestron/cleanroom-fixtures",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    store.create_snapshot(
        AssetSnapshot("example/user-stock-symbols", "v1", tuple(refs), state="validated")
    )
    (tmp_path / "Program.smw").write_text("[\nVersion=1\n]\n")
    manifest = ProjectManifest(
        project_id="example/stock-symbol-ambiguity-test",
        project_type="smw",
        entrypoints=("Program.smw",),
        target_profile="crestron/cp4n/logic-micro-v1",
        snapshots=(SnapshotSelector("user", "example/user-stock-symbols", version="v1"),),
    )
    lock = ProjectResolver(store).resolve(manifest, project_root=tmp_path)
    resolver = StockSymbolCatalogResolver(store, lock)
    with pytest.raises(StockSymbolAmbiguityError):
        resolver.resolve_by_code("3")


def test_nor1_canonical_query_resolves_uniquely_despite_same_role_code_collision(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "assets", create=True)
    refs = []
    for name, canonical in (("nor1", "nor-1"), ("nor1-other", "nor-1-other-variant")):
        path = tmp_path / f"catalog-{name}.json"
        document = _catalog(_nor1_entry(canonical_name=canonical))
        path.write_bytes(canonical_json(document))
        descriptor = store.import_file(
            path,
            asset_id=f"example/catalog/{name}",
            version="v1",
            kind="stock-symbol-catalog",
            logical_path=f"catalog/{name}.json",
            source_uri="forgejo://crestron/cleanroom-fixtures",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    store.create_snapshot(
        AssetSnapshot("example/user-nor1-collision", "v1", tuple(refs), state="validated")
    )
    (tmp_path / "Program.smw").write_text("[\nVersion=1\n]\n")
    manifest = ProjectManifest(
        project_id="example/nor1-ambiguity-test",
        project_type="smw",
        entrypoints=("Program.smw",),
        target_profile="crestron/cp4n/logic-micro-v1",
        snapshots=(SnapshotSelector("user", "example/user-nor1-collision", version="v1"),),
    )
    lock = ProjectResolver(store).resolve(manifest, project_root=tmp_path)
    resolver = StockSymbolCatalogResolver(store, lock)

    resolution = resolver.resolve("nor-1")
    assert resolution.entry.canonical_name == "nor-1"
    assert resolution.entry.code == 4

    with pytest.raises(StockSymbolAmbiguityError):
        resolver.resolve_by_code("4")
    with pytest.raises(StockSymbolAmbiguityError):
        resolver.resolve("NOR")


def test_role_precedence_user_over_official_is_not_a_collision(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {
            "user": _catalog(_or_entry(display_name="OR (user)", canonical_name="or")),
            "official": _catalog(_or_entry(display_name="OR (official)", canonical_name="or")),
        },
    )
    resolution = resolver.resolve("OR")
    assert resolution.role == "user"
    assert resolution.entry.display_name == "OR (user)"
    assert resolution.searched_roles == ("override", "user")


def test_role_precedence_override_over_user_and_official(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {
            "user": _catalog(_or_entry(display_name="OR (user)")),
            "official": _catalog(_or_entry(display_name="OR (official)")),
        },
        override_documents={
            "or": _catalog(_or_entry(display_name="OR (override)"))
        },
    )
    resolution = resolver.resolve("OR")
    assert resolution.role == "override"
    assert resolution.entry.display_name == "OR (override)"
    assert resolution.searched_roles == ("override",)




def _pin_v2(index: int, cue: str, *, signal_type: str = "digital", binding_policy: str = "required") -> dict[str, object]:
    return {
        "index": index,
        "cue": cue,
        "signal_type": signal_type,
        "binding_policy": binding_policy,
    }


def _or1_entry_v2(**overrides: object) -> dict[str, object]:
    entry = {
        "role": "stock-symbol",
        "code": 3,
        "canonical_name": "or-1",
        "display_name": "OR",
        "database_version": "228.35.001.00",
        "device_database_version": "200.435.001.00",
        "encoder_profile": "simpl-native/logic-micro-v1",
        "shape": {"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 0},
        "inputs": [_pin_v2(1, "I1")],
        "outputs": [_pin_v2(1, "O1")],
        "parameters": [],
    }
    entry.update(overrides)
    return entry


def _or4_entry_v2(**overrides: object) -> dict[str, object]:
    entry = {
        "role": "stock-symbol",
        "code": 3,
        "canonical_name": "or-4",
        "display_name": "OR",
        "database_version": "228.35.001.00",
        "device_database_version": "200.435.001.00",
        "encoder_profile": "simpl-native/logic-micro-v1",
        "shape": {"fixed_inputs": 4, "fixed_outputs": 1, "fixed_parameters": 0},
        "inputs": [_pin_v2(i, f"I{i}") for i in range(1, 5)],
        "outputs": [_pin_v2(1, "O1")],
        "parameters": [],
    }
    entry.update(overrides)
    return entry


def _catalog_v2(*entries: dict[str, object]) -> dict[str, object]:
    return {"schema_version": STOCK_SYMBOL_CATALOG_SCHEMA_V2, "entries": list(entries)}


def test_v2_canonical_name_resolves_each_same_code_variant_uniquely(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path, {"user": _catalog_v2(_or1_entry_v2(), _or4_entry_v2())}
    )
    or1 = resolver.resolve("or-1")
    or4 = resolver.resolve("or-4")
    assert or1.entry.code == 3 == or4.entry.code
    assert or1.entry.display_name == "OR" == or4.entry.display_name
    assert or1.entry.entry_digest != or4.entry.entry_digest
    assert len(or1.entry.input_pins) == 1
    assert len(or4.entry.input_pins) == 4


def test_v2_broad_code_query_is_ambiguous_across_same_code_variants(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path, {"user": _catalog_v2(_or1_entry_v2(), _or4_entry_v2())}
    )
    with pytest.raises(StockSymbolAmbiguityError):
        resolver.resolve_by_code("3")


def test_v2_broad_display_name_query_is_ambiguous_across_same_code_variants(
    tmp_path: Path,
) -> None:
    resolver = _resolver_for(
        tmp_path, {"user": _catalog_v2(_or1_entry_v2(), _or4_entry_v2())}
    )
    with pytest.raises(
        StockSymbolAmbiguityError, match="ambiguous in user catalog; pass one canonical name: or-1, or-4$"
    ):
        resolver.resolve("OR")


def test_ambiguity_names_a_bounded_number_of_candidates(tmp_path: Path) -> None:
    entries = [_or1_entry_v2(canonical_name=f"or-x{index:02d}") for index in range(20)]
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(*entries)})
    with pytest.raises(StockSymbolAmbiguityError, match="or-x11 and 8 more$"):
        resolver.resolve("OR")


def test_v2_duplicate_canonical_names_still_rejected(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {"user": _catalog_v2(_or1_entry_v2(), _or1_entry_v2(code=4))},
    )
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_unknown_schema_version_rejected(tmp_path: Path) -> None:
    resolver = _resolver_for(
        tmp_path,
        {
            "user": {
                "schema_version": "simplwin.stock-symbol-catalog/v3",
                "entries": [_or1_entry_v2()],
            }
        },
    )
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_top_level_unknown_key_rejected(tmp_path: Path) -> None:
    document = _catalog_v2(_or1_entry_v2())
    document["unexpected"] = True
    resolver = _resolver_for(tmp_path, {"user": document})
    with pytest.raises(StockSymbolCatalogError, match="unknown/missing keys: unknown unexpected$"):
        resolver.resolve("or-1")


def test_v2_entry_key_refusal_names_the_keys(tmp_path: Path) -> None:
    entry = _or1_entry_v2()
    entry.pop("shape")
    entry["extra"] = 1
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError, match="missing shape; unknown extra$"):
        resolver.resolve("or-1")


@pytest.mark.parametrize(
    ("key", "value"),
    (
        ("fixed_inputs", True),
        ("fixed_outputs", True),
        ("fixed_parameters", False),
        ("fixed_parameters", -1),
    ),
)
def test_v2_shape_counts_are_strict_non_boolean_integers(
    tmp_path: Path, key: str, value: object
) -> None:
    shape = {"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 0}
    shape[key] = value
    resolver = _resolver_for(
        tmp_path,
        {"user": _catalog_v2(_or1_entry_v2(shape=shape))},
    )
    with pytest.raises(StockSymbolCatalogError, match=rf"shape\.{key}"):
        resolver.resolve("or-1")


def test_v2_pin_binding_policies_all_parse(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 2, "fixed_outputs": 2, "fixed_parameters": 0},
        inputs=[_pin_v2(1, "I1"), _pin_v2(2, "I2", binding_policy="absent")],
        outputs=[_pin_v2(1, "O1"), _pin_v2(2, "O2", binding_policy="optional-dummy")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    resolved = resolver.resolve("or-1")
    assert [pin.binding_policy for pin in resolved.entry.input_pins] == ["required", "absent"]
    assert [pin.binding_policy for pin in resolved.entry.output_pins] == [
        "required",
        "optional-dummy",
    ]


def test_v2_pin_invalid_binding_policy_rejected(tmp_path: Path) -> None:
    entry = _or1_entry_v2(inputs=[_pin_v2(1, "I1", binding_policy="bogus")])
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_pin_gap_must_be_explicit_absent_not_inferred(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 2, "fixed_outputs": 1, "fixed_parameters": 0},
        inputs=[_pin_v2(1, "I1"), _pin_v2(3, "I3")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_pin_duplicate_index_rejected(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 2, "fixed_outputs": 1, "fixed_parameters": 0},
        inputs=[_pin_v2(1, "I1"), _pin_v2(1, "I2")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def _parameter_v2(
    index: int,
    cue: str,
    *,
    domain: str = "duration-literal",
    cardinality: str = "fixed",
    policy: str = "required",
    default_literal: str | None = None,
    provenance: str = "wave-07/property-omit-set",
) -> dict[str, object]:
    return {
        "index": index,
        "cue": cue,
        "domain": domain,
        "cardinality": cardinality,
        "policy": policy,
        "default_literal": default_literal,
        "provenance": provenance,
    }


def test_v2_required_parameter_descriptor_parses(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 1},
        parameters=[_parameter_v2(1, "extend_time")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    resolved = resolver.resolve("or-1")
    assert len(resolved.entry.parameters) == 1
    assert resolved.entry.parameters[0].policy == "required"
    assert resolved.entry.parameters[0].default_literal is None


def test_v2_class_default_parameter_descriptor_parses(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 1},
        parameters=[
            _parameter_v2(1, "extend_time", policy="class-default", default_literal="4s")
        ],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    resolved = resolver.resolve("or-1")
    assert resolved.entry.parameters[0].policy == "class-default"
    assert resolved.entry.parameters[0].default_literal == "4s"


def test_v2_required_parameter_with_nonnull_default_rejected(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 1},
        parameters=[_parameter_v2(1, "extend_time", policy="required", default_literal="4s")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_class_default_parameter_requires_default_literal(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 1},
        parameters=[_parameter_v2(1, "extend_time", policy="class-default")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_parameter_index_gap_rejected(tmp_path: Path) -> None:
    entry = _or1_entry_v2(
        shape={"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 2},
        parameters=[_parameter_v2(1, "a"), _parameter_v2(3, "b")],
    )
    resolver = _resolver_for(tmp_path, {"user": _catalog_v2(entry)})
    with pytest.raises(StockSymbolCatalogError):
        resolver.resolve("or-1")


def test_v2_entry_and_shape_digests_are_schema_domain_separated_from_v1(
    tmp_path: Path,
) -> None:
    v1_entry = _or_entry(
        canonical_name="or-1",
        shape={"fixed_inputs": 1, "fixed_outputs": 1, "fixed_parameters": 0},
        inputs=[{"cue": "I1", "signal_type": "digital"}],
    )
    (tmp_path / "v1").mkdir()
    (tmp_path / "v2").mkdir()
    v1_resolver = _resolver_for(tmp_path / "v1", {"user": _catalog(v1_entry)})
    v2_resolver = _resolver_for(tmp_path / "v2", {"user": _catalog_v2(_or1_entry_v2())})
    v1_resolved = v1_resolver.resolve("or-1")
    v2_resolved = v2_resolver.resolve("or-1")
    assert v1_resolved.entry.entry_digest != v2_resolved.entry.entry_digest
    assert v1_resolved.entry.shape_digest != v2_resolved.entry.shape_digest
