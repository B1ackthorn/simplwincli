from __future__ import annotations

import gc
import os
import sqlite3
import stat
from pathlib import Path

import pytest

from simplwin_assets import (
    AssetRef,
    AssetSnapshot,
    AssetStore,
    AssetStoreError,
)
from simplwin_assets.store import READONLY_ENV_VAR


def _populated_store(tmp_path: Path):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"module bytes")
    descriptor = store.import_file(
        source,
        asset_id="crestron/user-modules/multidelay",
        version="4.30",
        kind="user-module",
        logical_path="User Modules/a.umc",
        source_uri="forgejo://crestron/av-simpl-library",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    snapshot = AssetSnapshot(
        "crestron/programming-assets",
        "2026.07.19",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="validated",
        validation={"corpus": "passed"},
    )
    store.create_snapshot(snapshot)
    store.promote(snapshot.snapshot_id, snapshot.version)
    return store, descriptor, snapshot


def _chmod_tree_readonly(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        try:
            path.chmod(stat.S_IMODE(path.stat().st_mode) & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        except FileNotFoundError:
            # -wal/-shm are ephemeral SQLite side files that may already be gone.
            continue
    root.chmod(stat.S_IMODE(root.stat().st_mode) & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _chmod_tree_writable(root: Path) -> None:
    root.chmod(0o755)
    for path in sorted(root.rglob("*")):
        try:
            path.chmod(0o755 if path.is_dir() else 0o644)
        except FileNotFoundError:
            continue


def test_read_only_verify_and_query_survive_a_genuinely_readonly_mount(
    tmp_path: Path,
) -> None:
    store_root = tmp_path / "registry"
    store, descriptor, snapshot = _populated_store(tmp_path)
    del store

    _chmod_tree_readonly(store_root)
    try:
        readonly_store = AssetStore(store_root, read_only=True)
        report = readonly_store.verify(full=True)
        assert report["success"] is True
        assert report["assets"] == 1
        assert readonly_store.get_asset(descriptor.asset_id, descriptor.version) == descriptor
        assert readonly_store.list_assets() == (descriptor,)
        assert readonly_store.get_snapshot(snapshot.snapshot_id, snapshot.version) == snapshot
        assert readonly_store.resolve_channel(snapshot.snapshot_id) == snapshot
    finally:
        _chmod_tree_writable(store_root)


def test_read_only_rejects_schema_mismatch_instead_of_migrating(tmp_path: Path) -> None:
    store_root = tmp_path / "registry"
    AssetStore(store_root, create=True)
    with sqlite3.connect(store_root / "registry.sqlite3") as connection:
        connection.execute("PRAGMA user_version=1")
        connection.commit()
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    with pytest.raises(AssetStoreError, match="needs migration"):
        AssetStore(store_root, read_only=True)

    healed = AssetStore(store_root)
    assert healed.verify(full=False)["success"] is True


def test_read_only_refuses_create(tmp_path: Path) -> None:
    with pytest.raises(AssetStoreError, match="read-only"):
        AssetStore(tmp_path / "new-store", create=True, read_only=True)
    assert not (tmp_path / "new-store").exists()


def test_create_closes_writer_without_garbage_collection(tmp_path: Path) -> None:
    enabled = gc.isenabled()
    gc.disable()
    try:
        store = AssetStore(tmp_path / "registry", create=True)
        assert list(store.root.glob("registry.sqlite3-*")) == []
        assert AssetStore(store.root, read_only=True).verify(full=True)["success"]
    finally:
        if enabled:
            gc.enable()


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root ignores file permissions, so chmod cannot make the store read-only",
)
def test_initializing_a_physically_read_only_store_refuses_by_name(
    tmp_path: Path,
) -> None:
    store_root = tmp_path / "registry"
    store, _descriptor, _snapshot = _populated_store(tmp_path)
    del store

    _chmod_tree_readonly(store_root)
    try:
        with pytest.raises(AssetStoreError, match="physically read-only mount"):
            AssetStore(store_root, create=True)
    finally:
        _chmod_tree_writable(store_root)

    _chmod_tree_readonly(store_root)
    try:
        assert AssetStore(store_root).verify(full=True)["success"] is True
    finally:
        _chmod_tree_writable(store_root)


def test_create_still_makes_a_new_store_under_a_writable_parent(
    tmp_path: Path,
) -> None:
    fresh = AssetStore(tmp_path / "brand-new", create=True)
    assert fresh.verify(full=True)["success"] is True
    assert fresh.read_only is False


def test_read_only_refuses_representative_mutations_without_drift(
    tmp_path: Path,
) -> None:
    store_root = tmp_path / "registry"
    store, descriptor, snapshot = _populated_store(tmp_path)
    del store

    db_path = store_root / "registry.sqlite3"
    before = db_path.read_bytes()
    before_side_files = sorted(p.name for p in store_root.glob("registry.sqlite3-*"))

    readonly_store = AssetStore(store_root, read_only=True)

    other_source = tmp_path / "b.umc"
    other_source.write_bytes(b"other module")

    mutation_calls = [
        lambda: readonly_store.import_file(
            other_source,
            asset_id="crestron/user-modules/other",
            version="1.0",
            kind="user-module",
            logical_path="User Modules/b.umc",
            source_uri="forgejo://crestron/av-simpl-library",
            license_class="organization-licensed",
            distribution="full-mirror",
        ),
        lambda: readonly_store.register_descriptor(descriptor),
        lambda: readonly_store.import_verified_file(other_source, descriptor),
        lambda: readonly_store.create_snapshot(snapshot),
        lambda: readonly_store.promote(snapshot.snapshot_id, snapshot.version),
        lambda: readonly_store.mark_validated(
            snapshot.snapshot_id,
            snapshot.version,
            {"integrity": "passed", "provenance": "passed", "license": "passed"},
        ),
        lambda: readonly_store.import_validation(
            {
                "schema_version": "simplwin.asset-validation/v1",
                "snapshot_id": snapshot.snapshot_id,
                "version": snapshot.version,
                "snapshot_sha256": "0" * 64,
                "gates": {},
                "validated_utc": "2026-07-19T00:00:00Z",
            }
        ),
        lambda: readonly_store.record_update_run({}),
        lambda: readonly_store.hold_snapshot(
            snapshot.snapshot_id,
            snapshot.version,
            hold_id="hold-1",
            actor_id="tester",
            reason="adversarial test",
        ),
        lambda: readonly_store.release_snapshot_hold("hold-1", actor_id="tester"),
        lambda: readonly_store.acknowledge_update_notification(
            "0" * 64, actor_id="tester"
        ),
    ]

    for call in mutation_calls:
        with pytest.raises(AssetStoreError, match="read-only"):
            call()

    after = db_path.read_bytes()
    after_side_files = sorted(p.name for p in store_root.glob("registry.sqlite3-*"))
    assert after == before
    assert after_side_files == before_side_files


def test_read_only_environment_override(monkeypatch, tmp_path: Path) -> None:
    store_root = tmp_path / "registry"
    AssetStore(store_root, create=True)

    monkeypatch.setenv(READONLY_ENV_VAR, "1")
    env_driven = AssetStore(store_root)
    assert env_driven.read_only is True
    with pytest.raises(AssetStoreError, match="read-only"):
        env_driven.hold_snapshot(
            "does/not-matter", "1", hold_id="x", actor_id="y", reason="z"
        )

    explicit_writable = AssetStore(store_root, read_only=False)
    assert explicit_writable.read_only is False
    assert explicit_writable.verify(full=False)["success"] is True

    monkeypatch.delenv(READONLY_ENV_VAR, raising=False)
    explicit_readonly = AssetStore(store_root, read_only=True)
    assert explicit_readonly.read_only is True


def test_read_only_env_var_ignores_falsy_and_unset_values(monkeypatch, tmp_path: Path) -> None:
    store_root = tmp_path / "registry"
    AssetStore(store_root, create=True)

    monkeypatch.delenv(READONLY_ENV_VAR, raising=False)
    assert AssetStore(store_root).read_only is False

    for falsy in ("0", "false", "no", "off", "", "  "):
        monkeypatch.setenv(READONLY_ENV_VAR, falsy)
        assert AssetStore(store_root).read_only is False


def test_read_only_configuration_rejects_ambiguous_values(
    monkeypatch, tmp_path: Path
) -> None:
    store_root = tmp_path / "registry"
    AssetStore(store_root, create=True)

    monkeypatch.setenv(READONLY_ENV_VAR, "tru")
    with pytest.raises(AssetStoreError, match=READONLY_ENV_VAR):
        AssetStore(store_root)

    monkeypatch.delenv(READONLY_ENV_VAR)
    with pytest.raises(AssetStoreError, match="read_only must be a boolean"):
        AssetStore(store_root, read_only=1)  # type: ignore[arg-type]
