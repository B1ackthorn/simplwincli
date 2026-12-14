from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import pytest

from simplwin_assets import (
    AssetConflictError,
    AssetContractError,
    AssetRef,
    AssetSnapshot,
    AssetStore,
    AssetStoreError,
)


def _import(
    store: AssetStore,
    source: Path,
    *,
    asset_id: str = "crestron/user-modules/multidelay",
    version: str = "4.30",
    distribution: str = "full-mirror",
):
    return store.import_file(
        source,
        asset_id=asset_id,
        version=version,
        kind="user-module",
        logical_path=f"User Modules/{source.name}",
        source_uri="forgejo://crestron/av-simpl-library",
        license_class="organization-licensed",
        distribution=distribution,
        media_type="application/x-crestron-umc",
        compatibility={"database_generation": "22"},
        metadata={"module_name": "MultiDelay"},
    )


def test_import_snapshot_promote_materialize_and_verify(tmp_path: Path) -> None:
    source = tmp_path / "MultiDelay.umc"
    source.write_bytes(b"ObjTp=Symbol\r\nMcNm=MultiDelay\r\n")
    store = AssetStore(tmp_path / "registry", create=True)

    descriptor = _import(store, source)
    assert descriptor.sha256 == sha256(source.read_bytes()).hexdigest()
    assert store.get_asset(descriptor.asset_id, descriptor.version) == descriptor

    snapshot = AssetSnapshot(
        "crestron/programming-assets",
        "2026.07.17",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="validated",
        validation={"corpus": "passed", "schema": "passed"},
    )
    store.create_snapshot(snapshot)
    store.promote(snapshot.snapshot_id, snapshot.version)
    assert store.resolve_channel(snapshot.snapshot_id) == snapshot

    output = tmp_path / "materialized"
    written = store.materialize_snapshot(snapshot, output)
    assert [path.relative_to(output).as_posix() for path in written] == [
        "User Modules/MultiDelay.umc"
    ]
    assert written[0].read_bytes() == source.read_bytes()
    assert store.verify(full=True) == {
        "schema_version": "simplwin.asset-verification/v1",
        "success": True,
        "assets": 1,
        "snapshots": 1,
        "checked_blobs": 1,
        "update_runs": 0,
        "update_notifications": 0,
        "snapshot_holds": 0,
        "audit_events": 3,
        "errors": [],
    }


def test_asset_id_version_is_immutable(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    first = _import(store, source)

    store.register_descriptor(first)
    assert len(store.list_assets()) == 1

    source.write_bytes(b"two")
    with pytest.raises(AssetConflictError, match="immutable asset identity"):
        _import(store, source)
    assert store.get_asset(first.asset_id, first.version).sha256 == first.sha256


def test_source_credentials_and_unsafe_paths_are_rejected(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "asset.bin"
    source.write_bytes(b"bytes")
    common = dict(
        asset_id="crestron/test",
        version="1.0",
        kind="other",
        source=source,
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    with pytest.raises(AssetContractError, match="credentials"):
        store.import_file(
            **common,
            logical_path="safe.bin",
            source_uri="https://user:password@example.invalid/asset.bin",
        )
    with pytest.raises(AssetContractError, match="inside"):
        store.import_file(
            **common,
            logical_path="../escape.bin",
            source_uri="https://example.invalid/asset.bin",
        )


def test_symlink_source_and_nonempty_materialization_refuse(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "real.umc"
    source.write_bytes(b"module")
    link = tmp_path / "link.umc"
    link.symlink_to(source)
    with pytest.raises(AssetStoreError, match="non-symlink"):
        _import(store, link)

    descriptor = _import(store, source)
    snapshot = AssetSnapshot(
        "test/assets",
        "1",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="validated",
    )
    store.create_snapshot(snapshot)
    destination = tmp_path / "dest"
    destination.mkdir()
    (destination / "occupied").write_text("x")
    with pytest.raises(AssetStoreError, match="not empty"):
        store.materialize_snapshot(snapshot, destination)


def test_only_validated_snapshots_can_be_promoted(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"a")
    descriptor = _import(store, source)
    candidate = AssetSnapshot(
        "test/assets",
        "1",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="candidate",
    )
    store.create_snapshot(candidate)
    with pytest.raises(AssetStoreError, match="validated"):
        store.promote(candidate.snapshot_id, candidate.version)
    validation = store.mark_validated(
        candidate.snapshot_id,
        candidate.version,
        {
            "integrity": "passed",
            "provenance": "passed",
            "license": "passed",
            "corpus": "passed",
        },
    )
    assert validation["snapshot_sha256"]
    store.promote(candidate.snapshot_id, candidate.version)
    assert store.resolve_channel(candidate.snapshot_id) == candidate


def test_full_mirror_excludes_server_only_assets_and_snapshots(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "registry", create=True)
    public_source = tmp_path / "public.nupkg"
    private_source = tmp_path / "private.exe"
    public_source.write_bytes(b"nuget")
    private_source.write_bytes(b"licensed installer")
    public = _import(
        store,
        public_source,
        asset_id="nuget/crestron.simplsharp.sdk.library",
        version="2.21.274",
    )
    private = _import(
        store,
        private_source,
        asset_id="crestron/database/installer",
        version="228.50.003.00",
        distribution="server-only",
    )
    for name, ref in (
        ("public", public),
        ("private", private),
    ):
        store.create_snapshot(
            AssetSnapshot(
                f"test/{name}",
                "1",
                (AssetRef(ref.asset_id, ref.version, ref.sha256),),
                state="validated",
            )
        )
    manifest = store.mirror_manifest()
    assert [item["asset_id"] for item in manifest["assets"]] == [public.asset_id]
    assert [item["snapshot_id"] for item in manifest["snapshots"]] == ["test/public"]


def test_blob_corruption_is_detected(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"good")
    descriptor = _import(store, source)
    blob = store.blob_path(descriptor.sha256)
    blob.chmod(0o644)
    blob.write_bytes(b"bad")
    report = store.verify(full=True)
    assert report["success"] is False
    assert report["errors"] == [f"corrupt blob: {descriptor.sha256}"]

def test_validation_checks_each_snapshot_blob_once_on_one_connection(tmp_path, monkeypatch):
    from simplwin_assets import store as backend

    store = AssetStore(tmp_path / "assets", create=True)
    path = tmp_path / "shared.umc"
    path.write_bytes(b"module")
    first = _import(store, path)
    second = _import(store, path, asset_id="test/alias")
    path.write_bytes(b"other")
    unrelated = _import(store, path, asset_id="test/other")
    snapshot = AssetSnapshot("test/snapshot", "1", tuple(AssetRef(*a.key, a.sha256) for a in (first, second)))
    store.create_snapshot(snapshot)
    missing = store.blob_path(unrelated.sha256)
    missing.chmod(0o600)
    missing.unlink()
    gates = dict.fromkeys(("integrity", "provenance", "license"), "passed")
    hashes, connections = [], []
    hash_file, connect = backend._hash_file, backend.sqlite3.connect
    with monkeypatch.context() as patch:
        def counted_hash(path):
            hashes.append(path)
            return hash_file(path)

        def counted_connect(*args, **kwargs):
            connections.append(args[0])
            return connect(*args, **kwargs)

        patch.setattr(backend, "_hash_file", counted_hash)
        patch.setattr(backend.sqlite3, "connect", counted_connect)
        store.mark_validated(snapshot.snapshot_id, snapshot.version, gates)
    assert hashes == [store.blob_path(first.sha256)] and connections == [store.db_path]
    assert not store.verify(full=True)["success"]
    blob = store.blob_path(first.sha256)
    blob.chmod(0o600)
    blob.write_bytes(b"broken")
    with pytest.raises(AssetStoreError, match="corrupt blob"):
        store.mark_validated(snapshot.snapshot_id, snapshot.version, gates)


@pytest.mark.parametrize("read_only", [False, True])
def test_a_reading_view_serves_its_queries_from_one_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, read_only: bool
) -> None:
    import sqlite3

    import simplwin_assets.store as store_module

    source = tmp_path / "MultiDelay.umc"
    source.write_bytes(b"module bytes")
    descriptor = _import(AssetStore(tmp_path / "store", create=True), source)
    store = AssetStore(tmp_path / "store", read_only=read_only)
    opened = []
    connect = sqlite3.connect
    monkeypatch.setattr(store_module.sqlite3, "connect", lambda *a, **k: opened.append(a) or connect(*a, **k))

    with store.reading() as reader:
        for _ in range(3):
            assert reader.get_asset(descriptor.asset_id, descriptor.version) == descriptor
        with pytest.raises(AssetStoreError, match="not found"):
            reader.get_asset(descriptor.asset_id, "0.0")
        with reader.reading() as nested:
            assert nested is reader
    assert len(opened) == 1

    assert store.get_asset(descriptor.asset_id, descriptor.version) == descriptor
    assert len(opened) == 2
