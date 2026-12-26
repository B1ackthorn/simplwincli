from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from functools import partial
from hashlib import sha256
from itertools import count
from pathlib import Path
import sqlite3
from threading import Barrier

import pytest

from simplwin_assets import (
    AssetConflictError,
    AssetContractError,
    AssetRef,
    AssetSnapshot,
    AssetStore,
    AssetStoreError,
    canonical_json,
)
from simplwin_fsio import publish_new


def _import(
    store: AssetStore,
    source: Path,
    *,
    asset_id: str = "crestron/user-modules/multidelay",
    version: str = "4.30",
    distribution: str = "full-mirror",
    module_name: str = "MultiDelay",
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
        metadata={"module_name": module_name},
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


@pytest.mark.parametrize("content", [b"one", b"bad"])
def test_blob_published_by_another_import_is_verified_in_place(tmp_path, monkeypatch, content):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    blob = store.blob_path(sha256(b"one").hexdigest())
    winner = tmp_path / "other"
    winner.write_bytes(content)
    winner.chmod(0o444)
    inode = winner.stat().st_ino

    def race(staged, destination):
        winner.rename(destination)
        publish_new(staged, destination)

    monkeypatch.setattr("simplwin_assets.store.publish_new", race)
    if content == b"one":
        assert _import(store, source).sha256 == sha256(content).hexdigest()
        assert len(store.audit_events(action="asset.import")) == 1
    else:
        with pytest.raises(AssetConflictError, match="blob is corrupt"):
            _import(store, source)
        assert not store.list_assets() and not store.audit_events()
    assert blob.read_bytes() == content
    assert blob.stat().st_ino == inode
    assert not list(store.tmp_root.iterdir())


def test_import_retries_a_sharing_violation_when_opening_the_winning_blob(tmp_path, monkeypatch):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    first = _import(store, source)
    blob = store.blob_path(first.sha256)
    original = Path.open
    busy = True

    def open_file(path, *args, **kwargs):
        nonlocal busy
        if path == blob and busy:
            busy = False
            error = PermissionError("sharing violation")
            error.winerror = 32
            raise error
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_file)
    assert _import(store, source) == first
    assert not busy
    assert len(store.audit_events(action="asset.import")) == 1


def _race_writes(monkeypatch, first, second):
    ready = Barrier(2, timeout=10)

    class CoordinatedConnection(sqlite3.Connection):
        def execute(self, sql, parameters=(), /):
            # Meet before either writer takes the lock, including SQLite's implicit BEGIN.
            if not self.in_transaction and sql.startswith(("BEGIN IMMEDIATE", "INSERT")):
                ready.wait()
            return super().execute(sql, parameters)

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(sqlite3, "connect", partial(sqlite3.connect, factory=CoordinatedConnection))
        jobs = [pool.submit(first), pool.submit(second)]
    return sorted(jobs, key=lambda job: job.exception() is not None)


@pytest.mark.parametrize("difference", ["none", "content", "metadata"])
def test_concurrent_file_imports(tmp_path, monkeypatch, difference):
    store = AssetStore(tmp_path / "registry", create=True)
    left, right = tmp_path / "a.umc", tmp_path / "other" / "a.umc"
    right.parent.mkdir()
    left.write_bytes(b"one")
    right.write_bytes(b"two" if difference == "content" else b"one")
    name = "Other" if difference == "metadata" else "MultiDelay"
    seconds = count()

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(next(seconds), tz)

    monkeypatch.setattr("simplwin_assets.models.datetime", Clock)
    winner, other = _race_writes(
        monkeypatch, partial(_import, store, left), partial(_import, store, right, module_name=name)
    )
    registered = winner.result()
    if difference == "none":
        assert other.result() == registered
    else:
        with pytest.raises(AssetConflictError, match="immutable asset identity"):
            other.result()
    assert store.list_assets() == (registered,)
    [event] = store.audit_events(action="asset.import")
    assert event["detail"]["sha256"] == registered.sha256
    assert store.verify(full=True)["success"]


def test_concurrent_explicit_registrations_keep_the_supplied_timestamp(tmp_path, monkeypatch):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    seed = _import(store, source)
    first = replace(seed, version="5", created_utc="2000-01-01T00:00:00Z")
    writes = _race_writes(
        monkeypatch, partial(store.register_descriptor, first), partial(store.import_verified_file, source, first)
    )
    assert [write.result() for write in writes] == [None, None]
    changed = replace(first, created_utc="2000-01-01T00:00:01Z")
    with pytest.raises(AssetConflictError, match="immutable asset identity"):
        store.register_descriptor(changed)
    with pytest.raises(AssetConflictError, match="immutable asset identity"):
        store.import_verified_file(source, changed)
    assert store.list_assets() == (seed, first)
    assert len(store.audit_events(action="asset.import")) == 2


def test_registration_respects_outer_transaction_rollback(tmp_path):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    with pytest.raises(AssetConflictError, match="immutable asset identity"):
        with store.transaction() as writer:
            first = _import(writer, source)
            writer.register_descriptor(replace(first, source_uri="test:other"))
    assert store.list_assets() == ()
    assert store.audit_events() == ()


def test_registration_reports_writer_timeout_and_allows_retry(tmp_path, monkeypatch):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    monkeypatch.setattr("simplwin_assets.store.BUSY_TIMEOUT_SECONDS", 0)
    with store.transaction():
        with pytest.raises(AssetStoreError, match="catalog is locked"):
            _import(store, source)
    registered = _import(store, source)
    assert store.list_assets() == (registered,)
    assert len(store.audit_events()) == 1


@pytest.mark.parametrize("conflict", [False, True])
def test_concurrent_snapshot_creation(tmp_path, monkeypatch, conflict):
    store = AssetStore(tmp_path / "registry", create=True)
    source = tmp_path / "a.umc"
    source.write_bytes(b"one")
    asset = _import(store, source)
    snapshot = AssetSnapshot("test/assets", "1", (AssetRef(*asset.key, asset.sha256),))
    contender = replace(snapshot, state="validated") if conflict else snapshot
    winner, other = _race_writes(
        monkeypatch, partial(store.create_snapshot, snapshot), partial(store.create_snapshot, contender)
    )
    digest = winner.result()
    if conflict:
        with pytest.raises(AssetConflictError, match="immutable snapshot"):
            other.result()
    else:
        assert other.result() == digest
    [stored] = store.list_snapshots()
    assert stored in (snapshot, contender)
    assert sha256(canonical_json(stored.to_dict())).hexdigest() == digest
    [event] = store.audit_events(action="snapshot.create")
    assert event["detail"]["sha256"] == digest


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
