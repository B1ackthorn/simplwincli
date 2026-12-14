from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import pytest

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore
from simplwin_project import (
    BuildPlan,
    ProjectContractError,
    ProjectLock,
    ProjectManifest,
    ProjectResolver,
    SnapshotSelector,
)


def _registry(tmp_path: Path) -> tuple[AssetStore, AssetRef]:
    source = tmp_path / "NOR.cmc"
    source.write_bytes(b"Sgntr=CresMacro\r\nName=NOR\r\n")
    store = AssetStore(tmp_path / "assets", create=True)
    descriptor = store.import_file(
        source,
        asset_id="crestron/control-db/nor",
        version="228.50.003.00",
        kind="stock-module",
        logical_path="Cresdb/Modules/NOR.cmc",
        source_uri="https://www.crestron.com/liveupdate/Software/NOR",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    snapshot = AssetSnapshot(
        "crestron/control-db",
        "228.50.003.00",
        (reference,),
        state="validated",
    )
    store.create_snapshot(snapshot)
    store.promote(snapshot.snapshot_id, snapshot.version)
    return store, reference


def _manifest() -> ProjectManifest:
    return ProjectManifest(
        project_id="example/test-project",
        project_type="smw",
        entrypoints=("Programs/Test.smw",),
        target_profile="crestron/cp4-r/firmware-4.0",
        snapshots=(
            SnapshotSelector("official", "crestron/control-db", channel="recommended"),
        ),
        credential_refs=("vault:crestron/bench/cp4-r",),
        scenarios=("scenarios/smoke.json",),
    )


def test_project_resolves_channel_to_immutable_lock(tmp_path: Path) -> None:
    store, reference = _registry(tmp_path)
    manifest = _manifest()
    project = tmp_path / "project"
    (project / "Programs").mkdir(parents=True)
    (project / "Programs" / "Test.smw").write_bytes(b"source")
    lock = ProjectResolver(store).resolve(manifest, project_root=project)
    assert lock.assets == (reference,)
    assert lock.snapshots[0].version == "228.50.003.00"
    assert len(lock.project_sha256) == 64
    assert len(lock.sha256) == 64
    assert lock.source_digests == {
        "Programs/Test.smw": sha256(b"source").hexdigest()
    }
    assert ProjectResolver(store).doctor(
        manifest, project_root=project, offline=True
    )["success"] is True


def test_default_execution_cannot_hide_a_remote_dependency() -> None:
    with pytest.raises(ProjectContractError, match="must remain local"):
        ProjectManifest(
            project_id="example/test",
            project_type="smw",
            entrypoints=("Test.smw",),
            target_profile="crestron/cp4/test",
            snapshots=(),
            default_execution="remote",
        )


def test_credential_values_are_not_project_contracts() -> None:
    with pytest.raises(ProjectContractError, match="secret-store"):
        ProjectManifest(
            project_id="example/test",
            project_type="smw",
            entrypoints=("Test.smw",),
            target_profile="crestron/cp4/test",
            snapshots=(),
            credential_refs=("plaintext-password",),
        )


def test_override_identity_accepts_real_module_filenames_and_rejects_paths() -> None:
    reference = AssetRef("example/modules/example", "1.0", "0" * 64)
    name = "Qmotion_QIS Processor (ControlWorks) v1.0.umc"
    manifest = ProjectManifest(
        project_id="example/test",
        project_type="smw",
        entrypoints=("Test.smw",),
        target_profile="crestron/cp4/test",
        snapshots=(),
        overrides={name: reference},
    )
    assert ProjectManifest.from_dict(manifest.to_dict()).overrides == {
        name: reference
    }
    lock = ProjectLock(
        project_id="example/test",
        project_sha256="1" * 64,
        target_profile="crestron/cp4/test",
        snapshots=(),
        assets=(reference,),
        overrides={name: reference},
    )
    assert ProjectLock.from_dict(lock.to_dict()).overrides == {name: reference}

    for unsafe in ("../escape.umc", "/absolute.umc", "bad\\host.umc", "bad\nname"):
        with pytest.raises(ProjectContractError, match="override identity"):
            ProjectManifest(
                project_id="example/test",
                project_type="smw",
                entrypoints=("Test.smw",),
                target_profile="crestron/cp4/test",
                snapshots=(),
                overrides={unsafe: reference},
            )


def test_build_plan_never_has_automatic_fallback(tmp_path: Path) -> None:
    store, _ = _registry(tmp_path)
    lock = ProjectResolver(store).resolve(_manifest())
    local = BuildPlan(
        lock.project_id,
        lock.project_sha256,
        lock.sha256,
        "program/compile-smw",
        "local-offline",
        tuple(asset.sha256 for asset in lock.assets),
        target_profile=lock.target_profile,
    )
    assert local.to_dict()["execution"] == {
        "mode": "local-offline",
        "worker_id": None,
        "automatic_fallback": False,
    }
    with pytest.raises(ProjectContractError, match="explicit worker_id"):
        BuildPlan(
            lock.project_id,
            lock.project_sha256,
            lock.sha256,
            "program/compile-smw",
            "remote",
            tuple(asset.sha256 for asset in lock.assets),
        )


def test_hil_requires_explicit_target_and_worker(tmp_path: Path) -> None:
    store, _ = _registry(tmp_path)
    lock = ProjectResolver(store).resolve(_manifest())
    plan = BuildPlan(
        lock.project_id,
        lock.project_sha256,
        lock.sha256,
        "program/deploy",
        "hil",
        tuple(asset.sha256 for asset in lock.assets),
        worker_id="lab/cp4-r-01",
        target_profile=lock.target_profile,
        risk_class="reversible",
    )
    assert plan.to_dict()["execution"]["mode"] == "hil"
