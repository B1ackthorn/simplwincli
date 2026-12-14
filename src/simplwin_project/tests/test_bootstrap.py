from __future__ import annotations

from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import threading

import pytest
from jsonschema import Draft202012Validator

from simplwin_assets import (
    AssetRef,
    AssetSnapshot,
    AssetStore,
    canonical_json,
    make_http_handler,
)
from simplwin_project import (
    ProjectBootstrapError,
    ProjectManifest,
    ProjectResolver,
    SnapshotSelector,
    bootstrap_locked_project,
)


def _fixture(tmp_path: Path):
    source_store = AssetStore(tmp_path / "authoritative", create=True)
    module = tmp_path / "NOR.umc"
    module.write_bytes(b"Sgntr=CresMacro\r\nName=NOR\r\n")
    descriptor = source_store.import_file(
        module,
        asset_id="crestron/modules/nor",
        version="1.0",
        kind="stock-module",
        logical_path="modules/NOR.umc",
        source_uri="https://www.crestron.com/liveupdate/NOR.umc",
        license_class="organization-licensed",
        distribution="full-mirror",
        metadata={"module_name": "NOR"},
    )
    snapshot = AssetSnapshot(
        "crestron/modules",
        "1.0",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="validated",
    )
    source_store.create_snapshot(snapshot)
    source_store.promote(snapshot.snapshot_id, snapshot.version)

    unrelated = tmp_path / "unrelated.nupkg"
    unrelated.write_bytes(b"must not be downloaded")
    source_store.import_file(
        unrelated,
        asset_id="crestron/sdk/unrelated",
        version="9.9",
        kind="nuget-package",
        logical_path="nuget/unrelated/9.9/unrelated.nupkg",
        source_uri="https://api.nuget.org/v3-flatcontainer/unrelated/9.9/unrelated.nupkg",
        license_class="organization-licensed",
        distribution="full-mirror",
    )

    project = tmp_path / "project"
    (project / "Programs").mkdir(parents=True)
    (project / "Programs" / "Test.smw").write_bytes(b"locked source\r\n")
    manifest = ProjectManifest(
        project_id="example/bootstrap-test",
        project_type="smw",
        entrypoints=("Programs/Test.smw",),
        target_profile="crestron/cp4/test",
        snapshots=(
            SnapshotSelector(
                "official", "crestron/modules", channel="recommended"
            ),
        ),
    )
    lock = ProjectResolver(source_store).resolve(manifest, project_root=project)
    manifest_path = project / "simplwin.project.json"
    lock_path = project / "simplwin.lock.json"
    manifest_path.write_bytes(canonical_json(manifest.to_dict()))
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    return source_store, project, manifest_path, lock_path, lock


def test_bootstrap_syncs_exact_lock_and_proves_offline_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_store, project, manifest_path, lock_path, lock = _fixture(tmp_path)
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_http_handler(source_store, token="bootstrap-token")
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("SIMPLWIN_TEST_MIRROR_TOKEN", "bootstrap-token")
    try:
        result = bootstrap_locked_project(
            manifest_path,
            lock_path,
            tmp_path / "agent-assets",
            mirror_url=f"http://127.0.0.1:{server.server_port}",
            token_env="SIMPLWIN_TEST_MIRROR_TOKEN",
            project_root=project,
            allow_http_loopback=True,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    report = result.to_dict()
    schema = json.loads(
        (
            Path(__file__).parents[1]
            / "schemas"
            / "bootstrap-result-v1.schema.json"
        ).read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(report)
    assert report["offline_ready"] is True
    assert report["lock_sha256"] == lock.sha256
    assert report["closure"] == {"assets": 1, "snapshots": 1, "source_files": 1}
    assert report["mirror"]["assets_imported"] == 1
    assert report["automatic_remote_fallback"] is False
    target = AssetStore(tmp_path / "agent-assets")
    assert [item.asset_id for item in target.list_assets()] == [
        "crestron/modules/nor"
    ]


def test_bootstrap_rejects_source_drift_before_creating_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _source, project, manifest_path, lock_path, _lock = _fixture(tmp_path)
    monkeypatch.setenv("SIMPLWIN_TEST_MIRROR_TOKEN", "unused-token")
    (project / "Programs" / "Test.smw").write_bytes(b"changed")
    target = tmp_path / "must-not-exist"

    with pytest.raises(ProjectBootstrapError, match="entrypoint bytes"):
        bootstrap_locked_project(
            manifest_path,
            lock_path,
            target,
            mirror_url="https://registry.invalid.example",
            token_env="SIMPLWIN_TEST_MIRROR_TOKEN",
            project_root=project,
        )
    assert not target.exists()


def test_bootstrap_requires_secret_reference_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _source, project, manifest_path, lock_path, _lock = _fixture(tmp_path)
    monkeypatch.delenv("SIMPLWIN_TEST_MIRROR_TOKEN", raising=False)
    target = tmp_path / "must-not-exist"

    with pytest.raises(RuntimeError, match="environment variable is unset"):
        bootstrap_locked_project(
            manifest_path,
            lock_path,
            target,
            mirror_url="https://registry.invalid.example",
            token_env="SIMPLWIN_TEST_MIRROR_TOKEN",
            project_root=project,
        )
    assert not target.exists()
