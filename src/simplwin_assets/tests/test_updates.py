from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_assets import (
    SourceError,
    UpdateConfigError,
    UpdateCoordinator,
    load_update_plan,
)
from simplwin_assets import AssetStore
from simplwin_assets.sources import CrestronDependency, CrestronProduct, NuGetPackageVersion


ASSET_POLICY = {
    "asset_id": "crestron/control-db/installer",
    "kind": "crestron-database",
    "logical_path": "upstream/control-db/{version}/{filename}",
    "license_class": "organization-licensed",
    "distribution": "full-mirror",
    "media_type": "application/vnd.microsoft.portable-executable",
    "compatibility": {"database_generation": "22"},
    "metadata": {},
}
PAYLOAD = b"bounded installer fixture"


class _Crestron:
    def __init__(self, manifest_url: str) -> None:
        self.manifest_url = manifest_url

    def discover(self):
        return (
            CrestronProduct(
                "9",
                "Crestron Database",
                "228.55.001.00",
                "6/22/2026",
                "/software/crestron_database/crestron_database_228.55.001.00.exe",
                len(PAYLOAD),
                (CrestronDependency("10", "200.459.001.00", "200.1", False),),
            ),
        )

    def download_url(self, product):
        return "https://www.crestron.com" + product.download_path


class _NuGet:
    def __init__(self, *, flat_container: str) -> None:
        self.flat_container = flat_container

    def versions(self, package_id: str):
        return ("2.21.257", "2.21.274-beta", "2.21.274")

    def package(self, package_id: str, version: str):
        return NuGetPackageVersion(
            package_id,
            version,
            "https://api.nuget.org/v3-flatcontainer/crestron/"
            f"{version}/crestron.{version}.nupkg",
        )


def test_update_discovery_unifies_crestron_and_nuget_without_promotion() -> None:
    config = {
        "schema_version": "simplwin.asset-sources/v1",
        "sources": [
            {
                "source_id": "crestron/master",
                "type": "crestron-master-manifest",
                "manifest_url": "https://www.crestron.com/liveupdate/MasterInstallerSFTP.xml",
                "snapshot_id": "crestron/programming-assets",
                "acquisition": {"mode": "https"},
                "products": {"9": ASSET_POLICY},
            },
            {
                "source_id": "crestron/nuget",
                "type": "nuget-v3",
                "flat_container": "https://api.nuget.org/v3-flatcontainer/",
                "snapshot_id": "crestron/sdk",
                "packages": [
                    {
                        "package_id": "Crestron.SimplSharp.SDK.Library",
                        "include_prerelease": False,
                        "asset": {
                            **ASSET_POLICY,
                            "asset_id": "nuget/crestron.simplsharp.sdk.library",
                            "kind": "nuget-package",
                            "logical_path": "nuget/{version}/{filename}",
                            "license_class": "public",
                            "media_type": "application/zip",
                        },
                    }
                ],
            },
        ],
    }
    plan = UpdateCoordinator(
        crestron_factory=_Crestron,
        nuget_factory=_NuGet,
    ).discover(config)
    value = plan.to_dict()
    assert value["automatic_promotion"] is False
    assert value["executes_downloaded_payloads"] is False
    assert [(item.asset_id, item.version) for item in plan.candidates] == [
        ("crestron/control-db/installer", "228.55.001.00"),
        ("nuget/crestron.simplsharp.sdk.library", "2.21.274"),
    ]
    assert plan.candidates[0].metadata["upstream_dependencies"] == "10>=200.1"


def test_update_config_rejects_duplicate_sources() -> None:
    source = {
        "source_id": "duplicate/source",
        "type": "crestron-master-manifest",
        "manifest_url": "https://www.crestron.com/manifest.xml",
        "snapshot_id": "crestron/assets",
        "acquisition": {"mode": "https"},
        "products": {"9": ASSET_POLICY},
    }
    with pytest.raises(UpdateConfigError, match="duplicate source_id"):
        UpdateCoordinator(crestron_factory=_Crestron).discover(
            {"schema_version": "simplwin.asset-sources/v1", "sources": [source, source]}
        )


class _Http:
    def __init__(self, policy) -> None:
        assert policy.allowed_hosts == ("www.crestron.com",)

    def download(self, url: str, destination: Path) -> None:
        assert url.startswith("https://www.crestron.com/")
        destination.write_bytes(PAYLOAD)


def test_apply_imports_bytes_as_unpromoted_candidate(tmp_path: Path) -> None:
    config = {
        "schema_version": "simplwin.asset-sources/v1",
        "sources": [
            {
                "source_id": "crestron/master",
                "type": "crestron-master-manifest",
                "manifest_url": "https://www.crestron.com/liveupdate/MasterInstallerSFTP.xml",
                "snapshot_id": "crestron/programming-assets",
                "acquisition": {"mode": "https"},
                "products": {"9": ASSET_POLICY},
            }
        ],
    }
    coordinator = UpdateCoordinator(crestron_factory=_Crestron, http_factory=_Http)
    plan = coordinator.discover(config)
    store = AssetStore(tmp_path / "store", create=True)
    snapshots = coordinator.apply(plan, store, tmp_path / "staging")
    assert len(snapshots) == 1
    snapshot = snapshots[0]
    assert snapshot.state == "candidate"
    assert store.channels() == ()
    assert store.verify(full=True)["success"] is True
    descriptor = store.get_asset("crestron/control-db/installer", "228.55.001.00")
    assert store.blob_path(descriptor.sha256).read_bytes() == PAYLOAD
    assert list((tmp_path / "staging").iterdir()) == []

    repeated = coordinator.apply(plan, store, tmp_path / "staging")
    assert repeated == snapshots


def test_update_plan_round_trip_freezes_exact_acquisition(tmp_path: Path) -> None:
    config = {
        "schema_version": "simplwin.asset-sources/v1",
        "sources": [
            {
                "source_id": "crestron/master",
                "type": "crestron-master-manifest",
                "manifest_url": "https://www.crestron.com/liveupdate/MasterInstallerSFTP.xml",
                "snapshot_id": "crestron/programming-assets",
                "acquisition": {"mode": "https"},
                "products": {"9": ASSET_POLICY},
            }
        ],
    }
    plan = UpdateCoordinator(crestron_factory=_Crestron).discover(config)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan.to_dict()), encoding="utf-8")
    loaded = load_update_plan(path)
    assert loaded == plan
    assert loaded.sha256 == plan.sha256
    coordinator = UpdateCoordinator(crestron_factory=_Crestron)
    coordinator.assert_plan_policy(loaded, config)

    hostile = plan.to_dict()
    hostile["candidates"][0]["source_uri"] = (
        "https://attacker.invalid/crestron_database_228.55.001.00.exe"
    )
    path.write_text(json.dumps(hostile), encoding="utf-8")
    with pytest.raises(UpdateConfigError, match="source host"):
        coordinator.assert_plan_policy(load_update_plan(path), config)

    value = plan.to_dict()
    value["automatic_promotion"] = True
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(UpdateConfigError, match="automatic promotion"):
        load_update_plan(path)


def test_apply_rejects_discovery_size_drift_and_cleans_staging(tmp_path: Path) -> None:
    class WrongSizeHttp:
        def __init__(self, policy) -> None:
            assert policy.allowed_hosts == ("www.crestron.com",)

        def download(self, url: str, destination: Path) -> None:
            destination.write_bytes(b"wrong")

    config = {
        "schema_version": "simplwin.asset-sources/v1",
        "sources": [
            {
                "source_id": "crestron/master",
                "type": "crestron-master-manifest",
                "manifest_url": "https://www.crestron.com/liveupdate/MasterInstallerSFTP.xml",
                "snapshot_id": "crestron/programming-assets",
                "acquisition": {"mode": "https"},
                "products": {"9": ASSET_POLICY},
            }
        ],
    }
    coordinator = UpdateCoordinator(
        crestron_factory=_Crestron,
        http_factory=WrongSizeHttp,
    )
    store = AssetStore(tmp_path / "store", create=True)
    staging = tmp_path / "staging"
    with pytest.raises(SourceError, match="outside discovery-metadata tolerance"):
        coordinator.apply(coordinator.discover(config), store, staging)
    assert list(staging.iterdir()) == []
    assert store.list_assets() == ()
