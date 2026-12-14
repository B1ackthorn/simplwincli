"""Acquire only the NuGet archives named and hash-pinned by a standalone extension project."""

from __future__ import annotations

from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory

from simplwin_assets import AssetDescriptor, AssetNotFoundError, AssetStore, NuGetV3Source
from simplwin_project.adopt import SNAPSHOT_CREATED_UTC
from simplwin_project.contracts import ProjectManifest
from simplwin_project.runtime_sources import SDK_LIBRARY_PACKAGE

from .layout import EXTENSION_TARGET


PLATFORM_PACKAGES = frozenset(name.casefold() for name in (
    SDK_LIBRARY_PACKAGE, "Crestron.DeviceDrivers.ProgramInterface", "Microsoft.NETFramework.ReferenceAssemblies",
    "Microsoft.NETFramework.ReferenceAssemblies.net472",
))


def extension_packages(manifest: ProjectManifest) -> list[dict[str, str]]:
    if (manifest.project_type != "home-driver" or manifest.target_profile != EXTENSION_TARGET
            or manifest.snapshots or not 1 <= len(manifest.overrides) <= 32):
        raise ValueError("expected a standalone Home extension manifest with pinned NuGet overrides")
    packages = []
    for name, ref in sorted(manifest.overrides.items()):
        if name.casefold() not in PLATFORM_PACKAGES:
            raise ValueError("standalone extension cannot package additional runtime dependencies")
        if ref.asset_id != f"nuget/{name.lower()}":
            raise ValueError("Home package override must name its NuGet package")
        packages.append({"package_id": name, "package_version": ref.version, **ref.to_dict()})
    if len({p["asset_id"] for p in packages}) != len(packages):
        raise ValueError("Home package overrides repeat a NuGet package")
    return packages


def fetch_extension_packages(manifest_path: Path, asset_store: Path) -> list[str]:
    packages = extension_packages(ProjectManifest.load(manifest_path))
    store = AssetStore(asset_store, create=True)
    with TemporaryDirectory(dir=store.tmp_root) as scratch:
        for package in packages:
            name, version, digest = package["package_id"], package["version"], package["sha256"]
            asset_id = package["asset_id"]
            try:
                existing = store.get_asset(asset_id, version)
            except AssetNotFoundError:
                existing = None
            if existing is not None:
                if existing.sha256 != digest or existing.kind != "nuget-package":
                    raise ValueError(f"stored NuGet identity disagrees with the pin for {name}")
                with store.blob_path(digest).open("rb") as blob:
                    if file_digest(blob, "sha256").hexdigest() != digest:
                        raise ValueError(f"stored NuGet archive disagrees with the pin for {name}")
                continue
            path = Path(scratch) / f"{name}.{version}.nupkg"
            source = NuGetV3Source()
            upstream = source.package(name, version)
            size = source.download(name, version, path)
            descriptor = AssetDescriptor(
                asset_id=asset_id, version=version, sha256=digest, size=size,
                kind="nuget-package", logical_path=path.name, source_uri=upstream.package_url,
                license_class="organization-licensed", distribution="server-only",
                created_utc=SNAPSHOT_CREATED_UTC,
            )
            store.import_verified_file(path, descriptor)
    return [p["package_id"] for p in packages]
