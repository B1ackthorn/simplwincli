from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path, PurePosixPath

from simplwin_assets import AssetRef, AssetStore, AssetStoreError, canonical_json

from .carriage import CarriageClosure, prove_no_external_carriage
from .contracts import (
    ProjectContractError,
    ProjectLock,
    ProjectManifest,
    ResolvedSnapshot,
    project_digest,
)


@dataclass(frozen=True)
class ResolvedProject:
    lock: ProjectLock
    carriage: CarriageClosure | None = None

    def report(self) -> dict[str, object]:
        return {
            "project_sha256": self.lock.project_sha256,
            "lock_sha256": self.lock.sha256,
            "assets": len(self.lock.assets),
            "zero_asset_closure": (
                None if self.carriage is None else self.carriage.to_dict()
            ),
        }


class ProjectResolver:
    def __init__(self, store: AssetStore) -> None:
        self.store = store

    def resolve(
        self,
        manifest: ProjectManifest,
        *,
        project_root: str | Path | None = None,
    ) -> ProjectLock:
        return self.resolve_project(manifest, project_root=project_root).lock

    def resolve_project(
        self,
        manifest: ProjectManifest,
        *,
        project_root: str | Path | None = None,
    ) -> ResolvedProject:
        resolved_snapshots: list[ResolvedSnapshot] = []
        asset_by_key: dict[tuple[str, str], AssetRef] = {}
        for selector in manifest.snapshots:
            snapshot = (
                self.store.get_snapshot(selector.snapshot_id, selector.version)
                if selector.version is not None
                else self.store.resolve_channel(selector.snapshot_id, str(selector.channel))
            )
            snapshot_bytes = canonical_json(snapshot.to_dict())
            resolved_snapshots.append(
                ResolvedSnapshot(
                    selector.role,
                    snapshot.snapshot_id,
                    snapshot.version,
                    sha256(snapshot_bytes).hexdigest(),
                )
            )
            for reference in snapshot.assets:
                key = (reference.asset_id, reference.version)
                existing = asset_by_key.get(key)
                if existing is not None and existing.sha256 != reference.sha256:
                    raise ProjectContractError(
                        f"asset identity has conflicting snapshot digests: {reference.asset_id}@{reference.version}"
                    )
                descriptor = self.store.get_asset(reference.asset_id, reference.version)
                if descriptor.sha256 != reference.sha256:
                    raise ProjectContractError(
                        f"registry descriptor drift: {reference.asset_id}@{reference.version}"
                    )
                asset_by_key[key] = reference

        for identity, override in manifest.overrides.items():
            descriptor = self.store.get_asset(override.asset_id, override.version)
            if descriptor.sha256 != override.sha256:
                raise ProjectContractError(f"override digest drift: {identity}")
            asset_by_key[(override.asset_id, override.version)] = override

        # An empty snapshot list alone cannot prove the program needs no assets.
        carriage = (
            prove_no_external_carriage(manifest, project_root)
            if not asset_by_key
            else None
        )
        source_digests = (
            lock_project_sources(manifest, Path(project_root))
            if project_root is not None
            else {}
        )
        lock = ProjectLock(
            project_id=manifest.project_id,
            project_sha256=project_digest(manifest),
            target_profile=manifest.target_profile,
            snapshots=tuple(resolved_snapshots),
            assets=tuple(asset_by_key[key] for key in sorted(asset_by_key)),
            overrides=dict(manifest.overrides),
            source_digests=source_digests,
        )
        return ResolvedProject(lock, carriage)

    def doctor(
        self,
        manifest: ProjectManifest,
        *,
        project_root: str | Path | None = None,
        offline: bool = False,
    ) -> dict[str, object]:
        errors: list[str] = []
        warnings: list[str] = []
        descriptors = {}
        blobs = {}
        try:
            resolved = self.resolve_project(manifest, project_root=project_root)
            lock = resolved.lock
        except (AssetStoreError, ProjectContractError) as exc:
            return {
                "schema_version": "simplwin.project-doctor/v1",
                "success": False,
                "offline": offline,
                "errors": [str(exc)],
                "warnings": [],
            }
        for reference in lock.assets:
            descriptor = self.store.get_asset(reference.asset_id, reference.version)
            blob = self.store.blob_path(reference.sha256)
            descriptors[descriptor.key] = descriptor
            blobs[descriptor.key] = blob
            if not blob.is_file() or blob.is_symlink():
                errors.append(f"asset bytes unavailable: {descriptor.asset_id}@{descriptor.version}")
            if descriptor.distribution == "server-only" and offline:
                errors.append(f"server-only asset cannot satisfy offline build: {descriptor.asset_id}")
            if descriptor.distribution == "metadata-only":
                warnings.append(f"metadata-only asset cannot be executed: {descriptor.asset_id}")
        graphics_report = {"entrypoints_checked": 0, "definitions_checked": 0, "controls_checked": 0}
        if project_root is not None:
            from smw_parser.bounded_io import MAX_SOURCE_BYTES
            from simpl_compiler.confined_input import read_confined_regular_file
            from simplwin_toolchain.graphics_bindings import require_graphics_bindings
            from simplwin_toolchain.graphics_inputs import contains_graphics_declaration
            from .graphics import resolve_graphics_inputs

            for entrypoint in manifest.entrypoints:
                try:
                    item = read_confined_regular_file(project_root, entrypoint, maximum=MAX_SOURCE_BYTES)
                    if item is None:
                        raise ValueError("source is unavailable for confined inspection")
                    source = item.payload
                    if sha256(source).hexdigest() != lock.source_digests[entrypoint]:
                        raise ValueError("source changed during project inspection")
                    if not contains_graphics_declaration(source):
                        continue
                    graphics = resolve_graphics_inputs(
                        source, entrypoint=entrypoint, lock=lock, descriptors=descriptors, blobs=blobs,
                    )
                    bindings = require_graphics_bindings(source, graphics)
                    graphics_report["entrypoints_checked"] += 1
                    graphics_report["definitions_checked"] += len(graphics.assets)
                    graphics_report["controls_checked"] += bindings["controls_checked"]
                except (OSError, ValueError) as exc:
                    errors.append(f"{entrypoint}: {exc}")
        return {
            "schema_version": "simplwin.project-doctor/v1",
            "success": not errors,
            "offline": offline,
            "project_sha256": lock.project_sha256,
            "lock_sha256": lock.sha256,
            "target_profile": lock.target_profile,
            "assets": len(lock.assets),
            "graphics": {**graphics_report, "compiled_structure_verified": False, "visual_behavior_verified": False},
            "zero_asset_closure": (
                None if resolved.carriage is None else resolved.carriage.to_dict()
            ),
            "errors": errors,
            "warnings": warnings,
        }


def lock_project_sources(manifest: ProjectManifest, root: str | Path) -> dict[str, str]:
    project_root = Path(root).expanduser().absolute()
    if project_root.is_symlink() or not project_root.is_dir():
        raise ProjectContractError("project_root must be a regular existing directory")
    resolved_root = project_root.resolve(strict=True)
    result: dict[str, str] = {}
    for entrypoint in manifest.entrypoints:
        relative = PurePosixPath(entrypoint)
        candidate = project_root
        for part in relative.parts:
            candidate /= part
            if candidate.is_symlink():
                raise ProjectContractError(
                    f"entrypoint contains a symlink component: {entrypoint}"
                )
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise ProjectContractError(f"entrypoint is unavailable: {entrypoint}") from exc
        if resolved_root not in resolved.parents or not resolved.is_file():
            raise ProjectContractError(
                f"entrypoint must be a regular file inside project_root: {entrypoint}"
            )
        try:
            before = resolved.stat()
        except OSError as exc:
            raise ProjectContractError(f"entrypoint cannot be stated: {entrypoint}") from exc
        digest = sha256()
        size = 0
        try:
            with resolved.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    size += len(chunk)
                    if size > 256 * 1024 * 1024:
                        raise ProjectContractError(
                            f"entrypoint exceeds 256 MiB: {entrypoint}"
                        )
                    digest.update(chunk)
        except OSError as exc:
            raise ProjectContractError(f"entrypoint cannot be read: {entrypoint}") from exc
        try:
            after = resolved.stat()
        except OSError as exc:
            raise ProjectContractError(f"entrypoint cannot be restated: {entrypoint}") from exc
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ProjectContractError(f"entrypoint changed while locking: {entrypoint}")
        result[entrypoint] = digest.hexdigest()
    return result
