"""Fetch and prove exactly one locked project's distributable dependency closure."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simplwin_assets import AssetStore

if TYPE_CHECKING:
    from simplwin_assets.mirror import MirrorSyncResult

from .contracts import ProjectLock, ProjectManifest
from .locked import load_locked_project, validate_project_lock_identity


class ProjectBootstrapError(RuntimeError):
    """A project cannot be made local-offline from the supplied immutable lock."""


@dataclass(frozen=True)
class ProjectBootstrapResult:
    project_id: str
    project_sha256: str
    lock_sha256: str
    target_profile: str
    assets: int
    snapshots: int
    source_files: int
    mirror: MirrorSyncResult
    store_assets: int
    store_snapshots: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "simplwin.project-bootstrap/v1",
            "success": True,
            "offline_ready": True,
            "project_id": self.project_id,
            "project_sha256": self.project_sha256,
            "lock_sha256": self.lock_sha256,
            "target_profile": self.target_profile,
            "closure": {
                "assets": self.assets,
                "snapshots": self.snapshots,
                "source_files": self.source_files,
            },
            "mirror": self.mirror.to_dict(),
            "local_store": {
                "assets": self.store_assets,
                "snapshots": self.store_snapshots,
                "full_integrity_verified": True,
            },
            "automatic_remote_fallback": False,
        }


def bootstrap_locked_project(
    manifest_path: str | Path,
    lock_path: str | Path,
    store_root: str | Path,
    *,
    mirror_url: str,
    token_env: str,
    project_root: str | Path | None = None,
    timeout_seconds: float = 120.0,
    allow_http_loopback: bool = False,
) -> ProjectBootstrapResult:
    manifest_document = Path(manifest_path).expanduser().absolute()
    lock_document = Path(lock_path).expanduser().absolute()
    manifest = ProjectManifest.load(manifest_document)
    lock = ProjectLock.load(lock_document)
    root = (
        Path(project_root).expanduser().absolute()
        if project_root is not None
        else manifest_document.parent
    )
    try:
        validate_project_lock_identity(manifest, lock, root)
    except ValueError as exc:
        raise ProjectBootstrapError(str(exc)) from exc

    from simplwin_assets.mirror import MirrorClient

    client = MirrorClient.from_token_env(
        mirror_url,
        token_env,
        timeout_seconds=timeout_seconds,
        allow_http_loopback=allow_http_loopback,
    )
    store = _open_or_create_store(store_root)
    snapshot_digests = {
        (item.snapshot_id, item.version): item.sha256 for item in lock.snapshots
    }
    if len(snapshot_digests) != len(lock.snapshots):
        raise ProjectBootstrapError("lock contains duplicate snapshot identities")
    mirror = client.sync_selection(
        store,
        assets=lock.assets,
        snapshots=snapshot_digests,
    )
    try:
        load_locked_project(
            manifest_document,
            lock_document,
            store,
            root,
            offline=True,
            require_full_mirror=True,
        )
    except ValueError as exc:
        raise ProjectBootstrapError(str(exc)) from exc
    integrity = store.verify(full=True)
    if integrity.get("success") is not True:
        raise ProjectBootstrapError("local asset store failed full integrity verification")
    return ProjectBootstrapResult(
        project_id=lock.project_id,
        project_sha256=lock.project_sha256,
        lock_sha256=lock.sha256,
        target_profile=lock.target_profile,
        assets=len(lock.assets),
        snapshots=len(lock.snapshots),
        source_files=len(lock.source_digests),
        mirror=mirror,
        store_assets=len(store.list_assets()),
        store_snapshots=len(store.list_snapshots()),
    )


def _open_or_create_store(root: str | Path) -> AssetStore:
    path = Path(root).expanduser().absolute()
    if path.exists():
        if path.is_symlink() or not path.is_dir():
            raise ProjectBootstrapError("asset store path must be a regular directory")
        if not (path / "registry.sqlite3").is_file():
            try:
                populated = any(path.iterdir())
            except OSError as exc:
                raise ProjectBootstrapError("asset store directory is unreadable") from exc
            if populated:
                raise ProjectBootstrapError(
                    "refusing to initialize a non-empty non-registry directory"
                )
            return AssetStore(path, create=True)
        return AssetStore(path)
    return AssetStore(path, create=True)
