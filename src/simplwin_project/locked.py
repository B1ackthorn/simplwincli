"""One fail-closed validator for every product build consuming a project lock."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from hashlib import sha256
import hmac
import os
from pathlib import Path, PurePosixPath
from typing import Iterable, Mapping

from simplwin_assets import (
    AssetDescriptor,
    AssetRef,
    AssetSnapshot,
    AssetStore,
    canonical_json,
)

from .contracts import ProjectLock, ProjectManifest, project_digest
from .resolver import lock_project_sources


_VERIFY_WORKERS = min(8, os.cpu_count() or 1)


class LockedProjectError(ValueError):
    """The manifest, lock, local sources, or immutable registry closure drifted."""


@dataclass(frozen=True)
class LockedProjectContext:
    manifest: ProjectManifest
    lock: ProjectLock
    project_root: Path
    sources: Mapping[str, Path]
    snapshots: Mapping[str, AssetSnapshot]
    descriptors: Mapping[tuple[str, str], AssetDescriptor]
    blobs: Mapping[tuple[str, str], Path]
    # The verified bytes by SHA-256, when the caller asked to keep them; a reader never needs the blob again.
    payloads: Mapping[str, bytes] = field(default_factory=dict)


def validate_project_lock_identity(
    manifest: ProjectManifest,
    lock: ProjectLock,
    project_root: str | Path,
) -> Mapping[str, str]:
    if (
        manifest.project_id != lock.project_id
        or manifest.target_profile != lock.target_profile
        or not hmac.compare_digest(project_digest(manifest), lock.project_sha256)
        or manifest.overrides != lock.overrides
    ):
        raise LockedProjectError("project manifest and lock identity disagree")
    selectors = {item.role: item for item in manifest.snapshots}
    resolved = {item.role: item for item in lock.snapshots}
    if len(selectors) != len(manifest.snapshots) or len(resolved) != len(lock.snapshots):
        raise LockedProjectError("project/lock snapshot roles must be unique")
    if set(selectors) != set(resolved):
        raise LockedProjectError("project and lock snapshot roles disagree")
    for role, selector in selectors.items():
        locked = resolved[role]
        if selector.snapshot_id != locked.snapshot_id or (
            selector.version is not None and selector.version != locked.version
        ):
            raise LockedProjectError(f"snapshot selection drift for role {role}")
    current_sources = lock_project_sources(manifest, project_root)
    if current_sources != dict(lock.source_digests):
        raise LockedProjectError("project entrypoint bytes disagree with lock")
    return current_sources


def load_locked_project(
    manifest_path: str | Path,
    lock_path: str | Path,
    store: AssetStore,
    project_root: str | Path,
    *,
    allowed_project_types: Iterable[str] | None = None,
    source_suffixes: Iterable[str] | None = None,
    offline: bool = False,
    require_full_mirror: bool = False,
    keep_payloads: bool = False,
) -> LockedProjectContext:
    manifest = ProjectManifest.load(manifest_path)
    lock = ProjectLock.load(lock_path)
    root = Path(project_root).expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise LockedProjectError("project_root must be a regular existing directory")
    allowed = set(allowed_project_types or ())
    if allowed and manifest.project_type not in allowed:
        raise LockedProjectError(
            f"project_type {manifest.project_type!r} is unsupported by this build"
        )
    suffixes = {item.casefold() for item in (source_suffixes or ())}
    if suffixes and any(
        PurePosixPath(entrypoint).suffix.casefold() not in suffixes
        for entrypoint in manifest.entrypoints
    ):
        raise LockedProjectError(
            "project entrypoint suffix is unsupported by this build"
        )
    validate_project_lock_identity(manifest, lock, root)

    snapshots: dict[str, AssetSnapshot] = {}
    expected: dict[tuple[str, str], AssetRef] = {}
    for resolved in lock.snapshots:
        snapshot = store.get_snapshot(resolved.snapshot_id, resolved.version)
        digest = sha256(canonical_json(snapshot.to_dict())).hexdigest()
        if not hmac.compare_digest(digest, resolved.sha256):
            raise LockedProjectError(
                f"snapshot content drift: {resolved.snapshot_id}@{resolved.version}"
            )
        if snapshot.state != "validated" and store.validation_report(
            snapshot.snapshot_id, snapshot.version
        ) is None:
            raise LockedProjectError(
                f"snapshot is not validated: {resolved.snapshot_id}@{resolved.version}"
            )
        snapshots[resolved.role] = snapshot
        for reference in snapshot.assets:
            key = (reference.asset_id, reference.version)
            prior = expected.get(key)
            if prior is not None and prior != reference:
                raise LockedProjectError(
                    f"snapshot asset digest conflict: {reference.asset_id}@{reference.version}"
                )
            expected[key] = reference
    for reference in manifest.overrides.values():
        expected[(reference.asset_id, reference.version)] = reference
    actual = {
        (reference.asset_id, reference.version): reference for reference in lock.assets
    }
    if len(actual) != len(lock.assets) or actual != expected:
        raise LockedProjectError("lock asset closure disagrees with snapshots/overrides")

    checked: list[tuple[tuple[str, str], AssetRef, AssetDescriptor, Path]] = []
    refusal: Exception | None = None
    for key, reference in actual.items():
        try:
            descriptor, blob = _checked_asset(store, reference, offline=offline, require_full_mirror=require_full_mirror)
        except Exception as exc:  # noqa: BLE001 - re-raised unchanged below
            # Raised only after every earlier asset's bytes, so a refusal names the same asset as a serial check.
            refusal = exc
            break
        checked.append((key, reference, descriptor, blob))

    descriptors: dict[tuple[str, str], AssetDescriptor] = {}
    blobs: dict[tuple[str, str], Path] = {}
    payloads: dict[str, bytes] = {}
    reads: dict[tuple[str, int], Future[tuple[str, int, bytes | None]]] = {}
    pool = ThreadPoolExecutor(max_workers=_VERIFY_WORKERS)
    try:
        # Largest first: hashing releases the GIL, so the biggest blob bounds the whole verification.
        for _, reference, descriptor, blob in sorted(checked, key=lambda item: -item[2].size):
            if (reference.sha256, descriptor.size) not in reads:
                reads[reference.sha256, descriptor.size] = pool.submit(_verify_blob, blob, descriptor.size, keep_payloads)
        for key, reference, descriptor, blob in checked:
            digest, size, kept = reads[reference.sha256, descriptor.size].result()
            if digest != reference.sha256 or size != descriptor.size:
                raise LockedProjectError(f"asset bytes failed digest: {reference.asset_id}")
            if kept is not None:
                payloads[digest] = kept
            descriptors[key] = descriptor
            blobs[key] = blob
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    if refusal is not None:
        raise refusal

    sources: dict[str, Path] = {}
    resolved_root = root.resolve(strict=True)
    for entrypoint in manifest.entrypoints:
        source = root.joinpath(*PurePosixPath(entrypoint).parts).resolve(strict=True)
        if resolved_root not in source.parents or not source.is_file():
            raise LockedProjectError(
                f"entrypoint must remain inside project_root: {entrypoint}"
            )
        sources[entrypoint] = source
    return LockedProjectContext(
        manifest,
        lock,
        resolved_root,
        sources,
        snapshots,
        descriptors,
        blobs,
        payloads,
    )


def _checked_asset(
    store: AssetStore, reference: AssetRef, *, offline: bool, require_full_mirror: bool
) -> tuple[AssetDescriptor, Path]:
    descriptor = store.get_asset(reference.asset_id, reference.version)
    if descriptor.sha256 != reference.sha256:
        raise LockedProjectError(
            f"asset descriptor drift: {reference.asset_id}@{reference.version}"
        )
    if require_full_mirror and descriptor.distribution != "full-mirror":
        raise LockedProjectError(
            f"asset cannot satisfy agent local-offline mode: {reference.asset_id}"
        )
    if descriptor.distribution == "metadata-only":
        raise LockedProjectError(
            f"metadata-only asset cannot satisfy a build: {reference.asset_id}"
        )
    if offline and descriptor.distribution == "server-only":
        raise LockedProjectError(
            f"server-only asset cannot satisfy offline build: {reference.asset_id}"
        )
    blob = store.blob_path(reference.sha256)
    if blob.is_symlink() or not blob.is_file():
        raise LockedProjectError(f"asset bytes unavailable: {reference.asset_id}")
    return descriptor, blob


def _verify_blob(path: Path, size: int, keep: bool) -> tuple[str, int, bytes | None]:
    if not keep:
        return (*_hash_file(path, maximum=size), None)
    data = _read_file(path, maximum=size)
    return sha256(data).hexdigest(), len(data), data


def _hash_file(path: Path, *, maximum: int) -> tuple[str, int]:
    digest = sha256()
    total = 0
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                total += len(chunk)
                if total > maximum:
                    raise LockedProjectError("asset exceeds its immutable size contract")
                digest.update(chunk)
    except OSError as exc:
        raise LockedProjectError(f"cannot read locked asset: {path.name}") from exc
    return digest.hexdigest(), total


def _read_file(path: Path, *, maximum: int) -> bytes:
    try:
        with path.open("rb") as stream:
            data = stream.read(maximum + 1)
    except OSError as exc:
        raise LockedProjectError(f"cannot read locked asset: {path.name}") from exc
    if len(data) > maximum:
        raise LockedProjectError("asset exceeds its immutable size contract")
    return data
