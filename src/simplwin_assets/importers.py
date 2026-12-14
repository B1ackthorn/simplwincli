from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Iterable

from simplwin_catalog.catalog import CatalogError, scan_module_source

from .models import AssetRef, AssetSnapshot
from .module_paths import MODULE_DIRECTORY_POLICY, module_directory_error
from .store import AssetStore


DEFAULT_MODULE_SUFFIXES = frozenset({".umc", ".usp", ".clz", ".cmc"})


class TreeImportError(RuntimeError):
    pass


def import_module_tree(
    store: AssetStore,
    root: str | Path,
    *,
    snapshot_id: str,
    version: str,
    asset_prefix: str,
    source_uri: str,
    distribution: str = "full-mirror",
    suffixes: Iterable[str] = DEFAULT_MODULE_SUFFIXES,
    max_files: int = 100_000,
    max_file_bytes: int = 64 * 1024 * 1024,
) -> AssetSnapshot:
    """Use the repository commit as the version so a path at that commit has a single content identity."""

    source_root = Path(root).expanduser().absolute()
    if source_root.is_symlink() or not source_root.is_dir():
        raise TreeImportError("module root must be a regular non-symlink directory")
    allowed = {suffix.casefold() for suffix in suffixes}
    files: list[Path] = []
    excluded = 0
    for path in source_root.rglob("*"):
        if path.is_symlink():
            raise TreeImportError(f"module tree contains a symlink: {path.relative_to(source_root)}")
        if path.is_file() and path.suffix.casefold() in allowed:
            if module_directory_error(path.as_posix()):
                excluded += 1
                continue
            files.append(path)
            if len(files) > max_files:
                raise TreeImportError("module tree exceeds file-count limit")
    if not files:
        raise TreeImportError("module tree contains no supported module sources")

    references: list[AssetRef] = []
    folded_paths: set[str] = set()
    for path in sorted(files, key=lambda item: item.relative_to(source_root).as_posix().casefold()):
        relative = path.relative_to(source_root).as_posix()
        folded = relative.casefold()
        if folded in folded_paths:
            raise TreeImportError(f"module tree contains a case-colliding path: {relative}")
        folded_paths.add(folded)
        if path.stat().st_size > max_file_bytes:
            raise TreeImportError(f"module source exceeds size limit: {relative}")
        stable_path_id = sha256(folded.encode("utf-8")).hexdigest()[:24]
        suffix = path.suffix.casefold()
        kind = {
            ".umc": "user-module",
            ".cmc": "stock-module",
            ".usp": "simplplus-module",
            ".clz": "simplsharp-module",
        }[suffix]
        metadata = {"source_relative_path": relative, "authoritative_source": "true"}
        try:
            interface = scan_module_source(path)
        except CatalogError:
            if suffix in {".umc", ".cmc", ".usp"}:
                raise
        else:
            metadata.update(
                {
                    "module_name": interface.name,
                    "module_format": interface.format,
                    "public_interface_sha256": interface.interface_sha256,
                    "module_identity_sha256": interface.module_identity_sha256,
                }
            )
        descriptor = store.import_file(
            path,
            asset_id=f"{asset_prefix}/{stable_path_id}",
            version=version,
            kind=kind,
            logical_path=f"modules/{relative}",
            source_uri=source_uri,
            license_class="organization-licensed",
            distribution=distribution,
            media_type={
                ".umc": "application/x-crestron-umc",
                ".cmc": "application/x-crestron-cmc",
                ".usp": "text/x-crestron-simplplus",
                ".clz": "application/x-crestron-clz",
            }[suffix],
            metadata=metadata,
            max_bytes=max_file_bytes,
        )
        references.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    snapshot = AssetSnapshot(
        snapshot_id,
        version,
        tuple(references),
        state="candidate",
        validation={
            "source_tree": "pending", "source_directory_policy": MODULE_DIRECTORY_POLICY,
            "excluded_misplaced_sources": str(excluded),
        },
    )
    store.create_snapshot(snapshot)
    return snapshot
