from __future__ import annotations

from hashlib import sha256
from pathlib import Path, PurePosixPath
import tempfile
from typing import Any, Mapping, Sequence

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_assets.models import AssetDescriptor
from simplwin_assets.store import AssetNotFoundError
from simplwin_catalog.library import LibraryError, read_library_definition, resolve_library_entries

CREATED_UTC = "2000-01-01T00:00:00Z"
COPY_SUFFIXES = frozenset({".umc", ".cmc", ".usp", ".ush", ".usl", ".clz", ".ir"})


def prepare_library_selection(
    source_store: str | Path, selections: Sequence[Mapping[str, str]],
    libraries: Sequence[Mapping[str, str]] | None = None,
) -> tuple[AssetStore, dict[str, Any]]:
    store = AssetStore(source_store, read_only=True)
    resolution = resolve_library_entries(store, selections, libraries=libraries)
    if resolution["status"] != "resolved":
        first = resolution["findings"][0]
        raise LibraryError(f"library closure is unresolved: {first['code']}: {first.get('name', first.get('message', ''))}")
    return store, resolution


def carry_library_selection(
    source: AssetStore, target: AssetStore, resolution: Mapping[str, Any], *,
    project_id: str, user: AssetSnapshot | None, official: AssetSnapshot | None,
    local_files: Sequence[Path],
) -> tuple[AssetSnapshot | None, AssetSnapshot | None, list[tuple[Path, str, str]]]:
    snapshots = {"user": user, "official": official}
    roles: dict[str, dict[tuple[str, str], AssetRef]] = {
        role: {(r.asset_id, r.version): r for r in snapshot.assets} if snapshot else {}
        for role, snapshot in snapshots.items()
    }
    paths: dict[str, str] = {p.name.casefold(): sha256(p.read_bytes()).hexdigest() for p in local_files}
    existing: dict[tuple[str, str], AssetDescriptor] = {}
    for role, refs in roles.items():
        for reference in refs.values():
            descriptor = target.get_asset(reference.asset_id, reference.version)
            existing[(role, PurePosixPath(descriptor.logical_path).name.casefold())] = descriptor
    copies = []
    for value in resolution["assets"]:
        descriptor = AssetDescriptor.from_dict(value)
        role = descriptor.compatibility["origin"]
        if role not in roles:
            raise LibraryError("library asset origin cannot be placed in a project lock")
        name = PurePosixPath(descriptor.logical_path).name
        suffix = PurePosixPath(name).suffix.casefold()
        if suffix in COPY_SUFFIXES:
            previous = paths.get(name.casefold())
            if previous is not None and previous != descriptor.sha256:
                raise LibraryError(f"library selection conflicts with another project input: {name}")
            if previous is None:
                copies.append((target.blob_path(descriptor.sha256), name, descriptor.sha256))
                paths[name.casefold()] = descriptor.sha256
        previous = existing.get((role, name.casefold()))
        if previous is not None:
            if previous.sha256 != descriptor.sha256:
                raise LibraryError(f"library selection conflicts with a locked input: {name}")
            continue
        try:
            imported = target.get_asset(descriptor.asset_id, descriptor.version)
        except AssetNotFoundError:
            target.import_verified_file(source.blob_path(descriptor.sha256), descriptor)
        else:
            if imported.to_dict() != descriptor.to_dict():
                raise LibraryError("target store has a different descriptor for the selected input")
        reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
        roles[role][descriptor.key] = reference
        existing[(role, name.casefold())] = descriptor
    proof = canonical_json({
        **{key: resolution[key] for key in ["schema_version", "sha256", "selections", "libraries", "entries"]},
        "definitions": [read_library_definition(source, selection) for selection in resolution["selections"]],
        "required_assets": [{"asset_id": asset["asset_id"], "version": asset["version"],
                             "sha256": asset["content"]["sha256"]} for asset in resolution["assets"]],
    })
    digest = sha256(proof).hexdigest()
    descriptor = AssetDescriptor(
        asset_id=f"{project_id}/library-selection", version="sha256-" + digest[:32],
        kind="component-library-selection", logical_path="catalog/library-selection.json",
        sha256=digest, size=len(proof), source_uri="simplwin:library-selection",
        license_class="organization-licensed", distribution="server-only", created_utc=CREATED_UTC,
    )
    with tempfile.TemporaryDirectory(prefix="simplwin-library-selection-") as temp:
        path = Path(temp) / "selection.json"
        path.write_bytes(proof)
        target.import_verified_file(path, descriptor)
    receipt_role = "official" if roles["official"] else "user"
    roles[receipt_role][descriptor.key] = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    for role, refs in roles.items():
        if not refs:
            continue
        values = tuple(refs[key] for key in sorted(refs))
        if snapshots[role] is not None and values == tuple(sorted(snapshots[role].assets, key=lambda r: (r.asset_id, r.version))):
            continue
        version = "sha256-" + sha256(canonical_json({"assets": [r.to_dict() for r in values]})).hexdigest()[:32]
        snapshot = AssetSnapshot(f"{project_id}/library-{role}", version, values, created_utc=CREATED_UTC)
        target.create_snapshot(snapshot)
        snapshots[role] = snapshot
    return snapshots["user"], snapshots["official"], copies
