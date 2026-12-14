"""Locked graphics definitions are staged as flat decoded .sgd_ siblings regardless of source directories."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Mapping

from simplwin_assets import AssetDescriptor
from simplwin_toolchain.graphics_inputs import (
    MAX_GRAPHICS_BYTES,
    GraphicsAsset,
    GraphicsInputError,
    ResolvedGraphicsInputs,
    discover_graphics_requirements,
    graphics_filename,
)

from .contracts import ProjectLock


def resolve_graphics_inputs(
    source: bytes,
    *,
    entrypoint: str,
    lock: ProjectLock,
    descriptors: Mapping[tuple[str, str], AssetDescriptor],
    blobs: Mapping[tuple[str, str], Path],
) -> ResolvedGraphicsInputs:
    if sha256(source).hexdigest() != lock.source_digests.get(entrypoint):
        raise GraphicsInputError("graphics source differs from the locked project", code="VL-GRAPHICS-INPUT-DRIFT")
    requirements = discover_graphics_requirements(source)
    required = {r.filename.casefold(): r.filename for r in requirements}
    candidates: dict[str, list[AssetDescriptor]] = {}
    refs = {(r.asset_id, r.version): r for r in lock.assets}
    for key, descriptor in descriptors.items():
        if descriptor.kind != "graphics-definition":
            continue
        if key != descriptor.key or key not in refs or descriptor.sha256 != refs[key].sha256:
            raise GraphicsInputError("graphics asset identity is outside the project lock")
        name = graphics_filename(descriptor.logical_path)
        if name.casefold() in required:
            candidates.setdefault(name.casefold(), []).append(descriptor)
    overrides: dict[str, AssetDescriptor] = {}
    for alias, reference in lock.overrides.items():
        descriptor = descriptors.get((reference.asset_id, reference.version))
        if not alias.casefold().endswith((".sgd", ".sgd_")) and (
            descriptor is None or descriptor.kind != "graphics-definition"
        ):
            continue
        if descriptor is None or descriptor.kind != "graphics-definition" or descriptor.sha256 != reference.sha256:
            raise GraphicsInputError("graphics override does not select a locked definition")
        name = graphics_filename(alias).casefold()
        if name in overrides:
            raise GraphicsInputError("graphics override aliases are ambiguous")
        overrides[name] = descriptor
    assets: list[GraphicsAsset] = []
    for name in sorted(required):
        matches = [overrides[name]] if name in overrides else candidates.get(name, [])
        if len(matches) != 1:
            raise GraphicsInputError(
                "referenced graphics definition is missing or ambiguous in the project lock",
                code="VL-GRAPHICS-INPUT-UNRESOLVED",
            )
        descriptor = matches[0]
        if descriptor.distribution == "metadata-only" or not 0 < descriptor.size <= MAX_GRAPHICS_BYTES:
            raise GraphicsInputError("graphics definition lacks bounded buildable bytes")
        path = blobs.get(descriptor.key)
        try:
            # The blob and the store's three folders above it; an alias above the store root is the owner's choice.
            if path is None or any(p.is_symlink() for p in (path, *path.parents[:3])) or not path.is_file():
                raise OSError("graphics asset is not a regular non-symlink central blob")
            with path.open("rb") as stream:
                payload = stream.read(descriptor.size + 1)
        except OSError as exc:
            raise GraphicsInputError("locked graphics blob is unavailable", code="VL-GRAPHICS-INPUT-DRIFT") from exc
        assets.append(GraphicsAsset(
            required[name], descriptor.asset_id, descriptor.version,
            descriptor.sha256, descriptor.size, payload,
        ))
    resolved = ResolvedGraphicsInputs(sha256(source).hexdigest(), lock.sha256, requirements, tuple(assets))
    resolved.validate(source)
    if requirements:
        from simplwin_toolchain.graphics_bindings import require_graphics_bindings

        require_graphics_bindings(source, resolved)
    return resolved
