"""Key artifact reuse on byte-affecting inputs independently of host paths and lock creation time."""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence
import zlib

from smw_parser.module_inline import module_identity_digest
from smw_parser.semantic_ir import (
    BOUNDARY_POLICY,
    RECORD_DIGEST_ALGORITHM,
    SEMANTIC_IR_SCHEMA,
)

from .result import CLOSURE_SCHEMA, IR_SELECTION_SCHEMA


BUILD_GRAPH_CONTRACT = "simpl-compiler.build-graph/v1"

# A schema name alone is no cache identity: implementation bytes can change under a compatible schema.
BUILD_GRAPH_TOOLCHAIN: Mapping[str, str] = {
    "provider": "cleanroom-native",
    "build_graph_contract": BUILD_GRAPH_CONTRACT,
    "native_result_schema": "simpl-compiler.result/v1",
    "project_result_schema": "simpl-compiler.project-result/v1",
    "semantic_ir_schema": SEMANTIC_IR_SCHEMA,
    "ir_selection_schema": IR_SELECTION_SCHEMA,
    "document_closure_schema": CLOSURE_SCHEMA,
    "boundary_policy": BOUNDARY_POLICY,
    "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
}

_DIGEST_LENGTH = 64
_IMPLEMENTATION_PACKAGES = (
    "simpl_compiler",
    "smw_parser",
    "simplwin_assets",
    "simplwin_project",
)
_IMPLEMENTATION_SUFFIXES = frozenset({".py", ".json"})


class BuildGraphError(ValueError):
    """A build-graph input is malformed or a coupling invariant fails closed."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return sha256(_canonical(value)).hexdigest()


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == _DIGEST_LENGTH
        and all(character in "0123456789abcdef" for character in value)
    )


def _implementation_manifest(package_root: Path) -> tuple[str, int]:
    entries: list[dict[str, Any]] = []
    for package_name in _IMPLEMENTATION_PACKAGES:
        package = package_root / package_name
        if not package.is_dir():
            raise BuildGraphError(
                f"toolchain implementation package is unavailable: {package_name}"
            )
        for candidate in sorted(package.rglob("*")):
            relative = candidate.relative_to(package)
            if candidate.is_symlink():
                raise BuildGraphError(
                    f"toolchain implementation file must not be a symlink: "
                    f"{package_name}/{relative.as_posix()}"
                )
            if (
                not candidate.is_file()
                or candidate.suffix not in _IMPLEMENTATION_SUFFIXES
                or "tests" in relative.parts
                or "__pycache__" in relative.parts
            ):
                continue
            try:
                payload = candidate.read_bytes()
            except OSError as exc:
                raise BuildGraphError(
                    f"cannot read toolchain implementation file: "
                    f"{package_name}/{relative.as_posix()}"
                ) from exc
            entries.append(
                {
                    "path": f"{package_name}/{relative.as_posix()}",
                    "bytes": len(payload),
                    "sha256": sha256(payload).hexdigest(),
                }
            )
    if not entries:
        raise BuildGraphError("toolchain implementation manifest is empty")
    return _digest(entries), len(entries)


def compiler_toolchain_identity(
    *, package_root: str | Path | None = None
) -> dict[str, Any]:
    root = (
        Path(package_root).expanduser().absolute()
        if package_root is not None
        else Path(__file__).resolve().parent.parent
    )
    implementation_sha256, implementation_files = _implementation_manifest(root)
    return {
        **BUILD_GRAPH_TOOLCHAIN,
        "implementation_manifest_sha256": implementation_sha256,
        "implementation_files": implementation_files,
        "python_implementation": sys.implementation.name,
        "python_version": ".".join(str(item) for item in sys.version_info[:3]),
        "python_cache_tag": sys.implementation.cache_tag or "",
        "zlib_version": zlib.ZLIB_VERSION,
        "zlib_runtime_version": zlib.ZLIB_RUNTIME_VERSION,
    }


@dataclass(frozen=True)
class BuildComponent:
    name: str
    kind: str
    detail: Mapping[str, Any]
    digest: str = field(default="")

    def __post_init__(self) -> None:
        if not self.digest:
            object.__setattr__(self, "digest", _digest(self.detail))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "digest": self.digest,
            "detail": dict(self.detail),
        }


def _component(name: str, kind: str, detail: Mapping[str, Any]) -> BuildComponent:
    return BuildComponent(name, kind, dict(detail))


@dataclass(frozen=True)
class BuildGraph:
    contract: str
    key: str
    components: tuple[BuildComponent, ...]

    def component_digests(self) -> dict[str, str]:
        return {component.name: component.digest for component in self.components}

    def component(self, name: str) -> BuildComponent | None:
        return next((c for c in self.components if c.name == name), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract": self.contract,
            "key": self.key,
            "component_digests": dict(sorted(self.component_digests().items())),
            "components": [
                component.to_dict()
                for component in sorted(self.components, key=lambda item: item.name)
            ],
        }


def _compute_key(components: Sequence[BuildComponent]) -> str:
    names = [component.name for component in components]
    if len(names) != len(set(names)):
        raise BuildGraphError("build graph components must have unique names")
    digest_map = {component.name: component.digest for component in components}
    return f"{BUILD_GRAPH_CONTRACT}:{_digest(digest_map)}"


def verify_source_ir_coupling(
    source_sha256: str, semantic_ir_source_sha256: str
) -> None:
    if not _is_digest(source_sha256) or not _is_digest(semantic_ir_source_sha256):
        raise BuildGraphError("source and IR source digests must be 64-hex sha256")
    if source_sha256 != semantic_ir_source_sha256:
        raise BuildGraphError(
            "semantic IR model was built from different source bytes than the "
            f"locked source: {semantic_ir_source_sha256} != {source_sha256}"
        )


def _common_components(
    *,
    project_id: str,
    project_sha256: str,
    entrypoint: str,
    source_sha256: str,
    assets: Sequence[tuple[str, str, str]],
    snapshots: Sequence[tuple[str, str, str, str]],
    materialized_modules: Sequence[tuple[str, str, str, str, str]],
    overrides: Sequence[tuple[str, str, str, str]],
    toolchain_identity: Mapping[str, Any] | None,
) -> tuple[BuildComponent, ...]:
    for label, values, digest_index in (
        ("asset", assets, 2),
        ("snapshot", snapshots, 3),
        ("override", overrides, 3),
        ("materialized module", materialized_modules, 4),
    ):
        if any(not _is_digest(item[digest_index]) for item in values):
            raise BuildGraphError(f"{label} identities must contain 64-hex sha256")
    if any(not _is_digest(item[1]) for item in materialized_modules):
        raise BuildGraphError(
            "materialized module identities must be sanitized 64-hex digests"
        )

    effective_toolchain = dict(
        toolchain_identity
        if toolchain_identity is not None
        else compiler_toolchain_identity()
    )
    if not _is_digest(effective_toolchain.get("implementation_manifest_sha256")):
        raise BuildGraphError(
            "toolchain identity requires implementation_manifest_sha256"
        )

    sorted_assets = sorted(
        (
            {"asset_id": asset_id, "version": version, "sha256": digest}
            for asset_id, version, digest in assets
        ),
        key=lambda item: (item["asset_id"], item["version"], item["sha256"]),
    )
    sorted_snapshots = sorted(
        (
            {
                "role": role,
                "snapshot_id": snapshot_id,
                "version": version,
                "sha256": digest,
            }
            for role, snapshot_id, version, digest in snapshots
        ),
        key=lambda item: (
            item["role"],
            item["snapshot_id"],
            item["version"],
            item["sha256"],
        ),
    )
    # Customer module names stay out of durable build evidence; only their domain-separated digest is kept.
    sorted_overrides = sorted(
        (
            {
                "identity_sha256": module_identity_digest(name),
                "asset_id": asset_id,
                "version": version,
                "sha256": digest,
            }
            for name, asset_id, version, digest in overrides
        ),
        key=lambda item: (item["identity_sha256"], item["asset_id"], item["version"]),
    )
    sorted_materialized_modules = sorted(
        (
            {
                "role": role,
                "identity_sha256": identity_sha256,
                "asset_id": asset_id,
                "version": version,
                "sha256": digest,
            }
            for (
                role,
                identity_sha256,
                asset_id,
                version,
                digest,
            ) in materialized_modules
        ),
        key=lambda item: (
            item["identity_sha256"],
            item["role"],
            item["asset_id"],
            item["version"],
        ),
    )

    return (
        _component(
            "toolchain",
            "toolchain-identity",
            effective_toolchain,
        ),
        _component(
            "project_identity",
            "project-lock-identity",
            {"project_id": project_id, "project_sha256": project_sha256},
        ),
        _component(
            "entrypoint_source",
            "source-bytes",
            {"entrypoint": entrypoint, "source_sha256": source_sha256},
        ),
        _component(
            "assets",
            "resolved-asset-identity",
            {"assets": sorted_assets, "overrides": sorted_overrides},
        ),
        _component(
            "module_materialization",
            "resolved-module-materialization",
            {"modules": sorted_materialized_modules},
        ),
        _component(
            "snapshots", "resolved-snapshot-identity", {"snapshots": sorted_snapshots}
        ),
    )


def build_graph_for_locked_project(
    *,
    project_id: str,
    project_sha256: str,
    target_profile: str,
    entrypoint: str,
    source_sha256: str,
    assets: Sequence[tuple[str, str, str]],
    snapshots: Sequence[tuple[str, str, str, str]],
    materialized_modules: Sequence[tuple[str, str, str, str, str]] = (),
    overrides: Sequence[tuple[str, str, str, str]] = (),
    profile_id: str,
    ir_selection_profile: str,
    semantic_ir_source_sha256: str,
    semantic_ir_model_sha256: str,
    ir_selection_sha256: str,
    supported_families: Sequence[str],
    closure_ledger_sha256: str,
    closure_profile: str,
    compiled_on: str,
    event_sched_bit_mask: int,
    toolchain_identity: Mapping[str, Any] | None = None,
) -> BuildGraph:
    verify_source_ir_coupling(source_sha256, semantic_ir_source_sha256)
    for label, digest in (
        ("project_sha256", project_sha256),
        ("semantic_ir_model_sha256", semantic_ir_model_sha256),
        ("ir_selection_sha256", ir_selection_sha256),
        ("closure_ledger_sha256", closure_ledger_sha256),
    ):
        if not _is_digest(digest):
            raise BuildGraphError(f"{label} must be a 64-hex sha256")
    if not 0 <= int(event_sched_bit_mask) <= 0xFFFF:
        raise BuildGraphError("event_sched_bit_mask must fit in u16")
    common = _common_components(
        project_id=project_id,
        project_sha256=project_sha256,
        entrypoint=entrypoint,
        source_sha256=source_sha256,
        assets=assets,
        snapshots=snapshots,
        materialized_modules=materialized_modules,
        overrides=overrides,
        toolchain_identity=toolchain_identity,
    )
    components = (
        common[0],
        _component(
            "compiler_profile",
            "profile-identity",
            {
                "profile_id": profile_id,
                "target_profile": target_profile,
                "selection_profile": ir_selection_profile,
            },
        ),
        *common[1:],
        _component(
            "semantic_ir_model",
            "semantic-ir",
            {
                "model_sha256": semantic_ir_model_sha256,
                "source_sha256": semantic_ir_source_sha256,
            },
        ),
        _component(
            "ir_selection",
            "ir-node-family-selection",
            {
                "selection_sha256": ir_selection_sha256,
                "profile": ir_selection_profile,
                "supported_families": sorted(supported_families),
            },
        ),
        _component(
            "document_closure",
            "whole-document-closure",
            {"ledger_sha256": closure_ledger_sha256, "profile": closure_profile},
        ),
        _component(
            "build_config",
            "output-affecting-configuration",
            {
                "compiled_on": compiled_on,
                "event_sched_bit_mask": int(event_sched_bit_mask),
            },
        ),
    )
    return BuildGraph(BUILD_GRAPH_CONTRACT, _compute_key(components), components)


def build_graph_for_table_route(
    *,
    project_id: str,
    project_sha256: str,
    target_profile: str,
    entrypoint: str,
    source_sha256: str,
    assets: Sequence[tuple[str, str, str]],
    snapshots: Sequence[tuple[str, str, str, str]],
    materialized_modules: Sequence[tuple[str, str, str, str, str]] = (),
    overrides: Sequence[tuple[str, str, str, str]] = (),
    route_profile: str,
    table_set_sha256: str,
    closure_ledger_sha256: str,
    compiled_on: str,
    event_sched_bit_mask: int,
    toolchain_identity: Mapping[str, Any] | None = None,
    packaging_clock: Mapping[str, str] | None = None,
) -> BuildGraph:
    for label, digest in (
        ("project_sha256", project_sha256),
        ("table_set_sha256", table_set_sha256),
        ("closure_ledger_sha256", closure_ledger_sha256),
    ):
        if not _is_digest(digest):
            raise BuildGraphError(f"{label} must be a 64-hex sha256")
    if not 0 <= int(event_sched_bit_mask) <= 0xFFFF:
        raise BuildGraphError("event_sched_bit_mask must fit in u16")
    common = _common_components(
        project_id=project_id,
        project_sha256=project_sha256,
        entrypoint=entrypoint,
        source_sha256=source_sha256,
        assets=assets,
        snapshots=snapshots,
        materialized_modules=materialized_modules,
        overrides=overrides,
        toolchain_identity=toolchain_identity,
    )
    components = (
        *common,
        _component(
            "compiler_profile",
            "profile-identity",
            {"profile_id": route_profile, "target_profile": target_profile},
        ),
        _component("table_set", "locked-table-identity", {"table_set_sha256": table_set_sha256}),
        _component(
            "table_closure",
            "table-route-closure",
            {"ledger_sha256": closure_ledger_sha256, "profile": route_profile},
        ),
        _component(
            "build_config",
            "output-affecting-configuration",
            {"compiled_on": compiled_on, "event_sched_bit_mask": int(event_sched_bit_mask),
             **({"ide_packaging": dict(packaging_clock)} if packaging_clock else {})},
        ),
    )
    return BuildGraph(BUILD_GRAPH_CONTRACT, _compute_key(components), components)
