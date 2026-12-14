from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from simplwin_assets.models import (
    AssetContractError,
    AssetRef,
    canonical_json,
    require_digest,
    require_identifier,
    require_logical_path,
    require_token,
    require_version,
    utc_now,
)


PROJECT_SCHEMA = "simplwin.project/v1"
LOCK_SCHEMA = "simplwin.lock/v1"
BUILD_PLAN_SCHEMA = "simplwin.build-plan/v1"

PROJECT_TYPES = frozenset(
    {"smw", "simplplus", "simplsharp", "mixed", "home-driver"}
)
EXECUTION_MODES = frozenset({"local", "local-offline", "remote", "hil"})
RISK_CLASSES = frozenset({"read-only", "build", "reversible", "destructive"})
_SECRET_REF = re.compile(r"^(vault|keyring|env-dev):[A-Za-z0-9][A-Za-z0-9._/-]{0,190}$")


class ProjectContractError(ValueError):
    pass


def _require_override_identity(value: object) -> str:
    """Override keys can be real module filenames containing spaces, capitals and parentheses."""

    if (
        not isinstance(value, str)
        or not value.strip()
        or value.endswith("/")
        or any(character in value for character in "\x00\r\n")
    ):
        raise ProjectContractError("override identity must be a bounded relative alias")
    try:
        return require_logical_path(value)
    except AssetContractError as exc:
        raise ProjectContractError(
            "override identity must be a bounded relative alias"
        ) from exc


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ProjectContractError(f"{label} must be an object with string keys")
    return value


def _exact(value: Mapping[str, Any], keys: set[str], label: str) -> None:
    if set(value) != keys:
        raise ProjectContractError(
            f"{label} keys disagree; missing={sorted(keys - set(value))}, "
            f"extra={sorted(set(value) - keys)}"
        )


def _strings(value: object, label: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ProjectContractError(f"{label} must be an array")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or any(ch in item for ch in "\x00\r\n"):
            raise ProjectContractError(f"{label} must contain non-empty one-line strings")
        result.append(item)
    if not allow_empty and not result:
        raise ProjectContractError(f"{label} must not be empty")
    return tuple(result)


@dataclass(frozen=True)
class SnapshotSelector:
    role: str
    snapshot_id: str
    version: str | None = None
    channel: str | None = None

    def __post_init__(self) -> None:
        require_token(self.role, "snapshot role")
        require_identifier(self.snapshot_id, "snapshot_id")
        if (self.version is None) == (self.channel is None):
            raise ProjectContractError("snapshot selector requires exactly one of version/channel")
        if self.version is not None:
            require_version(self.version)
        if self.channel is not None:
            require_token(self.channel, "channel")

    def to_dict(self) -> dict[str, str]:
        value = {"role": self.role, "snapshot_id": self.snapshot_id}
        value["version" if self.version is not None else "channel"] = str(
            self.version if self.version is not None else self.channel
        )
        return value

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SnapshotSelector":
        allowed = {"role", "snapshot_id", "version", "channel"}
        if not set(value).issubset(allowed) or {"role", "snapshot_id"} - set(value):
            raise ProjectContractError("snapshot selector keys are invalid")
        return cls(
            role=str(value.get("role", "")),
            snapshot_id=str(value.get("snapshot_id", "")),
            version=value.get("version") if isinstance(value.get("version"), str) else None,
            channel=value.get("channel") if isinstance(value.get("channel"), str) else None,
        )


@dataclass(frozen=True)
class ProjectManifest:
    project_id: str
    project_type: str
    entrypoints: tuple[str, ...]
    target_profile: str
    snapshots: tuple[SnapshotSelector, ...]
    overrides: Mapping[str, AssetRef] = field(default_factory=dict)
    credential_refs: tuple[str, ...] = ()
    scenarios: tuple[str, ...] = ()
    default_execution: str = "local"
    risk_ceiling: str = "build"

    def __post_init__(self) -> None:
        require_identifier(self.project_id, "project_id")
        if self.project_type not in PROJECT_TYPES:
            raise ProjectContractError("unsupported project_type")
        if not self.entrypoints:
            raise ProjectContractError("entrypoints must not be empty")
        for entrypoint in self.entrypoints:
            require_logical_path(entrypoint)
        require_identifier(self.target_profile, "target_profile")
        roles = [selector.role for selector in self.snapshots]
        if len(roles) != len(set(roles)):
            raise ProjectContractError("snapshot roles must be unique")
        for name, reference in self.overrides.items():
            _require_override_identity(name)
            if not isinstance(reference, AssetRef):
                raise ProjectContractError("override values must be AssetRef values")
        for credential_ref in self.credential_refs:
            if not _SECRET_REF.fullmatch(credential_ref):
                raise ProjectContractError("credential_refs must be secret-store references")
        for scenario in self.scenarios:
            require_logical_path(scenario)
        if self.default_execution not in EXECUTION_MODES:
            raise ProjectContractError("unsupported default_execution")
        if self.default_execution in {"remote", "hil"}:
            raise ProjectContractError("project default execution must remain local/local-offline")
        if self.risk_ceiling not in RISK_CLASSES:
            raise ProjectContractError("unsupported risk_ceiling")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PROJECT_SCHEMA,
            "project_id": self.project_id,
            "project_type": self.project_type,
            "entrypoints": list(self.entrypoints),
            "target_profile": self.target_profile,
            "asset_snapshots": [selector.to_dict() for selector in self.snapshots],
            "overrides": {
                name: reference.to_dict()
                for name, reference in sorted(self.overrides.items())
            },
            "credential_refs": list(self.credential_refs),
            "scenarios": list(self.scenarios),
            "policy": {
                "default_execution": self.default_execution,
                "risk_ceiling": self.risk_ceiling,
            },
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProjectManifest":
        _exact(
            value,
            {
                "schema_version",
                "project_id",
                "project_type",
                "entrypoints",
                "target_profile",
                "asset_snapshots",
                "overrides",
                "credential_refs",
                "scenarios",
                "policy",
            },
            "project manifest",
        )
        if value.get("schema_version") != PROJECT_SCHEMA:
            raise ProjectContractError(f"schema_version must be {PROJECT_SCHEMA}")
        raw_snapshots = value.get("asset_snapshots")
        if not isinstance(raw_snapshots, Sequence) or isinstance(raw_snapshots, (str, bytes)):
            raise ProjectContractError("asset_snapshots must be an array")
        raw_overrides = _mapping(value.get("overrides"), "overrides")
        policy = _mapping(value.get("policy"), "policy")
        _exact(policy, {"default_execution", "risk_ceiling"}, "policy")
        return cls(
            project_id=str(value.get("project_id", "")),
            project_type=str(value.get("project_type", "")),
            entrypoints=_strings(value.get("entrypoints"), "entrypoints", allow_empty=False),
            target_profile=str(value.get("target_profile", "")),
            snapshots=tuple(
                SnapshotSelector.from_dict(_mapping(item, "snapshot selector"))
                for item in raw_snapshots
            ),
            overrides={
                name: AssetRef.from_dict(_mapping(item, f"override {name}"))
                for name, item in raw_overrides.items()
            },
            credential_refs=_strings(value.get("credential_refs"), "credential_refs"),
            scenarios=_strings(value.get("scenarios"), "scenarios"),
            default_execution=str(policy.get("default_execution", "")),
            risk_ceiling=str(policy.get("risk_ceiling", "")),
        )

    @classmethod
    def load(cls, path: str | Path) -> "ProjectManifest":
        candidate = Path(path).expanduser().absolute()
        if candidate.is_symlink() or not candidate.is_file():
            raise ProjectContractError("project manifest must be a regular non-symlink file")
        try:
            value = json.loads(candidate.read_bytes(), object_pairs_hook=_unique_object)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ProjectContractError(f"project manifest is invalid JSON: {exc}") from exc
        return cls.from_dict(_mapping(value, "project manifest"))


@dataclass(frozen=True)
class ResolvedSnapshot:
    role: str
    snapshot_id: str
    version: str
    sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "role": self.role,
            "snapshot_id": self.snapshot_id,
            "version": self.version,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ResolvedSnapshot":
        _exact(value, {"role", "snapshot_id", "version", "sha256"}, "resolved snapshot")
        return cls(
            role=require_token(value.get("role"), "snapshot role"),
            snapshot_id=require_identifier(value.get("snapshot_id"), "snapshot_id"),
            version=require_version(value.get("version")),
            sha256=require_digest(value.get("sha256")),
        )


@dataclass(frozen=True)
class ProjectLock:
    project_id: str
    project_sha256: str
    target_profile: str
    snapshots: tuple[ResolvedSnapshot, ...]
    assets: tuple[AssetRef, ...]
    overrides: Mapping[str, AssetRef]
    source_digests: Mapping[str, str] = field(default_factory=dict)
    created_utc: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        require_identifier(self.project_id, "project_id")
        require_digest(self.project_sha256, "project_sha256")
        require_identifier(self.target_profile, "target_profile")
        keys = [(asset.asset_id, asset.version) for asset in self.assets]
        if len(keys) != len(set(keys)):
            raise ProjectContractError("lock contains duplicate asset identities")
        for path, digest in self.source_digests.items():
            require_logical_path(path)
            require_digest(digest, f"source digest for {path}")
        for name, reference in self.overrides.items():
            _require_override_identity(name)
            if not isinstance(reference, AssetRef):
                raise ProjectContractError("override values must be AssetRef values")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": LOCK_SCHEMA,
            "project_id": self.project_id,
            "project_sha256": self.project_sha256,
            "target_profile": self.target_profile,
            "snapshots": [item.to_dict() for item in self.snapshots],
            "assets": [asset.to_dict() for asset in self.assets],
            "overrides": {
                name: reference.to_dict()
                for name, reference in sorted(self.overrides.items())
            },
            "sources": dict(sorted(self.source_digests.items())),
            "created_utc": self.created_utc,
        }

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProjectLock":
        _exact(
            value,
            {
                "schema_version",
                "project_id",
                "project_sha256",
                "target_profile",
                "snapshots",
                "assets",
                "overrides",
                "sources",
                "created_utc",
            },
            "project lock",
        )
        if value.get("schema_version") != LOCK_SCHEMA:
            raise ProjectContractError(f"schema_version must be {LOCK_SCHEMA}")
        raw_snapshots = value.get("snapshots")
        raw_assets = value.get("assets")
        if not isinstance(raw_snapshots, list) or not isinstance(raw_assets, list):
            raise ProjectContractError("lock snapshots/assets must be arrays")
        raw_overrides = _mapping(value.get("overrides"), "overrides")
        raw_sources = _mapping(value.get("sources"), "sources")
        return cls(
            project_id=str(value.get("project_id", "")),
            project_sha256=str(value.get("project_sha256", "")),
            target_profile=str(value.get("target_profile", "")),
            snapshots=tuple(
                ResolvedSnapshot.from_dict(_mapping(item, "resolved snapshot"))
                for item in raw_snapshots
            ),
            assets=tuple(
                AssetRef.from_dict(_mapping(item, "asset reference"))
                for item in raw_assets
            ),
            overrides={
                name: AssetRef.from_dict(_mapping(item, f"override {name}"))
                for name, item in raw_overrides.items()
            },
            source_digests={
                require_logical_path(path): require_digest(
                    digest, f"source digest for {path}"
                )
                for path, digest in raw_sources.items()
            },
            created_utc=str(value.get("created_utc", "")),
        )

    @classmethod
    def load(cls, path: str | Path) -> "ProjectLock":
        candidate = Path(path).expanduser().absolute()
        if candidate.is_symlink() or not candidate.is_file():
            raise ProjectContractError("project lock must be a regular non-symlink file")
        try:
            value = json.loads(candidate.read_bytes(), object_pairs_hook=_unique_object)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ProjectContractError(f"project lock is invalid JSON: {exc}") from exc
        return cls.from_dict(_mapping(value, "project lock"))


@dataclass(frozen=True)
class BuildPlan:
    project_id: str
    project_sha256: str
    lock_sha256: str
    operation: str
    execution_mode: str
    asset_digests: tuple[str, ...]
    source_digests: tuple[str, ...] = ()
    worker_id: str | None = None
    target_profile: str | None = None
    risk_class: str = "build"

    def __post_init__(self) -> None:
        require_identifier(self.project_id, "project_id")
        require_digest(self.project_sha256, "project_sha256")
        require_digest(self.lock_sha256, "lock_sha256")
        require_identifier(self.operation, "operation")
        if self.execution_mode not in EXECUTION_MODES:
            raise ProjectContractError("unsupported execution_mode")
        for digest in self.asset_digests:
            require_digest(digest)
        if len(self.asset_digests) != len(set(self.asset_digests)):
            raise ProjectContractError("asset_digests must be unique")
        for digest in self.source_digests:
            require_digest(digest)
        if len(self.source_digests) != len(set(self.source_digests)):
            raise ProjectContractError("source_digests must be unique")
        if self.execution_mode in {"remote", "hil"}:
            if self.worker_id is None:
                raise ProjectContractError("remote/hil execution requires an explicit worker_id")
            require_identifier(self.worker_id, "worker_id")
        elif self.worker_id is not None:
            raise ProjectContractError("local execution cannot carry a worker_id")
        if self.target_profile is not None:
            require_identifier(self.target_profile, "target_profile")
        if self.execution_mode == "hil" and self.target_profile is None:
            raise ProjectContractError("hil execution requires a target_profile")
        if self.risk_class not in RISK_CLASSES:
            raise ProjectContractError("unsupported risk_class")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": BUILD_PLAN_SCHEMA,
            "project_id": self.project_id,
            "project_sha256": self.project_sha256,
            "lock_sha256": self.lock_sha256,
            "operation": self.operation,
            "execution": {
                "mode": self.execution_mode,
                "worker_id": self.worker_id,
                "automatic_fallback": False,
            },
            "asset_digests": list(self.asset_digests),
            "source_digests": list(self.source_digests),
            "target_profile": self.target_profile,
            "risk_class": self.risk_class,
        }


def project_digest(manifest: ProjectManifest) -> str:
    return sha256(canonical_json(manifest.to_dict())).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProjectContractError(f"duplicate JSON key: {key}")
        result[key] = value
    return result
