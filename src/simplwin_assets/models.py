from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import PurePosixPath
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit


ASSET_SCHEMA = "simplwin.asset/v1"
SNAPSHOT_SCHEMA = "simplwin.asset-snapshot/v1"
MIRROR_SCHEMA = "simplwin.asset-mirror/v1"
CHANNEL_SCHEMA = "simplwin.asset-channel/v1"

_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,191}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"^[a-z][a-z0-9-]{0,63}$")

LICENSE_CLASSES = frozenset(
    {
        "public",
        "organization-licensed",
        "machine-restricted",
        "metadata-only",
    }
)
DISTRIBUTIONS = frozenset({"full-mirror", "server-only", "metadata-only"})
SNAPSHOT_STATES = frozenset({"candidate", "validated", "retired"})


class AssetContractError(ValueError):
    """An asset document is malformed or violates a registry invariant."""


def canonical_json(value: Mapping[str, Any]) -> bytes:
    """Return the one byte representation used for identity and signatures."""

    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def require_identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise AssetContractError(f"{label} is not a normalized identifier")
    if "//" in value or value.endswith("/") or "/../" in f"/{value}/":
        raise AssetContractError(f"{label} contains an unsafe path segment")
    return value


def require_version(value: object, label: str = "version") -> str:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise AssetContractError(f"{label} is not a supported version token")
    return value


def require_digest(value: object, label: str = "sha256") -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise AssetContractError(f"{label} must be a lowercase SHA-256 digest")
    return value


def require_token(value: object, label: str) -> str:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise AssetContractError(f"{label} is not a normalized token")
    return value


def require_logical_path(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise AssetContractError("logical_path must be a non-empty POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise AssetContractError("logical_path must remain inside a materialization root")
    if len(value.encode("utf-8")) > 512:
        raise AssetContractError("logical_path exceeds 512 UTF-8 bytes")
    return value


def sanitized_source_uri(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise AssetContractError("source_uri must be a non-empty bounded string")
    parsed = urlsplit(value)
    if parsed.scheme:
        if parsed.username is not None or parsed.password is not None:
            raise AssetContractError("source_uri must not contain credentials")
        if parsed.query or parsed.fragment:
            raise AssetContractError("source_uri must not contain query secrets/fragments")
        value = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    if any(character in value for character in "\r\n\x00"):
        raise AssetContractError("source_uri must be one line")
    return value


def _string_map(value: object, label: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise AssetContractError(f"{label} must be an object")
    result: dict[str, str] = {}
    for key, item in value.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > 128
            or not isinstance(item, str)
            or len(item) > 2048
            or any(character in item for character in "\x00\r\n")
        ):
            raise AssetContractError(f"{label} must contain bounded string pairs")
        result[key] = item
    return result


@dataclass(frozen=True)
class AssetDescriptor:
    asset_id: str
    version: str
    kind: str
    logical_path: str
    sha256: str
    size: int
    source_uri: str
    license_class: str
    distribution: str
    media_type: str = "application/octet-stream"
    compatibility: Mapping[str, str] = field(default_factory=dict)
    metadata: Mapping[str, str] = field(default_factory=dict)
    created_utc: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        require_identifier(self.asset_id, "asset_id")
        require_version(self.version)
        require_token(self.kind, "kind")
        require_logical_path(self.logical_path)
        require_digest(self.sha256)
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise AssetContractError("size must be a non-negative integer")
        sanitized_source_uri(self.source_uri)
        if self.license_class not in LICENSE_CLASSES:
            raise AssetContractError("unsupported license_class")
        if self.distribution not in DISTRIBUTIONS:
            raise AssetContractError("unsupported distribution")
        if self.license_class == "machine-restricted" and self.distribution == "full-mirror":
            raise AssetContractError("machine-restricted assets cannot be full-mirror")
        if self.license_class == "metadata-only" and self.distribution != "metadata-only":
            raise AssetContractError("metadata-only licenses require metadata-only distribution")
        if not isinstance(self.media_type, str) or not self.media_type or len(self.media_type) > 255:
            raise AssetContractError("media_type is invalid")
        _string_map(self.compatibility, "compatibility")
        _string_map(self.metadata, "metadata")
        _require_utc(self.created_utc, "created_utc")

    @property
    def key(self) -> tuple[str, str]:
        return self.asset_id, self.version

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ASSET_SCHEMA,
            "asset_id": self.asset_id,
            "version": self.version,
            "kind": self.kind,
            "logical_path": self.logical_path,
            "content": {"sha256": self.sha256, "size": self.size},
            "source": {"uri": self.source_uri},
            "license": {
                "class": self.license_class,
                "distribution": self.distribution,
            },
            "media_type": self.media_type,
            "compatibility": dict(sorted(self.compatibility.items())),
            "metadata": dict(sorted(self.metadata.items())),
            "created_utc": self.created_utc,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AssetDescriptor":
        _exact_keys(
            value,
            {
                "schema_version",
                "asset_id",
                "version",
                "kind",
                "logical_path",
                "content",
                "source",
                "license",
                "media_type",
                "compatibility",
                "metadata",
                "created_utc",
            },
            "asset descriptor",
        )
        if value.get("schema_version") != ASSET_SCHEMA:
            raise AssetContractError(f"schema_version must be {ASSET_SCHEMA}")
        content = _mapping(value.get("content"), "content")
        source = _mapping(value.get("source"), "source")
        license_value = _mapping(value.get("license"), "license")
        _exact_keys(content, {"sha256", "size"}, "content")
        _exact_keys(source, {"uri"}, "source")
        _exact_keys(license_value, {"class", "distribution"}, "license")
        return cls(
            asset_id=require_identifier(value.get("asset_id"), "asset_id"),
            version=require_version(value.get("version")),
            kind=require_token(value.get("kind"), "kind"),
            logical_path=require_logical_path(value.get("logical_path")),
            sha256=require_digest(content.get("sha256")),
            size=content.get("size"),
            source_uri=sanitized_source_uri(source.get("uri")),
            license_class=str(license_value.get("class", "")),
            distribution=str(license_value.get("distribution", "")),
            media_type=str(value.get("media_type", "")),
            compatibility=_string_map(value.get("compatibility"), "compatibility"),
            metadata=_string_map(value.get("metadata"), "metadata"),
            created_utc=str(value.get("created_utc", "")),
        )


@dataclass(frozen=True)
class AssetRef:
    asset_id: str
    version: str
    sha256: str

    def __post_init__(self) -> None:
        require_identifier(self.asset_id, "asset_id")
        require_version(self.version)
        require_digest(self.sha256)

    def to_dict(self) -> dict[str, str]:
        return {
            "asset_id": self.asset_id,
            "version": self.version,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AssetRef":
        _exact_keys(value, {"asset_id", "version", "sha256"}, "asset reference")
        return cls(
            require_identifier(value.get("asset_id"), "asset_id"),
            require_version(value.get("version")),
            require_digest(value.get("sha256")),
        )


@dataclass(frozen=True)
class AssetSnapshot:
    snapshot_id: str
    version: str
    assets: tuple[AssetRef, ...]
    state: str = "candidate"
    compatibility: Mapping[str, str] = field(default_factory=dict)
    validation: Mapping[str, str] = field(default_factory=dict)
    created_utc: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        require_identifier(self.snapshot_id, "snapshot_id")
        require_version(self.version)
        if not self.assets:
            raise AssetContractError("snapshot assets must not be empty")
        keys = [asset.key if hasattr(asset, "key") else (asset.asset_id, asset.version) for asset in self.assets]
        if len(keys) != len(set(keys)):
            raise AssetContractError("snapshot contains duplicate asset identities")
        if self.state not in SNAPSHOT_STATES:
            raise AssetContractError("unsupported snapshot state")
        _string_map(self.compatibility, "compatibility")
        _string_map(self.validation, "validation")
        _require_utc(self.created_utc, "created_utc")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SNAPSHOT_SCHEMA,
            "snapshot_id": self.snapshot_id,
            "version": self.version,
            "state": self.state,
            "assets": [
                asset.to_dict()
                for asset in sorted(self.assets, key=lambda item: (item.asset_id, item.version))
            ],
            "compatibility": dict(sorted(self.compatibility.items())),
            "validation": dict(sorted(self.validation.items())),
            "created_utc": self.created_utc,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AssetSnapshot":
        _exact_keys(
            value,
            {
                "schema_version",
                "snapshot_id",
                "version",
                "state",
                "assets",
                "compatibility",
                "validation",
                "created_utc",
            },
            "asset snapshot",
        )
        if value.get("schema_version") != SNAPSHOT_SCHEMA:
            raise AssetContractError(f"schema_version must be {SNAPSHOT_SCHEMA}")
        raw_assets = value.get("assets")
        if not isinstance(raw_assets, Sequence) or isinstance(raw_assets, (str, bytes)):
            raise AssetContractError("assets must be an array")
        return cls(
            snapshot_id=require_identifier(value.get("snapshot_id"), "snapshot_id"),
            version=require_version(value.get("version")),
            state=str(value.get("state", "")),
            assets=tuple(AssetRef.from_dict(_mapping(item, "asset reference")) for item in raw_assets),
            compatibility=_string_map(value.get("compatibility"), "compatibility"),
            validation=_string_map(value.get("validation"), "validation"),
            created_utc=str(value.get("created_utc", "")),
        )


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AssetContractError(f"{label} must be an object")
    if any(not isinstance(key, str) for key in value):
        raise AssetContractError(f"{label} keys must be strings")
    return value


def _exact_keys(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    observed = set(value)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        raise AssetContractError(f"{label} keys disagree; missing={missing}, extra={extra}")


def _require_utc(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise AssetContractError(f"{label} must be an RFC3339 UTC timestamp")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise AssetContractError(f"{label} is invalid") from exc
    return value
