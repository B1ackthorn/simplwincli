from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

from .models import AssetRef, AssetSnapshot, canonical_json, sanitized_source_uri
from .sources import (
    CrestronMasterManifestSource,
    HttpPolicy,
    HttpSource,
    NuGetV3Source,
    SecretResolver,
    SftpCredentialRefs,
    SftpSource,
    SourceError,
    TransientSourceError,
)
from .store import AssetConflictError, AssetNotFoundError, AssetStore


SOURCE_CONFIG_SCHEMA = "simplwin.asset-sources/v1"
UPDATE_PLAN_SCHEMA = "simplwin.asset-update-plan/v1"


class UpdateConfigError(ValueError):
    pass


@dataclass(frozen=True)
class AcquisitionCandidate:
    source_id: str
    snapshot_id: str
    asset_id: str
    version: str
    kind: str
    logical_path: str
    source_uri: str
    license_class: str
    distribution: str
    media_type: str
    acquisition: Mapping[str, str]
    expected_size: int | None = None
    compatibility: Mapping[str, str] | None = None
    metadata: Mapping[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "snapshot_id": self.snapshot_id,
            "asset_id": self.asset_id,
            "version": self.version,
            "kind": self.kind,
            "logical_path": self.logical_path,
            "source_uri": self.source_uri,
            "license_class": self.license_class,
            "distribution": self.distribution,
            "media_type": self.media_type,
            "acquisition": dict(sorted(self.acquisition.items())),
            "expected_size": self.expected_size,
            "compatibility": dict(sorted((self.compatibility or {}).items())),
            "metadata": dict(sorted((self.metadata or {}).items())),
        }


@dataclass(frozen=True)
class UpdatePlan:
    candidates: tuple[AcquisitionCandidate, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": UPDATE_PLAN_SCHEMA,
            "candidates": [item.to_dict() for item in self.candidates],
            "automatic_promotion": False,
            "executes_downloaded_payloads": False,
        }

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UpdatePlan":
        _exact(
            value,
            {
                "schema_version",
                "candidates",
                "automatic_promotion",
                "executes_downloaded_payloads",
            },
            "update plan",
        )
        if value.get("schema_version") != UPDATE_PLAN_SCHEMA:
            raise UpdateConfigError(f"update plan schema must be {UPDATE_PLAN_SCHEMA}")
        if value.get("automatic_promotion") is not False:
            raise UpdateConfigError("update plan must prohibit automatic promotion")
        if value.get("executes_downloaded_payloads") is not False:
            raise UpdateConfigError("update plan must prohibit payload execution")
        raw_candidates = value.get("candidates")
        if not isinstance(raw_candidates, list) or not raw_candidates:
            raise UpdateConfigError("update plan requires candidates")
        candidates: list[AcquisitionCandidate] = []
        for raw in raw_candidates:
            candidate = _mapping(raw, "update candidate")
            _exact(
                candidate,
                {
                    "source_id",
                    "snapshot_id",
                    "asset_id",
                    "version",
                    "kind",
                    "logical_path",
                    "source_uri",
                    "license_class",
                    "distribution",
                    "media_type",
                    "acquisition",
                    "expected_size",
                    "compatibility",
                    "metadata",
                },
                "update candidate",
            )
            expected_size = candidate.get("expected_size")
            if (
                expected_size is not None
                and (
                    isinstance(expected_size, bool)
                    or not isinstance(expected_size, int)
                    or expected_size < 0
                )
            ):
                raise UpdateConfigError("candidate expected_size is invalid")
            acquisition = _acquisition_policy(candidate.get("acquisition"))
            source_uri = sanitized_source_uri(candidate.get("source_uri"))
            if acquisition["mode"] == "https" and urlsplit(source_uri).scheme != "https":
                raise UpdateConfigError("HTTPS candidate source must use https")
            if acquisition["mode"] == "sftp" and urlsplit(source_uri).scheme != "sftp":
                raise UpdateConfigError("SFTP candidate source must use sftp")
            candidates.append(
                AcquisitionCandidate(
                    source_id=_id(candidate.get("source_id"), "source_id"),
                    snapshot_id=_id(candidate.get("snapshot_id"), "snapshot_id"),
                    asset_id=_id(candidate.get("asset_id"), "asset_id"),
                    version=_version(candidate.get("version")),
                    kind=_token(candidate.get("kind"), "kind"),
                    logical_path=_logical_path(candidate.get("logical_path")),
                    source_uri=source_uri,
                    license_class=_string(candidate.get("license_class"), "license_class"),
                    distribution=_string(candidate.get("distribution"), "distribution"),
                    media_type=_string(candidate.get("media_type"), "media_type"),
                    acquisition=acquisition,
                    expected_size=expected_size,
                    compatibility=_string_map(candidate.get("compatibility"), "compatibility"),
                    metadata=_string_map(candidate.get("metadata"), "metadata"),
                )
            )
        identities = [(item.asset_id, item.version) for item in candidates]
        if len(identities) != len(set(identities)):
            raise UpdateConfigError("update plan contains duplicate asset identities")
        return cls(tuple(sorted(candidates, key=lambda item: (item.snapshot_id, item.asset_id))))

    def snapshot_versions(self) -> dict[str, str]:
        grouped: dict[str, list[AcquisitionCandidate]] = {}
        for candidate in self.candidates:
            grouped.setdefault(candidate.snapshot_id, []).append(candidate)
        versions: dict[str, str] = {}
        for snapshot_id, candidates in grouped.items():
            payload = canonical_json(
                {
                    "snapshot_id": snapshot_id,
                    "candidates": [
                        candidate.to_dict()
                        for candidate in sorted(candidates, key=lambda item: item.asset_id)
                    ],
                }
            )
            leading = max(candidate.version for candidate in candidates)
            versions[snapshot_id] = f"{leading}+{sha256(payload).hexdigest()[:12]}"
        return versions


class UpdateCoordinator:
    def __init__(
        self,
        *,
        crestron_factory=CrestronMasterManifestSource,
        nuget_factory=NuGetV3Source,
        http_factory=HttpSource,
        sftp_factory=SftpSource,
    ) -> None:
        self.crestron_factory = crestron_factory
        self.nuget_factory = nuget_factory
        self.http_factory = http_factory
        self.sftp_factory = sftp_factory

    def discover(self, config: Mapping[str, Any]) -> UpdatePlan:
        if config.get("schema_version") != SOURCE_CONFIG_SCHEMA:
            raise UpdateConfigError(f"source config schema must be {SOURCE_CONFIG_SCHEMA}")
        if set(config) != {"schema_version", "sources"}:
            raise UpdateConfigError("source config contains unknown/missing top-level keys")
        raw_sources = config.get("sources")
        if not isinstance(raw_sources, list) or not raw_sources:
            raise UpdateConfigError("source config requires a non-empty sources array")
        candidates: list[AcquisitionCandidate] = []
        source_ids: set[str] = set()
        for raw in raw_sources:
            source = _mapping(raw, "source")
            source_id = _id(source.get("source_id"), "source_id")
            if source_id in source_ids:
                raise UpdateConfigError(f"duplicate source_id: {source_id}")
            source_ids.add(source_id)
            source_type = source.get("type")
            if source_type == "crestron-master-manifest":
                candidates.extend(self._crestron(source_id, source))
            elif source_type == "nuget-v3":
                candidates.extend(self._nuget(source_id, source))
            else:
                raise UpdateConfigError(f"unsupported source type: {source_type!r}")
        identities = [(item.asset_id, item.version) for item in candidates]
        if len(identities) != len(set(identities)):
            raise UpdateConfigError("update plan contains duplicate asset identities")
        return UpdatePlan(tuple(sorted(candidates, key=lambda item: (item.snapshot_id, item.asset_id))))

    def assert_plan_policy(
        self, plan: UpdatePlan, config: Mapping[str, Any]
    ) -> None:
        """Validate the frozen plan offline so a caller cannot redirect an approved acquisition."""

        if config.get("schema_version") != SOURCE_CONFIG_SCHEMA:
            raise UpdateConfigError(f"source config schema must be {SOURCE_CONFIG_SCHEMA}")
        if set(config) != {"schema_version", "sources"}:
            raise UpdateConfigError("source config contains unknown/missing top-level keys")
        raw_sources = config.get("sources")
        if not isinstance(raw_sources, list) or not raw_sources:
            raise UpdateConfigError("source config requires a non-empty sources array")

        policies: dict[tuple[str, str], dict[str, Any]] = {}
        source_ids: set[str] = set()
        for raw in raw_sources:
            source = _mapping(raw, "source")
            source_id = _id(source.get("source_id"), "source_id")
            if source_id in source_ids:
                raise UpdateConfigError(f"duplicate source_id: {source_id}")
            source_ids.add(source_id)
            source_type = source.get("type")
            snapshot_id = _id(source.get("snapshot_id"), "snapshot_id")
            if source_type == "crestron-master-manifest":
                _exact(
                    source,
                    {
                        "source_id",
                        "type",
                        "manifest_url",
                        "snapshot_id",
                        "products",
                        "acquisition",
                    },
                    source_id,
                )
                manifest_url = _string(source.get("manifest_url"), "manifest_url")
                manifest = urlsplit(manifest_url)
                if manifest.scheme != "https" or not manifest.hostname:
                    raise UpdateConfigError("manifest_url must use HTTPS")
                acquisition = _acquisition_policy(source.get("acquisition"))
                products = _mapping(source.get("products"), "products")
                if not products:
                    raise UpdateConfigError("Crestron source requires products")
                for product_id, raw_policy in products.items():
                    if not isinstance(product_id, str) or not product_id.isdigit():
                        raise UpdateConfigError("Crestron product ID is invalid")
                    policy = _asset_policy(raw_policy, f"product {product_id}")
                    allowed_host = (
                        manifest.hostname
                        if acquisition["mode"] == "https"
                        else acquisition["host"]
                    )
                    _register_plan_policy(
                        policies,
                        source_id,
                        policy,
                        snapshot_id=snapshot_id,
                        acquisition=acquisition,
                        allowed_host=allowed_host,
                        metadata_extra={
                            "upstream_product_id": product_id,
                            "upstream_name": None,
                            "upstream_date": None,
                            "upstream_dependencies": None,
                        },
                    )
            elif source_type == "nuget-v3":
                _exact(
                    source,
                    {"source_id", "type", "flat_container", "snapshot_id", "packages"},
                    source_id,
                )
                flat_container = _string(source.get("flat_container"), "flat_container")
                parsed = urlsplit(flat_container)
                if parsed.scheme != "https" or not parsed.hostname:
                    raise UpdateConfigError("flat_container must use HTTPS")
                packages = source.get("packages")
                if not isinstance(packages, list) or not packages:
                    raise UpdateConfigError("NuGet source requires packages")
                for raw_package in packages:
                    package = _mapping(raw_package, "NuGet package")
                    if set(package) != {"package_id", "include_prerelease", "asset"}:
                        raise UpdateConfigError("NuGet package keys are invalid")
                    package_id = _string(package.get("package_id"), "package_id")
                    if not isinstance(package.get("include_prerelease"), bool):
                        raise UpdateConfigError("include_prerelease must be boolean")
                    policy = _asset_policy(package.get("asset"), f"NuGet {package_id}")
                    _register_plan_policy(
                        policies,
                        source_id,
                        policy,
                        snapshot_id=snapshot_id,
                        acquisition={"mode": "https"},
                        allowed_host=parsed.hostname,
                        metadata_extra={"nuget_package_id": package_id},
                    )
            else:
                raise UpdateConfigError(f"unsupported source type: {source_type!r}")

        observed = {(item.source_id, item.asset_id) for item in plan.candidates}
        if observed != set(policies):
            raise UpdateConfigError("frozen update plan does not match configured asset set")
        for candidate in plan.candidates:
            policy = policies[(candidate.source_id, candidate.asset_id)]
            parsed = urlsplit(candidate.source_uri)
            expected_scheme = "https" if candidate.acquisition["mode"] == "https" else "sftp"
            if (
                parsed.scheme != expected_scheme
                or not parsed.hostname
                or parsed.hostname.lower() != str(policy["allowed_host"]).lower()
            ):
                raise UpdateConfigError("frozen update plan source host violates source policy")
            if candidate.snapshot_id != policy["snapshot_id"]:
                raise UpdateConfigError("frozen update plan snapshot violates source policy")
            if dict(candidate.acquisition) != policy["acquisition"]:
                raise UpdateConfigError("frozen update plan acquisition violates source policy")
            for key in (
                "kind",
                "license_class",
                "distribution",
                "media_type",
                "compatibility",
            ):
                observed_value = (
                    dict(getattr(candidate, key) or {})
                    if key == "compatibility"
                    else getattr(candidate, key)
                )
                if observed_value != policy[key]:
                    raise UpdateConfigError(f"frozen update plan {key} violates source policy")
            filename = PurePosixPath(candidate.source_uri).name
            expected_path = _format_logical_path(
                policy["logical_path"], candidate.version, filename
            )
            if candidate.logical_path != expected_path:
                raise UpdateConfigError("frozen update plan logical path violates source policy")
            expected_metadata = dict(policy["metadata"])
            extras = policy["metadata_extra"]
            if set(candidate.metadata or {}) != set(expected_metadata) | set(extras):
                raise UpdateConfigError("frozen update plan metadata violates source policy")
            for key, value in expected_metadata.items():
                if candidate.metadata[key] != value:
                    raise UpdateConfigError("frozen update plan metadata violates source policy")
            for key, expected_value in extras.items():
                observed_value = candidate.metadata[key]
                if expected_value is not None and observed_value != expected_value:
                    raise UpdateConfigError("frozen update plan metadata violates source policy")

    def _crestron(
        self, source_id: str, config: Mapping[str, Any]
    ) -> list[AcquisitionCandidate]:
        expected = {
            "source_id",
            "type",
            "manifest_url",
            "snapshot_id",
            "products",
            "acquisition",
        }
        _exact(config, expected, source_id)
        snapshot_id = _id(config.get("snapshot_id"), "snapshot_id")
        manifest_url = config.get("manifest_url")
        if not isinstance(manifest_url, str):
            raise UpdateConfigError("manifest_url must be a string")
        products_config = _mapping(config.get("products"), "products")
        acquisition = _acquisition_policy(config.get("acquisition"))
        source = self.crestron_factory(manifest_url)
        products = {item.product_id: item for item in source.discover()}
        result: list[AcquisitionCandidate] = []
        for product_id, raw_policy in products_config.items():
            if product_id not in products:
                raise UpdateConfigError(f"upstream manifest no longer contains product {product_id}")
            policy = _asset_policy(raw_policy, f"product {product_id}")
            product = products[product_id]
            result.append(
                AcquisitionCandidate(
                    source_id,
                    snapshot_id,
                    policy["asset_id"],
                    product.version,
                    policy["kind"],
                    _format_logical_path(policy["logical_path"], product.version, product.filename),
                    (
                        source.download_url(product)
                        if acquisition["mode"] == "https"
                        else "sftp://"
                        + acquisition["host"]
                        + product.download_path
                    ),
                    policy["license_class"],
                    policy["distribution"],
                    policy["media_type"],
                    acquisition=acquisition,
                    expected_size=product.size_hint_bytes,
                    compatibility=policy["compatibility"],
                    metadata={
                        **policy["metadata"],
                        "upstream_product_id": product.product_id,
                        "upstream_name": product.name,
                        "upstream_date": product.date,
                        "upstream_dependencies": ",".join(
                            f"{item.product_id}>={item.minimum_version}"
                            for item in product.dependencies
                        ),
                    },
                )
            )
        return result

    def _nuget(
        self, source_id: str, config: Mapping[str, Any]
    ) -> list[AcquisitionCandidate]:
        expected = {"source_id", "type", "flat_container", "snapshot_id", "packages"}
        _exact(config, expected, source_id)
        snapshot_id = _id(config.get("snapshot_id"), "snapshot_id")
        flat_container = config.get("flat_container")
        if not isinstance(flat_container, str):
            raise UpdateConfigError("flat_container must be a string")
        raw_packages = config.get("packages")
        if not isinstance(raw_packages, list) or not raw_packages:
            raise UpdateConfigError("NuGet source requires packages")
        source = self.nuget_factory(flat_container=flat_container)
        result: list[AcquisitionCandidate] = []
        for raw_package in raw_packages:
            package = _mapping(raw_package, "NuGet package")
            if set(package) != {"package_id", "include_prerelease", "asset"}:
                raise UpdateConfigError("NuGet package keys are invalid")
            package_id = package.get("package_id")
            if not isinstance(package_id, str):
                raise UpdateConfigError("NuGet package_id must be a string")
            include_prerelease = package.get("include_prerelease")
            if not isinstance(include_prerelease, bool):
                raise UpdateConfigError("include_prerelease must be boolean")
            versions = source.versions(package_id)
            eligible = [
                version
                for version in versions
                if include_prerelease or "-" not in version
            ]
            if not eligible:
                raise UpdateConfigError(f"NuGet package has no eligible versions: {package_id}")
            version = eligible[-1]
            upstream = source.package(package_id, version)
            policy = _asset_policy(package.get("asset"), f"NuGet {package_id}")
            filename = PurePosixPath(upstream.package_url).name
            result.append(
                AcquisitionCandidate(
                    source_id,
                    snapshot_id,
                    policy["asset_id"],
                    version,
                    policy["kind"],
                    _format_logical_path(policy["logical_path"], version, filename),
                    upstream.package_url,
                    policy["license_class"],
                    policy["distribution"],
                    policy["media_type"],
                    acquisition={"mode": "https"},
                    compatibility=policy["compatibility"],
                    metadata={**policy["metadata"], "nuget_package_id": package_id},
                )
            )
        return result

    def apply(
        self,
        plan: UpdatePlan,
        store: AssetStore,
        staging_root: str | Path,
        *,
        secrets: SecretResolver | None = None,
        retries: int = 0,
        retry_delay_seconds: float = 5.0,
        sleep=time.sleep,
        events: list[dict[str, Any]] | None = None,
    ) -> tuple[AssetSnapshot, ...]:
        """Import unpromoted snapshots, restarting interrupted transfers from the beginning."""

        staging = Path(staging_root).expanduser().absolute()
        if staging.is_symlink():
            raise SourceError("staging root must not be a symlink")
        staging.mkdir(parents=True, exist_ok=True)
        imported: dict[str, list[AssetRef]] = {}
        for index, candidate in enumerate(plan.candidates):
            try:
                existing_descriptor = store.get_asset(candidate.asset_id, candidate.version)
            except AssetNotFoundError:
                existing_descriptor = None
            if existing_descriptor is not None:
                _assert_existing_candidate(store, existing_descriptor, candidate)
                imported.setdefault(candidate.snapshot_id, []).append(
                    AssetRef(
                        existing_descriptor.asset_id,
                        existing_descriptor.version,
                        existing_descriptor.sha256,
                    )
                )
                continue
            filename = PurePosixPath(candidate.source_uri).name
            if not filename:
                raise SourceError("candidate source has no filename")
            destination = staging / f"{index:04d}-{filename}"
            if destination.exists():
                raise SourceError(f"staging destination already exists: {destination.name}")
            try:
                mode = candidate.acquisition.get("mode")
                if mode == "https":
                    host = urlsplit(candidate.source_uri).hostname
                    if not host:
                        raise SourceError("HTTPS candidate has no host")
                    self.http_factory(HttpPolicy((host,))).download(
                        candidate.source_uri,
                        destination,
                    )
                elif mode == "sftp":
                    if secrets is None:
                        raise SourceError("SFTP acquisition requires a secret resolver")
                    parsed = urlsplit(candidate.source_uri)
                    source = self.sftp_factory(
                        candidate.acquisition["host"],
                        port=int(candidate.acquisition.get("port", "22")),
                        host_key_sha256=candidate.acquisition["host_key_sha256"],
                        credentials=SftpCredentialRefs(
                            candidate.acquisition["username_ref"],
                            candidate.acquisition["password_ref"],
                        ),
                        secrets=secrets,
                    )
                    for attempt in range(retries + 1):
                        try:
                            source.download(parsed.path, destination)
                            break
                        except TransientSourceError as exc:
                            destination.unlink(missing_ok=True)
                            if events is not None:
                                events.append({"event": "retry", "asset_id": candidate.asset_id,
                                               "attempt": attempt + 1, "reason": str(exc)[:200]})
                            if attempt == retries:
                                raise
                            sleep(retry_delay_seconds * (2 ** attempt))
                    if events is not None:
                        events.append({"event": "downloaded", "asset_id": candidate.asset_id,
                                       "version": candidate.version, "attempts": attempt + 1})
                else:
                    raise SourceError(f"unsupported acquisition mode: {mode}")
                if candidate.expected_size is not None:
                    try:
                        observed_size = destination.stat().st_size
                    except OSError as exc:
                        raise SourceError("candidate download did not produce a regular file") from exc
                    if not _matches_size_hint(observed_size, candidate.expected_size):
                        raise SourceError(
                            "candidate size is outside discovery-metadata tolerance: "
                            f"expected {candidate.expected_size}, observed {observed_size}"
                        )
                descriptor = store.import_file(
                    destination,
                    asset_id=candidate.asset_id,
                    version=candidate.version,
                    kind=candidate.kind,
                    logical_path=candidate.logical_path,
                    source_uri=candidate.source_uri,
                    license_class=candidate.license_class,
                    distribution=candidate.distribution,
                    media_type=candidate.media_type,
                    compatibility=candidate.compatibility,
                    metadata=candidate.metadata,
                )
            finally:
                destination.unlink(missing_ok=True)
            imported.setdefault(candidate.snapshot_id, []).append(
                AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
            )
        versions = plan.snapshot_versions()
        snapshots: list[AssetSnapshot] = []
        for snapshot_id, references in sorted(imported.items()):
            version = versions[snapshot_id]
            expected_references = tuple(
                sorted(references, key=lambda item: (item.asset_id, item.version))
            )
            try:
                existing_snapshot = store.get_snapshot(snapshot_id, version)
            except AssetNotFoundError:
                existing_snapshot = None
            if existing_snapshot is not None:
                if existing_snapshot.assets != expected_references:
                    raise AssetConflictError(
                        f"existing update snapshot content disagrees: {snapshot_id}@{version}"
                    )
                snapshots.append(existing_snapshot)
                continue
            snapshot = AssetSnapshot(
                snapshot_id,
                version,
                expected_references,
                state="candidate",
            )
            store.create_snapshot(snapshot)
            snapshots.append(snapshot)
        return tuple(snapshots)


def load_source_config(path: str | Path) -> Mapping[str, Any]:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > 4 * 1024 * 1024:
        raise UpdateConfigError("source config must be a bounded regular non-symlink file")
    try:
        value = json.loads(candidate.read_bytes(), object_pairs_hook=_unique_json)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise UpdateConfigError(f"source config is invalid JSON: {exc}") from exc
    return _mapping(value, "source config")


def load_update_plan(path: str | Path) -> UpdatePlan:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > 8 * 1024 * 1024:
        raise UpdateConfigError("update plan must be a bounded regular non-symlink file")
    try:
        value = json.loads(candidate.read_bytes(), object_pairs_hook=_unique_json)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise UpdateConfigError(f"update plan is invalid JSON: {exc}") from exc
    return UpdatePlan.from_dict(_mapping(value, "update plan"))


def _asset_policy(value: object, label: str) -> dict[str, Any]:
    policy = _mapping(value, label)
    expected = {
        "asset_id",
        "kind",
        "logical_path",
        "license_class",
        "distribution",
        "media_type",
        "compatibility",
        "metadata",
    }
    _exact(policy, expected, label)
    result = dict(policy)
    result["asset_id"] = _id(policy.get("asset_id"), "asset_id")
    for key in ("kind", "logical_path", "license_class", "distribution", "media_type"):
        if not isinstance(policy.get(key), str) or not policy[key]:
            raise UpdateConfigError(f"{label}.{key} must be a string")
    result["compatibility"] = _string_map(policy.get("compatibility"), "compatibility")
    result["metadata"] = _string_map(policy.get("metadata"), "metadata")
    return result


def _acquisition_policy(value: object) -> dict[str, str]:
    policy = _mapping(value, "acquisition")
    mode = policy.get("mode")
    if mode == "https":
        _exact(policy, {"mode"}, "HTTPS acquisition")
        return {"mode": "https"}
    if mode == "sftp":
        expected = {
            "mode",
            "host",
            "port",
            "host_key_sha256",
            "username_ref",
            "password_ref",
        }
        _exact(policy, expected, "SFTP acquisition")
        result = {key: str(policy[key]) for key in expected}
        if not result["port"].isdigit() or not 1 <= int(result["port"]) <= 65535:
            raise UpdateConfigError("SFTP acquisition port is invalid")
        SftpCredentialRefs(result["username_ref"], result["password_ref"])
        return result
    raise UpdateConfigError("acquisition mode must be https or sftp")


def _format_logical_path(template: str, version: str, filename: str) -> str:
    try:
        value = template.format(version=version, filename=filename)
    except (KeyError, ValueError) as exc:
        raise UpdateConfigError("logical_path template uses unsupported fields") from exc
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts) or "\\" in value:
        raise UpdateConfigError("logical_path template resolves outside the asset root")
    return value


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise UpdateConfigError(f"{label} must be an object")
    return value


def _exact(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    if set(value) != expected:
        raise UpdateConfigError(f"{label} contains unknown/missing keys")


def _id(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,191}", value):
        raise UpdateConfigError(f"{label} is invalid")
    return value


def _string_map(value: object, label: str) -> dict[str, str]:
    mapping = _mapping(value, label)
    if any(not isinstance(item, str) for item in mapping.values()):
        raise UpdateConfigError(f"{label} values must be strings")
    return dict(mapping)


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise UpdateConfigError(f"duplicate source-config key: {key}")
        result[key] = value
    return result


def _version(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}", value):
        raise UpdateConfigError("candidate version is invalid")
    return value


def _token(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value):
        raise UpdateConfigError(f"candidate {label} is invalid")
    return value


def _string(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or any(character in value for character in "\x00\r\n")
    ):
        raise UpdateConfigError(f"candidate {label} is invalid")
    return value


def _logical_path(value: object) -> str:
    value = _string(value, "logical_path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts) or "\\" in value:
        raise UpdateConfigError("candidate logical_path escapes the asset root")
    return value


def _assert_existing_candidate(
    store: AssetStore, descriptor, candidate: AcquisitionCandidate
) -> None:
    expected = {
        "kind": candidate.kind,
        "logical_path": candidate.logical_path,
        "source_uri": candidate.source_uri,
        "license_class": candidate.license_class,
        "distribution": candidate.distribution,
        "media_type": candidate.media_type,
        "compatibility": dict(candidate.compatibility or {}),
        "metadata": dict(candidate.metadata or {}),
    }
    observed = {
        "kind": descriptor.kind,
        "logical_path": descriptor.logical_path,
        "source_uri": descriptor.source_uri,
        "license_class": descriptor.license_class,
        "distribution": descriptor.distribution,
        "media_type": descriptor.media_type,
        "compatibility": dict(descriptor.compatibility),
        "metadata": dict(descriptor.metadata),
    }
    if observed != expected:
        raise AssetConflictError(
            f"existing asset policy disagrees with update plan: {candidate.asset_id}@{candidate.version}"
        )
    blob = store.blob_path(descriptor.sha256)
    if blob.is_symlink() or not blob.is_file():
        raise AssetConflictError(
            f"existing asset blob is absent/unsafe: {candidate.asset_id}@{candidate.version}"
        )
    digest = sha256()
    size = 0
    with blob.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    if digest.hexdigest() != descriptor.sha256 or size != descriptor.size:
        raise AssetConflictError(
            f"existing asset blob failed integrity: {candidate.asset_id}@{candidate.version}"
        )
    if candidate.expected_size is not None and not _matches_size_hint(
        descriptor.size, candidate.expected_size
    ):
        raise AssetConflictError(
            f"existing asset size disagrees with update plan: {candidate.asset_id}@{candidate.version}"
        )


def _matches_size_hint(observed: int, expected: int) -> bool:
    # Master Installer reports decimal sizes with units. Only the download hash identifies the exact bytes.
    tolerance = max(1, min(4 * 1024 * 1024, expected // 20))
    return abs(observed - expected) <= tolerance


def _register_plan_policy(
    policies: dict[tuple[str, str], dict[str, Any]],
    source_id: str,
    policy: Mapping[str, Any],
    *,
    snapshot_id: str,
    acquisition: Mapping[str, str],
    allowed_host: str,
    metadata_extra: Mapping[str, str | None],
) -> None:
    key = (source_id, policy["asset_id"])
    if key in policies:
        raise UpdateConfigError("source config contains duplicate asset policy identity")
    policies[key] = {
        **policy,
        "compatibility": dict(policy["compatibility"]),
        "metadata": dict(policy["metadata"]),
        "snapshot_id": snapshot_id,
        "acquisition": dict(acquisition),
        "allowed_host": allowed_host,
        "metadata_extra": dict(metadata_extra),
    }
