from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from typing import Mapping

from simplwin_assets.models import AssetSnapshot, canonical_json
from simplwin_assets.store import AssetStore, AssetStoreError
from smw_parser.bounded_io import BoundedReadError, read_verified

from .cfg import (
    CfgDocument,
    CfgDocumentationPolicy,
    CfgLimits,
    DEFAULT_CFG_LIMITS,
    STRICT_DOCUMENTATION,
    parse_cfg,
)
from .records import (
    DEFAULT_LIMITS,
    DatasetError,
    RecordDocument,
    RecordLimits,
    parse_records,
)


SYMLIB_ROLE = "symlib"
IODEV_ROLE = "iodev"
SYMLIB2_ROLE = "symlib2"

CVT_CONFIG_ROLE = "cvt-config"
INS_BASE_ROLE = "ins-base"
OUTS_BASE_ROLE = "outs-base"
PARM_BASE_ROLE = "parm-base"
INS_G5_ROLE = "ins-g5"
OUTS_G5_ROLE = "outs-g5"
PARM_G5_ROLE = "parm-g5"
INS_G6_ROLE = "ins-g6"
OUTS_G6_ROLE = "outs-g6"
PARM_G6_ROLE = "parm-g6"

REQUIRED_ROLES: Mapping[str, str] = {
    SYMLIB_ROLE: "Programming/symlib.tio",
    IODEV_ROLE: "Programming/iodev.tio",
}
OPTIONAL_ROLES: Mapping[str, str] = {
    SYMLIB2_ROLE: "Programming/symlib2.tio",
}
# outs-g5 and outs-g6 share one byte-identical blob; nothing may key a role on its blob digest alone.
CFG_ROLES: Mapping[str, str] = {
    CVT_CONFIG_ROLE: "Programming/cfg/cmcvtbin.cfg",
    INS_BASE_ROLE: "Programming/cfg/COMPINS.CFG",
    OUTS_BASE_ROLE: "Programming/cfg/COMPOUTS.CFG",
    PARM_BASE_ROLE: "Programming/cfg/COMPPARM.CFG",
    INS_G5_ROLE: "Programming/cfg/rlcpins.cfg",
    OUTS_G5_ROLE: "Programming/cfg/rlcpouts.cfg",
    PARM_G5_ROLE: "Programming/cfg/rlcpparm.cfg",
    INS_G6_ROLE: "Programming/cfg/LogosIns.cfg",
    OUTS_G6_ROLE: "Programming/cfg/LogosOuts.cfg",
    PARM_G6_ROLE: "Programming/cfg/LogosParm.cfg",
}
CFG_METHOD_ROLES: tuple[str, ...] = (
    INS_BASE_ROLE,
    OUTS_BASE_ROLE,
    PARM_BASE_ROLE,
    INS_G5_ROLE,
    OUTS_G5_ROLE,
    PARM_G5_ROLE,
    INS_G6_ROLE,
    OUTS_G6_ROLE,
    PARM_G6_ROLE,
)
TIO_ROLES: tuple[str, ...] = (SYMLIB_ROLE, IODEV_ROLE, SYMLIB2_ROLE)
DATASET_ROLES: tuple[str, ...] = (*TIO_ROLES, CVT_CONFIG_ROLE, *CFG_METHOD_ROLES)

DATASET_SNAPSHOT_SCHEMA = "simplwin.dataset-snapshot/v1"
DATASET_SNAPSHOT_REPORT_FIELDS = frozenset(
    {
        "schema_version",
        "snapshot_id",
        "snapshot_version",
        "snapshot_state",
        "snapshot_sha256",
        "declared_release",
        "validation",
        "assets",
    }
)
DATASET_VALIDATION_REPORT_FIELDS = frozenset(
    {"sha256", "validated_utc", "gates"}
)
DATASET_ASSET_REPORT_FIELDS = frozenset(
    {
        "role",
        "asset_id",
        "asset_version",
        "logical_path",
        "sha256",
        "byte_count",
    }
)

def _documentation_key(policy: CfgDocumentationPolicy) -> str:
    digest = sha256(b"simplwin.cfg-doc-policy/v1")
    for entry in sorted((entry.kind, entry.sha256) for entry in policy.entries):
        digest.update(b"\x1f")
        digest.update(entry[0].encode("ascii"))
        digest.update(b"\x1f")
        digest.update(entry[1].encode("ascii"))
    return digest.hexdigest()


RELEASE_COMPATIBILITY_KEY = "release"
_RELEASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Database versions, which only the installation's registry states.
CRESTRON_DATABASE_KEY = "crestron-database"
DEVICE_DATABASE_KEY = "device-database"
BOOT_DEVICE_DATABASE_KEY = "boot-device-database"
SOURCE_ENVIRONMENT_VERSION_KEY = "source-environment-version"
INCLUDE_DAT_VERSION_KEY = "include-dat-version"
ARCHIVE_WRITER_VERSION_KEY = "archive-writer-version"
SNIPPET_LISTS_KEY = "snippet-lists"
_DOTTED_VERSION = re.compile(r"^[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}$")

VALIDATION_SCHEMA = "simplwin.asset-validation/v1"
REQUIRED_VALIDATION_GATES: tuple[str, ...] = ("integrity", "provenance", "license")
ACCEPTED_VALIDATION_RESULTS = frozenset({"passed", "not-applicable"})
REFUSED_SNAPSHOT_STATES = frozenset({"retired"})
MAX_VALIDATION_GATES = 64

_GATE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_TIMESTAMP = re.compile(r"^[0-9T:+.Z-]{1,64}$")


class DatasetSnapshotError(DatasetError):
    """A snapshot could not supply verified dataset roles."""


@dataclass(frozen=True, slots=True)
class DatasetAsset:
    role: str
    asset_id: str
    asset_version: str
    logical_path: str
    sha256: str
    byte_count: int

    def report(self) -> dict[str, object]:
        return checked_report(
            {
                "role": self.role,
                "asset_id": self.asset_id,
                "asset_version": self.asset_version,
                "logical_path": self.logical_path,
                "sha256": self.sha256,
                "byte_count": self.byte_count,
            },
            DATASET_ASSET_REPORT_FIELDS,
            "dataset asset",
        )


def checked_report(
    report: dict[str, object],
    allowed: frozenset[str],
    label: str,
) -> dict[str, object]:
    """Validate report fields unconditionally because assertions can be disabled."""

    if set(report) != set(allowed):
        raise DatasetSnapshotError(f"{label} report field set drifted")
    return report


def _role_for_path(logical_path: str) -> str | None:
    folded = logical_path.casefold()
    for role, expected in (
        *REQUIRED_ROLES.items(),
        *OPTIONAL_ROLES.items(),
        *CFG_ROLES.items(),
    ):
        if folded == expected.casefold():
            return role
    return None


def _sanitized_validation(
    report: object,
    snapshot_digest: str,
) -> dict[str, object]:
    if not isinstance(report, Mapping):
        raise DatasetSnapshotError("snapshot has no immutable validation report")
    if report.get("schema_version") != VALIDATION_SCHEMA:
        raise DatasetSnapshotError("validation report has an unsupported schema")
    if report.get("snapshot_sha256") != snapshot_digest:
        raise DatasetSnapshotError(
            "validation report is bound to a different snapshot digest"
        )
    gates = report.get("gates")
    if not isinstance(gates, Mapping) or not gates:
        raise DatasetSnapshotError("validation report declares no gates")
    if len(gates) > MAX_VALIDATION_GATES:
        raise DatasetSnapshotError("validation report declares too many gates")
    for name, result in gates.items():
        if not isinstance(name, str) or not _GATE.fullmatch(name):
            raise DatasetSnapshotError("validation gate name is not normalized")
        if result not in ACCEPTED_VALIDATION_RESULTS:
            raise DatasetSnapshotError(f"validation gate {name} is not accepted")
    missing = sorted(set(REQUIRED_VALIDATION_GATES) - set(gates))
    if missing:
        raise DatasetSnapshotError(
            "validation report is missing required gates: " + ", ".join(missing)
        )
    validated_utc = report.get("validated_utc")
    if not isinstance(validated_utc, str) or not _TIMESTAMP.fullmatch(validated_utc):
        raise DatasetSnapshotError("validation report has no usable timestamp")
    return checked_report(
        {
            "sha256": sha256(canonical_json(dict(report))).hexdigest(),
            "validated_utc": validated_utc,
            "gates": dict(sorted(gates.items())),
        },
        DATASET_VALIDATION_REPORT_FIELDS,
        "dataset validation",
    )


def _declared_release(snapshot: AssetSnapshot) -> str | None:
    value = snapshot.compatibility.get(RELEASE_COMPATIBILITY_KEY)
    if value is None:
        return None
    if not _RELEASE.fullmatch(value):
        raise DatasetSnapshotError("snapshot declares a malformed release token")
    return value


def installation_version(value: str, key: str) -> str:
    if not _DOTTED_VERSION.fullmatch(value):
        raise DatasetSnapshotError(f"snapshot declares a malformed {key} version")
    return value


def _declared_version(snapshot: AssetSnapshot, key: str, *, allow_empty: bool = False) -> str | None:
    value = snapshot.compatibility.get(key)
    return value if value is None or (allow_empty and value == "") else installation_version(value, key)


def _snippet_lists(snapshot: AssetSnapshot) -> tuple[str, ...] | None:
    value = snapshot.compatibility.get(SNIPPET_LISTS_KEY)
    if value is None:
        return None
    try:
        groups = json.loads(value)
    except (ValueError, RecursionError) as exc:
        raise DatasetSnapshotError("invalid snippet-lists declaration") from exc
    return snippet_entries(groups)


def snippet_entries(groups: object) -> tuple[str, ...]:
    if not isinstance(groups, list) or len(groups) != 2 or not all(isinstance(group, list) for group in groups):
        raise DatasetSnapshotError("snippet-lists requires the ordered symbol and device lists")
    result = []
    for group in groups:
        for item in group:
            if (not isinstance(item, list) or len(item) != 2 or not all(isinstance(v, str) for v in item)
                    or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9 _.-]{0,250}", item[0])
                    or not _DOTTED_VERSION.fullmatch(item[1])):
                raise DatasetSnapshotError("snippet-lists requires a filename and version for each entry")
            result.append(" ".join(item))
    return tuple(result)


class DatasetSnapshot:
    def __init__(
        self,
        store: AssetStore,
        snapshot: AssetSnapshot,
        *,
        limits: RecordLimits = DEFAULT_LIMITS,
        cfg_limits: CfgLimits = DEFAULT_CFG_LIMITS,
        expected_snapshot_sha256: str | None = None,
        verified: Mapping[str, bytes] | None = None,
    ) -> None:
        """`verified` maps SHA-256 digests to bytes the caller has already checked against them."""

        if not isinstance(snapshot, AssetSnapshot):
            raise DatasetSnapshotError("snapshot must be an AssetSnapshot")
        if not isinstance(cfg_limits, CfgLimits):
            raise DatasetSnapshotError("cfg_limits must be a CfgLimits")
        self._store = store
        self._snapshot = snapshot
        self._limits = limits
        self._cfg_limits = cfg_limits
        self._cfg_cache: dict[tuple[str, str, str, tuple[int, ...], str], CfgDocument] = {}
        self._verified = verified or {}
        payload = canonical_json(snapshot.to_dict())
        self._digest = sha256(payload).hexdigest()
        if (
            expected_snapshot_sha256 is not None
            and expected_snapshot_sha256 != self._digest
        ):
            raise DatasetSnapshotError("snapshot canonical digest drift")
        self._require_registered(payload)
        if snapshot.state in REFUSED_SNAPSHOT_STATES:
            raise DatasetSnapshotError(
                f"snapshot state {snapshot.state} is refused for dataset loading"
            )
        self._validation = _sanitized_validation(
            self._registered_validation(), self._digest
        )
        self._declared_release = _declared_release(snapshot)
        self._declared_databases = (
            _declared_version(snapshot, CRESTRON_DATABASE_KEY),
            _declared_version(snapshot, DEVICE_DATABASE_KEY),
        )
        self.archive_writer_version = _declared_version(snapshot, ARCHIVE_WRITER_VERSION_KEY)
        self._host_versions = (
            _declared_version(snapshot, SOURCE_ENVIRONMENT_VERSION_KEY),
            _declared_version(snapshot, INCLUDE_DAT_VERSION_KEY),
            _declared_version(snapshot, BOOT_DEVICE_DATABASE_KEY, allow_empty=True),
        )
        self.snippets = _snippet_lists(snapshot)
        self._assets = self._resolve()
        # Validate every role at open so an unread role cannot hide a bad snapshot.
        for role in self._assets:
            self._verify_blob(role)

    @classmethod
    def open(
        cls,
        root: str | Path,
        snapshot_id: str,
        version: str,
        *,
        limits: RecordLimits = DEFAULT_LIMITS,
        cfg_limits: CfgLimits = DEFAULT_CFG_LIMITS,
        expected_snapshot_sha256: str | None = None,
    ) -> "DatasetSnapshot":
        try:
            store = AssetStore(root, read_only=True)
            snapshot = store.get_snapshot(snapshot_id, version)
        except AssetStoreError as exc:
            raise DatasetSnapshotError(f"asset store refused access: {exc}") from exc
        return cls(
            store,
            snapshot,
            limits=limits,
            cfg_limits=cfg_limits,
            expected_snapshot_sha256=expected_snapshot_sha256,
        )

    def _require_registered(self, payload: bytes) -> None:
        try:
            registered = self._store.get_snapshot(
                self._snapshot.snapshot_id, self._snapshot.version
            )
        except AssetStoreError as exc:
            raise DatasetSnapshotError(
                f"snapshot is not registered in this asset store: {exc}"
            ) from exc
        if canonical_json(registered.to_dict()) != payload:
            raise DatasetSnapshotError(
                "snapshot does not match the registered immutable snapshot"
            )

    def _registered_validation(self) -> object:
        try:
            return self._store.validation_report(
                self._snapshot.snapshot_id, self._snapshot.version
            )
        except AssetStoreError as exc:
            raise DatasetSnapshotError(
                f"asset store refused the validation report: {exc}"
            ) from exc

    def _resolve(self) -> dict[str, DatasetAsset]:
        found: dict[str, DatasetAsset] = {}
        for reference in self._snapshot.assets:
            try:
                descriptor = self._store.get_asset(
                    reference.asset_id, reference.version
                )
            except AssetStoreError as exc:
                raise DatasetSnapshotError(
                    f"snapshot references an unavailable asset: {exc}"
                ) from exc
            role = _role_for_path(descriptor.logical_path)
            if role is None:
                continue
            if descriptor.sha256 != reference.sha256:
                raise DatasetSnapshotError(
                    f"descriptor digest drift for role {role}"
                )
            if role in found:
                raise DatasetSnapshotError(
                    f"snapshot supplies more than one asset for role {role}"
                )
            found[role] = DatasetAsset(
                role=role,
                asset_id=descriptor.asset_id,
                asset_version=descriptor.version,
                logical_path=descriptor.logical_path,
                sha256=descriptor.sha256,
                byte_count=descriptor.size,
            )
        missing = [role for role in REQUIRED_ROLES if role not in found]
        if missing:
            raise DatasetSnapshotError(
                "snapshot is missing required dataset roles: " + ", ".join(missing)
            )
        return {role: found[role] for role in DATASET_ROLES if role in found}

    def _verify_blob(self, role: str) -> Path:
        asset = self._assets[role]
        blob = self._store.blob_path(asset.sha256)
        try:
            info = os.lstat(blob)
        except OSError as exc:
            raise DatasetSnapshotError(
                f"role {role} has no readable blob: {exc.strerror}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise DatasetSnapshotError(
                f"role {role} blob must be a regular non-symlink file"
            )
        if info.st_size != asset.byte_count:
            raise DatasetSnapshotError(f"role {role} blob size disagrees with metadata")
        return blob

    @property
    def snapshot_id(self) -> str:
        return self._snapshot.snapshot_id

    @property
    def snapshot_version(self) -> str:
        return self._snapshot.version

    @property
    def snapshot_state(self) -> str:
        return self._snapshot.state

    @property
    def snapshot_sha256(self) -> str:
        return self._digest

    @property
    def declared_release(self) -> str | None:
        return self._declared_release

    @property
    def declared_databases(self) -> tuple[str | None, str | None]:
        """The installation's Crestron and device database versions, as declared."""

        return self._declared_databases

    @property
    def host_versions(self) -> tuple[str | None, str | None, str | None]:
        """The source environment, include archive and boot device database supplied by the host."""

        return self._host_versions

    @property
    def validation(self) -> dict[str, object]:
        report = dict(self._validation)
        report["gates"] = dict(self._validation["gates"])  # type: ignore[arg-type]
        return report

    @property
    def limits(self) -> RecordLimits:
        return self._limits

    @property
    def cfg_limits(self) -> CfgLimits:
        return self._cfg_limits

    def roles(self) -> tuple[str, ...]:
        return tuple(self._assets)

    def has_role(self, role: str) -> bool:
        return role in self._assets

    def asset(self, role: str) -> DatasetAsset:
        try:
            return self._assets[role]
        except KeyError:
            raise DatasetSnapshotError(f"snapshot has no role {role!r}") from None

    def read_bytes(self, role: str) -> bytes:
        """Recheck identity on every read of a blob, which can be replaced after opening the snapshot."""

        asset = self.asset(role)
        ceiling = (
            self._cfg_limits.max_bytes
            if role in CFG_ROLES
            else self._limits.max_bytes
        )
        if asset.byte_count > ceiling:
            raise DatasetSnapshotError(
                f"role {role} exceeds the configured byte ceiling "
                f"({asset.byte_count} > {ceiling})"
            )
        data = self._verified.get(asset.sha256)
        if data is not None and len(data) == asset.byte_count:
            return data
        blob = self._verify_blob(role)
        try:
            return read_verified(
                blob,
                expected_bytes=asset.byte_count,
                expected_sha256=asset.sha256,
                maximum=ceiling,
            )
        except BoundedReadError as exc:
            raise DatasetSnapshotError(
                f"role {role} blob failed verification: {exc}"
            ) from exc
        except OSError as exc:
            # Report only the OS reason, never the blob path: the blob may have changed since _verify_blob.
            raise DatasetSnapshotError(
                f"role {role} blob failed verification: {exc.strerror}"
            ) from exc

    def load(self, role: str) -> RecordDocument:
        asset = self.asset(role)
        if role in CFG_ROLES:
            raise DatasetSnapshotError(
                f"role {role} is a CFG role and must be read with load_cfg"
            )
        document = parse_records(self.read_bytes(role), limits=self._limits)
        if document.sha256 != asset.sha256 or document.byte_count != asset.byte_count:
            raise DatasetSnapshotError(f"role {role} content identity drift")
        return document

    def load_cfg(
        self,
        role: str,
        *,
        documentation: CfgDocumentationPolicy = STRICT_DOCUMENTATION,
    ) -> CfgDocument:
        """Include policy and limits in the cache key so a permissive parse cannot satisfy a stricter caller."""

        asset = self.asset(role)
        if role not in CFG_ROLES:
            raise DatasetSnapshotError(f"role {role} is not a CFG role")
        key = (
            self._digest,
            role,
            asset.sha256,
            self._cfg_limits_key(),
            _documentation_key(documentation),
        )
        data = self.read_bytes(role)
        cached = self._cfg_cache.get(key)
        if cached is not None:
            return cached
        document = parse_cfg(
            data,
            limits=self._cfg_limits,
            documentation=documentation,
        )
        if document.sha256 != asset.sha256 or document.byte_count != asset.byte_count:
            raise DatasetSnapshotError(f"role {role} content identity drift")
        self._cfg_cache[key] = document
        return document

    def _cfg_limits_key(self) -> tuple[int, ...]:
        limits = self._cfg_limits
        return (
            limits.max_bytes,
            limits.max_physical_lines,
            limits.max_line_bytes,
            limits.max_methods,
            limits.max_statements_per_method,
            limits.max_statements,
            limits.max_sections,
            limits.max_fields_per_section,
            limits.max_expression_depth,
            limits.max_qualifiers,
            limits.max_left_components,
        )

    def report(self) -> dict[str, object]:
        return checked_report(
            {
                "schema_version": DATASET_SNAPSHOT_SCHEMA,
                "snapshot_id": self.snapshot_id,
                "snapshot_version": self.snapshot_version,
                "snapshot_state": self.snapshot_state,
                "snapshot_sha256": self._digest,
                "declared_release": self._declared_release,
                "validation": self.validation,
                "assets": [self._assets[role].report() for role in self._assets],
            },
            DATASET_SNAPSHOT_REPORT_FIELDS,
            "dataset snapshot",
        )
