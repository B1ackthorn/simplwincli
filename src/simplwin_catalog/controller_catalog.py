from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from types import MappingProxyType
import unicodedata
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from simplwin_assets.models import (
    AssetContractError,
    canonical_json,
    require_digest,
    require_identifier,
    require_token,
    require_version,
)
from simplwin_assets.store import AssetStore

if TYPE_CHECKING:
    from simplwin_project.contracts import ProjectLock


CATALOG_SCHEMA_VERSION = "simplwin.controller-catalog/v1"
CONTROLLER_CATALOG_KIND = "controller-catalog"
DEFAULT_CONTROLLER_CATALOG_ROLE = "device-database"
DIFF_SCHEMA_VERSION = "simplwin.controller-catalog-diff/v1"
MAX_CATALOG_BYTES = 256 * 1024 * 1024
MAX_TEXT_FIELD_BYTES = 65536
MAX_SEARCH_LIMIT = 1000
MAX_QUERY_BYTES = 4096
MAX_RECORDS_PER_ROLE = 2_000_000
MAX_TOTAL_RECORDS = 5_000_000
MAX_SAFE_COUNTER = (1 << 53) - 1
INT32_MIN = -(1 << 31)
INT32_MAX = (1 << 31) - 1
JET_GENERATIONS = frozenset({"jet3", "jet4"})
_NOFOLLOW_FLAG = getattr(os, "O_NOFOLLOW", 0)


class ControllerCatalogError(RuntimeError):
    pass


class ControllerCatalogNotFoundError(ControllerCatalogError):
    pass


class ControllerCatalogAmbiguityError(ControllerCatalogError):
    pass


class ControllerCatalogMalformedError(ControllerCatalogError):
    pass


class ReferenceIntegrityError(ControllerCatalogError):
    pass


def _identity_key(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _validate_query_text(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ControllerCatalogError(f"{label} must be a string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ControllerCatalogError(f"{label} contains invalid Unicode") from exc
    if len(encoded) > MAX_QUERY_BYTES:
        raise ControllerCatalogError(f"{label} exceeds its byte ceiling")
    if any(unicodedata.category(ch) in {"Cc", "Cs"} for ch in value):
        raise ControllerCatalogError(f"{label} must not contain a control character")
    return value


def _stable_read(path: Path, max_bytes: int, error_cls: type[Exception], label: str) -> bytes:
    try:
        # Windows has no O_NOFOLLOW: refuse a link by name, then confirm the opened file is that name.
        named = None if _NOFOLLOW_FLAG else os.lstat(path)
        if named is not None and not stat.S_ISREG(named.st_mode):
            raise OSError("not a regular file")
        fd = os.open(os.fspath(path), os.O_RDONLY | _NOFOLLOW_FLAG | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise error_cls(f"{label} must be a regular non-symlink file") from exc
    try:
        pre = os.fstat(fd)
        if not stat.S_ISREG(pre.st_mode) or (named is not None and not os.path.samestat(named, pre)):
            raise error_cls(f"{label} must be a regular non-symlink file")
        if pre.st_size > max_bytes:
            raise error_cls(f"{label} exceeds its byte ceiling")
        remaining = pre.st_size
        chunks: list[bytes] = []
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                raise error_cls(f"{label} ended before its declared length")
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        post = os.fstat(fd)
        if (
            pre.st_dev,
            pre.st_ino,
            pre.st_size,
            pre.st_mtime_ns,
            pre.st_ctime_ns,
        ) != (
            post.st_dev,
            post.st_ino,
            post.st_size,
            post.st_mtime_ns,
            post.st_ctime_ns,
        ):
            raise error_cls(f"{label} changed while being read")
        return payload
    finally:
        os.close(fd)


@dataclass(frozen=True)
class FieldSpec:
    name: str
    kind: str
    nullable: bool
    is_key: bool = False


@dataclass(frozen=True)
class RoleSpec:
    name: str
    fields: tuple[FieldSpec, ...]
    key_fields: tuple[str, ...]

    @property
    def field_names(self) -> tuple[str, ...]:
        return tuple(field.name for field in self.fields)


ROLE_SPECS: tuple[RoleSpec, ...] = (
    RoleSpec(
        "device_families",
        (
            FieldSpec("family_id", "integer", False, is_key=True),
            FieldSpec("name", "text", True),
            FieldSpec("description", "text", True),
            FieldSpec("default_type_id", "integer", True),
        ),
        ("family_id",),
    ),
    RoleSpec(
        "device_types",
        (
            FieldSpec("type_id", "integer", False, is_key=True),
            FieldSpec("family_id", "integer", True),
            FieldSpec("name", "text", True),
            FieldSpec("caption", "text", True),
            FieldSpec("description", "text", True),
        ),
        ("type_id",),
    ),
    RoleSpec(
        "models",
        (
            FieldSpec("model_id", "integer", False, is_key=True),
            FieldSpec("type_id", "integer", True),
            FieldSpec("make_id", "integer", True),
            FieldSpec("name", "text", True),
            FieldSpec("discontinued", "boolean", True),
            FieldSpec("hidden", "boolean", True),
        ),
        ("model_id",),
    ),
    RoleSpec(
        "control_formats",
        (
            FieldSpec("control_format_id", "integer", False, is_key=True),
            FieldSpec("name", "text", True),
            FieldSpec("description", "text", True),
            FieldSpec("io_device_code", "integer", True),
            FieldSpec("common", "boolean", True),
        ),
        ("control_format_id",),
    ),
    RoleSpec(
        "control_entries",
        (
            FieldSpec("control_entry_id", "integer", False, is_key=True),
            FieldSpec("model_id", "integer", True),
            FieldSpec("name", "text", True),
            FieldSpec("quantity", "integer", True),
            FieldSpec("control_format_id", "integer", True),
            FieldSpec("logic_module", "text", True),
            FieldSpec("remote_logic_module", "text", True),
            FieldSpec("release_version", "text", True),
            FieldSpec("wizard_excluded", "boolean", True),
            FieldSpec("simpl_excluded", "boolean", True),
            FieldSpec("cs_excluded", "boolean", True),
        ),
        ("control_entry_id",),
    ),
    RoleSpec(
        "control_entry_relationships",
        (
            FieldSpec("parent_control_entry_id", "integer", False, is_key=True),
            FieldSpec("child_control_entry_id", "integer", False, is_key=True),
            FieldSpec("child_order", "integer", False, is_key=True),
        ),
        ("parent_control_entry_id", "child_control_entry_id", "child_order"),
    ),
    RoleSpec(
        "control_systems",
        (
            FieldSpec("io_device_code", "integer", False, is_key=True),
            FieldSpec("model_id", "integer", True),
            FieldSpec("name", "text", True),
            FieldSpec("version_suffix", "text", True),
            FieldSpec("logic_module", "text", True),
            FieldSpec("hidden", "boolean", True),
            FieldSpec("discontinued", "boolean", True),
        ),
        ("io_device_code",),
    ),
    RoleSpec(
        "connection_point_classes",
        (
            FieldSpec("class_id", "integer", False, is_key=True),
            FieldSpec("name", "text", True),
            FieldSpec("description", "text", True),
            FieldSpec("bit_code", "integer", True),
            FieldSpec("category", "integer", True),
        ),
        ("class_id",),
    ),
    RoleSpec(
        "connection_points",
        (
            FieldSpec("connection_point_id", "integer", False, is_key=True),
            FieldSpec("control_entry_id", "integer", True),
            FieldSpec("key", "text", True),
            FieldSpec("hardware_label", "text", True),
            FieldSpec("point_type_id", "integer", True),
            FieldSpec("class_id", "integer", True),
            FieldSpec("direction_id", "integer", True),
            FieldSpec("type_from_cue", "text", True),
        ),
        ("connection_point_id",),
    ),
    RoleSpec(
        "module_parameters",
        (
            FieldSpec("control_entry_id", "integer", False, is_key=True),
            FieldSpec("cue", "text", False, is_key=True),
            FieldSpec("default_value", "text", True),
        ),
        ("control_entry_id", "cue"),
    ),
)
ROLE_NAMES: tuple[str, ...] = tuple(role.name for role in ROLE_SPECS)
ROLE_BY_NAME: Mapping[str, RoleSpec] = MappingProxyType(
    {role.name: role for role in ROLE_SPECS}
)

REFERENCE_CHECKS: tuple[tuple[str, str, str, str, str], ...] = (
    ("device_type_family", "device_types", "family_id", "device_families", "family_id"),
    ("model_type", "models", "type_id", "device_types", "type_id"),
    ("family_default_type", "device_families", "default_type_id", "device_types", "type_id"),
    ("control_entry_model", "control_entries", "model_id", "models", "model_id"),
    (
        "control_entry_format",
        "control_entries",
        "control_format_id",
        "control_formats",
        "control_format_id",
    ),
    (
        "relationship_parent",
        "control_entry_relationships",
        "parent_control_entry_id",
        "control_entries",
        "control_entry_id",
    ),
    (
        "relationship_child",
        "control_entry_relationships",
        "child_control_entry_id",
        "control_entries",
        "control_entry_id",
    ),
    ("control_system_model", "control_systems", "model_id", "models", "model_id"),
    (
        "connection_point_entry",
        "connection_points",
        "control_entry_id",
        "control_entries",
        "control_entry_id",
    ),
    (
        "connection_point_class",
        "connection_points",
        "class_id",
        "connection_point_classes",
        "class_id",
    ),
    (
        "module_parameter_entry",
        "module_parameters",
        "control_entry_id",
        "control_entries",
        "control_entry_id",
    ),
)
REFERENCE_CHECK_NAMES: tuple[str, ...] = tuple(item[0] for item in REFERENCE_CHECKS)

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "catalog_id",
        "catalog_version",
        "source",
        "roles",
        "role_meta",
        "coverage",
        "reference_integrity",
        "catalog_sha256",
    }
)
_SOURCE_KEYS = frozenset(
    {
        "projection_merkle_sha256",
        "jet_generation",
        "binding_id",
        "binding_version",
        "binding_sha256",
    }
)
_COVERAGE_KEYS = frozenset(
    {
        "source_tables",
        "source_rows",
        "source_columns",
        "mapped_tables",
        "mapped_rows",
        "mapped_columns",
        "unmapped_tables",
        "unmapped_columns",
    }
)


def compute_reference_integrity(
    roles: Mapping[str, Sequence[Mapping[str, Any]]]
) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for check_name, source_role, source_field, target_role, target_key in REFERENCE_CHECKS:
        target_keys = {record[target_key] for record in roles[target_role]}
        null_count = resolved_count = dangling_count = 0
        for record in roles[source_role]:
            value = record[source_field]
            if value is None:
                null_count += 1
            elif value in target_keys:
                resolved_count += 1
            else:
                dangling_count += 1
        result[check_name] = {
            "null": null_count,
            "resolved": resolved_count,
            "dangling": dangling_count,
        }
    return result


def _record_key(role_spec: RoleSpec, record: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(record[name] for name in role_spec.key_fields)


def _index_key(role_spec: RoleSpec, key: tuple[Any, ...]) -> Any:
    return key[0] if len(role_spec.key_fields) == 1 else key


def _validate_record(role_spec: RoleSpec, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping) or set(raw) != set(role_spec.field_names):
        raise ControllerCatalogMalformedError(
            f"{role_spec.name} record has unknown/missing fields"
        )
    record: dict[str, Any] = {}
    for field in role_spec.fields:
        value = raw[field.name]
        if value is None:
            if not field.nullable:
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} must not be null"
                )
            record[field.name] = None
            continue
        if field.kind == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} must be an integer or null"
                )
            if not INT32_MIN <= value <= INT32_MAX:
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} is outside the signed 32-bit domain"
                )
        elif field.kind == "boolean":
            if not isinstance(value, bool):
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} must be a boolean or null"
                )
        elif field.kind == "text":
            if not isinstance(value, str):
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} must be text or null"
                )
            try:
                encoded_length = len(value.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} contains invalid Unicode"
                ) from exc
            if encoded_length > MAX_TEXT_FIELD_BYTES:
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} exceeds the text ceiling"
                )
            if field.is_key and (not value or any(ch in value for ch in "\x00\r\n")):
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} must be non-empty one-line text"
                )
            if not field.is_key and "\x00" in value:
                raise ControllerCatalogMalformedError(
                    f"{role_spec.name}.{field.name} must not contain an embedded NUL"
                )
        else:  # pragma: no cover - closed field-kind vocabulary
            raise AssertionError("unreachable field kind")
        record[field.name] = value
    return record


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ControllerCatalogMalformedError("controller catalog has a duplicate JSON key")
        result[key] = value
    return result


@dataclass(frozen=True, repr=False)
class ControllerCatalog:
    catalog_id: str
    catalog_version: str
    source: Mapping[str, Any]
    roles: Mapping[str, tuple[Mapping[str, Any], ...]]
    role_meta: Mapping[str, Mapping[str, Any]]
    coverage: Mapping[str, int]
    reference_integrity: Mapping[str, Mapping[str, int]]
    catalog_sha256: str
    _index: Mapping[str, Mapping[Any, Mapping[str, Any]]]

    def __repr__(self) -> str:
        return (
            "ControllerCatalog("
            f"catalog_id={self.catalog_id!r}, "
            f"catalog_version={self.catalog_version!r}, "
            f"catalog_sha256={self.catalog_sha256!r})"
        )

    def _require(self, role_name: str, key: Any) -> Mapping[str, Any]:
        record = self._index[role_name].get(key)
        if record is None:
            raise ControllerCatalogNotFoundError(f"{role_name} key {key!r} is absent")
        return record

    def family(self, family_id: int) -> Mapping[str, Any]:
        return self._require("device_families", family_id)

    def device_type(self, type_id: int) -> Mapping[str, Any]:
        return self._require("device_types", type_id)

    def model(self, model_id: int) -> Mapping[str, Any]:
        return self._require("models", model_id)

    def control_entry(self, control_entry_id: int) -> Mapping[str, Any]:
        return self._require("control_entries", control_entry_id)

    def control_format(self, control_format_id: int) -> Mapping[str, Any]:
        return self._require("control_formats", control_format_id)

    def control_system(self, io_device_code: int) -> Mapping[str, Any]:
        return self._require("control_systems", io_device_code)

    def connection_point_class(self, class_id: int) -> Mapping[str, Any]:
        return self._require("connection_point_classes", class_id)

    def resolve_model_by_name(
        self, name: str, *, type_id: int | None = None, make_id: int | None = None
    ) -> Mapping[str, Any]:
        name = _validate_query_text(name, "model name query")
        if not name.strip():
            raise ControllerCatalogError("model name query must be a non-empty one-line string")
        needle = _identity_key(name)
        matches = [
            record
            for record in self.roles["models"]
            if record["name"] is not None
            and _identity_key(record["name"]) == needle
            and (type_id is None or record["type_id"] == type_id)
            and (make_id is None or record["make_id"] == make_id)
        ]
        if not matches:
            raise ControllerCatalogNotFoundError("model lookup found no match")
        if len(matches) > 1:
            raise ControllerCatalogAmbiguityError(
                f"model lookup is ambiguous across {len(matches)} records"
            )
        return matches[0]

    def search_models(
        self, text: str, *, limit: int = 50
    ) -> tuple[Mapping[str, Any], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_SEARCH_LIMIT:
            raise ControllerCatalogError("model search limit is out of bounds")
        text = _validate_query_text(text, "model search text")
        needle = _identity_key(text.strip())
        matches = [
            record
            for record in self.roles["models"]
            if record["name"] and needle in _identity_key(record["name"])
        ]
        matches.sort(key=lambda record: (_identity_key(record["name"]), record["model_id"]))
        return tuple(matches[:limit])

    def control_entries_for_model(self, model_id: int) -> tuple[Mapping[str, Any], ...]:
        return tuple(
            record for record in self.roles["control_entries"] if record["model_id"] == model_id
        )

    def child_control_entries(
        self, parent_control_entry_id: int
    ) -> tuple[Mapping[str, Any], ...]:
        matches = [
            record
            for record in self.roles["control_entry_relationships"]
            if record["parent_control_entry_id"] == parent_control_entry_id
        ]
        matches.sort(key=lambda record: record["child_order"])
        return tuple(
            self._require("control_entries", record["child_control_entry_id"])
            for record in matches
        )

    def connection_points_for_control_entry(
        self, control_entry_id: int
    ) -> tuple[Mapping[str, Any], ...]:
        return tuple(
            record
            for record in self.roles["connection_points"]
            if record["control_entry_id"] == control_entry_id
        )

    def module_parameters_for_control_entry(
        self, control_entry_id: int
    ) -> tuple[Mapping[str, Any], ...]:
        return tuple(
            record
            for record in self.roles["module_parameters"]
            if record["control_entry_id"] == control_entry_id
        )


def load_controller_catalog(path: str | Path) -> ControllerCatalog:
    candidate = Path(path).expanduser().absolute()
    payload = _stable_read(
        candidate, MAX_CATALOG_BYTES, ControllerCatalogMalformedError, "controller catalog"
    )
    return parse_controller_catalog(payload)


def parse_controller_catalog(payload: bytes) -> ControllerCatalog:
    if len(payload) > MAX_CATALOG_BYTES:
        raise ControllerCatalogMalformedError("controller catalog exceeds its byte ceiling")
    try:
        document = json.loads(payload, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ControllerCatalogMalformedError("controller catalog is not valid JSON") from exc
    if not isinstance(document, Mapping):
        raise ControllerCatalogMalformedError("controller catalog must be a JSON object")
    try:
        canonical = canonical_json(document)
    except ValueError as exc:
        raise ControllerCatalogMalformedError("controller catalog is not canonical JSON") from exc
    if canonical != payload:
        raise ControllerCatalogMalformedError("controller catalog is not canonical JSON")
    return _validate_document(document)


def _validate_document(document: Mapping[str, Any]) -> ControllerCatalog:
    if set(document) != _TOP_LEVEL_KEYS:
        raise ControllerCatalogMalformedError(
            "controller catalog has unknown/missing top-level keys"
        )
    if document.get("schema_version") != CATALOG_SCHEMA_VERSION:
        raise ControllerCatalogMalformedError(
            f"controller catalog schema_version must be {CATALOG_SCHEMA_VERSION}"
        )
    try:
        catalog_id = require_identifier(document.get("catalog_id"), "catalog_id")
        catalog_version = require_version(document.get("catalog_version"), "catalog_version")
    except AssetContractError as exc:
        raise ControllerCatalogMalformedError(
            "controller catalog catalog_id/catalog_version is invalid"
        ) from exc

    source = document.get("source")
    if not isinstance(source, Mapping) or set(source) != _SOURCE_KEYS:
        raise ControllerCatalogMalformedError("controller catalog source block is invalid")
    try:
        require_digest(source.get("projection_merkle_sha256"), "projection_merkle_sha256")
        require_identifier(source.get("binding_id"), "binding_id")
        require_version(source.get("binding_version"), "binding_version")
        require_digest(source.get("binding_sha256"), "binding_sha256")
    except AssetContractError as exc:
        raise ControllerCatalogMalformedError("controller catalog source block is invalid") from exc
    jet_generation = source.get("jet_generation")
    if jet_generation not in JET_GENERATIONS:
        raise ControllerCatalogMalformedError("jet_generation must be jet3 or jet4")

    raw_roles = document.get("roles")
    if not isinstance(raw_roles, Mapping) or set(raw_roles) != set(ROLE_NAMES):
        raise ControllerCatalogMalformedError("controller catalog roles are unknown/missing")
    roles: dict[str, tuple[Mapping[str, Any], ...]] = {}
    index: dict[str, dict[Any, Mapping[str, Any]]] = {}
    total_records_seen = 0
    for role_spec in ROLE_SPECS:
        raw_list = raw_roles[role_spec.name]
        if not isinstance(raw_list, list):
            raise ControllerCatalogMalformedError(f"{role_spec.name} must be an array")
        if len(raw_list) > MAX_RECORDS_PER_ROLE:
            raise ControllerCatalogMalformedError(
                f"{role_spec.name} exceeds the maximum records-per-role ceiling"
            )
        total_records_seen += len(raw_list)
        if total_records_seen > MAX_TOTAL_RECORDS:
            raise ControllerCatalogMalformedError(
                "controller catalog exceeds the maximum total-records ceiling"
            )
        records = [_validate_record(role_spec, item) for item in raw_list]
        keys = [_record_key(role_spec, record) for record in records]
        if keys != sorted(keys):
            raise ControllerCatalogMalformedError(
                f"{role_spec.name} is not sorted by its semantic key"
            )
        if len(keys) != len(set(keys)):
            raise ControllerCatalogMalformedError(f"{role_spec.name} has a duplicate semantic key")
        roles[role_spec.name] = tuple(records)
        index[role_spec.name] = {
            _index_key(role_spec, key): record for key, record in zip(keys, records)
        }

    raw_role_meta = document.get("role_meta")
    if not isinstance(raw_role_meta, Mapping) or set(raw_role_meta) != set(ROLE_NAMES):
        raise ControllerCatalogMalformedError("controller catalog role_meta is unknown/missing")
    role_meta: dict[str, dict[str, Any]] = {}
    for role_spec in ROLE_SPECS:
        entry = raw_role_meta[role_spec.name]
        if not isinstance(entry, Mapping) or set(entry) != {"count", "digest"}:
            raise ControllerCatalogMalformedError(f"{role_spec.name} role_meta is invalid")
        records = roles[role_spec.name]
        count = entry.get("count")
        if count != len(records):
            raise ControllerCatalogMalformedError(f"{role_spec.name} role_meta count disagrees")
        expected_digest = sha256(canonical_json(list(records))).hexdigest()
        digest = entry.get("digest")
        if digest != expected_digest:
            raise ControllerCatalogMalformedError(f"{role_spec.name} role_meta digest disagrees")
        role_meta[role_spec.name] = {"count": count, "digest": digest}

    coverage = document.get("coverage")
    if not isinstance(coverage, Mapping) or set(coverage) != _COVERAGE_KEYS:
        raise ControllerCatalogMalformedError("controller catalog coverage block is invalid")
    for key in _COVERAGE_KEYS:
        value = coverage[key]
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= MAX_SAFE_COUNTER
        ):
            raise ControllerCatalogMalformedError(
                f"coverage.{key} must be a bounded non-negative integer"
            )
    if coverage["mapped_tables"] != len(ROLE_SPECS):
        raise ControllerCatalogMalformedError(
            "coverage.mapped_tables must equal the closed role count"
        )
    if coverage["unmapped_tables"] != coverage["source_tables"] - coverage["mapped_tables"]:
        raise ControllerCatalogMalformedError("coverage.unmapped_tables arithmetic disagrees")
    if coverage["unmapped_columns"] != coverage["source_columns"] - coverage["mapped_columns"]:
        raise ControllerCatalogMalformedError("coverage.unmapped_columns arithmetic disagrees")
    total_records = sum(len(records) for records in roles.values())
    if coverage["mapped_rows"] != total_records:
        raise ControllerCatalogMalformedError(
            "coverage.mapped_rows disagrees with the loaded role record totals"
        )

    raw_reference_integrity = document.get("reference_integrity")
    if not isinstance(raw_reference_integrity, Mapping) or set(raw_reference_integrity) != set(
        REFERENCE_CHECK_NAMES
    ):
        raise ControllerCatalogMalformedError(
            "controller catalog reference_integrity is unknown/missing"
        )
    expected_reference_integrity = compute_reference_integrity(roles)
    reference_integrity: dict[str, dict[str, int]] = {}
    for check_name in REFERENCE_CHECK_NAMES:
        entry = raw_reference_integrity[check_name]
        if not isinstance(entry, Mapping) or set(entry) != {"null", "resolved", "dangling"}:
            raise ControllerCatalogMalformedError(
                f"reference_integrity.{check_name} is invalid"
            )
        normalized = {
            "null": entry.get("null"),
            "resolved": entry.get("resolved"),
            "dangling": entry.get("dangling"),
        }
        for value in normalized.values():
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= MAX_SAFE_COUNTER
            ):
                raise ControllerCatalogMalformedError(
                    f"reference_integrity.{check_name} counts must be bounded non-negative integers"
                )
        if normalized != expected_reference_integrity[check_name]:
            raise ControllerCatalogMalformedError(
                f"reference_integrity.{check_name} disagrees with the loaded roles"
            )
        reference_integrity[check_name] = normalized

    identity_material = {
        key: document[key] for key in _TOP_LEVEL_KEYS if key != "catalog_sha256"
    }
    expected_catalog_sha256 = sha256(canonical_json(identity_material)).hexdigest()
    catalog_sha256 = document.get("catalog_sha256")
    if catalog_sha256 != expected_catalog_sha256:
        raise ControllerCatalogMalformedError("controller catalog identity digest disagrees")

    frozen_roles: dict[str, tuple[Mapping[str, Any], ...]] = {}
    frozen_index: dict[str, dict[Any, Mapping[str, Any]]] = {}
    for role_spec in ROLE_SPECS:
        frozen_records = tuple(
            MappingProxyType(dict(record)) for record in roles[role_spec.name]
        )
        frozen_roles[role_spec.name] = frozen_records
        frozen_index[role_spec.name] = {
            _index_key(role_spec, _record_key(role_spec, record)): record
            for record in frozen_records
        }

    return ControllerCatalog(
        catalog_id=catalog_id,
        catalog_version=catalog_version,
        source=MappingProxyType(dict(source)),
        roles=MappingProxyType(frozen_roles),
        role_meta=MappingProxyType(
            {name: MappingProxyType(entry) for name, entry in role_meta.items()}
        ),
        coverage=MappingProxyType(dict(coverage)),
        reference_integrity=MappingProxyType(
            {name: MappingProxyType(entry) for name, entry in reference_integrity.items()}
        ),
        catalog_sha256=catalog_sha256,
        _index=MappingProxyType(
            {name: MappingProxyType(mapping) for name, mapping in frozen_index.items()}
        ),
    )


def diff_controller_catalogs(
    old: ControllerCatalog, new: ControllerCatalog
) -> dict[str, Any]:
    """Compare semantic keys and digests without exposing row values."""

    roles_diff: dict[str, dict[str, int]] = {}
    for role_spec in ROLE_SPECS:
        old_by_key = {
            _record_key(role_spec, record): sha256(canonical_json(dict(record))).hexdigest()
            for record in old.roles[role_spec.name]
        }
        new_by_key = {
            _record_key(role_spec, record): sha256(canonical_json(dict(record))).hexdigest()
            for record in new.roles[role_spec.name]
        }
        added = changed = unchanged = 0
        for key, digest in new_by_key.items():
            if key not in old_by_key:
                added += 1
            elif old_by_key[key] != digest:
                changed += 1
            else:
                unchanged += 1
        removed = sum(1 for key in old_by_key if key not in new_by_key)
        roles_diff[role_spec.name] = {
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged": unchanged,
        }
    return {
        "schema_version": DIFF_SCHEMA_VERSION,
        "old": {
            "catalog_id": old.catalog_id,
            "catalog_version": old.catalog_version,
            "catalog_sha256": old.catalog_sha256,
        },
        "new": {
            "catalog_id": new.catalog_id,
            "catalog_version": new.catalog_version,
            "catalog_sha256": new.catalog_sha256,
        },
        "roles": roles_diff,
    }


class ControllerCatalogResolver:
    def __init__(
        self,
        store: AssetStore,
        lock: "ProjectLock",
        role: str = DEFAULT_CONTROLLER_CATALOG_ROLE,
    ) -> None:
        try:
            self.role = require_token(role, "controller-catalog role")
        except AssetContractError as exc:
            raise ControllerCatalogError(
                "controller-catalog role is not a normalized token"
            ) from exc
        self.store = store
        self.lock = lock
        self.catalog = self._resolve()

    def _resolve(self) -> ControllerCatalog:
        matching_snapshots = [
            item for item in self.lock.snapshots if item.role == self.role
        ]
        if not matching_snapshots:
            raise ControllerCatalogNotFoundError(
                f"locked snapshot role {self.role!r} is absent"
            )
        if len(matching_snapshots) > 1:
            raise ControllerCatalogAmbiguityError(
                f"locked snapshot role {self.role!r} is ambiguous"
            )
        selector = matching_snapshots[0]
        snapshot = self.store.get_snapshot(selector.snapshot_id, selector.version)
        current_digest = sha256(canonical_json(snapshot.to_dict())).hexdigest()
        if current_digest != selector.sha256:
            raise ControllerCatalogError(
                f"locked snapshot digest disagrees with the current {self.role!r} snapshot"
            )
        candidates = []
        for reference in snapshot.assets:
            descriptor = self.store.get_asset(reference.asset_id, reference.version)
            if descriptor.kind == CONTROLLER_CATALOG_KIND:
                candidates.append((reference, descriptor))
        if not candidates:
            raise ControllerCatalogNotFoundError(
                f"no {CONTROLLER_CATALOG_KIND!r} asset is present in the {self.role!r} snapshot"
            )
        if len(candidates) > 1:
            raise ControllerCatalogAmbiguityError(
                f"more than one {CONTROLLER_CATALOG_KIND!r} asset is present in the "
                f"{self.role!r} snapshot"
            )
        reference, descriptor = candidates[0]
        lock_asset = next(
            (
                item
                for item in self.lock.assets
                if item.asset_id == reference.asset_id and item.version == reference.version
            ),
            None,
        )
        if lock_asset is None:
            raise ControllerCatalogError(
                "controller-catalog asset reference is absent from the lock"
            )
        if lock_asset.sha256 != reference.sha256 or descriptor.sha256 != reference.sha256:
            raise ControllerCatalogError(
                "controller-catalog descriptor/reference digests disagree"
            )
        blob_path = self.store.blob_path(descriptor.sha256)
        payload = _stable_read(
            blob_path, MAX_CATALOG_BYTES, ControllerCatalogError, "controller-catalog blob"
        )
        if len(payload) != descriptor.size:
            raise ControllerCatalogError(
                "controller-catalog blob size disagrees with its locked descriptor"
            )
        if sha256(payload).hexdigest() != descriptor.sha256:
            raise ControllerCatalogError(
                "controller-catalog blob content disagrees with its locked digest"
            )
        return parse_controller_catalog(payload)

    def family(self, family_id: int) -> Mapping[str, Any]:
        return self.catalog.family(family_id)

    def device_type(self, type_id: int) -> Mapping[str, Any]:
        return self.catalog.device_type(type_id)

    def model(self, model_id: int) -> Mapping[str, Any]:
        return self.catalog.model(model_id)

    def control_entry(self, control_entry_id: int) -> Mapping[str, Any]:
        return self.catalog.control_entry(control_entry_id)

    def control_format(self, control_format_id: int) -> Mapping[str, Any]:
        return self.catalog.control_format(control_format_id)

    def control_system(self, io_device_code: int) -> Mapping[str, Any]:
        return self.catalog.control_system(io_device_code)

    def resolve_model_by_name(
        self, name: str, *, type_id: int | None = None, make_id: int | None = None
    ) -> Mapping[str, Any]:
        return self.catalog.resolve_model_by_name(name, type_id=type_id, make_id=make_id)

    def search_models(self, text: str, *, limit: int = 50) -> tuple[Mapping[str, Any], ...]:
        return self.catalog.search_models(text, limit=limit)

    def control_entries_for_model(self, model_id: int) -> tuple[Mapping[str, Any], ...]:
        return self.catalog.control_entries_for_model(model_id)

    def child_control_entries(
        self, parent_control_entry_id: int
    ) -> tuple[Mapping[str, Any], ...]:
        return self.catalog.child_control_entries(parent_control_entry_id)

    def connection_points_for_control_entry(
        self, control_entry_id: int
    ) -> tuple[Mapping[str, Any], ...]:
        return self.catalog.connection_points_for_control_entry(control_entry_id)

    def module_parameters_for_control_entry(
        self, control_entry_id: int
    ) -> tuple[Mapping[str, Any], ...]:
        return self.catalog.module_parameters_for_control_entry(control_entry_id)
