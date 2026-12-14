"""Relationship roles depend on the exact module interface; a cue name alone cannot identify one."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Mapping

from smw_parser.bounded_io import BoundedReadError, read_bounded

CONFIG_RELATIONSHIP_SCHEMA_VERSION = "simplwin.config-relationship-schema/v1"

ROLE_PRODUCER = "id_producer"
ROLE_CONSUMER = "id_consumer"
ROLES = frozenset({ROLE_PRODUCER, ROLE_CONSUMER})

POLICY_SCOPED = "scoped"
POLICY_GLOBAL = "global"
POLICIES = frozenset({POLICY_SCOPED, POLICY_GLOBAL})

MAX_RULES = 2000
MAX_POLICIES = 500
MAX_STRING_LENGTH = 200
MAX_SCHEMA_BYTES = 1 * 1024 * 1024


class RelationshipSchemaError(ValueError):
    """A relationship schema document, or one of its rules, is invalid."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _bounded_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_STRING_LENGTH:
        raise RelationshipSchemaError(
            f"{label} must be a non-empty string of at most {MAX_STRING_LENGTH} characters"
        )
    return value


# A missing version is an error; an explicit null selects versionless modules.
_MISSING = object()


@dataclass(frozen=True)
class RelationshipRule:
    carriage: str
    module: str
    version: str | None
    parameter: str
    role: str
    scope_key: str

    def key(self) -> tuple[str, str, str | None, str]:
        return (self.carriage, self.module, self.version, self.parameter)

    def to_dict(self) -> dict[str, Any]:
        return {
            "carriage": self.carriage,
            "module": self.module,
            "version": self.version,
            "parameter": self.parameter,
            "role": self.role,
            "scope_key": self.scope_key,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RelationshipRule":
        if not isinstance(value, Mapping):
            raise RelationshipSchemaError("each schema rule must be a JSON object")
        carriage = _bounded_str(value.get("carriage"), "rule.carriage")
        module = _bounded_str(value.get("module"), "rule.module")
        version = value.get("version", _MISSING)
        if version is _MISSING:
            raise RelationshipSchemaError(
                "rule.version must be declared explicitly -- a version string "
                "(exactly as render_smw.classify_module reports it), or null "
                "for a versionless module"
            )
        if version is not None:
            version = _bounded_str(version, "rule.version")
        parameter = _bounded_str(value.get("parameter"), "rule.parameter")
        role = value.get("role")
        if not isinstance(role, str) or role not in ROLES:
            raise RelationshipSchemaError(f"rule.role must be one of {sorted(ROLES)}")
        scope_key = _bounded_str(value.get("scope_key"), "rule.scope_key")
        return cls(
            carriage=carriage,
            module=module,
            version=version,
            parameter=parameter,
            role=role,
            scope_key=scope_key,
        )


@dataclass(frozen=True)
class RelationshipSchema:
    schema_id: str
    rules: tuple[RelationshipRule, ...]
    policies: Mapping[str, str]

    @property
    def content_sha256(self) -> str:
        # Empty strings are invalid versions, so they can sort in place of None.
        identity = {
            "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
            "schema_id": self.schema_id,
            "rules": sorted(
                (rule.to_dict() for rule in self.rules),
                key=lambda r: tuple("" if v is None else v for v in r.values()),
            ),
            "policies": dict(sorted(self.policies.items())),
        }
        return sha256(_canonical_json(identity)).hexdigest()

    def find_rule(
        self, carriage: str, module: str, version: str | None, parameter: str
    ) -> RelationshipRule | None:
        return self._index.get((carriage, module, version, parameter))

    def scope_policy(self, scope_key: str) -> str:
        try:
            return self.policies[scope_key]
        except KeyError as exc:
            raise RelationshipSchemaError(
                f"no cross_scope_policy declared for scope_key {scope_key!r}"
            ) from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
            "schema_id": self.schema_id,
            "content_sha256": self.content_sha256,
            "rules": [rule.to_dict() for rule in self.rules],
            "policies": dict(self.policies),
        }

    def __post_init__(self) -> None:
        _bounded_str(self.schema_id, "schema_id")
        if len(self.rules) > MAX_RULES:
            raise RelationshipSchemaError(f"schema exceeds {MAX_RULES} rules")
        if len(self.policies) > MAX_POLICIES:
            raise RelationshipSchemaError(f"schema exceeds {MAX_POLICIES} policies")
        index: dict[tuple[str, str, str | None, str], RelationshipRule] = {}
        for rule in self.rules:
            if rule.key() in index:
                raise RelationshipSchemaError(
                    f"duplicate relationship rule for {rule.key()!r} -- "
                    "a schema must declare at most one role per "
                    "(carriage, module, version, parameter)"
                )
            index[rule.key()] = rule
        for scope_key, policy in self.policies.items():
            _bounded_str(scope_key, "policies key")
            if not isinstance(policy, str) or policy not in POLICIES:
                raise RelationshipSchemaError(
                    f"policies[{scope_key!r}] must be one of {sorted(POLICIES)}"
                )
        missing_policies = sorted(
            {rule.scope_key for rule in self.rules} - set(self.policies)
        )
        if missing_policies:
            raise RelationshipSchemaError(
                f"scope_key(s) with no declared cross_scope_policy: {missing_policies}"
            )
        object.__setattr__(self, "_index", index)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RelationshipSchema":
        if not isinstance(value, Mapping):
            raise RelationshipSchemaError("relationship schema must be a JSON object")
        if value.get("schema_version") != CONFIG_RELATIONSHIP_SCHEMA_VERSION:
            raise RelationshipSchemaError(
                f"schema_version must be {CONFIG_RELATIONSHIP_SCHEMA_VERSION!r}"
            )
        schema_id = _bounded_str(value.get("schema_id"), "schema_id")
        raw_rules = value.get("rules")
        if not isinstance(raw_rules, list):
            raise RelationshipSchemaError("rules must be an array")
        if len(raw_rules) > MAX_RULES:
            raise RelationshipSchemaError(f"schema exceeds {MAX_RULES} rules")
        raw_policies = value.get("policies")
        if not isinstance(raw_policies, Mapping):
            raise RelationshipSchemaError("policies must be a JSON object")
        rules = tuple(RelationshipRule.from_dict(item) for item in raw_rules)
        policies = {str(k): v for k, v in raw_policies.items()}
        return cls(schema_id=schema_id, rules=rules, policies=policies)

    @classmethod
    def load(cls, path: str | Path) -> "RelationshipSchema":
        document = Path(path).expanduser().absolute()
        if document.is_symlink() or not document.is_file():
            raise RelationshipSchemaError("relationship schema must be a regular non-symlink file")
        try:
            data = read_bounded(document, maximum=MAX_SCHEMA_BYTES)
        except BoundedReadError as exc:
            raise RelationshipSchemaError(str(exc)) from exc
        try:
            value = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RelationshipSchemaError("relationship schema is invalid JSON") from exc
        return cls.from_dict(value)

    @classmethod
    def default(cls) -> "RelationshipSchema":
        """Return the synthetic example used by the fixture modules."""

        return cls.from_dict(_DEFAULT_SCHEMA)

    @classmethod
    def empty(cls) -> "RelationshipSchema":
        return cls(schema_id="simplwin-config-no-relationship-schema", rules=(), policies={})


# The fixture Room_ID is scoped to a room, while a router can reference Source_ID across rooms.
_DEFAULT_SCHEMA: dict[str, Any] = {
    "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
    "schema_id": "simplwin-config-example-v1",
    "rules": [
        {
            "carriage": "user-macro",
            "module": "RoomController",
            "version": None,
            "parameter": "Room_ID",
            "role": ROLE_PRODUCER,
            "scope_key": "room_id",
        },
        {
            "carriage": "user-macro",
            "module": "SourceSelector",
            "version": None,
            "parameter": "Room_ID",
            "role": ROLE_CONSUMER,
            "scope_key": "room_id",
        },
        {
            "carriage": "user-macro",
            "module": "SourceSelector",
            "version": None,
            "parameter": "Source_ID",
            "role": ROLE_PRODUCER,
            "scope_key": "source_id",
        },
        {
            "carriage": "user-macro",
            "module": "SourceRouter",
            "version": None,
            "parameter": "Source_ID",
            "role": ROLE_CONSUMER,
            "scope_key": "source_id",
        },
    ],
    "policies": {
        "room_id": POLICY_SCOPED,
        "source_id": POLICY_GLOBAL,
    },
}
