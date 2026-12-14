from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_config.schema import (
    CONFIG_RELATIONSHIP_SCHEMA_VERSION,
    RelationshipSchema,
    RelationshipSchemaError,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_default_schema_is_internally_consistent():
    schema = RelationshipSchema.default()
    assert schema.schema_id == "simplwin-config-example-v1"
    assert schema.scope_policy("room_id") == "scoped"
    assert schema.scope_policy("source_id") == "global"
    rule = schema.find_rule("user-macro", "RoomController", None, "Room_ID")
    assert rule is not None
    assert rule.role == "id_producer"
    assert rule.scope_key == "room_id"
    assert rule.version is None
    assert schema.find_rule("user-macro", "RoomController", None, "Notes") is None
    assert schema.find_rule("user-macro", "RoomController", "2.0", "Room_ID") is None


def test_empty_schema_has_no_rules_or_policies_and_a_stable_identity():
    empty = RelationshipSchema.empty()
    assert empty.rules == ()
    assert empty.policies == {}
    assert empty.find_rule("user-macro", "RoomController", None, "Room_ID") is None
    assert empty.content_sha256 == RelationshipSchema.empty().content_sha256
    assert empty.content_sha256 != RelationshipSchema.default().content_sha256


def test_content_sha256_is_order_and_load_independent(tmp_path):
    default = RelationshipSchema.default()
    reordered = dict(default.to_dict())
    reordered["rules"] = list(reversed(reordered["rules"]))
    path = tmp_path / "reordered.json"
    path.write_text(json.dumps(reordered), encoding="utf-8")
    loaded = RelationshipSchema.load(path)
    assert loaded.content_sha256 == default.content_sha256


def test_load_requires_the_declared_schema_version(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"schema_version": "wrong/v0", "schema_id": "x", "rules": [], "policies": {}}),
        encoding="utf-8",
    )
    with pytest.raises(RelationshipSchemaError, match="schema_version"):
        RelationshipSchema.load(bad)


def test_duplicate_rule_key_is_rejected():
    doc = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "dup",
        "rules": [
            {
                "carriage": "user-macro",
                "module": "X",
                "version": None,
                "parameter": "P",
                "role": "id_producer",
                "scope_key": "k",
            },
            {
                "carriage": "user-macro",
                "module": "X",
                "version": None,
                "parameter": "P",
                "role": "id_consumer",
                "scope_key": "k",
            },
        ],
        "policies": {"k": "scoped"},
    }
    with pytest.raises(RelationshipSchemaError, match="duplicate relationship rule"):
        RelationshipSchema.from_dict(doc)


def test_version_is_part_of_the_rule_key_not_a_duplicate():
    doc = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "versioned",
        "rules": [
            {
                "carriage": "user-macro",
                "module": "X",
                "version": None,
                "parameter": "P",
                "role": "id_producer",
                "scope_key": "k",
            },
            {
                "carriage": "user-macro",
                "module": "X",
                "version": "2.0",
                "parameter": "P",
                "role": "id_producer",
                "scope_key": "k",
            },
        ],
        "policies": {"k": "scoped"},
    }
    schema = RelationshipSchema.from_dict(doc)
    versionless = schema.find_rule("user-macro", "X", None, "P")
    versioned = schema.find_rule("user-macro", "X", "2.0", "P")
    assert versionless is not None and versionless.version is None
    assert versioned is not None and versioned.version == "2.0"
    assert schema.find_rule("user-macro", "X", "3.0", "P") is None


def test_rule_version_must_be_declared_explicitly():
    doc = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "no-version",
        "rules": [
            {
                "carriage": "user-macro",
                "module": "X",
                "parameter": "P",
                "role": "id_producer",
                "scope_key": "k",
            }
        ],
        "policies": {"k": "scoped"},
    }
    with pytest.raises(RelationshipSchemaError, match="rule.version"):
        RelationshipSchema.from_dict(doc)


def test_rule_version_must_be_a_string_or_null():
    doc = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "bad-version",
        "rules": [
            {
                "carriage": "user-macro",
                "module": "X",
                "version": 2.0,
                "parameter": "P",
                "role": "id_producer",
                "scope_key": "k",
            }
        ],
        "policies": {"k": "scoped"},
    }
    with pytest.raises(RelationshipSchemaError, match="rule.version"):
        RelationshipSchema.from_dict(doc)


def test_rule_with_no_declared_policy_is_rejected():
    doc = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "no-policy",
        "rules": [
            {
                "carriage": "user-macro",
                "module": "X",
                "version": None,
                "parameter": "P",
                "role": "id_producer",
                "scope_key": "k",
            }
        ],
        "policies": {},
    }
    with pytest.raises(RelationshipSchemaError, match="no declared cross_scope_policy"):
        RelationshipSchema.from_dict(doc)


def test_unknown_role_and_policy_values_are_rejected():
    base = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "x",
        "rules": [
            {
                "carriage": "user-macro",
                "module": "X",
                "version": None,
                "parameter": "P",
                "role": "id_owner",
                "scope_key": "k",
            }
        ],
        "policies": {"k": "scoped"},
    }
    with pytest.raises(RelationshipSchemaError, match="rule.role"):
        RelationshipSchema.from_dict(base)

    base["rules"][0]["role"] = "id_producer"
    base["policies"]["k"] = "sometimes"
    with pytest.raises(RelationshipSchemaError, match="policies"):
        RelationshipSchema.from_dict(base)


@pytest.mark.parametrize(
    "value",
    [
        "not a json object",
        ["also", "not", "an", "object"],
        {"schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION, "schema_id": "x", "rules": "not-a-list", "policies": {}},
        {"schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION, "schema_id": "x", "rules": [], "policies": "not-a-dict"},
        {"schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION, "schema_id": "x", "rules": ["not-an-object"], "policies": {}},
    ],
)
def test_malformed_documents_are_rejected_not_crashed(value):
    with pytest.raises(RelationshipSchemaError):
        RelationshipSchema.from_dict(value)


def test_load_rejects_non_json_and_missing_files(tmp_path):
    missing = tmp_path / "missing.json"
    with pytest.raises(RelationshipSchemaError):
        RelationshipSchema.load(missing)

    not_json = tmp_path / "not-json.json"
    not_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(RelationshipSchemaError):
        RelationshipSchema.load(not_json)


def test_load_rejects_symlinked_schema(tmp_path):
    real = tmp_path / "real.json"
    real.write_text(json.dumps(RelationshipSchema.default().to_dict()), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(RelationshipSchemaError, match="symlink"):
        RelationshipSchema.load(link)


def test_oversized_schema_is_refused(tmp_path):
    huge_rules = [
        {
            "carriage": "user-macro",
            "module": f"M{i}",
            "version": None,
            "parameter": "P",
            "role": "id_producer",
            "scope_key": "k",
        }
        for i in range(2001)
    ]
    doc = {
        "schema_version": CONFIG_RELATIONSHIP_SCHEMA_VERSION,
        "schema_id": "huge",
        "rules": huge_rules,
        "policies": {"k": "scoped"},
    }
    with pytest.raises(RelationshipSchemaError, match="2000 rules"):
        RelationshipSchema.from_dict(doc)
