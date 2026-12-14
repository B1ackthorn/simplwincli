"""Authoring results name only facts about the artifact in ``remaining_gates``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "src/simplwin_authoring/schemas"
RESULT_SCHEMAS = sorted(
    [*SCHEMAS.glob("edit-result-v*.schema.json"), *SCHEMAS.glob("edit-intent-result-v*.schema.json"),
     SCHEMAS / "module-upgrade-result-v1.schema.json", SCHEMAS / "ide-edit-package-v2.schema.json"]
)
LEGACY_GATES = [
    ["catalog-corpus-breadth", "authorized-processor-runtime"],
    ["pin-rebind-transaction", "catalog-corpus-breadth", "authorized-processor-runtime"],
    ["explicit-review", "production-module-corpus", "external-os-matrix", "authorized-processor-runtime"],
]


def _gate_schemas(node: object, required_seen: list[list[str]], found: list[dict]) -> None:
    if isinstance(node, dict):
        properties = node.get("properties")
        if isinstance(properties, dict) and "remaining_gates" in properties:
            found.append(properties["remaining_gates"])
            required_seen.append(node.get("required", []))
        for value in node.values():
            _gate_schemas(value, required_seen, found)
    elif isinstance(node, list):
        for value in node:
            _gate_schemas(value, required_seen, found)


@pytest.mark.parametrize("path", RESULT_SCHEMAS, ids=lambda p: p.name)
def test_gates_are_optional_and_old_lists_still_validate(path: Path) -> None:
    required: list[list[str]] = []
    found: list[dict] = []
    _gate_schemas(json.loads(path.read_text()), required, found)
    if not found:
        pytest.skip("schema does not carry the field")
    assert all("remaining_gates" not in names for names in required)
    for gate_schema in found:
        validator = Draft202012Validator(gate_schema)
        for gates in [[], ["runtime-behavior-not-checked"], *LEGACY_GATES]:
            validator.validate(gates)
