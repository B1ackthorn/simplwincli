from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import pytest

from simplwin_controller import adapters, discovery


def test_catalog_discovery_actions_remain_inside_catalog_capability(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = tmp_path / "store"
    store.mkdir()
    lock = tmp_path / "lock.json"
    lock.write_text("{}", encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        discovery,
        "catalog_modules",
        lambda *args: calls.append(args) or ([{"filename": "A.umc"}], "a" * 64, ""),
    )

    result = adapters.query_module_catalog(
        {
            "action": "discovery-modules",
            "store": str(store),
            "lock": str(lock),
            "query": "",
        }
    )

    assert result.success is True
    assert result.data["schema_version"] == "simplwin.catalog-modules-collection/v1"
    assert result.data["rows"] == [{"filename": "A.umc"}]
    assert calls == [(store.absolute(), lock.absolute(), "")]
    with pytest.raises(adapters.AdapterInputError, match="non-empty"):
        adapters.query_module_catalog(
            {"action": "search", "store": str(store), "lock": str(lock), "query": ""}
        )


def test_program_inspection_action_uses_shared_collector_without_legacy_reload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = tmp_path / "Fixture.smw"
    source.write_bytes(b"not parsed by this test")
    monkeypatch.setattr(
        discovery,
        "program_inspection",
        lambda *args: ([{"symbol_handle": 7}], {"counts": {}}, "b" * 64, "7"),
    )
    monkeypatch.setattr(
        adapters,
        "_load_program",
        lambda _path: pytest.fail("legacy program loader bypassed shared collector"),
    )

    result = adapters.parse_program(
        {
            "path": str(source),
            "action": "inspection-collection",
            "section": "inputs",
            "symbol_handle": 7,
        }
    )

    assert result.success is True
    assert result.data["rows"] == [{"symbol_handle": 7}]
    assert result.data["snapshot_sha256"] == "b" * 64


def test_schema_action_exposes_packaged_bytes_without_planning() -> None:
    result = adapters.query_module_catalog({"action": "upgrade-request-schema"})
    schema_path = (
        Path(__file__).resolve().parents[3]
        / "src/simplwin_authoring/schemas/module-upgrade-request-v1.schema.json"
    )
    assert result.success is True
    assert (
        result.data["request_schema_sha256"]
        == sha256(schema_path.read_bytes()).hexdigest()
    )
