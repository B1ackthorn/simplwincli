from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server


def _rebind_roots(monkeypatch, tmp_path) -> tuple[Path, Path]:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs.resolve())
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs.resolve())
    # Every scenario tool requires an allowlisted host, even one that opens nothing.
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["192.0.2.100"])
    return programs, outputs


def test_scenario_rebind_routes_the_shared_capability(monkeypatch, tmp_path) -> None:
    programs, outputs = _rebind_roots(monkeypatch, tmp_path)
    (programs / "scenario.json").write_text("{}", encoding="utf-8")
    (programs / "corrected.smw").write_text("[\n]\n", encoding="utf-8")
    (programs / "original.smw").write_text("[\n]\n", encoding="utf-8")

    seen: dict[str, object] = {}

    def execute(capability_id, payload, **kwargs):
        seen["capability_id"] = capability_id
        seen["payload"] = payload
        seen["kwargs"] = kwargs
        return MagicMock(to_dict=lambda: {"ok": True})

    monkeypatch.setattr(server.controller, "execute", execute)
    assert server.scenario_rebind(
        "192.0.2.100",
        "scenario.json",
        "corrected.smw",
        "rebound.json",
        from_source="original.smw",
    ) == {"ok": True}

    assert seen["capability_id"] == "processor.scenario"
    assert seen["kwargs"] == {"authorize_live": True}
    payload = seen["payload"]
    assert payload["action"] == "rebind"
    assert payload["source"] == str(programs.resolve() / "corrected.smw")
    assert payload["from_source"] == str(programs.resolve() / "original.smw")
    assert payload["output"] == str(outputs.resolve() / "rebound.json")
    assert "credential_ref" not in payload and "known_hosts" not in payload


def test_scenario_rebind_accepts_a_corrected_source_this_server_wrote(
    monkeypatch, tmp_path
) -> None:
    programs, outputs = _rebind_roots(monkeypatch, tmp_path)
    (programs / "scenario.json").write_text("{}", encoding="utf-8")
    corrected = outputs / "candidate" / "corrected.smw"
    corrected.parent.mkdir()
    corrected.write_text("[\n]\n", encoding="utf-8")
    written = outputs / "candidate" / "rebound-r2.json"
    written.write_text("{}", encoding="utf-8")

    seen: dict[str, object] = {}
    monkeypatch.setattr(
        server.controller,
        "execute",
        lambda capability_id, payload, **kwargs: (
            seen.update(payload := dict(payload)) or MagicMock(to_dict=lambda: payload)
        ),
    )
    server.scenario_rebind(
        "192.0.2.100", "scenario.json", str(corrected), "rebound.json"
    )
    assert seen["source"] == str(corrected.resolve())

    server.scenario_rebind(
        "192.0.2.100", str(written), str(corrected), "rebound-r3.json"
    )
    assert seen["scenario"] == str(written.resolve())


def test_scenario_rebind_refuses_paths_outside_both_roots(monkeypatch, tmp_path) -> None:
    programs, outputs = _rebind_roots(monkeypatch, tmp_path)
    (programs / "scenario.json").write_text("{}", encoding="utf-8")
    (programs / "corrected.smw").write_text("[\n]\n", encoding="utf-8")
    outside_smw = tmp_path / "elsewhere" / "corrected.smw"
    outside_smw.parent.mkdir()
    outside_smw.write_text("[\n]\n", encoding="utf-8")
    outside_json = tmp_path / "elsewhere" / "scenario.json"
    outside_json.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    with pytest.raises(ValueError):
        server.scenario_rebind(
            "192.0.2.100", "scenario.json", str(outside_smw), "rebound.json"
        )
    with pytest.raises(ValueError):
        server.scenario_rebind(
            "192.0.2.100", str(outside_json), "corrected.smw", "rebound.json"
        )


def test_scenario_rebind_never_replaces_an_existing_output(monkeypatch, tmp_path) -> None:
    programs, outputs = _rebind_roots(monkeypatch, tmp_path)
    (programs / "scenario.json").write_text("{}", encoding="utf-8")
    (programs / "corrected.smw").write_text("[\n]\n", encoding="utf-8")
    (outputs / "rebound.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    with pytest.raises(ValueError):
        server.scenario_rebind(
            "192.0.2.100", "scenario.json", "corrected.smw", "rebound.json"
        )
    assert (outputs / "rebound.json").read_text() == "{}"
