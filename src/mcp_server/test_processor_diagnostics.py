from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server
from mcp_server.access.catalog import classify, SLOT_FROM_ARGUMENT


def _owner(monkeypatch, tmp_path):
    trust = tmp_path / "known_hosts"
    trust.write_text("fixture.invalid ssh-ed25519 AAAA")
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", trust)
    monkeypatch.setattr(server, "CRESTRON_PASS", "owner-secret")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ("fixture.invalid",))
    return trust


def test_tool_routes_owner_credentials_and_granted_slot(monkeypatch, tmp_path: Path):
    trust = _owner(monkeypatch, tmp_path)
    grant = MagicMock()
    monkeypatch.setattr(server.access, "current", lambda: grant)
    report = {"schema_version": "simplwin.processor-diagnostics/v1", "status": "incomplete", "observations": []}
    execute = MagicMock(return_value=SimpleNamespace(data=report, success=False))
    monkeypatch.setattr(server.controller, "execute", execute)
    assert server.diagnose_processor("fixture.invalid", 2) == report
    grant.require_slot.assert_called_once_with("fixture.invalid", 2)
    capability, payload = execute.call_args.args
    assert capability == "processor.diagnostics.snapshot"
    assert payload["credential_ref"] == "env-dev:CRESTRON_PASS"
    assert payload["known_hosts"] == str(trust)
    assert "owner-secret" not in str(payload)
    assert execute.call_args.kwargs == {"authorize_live": True}
    assert classify("diagnose_processor").slot == SLOT_FROM_ARGUMENT


def test_tool_refuses_slot_before_connection(monkeypatch, tmp_path: Path):
    _owner(monkeypatch, tmp_path)
    grant = MagicMock()
    grant.require_slot.side_effect = ValueError("slot denied")
    monkeypatch.setattr(server.access, "current", lambda: grant)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="slot denied"):
        server.diagnose_processor("fixture.invalid", 9)
    execute.assert_not_called()


def test_tool_passes_the_log_reads_only_when_asked(monkeypatch, tmp_path: Path):
    _owner(monkeypatch, tmp_path)
    monkeypatch.setattr(server.access, "current", lambda: MagicMock())
    execute = MagicMock(return_value=SimpleNamespace(data={"status": "complete"}, success=True))
    monkeypatch.setattr(server.controller, "execute", execute)
    server.diagnose_processor("fixture.invalid", 2, contains="ignored without a log read")
    assert not {"error_log", "console_seconds", "contains"} & set(execute.call_args.args[1])
    server.diagnose_processor("fixture.invalid", 2, error_log=True, log_offset=50, console_seconds=10, contains="Example")
    payload = execute.call_args.args[1]
    assert {key: payload[key] for key in ("error_log", "log_offset", "log_limit", "console_seconds", "contains")} == {
        "error_log": True, "log_offset": 50, "log_limit": 50, "console_seconds": 10, "contains": "Example"}
    for bad in ({"log_limit": 101}, {"console_seconds": 31}, {"contains": "a\nb"}, {"error_log": 1}):
        with pytest.raises(ValueError):
            server.diagnose_processor("fixture.invalid", 2, **bad)
