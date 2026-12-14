from __future__ import annotations

from unittest.mock import Mock

import pytest

pytest.importorskip("fastmcp")

from mcp_server import access
from mcp_server.access import context, sandbox
from mcp_server.access.tokens import Principal
import mcp_server.simpl_mcp as server


def principal(*, operations=("read", "field-live"), targets=None):
    grant = access.build_grant(
        subject="field-operator",
        audience="simplwin-mcp",
        operations=operations,
        targets=targets
        if targets is not None
        else [{"host": "*", "slots": list(range(1, 11))}],
        corpus=["*"],
        output_namespace="field-operator",
    )
    return Principal(token_id="1" * 32, grant=grant, expires_utc="2030-01-01T00:00:00Z")


def test_field_authority_is_separate_from_deployment():
    caller = principal()
    offered = access.visible_tools(
        caller,
        [
            "field_open",
            "field_probe",
            "field_close",
            "deploy_program",
            "transaction_run",
        ],
    )
    assert offered == ["field_open", "field_probe", "field_close"]
    decision = access.decide(
        caller, "field_open", {"host": "198.51.100.8", "slot": 3}, default_slot=1
    )
    assert decision.allowed
    assert not access.decide(
        caller, "deploy_program", {"host": "198.51.100.8", "slot": 3}, default_slot=1
    ).allowed
    with pytest.raises(
        access.AccessContractError, match="without deployment authority"
    ):
        principal(operations=("read", "field-live", "bench-live"))


def test_public_sandbox_never_gets_operator_credentials_or_live_tools():
    caller = sandbox.build_principal(audience="simplwin-mcp", corpus=("*",))
    assert access.visible_tools(
        caller, ["server_connection_info", "field_open", "field_probe", "field_close"]
    ) == ["server_connection_info"]


def test_field_target_is_not_the_development_allowlist(monkeypatch):
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["192.0.2.175"])
    manager = Mock()
    manager.probe.return_value = {"success": True}
    monkeypatch.setattr(server, "_field_sessions", lambda: manager)
    bound, token = context.bind(principal())
    try:
        assert server.field_probe("198.51.100.8", 3, "fixture", read=["Feedback"]) == {
            "success": True
        }
        assert bound.targets == ["198.51.100.8"] and bound.slots == ["198.51.100.8#3"]
    finally:
        context.unbind(token)


def test_connection_reports_the_callers_real_access(monkeypatch):
    monkeypatch.setenv("SIMPLWIN_FIELD_ENABLED", "1")
    caller = sandbox.build_principal(audience="simplwin-mcp", corpus=("*",))
    _, token = context.bind(caller)
    try:
        report = server.server_connection_info()
        assert report["field"]["enabled"]
        assert not report["field"]["available"]
        assert "operator MCP login" in report["field"]["next"]
        route = server.controller_route("processor.scenario")
        assert "field_open" in route["mcp_access"]["access_filtered"]
        assert "field_open" not in route["mcp_access"]["tools"]
    finally:
        context.unbind(token)


def test_an_unknown_capability_names_the_tool_that_lists_them():
    with pytest.raises(ValueError, match=r"^unknown capability: scenario.validate; controller_capabilities lists"):
        server.controller_route("scenario.validate")


def test_field_reports_are_readable_without_build_authority():
    caller = principal()
    names = ["read_output_artifact", "compile_native_project", "deploy_program"]
    assert access.visible_tools(caller, names) == ["read_output_artifact"]
    decision = access.decide(caller, "read_output_artifact", {"path": "field-run/probe-0001.json"}, default_slot=1)
    assert decision.allowed and decision.operation == "field-live"
    assert not access.decide(principal(operations=("read",), targets=[]), "read_output_artifact", {}, default_slot=1).allowed


@pytest.mark.parametrize("direct", [True, False])
def test_connection_guidance_selects_the_configured_route(monkeypatch, direct):
    monkeypatch.setenv("SIMPLWIN_FIELD_ENABLED", "1")
    monkeypatch.setenv("SIMPLWIN_FIELD_ALLOW_DIRECT", "1" if direct else "0")
    monkeypatch.setenv("SIMPLWIN_FIELD_PROXY", "" if direct else "proxy:7103")
    _, token = context.bind(principal())
    try:
        report = server.server_connection_info()["field"]
        assert report["available"]
        if direct:
            assert report["direct_lan"] and not report["node_proxy"]
            assert "omit node" in report["next"]
        else:
            assert report["node_proxy"] and not report["direct_lan"]
            assert "remote network site node" in report["next"]
    finally:
        context.unbind(token)


def test_direct_host_scope_binds_even_a_wildcard_grant(monkeypatch, tmp_path):
    monkeypatch.setenv("SIMPLWIN_FIELD_ENABLED", "1")
    monkeypatch.setenv("SIMPLWIN_FIELD_ALLOW_DIRECT", "1")
    monkeypatch.setenv("SIMPLWIN_FIELD_PROXY", "")
    monkeypatch.setenv("SIMPLWIN_FIELD_HOSTS", "192.0.2.0/24,processor.example")
    manager = Mock()
    manager.open.return_value = {"success": True}
    monkeypatch.setattr(server, "_field_sessions", lambda: manager)
    monkeypatch.setattr(server, "_field_program", lambda program, sig: (tmp_path / "a.smw", tmp_path / "a.sig", False))
    monkeypatch.setattr(server, "_new_output", lambda name: tmp_path / name)
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "CRESTRON_PASS", "fixture-password")

    report = server.server_connection_info()["field"]
    assert report["direct_hosts"] == {
        "source": "operator-list", "networks": ["192.0.2.0/24"], "hostnames": ["processor.example"],
    }
    assert "field.direct_hosts" in report["next"]
    server.field_open("192.0.2.9", 3, "a.smw")
    assert manager.open.call_count == 1

    _, token = context.bind(principal())
    try:
        report = server.server_connection_info()["field"]
        assert report["direct_hosts"] is None and "direct_hosts" not in report["next"]
        from simplwin_scenario.contract import ScenarioError
        with pytest.raises(ScenarioError, match="FIELD-HOST-NOT-ALLOWED"):
            server.field_open("198.51.100.8", 3, "a.smw")
        assert manager.open.call_count == 1
        server.field_open("192.0.2.9", 3, "a.smw")
        assert manager.open.call_count == 2
    finally:
        context.unbind(token)


def test_field_stimulus_needs_approval_in_addition_to_source_acknowledgement(monkeypatch):
    manager = Mock()
    monkeypatch.setattr(server, "_field_sessions", lambda: manager)
    with pytest.raises(ValueError, match="authorize_live"):
        server.field_probe("lab.example", 1, "fixture", stimulus=[{"name": "Light"}],
                           acknowledge_unverified_source=True)
    manager.probe.assert_not_called()
