from __future__ import annotations

from types import SimpleNamespace

import pytest

pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server
from mcp_server.access.catalog import SLOT_NONE, classify
from mcp_server.access.grant import BENCH_LIVE
from mcp_server.access import context
from mcp_server.access.errors import AccessDenied
from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_session.route import inspect_route


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", "site=socks5://NODE@localhost:7103/127.0.0.1")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ("site",))
    monkeypatch.setattr(server, "TARGET_POLICIES", ())
    monkeypatch.setattr(server, "controller", SimplWinController(ControllerConfig(live_host_allowlist=("site",))))
    monkeypatch.setattr(server, "_require_pass", lambda: pytest.fail("credential lookup"))
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("network contact"))


def test_tool_reports_effective_route_without_credentials_or_contact(configured):
    assert server.inspect_target_route("site", "NODE") == inspect_route("site", expected_node="NODE")


def test_tool_cannot_override_the_configured_node(configured):
    with pytest.raises(RuntimeError, match="requested site node"):
        server.inspect_target_route("site", "OTHER")


def test_tool_refuses_hosts_outside_the_allowlist(configured):
    with pytest.raises(ValueError, match="allowlist|ALLOWLIST"):
        server.inspect_target_route("ungranted", "NODE")


def test_tool_binds_the_host_to_the_callers_grant(configured, monkeypatch):
    principal = SimpleNamespace(grant=SimpleNamespace(permits_target=lambda host: False))
    _, token = context.bind(principal)
    try:
        with pytest.raises(AccessDenied, match="authorized targets"):
            server.inspect_target_route("site")
    finally:
        context.unbind(token)


def test_tool_uses_the_configured_policy_port(configured, monkeypatch):
    monkeypatch.setattr(server, "TARGET_POLICIES", ("site.json",))
    monkeypatch.setattr(server, "_host_policy", lambda host: (None, SimpleNamespace(port=2222)))
    report = server.inspect_target_route("site")
    assert report["port"] == report["destination"]["port"] == 2222
    assert report["known_hosts_name"].endswith("]:2222")


def test_route_metadata_requires_a_target_grant():
    assert classify("inspect_target_route").operation == BENCH_LIVE
    assert classify("inspect_target_route").slot == SLOT_NONE
