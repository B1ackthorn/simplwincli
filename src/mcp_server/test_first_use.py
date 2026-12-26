from __future__ import annotations

import asyncio
import json
import re

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client

from mcp_server import access, guidance
from mcp_server import simpl_mcp as server
from mcp_server.access import context, sandbox
from mcp_server.access.catalog import TOOL_CLASSES
from mcp_server.access.tokens import Principal
from mcp_server.test_toolchain_follows_promotion import OLD, generation, promote

_FIELD_ENVIRONMENT = (
    "SIMPLWIN_FIELD_ENABLED", "SIMPLWIN_FIELD_PROXY", "SIMPLWIN_FIELD_NODES", "SIMPLWIN_FIELD_ALLOW_DIRECT",
    "SIMPLWIN_FIELD_HOSTS",
)


@pytest.fixture
def bare(monkeypatch, tmp_path):
    programs = tmp_path / "programs"
    programs.mkdir()
    for name in _FIELD_ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", tmp_path / "outputs")
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "unused-assets")
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", tmp_path / "vendor")
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_FIXED", False)
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", [])
    monkeypatch.setattr(server, "CRESTRON_PASS", None)
    monkeypatch.setattr(server, "_WITHDRAWN_TOOLS", set())
    monkeypatch.setattr(server.mcp, "instructions", server.mcp.instructions)
    return tmp_path


def field_only(monkeypatch):
    monkeypatch.setattr(server, "_WITHDRAWN_TOOLS", set(TOOL_CLASSES) - server.FIELD_ONLY_TOOLS)


def install_database(tmp_path):
    store = tmp_path / "unused-assets"
    store.mkdir()
    promote(store, OLD, generation(tmp_path / "crestron", OLD))


def named_tools(text):
    return {name for name in TOOL_CLASSES if re.search(rf"\b{name}\b", text)}


def test_a_real_client_receives_initialize_instructions():
    async def run():
        async with Client(server.mcp) as client:
            return client.initialize_result.instructions

    instructions = asyncio.run(run())
    assert instructions == server.mcp.instructions
    assert "server_connection_info" in instructions and "explain_call" in instructions
    assert len(instructions.encode()) <= guidance.MAX_INSTRUCTION_BYTES


def test_instructions_follow_the_profile_and_never_name_a_withdrawn_tool(bare, monkeypatch):
    install_database(bare)
    server._install_instructions()
    programming = server.mcp.instructions
    assert "This server profile: programming." in programming
    assert "- build: available." in programming and "compile_native_project" in programming
    assert "compile_native_candidate rebuilds a bundle from bundle_program_edit_intent" in programming
    assert "bundle_program_edit_intent to apply, build once and publish a bundle" in programming
    assert "target policy names the processor and allows the slot" in programming
    assert "- field: unavailable (ROUTE-FIELD-NOT-ENABLED)." in programming

    field_only(monkeypatch)
    monkeypatch.setenv("SIMPLWIN_FIELD_ENABLED", "1")
    monkeypatch.setenv("SIMPLWIN_FIELD_PROXY", "127.0.0.1:7213")
    monkeypatch.setenv("SIMPLWIN_FIELD_NODES", "SITE-NODE")
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    server._install_instructions()
    field = server.mcp.instructions
    assert "This server profile: field debugging." in field
    assert "- field: available." in field and "pass node. Nodes enabled here: SITE-NODE." in field
    assert "- build: unavailable (ROUTE-NOT-IN-PROFILE)." in field
    assert named_tools(field) <= server.FIELD_ONLY_TOOLS
    assert "field_open" in field and "discover_programs" in field


def test_unusable_guidance_never_stops_startup(bare, monkeypatch, capsys):
    monkeypatch.setattr(guidance, "MAX_INSTRUCTION_BYTES", 10)
    server._install_instructions()
    assert server.mcp.instructions == guidance.FALLBACK_INSTRUCTIONS
    assert "instructions fallback: ValueError" in capsys.readouterr().err
    monkeypatch.setattr(guidance, "MAX_INSTRUCTION_BYTES", 4096)
    server._install_instructions()
    assert server.mcp.instructions != guidance.FALLBACK_INSTRUCTIONS


def test_routes_explain_missing_access_instead_of_hiding_the_route(bare):
    caller = sandbox.build_principal(audience="simplwin-mcp", corpus=("*",))
    _, token = context.bind(caller)
    try:
        routes = server.server_connection_info()["routes"]
    finally:
        context.unbind(token)
    assert routes["inspect"]["available"] is True
    assert routes["field"]["reason_code"] == guidance.ACCESS_NOT_GRANTED
    assert "field-live" in routes["field"]["next"] and "--direct" in routes["field"]["next"]
    assert routes["deploy"]["reason_code"] == guidance.ACCESS_NOT_GRANTED
    assert routes["field"]["tools"] == []


def test_a_field_login_is_sent_to_the_programming_endpoint_for_builds(bare, monkeypatch):
    field_only(monkeypatch)
    monkeypatch.setenv("SIMPLWIN_MCP_BUILD_ENDPOINT", "https://build.example/mcp")
    grant = access.build_grant(
        subject="field-operator", audience="simplwin-mcp", operations=("read", "field-live"),
        targets=[{"host": "*", "slots": [1]}], corpus=["*"], output_namespace="field-operator",
    )
    _, token = context.bind(Principal(token_id="1" * 32, grant=grant, expires_utc="2030-01-01T00:00:00Z"))
    try:
        routes = server.server_connection_info()["routes"]
    finally:
        context.unbind(token)
    assert routes["build"]["reason_code"] == guidance.NOT_IN_PROFILE
    assert "https://build.example/mcp" in routes["build"]["next"]
    assert routes["author"]["reason_code"] == guidance.NOT_IN_PROFILE
    assert routes["field"]["reason_code"] == guidance.FIELD_NOT_ENABLED
    assert not (bare / "outputs").exists()


def test_a_local_operator_sees_loadable_targets_and_a_login_never_does(bare, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["192.0.2.5", "192.0.2.6"])
    monkeypatch.setattr(server, "TARGET_POLICIES", ("targets/site.json",))
    monkeypatch.setattr(
        server, "_configured_policies", lambda: {"policy": SimpleNamespace(host="192.0.2.5")}
    )
    deploy = server.server_connection_info()["routes"]["deploy"]
    assert deploy["available"] is True
    assert deploy["targets"] == [
        {"host": "192.0.2.5", "target_policy": "targets/site.json"}, {"host": "192.0.2.6"},
    ]
    server._install_instructions()
    assert "192.0.2.5" not in server.mcp.instructions and "- deploy: available." in server.mcp.instructions

    caller = sandbox.build_principal(audience="simplwin-mcp", corpus=("*",))
    _, token = context.bind(caller)
    try:
        info = server.server_connection_info()
    finally:
        context.unbind(token)
    assert "192.0.2.5" not in json.dumps(info) and "targets" not in info["routes"]["deploy"]


def test_client_inventory_names_what_the_client_is_missing(bare):
    offered = sorted(server._registered_tools())
    seen = [f"mcp__simpl-windows__{name}" for name in offered if name != "explain_call"]
    report = server.server_connection_info(client_tools=seen + ["mcp__simpl-windows__retired_tool"])
    inventory = report["client_inventory"]
    assert inventory["missing_from_client"] == ["explain_call"]
    assert inventory["not_offered_by_server"] == ["retired_tool"]
    assert inventory["consistent"] is False and "not a failed registration" in inventory["next"]
    assert inventory["server_source_sha"] == server.SOURCE_IDENTITY["source_sha"]
    assert server.server_connection_info(client_tools=offered)["client_inventory"]["consistent"] is True
    with pytest.raises(ValueError, match="client-tools-invalid"):
        server.server_connection_info(client_tools=["x"] * (guidance.MAX_CLIENT_TOOLS + 1))


def test_start_guide_is_served_identically_and_limited_to_this_connection(bare, monkeypatch):
    install_database(bare)

    async def read():
        async with Client(server.mcp) as client:
            prompt = await client.get_prompt("start-here")
            resource = await client.read_resource("simpl://start")
        return prompt.messages[0].content.text, resource[0].text

    prompt, resource = asyncio.run(read())
    assert prompt == resource == server._start_guide()
    assert "### Build\n1. compile_native_project once for the locked project" in prompt
    assert "compile_native_candidate for a published edit bundle" in prompt
    assert "1. discover_programs(query) for a handle." in prompt
    assert "A successful build is not a loaded program" in prompt and "acceptance" not in prompt

    field_only(monkeypatch)
    guide = server._start_guide()
    assert named_tools(guide) <= server.FIELD_ONLY_TOOLS
    assert "author is unavailable (ROUTE-NOT-IN-PROFILE)" in guide


def test_diagnosis_names_the_tools_this_connection_lacks(bare, monkeypatch):
    assert "does not offer" not in server._diagnose_guide().split("# diagnose-misbehaving-program")[0]
    field_only(monkeypatch)
    preface = server._diagnose_guide().split("# diagnose-misbehaving-program")[0]
    assert "scenario_probe" in preface and "plan_module_upgrade" in preface
    assert "field_open" not in preface.split("does not offer:")[1]


def test_field_profile_keeps_the_guidance_tools():
    assert {"server_connection_info", "explain_call"} <= server.FIELD_ONLY_TOOLS
    assert TOOL_CLASSES["explain_call"].operation == access.READ


def _stdio_exchange(tmp_path, extra):
    import os
    import sys
    from pathlib import Path

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    root = Path(__file__).resolve().parents[2]
    programs = tmp_path / "programs"
    programs.mkdir()
    (tmp_path / "known_hosts").write_bytes(b"")
    environment = {
        name: value for name, value in os.environ.items()
        if not name.startswith(("SIMPL_", "SIMPLWIN_", "MCP_", "CRESTRON_"))
    }
    environment.update(
        PYTHONPATH=os.pathsep.join((str(root / "src"), *sys.path)),
        SIMPL_PROGRAMS_ROOT=str(programs),
        SIMPLWIN_ASSET_STORE=str(tmp_path / "unused-assets"),
        SIMPLWIN_OUTPUT_ROOT=str(tmp_path / "outputs"),
        SIMPL_KNOWN_HOSTS=str(tmp_path / "known_hosts"),
        SIMPL_BENCH_ALLOWLIST="",
        MCP_BIND_HOST="127.0.0.1",
        MCP_TRANSPORT="stdio",
        **extra,
    )
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_server.simpl_mcp"], env=environment, cwd=str(root),
    )

    async def exchange():
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                initialized = await session.initialize()
                tools = {tool.name for tool in (await session.list_tools()).tools}
                connection = await session.call_tool("server_connection_info", {"client_tools": sorted(tools)})
                guide = await session.read_resource("simpl://start")
                return initialized.instructions, tools, connection.structuredContent, guide.contents[0].text

    return asyncio.run(asyncio.wait_for(exchange(), timeout=30))


def test_a_fresh_direct_field_client_is_told_its_route_over_real_stdio(tmp_path):
    instructions, tools, connection, guide = _stdio_exchange(tmp_path, {
        "SIMPLWIN_FIELD_ONLY": "1", "SIMPLWIN_FIELD_ENABLED": "1",
        "SIMPLWIN_FIELD_ALLOW_DIRECT": "1", "CRESTRON_USER": "operator", "CRESTRON_PASS": "fixture-password",
    })
    assert tools == set(server.FIELD_ONLY_TOOLS)
    assert "This server profile: field debugging." in instructions
    assert "- field: available." in instructions and "omit node" in instructions
    assert "- build: unavailable (ROUTE-NOT-IN-PROFILE)." in instructions
    assert named_tools(instructions) <= tools and named_tools(guide) <= tools
    assert connection["routes"]["field"]["available"] is True
    assert connection["routes"]["field"]["tools"] == ["field_open", "field_probe", "field_close", "field_home_log"]
    assert "home_log_read" in connection["routes"]["inspect"]["tools"]
    assert "field_home_log" in instructions and "home_log_read" in guide
    assert connection["client_inventory"]["consistent"] is True
    assert "fixture-password" not in json.dumps(connection) + instructions + guide


@pytest.mark.parametrize("installed", [False, True], ids=["fresh", "installed"])
def test_a_programming_client_is_told_the_native_build_route_over_real_stdio(tmp_path, installed):
    if installed:
        install_database(tmp_path)
    instructions, tools, connection, guide = _stdio_exchange(tmp_path, {})
    assert "This server profile: programming." in instructions
    assert "- deploy: unavailable (ROUTE-LIVE-TARGET-NOT-CONFIGURED)." in instructions
    build = connection["routes"]["build"]
    assert "compile_native_project" in build["tools"] and set(build["tools"]) <= tools
    assert build["available"] is installed
    if installed:
        assert build["reason_code"] is None
        assert connection["crestron_database"]["folder"]["agrees"] is True
        assert "- build: available." in instructions
        assert "compile_native_project once for the locked project" in guide
    else:
        reason = "ROUTE-CRESTRON-DATABASE-NOT-INSTALLED"
        next_step = "Run simplwin setup on this server or use a server with the Crestron database installed."
        assert build["reason_code"] == reason and build["next"] == next_step
        assert f"- build: unavailable ({reason}). {next_step}" in instructions
        assert f"- **build** — unavailable ({reason}). {next_step}" in guide
        assert f"### Build\nNot possible on this connection: build is unavailable ({reason}). {next_step}" in guide
        assert str(tmp_path) not in json.dumps(connection)
    assert "toolchains" not in connection
    assert str(tmp_path) not in json.dumps(connection["routes"]) + instructions + guide
