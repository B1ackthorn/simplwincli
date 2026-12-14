"""The MCP boundary must refuse before resolving secrets or opening a transport."""
import inspect
from unittest.mock import Mock

import pytest

pytest.importorskip("fastmcp")

from mcp_server import simpl_mcp as server


@pytest.mark.parametrize("tool", [
    server.transaction_run, server.transaction_run_candidate, server.restore_rollback, server.scenario_run,
    server.stim_digital, server.stim_analog, server.bench_stim_sequence, server.panel_stim, server.send_console_command,
])
def test_live_write_needs_deliberate_approval(monkeypatch, tool):
    monkeypatch.setattr(server, "_require_pass", lambda: pytest.fail("credential lookup"))
    monkeypatch.setattr(server, "_bench_client", lambda host: pytest.fail("connection"))
    required = {name: "fixture" for name, p in inspect.signature(tool).parameters.items()
                if p.default == inspect.Parameter.empty}
    with pytest.raises(ValueError, match="authorize_live"):
        tool(**required)


@pytest.mark.parametrize("tool", [server.build_and_deploy_program, server.deploy_program])
def test_deployment_will_only_plan_without_approval(tool, monkeypatch):
    monkeypatch.setattr(server, "_require_pass", lambda: pytest.fail("credential lookup"))
    monkeypatch.setattr(server, "_require_known_hosts", Mock(side_effect=FileNotFoundError("offline")))
    args = {k: "fixture" for k, p in inspect.signature(tool).parameters.items() if p.default == inspect.Parameter.empty}
    if tool is server.deploy_program:
        args["acknowledge_source_freshness_unproven"] = True
    with pytest.raises(FileNotFoundError, match="offline"):
        tool(**args)
    with pytest.raises(ValueError, match="authorize_live"):
        tool(**args, plan_only=False)
    with pytest.raises(ValueError, match="plan_only"):
        tool(**args, plan_only=True, authorize_live=True)


@pytest.mark.parametrize("step", [
    {"stim": "twenty"}, {"stim": "0x0"}, {"stim": "0x100000000"}, {"stim": "0x20 "},
    {"stim": "0x20", "value": True}, {"stim": "0x20", "value": 65536}, {"stim": "0x20", "pulse_ms": -1},
    {"stim": "0x20", "value": 1, "pulse_ms": 2}, {"sleep_ms": -1}, {"other": 1}, {"command": "ver"},
])
def test_entire_sequence_is_validated_before_any_contact(step, monkeypatch):
    monkeypatch.setattr(server, "_bench_client", lambda host: pytest.fail("connection"))
    with pytest.raises(ValueError):
        server.bench_stim_sequence("lab.invalid", [{"stim": "0x20"}, step], authorize_live=True)


@pytest.mark.parametrize("tool,kwargs", [(server.stim_digital, {"pulse_ms": -1}),
                                         (server.stim_digital, {"slot": 0}),
                                         (server.stim_analog, {"value": -1}),
                                         (server.stim_analog, {"value": 65536})])
def test_raw_stimulus_checks_limits_before_any_contact(tool, kwargs, monkeypatch):
    monkeypatch.setattr(server, "_bench_client", lambda host: pytest.fail("connection"))
    with pytest.raises(ValueError):
        tool("lab.invalid", "0x20", authorize_live=True, **kwargs)


def test_a_valid_pulse_uses_a_canonical_signum(monkeypatch):
    client = Mock()
    monkeypatch.setattr(server, "_bench_client", lambda host: client)
    server.stim_digital("lab.invalid", "0x00af", slot=2, authorize_live=True)
    assert client.run_command.call_args.args[0].split()[1:] == ["0x00AF", "p100"]
    client.close.assert_called_once()


def test_live_probe_stimulus_needs_approval_before_resolving_paths():
    with pytest.raises(ValueError, match="authorize_live"):
        server.scenario_probe("lab.invalid", "file", "new", "record", "lock", "policy", "build",
                              stimulus=[{"name": "Feedback"}])


@pytest.mark.parametrize("flag", [1, "true", None])
def test_only_a_boolean_approval_enables_the_live_route(flag):
    with pytest.raises(ValueError, match="authorize_live"):
        server._deployment_mode(None, flag)


@pytest.mark.parametrize("command", ["", " ", "one\ntwo", "one\rtwo", "two\x00"])
def test_console_refuses_invalid_lines_before_contact(command, monkeypatch):
    monkeypatch.setattr(server, "_bench_client", lambda host: pytest.fail("connection"))
    with pytest.raises(ValueError, match="one printable line"):
        server.send_console_command("lab.invalid", command, authorize_live=True)


def test_record_error_keeps_the_deployment_state(tmp_path):
    path = tmp_path / "record.json"
    path.write_text("existing")
    outcome = Mock(data={"schema_version": "simplwin.deploy-transaction/v1", "state": "committed"})
    outcome.to_dict.return_value = {"success": True, "data": outcome.data}
    result = server._with_record(outcome, path)
    assert result["success"] is False and result["data"]["state"] == "committed"
    assert result["evidence_errors"] and "record" not in result
    assert path.read_text() == "existing"


def test_mcp_schema_refuses_strings_and_numbers_as_approval(monkeypatch):
    import asyncio
    from fastmcp import Client, FastMCP

    fixture = FastMCP("fixture")
    fixture.tool(server.stim_digital)
    connection = Mock()
    monkeypatch.setattr(server, "_bench_client", connection)

    async def run():
        async with Client(fixture) as client:
            for flag in ("true", 1, False):
                result = await client.call_tool(
                    "stim_digital", {"host": "lab.invalid", "signum_hex": "0x20", "authorize_live": flag},
                    raise_on_error=False,
                )
                assert result.is_error
    asyncio.run(run())
    connection.assert_not_called()
