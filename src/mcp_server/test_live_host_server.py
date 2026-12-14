from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
from unittest.mock import MagicMock

import pytest

pytest.importorskip("fastmcp")

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server import simpl_mcp as server
from simpl_uploader import transaction as transaction_module
from simpl_uploader import transaction_cli
from simplwin_controller.controller import ControllerConfig, SimplWinController
from simplwin_controller.tests.synthetic_site import ROUTE_KIND, write_profile

HOST = "192.0.2.175"
NODE = "EXAMPLE-NODE"
ROUTE = f"{HOST}=socks5://{NODE}@127.0.0.1:7213"


@pytest.fixture(autouse=True)
def _site_profile(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIMPLWIN_SITE_PROFILE", str(write_profile(tmp_path_factory.mktemp("site"))))


def _policy(path: Path, *, host: str = HOST, node: str | None = NODE, slots=(2,)) -> Path:
    document = {
        "schema_version": "simplwin.target-policy/v1",
        "target_id": "site/dev/example-processor",
        "target_profile": "crestron/cp4n/logic-micro-v1",
        "endpoint": {"host": host, "port": 22},
        "identity_sha256": "a" * 64,
        "classification": "lab",
        "allowed_slots": list(slots),
        "transactional_deploy": True,
        "runtime_truth_table_required": False,
    }
    if node is not None:
        document["route"] = {"kind": ROUTE_KIND, "node": node}
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


@pytest.fixture
def bench(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Path]:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    (programs / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (programs / "rollback.lpz").write_bytes(b"PK rollback")
    policy = _policy(programs / "target-policy.json")
    known_hosts = programs / "known_hosts"
    known_hosts.write_text(f"{HOST} ecdsa-sha2-nistp256 AAAAfixture\n", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", [HOST])
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", known_hosts)
    monkeypatch.setattr(server, "TARGET_POLICIES", ())
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", ROUTE)
    return {"programs": programs, "outputs": outputs, "policy": policy, "known_hosts": known_hosts}


def _restore_document(route: dict | None = None) -> dict:
    return {
        "schema_version": "simplwin.rollback-restore/v1",
        "state": "restored",
        "success": True,
        "restore_id": "0" * 32,
        "target": {
            "host": HOST,
            "slot": 2,
            "route": route or {"kind": ROUTE_KIND, "node": NODE, "proxy": "127.0.0.1:7213"},
        },
        "rollback_artifact": {"name": "rollback.lpz", "sha256": "b" * 64, "bytes": 11},
    }


def _real_controller(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        server,
        "controller",
        SimplWinController(
            ControllerConfig(
                repo_root=server._ROOT,
                live_host_allowlist=(HOST,),
                profile="product-native",
            )
        ),
    )


def test_restore_rollback_is_the_cli_restore_and_writes_the_cli_record(
    bench, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[dict] = []

    def fake_restore(**kwargs):
        calls.append(kwargs)
        return transaction_module.RollbackRestoreResult(_restore_document())

    monkeypatch.setattr(transaction_module, "restore_locked_rollback", fake_restore)
    monkeypatch.setattr(transaction_cli, "restore_locked_rollback", fake_restore)
    monkeypatch.setenv("CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setenv("CRESTRON_USER", "operator")
    _real_controller(monkeypatch)

    result = server.restore_rollback(
        HOST,
        "simplwin.lock.json",
        "rollback.lpz",
        "target-policy.json",
        "site/mcp-test",
        slot=2,
        record_name="restore-1",
        authorize_live=True,
    )

    assert result["success"] is True
    record = bench["outputs"] / "restore-1.json"
    assert result["record"]["path"] == str(record)
    (call,) = calls
    assert call["lock_path"] == str(bench["programs"] / "simplwin.lock.json")
    assert call["rollback_lpz_path"] == str(bench["programs"] / "rollback.lpz")
    assert call["target_policy_path"] == str(bench["policy"])
    assert call["slot"] == 2 and call["user"] == "operator"
    assert call["password"] == "configured-sentinel"

    cli_record = tmp_path / "cli-restore.json"
    code = transaction_cli.main(
        [
            "restore-rollback",
            "--lock", str(bench["programs"] / "simplwin.lock.json"),
            "--rollback-lpz", str(bench["programs"] / "rollback.lpz"),
            "--target-policy", str(bench["policy"]),
            "--actor-id", "site/mcp-test",
            "--slot", "2",
            "--result", str(cli_record),
            "--authorize-live",
            "--user", "operator",
            "--known-hosts", str(bench["known_hosts"]),
        ]
    )
    assert code == 0
    assert record.read_bytes() == cli_record.read_bytes()


def test_restore_rollback_payload_is_closed_and_names_the_credential(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    server.restore_rollback(
        HOST, "simplwin.lock.json", "rollback.lpz", "target-policy.json", "site/a", slot=2,
        authorize_live=True,
    )

    (name, payload), kwargs = execute.call_args
    assert name == "program.deploy" and kwargs == {"authorize_live": True}
    assert payload["action"] == "restore-rollback"
    assert payload["password_env"] == "CRESTRON_PASS"
    assert "password" not in payload
    for forbidden in ("lpz_path", "build_result", "package_path", "attestation"):
        assert forbidden not in payload


def _capture_restore(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)
    return execute


def test_restore_rollback_takes_an_adopted_project_from_the_callers_outputs(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = bench["outputs"] / "adopted"
    (project / "rollback").mkdir(parents=True)
    (project / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (project / "rollback" / "rollback.lpz").write_bytes(b"PK adopted")
    execute = _capture_restore(monkeypatch)

    server.restore_rollback(
        HOST, "adopted/simplwin.lock.json", "adopted/rollback/rollback.lpz", "target-policy.json", "site/a", slot=2,
        authorize_live=True,
    )

    payload = execute.call_args.args[1]
    assert payload["lock"] == str(project / "simplwin.lock.json")
    assert payload["rollback_lpz_path"] == str(project / "rollback" / "rollback.lpz")


def test_restore_rollback_never_reads_another_callers_outputs(
    bench, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from mcp_server import access
    from mcp_server.access import context, grant

    other = bench["outputs"] / "other" / "adopted"
    other.mkdir(parents=True)
    (other / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (other / "rollback.lpz").write_bytes(b"PK other")
    execute = _capture_restore(monkeypatch)
    caller = access.Principal(
        token_id="deadbeef",
        grant=grant.build_grant(
            subject="agent@example.com", audience="restore-namespace-test", operations=["read", "bench-live"],
            corpus=["*"], targets=[{"host": HOST, "slots": [2]}], output_namespace="agent",
        ),
        expires_utc="2099-01-01T00:00:00Z",
    )

    _context, token = context.bind(caller)
    try:
        for lock in ("../other/adopted/simplwin.lock.json", str(other / "simplwin.lock.json")):
            with pytest.raises((ValueError, FileNotFoundError), match="programs root"):
                server.restore_rollback(HOST, lock, "rollback.lpz", "target-policy.json", "site/a", slot=2, authorize_live=True)
    finally:
        context.unbind(token)
    execute.assert_not_called()


def test_a_missing_program_refusal_names_no_hosting_arrangement(bench) -> None:
    with pytest.raises(FileNotFoundError) as missing:
        server._safe_path("absent/Room.smw")
    with pytest.raises(ValueError) as escaped:
        server._safe_path("../Room.smw")

    for text in (str(missing.value), str(escaped.value)):
        assert "programs root" in text and "discover_programs" in text
        assert "programs.repos" not in text and "program sync" not in text and "README" not in text


@pytest.mark.parametrize("extra", ["lpz_path", "build_result", "package_path", "attestation"])
def test_controller_restore_refuses_any_artifact_input(extra: str) -> None:
    from simplwin_controller.adapters import AdapterInputError, deploy_program

    with pytest.raises(AdapterInputError, match="accepts no artifact input"):
        deploy_program({"action": "restore-rollback", extra: "/x"})


def test_controller_restore_refuses_unexpected_fields(tmp_path: Path) -> None:
    from simplwin_controller.adapters import AdapterInputError, deploy_program

    payload = {
        "action": "restore-rollback",
        "lock": "/l",
        "rollback_lpz_path": "/r.lpz",
        "target_policy": "/p.json",
        "actor_id": "a",
        "host": HOST,
        "known_hosts": "/k",
        "manifest": "/m.json",
    }
    with pytest.raises(AdapterInputError, match="unexpected fields: manifest"):
        deploy_program(payload)


def test_an_existing_record_is_refused_before_any_contact(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    (bench["outputs"] / "taken.json").write_text("{}", encoding="utf-8")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="new file under the output root"):
        server.restore_rollback(
            HOST, "simplwin.lock.json", "rollback.lpz", "target-policy.json", "a",
            slot=2, record_name="taken",
            authorize_live=True,
        )
    execute.assert_not_called()


def test_deploy_run_record_carries_freshness_like_the_cli(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    (bench["outputs"] / "p.lpz").write_bytes(b"PK")
    (bench["outputs"] / "r.json").write_text("{}", encoding="utf-8")
    outcome = MagicMock()
    outcome.data = {"schema_version": "simplwin.deploy-transaction/v1", "state": "committed"}
    outcome.source_freshness = {"established": False, "basis": "caller_supplied_artifact"}
    outcome.to_dict.return_value = {"success": True}
    monkeypatch.setattr(server.controller, "execute", MagicMock(return_value=outcome))

    result = server.deploy_program(
        HOST, "p.lpz", "r.json", "simplwin.lock.json", "rollback.lpz",
        "target-policy.json", "a", acknowledge_source_freshness_unproven=True,
        slot=2, record_name="deploy-1",
        authorize_live=True,
    )

    written = (bench["outputs"] / "deploy-1.json").read_text(encoding="utf-8")
    assert written == transaction_cli.render_record(
        {**outcome.data, "source_freshness": outcome.source_freshness}
    )
    assert result["record"]["bytes"] == len(written.encode("utf-8"))


def test_a_refusal_with_no_document_writes_no_record(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome = MagicMock()
    outcome.data = {}
    outcome.to_dict.return_value = {"success": False}
    monkeypatch.setattr(server.controller, "execute", MagicMock(return_value=outcome))

    result = server.restore_rollback(
        HOST, "simplwin.lock.json", "rollback.lpz", "target-policy.json", "a",
        slot=2, record_name="none",
        authorize_live=True,
    )

    assert "record" not in result
    assert not (bench["outputs"] / "none.json").exists()


def _scenario_files(bench) -> dict[str, Path]:
    programs, outputs = bench["programs"], bench["outputs"]
    source = programs / "program.smw"
    source.write_text("[\n]\n", encoding="utf-8")
    deployed = outputs / "deploy1"
    deployed.mkdir()
    files = {
        "source": source,
        "record": outputs / "deploy-1.json",
        "build_result": deployed / "attestation.json",
        "sig": deployed / "program.sig",
    }
    for key in ("record", "build_result"):
        files[key].write_text("{}", encoding="utf-8")
    files["sig"].write_bytes(b"sig")
    return files


def test_watch_uses_the_machine_lease_and_binds_this_servers_own_outputs(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _scenario_files(bench)
    monkeypatch.setattr(server.access, "require_document_target", lambda path: None)
    execute = MagicMock(return_value={"success": True})
    monkeypatch.setattr(server, "_execute_with_redaction", lambda *a, **k: execute(*a, **k))

    server.scenario_watch(
        HOST, "program.smw", str(files["sig"]), "target-policy.json", ["Out"], 5.0,
        "watch1", 2, deploy_record=str(files["record"]),
        project_lock="simplwin.lock.json", build_result=str(files["build_result"]),
    )

    (name, payload), _ = execute.call_args
    assert name == "processor.scenario"
    assert "lease_dir" not in payload
    assert Path(payload["record"]).parent.is_dir()
    assert Path(payload["transcript"]).parent == Path(payload["record"]).parent
    assert payload["deploy_record"] == str(files["record"])
    assert payload["build_result"] == str(files["build_result"])
    assert payload["vendor_sig"] == str(files["sig"])


def test_binding_inputs_outside_both_roots_are_refused(bench, tmp_path: Path) -> None:
    stray = tmp_path / "stray.json"
    stray.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="escapes the programs and output roots"):
        server._binding_input(str(stray), suffix=".json")


@pytest.fixture
def policy_bound(bench, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    monkeypatch.setattr(server, "TARGET_POLICIES", ("target-policy.json",))
    return bench


def test_policy_bound_host_must_be_named_by_a_policy(policy_bound, monkeypatch) -> None:
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", [HOST, "192.0.2.9"])
    with pytest.raises(ValueError, match="not named by exactly one"):
        server._check_host("192.0.2.9")
    assert server._check_host(HOST) == HOST


def test_policy_bound_host_refuses_a_route_the_policy_does_not_name(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SIMPLWIN_TARGET_ROUTES")
    with pytest.raises(ValueError, match="target policy requires route"):
        server._check_host(HOST)
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", f"{HOST}=socks5://OTHER-NODE@127.0.0.1:7213")
    with pytest.raises(ValueError, match="target policy requires route"):
        server._check_host(HOST)


def test_policy_bound_target_policy_argument_must_be_configured(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    _policy(policy_bound["programs"] / "other-policy.json")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="not one of this server's target policies"):
        server.restore_rollback(
            HOST, "simplwin.lock.json", "rollback.lpz", "other-policy.json", "a", slot=2,
            authorize_live=True,
        )
    execute.assert_not_called()


@pytest.mark.parametrize(
    "call",
    [
        lambda: server.send_console_command(HOST, "ver", authorize_live=True),
        lambda: server.stim_digital(HOST, "0x20", slot=2, authorize_live=True),
        lambda: server.stim_analog(HOST, "0x20", 1, slot=2, authorize_live=True),
        lambda: server.watch_signals(HOST, 1.0, slot=2),
    ],
)
def test_policy_bound_server_refuses_unbindable_tools_before_connecting(
    policy_bound, monkeypatch: pytest.MonkeyPatch, call
) -> None:
    client = MagicMock(side_effect=AssertionError("connected"))
    monkeypatch.setattr(server.ctpdbg, "CtpClient", client)
    with pytest.raises(ValueError, match="bind no program identity or slot"):
        call()
    client.assert_not_called()


def test_policy_bound_read_only_health_still_connects(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = MagicMock()
    client.return_value.prompt = "CP4N>"
    client.return_value.run_command.return_value = "ok"
    monkeypatch.setattr(server.ctpdbg, "CtpClient", client)
    assert server.bench_health(HOST)["auth_ok"] is True


def test_policy_bound_diagnose_refuses_a_slot_outside_the_policy(policy_bound) -> None:
    with pytest.raises(ValueError, match="slot 1 is not allowed"):
        server.diagnose_processor(HOST, 1)


def _scenario_document(path: Path, *, host: str = HOST, slot: int = 2) -> Path:
    path.write_text(
        json.dumps({"binding": {"target": {"host": host, "port": 22, "slot": slot}}}),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(
    ("host", "slot", "message"),
    [(HOST, 3, "slot 3 is not allowed"), ("203.0.113.9", 2, "scenario binds host")],
)
def test_policy_bound_scenario_run_binds_the_documents_target(
    policy_bound, monkeypatch: pytest.MonkeyPatch, host: str, slot: int, message: str
) -> None:
    (policy_bound["programs"] / "program.smw").write_text("[\n]\n", encoding="utf-8")
    _scenario_document(policy_bound["programs"] / "scenario.json", host=host, slot=slot)
    monkeypatch.setattr(server.access, "require_document_target", lambda path: None)
    execute = MagicMock()
    monkeypatch.setattr(server, "_execute_with_redaction", execute)
    with pytest.raises(ValueError, match=message):
        server.scenario_run(HOST, "scenario.json", "program.smw", "run1", authorize_live=True)
    execute.assert_not_called()


def test_policy_bound_scenario_run_uses_the_machine_lease(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    (policy_bound["programs"] / "program.smw").write_text("[\n]\n", encoding="utf-8")
    _scenario_document(policy_bound["programs"] / "scenario.json")
    monkeypatch.setattr(server.access, "require_document_target", lambda path: None)
    execute = MagicMock(return_value={"success": True})
    monkeypatch.setattr(server, "_execute_with_redaction", execute)
    server.scenario_run(HOST, "scenario.json", "program.smw", "run1", authorize_live=True)
    (_name, payload), _ = execute.call_args
    assert payload["host"] == HOST and "lease_dir" not in payload


def test_install_target_policies_withdraws_unbindable_tools(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    removed: list[str] = []
    monkeypatch.setattr(server.mcp, "remove_tool", removed.append)
    server._install_target_policies()
    assert removed == list(server.POLICY_UNBINDABLE_TOOLS)


def test_install_target_policies_refuses_a_host_outside_the_allowlist(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["192.0.2.9"])
    with pytest.raises(ValueError, match="outside SIMPL_BENCH_ALLOWLIST"):
        server._install_target_policies()


def test_install_target_policies_refuses_two_policies_for_one_host(
    policy_bound, monkeypatch: pytest.MonkeyPatch
) -> None:
    _policy(policy_bound["programs"] / "second.json")
    monkeypatch.setattr(server, "TARGET_POLICIES", ("target-policy.json", "second.json"))
    with pytest.raises(ValueError, match="one host more than once"):
        server._install_target_policies()


def test_real_stdio_policy_bound_server_lists_restore_and_withdraws_raw_tools(
    tmp_path: Path,
) -> None:
    root = Path(__file__).resolve().parents[2]
    programs = tmp_path / "programs"
    programs.mkdir()
    _policy(programs / "target-policy.json")
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_bytes(b"")
    environment = {
        name: value for name, value in os.environ.items()
        if not name.startswith(("SIMPL_", "SIMPLWIN_", "MCP_", "CRESTRON_"))
    }
    environment.update(
        PYTHONPATH=os.pathsep.join((str(root / "src"), *sys.path)),
        SIMPL_PROGRAMS_ROOT=str(programs),
        SIMPLWIN_ASSET_STORE=str(tmp_path / "unused-assets"),
        SIMPLWIN_OUTPUT_ROOT=str(tmp_path / "outputs"),
        SIMPL_KNOWN_HOSTS=str(known_hosts),
        SIMPL_BENCH_ALLOWLIST=HOST,
        SIMPL_TARGET_POLICIES="target-policy.json",
        SIMPLWIN_TARGET_ROUTES=ROUTE,
        SIMPLWIN_SITE_PROFILE=os.environ["SIMPLWIN_SITE_PROFILE"],
        MCP_BIND_HOST="127.0.0.1",
        MCP_TRANSPORT="stdio",
    )
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_server.simpl_mcp"], env=environment, cwd=str(root),
    )

    async def exchange() -> set[str]:
        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return {tool.name for tool in (await session.list_tools()).tools}

    names = asyncio.run(exchange())
    assert "restore_rollback" in names
    assert {"build_and_deploy_program", "scenario_watch", "scenario_run"} <= names
    assert not names & set(server.POLICY_UNBINDABLE_TOOLS)
    assert len(names) == len(asyncio.run(server.mcp.list_tools())) - len(
        server.POLICY_UNBINDABLE_TOOLS
    )


def test_offline_contract_reads_a_sig_this_server_published(
    bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _scenario_files(bench)
    execute = MagicMock(return_value={"success": True})
    monkeypatch.setattr(server, "_execute_with_redaction", execute)

    server.scenario_contract(HOST, "program.smw", vendor_sig=str(files["sig"]))

    (_name, payload), _ = execute.call_args
    assert payload["vendor_sig"] == str(files["sig"])


def test_an_output_path_may_name_the_root_through_an_aliased_ancestor(
    bench, tmp_path: Path
) -> None:
    record = bench["outputs"] / "watch" / "watch.jsonl"
    record.parent.mkdir()
    record.write_text("{}\n", encoding="utf-8")
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path)

    resolved = server._safe_output_file(
        str(alias / "outputs" / "watch" / "watch.jsonl"), suffixes=(".jsonl",)
    )

    assert resolved == record.resolve()


def test_a_symlink_beneath_the_output_root_is_still_refused(bench, tmp_path: Path) -> None:
    outside = tmp_path / "outside.jsonl"
    outside.write_text("{}\n", encoding="utf-8")
    (bench["outputs"] / "link.jsonl").symlink_to(outside)

    with pytest.raises(ValueError, match="regular file under output root"):
        server._safe_output_file(str(bench["outputs"] / "link.jsonl"), suffixes=(".jsonl",))
