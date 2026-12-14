from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

from mcp_server import access  # noqa: E402
from mcp_server.access import context, grant as grant_mod  # noqa: E402

import mcp_server.simpl_mcp as server  # noqa: E402


AUDIENCE = "simplwin-mcp-scenario-transaction-handle-test"


def make_grant(**overrides):
    fields = {
        "subject": "agent@example.com",
        "audience": AUDIENCE,
        "operations": ["read"],
        "corpus": ["*"],
        "targets": [],
        "output_namespace": "agent",
    }
    fields.update(overrides)
    return grant_mod.build_grant(**fields)


def bind(token_id: str = "deadbeef", **grant_overrides):
    principal = access.Principal(
        token_id=token_id,
        grant=make_grant(**grant_overrides),
        expires_utc="2099-01-01T00:00:00Z",
    )
    return context.bind(principal)


def unbind(token) -> None:
    context.unbind(token)


@pytest.fixture
def roots(tmp_path, monkeypatch):
    programs = tmp_path / "corpus"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    known_hosts = programs.parent / "known_hosts"
    known_hosts.write_text("bench.example ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs.resolve())
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs.resolve())
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["bench.example"])
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", known_hosts)
    return programs.resolve(), outputs.resolve()


def _write(root: Path, relative: str, content: str = "[\n]\n") -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class _Outcome:
    """A minimal stand-in for `simplwin_controller.controller.ExecutionResult`."""

    def __init__(self, data: dict[str, Any], *, success: bool = True) -> None:
        self._data = data
        self.success = success

    def to_dict(self) -> dict[str, Any]:
        return dict(self._data)


def _capturing_execute(seen: dict[str, Any], *, success: bool = True, reason: str = ""):
    def execute(capability_id, payload, **kwargs):
        seen["capability_id"] = capability_id
        seen["payload"] = dict(payload)
        seen["kwargs"] = kwargs
        return _Outcome(
            {"success": success, "reason": reason, "data": {}}, success=success
        )

    return execute


def _handle_for(programs: Path, relative: str) -> str:
    return server._program_handle(Path(relative).as_posix())


def test_scenario_contract_accepts_a_handle(roots, monkeypatch):
    programs, _ = roots
    smw = _write(programs, "Site/Lobby.smw")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_contract("bench.example", handle)
    assert seen["payload"]["source"] == str(smw.resolve())
    assert seen["kwargs"] == {"authorize_live": True}

    server.scenario_contract("bench.example", "Site/Lobby.smw")
    assert seen["payload"]["source"] == str(smw.resolve())


def test_scenario_resolve_accepts_a_handle(roots, monkeypatch):
    programs, _ = roots
    smw = _write(programs, "Site/Lobby.smw")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_resolve("bench.example", handle, ["Foo"])
    assert seen["payload"]["source"] == str(smw.resolve())


def test_scenario_probe_accepts_a_handle(roots, monkeypatch):
    programs, _ = roots
    smw = _write(programs, "Site/Lobby.smw")
    handle = _handle_for(programs, "Site/Lobby.smw")
    deploy_record = _write(programs, "deploy.json", "{}")
    project_lock = _write(programs, "lock.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    build_result = _write(programs, "build.json", "{}")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_probe(
        "bench.example",
        handle,
        "out-1",
        str(deploy_record),
        str(project_lock),
        str(target_policy),
        str(build_result),
        plan_only=True,
    )
    assert seen["payload"]["source"] == str(smw.resolve())


def test_scenario_probe_accepts_an_adopted_project_in_the_callers_outputs(roots, monkeypatch):
    programs, outputs = roots
    smw = _write(outputs, "adopted/Program/Lobby.smw")
    lock = _write(outputs, "adopted/simplwin.lock.json", "{}")
    _write(outputs, "deploy.json", "{}")
    _write(outputs, "adopted-build/compile-result.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_probe(
        "bench.example",
        "adopted/Program/Lobby.smw",
        "out-1",
        "deploy.json",
        "adopted/simplwin.lock.json",
        str(target_policy),
        "adopted-build/compile-result.json",
        plan_only=True,
    )
    assert seen["payload"]["source"] == str(smw.resolve())
    assert seen["payload"]["lock"] == str(lock.resolve())


def test_scenario_probe_never_reads_another_callers_adopted_project(roots, monkeypatch):
    programs, outputs = roots
    _write(outputs, "other/adopted/Program/Lobby.smw")
    _write(outputs, "other/adopted/simplwin.lock.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    _write(outputs, "agent/deploy.json", "{}")
    _write(outputs, "agent/build.json", "{}")
    _context, token = bind(output_namespace="agent")
    try:
        for source in ("../other/adopted/Program/Lobby.smw", str(outputs / "other/adopted/Program/Lobby.smw")):
            with pytest.raises((ValueError, FileNotFoundError, PermissionError), match="programs root"):
                server.scenario_probe(
                    "bench.example", source, "out-1", "deploy.json", "../other/adopted/simplwin.lock.json",
                    str(target_policy), "build.json", plan_only=True,
                )
    finally:
        unbind(token)
    execute.assert_not_called()


def test_scenario_validate_accepts_a_handle(roots, monkeypatch):
    programs, _ = roots
    smw = _write(programs, "Site/Lobby.smw")
    scenario = _write(programs, "scenario.json", "{}")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_validate("bench.example", str(scenario), handle)
    assert seen["payload"]["source"] == str(smw.resolve())
    assert seen["payload"]["scenario"] == str(scenario.resolve())


def test_scenario_run_accepts_a_handle(roots, monkeypatch):
    programs, _ = roots
    smw = _write(programs, "Site/Lobby.smw")
    scenario = _write(programs, "scenario.json", "{}")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_run("bench.example", str(scenario), handle, "out-1", authorize_live=True)
    assert seen["payload"]["source"] == str(smw.resolve())


def test_scenario_replay_accepts_a_handle(roots, monkeypatch):
    programs, outputs = roots
    smw = _write(programs, "Site/Lobby.smw")
    scenario = _write(programs, "scenario.json", "{}")
    result = outputs / "result.json"
    result.write_text("{}", encoding="utf-8")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_replay("bench.example", str(result), str(scenario), source=handle)
    assert seen["payload"]["source"] == str(smw.resolve())

    server.scenario_replay("bench.example", str(result), str(scenario))
    assert "source" not in seen["payload"]


def test_transaction_validate_accepts_a_handle(roots, monkeypatch):
    programs, outputs = roots
    smw = _write(programs, "Site/Lobby.smw")
    transaction_doc = _write(programs, "transaction.json", "{}")
    scenario = _write(programs, "scenario.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    package = outputs / "Program.lpz"
    package.write_bytes(b"\x00")
    build_result = outputs / "compile-result.json"
    build_result.write_text("{}", encoding="utf-8")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.transaction_validate(
        "bench.example",
        str(transaction_doc),
        str(package),
        str(build_result),
        handle,
        str(scenario),
        str(target_policy),
        "preserve-1",
    )
    assert seen["payload"]["source"] == str(smw.resolve())


def test_transaction_run_accepts_a_handle(roots, monkeypatch):
    programs, outputs = roots
    smw = _write(programs, "Site/Lobby.smw")
    transaction_doc = _write(programs, "transaction.json", "{}")
    scenario = _write(programs, "scenario.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    package = outputs / "Program.lpz"
    package.write_bytes(b"\x00")
    build_result = outputs / "compile-result.json"
    build_result.write_text("{}", encoding="utf-8")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.transaction_run(
        "bench.example",
        str(transaction_doc),
        str(package),
        str(build_result),
        handle,
        str(scenario),
        str(target_policy),
        "run-1",
        authorize_live=True,
    )
    assert seen["payload"]["source"] == str(smw.resolve())


def test_transaction_replay_accepts_a_handle(roots, monkeypatch):
    programs, outputs = roots
    smw = _write(programs, "Site/Lobby.smw")
    attestation = outputs / "attestation.json"
    attestation.write_text("{}", encoding="utf-8")
    handle = _handle_for(programs, "Site/Lobby.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.transaction_replay("bench.example", str(attestation), source=handle)
    assert seen["payload"]["source"] == str(smw.resolve())


def test_scenario_rebind_accepts_a_handle_for_to_source_and_from_source(
    roots, monkeypatch
):
    programs, outputs = roots
    corrected = _write(programs, "Site/corrected.smw")
    original = _write(programs, "Site/original.smw")
    scenario = _write(programs, "scenario.json", "{}")
    to_handle = _handle_for(programs, "Site/corrected.smw")
    from_handle = _handle_for(programs, "Site/original.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_rebind(
        "bench.example",
        str(scenario),
        to_handle,
        "rebound.json",
        from_source=from_handle,
    )
    assert seen["payload"]["source"] == str(corrected.resolve())
    assert seen["payload"]["from_source"] == str(original.resolve())


def test_scenario_rebind_mixed_handle_and_path(roots, monkeypatch):
    programs, outputs = roots
    corrected = _write(programs, "Site/corrected.smw")
    original = _write(programs, "Site/original.smw")
    scenario = _write(programs, "scenario.json", "{}")
    to_handle = _handle_for(programs, "Site/corrected.smw")

    seen: dict[str, Any] = {}
    monkeypatch.setattr(server.controller, "execute", _capturing_execute(seen))
    server.scenario_rebind(
        "bench.example",
        str(scenario),
        to_handle,
        "rebound.json",
        from_source="Site/original.smw",
    )
    assert seen["payload"]["source"] == str(corrected.resolve())
    assert seen["payload"]["from_source"] == str(original.resolve())


def _unresolvable_handle() -> str:
    return server.PROGRAM_HANDLE_PREFIX + "0" * 32


@pytest.mark.parametrize(
    "bad_handle",
    [
        "prg_" + "0" * 32,  # unknown: well-formed, never minted
        "prg_not-hex-at-all-so-falls-through-to-a-raw-path",
    ],
)
def test_scenario_contract_refuses_an_unresolvable_handle(roots, monkeypatch, bad_handle):
    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    with pytest.raises((FileNotFoundError, ValueError)):
        server.scenario_contract("bench.example", bad_handle)


def test_scenario_contract_refuses_a_moved_programs_stale_handle(roots, monkeypatch):
    programs, _ = roots
    original = _write(programs, "Site/Lobby.smw")
    handle = _handle_for(programs, "Site/Lobby.smw")
    original.rename(programs / "Site" / "Lobby-Renamed.smw")

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    with pytest.raises(FileNotFoundError):
        server.scenario_contract("bench.example", handle)


def test_scenario_contract_refuses_a_deleted_programs_handle(roots, monkeypatch):
    programs, _ = roots
    original = _write(programs, "Site/Lobby.smw")
    handle = _handle_for(programs, "Site/Lobby.smw")
    original.unlink()

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    with pytest.raises(FileNotFoundError):
        server.scenario_contract("bench.example", handle)


def test_scenario_contract_refuses_a_cross_principal_handle(roots, monkeypatch):
    programs, _ = roots
    _write(programs, "SiteB/Lobby.smw")
    handle = _handle_for(programs, "SiteB/Lobby.smw")

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    ctx, token = bind(corpus=["SiteA"])
    try:
        with pytest.raises(FileNotFoundError):
            server.scenario_contract("bench.example", handle)
    finally:
        unbind(token)


def test_transaction_validate_refuses_an_unresolvable_handle(roots, monkeypatch):
    programs, outputs = roots
    transaction_doc = _write(programs, "transaction.json", "{}")
    scenario = _write(programs, "scenario.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    package = outputs / "Program.lpz"
    package.write_bytes(b"\x00")
    build_result = outputs / "compile-result.json"
    build_result.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    with pytest.raises(FileNotFoundError):
        server.transaction_validate(
            "bench.example",
            str(transaction_doc),
            str(package),
            str(build_result),
            _unresolvable_handle(),
            str(scenario),
            str(target_policy),
            "preserve-1",
        )


def test_transaction_validate_refuses_a_cross_principal_handle(roots, monkeypatch):
    programs, outputs = roots
    _write(programs, "SiteB/Lobby.smw")
    handle = _handle_for(programs, "SiteB/Lobby.smw")
    transaction_doc = _write(programs, "transaction.json", "{}")
    scenario = _write(programs, "scenario.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    package = outputs / "Program.lpz"
    package.write_bytes(b"\x00")
    build_result = outputs / "compile-result.json"
    build_result.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(server.controller, "execute", lambda *a, **k: MagicMock())
    ctx, token = bind(corpus=["SiteA"])
    try:
        with pytest.raises(FileNotFoundError):
            server.transaction_validate(
                "bench.example",
                str(transaction_doc),
                str(package),
                str(build_result),
                handle,
                str(scenario),
                str(target_policy),
                "preserve-1",
            )
    finally:
        unbind(token)


def test_scenario_contract_redacts_a_failure_reason_for_a_handle_caller(
    roots, monkeypatch
):
    programs, _ = roots
    _write(programs, "Owner Confidential/Secret Site/Lobby.smw")
    handle = _handle_for(programs, "Owner Confidential/Secret Site/Lobby.smw")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {
                "success": False,
                "reason": f"cannot derive contract: {payload['source']!r}",
                "data": {},
            },
            success=False,
        )

    monkeypatch.setattr(server.controller, "execute", execute)
    result = server.scenario_contract("bench.example", handle)
    assert result["success"] is False
    assert str(programs) not in result["reason"]
    assert "Secret Site" not in result["reason"]
    assert "cannot derive contract" in result["reason"]


def test_scenario_contract_keeps_a_failure_reason_for_a_raw_path_caller(
    roots, monkeypatch
):
    programs, _ = roots
    _write(programs, "Owner Confidential/Secret Site/Lobby.smw")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {
                "success": False,
                "reason": f"cannot derive contract: {payload['source']!r}",
                "data": {},
            },
            success=False,
        )

    monkeypatch.setattr(server.controller, "execute", execute)
    result = server.scenario_contract(
        "bench.example", "Owner Confidential/Secret Site/Lobby.smw"
    )
    assert result["success"] is False
    # The diagnostic quotes the path, which doubles a Windows separator.
    assert repr(str(programs))[1:-1] in result["reason"]


def test_transaction_validate_redacts_a_failure_reason_for_a_handle_caller(
    roots, monkeypatch
):
    programs, outputs = roots
    _write(programs, "Owner Confidential/Lobby.smw")
    handle = _handle_for(programs, "Owner Confidential/Lobby.smw")
    transaction_doc = _write(programs, "transaction.json", "{}")
    scenario = _write(programs, "scenario.json", "{}")
    target_policy = _write(programs, "policy.json", "{}")
    package = outputs / "Program.lpz"
    package.write_bytes(b"\x00")
    build_result = outputs / "compile-result.json"
    build_result.write_text("{}", encoding="utf-8")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {
                "success": False,
                "reason": f"source drift: {payload['source']!r}",
                "data": {},
            },
            success=False,
        )

    monkeypatch.setattr(server.controller, "execute", execute)
    result = server.transaction_validate(
        "bench.example",
        str(transaction_doc),
        str(package),
        str(build_result),
        handle,
        str(scenario),
        str(target_policy),
        "preserve-1",
    )
    assert result["success"] is False
    assert str(programs) not in result["reason"]
    assert "Owner Confidential" not in result["reason"]


def test_scenario_rebind_redacts_a_failure_reason_when_from_source_is_a_handle(
    roots, monkeypatch
):
    programs, _ = roots
    _write(programs, "Owner Confidential/corrected.smw")
    _write(programs, "Owner Confidential/original.smw")
    scenario = _write(programs, "scenario.json", "{}")
    from_handle = _handle_for(programs, "Owner Confidential/original.smw")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {
                "success": False,
                "reason": f"contract drift against {payload['from_source']!r}",
                "data": {},
            },
            success=False,
        )

    monkeypatch.setattr(server.controller, "execute", execute)
    result = server.scenario_rebind(
        "bench.example",
        str(scenario),
        "Owner Confidential/corrected.smw",
        "rebound.json",
        from_source=from_handle,
    )
    assert result["success"] is False
    assert str(programs) not in result["reason"]
    assert "Owner Confidential" not in result["reason"]


def test_execute_with_redaction_passes_through_a_success_untouched(roots, monkeypatch):
    def execute(capability_id, payload, **kwargs):
        return _Outcome({"success": True, "reason": "", "data": {"ok": True}})

    monkeypatch.setattr(server.controller, "execute", execute)
    result = server._execute_with_redaction("processor.scenario", {}, is_handle=True)
    assert result == {"success": True, "reason": "", "data": {"ok": True}}


def test_execute_with_redaction_only_redacts_for_a_handle_based_failure(
    roots, monkeypatch
):
    programs, _ = roots
    owner_path = str(programs / "Secret" / "Lobby.smw")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {"success": False, "reason": f"boom: {owner_path}", "data": {}},
            success=False,
        )

    monkeypatch.setattr(server.controller, "execute", execute)

    redacted = server._execute_with_redaction(
        "processor.scenario", {"source": owner_path}, is_handle=True
    )
    assert owner_path not in redacted["reason"]

    kept = server._execute_with_redaction(
        "processor.scenario", {"source": owner_path}, is_handle=False
    )
    assert owner_path in kept["reason"]


def test_execute_with_redaction_walks_nested_data_for_a_handle_caller(
    roots, monkeypatch
):
    programs, _ = roots
    owner_path = str(programs / "Owner Confidential" / "Secret Site" / "Main.smw")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {
                "success": True,
                "reason": "",
                "data": {
                    "findings": [
                        "the attestation records no gates",
                        f"the scenario result could not be replayed: "
                        f"SCN-SOURCE-NOT-ANALYZABLE: {owner_path!r}",
                    ],
                    "scenario_replay": {
                        "passed": False,
                        "error": f"ScenarioError: SCN-SOURCE-NOT-ANALYZABLE: {owner_path!r}",
                    },
                },
            }
        )

    monkeypatch.setattr(server.controller, "execute", execute)

    redacted = server._execute_with_redaction(
        "processor.transaction", {"source": owner_path}, is_handle=True
    )
    assert owner_path not in json.dumps(redacted)
    assert "Secret Site" not in json.dumps(redacted)
    assert "SCN-SOURCE-NOT-ANALYZABLE" in redacted["data"]["scenario_replay"]["error"]
    assert "the attestation records no gates" in redacted["data"]["findings"]

    kept = server._execute_with_redaction(
        "processor.transaction", {"source": owner_path}, is_handle=False
    )
    assert repr(owner_path)[1:-1] in kept["data"]["scenario_replay"]["error"]


def test_execute_with_redaction_keeps_output_root_paths_in_data(roots, monkeypatch):
    _, outputs = roots
    output_path = str(outputs / "run-1" / "attestation.json")

    def execute(capability_id, payload, **kwargs):
        return _Outcome(
            {"success": True, "reason": "", "data": {"attestation": output_path}}
        )

    monkeypatch.setattr(server.controller, "execute", execute)

    redacted = server._execute_with_redaction(
        "processor.transaction", {"attestation": output_path}, is_handle=True
    )
    assert redacted["data"]["attestation"] == output_path


def test_with_no_live_target_an_offline_tool_names_the_cli_and_a_live_tool_refuses_as_before(roots, monkeypatch):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    _write(programs, "scenario.json", "{}")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", [])
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="`simplwin scenario validate` does the same work") as offline:
        server.scenario_validate("bench.example", "scenario.json", "Site/Lobby.smw")
    with pytest.raises(ValueError) as live:
        server.scenario_run("bench.example", "scenario.json", "Site/Lobby.smw", "run-1", authorize_live=True)
    assert "contacts nothing" in str(offline.value) and "--bench-allowlist" in str(offline.value)
    assert str(live.value).startswith("SIMPL_BENCH_ALLOWLIST is empty; live targets are disabled.")
    execute.assert_not_called()


@pytest.mark.parametrize("scenario", ['{"schema_version": "simplwin.typed-scenario/v1"}', "missing.json"])
def test_a_scenario_that_is_not_a_file_says_where_one_goes_and_what_writes_it(roots, monkeypatch, scenario):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    monkeypatch.setattr(server.controller, "execute", MagicMock())
    with pytest.raises(FileNotFoundError) as refused:
        server.scenario_validate("bench.example", scenario, "Site/Lobby.smw")
    text = str(refused.value)
    assert f"under this server's programs root ({server.PROGRAMS_ROOT})" in text
    assert "`simplwin scenario draft" in text and "discover_programs" not in text


def test_a_transaction_that_is_not_a_file_says_where_one_goes_and_what_writes_it(roots, monkeypatch):
    programs, outputs = roots
    _write(programs, "Site/Lobby.smw")
    (outputs / "Program.lpz").write_bytes(b"\x00")
    (outputs / "compile-result.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server.controller, "execute", MagicMock())
    with pytest.raises(FileNotFoundError) as refused:
        server.transaction_validate("bench.example", "t.json", str(outputs / "Program.lpz"),
                                    str(outputs / "compile-result.json"), "Site/Lobby.smw", "s.json", "p.json", "x")
    text = str(refused.value)
    assert text.startswith("transaction 't.json' is not a file: a transaction is a simplwin.processor-transaction/v1")
    assert "`simplwin transaction draft --output FILE" in text and "discover_programs" not in text


@pytest.mark.parametrize(("helper", "name", "passing"), [
    ("_new_output_source", "andgate_edit", "'andgate_edit.smw' would pass"),
    ("_new_output_index", "index", "'index.json' would pass"),
    ("_clz_output", "Library", "'Library.clz' would pass"),
    ("_new_output_source", "../escape", ".smw$"),
])
def test_a_refused_output_name_gives_the_name_that_would_pass(roots, helper, name, passing):
    arguments = (name, None) if helper == "_clz_output" else (name,)
    with pytest.raises(ValueError, match=f"output_name must be a bounded filename ending in .*{passing}"):
        getattr(server, helper)(*arguments)


def test_a_published_edit_names_the_calls_that_build_it():
    report = {"execution_result": {"publication": {"performed": True, "output_filename": "edited.smw"}}}
    assert "entrypoint_source='edited.smw'" in server._build_next(report)
    assert "compile_native_project" in server._build_next(report)
