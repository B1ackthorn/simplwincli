from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server


ROOT = Path(__file__).resolve().parents[2]


def test_controller_tools_are_registered() -> None:
    assert server.controller_route("program.parse")["dispatch"] == "local-adapter"
    capabilities = server.controller_capabilities(
        provider="portable", status="verified"
    )
    assert any(item["id"] == "suite.controller" for item in capabilities)


def test_stock_symbol_catalog_tools_use_the_shared_controller_route(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    lock = programs / "simplwin.lock.json"
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")

    search_report = {"results": [{"entry": {"code": 3}}]}
    resolution = {"entry": {"code": 3}}

    def execute(capability_id, payload):
        assert capability_id == "catalog.stock_symbol.query"
        data = search_report if payload["action"] == "search" else resolution
        return MagicMock(success=True, data=data)

    monkeypatch.setattr(server.controller, "execute", execute)
    assert server.catalog_search_stock_symbol("simplwin.lock.json", "or") == [
        {"entry": {"code": 3}}
    ]
    assert server.catalog_resolve_stock_symbol("simplwin.lock.json", "3") == resolution


def test_module_change_tool_is_a_pathless_controller_facade(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    report = {
        "schema_version": "simplwin.module-change/v1",
        "classification": "implementation-only",
        "donor_program_consulted": False,
    }
    execute = MagicMock(return_value=MagicMock(success=True, data=report))
    monkeypatch.setattr(server.controller, "execute", execute)

    assert (
        server.classify_module_change(
            "sandbox/modules/router", "1.0", "sandbox/modules/router", "1.1"
        )
        == report
    )
    execute.assert_called_once_with(
        "module.change.classify",
        {
            "store": str(tmp_path / "assets"),
            "before_asset_id": "sandbox/modules/router",
            "before_version": "1.0",
            "after_asset_id": "sandbox/modules/router",
            "after_version": "1.1",
        },
    )


def test_module_upgrade_tools_are_bounded_controller_facades(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    names = (
        "before.project.json",
        "before.lock.json",
        "after.project.json",
        "after.lock.json",
    )
    for name in names:
        (programs / name).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    request = {"schema_version": "simplwin.module-upgrade-request/v1"}
    report = {
        "schema_version": "simplwin.module-upgrade-result/v1",
        "success": True,
        "result_kind": "candidate-ready",
    }
    execute = MagicMock(return_value=MagicMock(success=True, data=report))
    monkeypatch.setattr(server.controller, "execute", execute)

    assert server.plan_module_upgrade(*names, request) == report
    execute.assert_called_once_with(
        "module.upgrade.candidate",
        {
            "action": "plan",
            "before_manifest": str(programs / names[0]),
            "before_lock": str(programs / names[1]),
            "after_manifest": str(programs / names[2]),
            "after_lock": str(programs / names[3]),
            "project_root": str(programs),
            "store": str(tmp_path / "assets"),
            "request": request,
        },
    )

    execute.reset_mock()
    assert (
        server.bundle_module_upgrade(
            *names,
            request,
            "upgrade-candidate",
            authorize_write=True,
        )
        == report
    )
    execute.assert_called_once_with(
        "module.upgrade.candidate",
        {
            "action": "bundle",
            "authorize_write": True,
            "before_manifest": str(programs / names[0]),
            "before_lock": str(programs / names[1]),
            "after_manifest": str(programs / names[2]),
            "after_lock": str(programs / names[3]),
            "project_root": str(programs),
            "store": str(tmp_path / "assets"),
            "request": request,
            "output": str(outputs / "upgrade-candidate"),
        },
    )


def test_module_upgrade_bundle_requires_write_authorization(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    names = (
        "before.project.json",
        "before.lock.json",
        "after.project.json",
        "after.lock.json",
    )
    for name in names:
        (programs / name).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", tmp_path / "outputs")
    with pytest.raises(ValueError, match="authorize_write=true"):
        server.bundle_module_upgrade(
            *names,
            {"schema_version": "simplwin.module-upgrade-request/v1"},
            "candidate",
        )


def test_lint_program_reaches_the_real_rule_through_the_shared_handler(
    monkeypatch, tmp_path
) -> None:
    from smw_parser.tests import test_pin_wiring_lint as pw

    selector = pw._write_library(tmp_path / "library")
    (tmp_path / "Program.smw").write_text(
        pw._program(pw._buffer(20, n1i=1, n1o=1, inputs={1: 100}, outputs={1: 101}))
    )
    monkeypatch.setattr(server, "PROGRAMS_ROOT", tmp_path)

    clean = server.lint_program("Program.smw")
    assert not any(
        item["rule"] == "sm.pin_declared_unwired" for item in clean["findings"]
    )

    checked = server.lint_program(
        "Program.smw",
        symbol_library=selector,
        symbol_library_search_roots=[str(tmp_path / "library")],
    )
    unwired = [
        item
        for item in checked["findings"]
        if item["rule"] == "sm.pin_declared_unwired"
    ]
    assert len(unwired) == 1
    assert unwired[0]["severity"] == "ERROR"
    assert unwired[0]["handle"] == "20"
    assert (
        checked["provenance"]["symbol_pin_wiring"]["schema_version"]
        == "simplwin.lint-symbol-pin-wiring/v1"
    )


def test_lint_program_reaches_the_real_splus_extent_rule_through_the_shared_handler(
    monkeypatch, tmp_path
) -> None:
    from smw_parser.tests import test_splus_interface_lint as si

    si._write_pair(tmp_path / "install")
    lock = si._write_lock(tmp_path, si._lock())
    (tmp_path / "Program.smw").write_text(
        "[\nObjTp=Hd\nVersion=1\n]\n" + si._sm(101, si._DEFECT)
    )
    monkeypatch.setattr(server, "PROGRAMS_ROOT", tmp_path)
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", tmp_path)

    tier_a_only = server.lint_program("Program.smw")
    tier_a_rules = {item["rule"] for item in tier_a_only["findings"]}
    assert "sm.splus_extent_field_unmodeled" in tier_a_rules
    assert "sm.splus_extent_not_closed" in tier_a_rules
    assert "sm.splus_list_extent_out_of_range" not in tier_a_rules

    checked = server.lint_program(
        "Program.smw",
        splus_managed_lock=str(lock),
        splus_interface_search_roots=[str(tmp_path / "install")],
    )
    rules = {item["rule"] for item in checked["findings"]}
    assert "sm.splus_extent_field_unmodeled" in rules
    assert "sm.splus_extent_not_closed" in rules
    assert "sm.splus_list_extent_out_of_range" in rules
    assert (
        checked["provenance"]["splus_interface"]["schema_version"]
        == "simplwin.lint-splus-interface/v1"
    )

    ush_bytes = si._pin_type_ush()
    pin_type_dir = tmp_path / "pin-type"
    pin_type_dir.mkdir()
    si._write_pair(pin_type_dir / "install", ush=ush_bytes)
    pin_type_lock = si._write_lock(pin_type_dir, si._lock(ush=ush_bytes))
    (tmp_path / "PinType.smw").write_text(
        "[\nObjTp=Hd\nVersion=1\n]\n"
        + si._sm(101, si._PIN_TYPE_FIELDS)
        + si._PIN_TYPE_SIGNALS
    )

    pin_type_default = server.lint_program(
        "PinType.smw",
        splus_managed_lock=str(pin_type_lock),
        splus_interface_search_roots=[str(pin_type_dir / "install")],
    )
    default_mismatches = [
        item
        for item in pin_type_default["findings"]
        if item["rule"] == "sm.splus_pin_type_mismatch"
    ]
    assert len(default_mismatches) == 2
    assert all(item["severity"] == "WARN" for item in default_mismatches)

    pin_type_attested = server.lint_program(
        "PinType.smw",
        splus_managed_lock=str(pin_type_lock),
        splus_interface_search_roots=[str(pin_type_dir / "install")],
        splus_interface_authority="operator-attested-authored",
    )
    attested_mismatches = [
        item
        for item in pin_type_attested["findings"]
        if item["rule"] == "sm.splus_pin_type_mismatch"
    ]
    assert len(attested_mismatches) == 2
    assert all(item["severity"] == "ERROR" for item in attested_mismatches)


def test_deploy_tool_passes_only_environment_reference(monkeypatch, tmp_path) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    lpz = outputs / "fixture.lpz"
    lpz.write_bytes(b"PK fixture")
    build_result = outputs / "compile-result.json"
    build_result.write_text("{}", encoding="utf-8")
    lock = programs / "simplwin.lock.json"
    lock.write_text("{}", encoding="utf-8")
    rollback = programs / "rollback.lpz"
    rollback.write_bytes(b"PK rollback")
    policy = programs / "target-policy.json"
    policy.write_text("{}", encoding="utf-8")
    scenario = programs / "runtime-truth-table.json"
    scenario.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["bench.example"])
    known_hosts = programs / "known_hosts"
    known_hosts.write_text("bench.example ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", known_hosts)
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.deploy_program(
        "bench.example",
        "fixture.lpz",
        "compile-result.json",
        "simplwin.lock.json",
        "rollback.lpz",
        "target-policy.json",
        "agent/mcp-test",
        acknowledge_source_freshness_unproven=True,
        slot=4,
        truth_table_scenario="runtime-truth-table.json",
        authorize_live=True,
    )

    assert result == {"success": True}
    args, kwargs = execute.call_args
    assert args[0] == "program.deploy"
    assert args[1]["action"] == "run"
    assert args[1]["acknowledge_source_freshness_unproven"] is True
    assert args[1]["password_env"] == "CRESTRON_PASS"
    assert args[1]["known_hosts"] == str(known_hosts)
    assert "password" not in args[1]
    assert args[1]["slot"] == 4
    assert args[1]["actor_id"] == "agent/mcp-test"
    assert args[1]["build_result"] == str(build_result)
    assert args[1]["rollback_lpz_path"] == str(rollback)
    assert args[1]["truth_table_path"] == str(scenario)
    assert kwargs == {"authorize_live": True}


def test_deploy_tool_defaults_the_acknowledgement_to_false(
    monkeypatch, tmp_path
) -> None:
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="acknowledge_source_freshness_unproven"):
        server.deploy_program(
            "bench.example",
            "fixture.lpz",
            "compile-result.json",
            "simplwin.lock.json",
            "rollback.lpz",
            "target-policy.json",
            "agent/mcp-test",
        )
    execute.assert_not_called()


def test_deploy_tool_refuses_without_freshness_acknowledgement_before_any_target_contact(
    monkeypatch, tmp_path
) -> None:
    checked_paths: list[str] = []

    class _TripwireRoot:
        def __getattr__(self, name: str):
            checked_paths.append(name)
            raise AssertionError(
                f"deploy_program touched {name!r} before the freshness "
                "acknowledgement was checked"
            )

    monkeypatch.setattr(server, "PROGRAMS_ROOT", _TripwireRoot())
    monkeypatch.setattr(server, "OUTPUT_ROOT", _TripwireRoot())
    monkeypatch.setattr(server, "CRESTRON_PASS", "")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", [])
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    deploy_calls: list[dict] = []
    monkeypatch.setattr(
        "simpl_uploader.deploy_transactional",
        lambda **kwargs: deploy_calls.append(kwargs),
    )

    with pytest.raises(ValueError, match="acknowledge_source_freshness_unproven"):
        server.deploy_program(
            "bench.example",
            "fixture.lpz",
            "compile-result.json",
            "simplwin.lock.json",
            "rollback.lpz",
            "target-policy.json",
            "agent/mcp-test",
        )

    assert checked_paths == []
    execute.assert_not_called()
    assert deploy_calls == []


def test_deploy_truth_table_cannot_escape_or_traverse_symlink(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    (outputs / "fixture.lpz").write_bytes(b"PK fixture")
    (outputs / "compile-result.json").write_text("{}", encoding="utf-8")
    for name in ("simplwin.lock.json", "target-policy.json"):
        (programs / name).write_text("{}", encoding="utf-8")
    (programs / "rollback.lpz").write_bytes(b"PK rollback")
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    (programs / "linked.json").symlink_to(outside)
    known_hosts = programs / "known_hosts"
    known_hosts.write_text("bench.example ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["bench.example"])
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", known_hosts)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    base = (
        "bench.example",
        "fixture.lpz",
        "compile-result.json",
        "simplwin.lock.json",
        "rollback.lpz",
        "target-policy.json",
        "agent/mcp-test",
    )
    with pytest.raises(ValueError, match="programs root"):
        server.deploy_program(
            *base,
            acknowledge_source_freshness_unproven=True,
            truth_table_scenario=str(outside),
            authorize_live=True,
        )
    with pytest.raises(ValueError, match="programs root|regular file"):
        server.deploy_program(
            *base,
            acknowledge_source_freshness_unproven=True,
            truth_table_scenario="linked.json",
            authorize_live=True,
        )
    assert execute.call_count == 0


def test_product_mcp_has_no_windows_execution_tool_or_route() -> None:
    assert not hasattr(server, "execute_windows_capability")
    assert server.controller.registry.profile == "product-native"
    assert all(
        item["provider"] not in {"windows-headless", "windows-ide"}
        for item in server.controller_capabilities()
    )


def test_native_compile_tool_routes_locked_paths_to_dedicated_output(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    outcome = MagicMock(success=True, data={"success": True})
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.compile_native_project("simplwin.project.json", "simplwin.lock.json", "build-001")
    assert result["success"] is True and result["terminal"]["status"] == "succeeded"
    capability, payload = execute.call_args.args
    assert capability == "program.compile.native"
    assert payload["output"] == str(outputs / "build-001")
    assert payload["offline"] is False
    assert payload["project_root"] == str(programs)


def test_artifact_compare_tool_is_one_thin_output_root_facade(
    monkeypatch, tmp_path
) -> None:
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    before = outputs / "before.lpz"
    after = outputs / "after.lpz"
    before.write_bytes(b"fixture-before")
    after.write_bytes(b"fixture-after")
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    report = {
        "schema_version": "simplwin.artifact-diff/v1",
        "status": "different",
        "claims": {"runtime_equivalence_proven": False},
    }
    outcome = MagicMock(success=True, data=report)
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    assert server.compare_lpz_artifacts("before.lpz", "after.lpz") == report
    execute.assert_called_once_with(
        "artifact.lpz.compare",
        {"before_path": str(before), "after_path": str(after)},
    )


def test_artifact_compare_tool_rejects_escape_symlink_and_wrong_suffix(
    monkeypatch, tmp_path
) -> None:
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    inside = outputs / "inside.lpz"
    inside.write_bytes(b"inside")
    outside = tmp_path / "outside.lpz"
    outside.write_bytes(b"outside")
    wrong = outputs / "inside.zip"
    wrong.write_bytes(b"wrong")
    real = outputs / "real"
    real.mkdir()
    (real / "linked.lpz").write_bytes(b"linked")
    (outputs / "alias").symlink_to(real, target_is_directory=True)
    (outputs / "leaf.lpz").symlink_to(inside)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="output root"):
        server.compare_lpz_artifacts(str(outside), "inside.lpz")
    with pytest.raises(ValueError, match="regular file"):
        server.compare_lpz_artifacts("alias/linked.lpz", "inside.lpz")
    with pytest.raises(ValueError, match="regular file"):
        server.compare_lpz_artifacts("leaf.lpz", "inside.lpz")
    with pytest.raises(ValueError, match="expected"):
        server.compare_lpz_artifacts("inside.zip", "inside.lpz")
    assert execute.call_count == 0


def test_authoring_tools_route_structured_plan_and_new_output(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    report = {"schema_version": "simplwin.program-edit-result/v1", "success": True}
    outcome = MagicMock(success=True, data=report)
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)
    edit = {"schema_version": "simplwin.program-edit/v1"}

    assert (
        server.plan_program_edit("simplwin.project.json", "simplwin.lock.json", edit)
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "program.edit.structured"
    assert payload["action"] == "plan"
    assert payload["edit_plan"] is edit
    assert "output" not in payload

    with pytest.raises(ValueError, match="authorize_write=true"):
        server.apply_program_edit(
            "simplwin.project.json",
            "simplwin.lock.json",
            edit,
            "candidate.smw",
        )
    assert (
        server.apply_program_edit(
            "simplwin.project.json",
            "simplwin.lock.json",
            edit,
            "candidate.smw",
            authorize_write=True,
        )
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "program.edit.structured"
    assert payload["action"] == "apply"
    assert payload["authorize_write"] is True
    assert payload["output"] == str(outputs / "candidate.smw")


def test_authoring_output_cannot_escape_or_replace(monkeypatch, tmp_path) -> None:
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    with pytest.raises(ValueError, match="ending in .smw"):
        server._new_output_source("../escape.smw")
    existing = outputs / "existing.smw"
    existing.write_bytes(b"keep")
    with pytest.raises(ValueError, match="new file"):
        server._new_output_source(existing.name)
    assert existing.read_bytes() == b"keep"


def test_bundle_program_edit_routes_structured_bundle_to_a_new_directory(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    report = {
        "schema_version": "simplwin.program-edit-result/v1",
        "success": True,
        "mode": "bundled",
    }

    def publish(capability, payload):
        if payload["action"] == "bundle":
            Path(payload["output"]).mkdir()
        return MagicMock(success=True, data=report)

    execute = MagicMock(side_effect=publish)
    monkeypatch.setattr(server.controller, "execute", execute)
    edit = {"schema_version": "simplwin.program-edit/v1"}

    with pytest.raises(ValueError, match="authorize_write=true"):
        server.bundle_program_edit(
            "simplwin.project.json",
            "simplwin.lock.json",
            edit,
            "candidate-root",
        )
    assert execute.call_count == 0

    assert (
        server.bundle_program_edit(
            "simplwin.project.json",
            "simplwin.lock.json",
            edit,
            "candidate-root",
            authorize_write=True,
        )
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "program.edit.structured"
    assert payload["action"] == "bundle"
    assert payload["authorize_write"] is True
    assert payload["edit_plan"] is edit
    assert Path(payload["output"]).name == "candidate-root"
    assert (outputs / "candidate-root" / server._BUNDLE_STORE_FILE).read_bytes() == b"release"
    assert payload["project_root"] == str(programs)


def test_bundle_program_edit_output_cannot_escape_or_replace(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    edit = {"schema_version": "simplwin.program-edit/v1"}

    with pytest.raises(ValueError, match="filename-safe identifier"):
        server.bundle_program_edit(
            "simplwin.project.json",
            "simplwin.lock.json",
            edit,
            "../escape",
            authorize_write=True,
        )
    existing = outputs / "existing-candidate"
    existing.mkdir()
    with pytest.raises(ValueError, match="new directory"):
        server.bundle_program_edit(
            "simplwin.project.json",
            "simplwin.lock.json",
            edit,
            "existing-candidate",
            authorize_write=True,
        )
    assert list(existing.iterdir()) == []
    assert execute.call_count == 0


def _vendor_toolchain_bench(monkeypatch, tmp_path) -> dict[str, str]:
    toolchain = tmp_path / "vendor-toolchain"
    toolchain.mkdir()
    (toolchain / "identity.json").write_text("{}", encoding="utf-8")
    (toolchain / "managed-lock.json").write_text("{}", encoding="utf-8")
    (toolchain / "prefix").mkdir()
    (toolchain / "interfaces").mkdir()
    (toolchain / "launcher.exe").write_bytes(b"launcher")
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", toolchain)
    return {
        "toolchain_identity": "identity.json",
        "prefix_dir": "prefix",
        "launcher": "launcher.exe",
        "launcher_sha256": "a" * 64,
    }


def test_native_simplsharp_tool_routes_locked_paths_without_caller_toolchain(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    outcome = MagicMock(success=True, data={"success": True})
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    assert server.compile_native_simplsharp_project(
        "simplwin.project.json",
        "simplwin.lock.json",
        "sharp-001",
        deadline_seconds=90,
    ) == {"success": True}
    capability, payload = execute.call_args.args
    assert capability == "module.compile.simplsharp.native"
    assert payload["output"] == str(outputs / "sharp-001")
    assert payload["offline"] is True
    assert payload["project_root"] == str(programs)
    assert payload["deadline_seconds"] == 90
    assert not {"dotnet", "csc", "net472_reference_directory"} & payload.keys()


def test_plan_program_edit_intent_is_a_read_only_controller_facade(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    report = {
        "schema_version": "simplwin.program-edit-intent-result/v1",
        "success": True,
    }
    outcome = MagicMock(success=True, data=report)
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)
    intent = {"schema_version": "simplwin.program-edit-intent/v1"}

    assert (
        server.plan_program_edit_intent(
            "simplwin.project.json", "simplwin.lock.json", intent
        )
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "program.edit.intent"
    assert payload["intent"] is intent
    assert payload["project_root"] == str(programs)
    assert "action" not in payload
    assert "authorize_write" not in payload
    assert "output" not in payload


def test_publishing_intent_tools_are_authorized_controller_facades(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    report = {
        "schema_version": "simplwin.program-edit-intent-result/v1",
        "success": True,
    }

    def publish(capability, payload):
        if payload["action"] == "bundle":
            Path(payload["output"]).mkdir()
        return MagicMock(success=True, data=report)

    execute = MagicMock(side_effect=publish)
    monkeypatch.setattr(server.controller, "execute", execute)
    intent = {"schema_version": "simplwin.program-edit-intent/v1"}

    assert (
        server.apply_program_edit_intent(
            "simplwin.project.json",
            "simplwin.lock.json",
            intent,
            "Program.candidate.smw",
            authorize_write=True,
        )
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "program.edit.intent"
    assert payload["action"] == "apply"
    assert payload["authorize_write"] is True
    assert payload["intent"] is intent
    assert payload["output"] == str(outputs / "Program.candidate.smw")
    assert payload["project_root"] == str(programs)

    assert (
        server.bundle_program_edit_intent(
            "simplwin.project.json",
            "simplwin.lock.json",
            intent,
            "candidate-root",
            authorize_write=True,
        )
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "program.edit.intent"
    assert payload["action"] == "bundle"
    assert payload["authorize_write"] is True
    assert Path(payload["output"]).name == "candidate-root"
    assert (outputs / "candidate-root" / server._BUNDLE_STORE_FILE).read_bytes() == b"release"


def test_publishing_intent_tools_refuse_unauthorized_or_unsafe_outputs(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    lock = programs / "simplwin.lock.json"
    manifest.write_text("{}", encoding="utf-8")
    lock.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    intent = {"schema_version": "simplwin.program-edit-intent/v1"}

    with pytest.raises(ValueError, match="requires authorize_write=true"):
        server.apply_program_edit_intent(
            "simplwin.project.json", "simplwin.lock.json", intent, "candidate.smw"
        )
    with pytest.raises(ValueError, match="requires authorize_write=true"):
        server.bundle_program_edit_intent(
            "simplwin.project.json", "simplwin.lock.json", intent, "candidate-root"
        )
    with pytest.raises(ValueError, match="ending in .smw"):
        server.apply_program_edit_intent(
            "simplwin.project.json",
            "simplwin.lock.json",
            intent,
            "../escape.smw",
            authorize_write=True,
        )
    existing = outputs / "existing-root"
    existing.mkdir()
    with pytest.raises(ValueError, match="new directory"):
        server.bundle_program_edit_intent(
            "simplwin.project.json",
            "simplwin.lock.json",
            intent,
            "existing-root",
            authorize_write=True,
        )
    assert list(existing.iterdir()) == []
    assert execute.call_count == 0


def test_program_config_report_tool_rejects_a_missing_program(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    with pytest.raises(FileNotFoundError):
        server.program_config_report("does-not-exist.smw")


def test_program_edit_mcp_tool_documents_every_schema_it_accepts(monkeypatch) -> None:
    import re

    description = server.plan_program_edit.__doc__ or ""
    for schema in ("v1", "v2", "v3", "v4", "v5", "v6", "v10"):
        assert re.search(rf"\b{schema}\b", description), schema
    # v7/v8/v9 are refused on purpose, and the docstring must say so.
    assert "v7, v8, v9 and v12 are refused" in description


def _fresh_build_bench(monkeypatch, tmp_path):
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    for name in ("simplwin.project.json", "simplwin.lock.json", "target-policy.json"):
        (programs / name).write_text("{}", encoding="utf-8")
    (programs / "runtime-truth-table.json").write_text("{}", encoding="utf-8")
    (programs / "rollback.lpz").write_bytes(b"PK rollback")
    known_hosts = programs / "known_hosts"
    known_hosts.write_text("bench.example ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["bench.example"])
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", known_hosts)
    return programs, outputs, known_hosts


def test_build_and_deploy_tool_names_no_artifact_and_only_a_new_output(
    monkeypatch, tmp_path
) -> None:
    programs, outputs, known_hosts = _fresh_build_bench(monkeypatch, tmp_path)
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.build_and_deploy_program(
        "bench.example",
        "simplwin.project.json",
        "simplwin.lock.json",
        "fresh-run-1",
        "rollback.lpz",
        "target-policy.json",
        "agent/mcp-test",
        slot=3,
        truth_table_scenario="runtime-truth-table.json",
        authorize_live=True,
    )

    assert result == {"success": True}
    args, kwargs = execute.call_args
    assert args[0] == "program.deploy"
    payload = args[1]
    assert payload["action"] == "build-and-deploy"
    assert "lpz_path" not in payload
    assert "build_result" not in payload
    assert "password" not in payload
    assert payload["password_env"] == "CRESTRON_PASS"
    assert payload["build_output"] == str(outputs / "fresh-run-1")
    assert not (outputs / "fresh-run-1").exists()
    assert payload["manifest"] == str(programs / "simplwin.project.json")
    assert payload["lock"] == str(programs / "simplwin.lock.json")
    assert payload["rollback_lpz_path"] == str(programs / "rollback.lpz")
    assert payload["target_policy"] == str(programs / "target-policy.json")
    assert payload["truth_table_path"] == str(programs / "runtime-truth-table.json")
    assert payload["known_hosts"] == str(known_hosts)
    assert payload["actor_id"] == "agent/mcp-test"
    assert payload["slot"] == 3
    assert payload["verify"] is True
    assert kwargs == {"authorize_live": True}


def test_build_and_deploy_tool_refuses_a_reused_output_directory(
    monkeypatch, tmp_path
) -> None:
    _, outputs, _ = _fresh_build_bench(monkeypatch, tmp_path)
    (outputs / "already-there").mkdir()
    (outputs / "already-there" / "Program.lpz").write_bytes(b"PK stale")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="new directory"):
        server.build_and_deploy_program(
            "bench.example",
            "simplwin.project.json",
            "simplwin.lock.json",
            "already-there",
            "rollback.lpz",
            "target-policy.json",
            "agent/mcp-test",
            authorize_live=True,
        )
    execute.assert_not_called()
    assert (outputs / "already-there" / "Program.lpz").read_bytes() == b"PK stale"


def test_build_and_deploy_tool_refuses_inputs_outside_its_roots(
    monkeypatch, tmp_path
) -> None:
    programs, _, _ = _fresh_build_bench(monkeypatch, tmp_path)
    outside = tmp_path / "outside.lpz"
    outside.write_bytes(b"PK outside")
    (programs / "linked.lpz").symlink_to(outside)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    base = (
        "bench.example",
        "simplwin.project.json",
        "simplwin.lock.json",
        "fresh-run-2",
        "rollback.lpz",
        "target-policy.json",
        "agent/mcp-test",
    )
    for index, replacement in ((4, "linked.lpz"), (4, str(outside)), (0, "other.host")):
        arguments = list(base)
        arguments[index] = replacement
        with pytest.raises(ValueError):
            server.build_and_deploy_program(*arguments, authorize_live=True)
    execute.assert_not_called()


def _published_candidate_root(outputs: Path, name: str) -> Path:
    root = outputs / name
    root.mkdir()
    (root / "simplwin.project.json").write_text("{}", encoding="utf-8")
    (root / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    package = root / "package"
    package.mkdir()
    (package / "candidate.lpz").write_bytes(b"PK candidate")
    (package / "attestation.json").write_text("{}", encoding="utf-8")
    return root


def test_resolve_project_tool_routes_manifest_and_output_to_project_resolve(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    manifest.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    lock_report = {
        "schema_version": "simplwin.project-resolve/v1",
        "lock_path": str(outputs / "resolved.json"),
    }
    outcome = MagicMock(success=True, data=lock_report)
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    assert (
        server.resolve_project("simplwin.project.json", "resolved.json") == lock_report
    )
    capability, payload = execute.call_args.args
    assert capability == "project.resolve"
    assert payload == {
        "store": str(tmp_path / "assets"),
        "manifest": str(manifest),
        "output": str(outputs / "resolved.json"),
    }


def test_resolve_project_tool_refuses_manifest_outside_programs_root(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="programs root"):
        server.resolve_project(str(outside), "resolved.json")
    execute.assert_not_called()


def test_resolve_project_tool_refuses_an_existing_or_escaping_output(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    manifest = programs / "simplwin.project.json"
    manifest.write_text("{}", encoding="utf-8")
    (outputs / "resolved.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="new file"):
        server.resolve_project("simplwin.project.json", "resolved.json")
    with pytest.raises(ValueError, match="bounded filename"):
        server.resolve_project("simplwin.project.json", "../escape.json")
    execute.assert_not_called()


def test_adoption_locks_a_shipped_stock_symbol_catalog_by_name(monkeypatch, tmp_path) -> None:
    from simplwin_catalog.shipped_catalogs import shipped_stock_symbol_catalogs

    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    (programs / "Job.smw").write_bytes(b"SMW fixture")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ADOPT_CATALOG_ROOT", tmp_path / "no-corpus")
    execute = MagicMock(return_value=MagicMock(success=True, data={"success": True}))
    monkeypatch.setattr(server.controller, "execute", execute)
    shipped = shipped_stock_symbol_catalogs()
    gates = {"integrity": "passed", "provenance": "passed", "license": "passed"}

    server.adopt_program_project("Job.smw", "job", gates, catalogs=[path.parent.name for path in shipped])

    capability, payload = execute.call_args.args
    assert capability == "project.adopt"
    assert shipped and payload["catalogs"] == [str(path) for path in shipped]
    with pytest.raises(ValueError, match="no such corpus catalog: 'not-a-catalog'"):
        server.adopt_program_project("Job.smw", "other", gates, catalogs=["not-a-catalog"])


def _published_native_candidate_root(
    outputs: Path,
    name: str,
    *,
    entrypoint: str = "Fixture",
    entrypoint_path: str | None = None,
) -> Path:
    declared = entrypoint_path if entrypoint_path is not None else f"{entrypoint}.smw"
    root = outputs / name
    root.mkdir()
    (root / "simplwin.project.json").write_text(
        json.dumps({"entrypoints": [declared]}), encoding="utf-8"
    )
    (root / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    source = root / declared
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(b"SMW fixture")
    artifacts = root / "artifacts"
    artifacts.mkdir()
    (artifacts / f"{entrypoint}.lpz").write_bytes(b"PK candidate")
    (artifacts / "compile-result.json").write_text("{}", encoding="utf-8")
    return root


def test_compile_native_candidate_tool_reads_manifest_and_lock_from_the_candidate(
    monkeypatch, tmp_path
) -> None:
    from simplwin_assets import AssetStore, canonical_json
    from simplwin_project import ProjectLock

    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    candidate = _published_native_candidate_root(outputs, "candidate-1")
    AssetStore(server.ASSET_STORE_ROOT, create=True)
    lock = ProjectLock("test/project", "a" * 64, "test/target", (), (), {})
    (candidate / "simplwin.lock.json").write_bytes(canonical_json(lock.to_dict()))
    outcome = MagicMock(success=True, data={"success": True})
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.compile_native_candidate("candidate-1", "recompile-1")
    assert result["success"] is True and result["terminal"]["status"] == "succeeded"
    capability, payload = execute.call_args.args
    assert capability == "program.compile.native"
    assert payload["manifest"] == str(candidate / "simplwin.project.json")
    assert payload["lock"] == str(candidate / "simplwin.lock.json")
    assert payload["store"] == str(server.ASSET_STORE_ROOT)
    assert payload["project_root"] == str(candidate)
    assert payload["output"] == str(outputs / "recompile-1")
    assert payload["offline"] is False

    server.compile_native_candidate("candidate-1", "recompile-2", offline=True)
    assert execute.call_args.args[1]["offline"] is True


def test_compile_native_candidate_tool_refuses_a_candidate_outside_the_output_root(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    for replacement in ("../escape", "/etc"):
        with pytest.raises(ValueError, match="filename-safe identifier"):
            server.compile_native_candidate(replacement, "recompile-1")
    with pytest.raises(ValueError, match="SIMPLWIN_OUTPUT_ROOT"):
        server.compile_native_candidate("does-not-exist", "recompile-1")
    execute.assert_not_called()


def test_compile_native_candidate_tool_refuses_a_candidate_missing_manifest_or_lock(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    incomplete = outputs / "incomplete"
    incomplete.mkdir()
    (incomplete / "simplwin.project.json").write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError):
        server.compile_native_candidate("incomplete", "recompile-1")
    execute.assert_not_called()


def test_compile_native_candidate_tool_refuses_a_symlinked_manifest_or_lock(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    real = _published_native_candidate_root(outputs, "real")
    linked = outputs / "linked-manifest"
    linked.mkdir()
    (linked / "simplwin.project.json").symlink_to(real / "simplwin.project.json")
    (linked / "simplwin.lock.json").write_text("{}", encoding="utf-8")

    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    linked_outside = outputs / "linked-outside"
    linked_outside.mkdir()
    (linked_outside / "simplwin.project.json").symlink_to(outside)
    (linked_outside / "simplwin.lock.json").write_text("{}", encoding="utf-8")

    for name in ("linked-manifest", "linked-outside"):
        with pytest.raises(ValueError):
            server.compile_native_candidate(name, "recompile-1")
    execute.assert_not_called()


def _fresh_transaction_bench(monkeypatch, tmp_path):
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    for name in ("transaction.json", "target-policy.json", "runtime-truth-table.json"):
        (programs / name).write_text("{}", encoding="utf-8")
    known_hosts = programs / "known_hosts"
    known_hosts.write_text("bench.example ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    monkeypatch.setattr(server, "CRESTRON_PASS", "configured-sentinel")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["bench.example"])
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", known_hosts)
    return programs, outputs, known_hosts


def test_transaction_validate_candidate_tool_reads_all_five_bindings_from_the_candidate(
    monkeypatch, tmp_path
) -> None:
    programs, outputs, known_hosts = _fresh_transaction_bench(monkeypatch, tmp_path)
    candidate = _published_native_candidate_root(outputs, "candidate-1")
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.transaction_validate_candidate(
        "bench.example",
        "transaction.json",
        "candidate-1",
        "runtime-truth-table.json",
        "target-policy.json",
        "preserve-1",
    )

    assert result == {"success": True}
    args, kwargs = execute.call_args
    assert args[0] == "processor.transaction"
    payload = args[1]
    assert payload["action"] == "validate"
    assert payload["host"] == "bench.example"
    assert payload["preserve_to"] == str(outputs / "preserve-1")
    assert payload["transaction"] == str(programs / "transaction.json")
    assert payload["package"] == str(candidate / "artifacts" / "Fixture.lpz")
    assert payload["build_result"] == str(
        candidate / "artifacts" / "compile-result.json"
    )
    assert payload["source"] == str(candidate / "Fixture.smw")
    assert payload["scenario"] == str(programs / "runtime-truth-table.json")
    assert payload["target_policy"] == str(programs / "target-policy.json")
    assert payload["known_hosts"] == str(known_hosts)
    assert payload["project"] == str(candidate / "simplwin.project.json")
    assert payload["lock"] == str(candidate / "simplwin.lock.json")
    assert kwargs == {"authorize_live": True}


def test_transaction_run_candidate_tool_reads_all_five_bindings_from_the_candidate(
    monkeypatch, tmp_path
) -> None:
    programs, outputs, known_hosts = _fresh_transaction_bench(monkeypatch, tmp_path)
    candidate = _published_native_candidate_root(outputs, "candidate-1")
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.transaction_run_candidate(
        "bench.example",
        "transaction.json",
        "candidate-1",
        "runtime-truth-table.json",
        "target-policy.json",
        "run-1",
        authorize_live=True,
    )

    assert result == {"success": True}
    args, kwargs = execute.call_args
    assert args[0] == "processor.transaction"
    payload = args[1]
    assert payload["action"] == "run"
    assert payload["preserve_to"] == str(outputs / "run-1" / "incumbent")
    assert payload["attestation"] == str(outputs / "run-1" / "attestation.json")
    assert payload["result"] == str(outputs / "run-1" / "scenario-result.json")
    assert payload["transcript"] == str(outputs / "run-1" / "transcript.json")
    # The machine-wide lease the CLI uses, never a per-call directory.
    assert "lease_dir" not in payload
    assert payload["username"] == server.CRESTRON_USER
    assert payload["credential_ref"] == "env-dev:CRESTRON_PASS"
    assert payload["package"] == str(candidate / "artifacts" / "Fixture.lpz")
    assert payload["build_result"] == str(
        candidate / "artifacts" / "compile-result.json"
    )
    assert payload["source"] == str(candidate / "Fixture.smw")
    assert payload["project"] == str(candidate / "simplwin.project.json")
    assert payload["lock"] == str(candidate / "simplwin.lock.json")
    assert payload["known_hosts"] == str(known_hosts)
    assert kwargs == {"authorize_live": True}


def test_transaction_candidate_tools_refuse_a_candidate_outside_the_output_root(
    monkeypatch, tmp_path
) -> None:
    _fresh_transaction_bench(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    for tool, extra, kwargs in (
        (server.transaction_validate_candidate, ("preserve-1",), {}),
        (server.transaction_run_candidate, ("run-1",), {"authorize_live": True}),
    ):
        for replacement in ("../escape", "/etc"):
            with pytest.raises(ValueError, match="filename-safe identifier"):
                tool(
                    "bench.example",
                    "transaction.json",
                    replacement,
                    "runtime-truth-table.json",
                    "target-policy.json",
                    *extra,
                    **kwargs,
                )
        with pytest.raises(ValueError, match="SIMPLWIN_OUTPUT_ROOT"):
            tool(
                "bench.example",
                "transaction.json",
                "does-not-exist",
                "runtime-truth-table.json",
                "target-policy.json",
                *extra,
                **kwargs,
            )
    execute.assert_not_called()


def test_transaction_candidate_tools_refuse_a_malformed_candidate(
    monkeypatch, tmp_path
) -> None:
    _, outputs, _ = _fresh_transaction_bench(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    no_manifest_entrypoints = outputs / "no-manifest-entrypoints"
    no_manifest_entrypoints.mkdir()
    (no_manifest_entrypoints / "simplwin.project.json").write_text(
        "{}", encoding="utf-8"
    )
    (no_manifest_entrypoints / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (no_manifest_entrypoints / "Fixture.smw").write_bytes(b"SMW fixture")

    no_compile_result = _published_native_candidate_root(outputs, "no-compile-result")
    (no_compile_result / "artifacts" / "compile-result.json").unlink()

    two_entrypoints = outputs / "two-entrypoints"
    two_entrypoints.mkdir()
    (two_entrypoints / "simplwin.project.json").write_text(
        json.dumps({"entrypoints": ["Fixture.smw", "Second.smw"]}), encoding="utf-8"
    )
    (two_entrypoints / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (two_entrypoints / "Fixture.smw").write_bytes(b"SMW fixture")
    (two_entrypoints / "Second.smw").write_bytes(b"SMW fixture")
    artifacts = two_entrypoints / "artifacts"
    artifacts.mkdir()
    (artifacts / "Fixture.lpz").write_bytes(b"PK candidate")
    (artifacts / "compile-result.json").write_text("{}", encoding="utf-8")

    declared_entrypoint_absent = outputs / "declared-entrypoint-absent"
    declared_entrypoint_absent.mkdir()
    (declared_entrypoint_absent / "simplwin.project.json").write_text(
        json.dumps({"entrypoints": ["Missing.smw"]}), encoding="utf-8"
    )
    (declared_entrypoint_absent / "simplwin.lock.json").write_text(
        "{}", encoding="utf-8"
    )

    two_lpz = _published_native_candidate_root(outputs, "two-lpz")
    (two_lpz / "artifacts" / "Second.lpz").write_bytes(b"PK second")

    for name in (
        "no-manifest-entrypoints",
        "no-compile-result",
        "two-entrypoints",
        "declared-entrypoint-absent",
        "two-lpz",
    ):
        with pytest.raises(ValueError):
            server.transaction_validate_candidate(
                "bench.example",
                "transaction.json",
                name,
                "runtime-truth-table.json",
                "target-policy.json",
                "preserve-1",
            )
    execute.assert_not_called()


def test_transaction_candidate_tools_bind_a_nested_declared_entrypoint(
    monkeypatch, tmp_path
) -> None:
    programs, outputs, known_hosts = _fresh_transaction_bench(monkeypatch, tmp_path)
    candidate = _published_native_candidate_root(
        outputs,
        "nested-candidate",
        entrypoint="Program",
        entrypoint_path="src/Program.smw",
    )
    outcome = MagicMock()
    outcome.to_dict.return_value = {"success": True}
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    result = server.transaction_validate_candidate(
        "bench.example",
        "transaction.json",
        "nested-candidate",
        "runtime-truth-table.json",
        "target-policy.json",
        "preserve-1",
    )

    assert result == {"success": True}
    payload = execute.call_args.args[1]
    assert payload["source"] == str(candidate / "src" / "Program.smw")
    assert payload["package"] == str(candidate / "artifacts" / "Program.lpz")


def test_transaction_candidate_tools_refuse_a_traversal_entrypoint(
    monkeypatch, tmp_path
) -> None:
    _, outputs, _ = _fresh_transaction_bench(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    sibling = _published_native_candidate_root(outputs, "sibling")

    for label, entrypoint in (
        ("dotdot", "../sibling/Fixture.smw"),
        ("absolute", "/etc/passwd"),
    ):
        root = outputs / f"escape-{label}"
        root.mkdir()
        (root / "simplwin.project.json").write_text(
            json.dumps({"entrypoints": [entrypoint]}), encoding="utf-8"
        )
        (root / "simplwin.lock.json").write_text("{}", encoding="utf-8")
        with pytest.raises(ValueError, match="bounded relative path"):
            server.transaction_validate_candidate(
                "bench.example",
                "transaction.json",
                f"escape-{label}",
                "runtime-truth-table.json",
                "target-policy.json",
                "preserve-1",
            )
    execute.assert_not_called()
    assert (sibling / "Fixture.smw").read_bytes() == b"SMW fixture"


def test_transaction_candidate_tools_refuse_a_candidate_carrying_a_symlink(
    monkeypatch, tmp_path
) -> None:
    _, outputs, _ = _fresh_transaction_bench(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    real = _published_native_candidate_root(outputs, "real")

    linked_source = outputs / "linked-source"
    linked_source.mkdir()
    (linked_source / "simplwin.project.json").write_text("{}", encoding="utf-8")
    (linked_source / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (linked_source / "Fixture.smw").symlink_to(real / "Fixture.smw")
    (linked_source / "artifacts").mkdir()
    (linked_source / "artifacts" / "Fixture.lpz").write_bytes(b"PK candidate")
    (linked_source / "artifacts" / "compile-result.json").write_text(
        "{}", encoding="utf-8"
    )

    linked_package = outputs / "linked-package"
    linked_package.mkdir()
    (linked_package / "simplwin.project.json").write_text("{}", encoding="utf-8")
    (linked_package / "simplwin.lock.json").write_text("{}", encoding="utf-8")
    (linked_package / "Fixture.smw").write_bytes(b"SMW fixture")
    (linked_package / "artifacts").mkdir()
    (linked_package / "artifacts" / "Fixture.lpz").symlink_to(
        real / "artifacts" / "Fixture.lpz"
    )
    (linked_package / "artifacts" / "compile-result.json").write_text(
        "{}", encoding="utf-8"
    )

    for name in ("linked-source", "linked-package"):
        with pytest.raises(ValueError):
            server.transaction_validate_candidate(
                "bench.example",
                "transaction.json",
                name,
                "runtime-truth-table.json",
                "target-policy.json",
                "preserve-1",
            )
    execute.assert_not_called()
