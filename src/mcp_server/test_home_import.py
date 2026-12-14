from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server
from mcp_server.access.catalog import SLOT_NONE, classify
from mcp_server.access.grant import BENCH_LIVE


def _server(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    outputs = tmp_path / "outputs"
    build = outputs / "home-build-1"
    build.mkdir(parents=True)
    (build / "HomeDriver.pkg").write_bytes(b"pkg")
    (build / "build-result.json").write_text("{}")
    trust = tmp_path / "known_hosts"
    trust.write_text("home.invalid ssh-ed25519 AAAA\n")
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "CRESTRON_KNOWN_HOSTS", trust)
    monkeypatch.setattr(server, "CRESTRON_PASS", "owner-secret")
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ("home.invalid",))
    monkeypatch.setattr(server.access, "current", lambda: None)
    return build, trust


def test_plan_routes_confined_output_and_server_trust(monkeypatch, tmp_path: Path) -> None:
    build, trust = _server(monkeypatch, tmp_path)
    plan = {"schema_version": "simplwin.home-import-plan/v1", "plan_sha256": "a" * 64}
    execute = MagicMock(return_value=SimpleNamespace(success=True, data=plan))
    monkeypatch.setattr(server.controller, "execute", execute)
    assert server.plan_home_package_import("home-build-1", "home.invalid") == plan
    capability, payload = execute.call_args.args
    assert capability == "home.driver.import"
    assert payload == {
        "action": "plan", "package": str(build / "HomeDriver.pkg"),
        "build_receipt": str(build / "build-result.json"), "host": "home.invalid", "port": 22,
        "known_hosts": str(trust),
    }
    assert execute.call_args.kwargs == {"authorize_live": True}


def test_handoff_requires_authorization_and_never_carries_the_secret(monkeypatch, tmp_path: Path) -> None:
    _server(monkeypatch, tmp_path)
    receipt = {"schema_version": "simplwin.home-import-receipt/v1", "status": "uncertain"}
    execute = MagicMock(return_value=SimpleNamespace(success=False, data=receipt))
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="authorize_write"):
        server.handoff_home_package_import("home-build-1", "home.invalid", "a" * 64)
    execute.assert_not_called()
    assert server.handoff_home_package_import("home-build-1", "home.invalid", "a" * 64, authorize_write=True) == receipt
    payload = execute.call_args.args[1]
    assert payload["credential_ref"] == "env-dev:CRESTRON_PASS"
    assert payload["expected_plan_sha256"] == "a" * 64 and payload["authorize_write"] is True
    assert "owner-secret" not in json.dumps(payload)


@pytest.mark.parametrize("output", ["../escape", "missing", "/etc"])
def test_output_confinement_and_host_policy_refuse_before_controller(monkeypatch, tmp_path: Path, output) -> None:
    _server(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError):
        server.plan_home_package_import(output, "home.invalid")
    with pytest.raises(ValueError):
        server.plan_home_package_import("home-build-1", "pro4.invalid")
    execute.assert_not_called()


def test_symlinked_package_is_refused(monkeypatch, tmp_path: Path) -> None:
    build, _ = _server(monkeypatch, tmp_path)
    (build / "HomeDriver.pkg").unlink()
    (build / "HomeDriver.pkg").symlink_to(tmp_path / "known_hosts")
    with pytest.raises(ValueError):
        server.plan_home_package_import("home-build-1", "home.invalid")


def _own_driver_build(build: Path, *listed: str) -> None:
    """Replace the layout-named package with files named by the receipt's artifact list."""

    (build / "HomeDriver.pkg").unlink()
    for name in listed:
        (build / Path(name).name).write_bytes(b"pkg")
    (build / "build-result.json").write_text(json.dumps({"artifacts": [{"relative_path": name} for name in listed]}))


def test_plan_finds_the_package_the_build_receipt_lists(monkeypatch, tmp_path: Path) -> None:
    build, _ = _server(monkeypatch, tmp_path)
    _own_driver_build(build, "ExampleHome.dll", "ExampleHome.pkg")
    execute = MagicMock(return_value=SimpleNamespace(success=True, data={"plan_sha256": "a" * 64}))
    monkeypatch.setattr(server.controller, "execute", execute)
    server.plan_home_package_import("home-build-1", "home.invalid")
    assert execute.call_args.args[1]["package"] == str(build / "ExampleHome.pkg")


@pytest.mark.parametrize("listed", [("a.pkg", "b.pkg"), ("sub/a.pkg",), ("../a.pkg",), ("a.dll",)])
def test_a_receipt_without_exactly_one_plain_package_name_falls_back_to_the_layout(monkeypatch, tmp_path: Path, listed) -> None:
    build, _ = _server(monkeypatch, tmp_path)
    _own_driver_build(build, *listed)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="HomeDriver.pkg"):
        server.plan_home_package_import("home-build-1", "home.invalid")
    execute.assert_not_called()


def test_both_tools_are_target_bound_live_authority() -> None:
    for name in ("plan_home_package_import", "handoff_home_package_import"):
        tool = classify(name)
        assert tool.operation == BENCH_LIVE and tool.slot == SLOT_NONE
