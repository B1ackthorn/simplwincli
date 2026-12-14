from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server
from mcp_server.access.catalog import classify
from mcp_server.access.grant import EDIT_BUILD


def _server_roots(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    project = programs / "Site" / "Home"
    project.mkdir(parents=True)
    outputs.mkdir()
    (project / "simplwin.project.json").write_text("{}")
    (project / "simplwin.lock.json").write_text("{}")
    dotnet = tmp_path / "owner-dotnet"
    dotnet.write_bytes(b"owner configured")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    monkeypatch.setattr(server, "HOME_DOTNET", str(dotnet))
    return project, outputs


def test_home_build_tool_routes_confined_server_owned_inputs(monkeypatch, tmp_path: Path) -> None:
    project, outputs = _server_roots(monkeypatch, tmp_path)
    report = {"schema_version": "simplwin.home-project-result/v1", "success": True}
    execute = MagicMock(return_value=SimpleNamespace(success=True, data=report))
    monkeypatch.setattr(server.controller, "execute", execute)

    assert server.build_home_package(
        "Site/Home/simplwin.project.json", "Site/Home/simplwin.lock.json",
        "home-001", "ide", authorize_write=True,
    ) == report
    capability, payload = execute.call_args.args
    assert capability == "home.driver.build.package"
    assert payload == {
        "provider": "ide",
        "manifest": str(project / "simplwin.project.json"),
        "lock": str(project / "simplwin.lock.json"),
        "project_root": str(project),
        "store": str(tmp_path / "assets"),
        "output": str(outputs / "home-001"),
        "dotnet": str(tmp_path / "owner-dotnet"),
        "timeout_seconds": 600,
    }
    assert classify("build_home_package").operation == EDIT_BUILD
    parameters = inspect.signature(server.build_home_package).parameters
    assert "dotnet" not in parameters and "work_root" not in parameters


@pytest.mark.parametrize("provider,authorize_write", [
    ("ide", False), ("native", True), ("vendor-local", True), ("", True),
])
def test_home_build_refuses_missing_authority_before_controller(
    monkeypatch, tmp_path: Path, provider: str, authorize_write: bool,
) -> None:
    _, outputs = _server_roots(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="requires provider ide"):
        server.build_home_package(
            "Site/Home/simplwin.project.json", "Site/Home/simplwin.lock.json",
            "home-001", provider, authorize_write=authorize_write,
        )
    execute.assert_not_called()
    assert list(outputs.iterdir()) == []


def test_home_build_refuses_program_escape_and_split_lock(monkeypatch, tmp_path: Path) -> None:
    project, outputs = _server_roots(monkeypatch, tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    (project.parent / "other.lock.json").write_text("{}")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)
    with pytest.raises(ValueError, match="escapes programs root"):
        server.build_home_package(
            str(outside), "Site/Home/simplwin.lock.json", "home-001",
            "ide", authorize_write=True,
        )
    with pytest.raises(ValueError, match="share one programs directory"):
        server.build_home_package(
            "Site/Home/simplwin.project.json", "Site/other.lock.json", "home-001",
            "ide", authorize_write=True,
        )
    execute.assert_not_called()
    assert list(outputs.iterdir()) == []
