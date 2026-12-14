from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_controller.adapters import build_home_package
from simplwin_controller.errors import AdapterInputError


ROOT = Path(__file__).resolve().parents[3]


def _payload(tmp_path: Path) -> dict[str, str]:
    return {
        "provider": "ide",
        "manifest": str(tmp_path / "simplwin.project.json"),
        "lock": str(tmp_path / "simplwin.lock.json"),
        "store": str(tmp_path / "assets"),
        "output": str(tmp_path / "out"),
        "dotnet": "/opt/dotnet/dotnet",
    }


def test_route_uses_product_adapter_with_vendor_license_label() -> None:
    route = SimplWinController(ControllerConfig(repo_root=ROOT)).describe_route("home.driver.build.package")
    assert route.dispatch == "local-adapter"
    assert route.provider == "ide"


def test_adapter_routes_exact_locked_build(monkeypatch, tmp_path: Path) -> None:
    import simplwin_home

    expected = {"schema_version": "simplwin.home-project-result/v1", "success": True}

    def fake_build(manifest, lock, store, output, **kwargs):
        assert manifest == tmp_path / "simplwin.project.json"
        assert lock == tmp_path / "simplwin.lock.json"
        assert store == tmp_path / "assets"
        assert output == tmp_path / "out"
        assert kwargs["dotnet_exe"] == Path("/opt/dotnet/dotnet").absolute()
        assert kwargs["timeout_seconds"] == 600
        return SimpleNamespace(report=expected, output_directory=output)

    monkeypatch.setattr(simplwin_home, "build_locked_home_project", fake_build)
    outcome = build_home_package(_payload(tmp_path))
    assert outcome.success is True
    assert outcome.data == {**expected, "output_dir": str(tmp_path / "out")}


def test_adapter_refuses_missing_provider_and_extra_inputs(monkeypatch, tmp_path: Path) -> None:
    import simplwin_home

    called = False

    def fake_build(*args, **kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr(simplwin_home, "build_locked_home_project", fake_build)
    payload = _payload(tmp_path)
    del payload["provider"]
    with pytest.raises(AdapterInputError, match="explicit provider"):
        build_home_package(payload)
    payload = _payload(tmp_path)
    payload["work_root"] = "/tmp"
    with pytest.raises(AdapterInputError, match="unsupported inputs"):
        build_home_package(payload)
    assert called is False
