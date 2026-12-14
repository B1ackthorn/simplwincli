from __future__ import annotations

from pathlib import Path

from simplwin_clz.project_build import SimplSharpProjectBuildResult
from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]


def test_native_simplsharp_project_route_is_local_product_adapter() -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    route = controller.describe_route("module.compile.simplsharp.native")
    assert route.dispatch == "local-adapter"
    assert route.provider == "portable"


def test_native_simplsharp_adapter_preserves_project_result(
    tmp_path: Path, monkeypatch
) -> None:
    output = tmp_path / "out"
    expected = {
        "schema_version": "simplwin.simplsharp-project-result/v1",
        "success": True,
        "result_kind": "assembly_only",
        "compiler": {"reason": ""},
    }

    def fake_build(*args, **kwargs):
        assert kwargs["offline"] is True
        assert kwargs["deadline_seconds"] == 45
        return SimplSharpProjectBuildResult(True, expected, output)

    monkeypatch.setattr(
        "simplwin_clz.project_build.compile_locked_simplsharp_project", fake_build
    )
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    result = controller.execute(
        "module.compile.simplsharp.native",
        {
            "manifest": str(tmp_path / "project.json"),
            "lock": str(tmp_path / "project.lock.json"),
            "store": str(tmp_path / "assets"),
            "output": str(output),
            "offline": True,
            "deadline_seconds": 45,
        },
    )

    assert result.success is True
    assert result.result_kind == "success"
    assert result.data["schema_version"] == expected["schema_version"]
    assert result.data["output_dir"] == str(output)


def test_native_simplsharp_adapter_rejects_unbounded_deadline() -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    result = controller.execute(
        "module.compile.simplsharp.native",
        {
            "manifest": "project.json",
            "lock": "project.lock.json",
            "store": "assets",
            "output": "out",
            "deadline_seconds": 301,
        },
    )
    assert result.success is False
    assert result.result_kind == "invalid_input"
    assert "1 to 300" in result.reason
