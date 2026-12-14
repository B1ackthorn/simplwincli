from __future__ import annotations

from pathlib import Path

from simplwin_clz.tests.managed_assembly import TypeFixture, managed_assembly
from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]


def _controller() -> SimplWinController:
    return SimplWinController(ControllerConfig(repo_root=ROOT))


def _write(tmp_path: Path, name: str, assembly: str, *types: TypeFixture) -> str:
    path = tmp_path / name
    path.write_bytes(managed_assembly(assembly, types))
    return str(path)


def test_header_preview_routes_are_local_product_adapters() -> None:
    controller = _controller()
    for capability in (
        "module.preview.simplplus.headers",
        "module.diff.simplplus.headers",
    ):
        route = controller.describe_route(capability)
        assert route.dispatch == "local-adapter"
        assert route.provider == "portable"
        assert route.risk_class == "safe-readonly"


def test_header_preview_adapter_returns_the_typed_emulated_result(
    tmp_path: Path,
) -> None:
    main = _write(tmp_path, "Main.dll", "Main", TypeFixture("Main", "Entry"))
    helper = _write(tmp_path, "Helper.dll", "Helper", TypeFixture("Helper", "Value"))

    result = _controller().execute(
        "module.preview.simplplus.headers", {"assemblies": [main, helper]}
    )

    assert result.success is True
    assert result.result_kind == "success"
    assert result.data["schema_version"] == "simplwin.simplplus-header-preview/v1"
    assert result.data["emulation"]["kind"] == "emulated"
    assert "class Entry;" in result.data["header"]


def test_header_preview_adapter_preserves_a_typed_refusal(tmp_path: Path) -> None:
    broken = tmp_path / "Broken.dll"
    broken.write_bytes(b"MZ" + b"\0" * 64)

    result = _controller().execute(
        "module.preview.simplplus.headers", {"assemblies": [str(broken)]}
    )

    assert result.success is False
    assert result.result_kind == "SPLUS-HEADER-METADATA"
    assert "header" not in result.data
    assert result.data["errors"]


def test_header_preview_adapter_bounds_its_assembly_set(tmp_path: Path) -> None:
    main = _write(tmp_path, "Main.dll", "Main", TypeFixture("Main", "Entry"))
    controller = _controller()

    oversized = controller.execute(
        "module.preview.simplplus.headers", {"assemblies": [main] * 65}
    )
    empty = controller.execute(
        "module.preview.simplplus.headers", {"assemblies": []}
    )
    untyped = controller.execute(
        "module.preview.simplplus.headers", {"assemblies": [{"path": main}]}
    )

    for result, fragment in (
        (oversized, "at most 64"),
        (empty, "non-empty list"),
        (untyped, "non-empty paths"),
    ):
        assert result.success is False
        assert result.result_kind == "invalid_input"
        assert fragment in result.reason
        assert result.data == {}


def test_header_diff_adapter_reports_an_upgrade_regression(tmp_path: Path) -> None:
    main = _write(tmp_path, "Main.dll", "Main", TypeFixture("Main", "Entry"))
    baseline = _write(tmp_path, "Helper.dll", "Helper", TypeFixture("Helper", "Value"))
    upgrade = _write(tmp_path, "Helper2.dll", "Helper", TypeFixture("Helper", "Entry"))

    result = _controller().execute(
        "module.diff.simplplus.headers",
        {"baseline": [main, baseline], "upgrade": [main, upgrade]},
    )

    assert result.success is True
    assert result.data["schema_version"] == "simplwin.simplplus-header-diff/v1"
    assert result.data["upgrade_verdict"] == "safety-regression"
    assert result.data["finding_diff"]["counts"]["introduced"] == 1


def test_header_diff_adapter_refuses_whole_when_one_side_is_malformed(
    tmp_path: Path,
) -> None:
    main = _write(tmp_path, "Main.dll", "Main", TypeFixture("Main", "Entry"))
    broken = tmp_path / "Broken.dll"
    broken.write_bytes(b"MZ" + b"\0" * 64)

    result = _controller().execute(
        "module.diff.simplplus.headers",
        {"baseline": [main], "upgrade": [str(broken)]},
    )

    assert result.success is False
    assert result.result_kind == "SPLUS-HEADER-DIFF-INPUT"
    assert "header_diff" not in result.data
    assert "semantic_diff" not in result.data
