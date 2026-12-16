from __future__ import annotations

from pathlib import Path

from simplwin_clz.tests.managed_assembly import TypeFixture, managed_assembly
from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]


def _payload(tmp_path: Path) -> dict[str, object]:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "Main.dll").write_bytes(
        managed_assembly("Main", (TypeFixture("Main", "Entry"),))
    )
    (inputs / "Helper.dll").write_bytes(
        managed_assembly("Helper", (TypeFixture("Helper", "Value"),))
    )
    return {
        "name": "Main",
        "input_root": str(inputs),
        "assembly": "Main.dll",
        "dependencies": {"Helper.dll": "Helper.dll"},
        "resources": {},
        "minimum_firmware": "1.0",
        "output": str(tmp_path / "Main.clz"),
    }


def test_simplsharp_clz_route_is_local_product_adapter() -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    route = controller.describe_route("module.package.simplsharp.clz")
    assert route.dispatch == "local-adapter"
    assert route.provider == "portable"


def test_simplsharp_clz_adapter_preserves_typed_result(tmp_path: Path) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    result = controller.execute("module.package.simplsharp.clz", _payload(tmp_path))

    assert result.success is True
    assert result.result_kind == "success"
    assert result.data["schema_version"] == "simplwin.clz-package-result/v1"
    assert Path(str(result.data["output"])).is_file()


def test_series_check_follows_the_controller_request(tmp_path):
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    payload = _payload(tmp_path)
    result = controller.execute("module.package.simplsharp.clz", {**payload, "series": 3})
    assert result.result_kind == "CLZ-FRAMEWORK-MISMATCH"
    assert not Path(payload["output"]).exists()
    result = controller.execute("module.package.simplsharp.clz", {**payload, "series": 4})
    assert result.success and result.data["series"] == 4


def test_simplsharp_clz_adapter_preserves_typed_refusal(tmp_path: Path) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    payload = _payload(tmp_path)
    payload["assembly"] = "../escape.dll"

    result = controller.execute("module.package.simplsharp.clz", payload)

    assert result.success is False
    assert result.result_kind == "CLZ-INPUT-CONFINEMENT"
    assert result.data["schema_version"] == "simplwin.clz-package-error/v1"
    assert result.data["refusal_code"] == "CLZ-INPUT-CONFINEMENT"
    assert not Path(str(payload["output"])).exists()


def test_simplsharp_clz_adapter_preserves_typed_replacement_refusal(
    tmp_path: Path,
) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    payload = _payload(tmp_path)
    output = Path(str(payload["output"]))
    output.write_bytes(b"existing")
    payload["replace_sha256"] = "0" * 64

    result = controller.execute("module.package.simplsharp.clz", payload)

    assert result.success is False
    assert result.result_kind == "CLZ-REPLACEMENT-UNSUPPORTED"
    assert result.data["refusal_code"] == "CLZ-REPLACEMENT-UNSUPPORTED"
    assert output.read_bytes() == b"existing"
