from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "src" / "simplwin_config" / "tests" / "fixtures"
CLEAN = FIXTURES / "clean.smw"


@pytest.fixture()
def controller() -> SimplWinController:
    return SimplWinController(ControllerConfig(repo_root=ROOT))


def test_route_is_a_local_adapter(controller: SimplWinController) -> None:
    route = controller.describe_route("program.config.report")
    assert route.dispatch == "local-adapter"


def test_schema_and_example_schema_are_mutually_exclusive(
    controller: SimplWinController, tmp_path
) -> None:
    schema_path = tmp_path / "schema.json"
    schema_path.write_text("{}", encoding="utf-8")
    outcome = controller.execute(
        "program.config.report",
        {"path": str(CLEAN), "schema": str(schema_path), "example_schema": True},
    )
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"


def test_example_schema_must_be_a_boolean(controller: SimplWinController) -> None:
    outcome = controller.execute(
        "program.config.report", {"path": str(CLEAN), "example_schema": "true"}
    )
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"


def test_path_must_be_a_regular_smw_file(controller: SimplWinController, tmp_path) -> None:
    outcome = controller.execute("program.config.report", {"path": str(tmp_path / "missing.smw")})
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"

    not_smw = tmp_path / "program.txt"
    not_smw.write_text("x", encoding="utf-8")
    outcome = controller.execute("program.config.report", {"path": str(not_smw)})
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"


def test_schema_must_be_a_regular_file_and_valid_json(
    controller: SimplWinController, tmp_path
) -> None:
    outcome = controller.execute(
        "program.config.report",
        {"path": str(CLEAN), "schema": str(tmp_path / "missing.json")},
    )
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"

    bad_schema = tmp_path / "bad.json"
    bad_schema.write_text("{not valid json", encoding="utf-8")
    outcome = controller.execute(
        "program.config.report", {"path": str(CLEAN), "schema": str(bad_schema)}
    )
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"
