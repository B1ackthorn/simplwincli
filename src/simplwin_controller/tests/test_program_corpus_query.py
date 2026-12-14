from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "src/simplwin_corpus/tests/fixtures"
SITE_A = FIXTURES / "roots/site-a"


@pytest.fixture()
def controller() -> SimplWinController:
    return SimplWinController(ControllerConfig(repo_root=ROOT))


def test_route_is_a_local_adapter(controller: SimplWinController) -> None:
    route = controller.describe_route("program.corpus.query")
    assert route.dispatch == "local-adapter"


def test_report_requires_smc_as_integer(controller: SimplWinController, tmp_path) -> None:
    index_path = tmp_path / "index.json"
    controller.execute(
        "program.corpus.query",
        {
            "action": "index",
            "roots": [str(SITE_A)],
            "index_id": "controller-fixture",
            "output": str(index_path),
        },
    )
    outcome = controller.execute(
        "program.corpus.query",
        {"action": "report", "index": str(index_path), "smc": "not-an-int"},
    )
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"


def test_bad_action_is_rejected(controller: SimplWinController) -> None:
    outcome = controller.execute("program.corpus.query", {"action": "delete-everything"})
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"


def test_missing_action_is_rejected(controller: SimplWinController) -> None:
    outcome = controller.execute("program.corpus.query", {})
    assert not outcome.success
    assert outcome.result_kind == "invalid_input"


def test_index_requires_bounded_roots_array(controller: SimplWinController, tmp_path) -> None:
    outcome = controller.execute(
        "program.corpus.query",
        {
            "action": "index",
            "roots": "not-a-list",
            "index_id": "x",
            "output": str(tmp_path / "out.json"),
        },
    )
    assert not outcome.success
    outcome = controller.execute(
        "program.corpus.query",
        {
            "action": "index",
            "roots": [],
            "index_id": "x",
            "output": str(tmp_path / "out.json"),
        },
    )
    assert not outcome.success


def test_compare_requires_smc_and_source_roots(controller: SimplWinController, tmp_path) -> None:
    index_path = tmp_path / "index.json"
    controller.execute(
        "program.corpus.query",
        {
            "action": "index",
            "roots": [str(SITE_A)],
            "index_id": "x",
            "output": str(index_path),
        },
    )
    outcome = controller.execute(
        "program.corpus.query",
        {"action": "compare-wiring", "index": str(index_path)},
    )
    assert not outcome.success
    outcome = controller.execute(
        "program.corpus.query",
        {
            "action": "compare-wiring",
            "index": str(index_path),
            "source_roots": [str(SITE_A)],
            "smc": "not-an-int",
        },
    )
    assert not outcome.success


def test_reveal_paths_rejects_non_boolean_truthy_values(
    controller: SimplWinController, tmp_path
) -> None:
    index_path = tmp_path / "index.json"
    controller.execute(
        "program.corpus.query",
        {
            "action": "index",
            "roots": [str(SITE_A)],
            "index_id": "x",
            "output": str(index_path),
        },
    )
    for bad in ("false", "true", 1, []):
        outcome = controller.execute(
            "program.corpus.query",
            {
                "action": "occurrence",
                "index": str(index_path),
                "kind": "smc",
                "reveal_paths": bad,
            },
        )
        assert not outcome.success
        assert outcome.result_kind == "invalid_input"


def test_program_corpus_validate_still_present_and_unmodified(
    controller: SimplWinController,
) -> None:
    route = controller.describe_route("program.corpus.validate")
    assert route.dispatch == "local-adapter"
