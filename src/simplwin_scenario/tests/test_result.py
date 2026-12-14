from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_session import actor as session_actor

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.engine import is_signal_event, run_scenario
from simplwin_scenario.result import (
    canonical_bytes,
    replay_result,
    result_sha256,
    write_result,
)
from simplwin_scenario.tests import _build as build
from simplwin_scenario.tests._processor import Gate, ProcessorFactory

MODEL = build.contract()
GATES = (Gate("or", (32, 33), 34), Gate("not", (34,), 35))

STEPS = [
    {"kind": "snapshot", "name": "pre"},
    {"kind": "stimulus", "name": "drive", "signal": build.ref(MODEL, "In_A"), "value": 1},
    {
        "kind": "assert_eventual",
        "name": "mid",
        "signal": build.ref(MODEL, "Mid"),
        "value": 1,
        "deadline_ms": 2000,
    },
    {
        "kind": "assert_sequence",
        "name": "order",
        "deadline_ms": 2000,
        "observations": [
            {"signal": build.ref(MODEL, "Mid"), "value": 1},
            {"signal": build.ref(MODEL, "Out"), "value": 0},
        ],
    },
    {"kind": "assert_exact", "name": "out", "signal": build.ref(MODEL, "Out"), "value": 0},
]


@pytest.fixture(autouse=True)
def _no_owner_leaks():
    yield
    owner = session_actor.active_owner(build.TARGET)
    if owner is not None:
        owner.close()


@pytest.fixture
def run(tmp_path: Path):
    raw = build.document(MODEL, STEPS, snapshot=[build.ref(MODEL, "In_A")])
    scenario_path = tmp_path / "scenario.json"
    scenario_path.write_bytes(raw)
    scenario = build.scenario(MODEL, STEPS, snapshot=[build.ref(MODEL, "In_A")])
    devices = ProcessorFactory(types=build.signal_types(MODEL), gates=GATES)
    actor = session_actor.open_session(
        build.TARGET,
        devices,
        operation="result-test",
        lease_dir=tmp_path,
        event_predicate=is_signal_event,
    )
    try:
        result = run_scenario(actor, scenario, MODEL)
    finally:
        actor.close(reason="test")
    result_path = write_result(result, tmp_path / "result.json")
    return scenario_path, result_path, result


def _rewrite(path: Path, document: dict) -> Path:
    path.write_bytes(canonical_bytes(document))
    path.with_name(path.name + ".sha256").write_text(
        result_sha256(document) + "\n", encoding="utf-8"
    )
    return path


def test_a_clean_result_replays_and_recomputes_the_same_verdict(run):
    scenario_path, result_path, result = run
    assert result_path.read_bytes() == canonical_bytes(result)
    assert result_path.with_suffix(".json.sha256").read_bytes() == (
        result_sha256(result) + "\n"
    ).encode("ascii")
    assert result["verdict"] == "passed"
    replayed = replay_result(result_path, scenario_path)
    report = replayed.report()
    assert report["passed"] and report["verdict_agrees"]
    assert report["recomputed_verdict"] == "passed"
    assert report["offline"] is True
    assert report["steps_checked"] == len(STEPS)


def test_a_result_without_its_sidecar_digest_is_not_a_result(run):
    _, result_path, _ = run
    result_path.with_name(result_path.name + ".sha256").unlink()
    with pytest.raises(ScenarioError) as excinfo:
        replay_result(result_path, run[0])
    assert excinfo.value.code == "SCN-RESULT-UNBOUND"


def test_a_result_edited_after_the_fact_is_refused(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["verdict"] = "failed"
    result_path.write_bytes(canonical_bytes(document))
    with pytest.raises(ScenarioError) as excinfo:
        replay_result(result_path, scenario_path)
    assert excinfo.value.code == "SCN-RESULT-TAMPERED"


def test_a_rewritten_verdict_is_caught_even_with_a_matching_sidecar(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["verdict"] = "failed"
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert replayed.recomputed_verdict == "passed"
    assert any("not the verdict" in finding for finding in replayed.findings)


def test_a_step_marked_passed_without_the_observation_to_support_it_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    eventual = next(item for item in document["steps"] if item["kind"] == "assert_eventual")
    eventual["observations"] = []
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert replayed.step_disagreements[0]["name"] == "mid"
    assert replayed.step_disagreements[0]["recomputed_passed"] is False


def test_rewriting_the_recorded_expectation_does_not_help(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    step = next(item for item in document["steps"] if item["kind"] == "assert_exact")
    step["expected"] = 1
    step["observed"] = 1
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any(item["name"] == "out" for item in replayed.step_disagreements)


def test_a_result_replayed_against_another_scenario_is_refused(run, tmp_path: Path):
    _, result_path, _ = run
    other = tmp_path / "other.json"
    other.write_bytes(build.document(MODEL, STEPS, revision=2))
    with pytest.raises(ScenarioError) as excinfo:
        replay_result(result_path, other)
    assert excinfo.value.code == "SCN-RESULT-SCENARIO-MISMATCH"


def test_a_reordered_step_record_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["steps"][3], document["steps"][4] = (
        document["steps"][4],
        document["steps"][3],
    )
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any(
        "not the scenario's step" in str(item.get("reason"))
        for item in replayed.step_disagreements
    )


def test_a_restoration_that_claims_more_than_it_recorded_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["restoration"]["unrestored"] = [{"signum": 32, "target": 0}]
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any("complete" in finding for finding in replayed.findings)


def test_an_identity_claim_is_recomputed_from_the_scenarios_own_values(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["binding"]["program"]["fields"][0]["observed_sha256"] = "0" * 64
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any("identity field" in finding for finding in replayed.findings)


def test_the_post_connection_identity_claim_is_also_recomputed(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    assert document["post_identity"]["checked"] is True
    document["post_identity"]["fields"][0]["observed_sha256"] = "0" * 64
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any("post-connection identity field" in finding for finding in replayed.findings)


def test_a_post_identity_verdict_edited_to_hide_a_mismatch_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["post_identity"]["fields"][0]["matched"] = False
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any(
        "post-connection program-identity verdict" in finding for finding in replayed.findings
    )


def test_a_missing_required_post_identity_check_fails_closed(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["post_identity"] = {
        "checked": False,
        "reason": "the closing identity read was unavailable",
    }
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert replayed.recomputed_verdict == "failed"
    assert any("never checked identity again" in finding for finding in replayed.findings)


def test_a_checked_post_identity_without_fields_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["post_identity"] = {"checked": True, "matched": True}
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any("no usable post-connection identity fields" in item for item in replayed.findings)


def test_report_surfaces_post_connection_identity_status(run):
    scenario_path, result_path, _ = run
    replayed = replay_result(result_path, scenario_path)
    report = replayed.report()
    assert report["pre_identity_matched"] is True
    assert report["post_identity_checked"] is True
    assert report["post_identity_matched"] is True


def test_a_stale_binding_in_the_result_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["binding"]["signals_sha256"] = "f" * 64
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any("signal-contract binding" in finding for finding in replayed.findings)


def test_backwards_step_timing_is_caught(run):
    scenario_path, result_path, _ = run
    document = json.loads(result_path.read_text())
    document["steps"][2]["ended_ms"] = document["steps"][2]["started_ms"] - 5
    _rewrite(result_path, document)
    replayed = replay_result(result_path, scenario_path)
    assert not replayed.passed
    assert any("ends before it starts" in finding for finding in replayed.findings)
