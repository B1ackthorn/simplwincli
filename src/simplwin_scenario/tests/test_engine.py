from __future__ import annotations

import time
import threading
from pathlib import Path

import pytest

from simplwin_session import actor as session_actor

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario import engine as engine_module
from simplwin_scenario.engine import plan_scenario, run_scenario
from simplwin_scenario.tests import _build as build
from simplwin_scenario.tests._processor import Gate, ProcessorFactory

MODEL = build.contract()
GATES = (Gate("or", (32, 33), 34), Gate("not", (34,), 35))


@pytest.fixture(autouse=True)
def _no_owner_leaks():
    yield
    owner = session_actor.active_owner(build.TARGET)
    if owner is not None:
        owner.close()
    assert owner is None, "a test left the target owned"


def factory(**kwargs) -> ProcessorFactory:
    kwargs.setdefault("types", build.signal_types(MODEL))
    kwargs.setdefault("gates", GATES)
    return ProcessorFactory(**kwargs)


def execute(tmp_path: Path, scenario, *, devices=None, contract=MODEL, **kwargs):
    devices = devices or factory()
    actor = session_actor.open_session(
        build.TARGET,
        devices,
        operation="scenario-test",
        lease_dir=tmp_path,
        event_predicate=__import__(
            "simplwin_scenario.engine", fromlist=["is_signal_event"]
        ).is_signal_event,
    )
    try:
        return run_scenario(actor, scenario, contract, **kwargs), devices
    finally:
        actor.close(reason="test")


def stimulus(name, signal, value):
    return {"kind": "stimulus", "name": name, "signal": build.ref(MODEL, signal), "value": value}


def exact(name, signal, value):
    return {
        "kind": "assert_exact",
        "name": name,
        "signal": build.ref(MODEL, signal),
        "value": value,
    }


def eventual(name, signal, value, deadline_ms=2000):
    return {
        "kind": "assert_eventual",
        "name": name,
        "signal": build.ref(MODEL, signal),
        "value": value,
        "deadline_ms": deadline_ms,
    }


def test_a_digital_truth_table_passes_and_restores(tmp_path: Path):
    steps = []
    for a, b, out in ((1, 0, 0), (0, 1, 0), (1, 1, 0), (0, 0, 1)):
        steps.append(stimulus(f"a-{a}{b}", "In_A", a))
        steps.append(stimulus(f"b-{a}{b}", "In_B", b))
        steps.append(exact(f"out-{a}{b}", "Out", out))
    scenario = build.scenario(MODEL, steps)
    result, devices = execute(tmp_path, scenario)
    assert result["verdict"] == "passed"
    assert result["counts"]["steps_executed"] == len(steps)
    assert result["restoration"]["state"] == "complete"
    assert [item["signum"] for item in result["restoration"]["restored"]] == [33, 32]
    assert devices.latest.values[32] == 0 and devices.latest.values[33] == 0


def test_an_analog_stimulus_round_trips_as_an_analog(tmp_path: Path):
    steps = [stimulus("set-level", "Level", 4096), exact("level", "Level", 4096)]
    scenario = build.scenario(MODEL, steps)
    result, devices = execute(tmp_path, scenario)
    assert result["verdict"] == "passed"
    assert result["steps"][0]["reread"] == 4096
    assert "setsignal:1 0x24 4096" in devices.commands


SERIAL_PRESTATE = {37: "IDLE"}


def test_a_serial_stimulus_is_byte_encoded_and_read_back_as_text(tmp_path: Path):
    steps = [stimulus("set-label", "Label", "AB"), exact("label", "Label", "AB")]
    scenario = build.scenario(MODEL, steps)
    result, devices = execute(tmp_path, scenario, devices=factory(values=SERIAL_PRESTATE))
    assert result["verdict"] == "passed"
    assert 'setsignal:1 0x25 "\\x41\\x42"' in devices.commands
    assert result["steps"][1]["observed"] == "AB"


def test_a_serial_stimulus_subscribes_so_a_transient_string_is_still_confirmable(
    tmp_path: Path,
):
    steps = [stimulus("set-label", "Label", "AB"), exact("idle", "In_B", 0)]
    plan = plan_scenario(build.scenario(MODEL, steps), MODEL)
    assert plan.subscribe_signums == (37,)
    assert "dbgsignal:1 0x25 on" in plan.commands


def test_a_transiently_carried_serial_is_never_driven_at_all(tmp_path: Path):
    steps = [stimulus("set-label", "Label", "AB"), exact("idle", "In_B", 0)]
    scenario = build.scenario(MODEL, steps)
    devices = factory(transient_serial=(37,))
    result, devices = execute(tmp_path, scenario, devices=devices)
    assert result["verdict"] == "refused"
    assert result["reason_code"] == "SCN-PRESTATE-UNESTABLISHED"
    assert result["counts"]["commands_written"] == 0
    assert devices.latest.writes == []
    assert result["steps"] == []
    assert result["restoration"]["state"] == "not_required"
    assert result["prestate"] == [
        {
            "signum": 37,
            "value": "",
            "established": False,
            "reason_code": "SCN-READBACK-EMPTY-SERIAL",
            "reason": engine_module.UNESTABLISHED_PRESTATE_REASON,
        }
    ]


def test_a_serial_write_the_device_never_took_is_still_a_failure(tmp_path: Path):
    steps = [stimulus("set-label", "Label", "AB"), exact("idle", "In_B", 0)]
    scenario = build.scenario(
        MODEL, steps, limits={**build.DEFAULT_LIMITS, "max_step_timeout_ms": 300}
    )
    devices = factory(values=SERIAL_PRESTATE)

    def refuse(_command: str) -> None:
        devices.latest.refuse_writes = True

    devices._kwargs["on_command"] = refuse
    result, _devices = execute(tmp_path, scenario, devices=devices)
    assert result["verdict"] == "failed"
    assert result["reason_code"] == "SCN-ASSERTION-FAILED"
    step = result["steps"][0]
    assert step["reread"] == "IDLE"
    assert step["confirmed_by"] == "unconfirmed"
    assert step["observations"] == []


def test_a_non_serial_stimulus_never_falls_back_to_the_event_stream(tmp_path: Path):
    steps = [stimulus("drive", "In_A", 1), exact("idle", "In_B", 0)]
    scenario = build.scenario(MODEL, steps)
    devices = factory()

    def refuse(_command: str) -> None:
        devices.latest.refuse_writes = True

    devices._kwargs["on_command"] = refuse
    result, _devices = execute(tmp_path, scenario, devices=devices)
    assert result["verdict"] == "failed"
    assert result["steps"][0]["confirmed_by"] == "reread"
    assert "observations" not in result["steps"][0]


def test_an_empty_serial_prestate_is_not_restorable_so_nothing_is_written(
    tmp_path: Path,
):
    steps = [stimulus("set-label", "Label", "AB"), exact("label", "Label", "AB")]
    scenario = build.scenario(MODEL, steps)
    result, devices = execute(tmp_path, scenario)
    assert result["verdict"] == "refused"
    assert result["reason_code"] == "SCN-PRESTATE-UNESTABLISHED"
    assert "Label" in result["reason"]
    assert devices.latest.writes == []
    assert result["prestate"][0]["established"] is False


def test_an_established_serial_prestate_is_restored_to_what_was_read(tmp_path: Path):
    steps = [stimulus("set-label", "Label", "AB"), exact("label", "Label", "AB")]
    scenario = build.scenario(MODEL, steps)
    result, devices = execute(tmp_path, scenario, devices=factory(values=SERIAL_PRESTATE))
    assert result["verdict"] == "passed"
    assert result["prestate"] == [
        {"signum": 37, "value": "IDLE", "established": True}
    ]
    assert result["restoration"]["state"] == "complete"
    assert devices.latest.values[37] == "IDLE"


def test_an_eventual_assertion_waits_for_the_device_to_get_there(tmp_path: Path):
    steps = [stimulus("drive", "In_A", 1), eventual("mid", "Mid", 1)]
    scenario = build.scenario(MODEL, steps)
    result, devices = execute(tmp_path, scenario, devices=factory(propagation_delay=0.3))
    assert result["verdict"] == "passed"
    step = result["steps"][1]
    assert step["observations"] and step["observations"][0]["value"] == 1
    assert step["ended_ms"] - step["started_ms"] >= 200
    assert "dbgsignal:1 0x22 on" in devices.commands


def test_an_eventual_assertion_sees_the_event_its_own_stimulus_caused(tmp_path: Path):
    steps = [stimulus("drive", "In_A", 1), eventual("mid", "Mid", 1)]
    result, _ = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "passed"
    step = result["steps"][1]
    assert step["window_start_ms"] == result["steps"][0]["started_ms"]


def test_the_causal_window_opens_at_the_first_stimulus_of_a_cell_not_the_last(
    tmp_path: Path,
):
    steps = [
        stimulus("drive-a", "In_A", 1),
        stimulus("drive-b", "In_B", 0),
        eventual("mid", "Mid", 1),
        eventual("out", "Out", 0),
    ]
    result, _ = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "passed", result.get("reason")
    first_stimulus_started = result["steps"][0]["started_ms"]
    for record in result["steps"][2:]:
        assert record["window_start_ms"] == first_stimulus_started
        assert record["observations"], "the causal events must be inside the window"


@pytest.mark.skipif(time.get_clock_info("monotonic").resolution > 0.001,
                    reason="the clock is coarser than the milliseconds the report records")
def test_a_later_cell_opens_its_own_window_rather_than_reusing_the_first(
    tmp_path: Path,
):
    steps = [
        stimulus("cell-1-a", "In_A", 1),
        eventual("cell-1-mid", "Mid", 1),
        stimulus("cell-2-a", "In_A", 0),
        eventual("cell-2-mid", "Mid", 0),
    ]
    result, _ = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "passed", result.get("reason")
    assert result["steps"][1]["window_start_ms"] == result["steps"][0]["started_ms"]
    assert result["steps"][3]["window_start_ms"] == result["steps"][2]["started_ms"]
    assert (
        result["steps"][3]["window_start_ms"] > result["steps"][1]["window_start_ms"]
    ), "the second cell must not be graded against the first cell's window"


def test_an_eventual_assertion_that_never_arrives_fails_within_its_deadline(tmp_path: Path):
    steps = [stimulus("drive", "In_A", 1), eventual("never", "Mid", 0, deadline_ms=300)]
    result, _ = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "failed"
    assert result["reason_code"] == "SCN-ASSERTION-FAILED"
    assert result["steps"][1]["passed"] is False
    assert result["restoration"]["state"] == "complete"


def test_a_negative_assertion_holds_over_its_window_and_is_re_read(tmp_path: Path):
    steps = [stimulus("drive", "In_A", 1), {
        "kind": "assert_never",
        "name": "out-never-high",
        "signal": build.ref(MODEL, "Out"),
        "value": 1,
        "window_ms": 200,
    }]
    result, _ = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "passed"
    assert result["steps"][1]["final_read"] == 0


def test_a_negative_assertion_fails_when_the_forbidden_value_appears(tmp_path: Path):
    steps = [stimulus("release", "In_A", 0), {
        "kind": "assert_never",
        "name": "out-never-high",
        "signal": build.ref(MODEL, "Out"),
        "value": 1,
        "window_ms": 200,
    }]
    devices = factory(values={32: 1})
    result, _ = execute(tmp_path, build.scenario(MODEL, steps), devices=devices)
    assert result["verdict"] == "failed"
    assert result["steps"][1]["passed"] is False
    assert result["steps"][1]["final_read"] == 1


def test_an_ordered_sequence_must_arrive_in_the_declared_order(tmp_path: Path):
    forward = {
        "kind": "assert_sequence",
        "name": "mid-then-out",
        "deadline_ms": 2000,
        "observations": [
            {"signal": build.ref(MODEL, "Mid"), "value": 1},
            {"signal": build.ref(MODEL, "Out"), "value": 0},
        ],
    }
    result, _ = execute(
        tmp_path, build.scenario(MODEL, [stimulus("drive", "In_A", 1), forward])
    )
    assert result["verdict"] == "passed"

    backward = {**forward, "observations": list(reversed(forward["observations"]))}
    result, _ = execute(
        tmp_path,
        build.scenario(MODEL, [stimulus("drive", "In_A", 1), backward]),
        devices=factory(propagation_delay=0.05),
    )
    assert result["verdict"] == "failed"
    assert result["steps"][1]["matched_prefix"] < 2


def test_unsolicited_console_noise_and_other_slots_do_not_disturb_a_run(tmp_path: Path):
    devices = factory()
    steps = [stimulus("drive", "In_A", 1), eventual("mid", "Mid", 1), exact("out", "Out", 0)]

    def noisy():
        device = devices.latest
        device.inject_noise()
        device.inject_signal(34, 0, slot=2)
        device.inject("TableStart:[ Transport Connections ]")

    devices._kwargs["on_command"] = lambda command: noisy()
    result, _ = execute(tmp_path, build.scenario(MODEL, steps), devices=devices)
    assert result["verdict"] == "passed"
    assert all(item["signum"] != 34 or item["value"] != 0
               for step in result["steps"] for item in step.get("observations", []))


def test_a_read_answered_about_another_signal_is_refused_not_believed(tmp_path: Path):
    honest = factory()
    result, _ = execute(tmp_path, build.scenario(MODEL, [exact("out", "Out", 1)]),
                        devices=honest)
    assert result["verdict"] == "passed"

    devices = factory()
    devices._kwargs["on_command"] = lambda command: setattr(
        devices.latest, "misread_signum", 34
    )
    result, made = execute(
        tmp_path, build.scenario(MODEL, [exact("out", "Out", 1)]), devices=devices
    )
    assert result["verdict"] == "failed"
    assert result["reason_code"] == "SCN-READBACK-MISADDRESSED"
    assert result["steps"][0]["error_code"] == "SCN-READBACK-MISADDRESSED"
    assert made.latest.writes == []


def test_a_different_program_in_the_slot_refuses_with_nothing_written(tmp_path: Path):
    devices = factory(identity={"Program File": "Other Site 1.2.smw",
                                "Programmer": "MW"})
    steps = [stimulus("drive", "In_A", 1), exact("out", "Out", 0)]
    result, made = execute(tmp_path, build.scenario(MODEL, steps), devices=devices)
    assert result["verdict"] == "refused"
    assert result["reason_code"] == "SCN-PROGRAM-IDENTITY-MISMATCH"
    assert result["counts"]["commands_written"] == 0
    assert made.latest.writes == []
    assert result["restoration"]["state"] == "not_required"
    assert not any(command.startswith("setsignal") for command in made.commands)
    assert not any(command.startswith("dbgsignal") for command in made.commands)


def test_identity_is_checked_again_before_the_connection_closes(tmp_path: Path):
    result, made = execute(tmp_path, build.scenario(MODEL, [exact("out", "Out", 1)]))
    assert result["verdict"] == "passed"
    assert result["post_identity"]["checked"] is True
    assert result["post_identity"]["matched"] is True
    assert result["post_identity"]["fields"] == result["binding"]["program"]["fields"]
    assert made.commands[-1] == made.commands[0] == "progcomments:1"
    assert made.commands.count("progcomments:1") == 2


def test_a_post_connection_identity_change_fails_a_run_that_otherwise_passed(
    tmp_path: Path,
):
    devices = factory()

    def drift(command: str) -> None:
        stripped = command.strip()
        if stripped == "progcomments:1" and devices.latest.commands.count(stripped) >= 2:
            devices.latest.identity["Programmer"] = "Someone Else"

    devices._kwargs["on_command"] = drift
    result, made = execute(
        tmp_path, build.scenario(MODEL, [exact("out", "Out", 1)]), devices=devices
    )
    assert result["steps"][0]["passed"] is True
    assert result["post_identity"]["checked"] is True
    assert result["post_identity"]["matched"] is False
    assert result["verdict"] == "failed"


def test_an_unavailable_post_connection_identity_check_fails_closed(tmp_path: Path):
    devices = factory()

    def drop_on_post_check(command: str) -> None:
        if command == "progcomments:1" and devices.latest.commands.count(command) >= 2:
            devices.latest.drop()

    devices._kwargs["on_command"] = drop_on_post_check
    result, _ = execute(
        tmp_path, build.scenario(MODEL, [exact("out", "Out", 1)]), devices=devices
    )
    assert result["steps"][0]["passed"] is True
    assert result["post_identity"]["checked"] is False
    assert result["post_identity"]["error_code"].startswith("SCN-")
    assert result["verdict"] == "failed"


def test_a_refused_run_never_attempts_a_post_connection_check(tmp_path: Path):
    devices = factory(identity={"Program File": "Other Site 1.2.smw",
                                "Programmer": "MW"})
    result, made = execute(
        tmp_path, build.scenario(MODEL, [exact("out", "Out", 1)]), devices=devices
    )
    assert result["verdict"] == "refused"
    assert result["post_identity"] == {
        "checked": False,
        "reason": "the pre-connection identity check did not match; nothing was "
        "read or written, so there is no later state to confirm",
    }
    assert made.commands == ["progcomments:1"]


def test_a_contract_that_moved_under_the_scenario_refuses_before_any_session(tmp_path: Path):
    scenario = build.scenario(MODEL, [exact("out", "Out", 0)])
    moved = build.contract(
        (("In_A", 32, "digital", "input"), ("Out", 35, "digital", "output"))
    )
    with pytest.raises(ScenarioError) as excinfo:
        plan_scenario(scenario, moved)
    assert excinfo.value.code == "SCN-CONTRACT-DRIFT"


def test_a_source_or_project_or_lock_digest_that_drifted_is_refused():
    scenario = build.scenario(MODEL, [exact("out", "Out", 0)], project_sha256="b" * 64)
    with pytest.raises(ScenarioError) as excinfo:
        plan_scenario(scenario, MODEL)
    assert excinfo.value.code == "SCN-BINDING-MISSING"
    with pytest.raises(ScenarioError) as excinfo:
        plan_scenario(scenario, MODEL, project_sha256="c" * 64)
    assert excinfo.value.code == "SCN-BINDING-DRIFT"

    other_source = build.contract(source_sha256="d" * 64)
    scenario = build.scenario(MODEL, [exact("out", "Out", 0)])
    with pytest.raises(ScenarioError) as excinfo:
        plan_scenario(scenario, build.contract(source_sha256="d" * 64))
    assert excinfo.value.code == "SCN-SOURCE-DRIFT"
    _ = other_source


def test_a_scenario_cannot_be_pointed_at_another_target():
    scenario = build.scenario(MODEL, [exact("out", "Out", 0)])
    for wrong_host, wrong_port in (("192.0.2.1", 22), ("192.0.2.175", 2222)):
        with pytest.raises(ScenarioError) as excinfo:
            plan_scenario(
                scenario, MODEL, target=session_actor.TargetKey(wrong_host, wrong_port)
            )
        assert excinfo.value.code == "SCN-TARGET-MISMATCH"


def test_planning_is_offline_and_names_every_command_it_would_send():
    steps = [stimulus("drive", "In_A", 1), eventual("mid", "Mid", 1)]
    plan = plan_scenario(build.scenario(MODEL, steps), MODEL)
    report = plan.report()
    assert report["offline"] is True
    assert "setsignal:1 0x20 1" in report["commands"]
    assert "dbgsignal:1 0x22 on" in report["commands"]
    assert "dbgsignal:1 reset" in report["commands"]
    assert all(
        command.startswith(("setsignal:", "dbgsignal:")) for command in report["commands"]
    )


def test_a_command_that_never_answers_aborts_and_still_restores(tmp_path: Path):
    devices = factory()
    scenario = build.scenario(
        MODEL, [stimulus("drive", "In_A", 1), exact("mid", "Mid", 1)]
    )

    def arm(command: str) -> None:
        if command == "setsignal:1 0x20 1":
            devices.latest.defer("dbgsignal:1 0x22 sync")

    devices._kwargs["on_command"] = arm
    result, made = execute(tmp_path, scenario, devices=devices, command_timeout=0.4)
    assert result["verdict"] == "aborted"
    assert result["reason_code"] == "SCN-COMMAND-TIMEOUT"
    assert result["restoration"]["reconnected"] is True
    assert result["restoration"]["state"] == "complete"
    assert made.latest.values[32] == 0


def test_a_cancel_mid_run_aborts_and_still_restores(tmp_path: Path):
    devices = factory()
    cancel = threading.Event()
    scenario = build.scenario(
        MODEL,
        [stimulus("drive", "In_A", 1), exact("out", "Out", 0), exact("mid", "Mid", 1)],
    )

    def arm(command: str) -> None:
        if command == "setsignal:1 0x20 1":
            cancel.set()

    devices._kwargs["on_command"] = arm
    result, made = execute(tmp_path, scenario, devices=devices, cancel=cancel)
    assert result["verdict"] == "aborted"
    assert result["reason_code"] in ("SCN-CANCELLED", "SCN-COMMAND-CANCELLED")
    assert result["restoration"]["state"] == "complete"
    assert made.devices[-1].values[32] == 0


def test_a_transport_that_drops_is_reconnected_to_restore(tmp_path: Path):
    devices = factory()
    scenario = build.scenario(
        MODEL, [stimulus("drive", "In_A", 1), exact("out", "Out", 0), exact("mid", "Mid", 1)]
    )

    def arm(command: str) -> None:
        if command == "dbgsignal:1 0x23 sync":
            devices.latest.drop()

    devices._kwargs["on_command"] = arm
    result, made = execute(tmp_path, scenario, devices=devices, command_timeout=0.5)
    assert result["verdict"] in ("failed", "aborted")
    assert result["restoration"]["reconnected"] is True
    assert result["restoration"]["state"] == "complete"
    assert made.calls == 2
    assert made.devices[-1].values[32] == 0


def test_a_restoration_that_does_not_take_fails_the_whole_run(tmp_path: Path):
    devices = factory()
    scenario = build.scenario(
        MODEL, [stimulus("drive", "In_A", 1), exact("out", "Out", 0)]
    )

    def arm(command: str) -> None:
        if command == "setsignal:1 0x20 1":
            devices.latest.max_accepted_writes = len(devices.latest.writes) + 1

    devices._kwargs["on_command"] = arm
    result, _ = execute(tmp_path, scenario, devices=devices)
    assert result["verdict"] == "failed"
    assert result["restoration"]["state"] == "incomplete"
    assert result["restoration"]["unrestored"][0]["signum"] == 32
    assert result["restoration"]["verification"]["differing"]


def test_authentication_refusal_during_restoration_keeps_the_unrestored_signal_record(tmp_path):
    from unittest.mock import Mock

    devices = factory()
    scenario = build.scenario(
        MODEL, [stimulus("drive", "In_A", 1), exact("out", "Out", 0)]
    )

    def arm(command):
        if command == "dbgsignal:1 0x23 sync":
            devices.latest.drop()

    devices._kwargs["on_command"] = arm
    connect = Mock(side_effect=[devices(), session_actor.SessionAuthenticationRefused("refused")])
    result, _ = execute(tmp_path, scenario, devices=connect, command_timeout=0.5)

    assert result["verdict"] in ("failed", "aborted")
    assert result["reason_code"] == "SCN-AUTH-REFUSED"
    assert result["restoration"]["state"] == "not_attempted"
    assert result["restoration"]["unrestored"][0]["signum"] == 32
    assert result["restoration"]["reconnected"] is False
    assert connect.call_count == 2
    assert devices.latest.values[32] == 1


def test_a_second_scenario_on_one_target_is_refused_before_it_reaches_the_device(
    tmp_path: Path,
):
    devices = factory()
    actor = session_actor.open_session(
        build.TARGET,
        devices,
        operation="scenario-one",
        lease_dir=tmp_path,
    )
    rival_calls = []
    try:
        with pytest.raises(session_actor.TwoOwnerRefusal) as excinfo:
            session_actor.open_session(
                build.TARGET,
                lambda: rival_calls.append(1),
                operation="scenario-two",
                lease_dir=tmp_path,
            )
        assert excinfo.value.scope == "process"
        assert rival_calls == []
    finally:
        actor.close(reason="test")


def test_a_run_unsubscribes_and_releases_the_target(tmp_path: Path):
    steps = [stimulus("drive", "In_A", 1), eventual("mid", "Mid", 1)]
    result, devices = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "passed"
    assert devices.commands[-2] == "dbgsignal:1 reset"
    assert devices.commands[-1] == "progcomments:1"
    assert devices.latest.subscribed == set()
    assert session_actor.active_owner(build.TARGET) is None
    assert not session_actor.lease_path(build.TARGET, tmp_path).is_file()


def test_a_snapshot_step_captures_the_declared_set_and_nothing_else(tmp_path: Path):
    steps = [
        {"kind": "snapshot", "name": "pre"},
        stimulus("drive", "In_A", 1),
        {"kind": "snapshot", "name": "post"},
        exact("out", "Out", 0),
    ]
    scenario = build.scenario(
        MODEL, steps, snapshot=[build.ref(MODEL, "In_A"), build.ref(MODEL, "Out")]
    )
    result, _ = execute(tmp_path, scenario)
    assert result["verdict"] == "passed"
    assert [item["step"] for item in result["snapshots"]] == ["pre", "post"]
    assert result["snapshots"][0]["values"] == [
        {"signum": 32, "value": 0},
        {"signum": 35, "value": 1},
    ]
    assert result["snapshots"][1]["values"] == [
        {"signum": 32, "value": 1},
        {"signum": 35, "value": 0},
    ]


def test_a_sleep_step_spends_only_what_it_declared(tmp_path: Path):
    steps = [
        {"kind": "sleep", "name": "settle", "duration_ms": 250},
        exact("out", "Out", 1),
    ]
    result, _ = execute(tmp_path, build.scenario(MODEL, steps))
    assert result["verdict"] == "passed"
    slept = result["steps"][0]
    assert 200 <= slept["ended_ms"] - slept["started_ms"] < 1500


def test_a_slot_reporting_the_other_build_kind_refuses_with_nothing_written(tmp_path: Path):
    from simplwin_project import timer_test_system_name
    from simplwin_scenario.tests._processor import DEFAULT_IDENTITY

    marker = timer_test_system_name("cd" * 32)
    steps = [stimulus("drive", "In_A", 1), exact("out", "Out", 0)]
    test_slot = factory(identity={**DEFAULT_IDENTITY, "System Name": marker})
    result, made = execute(
        tmp_path, build.scenario(MODEL, steps), devices=test_slot, expected_test_build=False
    )
    assert result["verdict"] == "refused"
    assert result["reason_code"] == "SCN-BUILD-KIND-MISMATCH"
    assert result["binding"]["program"]["test_build"] is True
    assert made.latest.writes == []
    production_slot = factory(identity={**DEFAULT_IDENTITY, "System Name": "Corpus"})
    result, made = execute(
        tmp_path, build.scenario(MODEL, steps), devices=production_slot, expected_test_build=True
    )
    assert result["reason_code"] == "SCN-BUILD-KIND-MISMATCH"
    assert made.latest.writes == []
    result, _ = execute(
        tmp_path, build.scenario(MODEL, steps), devices=factory(
            identity={**DEFAULT_IDENTITY, "System Name": marker}
        ), expected_test_build=True,
    )
    assert result["reason_code"] != "SCN-BUILD-KIND-MISMATCH"
    assert result["binding"]["program"]["timer_profile"]["system_name"] == marker


def test_the_identity_question_names_the_slot_in_the_form_the_console_reads():
    from types import SimpleNamespace

    from simplwin_scenario.engine import identity_command

    def asked(kind: str) -> str:
        return identity_command(SimpleNamespace(target=SimpleNamespace(slot=6), identity_command=kind))

    assert asked("proginfo") == "proginfo:6"
    assert asked("progcomments") == "progcomments:6"


def test_unexpected_handler_error_still_restores_and_unsubscribes(tmp_path, monkeypatch):
    from simplwin_scenario import engine

    devices = factory()
    def failure(*args):
        raise RuntimeError("fixture")

    monkeypatch.setitem(engine._HANDLERS, "assert_eventual", failure)
    scenario = build.scenario(MODEL, [stimulus("drive", "In_A", 1), eventual("check", "Out", 0)])
    with pytest.raises(RuntimeError, match="fixture"):
        execute(tmp_path, scenario, devices=devices)
    assert devices.latest.values[32] == 0
    assert any("reset" in line for line in devices.latest.commands)
