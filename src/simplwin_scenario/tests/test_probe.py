from __future__ import annotations


import pytest

from simplwin_session import actor as session_actor

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.deploy_binding import load_deploy_binding
from simplwin_scenario.engine import is_signal_event, run_scenario
from simplwin_scenario.probe import (
    EMPTY_SERIAL_CODE,
    MAX_PROBE_READS,
    build_probe,
    probe_report,
    resolve_report,
)
from simplwin_scenario.tests import _build as build
from simplwin_scenario.tests import _deploy
from simplwin_scenario.tests._processor import DEFAULT_IDENTITY, Gate, ProcessorFactory


HOST = "192.0.2.175"
IDENTITY = {"Program File": "chain-or-not.smw", "Programmer": "Oracle Fixture"}

DEPLOYED: dict = {}
BINDING = None


@pytest.fixture(scope="module", autouse=True)
def _deployment(tmp_path_factory):
    global BINDING
    DEPLOYED.update(_deploy.deployment(tmp_path_factory.mktemp("deployment")))
    BINDING = load_deploy_binding(
        DEPLOYED["record"],
        lock_path=DEPLOYED["lock"],
        target_policy_path=DEPLOYED["policy"],
        build_result_path=DEPLOYED["build_result"],
        source_sha256=_deploy.SOURCE_SHA256,
    )
    yield


def _probe(model, **kwargs):
    kwargs.setdefault("deploy_binding", BINDING)
    kwargs.setdefault("identity_fields", IDENTITY)
    return build_probe(model, **kwargs)


def _run(tmp_path, probe, model, *, devices=None, **factory_kwargs):
    factory_kwargs.setdefault("types", build.signal_types(model))
    devices = devices or ProcessorFactory(**factory_kwargs)
    actor = session_actor.open_session(
        build.TARGET,
        devices,
        operation="probe-test",
        lease_dir=tmp_path,
        event_predicate=is_signal_event,
    )
    try:
        result = run_scenario(actor, probe.scenario, model)
    finally:
        actor.close(reason="test")
    return probe_report(probe, result), devices, result


def test_a_probe_names_signals_and_the_contract_supplies_their_identities():
    model = build.contract()
    probe = _probe(model, read=["Out", "Level"], stimulus=[{"name": "In_A", "value": 1}])

    assert [signal.entry.signum for signal in probe.reads] == [35, 36]
    assert [signal.entry.signal_type for signal in probe.reads] == ["digital", "analog"]
    assert [signal.entry.signum for signal in probe.stimuli] == [32]
    assert probe.scenario.signals_sha256 == model.sha256
    assert probe.scenario.source_sha256 == model.source_sha256
    assert probe.sha256 == _probe(
        model, read=["Out", "Level"], stimulus=[{"name": "In_A", "value": 1}]
    ).sha256


def test_naming_the_same_signal_twice_reads_it_once():
    probe = _probe(build.contract(), read=["Out", "Out"])
    assert [signal.entry.name for signal in probe.reads] == ["Out"]


def test_a_probe_never_needs_a_signum_and_has_nowhere_to_carry_a_stale_one():
    import inspect

    from simplwin_scenario.service import probe_signals

    first = build.contract()
    recompiled = build.contract(
        signals=(
            ("In_A", 32, "digital", "input"),
            ("Out", 40, "digital", "output"),
        )
    )
    assert first.sha256 != recompiled.sha256

    probe = _probe(recompiled, read=["Out"])
    assert [signal.entry.signum for signal in probe.reads] == [40]

    for function in (
        recompiled.resolve_by_name,
        build_probe,
        probe_signals,
        resolve_report,
    ):
        parameters = set(inspect.signature(function).parameters)
        assert not any("signum" in name for name in parameters), (function, parameters)


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"read": ["Nope"]}, "SCN-SIGNAL-MISSING"),
        ({"read": ["Twin"]}, "SCN-SIGNAL-AMBIGUOUS"),
        ({"read": ["Reserved"]}, "SCN-SIGNAL-RESERVED"),
        ({"stimulus": [{"name": "Out", "value": 1}]}, "SCN-SIGNAL-OUTPUT-ONLY"),
        ({"stimulus": [{"name": "In_A", "value": 7}]}, "SCN-VALUE-TYPE"),
        ({"stimulus": [{"name": "Level", "value": 70000}]}, "SCN-VALUE-TYPE"),
        ({"stimulus": [{"name": "Label", "value": 5}]}, "SCN-VALUE-TYPE"),
        ({}, "SCN-PROBE-EMPTY"),
        ({"read": ["Out"], "settle_ms": 60_000}, "SCN-LIMIT-EXCEEDED"),
        ({"read": ["Out"], "identity_command": "ver"}, "SCN-PROBE-MALFORMED"),
        ({"read": ["Out"], "identity_command": "proginfo"}, "SCN-PROBE-MALFORMED"),
        ({"read": "Out"}, "SCN-PROBE-MALFORMED"),
        ({"read": {"Out", "Mid"}}, "SCN-PROBE-MALFORMED"),
        ({"read": ["Out"], "deploy_binding": None}, "SCN-PROBE-DEPLOY-UNBOUND"),
        ({"read": ["Out"], "host": "192.0.2.9"}, "SCN-DEPLOY-TARGET-MISMATCH"),
        ({"read": ["Out"], "slot": 3}, "SCN-DEPLOY-TARGET-MISMATCH"),
        ({"read": ["Out"], "port": 2222}, "SCN-DEPLOY-TARGET-MISMATCH"),
        (
            {"read": ["Out"], "identity_fields": {"Compiled On": "1/1/2000 12:00 AM"}},
            "SCN-DEPLOY-IDENTITY-CONFLICT",
        ),
        ({"stimulus": [{"name": "In_A"}]}, "SCN-PROBE-MALFORMED"),
        (
            {"stimulus": [{"name": "In_A", "value": 1}, {"name": "In_A", "value": 0}]},
            "SCN-PROBE-MALFORMED",
        ),
    ],
)
def test_every_refusal_a_probe_can_raise_is_raised_before_anything_opens(kwargs, code):
    model = build.contract(
        signals=(
            *build.DEFAULT_SIGNALS,
            ("Reserved", 7, "digital", "input"),
            ("Twin", 50, "digital", "input"),
        ),
        ambiguous=("Twin",),
    )
    with pytest.raises(ScenarioError) as raised:
        _probe(model, **kwargs)
    assert raised.value.code == code


def test_two_names_for_one_runtime_signal_are_refused_rather_than_read_twice():
    model = build.contract(
        signals=(
            ("Power_On", 32, "digital", "input"),
            ("Power_On_Alias", 32, "digital", "input"),
        )
    )
    with pytest.raises(ScenarioError) as raised:
        _probe(model, read=["Power_On", "Power_On_Alias"])
    assert raised.value.code == "SCN-PROBE-MALFORMED"


def test_a_probe_may_not_name_more_signals_than_its_own_cap():
    model = build.contract(
        signals=tuple(
            (f"S{index}", 32 + index, "digital", "input")
            for index in range(MAX_PROBE_READS + 1)
        )
    )
    with pytest.raises(ScenarioError) as raised:
        _probe(model, read=[f"S{index}" for index in range(MAX_PROBE_READS + 1)])
    assert raised.value.code == "SCN-LIMIT-EXCEEDED"


def test_a_read_only_probe_reports_each_named_signal_as_its_declared_type(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Out", "Level", "Label"])
    report, devices, result = _run(
        tmp_path, probe, model, values={35: 1, 36: 4242, 37: "hi"}
    )

    assert report["verdict"] == "passed"
    assert report["schema_version"] == "simplwin.signal-probe-report/v1"
    assert [
        (row["name"], row["type"], row["available"], row["value"])
        for row in report["signals"]
    ] == [
        ("Out", "digital", True, 1),
        ("Level", "analog", True, 4242),
        ("Label", "serial", True, "hi"),
    ]
    assert report["stimulus"] == []
    assert result["counts"]["commands_written"] == 0
    assert report["restoration"]["state"] == "not_required"
    assert devices.latest.writes == []
    assert not any(
        command.endswith(" on") for command in devices.commands
    ), devices.commands


def test_a_quiet_signal_answers_with_its_value_rather_than_with_silence(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Level"])
    report, devices, _ = _run(tmp_path, probe, model, values={36: 4242})

    assert report["signals"][0] == {
        "name": "Level",
        "signum": 36,
        "type": "analog",
        "direction": "input",
        "settable": True,
        "stimulated": False,
        "available": True,
        "value": 4242,
        "read_at": "read",
    }
    assert devices.latest.writes == []


def test_a_signal_the_runtime_will_not_answer_for_is_refused_not_guessed(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Out", "Level"], stimulus=[{"name": "In_A", "value": 1}])
    types = {
        signum: kind
        for signum, kind in build.signal_types(model).items()
        if signum != 36
    }
    report, devices, result = _run(tmp_path, probe, model, types=types, values={35: 1})

    assert report["verdict"] == "refused"
    assert report["reason_code"] == "SCN-READBACK-MISADDRESSED"
    assert devices.latest.writes == []
    assert result["counts"]["commands_written"] == 0
    rows = {row["name"]: row for row in report["signals"]}
    assert rows["Out"]["available"] is True
    assert rows["Out"]["read_at"] == "prestate" and rows["Out"]["value"] == 1
    assert rows["Level"]["available"] is False
    assert rows["Level"]["value"] is None
    assert rows["Level"]["reason_code"] == "SCN-SIGNAL-NOT-READ"
    assert "36" in rows["Level"]["reason"] or "Level" in rows["Level"]["reason"]
    assert report["reason_code"] == "SCN-READBACK-MISADDRESSED"


def test_a_read_that_stops_being_answered_keeps_what_it_had_already_read(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Out", "Level", "Label"])
    devices = ProcessorFactory(
        types=build.signal_types(model), values={35: 1, 36: 4242, 37: "hi"}
    )
    seen: list[str] = []

    def _flip(command: str) -> None:
        seen.append(command)
        if seen.count("dbgsignal:1 0x24 sync") == 2:
            devices.latest.misread_signum = 34

    devices._kwargs["on_command"] = _flip
    report, devices, result = _run(tmp_path, probe, model, devices=devices)

    assert report["verdict"] == "failed"
    assert report["reason_code"] == "SCN-READBACK-MISADDRESSED"
    rows = {row["name"]: row for row in report["signals"]}
    assert rows["Out"]["available"] is True and rows["Out"]["value"] == 1
    assert rows["Level"]["read_at"] == "prestate" and rows["Level"]["value"] == 4242
    assert rows["Label"]["read_at"] == "prestate" and rows["Label"]["value"] == "hi"
    read_step = next(step for step in result["steps"] if step["kind"] == "snapshot")
    assert read_step["values"] == [{"signum": 35, "value": 1}]
    assert read_step["unread_signum"] == 36


def test_a_probe_refuses_a_slot_running_another_program_before_it_reads(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Out"], stimulus=[{"name": "In_A", "value": 1}])
    report, devices, result = _run(
        tmp_path,
        probe,
        model,
        identity={**DEFAULT_IDENTITY, "Program File": "something-else.smw"},
    )

    assert report["verdict"] == "refused"
    assert report["reason_code"] == "SCN-PROGRAM-IDENTITY-MISMATCH"
    assert report["binding"]["program"]["matched"] is False
    assert devices.latest.writes == []
    assert result["counts"]["commands_written"] == 0
    assert [row["available"] for row in report["signals"]] == [False]
    assert report["signals"][0]["reason_code"] == "SCN-SIGNAL-NOT-READ"
    assert report["stimulus"][0]["applied"] is False


def test_typed_stimulus_is_confirmed_by_re_read_and_then_restored(tmp_path):
    model = build.contract()
    probe = _probe(
        model,
        read=["Out", "Mid", "Echo"],
        stimulus=[
            {"name": "In_A", "value": 1},
            {"name": "Level", "value": 4242},
            {"name": "Label", "value": "hi"},
        ],
    )
    report, devices, result = _run(
        tmp_path,
        probe,
        model,
        gates=(Gate("or", (32, 33), 34), Gate("not", (34,), 35)),
        values={35: 1, 37: "IDLE"},
    )

    assert report["verdict"] == "passed", report["reason"]
    assert [
        (row["name"], row["requested"], row["confirmed"], row["reread"])
        for row in report["stimulus"]
    ] == [
        ("In_A", 1, True, 1),
        ("Level", 4242, True, 4242),
        ("Label", "hi", True, "hi"),
    ]
    rows = {row["name"]: row for row in report["signals"]}
    assert rows["Mid"]["value_before"] == 0 and rows["Mid"]["value"] == 1
    assert rows["Mid"]["changed"] is True
    assert rows["Out"]["value_before"] == 1 and rows["Out"]["value"] == 0
    assert rows["Out"]["changed"] is True
    assert rows["Echo"]["available"] is False
    assert rows["Echo"]["value"] is None
    assert rows["Echo"]["empty_sync_read"] is True
    assert rows["Echo"]["reason_code"] == EMPTY_SERIAL_CODE
    assert "changed" not in rows["Echo"]
    assert rows["Echo"]["change_observed"] is False
    assert rows["Out"]["stimulated"] is False
    assert report["stimulus"][0]["also_read"] is False
    assert devices.latest.values[37] == "IDLE"

    assert report["restoration"]["state"] == "complete"
    assert [item["signum"] for item in report["restoration"]["restored"]] == [37, 36, 32]
    assert report["restoration"]["verification"]["equal"] == (
        report["restoration"]["verification"]["checked"]
    )
    assert devices.latest.values[32] == 0
    assert report["post_identity"]["matched"] is True
    assert result["counts"]["commands_written"] == 6


def test_a_serial_whose_prestate_is_not_established_is_never_driven(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Out"], stimulus=[{"name": "Label", "value": "hi"}])
    report, devices, result = _run(tmp_path, probe, model)

    assert report["verdict"] == "refused"
    assert report["reason_code"] == "SCN-PRESTATE-UNESTABLISHED"
    assert result["counts"]["commands_written"] == 0
    assert devices.latest.writes == []
    assert report["stimulus"][0]["applied"] is False
    assert result["restoration"]["state"] == "not_required"


def test_a_vendor_table_probe_can_read_but_never_drive():
    vendor = build.contract(
        signals=(("Fb_Power", 64, "digital", "output"),),
    )
    object.__setattr__(vendor, "derivation", "vendor-sig")
    probe = _probe(vendor, read=["Fb_Power"])
    assert probe.request["binding"]["derivation"] == "vendor-sig"
    with pytest.raises(ScenarioError) as raised:
        _probe(vendor, stimulus=[{"name": "Fb_Power", "value": 1}])
    assert raised.value.code == "SCN-SIGNAL-OUTPUT-ONLY"


def test_a_probe_is_not_built_at_all_without_a_committed_deployment():
    with pytest.raises(ScenarioError) as raised:
        build_probe(build.contract(), read=["Out"], host=HOST, port=22, slot=1)
    assert raised.value.code == "SCN-PROBE-DEPLOY-UNBOUND"


def test_the_probe_binds_the_records_compile_identity_without_being_told_to():
    probe = build_probe(build.contract(), deploy_binding=BINDING, read=["Out"])
    assert probe.scenario.identity_fields == (
        ("Compiled On", _deploy.RUNNING_COMPILED_ON),
    )
    assert probe.scenario.identity_command == "progcomments"
    assert probe.scenario.target.as_dict() == {
        "host": _deploy.HOST,
        "port": _deploy.PORT,
        "slot": _deploy.SLOT,
    }
    narrowed = _probe(build.contract(), read=["Out"])
    assert dict(narrowed.scenario.identity_fields) == {
        "Compiled On": _deploy.RUNNING_COMPILED_ON,
        **IDENTITY,
    }


def test_a_probes_own_digest_covers_which_deployment_admitted_it(tmp_path):
    other = _deploy.binding(tmp_path / "second")
    model = build.contract()
    first = build_probe(model, deploy_binding=BINDING, read=["Out"])
    second = build_probe(model, deploy_binding=other, read=["Out"])
    assert first.sha256 != second.sha256
    assert first.request["binding"]["deploy"]["record"]["transaction_id"] != (
        second.request["binding"]["deploy"]["record"]["transaction_id"]
    )


def test_a_slot_running_another_compile_than_the_record_is_refused_before_it_reads(
    tmp_path,
):
    model = build.contract()
    probe = build_probe(
        model, deploy_binding=BINDING, read=["Out"], stimulus=[{"name": "In_A", "value": 1}]
    )
    report, devices, result = _run(
        tmp_path,
        probe,
        model,
        identity={**DEFAULT_IDENTITY, "Compiled On": "1/1/2000 12:00 AM"},
    )

    assert report["verdict"] == "refused"
    assert report["reason_code"] == "SCN-PROGRAM-IDENTITY-MISMATCH"
    assert report["binding"]["program"]["matched"] is False
    assert devices.latest.writes == []
    assert result["counts"]["commands_written"] == 0
    assert result["counts"]["commands_read"] == 1
    assert report["binding"]["deploy"]["running_program"]["compiled_on"] == (
        _deploy.RUNNING_COMPILED_ON
    )


def test_a_transient_serial_read_is_unavailable_rather_than_an_empty_value(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Label"])
    report, _, _ = _run(tmp_path, probe, model, transient_serial=(37,))

    row = report["signals"][0]
    assert row["name"] == "Label"
    assert row["available"] is False
    assert row["value"] is None
    assert row["empty_sync_read"] is True
    assert row["reason_code"] == EMPTY_SERIAL_CODE
    assert report["verdict"] == "passed"


def test_a_signal_the_probe_drove_is_marked_as_such_in_its_read_row(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["In_A"], stimulus=[{"name": "In_A", "value": 1}])
    report, _, _ = _run(tmp_path, probe, model)

    row = report["signals"][0]
    assert row["stimulated"] is True
    assert row["changed"] is True and row["value_before"] == 0
    assert report["stimulus"][0]["also_read"] is True


def test_a_change_is_never_claimed_from_one_snapshot(tmp_path):
    model = build.contract()
    probe = _probe(model, read=["Out", "Mid"], stimulus=[{"name": "In_A", "value": 1}])
    devices = ProcessorFactory(
        types=build.signal_types(model),
        gates=(Gate("or", (32, 33), 34), Gate("not", (34,), 35)),
        values={35: 1},
    )
    seen: list[str] = []

    def _stop_answering(command: str) -> None:
        seen.append(command)
        if command.startswith("setsignal:"):
            devices.latest.misread_signum = 33

    devices._kwargs["on_command"] = _stop_answering
    report, _, _ = _run(tmp_path, probe, model, devices=devices)

    for row in report["signals"]:
        assert "changed" not in row
        assert row["change_observed"] is False
        assert row["change_reason_code"] == "SCN-SIGNAL-NOT-READ"
        assert "read_after" in row["change_reason"]


def test_resolving_names_offline_reports_current_identities_and_named_refusals():
    model = build.contract()
    report = resolve_report(model, ["Out", "Level", "Nope"])

    assert report["offline"] is True
    assert report["signals_sha256"] == model.sha256
    assert report["resolved_count"] == 2
    assert report["signals"][0] == {
        "name": "Out",
        "resolved": True,
        "signum": 35,
        "type": "digital",
        "direction": "output",
        "settable": False,
    }
    assert report["signals"][2] == {
        "name": "Nope",
        "resolved": False,
        "error_code": "SCN-SIGNAL-MISSING",
        "reason": report["signals"][2]["reason"],
    }


def test_resolving_for_stimulus_reports_a_driven_signal_as_unsettable():
    report = resolve_report(build.contract(), ["Out"], for_stimulus=True)
    assert report["signals"][0]["error_code"] == "SCN-SIGNAL-OUTPUT-ONLY"


def test_a_native_deployment_is_untouched_by_the_numbering_gate():
    assert BINDING.provider == "cleanroom-native"
    probe = _probe(build.contract(), read=["Out"], stimulus=[{"name": "In_A", "value": 1}])
    assert [signal.entry.signum for signal in probe.stimuli] == [32]
