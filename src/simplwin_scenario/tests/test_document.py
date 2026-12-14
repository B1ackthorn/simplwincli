from __future__ import annotations

import json

import pytest

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.document import (
    CAP_STEPS,
    SCENARIO_SCHEMA,
    load_scenario,
    parse_scenario,
)
from simplwin_scenario.tests import _build as build

MODEL = build.contract()
STIMULUS = {"kind": "stimulus", "name": "drive", "signal": build.ref(MODEL, "In_A"), "value": 1}
ASSERT = {
    "kind": "assert_exact",
    "name": "check",
    "signal": build.ref(MODEL, "Out"),
    "value": 0,
}


def _parse(**kwargs):
    return parse_scenario(build.document(MODEL, [STIMULUS, ASSERT], **kwargs))


def _mutate(mutator, steps=None):
    payload = json.loads(build.document(MODEL, steps or [STIMULUS, ASSERT]))
    mutator(payload)
    return json.dumps(payload).encode("utf-8")


def _refusal(raw: bytes) -> str:
    with pytest.raises(ScenarioError) as excinfo:
        parse_scenario(raw)
    return excinfo.value.code


def test_a_well_formed_scenario_parses_and_binds_its_own_bytes():
    raw = build.document(MODEL, [STIMULUS, ASSERT])
    scenario = parse_scenario(raw)
    import hashlib

    assert scenario.sha256 == hashlib.sha256(raw).hexdigest()
    assert scenario.byte_length == len(raw)
    assert scenario.name == "test/scenario@1"
    assert scenario.target.slot == 1


def test_no_step_kind_carries_a_console_command():
    raw = _mutate(
        lambda doc: doc["steps"].insert(0, {"kind": "send", "name": "raw", "command": "reboot"})
    )
    assert _refusal(raw) == "SCN-STEP-UNKNOWN"


def test_an_unknown_key_is_refused_rather_than_ignored():
    assert _refusal(_mutate(lambda doc: doc.update(extra="surprise"))) == (
        "SCN-DOCUMENT-MALFORMED"
    )
    assert _refusal(
        _mutate(lambda doc: doc["steps"][0].update(shell="rm -rf /"))
    ) == "SCN-DOCUMENT-MALFORMED"


def test_a_duplicate_json_key_is_refused_rather_than_last_wins():
    raw = build.document(MODEL, [STIMULUS, ASSERT]).decode()
    doubled = raw.replace('"revision": 1', '"revision": 1,\n  "revision": 2', 1)
    assert _refusal(doubled.encode()) == "SCN-DOCUMENT-MALFORMED"


def test_a_scenario_of_another_schema_version_is_refused():
    assert _refusal(
        _mutate(lambda doc: doc.update(schema_version="simplwin.typed-scenario/v99"))
    ) == "SCN-SCHEMA-UNSUPPORTED"
    assert SCENARIO_SCHEMA.endswith("/v1")


def test_a_scenario_that_asserts_nothing_is_refused():
    assert _refusal(build.document(MODEL, [STIMULUS])) == "SCN-DOCUMENT-MALFORMED"


def test_every_limit_is_declared_and_capped():
    with pytest.raises(ScenarioError) as excinfo:
        _parse(limits={**build.DEFAULT_LIMITS, "max_steps": CAP_STEPS + 1})
    assert excinfo.value.code == "SCN-LIMIT-EXCEEDED"
    assert _refusal(
        _mutate(lambda doc: doc["limits"].pop("max_observations"))
    ) == "SCN-DOCUMENT-MALFORMED"


def test_a_step_may_not_ask_for_more_time_than_its_own_limit_allows():
    long_wait = {
        "kind": "assert_eventual",
        "name": "wait",
        "signal": build.ref(MODEL, "Out"),
        "value": 0,
        "deadline_ms": build.DEFAULT_LIMITS["max_step_timeout_ms"] + 1,
    }
    assert _refusal(build.document(MODEL, [long_wait])) == "SCN-LIMIT-EXCEEDED"


def test_the_declared_steps_must_fit_the_declared_aggregate_budget():
    waits = [
        {
            "kind": "assert_eventual",
            "name": f"wait-{index}",
            "signal": build.ref(MODEL, "Out"),
            "value": 0,
            "deadline_ms": 5_000,
        }
        for index in range(4)
    ]
    raw = build.document(
        MODEL, waits, limits={**build.DEFAULT_LIMITS, "aggregate_timeout_ms": 10_000}
    )
    assert _refusal(raw) == "SCN-LIMIT-EXCEEDED"


def test_step_names_are_unique_and_sanitized():
    duplicated = [STIMULUS, {**ASSERT, "name": "drive"}]
    assert _refusal(build.document(MODEL, duplicated)) == "SCN-DOCUMENT-MALFORMED"
    assert _refusal(
        _mutate(lambda doc: doc["steps"][0].update(name="Not A Name"))
    ) == "SCN-DOCUMENT-MALFORMED"


def test_a_scenario_must_bind_a_program_identity():
    assert _refusal(_mutate(lambda doc: doc["binding"]["program"].update(fields=[]))) == (
        "SCN-DOCUMENT-MALFORMED"
    )


def test_the_identity_report_is_named_never_a_command():
    assert _refusal(
        _mutate(lambda doc: doc["binding"]["program"].update(identity_command="reboot"))
    ) == "SCN-DOCUMENT-MALFORMED"


def test_bindings_must_be_digests_and_the_target_must_be_bounded():
    assert _refusal(
        _mutate(lambda doc: doc["binding"].update(source_sha256="nope"))
    ) == "SCN-DOCUMENT-MALFORMED"
    assert _refusal(
        _mutate(lambda doc: doc["binding"]["target"].update(slot=99))
    ) == "SCN-LIMIT-EXCEEDED"


def test_a_sequence_needs_at_least_two_ordered_observations():
    one = {
        "kind": "assert_sequence",
        "name": "seq",
        "deadline_ms": 1000,
        "observations": [{"signal": build.ref(MODEL, "Out"), "value": 0}],
    }
    assert _refusal(build.document(MODEL, [one])) == "SCN-DOCUMENT-MALFORMED"


def test_the_subscription_is_derived_from_the_assertions_that_need_it():
    plain = parse_scenario(build.document(MODEL, [STIMULUS, ASSERT]))
    assert not plain.subscribes
    eventual = parse_scenario(
        build.document(
            MODEL,
            [
                STIMULUS,
                {
                    "kind": "assert_eventual",
                    "name": "wait",
                    "signal": build.ref(MODEL, "Mid"),
                    "value": 1,
                    "deadline_ms": 1000,
                },
            ],
        )
    )
    assert eventual.subscribes


def test_a_scenario_file_must_be_a_regular_non_symlink_file(tmp_path):
    real = tmp_path / "scenario.json"
    real.write_bytes(build.document(MODEL, [STIMULUS, ASSERT]))
    assert load_scenario(real).scenario_id == "test/scenario"
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ScenarioError) as excinfo:
        load_scenario(link)
    assert excinfo.value.code == "SCN-DOCUMENT-MALFORMED"
