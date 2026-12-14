from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import socket

from jsonschema import Draft202012Validator
import paramiko
import pytest

from simpl_uploader._ssh import UploadError
from simpl_uploader._truth_table import (
    DigitalTruthTableScenario,
    MAX_SCENARIO_STEPS,
    run_digital_truth_table_scenario,
)


ROOT = Path(__file__).resolve().parents[3]
SCENARIO_SCHEMA = json.loads(
    (
        ROOT / "src/simpl_uploader/schemas/digital-truth-table-scenario-v1.schema.json"
    ).read_text(encoding="utf-8")
)
RESULT_SCHEMA = json.loads(
    (
        ROOT
        / "src/simpl_uploader/schemas/digital-truth-table-scenario-result-v1.schema.json"
    ).read_text(encoding="utf-8")
)


def _document(*, timeout_sec: float = 0.1) -> dict:
    return {
        "schema_version": "simplwin.digital-truth-table-scenario/v1",
        "scenario_id": "logic/and-gate-smoke",
        "steps": [
            {
                "name": "input-high",
                "input_signum": 0x1001,
                "input_value": 1,
                "restore_input_value": 0,
                "output_signum": 0x2002,
                "expected_output_value": 1,
                "timeout_sec": timeout_sec,
            }
        ],
        "aggregate_timeout_sec": max(timeout_sec, 0.1),
    }


def _load(tmp_path: Path, value: dict | None = None) -> DigitalTruthTableScenario:
    path = tmp_path / "truth-table.json"
    path.write_text(json.dumps(value or _document()), encoding="utf-8")
    return DigitalTruthTableScenario.load(path)


class FakeChannel:
    def __init__(
        self,
        chunks: list[bytes | BaseException],
        *,
        ready: list[bytes] | None = None,
        send_error_at: int | None = None,
    ) -> None:
        self.chunks = deque(chunks)
        self.ready = deque(ready or [])
        self.sent: list[bytes] = []
        self.closed = False
        self.timeouts: list[float] = []
        self.send_error_at = send_error_at

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)

    def recv_ready(self) -> bool:
        return bool(self.ready)

    def recv(self, _size: int) -> bytes:
        if self.ready:
            return self.ready.popleft()
        if not self.chunks:
            raise socket.timeout()
        value = self.chunks.popleft()
        if isinstance(value, BaseException):
            raise value
        return value

    def sendall(self, value: bytes) -> None:
        if self.send_error_at is not None and len(self.sent) == self.send_error_at:
            raise paramiko.SSHException("fixture send failure")
        self.sent.append(value)

    def close(self) -> None:
        self.closed = True


class FakeClient:
    def __init__(self, channel: FakeChannel) -> None:
        self.channel = channel

    def invoke_shell(self, **_kwargs):
        return self.channel


def test_scenario_schema_loader_and_digest(tmp_path: Path) -> None:
    value = _document()
    Draft202012Validator.check_schema(SCENARIO_SCHEMA)
    Draft202012Validator(SCENARIO_SCHEMA).validate(value)
    scenario = _load(tmp_path, value)

    assert scenario.scenario_id == "logic/and-gate-smoke"
    assert scenario.steps[0].input_value == 1
    assert len(scenario.sha256) == 64
    assert scenario.bytes > 0


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("input_signum", 0, "input_signum"),
        ("input_signum", True, "input_signum"),
        ("output_signum", 0x1_0000_0000, "output_signum"),
        ("input_value", 2, "input_value"),
        ("expected_output_value", "1", "expected_output_value"),
        ("timeout_sec", float("inf"), "timeout_sec"),
        ("name", "bad;command", "name"),
    ],
)
def test_scenario_loader_rejects_unbounded_or_injectable_steps(
    tmp_path: Path, field: str, value, message: str
) -> None:
    document = _document()
    document["steps"][0][field] = value
    with pytest.raises(ValueError, match=message):
        _load(tmp_path, document)


def test_scenario_loader_rejects_duplicate_keys_steps_and_aggregate_bounds(
    tmp_path: Path,
) -> None:
    path = tmp_path / "duplicate.json"
    path.write_text(
        '{"schema_version":"simplwin.digital-truth-table-scenario/v1",'
        '"schema_version":"other","scenario_id":"x","steps":[],'
        '"aggregate_timeout_sec":1}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        DigitalTruthTableScenario.load(path)

    too_many = _document()
    too_many["steps"] = [
        {**too_many["steps"][0], "name": f"step-{index}"}
        for index in range(MAX_SCENARIO_STEPS + 1)
    ]
    with pytest.raises(ValueError, match="ordered steps"):
        _load(tmp_path, too_many)

    bad_aggregate = _document()
    bad_aggregate["aggregate_timeout_sec"] = 301
    with pytest.raises(ValueError, match="aggregate_timeout_sec"):
        _load(tmp_path, bad_aggregate)


def test_scenario_runner_accepts_fragmented_noisy_events_in_either_order(
    tmp_path: Path,
) -> None:
    scenario = _load(tmp_path)
    channel = FakeChannel(
        [
            b"console noise\r\n\x01",
            b"123:00002002:1=1\x03\r\n\x01",
            b"000010",
            b"01:1=1\x03\r\n",
            b"\x0100001001:1=0\x03\r\n",
        ],
        ready=[b"\x0100002002:1=1\x03\r\n"],
    )

    result = run_digital_truth_table_scenario(FakeClient(channel), scenario, slot=1)

    Draft202012Validator.check_schema(RESULT_SCHEMA)
    Draft202012Validator(RESULT_SCHEMA).validate(result)
    assert result["passed"] is True
    assert result["steps"][0]["observed_input_value"] == 1
    assert result["steps"][0]["observed_output_value"] == 1
    assert channel.sent == [
        b"dbgsignal:1 all on\r\n",
        b"setsignal:1 0x1001 1\r\n",
        b"setsignal:1 0x1001 0\r\n",
        b"dbgsignal:1 reset\r\n",
    ]
    assert channel.closed is True
    assert result["cleanup"][0]["matched"] is True


def test_inconsistent_restore_values_are_rejected(tmp_path: Path) -> None:
    document = _document()
    document["steps"].append(
        {
            **document["steps"][0],
            "name": "input-low",
            "input_value": 0,
            "restore_input_value": 1,
        }
    )

    with pytest.raises(ValueError, match="consistent per signum"):
        _load(tmp_path, document)


def test_cleanup_readback_is_required_for_a_passing_result(tmp_path: Path) -> None:
    scenario = _load(tmp_path, _document(timeout_sec=0.02))
    channel = FakeChannel([b"\x0100001001:1=1\x03\r\n\x0100002002:1=1\x03\r\n"])

    result = run_digital_truth_table_scenario(FakeClient(channel), scenario, slot=1)

    assert result["passed"] is False
    assert result["cleanup"][0]["matched"] is False
    assert "cleanup did not confirm" in result["fail_reason"]


def test_stale_output_alone_cannot_satisfy_step(tmp_path: Path) -> None:
    scenario = _load(tmp_path, _document(timeout_sec=0.01))
    channel = FakeChannel(
        [b"\x0100001001:1=1\x03\r\n"],
        ready=[b"\x0100002002:1=1\x03\r\n"],
    )

    result = run_digital_truth_table_scenario(FakeClient(channel), scenario, slot=1)

    Draft202012Validator(RESULT_SCHEMA).validate(result)
    assert result["passed"] is False
    assert result["steps"][0]["observed_input_value"] == 1
    assert result["steps"][0]["observed_output_value"] is None
    assert "output signal" in result["fail_reason"]


def test_output_mismatch_and_missing_input_fail_closed(tmp_path: Path) -> None:
    scenario = _load(tmp_path, _document(timeout_sec=0.01))
    mismatch = FakeChannel([b"\x0100001001:1=1\x03\r\n\x0100002002:1=0\x03\r\n"])
    mismatch_result = run_digital_truth_table_scenario(
        FakeClient(mismatch), scenario, slot=1
    )
    assert mismatch_result["passed"] is False
    assert "observed 0" in mismatch_result["fail_reason"]

    no_input = FakeChannel([b"\x0100002002:1=1\x03\r\n"])
    no_input_result = run_digital_truth_table_scenario(
        FakeClient(no_input), scenario, slot=1
    )
    assert no_input_result["passed"] is False
    assert "did not confirm input" in no_input_result["fail_reason"]


def test_channel_failure_is_bounded_and_reset_is_attempted(tmp_path: Path) -> None:
    scenario = _load(tmp_path)
    channel = FakeChannel([paramiko.SSHException("secret fixture detail")])

    result = run_digital_truth_table_scenario(FakeClient(channel), scenario, slot=1)
    assert result["passed"] is False
    assert result["cleanup"][0]["matched"] is False
    assert "secret fixture detail" not in json.dumps(result)

    assert channel.sent[-1] == b"dbgsignal:1 reset\r\n"
    assert channel.closed is True


def test_subscription_send_failure_closes_without_untrusted_error(
    tmp_path: Path,
) -> None:
    scenario = _load(tmp_path)
    channel = FakeChannel([], send_error_at=0)

    with pytest.raises(UploadError, match="cannot subscribe scenario stream") as caught:
        run_digital_truth_table_scenario(FakeClient(channel), scenario, slot=1)

    assert "fixture" not in str(caught.value)
    assert channel.closed is True


def _two_inputs(tmp_path):
    document = _document(timeout_sec=0.01)
    document["steps"].append({**document["steps"][0], "name": "second", "input_signum": 0x1002})
    return _load(tmp_path, document)


def test_an_early_failure_never_drives_a_later_input(tmp_path):
    channel = FakeChannel([b"\x0100001001:1=1\x03\r\n\x0100002002:1=0\x03\r\n",
                           b"\x0100001001:1=0\x03\r\n"])
    report = run_digital_truth_table_scenario(FakeClient(channel), _two_inputs(tmp_path), slot=1)
    assert not report["passed"]
    assert [item["input_signum"] for item in report["cleanup"]] == [0x1001]
    assert all(b"0x1002" not in line for line in channel.sent)


def test_input_restore_survives_read_failure_and_has_its_own_deadline(tmp_path, monkeypatch):
    from simpl_uploader import _truth_table

    clock = [0.0]
    def await_read(channel, **options):
        if options["input_value"]:
            clock[0] += 10
            raise UploadError("runtime_scenario", "read failed")
        assert options["deadline"] > clock[0]
        return 0, 0, b"readback"

    monkeypatch.setattr(_truth_table, "_await_step", await_read)
    monkeypatch.setattr(_truth_table.time, "monotonic", lambda: clock[0])
    channel = FakeChannel([])
    report = run_digital_truth_table_scenario(FakeClient(channel), _two_inputs(tmp_path), slot=1)
    assert not report["passed"] and report["cleanup"][0]["matched"]
    assert channel.sent[-2:] == [b"setsignal:1 0x1001 0\r\n", b"dbgsignal:1 reset\r\n"]


def test_failed_cleanup_does_not_skip_the_next_restore(tmp_path):
    channel = FakeChannel([b"\x0100001001:1=1\x03\r\n\x0100002002:1=1\x03\r\n",
                           b"\x0100001002:1=1\x03\r\n\x0100002002:1=1\x03\r\n",
                           paramiko.SSHException("fixture"), b"\x0100001002:1=0\x03\r\n"])
    report = run_digital_truth_table_scenario(FakeClient(channel), _two_inputs(tmp_path), slot=1)
    assert not report["passed"]
    assert [item["matched"] for item in report["cleanup"]] == [False, True]
    assert "fixture" not in json.dumps(report)
