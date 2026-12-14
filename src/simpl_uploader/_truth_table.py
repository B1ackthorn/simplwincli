"""The DIGITAL-ONLY truth table runs before deployment commits so a failed check can trigger rollback."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import math
from pathlib import Path
import re
import socket
import time
from typing import Any

from ._transport import paramiko

from ._paths import validate_slot
from ._ssh import UploadError


SCENARIO_SCHEMA = "simplwin.digital-truth-table-scenario/v1"
SCENARIO_RESULT_SCHEMA = "simplwin.digital-truth-table-scenario-result/v1"

MAX_SCENARIO_BYTES = 64 * 1024
MAX_SCENARIO_STEPS = 32
MIN_SIGNUM = 1
MAX_SIGNUM = 0xFFFFFFFF
_STEP_TIMEOUT_MAX = 30.0
_AGGREGATE_TIMEOUT_MAX = 300.0

_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,191}$")
_STEP_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

MAX_STEP_EVIDENCE_BYTES = 64 * 1024
_READ_CHUNK = 4096
_POLL_TIMEOUT_SEC = 1.0


@dataclass(frozen=True)
class ScenarioStep:
    name: str
    input_signum: int
    input_value: int
    restore_input_value: int
    output_signum: int
    expected_output_value: int
    timeout_sec: float


@dataclass(frozen=True)
class DigitalTruthTableScenario:
    scenario_id: str
    steps: tuple[ScenarioStep, ...]
    aggregate_timeout_sec: float
    sha256: str
    bytes: int

    @classmethod
    def load(cls, path: str | Path) -> "DigitalTruthTableScenario":
        import json

        candidate = Path(path).expanduser().absolute()
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError("runtime scenario must be a regular non-symlink file")
        raw = candidate.read_bytes()
        if not raw or len(raw) > MAX_SCENARIO_BYTES:
            raise ValueError(
                f"runtime scenario must be from 1 to {MAX_SCENARIO_BYTES} bytes"
            )
        try:
            value = json.loads(raw, object_pairs_hook=_unique_object)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("runtime scenario is not valid UTF-8 JSON") from exc
        if not isinstance(value, dict) or set(value) != {
            "schema_version",
            "scenario_id",
            "steps",
            "aggregate_timeout_sec",
        }:
            raise ValueError("runtime scenario contract is malformed")
        if value.get("schema_version") != SCENARIO_SCHEMA:
            raise ValueError("runtime scenario schema_version is unsupported")
        scenario_id = value.get("scenario_id")
        if not isinstance(scenario_id, str) or not _IDENTIFIER.fullmatch(scenario_id):
            raise ValueError(
                "runtime scenario scenario_id is not a normalized identifier"
            )
        steps_value = value.get("steps")
        if (
            not isinstance(steps_value, list)
            or not 1 <= len(steps_value) <= MAX_SCENARIO_STEPS
        ):
            raise ValueError(
                f"runtime scenario must declare 1 through {MAX_SCENARIO_STEPS} ordered steps"
            )
        steps: list[ScenarioStep] = []
        seen_names: set[str] = set()
        restore_values: dict[int, int] = {}
        for item in steps_value:
            if not isinstance(item, dict) or set(item) != {
                "name",
                "input_signum",
                "input_value",
                "restore_input_value",
                "output_signum",
                "expected_output_value",
                "timeout_sec",
            }:
                raise ValueError("runtime scenario step contract is malformed")
            name = item.get("name")
            if not isinstance(name, str) or not _STEP_NAME.fullmatch(name):
                raise ValueError(
                    "runtime scenario step name is not a sanitized identifier"
                )
            if name in seen_names:
                raise ValueError("runtime scenario step names must be unique")
            seen_names.add(name)
            input_signum = _bounded_signum(
                item.get("input_signum"), "runtime scenario step input_signum"
            )
            output_signum = _bounded_signum(
                item.get("output_signum"), "runtime scenario step output_signum"
            )
            input_value = _normalize_digital_value(
                item.get("input_value"), "runtime scenario step input_value"
            )
            restore_input = _normalize_digital_value(
                item.get("restore_input_value"),
                "runtime scenario step restore_input_value",
            )
            previous_restore = restore_values.setdefault(input_signum, restore_input)
            if previous_restore != restore_input:
                raise ValueError(
                    "runtime scenario restore_input_value must be consistent per signum"
                )
            expected_output = _normalize_digital_value(
                item.get("expected_output_value"),
                "runtime scenario step expected_output_value",
            )
            timeout_sec = item.get("timeout_sec")
            if (
                isinstance(timeout_sec, bool)
                or not isinstance(timeout_sec, (int, float))
                or not math.isfinite(float(timeout_sec))
                or not 0 < float(timeout_sec) <= _STEP_TIMEOUT_MAX
            ):
                raise ValueError("runtime scenario step timeout_sec is out of bounds")
            steps.append(
                ScenarioStep(
                    name,
                    input_signum,
                    input_value,
                    restore_input,
                    output_signum,
                    expected_output,
                    float(timeout_sec),
                )
            )
        aggregate = value.get("aggregate_timeout_sec")
        if (
            isinstance(aggregate, bool)
            or not isinstance(aggregate, (int, float))
            or not math.isfinite(float(aggregate))
            or not 0 < float(aggregate) <= _AGGREGATE_TIMEOUT_MAX
        ):
            raise ValueError("runtime scenario aggregate_timeout_sec is out of bounds")
        digest = sha256(raw).hexdigest()
        return cls(scenario_id, tuple(steps), float(aggregate), digest, len(raw))


def _normalize_digital_value(value: Any, field: str) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int) and value in (0, 1):
        return value
    raise ValueError(f"{field} must be boolean or 0 or 1")


def _bounded_signum(value: Any, field: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not MIN_SIGNUM <= value <= MAX_SIGNUM
    ):
        raise ValueError(f"{field} is out of bounds")
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("runtime scenario contains a duplicate JSON key")
        result[key] = val
    return result


def scenario_failure_report(
    scenario: DigitalTruthTableScenario,
    *,
    slot: int,
    fail_stage: str,
    fail_reason: str,
) -> dict[str, Any]:
    return {
        "schema_version": SCENARIO_RESULT_SCHEMA,
        "scenario_id": scenario.scenario_id,
        "scenario_sha256": scenario.sha256,
        "slot": slot,
        "passed": False,
        "fail_stage": fail_stage,
        "fail_reason": fail_reason,
        "steps": [],
        "cleanup": [],
    }


_NUMERIC_DIGITAL_EVENT = re.compile(
    rb"(?:^|[\r\n\x00-\x1f])"
    rb"(?:(?:\d+):)?"
    rb"([0-9A-Fa-f]{4,16}):(\d+)=([01])"
    rb"(?=$|[\r\n\x00-\x1f])"
)


def _await_step(
    channel: "paramiko.Channel",
    *,
    input_signum: int,
    input_value: int,
    output_signum: int,
    expected_output_value: int,
    slot: int,
    deadline: float,
    seed: bytes = b"",
) -> tuple[int | None, int | None, bytes]:
    evidence = bytearray(seed)
    search_buf = bytearray()
    parsed_through = 0
    observed_input: int | None = None
    observed_output: int | None = None
    while True:
        snapshot = bytes(search_buf)
        for match in _NUMERIC_DIGITAL_EVENT.finditer(snapshot, parsed_through):
            parsed_through = match.end()
            event_signum = int(match.group(1), 16)
            event_slot = int(match.group(2))
            event_value = int(match.group(3))
            if event_slot != slot:
                continue
            if event_signum == input_signum:
                observed_input = event_value
            if event_signum == output_signum:
                observed_output = event_value
            if (
                observed_input == input_value
                and observed_output == expected_output_value
            ):
                return (
                    observed_input,
                    observed_output,
                    bytes(evidence[-MAX_STEP_EVIDENCE_BYTES:]),
                )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return (
                observed_input,
                observed_output,
                bytes(evidence[-MAX_STEP_EVIDENCE_BYTES:]),
            )
        channel.settimeout(min(remaining, _POLL_TIMEOUT_SEC))
        try:
            chunk = channel.recv(_READ_CHUNK)
        except socket.timeout:
            continue
        except (OSError, paramiko.SSHException) as exc:
            raise UploadError("runtime_scenario", "scenario PTY read failed") from exc
        if not chunk:
            raise UploadError(
                "runtime_scenario", "scenario PTY channel closed unexpectedly"
            )
        evidence.extend(chunk)
        if len(evidence) > MAX_STEP_EVIDENCE_BYTES:
            del evidence[: len(evidence) - MAX_STEP_EVIDENCE_BYTES]
        search_buf.extend(chunk)
        if len(search_buf) > MAX_STEP_EVIDENCE_BYTES:
            trimmed = len(search_buf) - MAX_STEP_EVIDENCE_BYTES
            del search_buf[:trimmed]
            parsed_through = max(0, parsed_through - trimmed)


def run_digital_truth_table_scenario(
    client: "paramiko.SSHClient",
    scenario: DigitalTruthTableScenario,
    *,
    slot: int,
) -> dict[str, Any]:
    slot = validate_slot(slot)
    try:
        channel = client.invoke_shell(width=200, height=50)
    except (OSError, paramiko.SSHException) as exc:
        raise UploadError("runtime_scenario", "cannot open scenario PTY") from exc
    try:
        channel.settimeout(_POLL_TIMEOUT_SEC)
        try:
            channel.sendall(f"dbgsignal:{slot} all on\r\n".encode("ascii"))
        except (OSError, paramiko.SSHException) as exc:
            raise UploadError(
                "runtime_scenario", "cannot subscribe scenario stream"
            ) from exc

        aggregate_deadline = time.monotonic() + scenario.aggregate_timeout_sec
        step_reports: list[dict[str, Any]] = []
        passed = True
        fail_reason = ""
        restore_by_signum: dict[int, tuple[int, bytes]] = {}
        try:
            for step in scenario.steps:
                step_started = time.monotonic()
                step_deadline = min(aggregate_deadline, step_started + step.timeout_sec)
                if step_started >= aggregate_deadline:
                    passed = False
                    fail_reason = "runtime scenario exceeded its aggregate timeout"
                    break
                drained = _drain_ready(channel)
                reset = f"setsignal:{slot} 0x{step.input_signum:X} {step.restore_input_value}\r\n"
                restore_by_signum.setdefault(step.input_signum, (step.restore_input_value, reset.encode("ascii")))
                command = f"setsignal:{slot} 0x{step.input_signum:X} {step.input_value}\r\n"
                try:
                    channel.sendall(command.encode("ascii"))
                except (OSError, paramiko.SSHException) as exc:
                    raise UploadError(
                        "runtime_scenario", "cannot drive scenario step"
                    ) from exc
                observed_input, observed_output, evidence = _await_step(
                    channel,
                    input_signum=step.input_signum,
                    input_value=step.input_value,
                    output_signum=step.output_signum,
                    expected_output_value=step.expected_output_value,
                    slot=slot,
                    deadline=step_deadline,
                    seed=drained,
                )
                matched = (
                    observed_input == step.input_value
                    and observed_output == step.expected_output_value
                )
                step_reports.append(
                    {
                        "name": step.name,
                        "input_signum": step.input_signum,
                        "input_value": step.input_value,
                        "restore_input_value": step.restore_input_value,
                        "observed_input_value": observed_input,
                        "output_signum": step.output_signum,
                        "expected_output_value": step.expected_output_value,
                        "observed_output_value": observed_output,
                        "matched": matched,
                        "latency_sec": round(time.monotonic() - step_started, 3),
                        "evidence_sha256": sha256(evidence).hexdigest(),
                    }
                )
                if not matched:
                    passed = False
                    if observed_input != step.input_value:
                        fail_reason = (
                            f"step {step.name!r} did not confirm input signal "
                            f"{step.input_signum} at {step.input_value}"
                        )
                    elif observed_output is None:
                        fail_reason = (
                            f"step {step.name!r} timed out waiting for output signal "
                            f"{step.output_signum}"
                        )
                    else:
                        fail_reason = (
                            f"step {step.name!r} observed {observed_output} but expected "
                            f"{step.expected_output_value}"
                        )
                    break
                if time.monotonic() > aggregate_deadline:
                    passed = False
                    fail_reason = "runtime scenario exceeded its aggregate timeout"
                    break

        except UploadError:
            passed = False
            fail_reason = "runtime scenario command or read failed"
        finally:
            cleanup_reports = _restore_inputs(channel, slot, restore_by_signum, scenario.aggregate_timeout_sec)

        unconfirmed = [str(item["input_signum"]) for item in cleanup_reports if not item["matched"]]
        if unconfirmed:
            passed = False
            detail = "cleanup did not confirm input signals " + ", ".join(unconfirmed)
            fail_reason = (fail_reason + ". " + detail if fail_reason else detail)[:512]

        return {
            "schema_version": SCENARIO_RESULT_SCHEMA,
            "scenario_id": scenario.scenario_id,
            "scenario_sha256": scenario.sha256,
            "slot": slot,
            "passed": passed,
            "fail_stage": None if passed else "runtime_scenario",
            "fail_reason": fail_reason or None,
            "steps": step_reports,
            "cleanup": cleanup_reports,
        }
    finally:
        try:
            channel.sendall(f"dbgsignal:{slot} reset\r\n".encode("ascii"))
        except (OSError, paramiko.SSHException):
            pass
        channel.close()


def _drain_ready(channel: "paramiko.Channel") -> bytes:
    """Discard pre-command events so a stale event cannot satisfy a step."""

    drained = bytearray()
    try:
        while channel.recv_ready() and len(drained) < MAX_STEP_EVIDENCE_BYTES:
            remaining = MAX_STEP_EVIDENCE_BYTES - len(drained)
            chunk = channel.recv(min(_READ_CHUNK, remaining))
            if not chunk:
                raise UploadError(
                    "runtime_scenario", "scenario PTY closed during pre-step drain"
                )
            drained.extend(chunk)
    except (OSError, paramiko.SSHException) as exc:
        raise UploadError(
            "runtime_scenario", "scenario PTY pre-step drain failed"
        ) from exc
    return bytes(drained)


def _restore_inputs(channel, slot: int, values: dict[int, tuple[int, bytes]], budget: float) -> list[dict[str, Any]]:
    reports = []
    deadline = time.monotonic() + min(5.0, budget)
    for index, (signum, (value, command)) in enumerate(values.items()):
        started = time.monotonic()
        remaining = max(0.0, deadline - started)
        share = remaining / (len(values) - index)
        observed, evidence = None, b""
        try:
            drained = _drain_ready(channel)
        except UploadError:
            drained = None
        try:
            channel.settimeout(max(0.01, share))
            channel.sendall(command)
            if drained is not None:
                observed, _, evidence = _await_step(
                    channel, input_signum=signum, input_value=value, output_signum=signum,
                    expected_output_value=value, slot=slot, deadline=started + share, seed=drained,
                )
        except (UploadError, OSError, paramiko.SSHException):
            pass
        reports.append({
            "input_signum": signum, "restore_input_value": value,
            "observed_input_value": observed, "matched": observed == value,
            "latency_sec": round(time.monotonic() - started, 3),
            "evidence_sha256": sha256(evidence).hexdigest(),
        })
    return reports
