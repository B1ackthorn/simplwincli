"""A typed scenario binds immutable program and signal identities to a bounded sequence of steps."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .contract import ScenarioError

SCENARIO_SCHEMA = "simplwin.typed-scenario/v1"

MAX_REVISION = 10_000

MAX_SCENARIO_BYTES = 256 * 1024

CAP_STEPS = 128
CAP_SNAPSHOT_SIGNALS = 64
CAP_SLEEP_MS = 30_000
CAP_STEP_TIMEOUT_MS = 60_000
CAP_AGGREGATE_TIMEOUT_MS = 600_000
CAP_OBSERVATIONS = 8_192
CAP_SEQUENCE_LENGTH = 32
CAP_IDENTITY_FIELDS = 16

STEP_KINDS = (
    "snapshot",
    "stimulus",
    "sleep",
    "assert_exact",
    "assert_eventual",
    "assert_never",
    "assert_sequence",
)

#: Only event-driven assertions need an asynchronous subscription.
EVENT_DRIVEN_KINDS = ("assert_eventual", "assert_never", "assert_sequence")

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
_STEP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 ()/._-]{0,63}$")

_SIGNAL_REF_KEYS = {"name", "signum", "type"}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED", f"duplicate JSON key {key!r} in the scenario"
            )
        result[key] = value
    return result


def _require_keys(value: Any, keys: set[str], *, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ScenarioError("SCN-DOCUMENT-MALFORMED", f"{where} must be an object")
    present = set(value)
    missing = keys - present
    unknown = present - keys
    if missing or unknown:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"{where} must declare exactly {sorted(keys)}"
            + (f"; missing {sorted(missing)}" if missing else "")
            + (f"; unknown {sorted(unknown)}" if unknown else ""),
        )
    return value


def _bounded_int(value: Any, *, low: int, high: int, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScenarioError("SCN-DOCUMENT-MALFORMED", f"{where} must be an integer")
    if not low <= value <= high:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED", f"{where} must be within {low}..{high}; got {value}"
        )
    return value


@dataclass(frozen=True)
class Limits:
    max_steps: int
    max_snapshot_signals: int
    max_sleep_ms: int
    max_step_timeout_ms: int
    aggregate_timeout_ms: int
    max_observations: int

    def as_dict(self) -> dict[str, int]:
        return {
            "max_steps": self.max_steps,
            "max_snapshot_signals": self.max_snapshot_signals,
            "max_sleep_ms": self.max_sleep_ms,
            "max_step_timeout_ms": self.max_step_timeout_ms,
            "aggregate_timeout_ms": self.aggregate_timeout_ms,
            "max_observations": self.max_observations,
        }


@dataclass(frozen=True)
class TargetBinding:
    host: str
    port: int
    slot: int

    def as_dict(self) -> dict[str, Any]:
        return {"host": self.host, "port": self.port, "slot": self.slot}


@dataclass(frozen=True)
class Step:
    index: int
    kind: str
    name: str
    signal: Mapping[str, Any] | None = None
    value: Any = None
    duration_ms: int = 0
    deadline_ms: int = 0
    window_ms: int = 0
    observations: tuple[Mapping[str, Any], ...] = ()

    @property
    def budget_ms(self) -> int:
        return max(self.duration_ms, self.deadline_ms, self.window_ms)


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    revision: int
    description: str
    sha256: str
    byte_length: int
    source_sha256: str
    signals_sha256: str
    project_sha256: str | None
    lock_sha256: str | None
    target: TargetBinding
    identity_command: str
    identity_fields: tuple[tuple[str, str], ...]
    limits: Limits
    snapshot: tuple[Mapping[str, Any], ...]
    steps: tuple[Step, ...]
    path: Path | None = None
    raw: Mapping[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"{self.scenario_id}@{self.revision}"

    @property
    def subscribes(self) -> bool:
        return any(step.kind in EVENT_DRIVEN_KINDS for step in self.steps)


def _signal_ref(value: Any, *, where: str) -> dict[str, Any]:
    ref = _require_keys(value, set(_SIGNAL_REF_KEYS), where=where)
    if not isinstance(ref["name"], str):
        raise ScenarioError("SCN-DOCUMENT-MALFORMED", f"{where}: name must be a string")
    if isinstance(ref["signum"], bool) or not isinstance(ref["signum"], int):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", f"{where}: signum must be an integer"
        )
    if ref["type"] not in ("digital", "analog", "serial"):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"{where}: type must be digital, analog or serial",
        )
    return dict(ref)


def identity_field_pairs(value: Any, *, where: str = "identity_fields") -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    items: list[tuple[Any, Any]]
    if isinstance(value, Mapping):
        items = list(value.items())
    elif isinstance(value, str):
        items = [_split_identity_field(value, where=where)]
    elif isinstance(value, Sequence):
        items = []
        for position, item in enumerate(value):
            if isinstance(item, str):
                items.append(_split_identity_field(item, where=f"{where}[{position}]"))
            elif isinstance(item, Mapping) and set(item) == {"field", "value"}:
                items.append((item["field"], item["value"]))
            else:
                raise ScenarioError(
                    "SCN-DOCUMENT-MALFORMED",
                    f"{where}[{position}] must be 'FIELD=VALUE' or "
                    "{'field': ..., 'value': ...}",
                )
    else:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"{where} must be a mapping or a list of field bindings",
        )

    if len(items) > CAP_IDENTITY_FIELDS:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED",
            f"{where} binds {len(items)} fields; at most {CAP_IDENTITY_FIELDS} are allowed",
        )
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for field_name, field_value in items:
        if not isinstance(field_name, str) or not _FIELD_RE.fullmatch(field_name):
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED",
                f"{where}: {field_name!r} is not a program report field name",
            )
        if field_name in seen:
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED", f"{where} names {field_name!r} more than once"
            )
        seen.add(field_name)
        if not isinstance(field_value, str) or not 1 <= len(field_value) <= 256:
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED",
                f"{where}: the expected value for {field_name!r} must be a 1..256 "
                "char string",
            )
        pairs.append((field_name, field_value))
    return tuple(pairs)


def _split_identity_field(text: str, *, where: str) -> tuple[str, str]:
    field_name, separator, field_value = text.partition("=")
    if not separator:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"{where}: an identity binding is 'FIELD=VALUE'; got {text!r}",
        )
    return field_name.strip(), field_value.strip()


def _parse_limits(value: Any) -> Limits:
    raw = _require_keys(
        value,
        {
            "max_steps",
            "max_snapshot_signals",
            "max_sleep_ms",
            "max_step_timeout_ms",
            "aggregate_timeout_ms",
            "max_observations",
        },
        where="limits",
    )
    return Limits(
        max_steps=_bounded_int(
            raw["max_steps"], low=1, high=CAP_STEPS, where="limits.max_steps"
        ),
        max_snapshot_signals=_bounded_int(
            raw["max_snapshot_signals"],
            low=0,
            high=CAP_SNAPSHOT_SIGNALS,
            where="limits.max_snapshot_signals",
        ),
        max_sleep_ms=_bounded_int(
            raw["max_sleep_ms"], low=0, high=CAP_SLEEP_MS, where="limits.max_sleep_ms"
        ),
        max_step_timeout_ms=_bounded_int(
            raw["max_step_timeout_ms"],
            low=1,
            high=CAP_STEP_TIMEOUT_MS,
            where="limits.max_step_timeout_ms",
        ),
        aggregate_timeout_ms=_bounded_int(
            raw["aggregate_timeout_ms"],
            low=1,
            high=CAP_AGGREGATE_TIMEOUT_MS,
            where="limits.aggregate_timeout_ms",
        ),
        max_observations=_bounded_int(
            raw["max_observations"],
            low=1,
            high=CAP_OBSERVATIONS,
            where="limits.max_observations",
        ),
    )


def _parse_step(index: int, value: Any, limits: Limits) -> Step:
    if not isinstance(value, dict) or "kind" not in value or "name" not in value:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", f"step {index}: must be an object with kind/name"
        )
    kind = value["kind"]
    name = value["name"]
    where = f"step {index} ({kind!r})"
    if kind not in STEP_KINDS:
        raise ScenarioError(
            "SCN-STEP-UNKNOWN",
            f"{where}: unknown step kind; a scenario carries no console command, "
            f"only {sorted(STEP_KINDS)}",
        )
    if not isinstance(name, str) or not _STEP_NAME_RE.fullmatch(name):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", f"{where}: name is not a sanitized identifier"
        )

    if kind == "snapshot":
        _require_keys(value, {"kind", "name"}, where=where)
        return Step(index=index, kind=kind, name=name)

    if kind == "sleep":
        _require_keys(value, {"kind", "name", "duration_ms"}, where=where)
        duration = _bounded_int(
            value["duration_ms"],
            low=0,
            high=limits.max_sleep_ms,
            where=f"{where}.duration_ms",
        )
        return Step(index=index, kind=kind, name=name, duration_ms=duration)

    if kind == "stimulus":
        _require_keys(value, {"kind", "name", "signal", "value"}, where=where)
        return Step(
            index=index,
            kind=kind,
            name=name,
            signal=_signal_ref(value["signal"], where=f"{where}.signal"),
            value=value["value"],
        )

    if kind == "assert_exact":
        _require_keys(value, {"kind", "name", "signal", "value"}, where=where)
        return Step(
            index=index,
            kind=kind,
            name=name,
            signal=_signal_ref(value["signal"], where=f"{where}.signal"),
            value=value["value"],
        )

    if kind == "assert_eventual":
        _require_keys(
            value, {"kind", "name", "signal", "value", "deadline_ms"}, where=where
        )
        return Step(
            index=index,
            kind=kind,
            name=name,
            signal=_signal_ref(value["signal"], where=f"{where}.signal"),
            value=value["value"],
            deadline_ms=_bounded_int(
                value["deadline_ms"],
                low=1,
                high=limits.max_step_timeout_ms,
                where=f"{where}.deadline_ms",
            ),
        )

    if kind == "assert_never":
        _require_keys(
            value, {"kind", "name", "signal", "value", "window_ms"}, where=where
        )
        return Step(
            index=index,
            kind=kind,
            name=name,
            signal=_signal_ref(value["signal"], where=f"{where}.signal"),
            value=value["value"],
            window_ms=_bounded_int(
                value["window_ms"],
                low=1,
                high=limits.max_step_timeout_ms,
                where=f"{where}.window_ms",
            ),
        )

    _require_keys(value, {"kind", "name", "observations", "deadline_ms"}, where=where)
    raw_observations = value["observations"]
    if (
        not isinstance(raw_observations, list)
        or not 2 <= len(raw_observations) <= CAP_SEQUENCE_LENGTH
    ):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"{where}: observations must be an ordered list of 2..{CAP_SEQUENCE_LENGTH} "
            "entries; a one-entry sequence is an assert_eventual and should say so",
        )
    observations: list[dict[str, Any]] = []
    for position, item in enumerate(raw_observations):
        entry = _require_keys(
            item, {"signal", "value"}, where=f"{where}.observations[{position}]"
        )
        observations.append(
            {
                "signal": _signal_ref(
                    entry["signal"], where=f"{where}.observations[{position}].signal"
                ),
                "value": entry["value"],
            }
        )
    return Step(
        index=index,
        kind=kind,
        name=name,
        deadline_ms=_bounded_int(
            value["deadline_ms"],
            low=1,
            high=limits.max_step_timeout_ms,
            where=f"{where}.deadline_ms",
        ),
        observations=tuple(observations),
    )


def parse_scenario(raw: bytes, *, path: str | Path | None = None) -> Scenario:
    if not raw or len(raw) > MAX_SCENARIO_BYTES:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"a scenario must be from 1 to {MAX_SCENARIO_BYTES} bytes; got {len(raw)}",
        )
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", f"a scenario must be UTF-8 JSON: {exc}"
        ) from exc

    top = _require_keys(
        document,
        {
            "schema_version",
            "scenario_id",
            "revision",
            "description",
            "binding",
            "limits",
            "snapshot",
            "steps",
        },
        where="scenario",
    )
    if top["schema_version"] != SCENARIO_SCHEMA:
        raise ScenarioError(
            "SCN-SCHEMA-UNSUPPORTED",
            f"scenario declares schema {top['schema_version']!r}, expected "
            f"{SCENARIO_SCHEMA!r}",
        )
    scenario_id = top["scenario_id"]
    if not isinstance(scenario_id, str) or not _ID_RE.fullmatch(scenario_id):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", "scenario_id is not a normalized identifier"
        )
    revision = _bounded_int(top["revision"], low=1, high=MAX_REVISION, where="revision")
    description = top["description"]
    if not isinstance(description, str) or len(description) > 4096:
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", "description must be a string of at most 4096 chars"
        )

    binding = _require_keys(
        top["binding"],
        {
            "source_sha256",
            "signals_sha256",
            "project_sha256",
            "lock_sha256",
            "target",
            "program",
        },
        where="binding",
    )
    source_sha256 = _digest_field(binding["source_sha256"], where="binding.source_sha256")
    signals_sha256 = _digest_field(
        binding["signals_sha256"], where="binding.signals_sha256"
    )
    project_sha256 = _optional_digest(
        binding["project_sha256"], where="binding.project_sha256"
    )
    lock_sha256 = _optional_digest(binding["lock_sha256"], where="binding.lock_sha256")

    target_raw = _require_keys(
        binding["target"], {"host", "port", "slot"}, where="binding.target"
    )
    host = target_raw["host"]
    if not isinstance(host, str) or not 1 <= len(host) <= 255 or any(
        ch.isspace() for ch in host
    ):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", "binding.target.host must be a bare host string"
        )
    target = TargetBinding(
        host=host,
        port=_bounded_int(
            target_raw["port"], low=1, high=65535, where="binding.target.port"
        ),
        slot=_bounded_int(target_raw["slot"], low=1, high=10, where="binding.target.slot"),
    )

    program = _require_keys(
        binding["program"], {"identity_command", "fields"}, where="binding.program"
    )
    identity_command = program["identity_command"]
    if identity_command not in ("progcomments", "proginfo"):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            "binding.program.identity_command must be 'progcomments' or 'proginfo'; "
            "the scenario names which report identifies the running program, never a "
            "console command of its own",
        )
    raw_fields = program["fields"]
    if (
        not isinstance(raw_fields, list)
        or not 1 <= len(raw_fields) <= CAP_IDENTITY_FIELDS
    ):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            "binding.program.fields must name 1.."
            f"{CAP_IDENTITY_FIELDS} identity fields; a scenario that binds no program "
            "identity would run against whatever happens to be loaded",
        )
    identity_fields: list[tuple[str, str]] = []
    seen_fields: set[str] = set()
    for position, item in enumerate(raw_fields):
        entry = _require_keys(
            item, {"field", "value"}, where=f"binding.program.fields[{position}]"
        )
        name = entry["field"]
        value = entry["value"]
        if not isinstance(name, str) or not _FIELD_RE.fullmatch(name):
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED",
                f"binding.program.fields[{position}].field is not a report field name",
            )
        if name in seen_fields:
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED",
                f"binding.program.fields names {name!r} more than once",
            )
        seen_fields.add(name)
        if not isinstance(value, str) or not 1 <= len(value) <= 256:
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED",
                f"binding.program.fields[{position}].value must be a 1..256 char string",
            )
        identity_fields.append((name, value))

    limits = _parse_limits(top["limits"])

    raw_snapshot = top["snapshot"]
    if not isinstance(raw_snapshot, list) or len(raw_snapshot) > limits.max_snapshot_signals:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED",
            f"snapshot must be a list of at most limits.max_snapshot_signals "
            f"({limits.max_snapshot_signals}) signals",
        )
    snapshot = tuple(
        _signal_ref(item, where=f"snapshot[{position}]")
        for position, item in enumerate(raw_snapshot)
    )
    snapshot_signums = [ref["signum"] for ref in snapshot]
    if len(set(snapshot_signums)) != len(snapshot_signums):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", "snapshot names the same signum more than once"
        )

    raw_steps = top["steps"]
    if not isinstance(raw_steps, list) or not 1 <= len(raw_steps) <= limits.max_steps:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED",
            f"steps must be an ordered list of 1..{limits.max_steps} entries",
        )
    steps: list[Step] = []
    seen_names: set[str] = set()
    for index, item in enumerate(raw_steps):
        step = _parse_step(index, item, limits)
        if step.name in seen_names:
            raise ScenarioError(
                "SCN-DOCUMENT-MALFORMED", f"step name {step.name!r} is used twice"
            )
        seen_names.add(step.name)
        steps.append(step)

    declared_budget = sum(step.budget_ms for step in steps)
    if declared_budget > limits.aggregate_timeout_ms:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED",
            f"the steps declare {declared_budget} ms of waiting but "
            f"limits.aggregate_timeout_ms is {limits.aggregate_timeout_ms}; a scenario "
            "must fit inside the budget it declares",
        )
    if not any(step.kind.startswith("assert_") for step in steps):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            "a scenario must make at least one assertion; one that asserts nothing "
            "would pass for any program that merely answered",
        )

    return Scenario(
        scenario_id=scenario_id,
        revision=revision,
        description=description,
        sha256=hashlib.sha256(raw).hexdigest(),
        byte_length=len(raw),
        source_sha256=source_sha256,
        signals_sha256=signals_sha256,
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
        target=target,
        identity_command=identity_command,
        identity_fields=tuple(identity_fields),
        limits=limits,
        snapshot=snapshot,
        steps=tuple(steps),
        path=Path(path) if path is not None else None,
        raw=document,
    )


def _digest_field(value: Any, *, where: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED", f"{where} must be a lowercase sha256 hex digest"
        )
    return value


def _optional_digest(value: Any, *, where: str) -> str | None:
    if value is None:
        return None
    return _digest_field(value, where=where)


def load_scenario(path: str | Path) -> Scenario:
    candidate = Path(path).expanduser()
    if candidate.is_symlink() or not candidate.is_file():
        raise ScenarioError(
            "SCN-DOCUMENT-MALFORMED",
            f"scenario {candidate} must be a regular non-symlink file",
        )
    return parse_scenario(candidate.read_bytes(), path=candidate)


def event_driven_signums(scenario: Scenario) -> list[int]:
    ordered: list[int] = []
    for step in scenario.steps:
        refs: Sequence[Mapping[str, Any]]
        if step.kind not in EVENT_DRIVEN_KINDS:
            continue
        if step.kind == "assert_sequence":
            refs = [entry["signal"] for entry in step.observations]
        else:
            assert step.signal is not None
            refs = [step.signal]
        for ref in refs:
            if ref["signum"] not in ordered:
                ordered.append(int(ref["signum"]))
    return ordered
