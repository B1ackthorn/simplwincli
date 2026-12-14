from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from simplwin_session import actor as session_actor

from simplwin_scenario.contract import SignalContract, SignalEntry
from simplwin_scenario.document import SCENARIO_SCHEMA, parse_scenario
from simplwin_scenario.engine import is_signal_event

TARGET = session_actor.TargetKey("192.0.2.10", 22)

DEFAULT_SIGNALS = (
    ("In_A", 32, "digital", "input"),
    ("In_B", 33, "digital", "input"),
    ("Mid", 34, "digital", "output"),
    ("Out", 35, "digital", "output"),
    ("Level", 36, "analog", "input"),
    ("Label", 37, "serial", "input"),
    ("Echo", 38, "serial", "output"),
)

DEFAULT_LIMITS = {
    "max_steps": 32,
    "max_snapshot_signals": 8,
    "max_sleep_ms": 2_000,
    "max_step_timeout_ms": 5_000,
    "aggregate_timeout_ms": 60_000,
    "max_observations": 512,
}

DEFAULT_IDENTITY_FIELDS = [
    {"field": "Program File", "value": "chain-or-not.smw"},
    {"field": "Programmer", "value": "Oracle Fixture"},
]


def contract(
    signals: Iterable[tuple[str, int, str, str]] = DEFAULT_SIGNALS,
    *,
    source_sha256: str = "a" * 64,
    reserved: int = 32,
    ambiguous: Iterable[str] = (),
) -> SignalContract:
    entries = tuple(
        SignalEntry(name=name, signum=signum, signal_type=kind, direction=direction)
        for name, signum, kind, direction in signals
    )
    return SignalContract(
        source_path=Path("synthetic.smw"),
        source_sha256=source_sha256,
        reserved_signal_count=reserved,
        entries=entries,
        ambiguous_names=frozenset(ambiguous),
    )


def signal_types(model: SignalContract) -> dict[int, str]:
    return {entry.signum: entry.signal_type for entry in model.entries}


def ref(model: SignalContract, name: str) -> dict[str, Any]:
    for entry in model.entries:
        if entry.name == name:
            return {
                "name": entry.name,
                "signum": entry.signum,
                "type": entry.signal_type,
            }
    raise AssertionError(f"no signal {name!r} in the test contract")


def document(
    model: SignalContract,
    steps: Sequence[Mapping[str, Any]],
    *,
    scenario_id: str = "test/scenario",
    revision: int = 1,
    snapshot: Sequence[Mapping[str, Any]] = (),
    limits: Mapping[str, Any] | None = None,
    identity_fields: Sequence[Mapping[str, str]] | None = None,
    identity_command: str = "progcomments",
    host: str = "192.0.2.10",
    port: int = 22,
    slot: int = 1,
    project_sha256: str | None = None,
    lock_sha256: str | None = None,
    signals_sha256: str | None = None,
    source_sha256: str | None = None,
) -> bytes:
    payload = {
        "schema_version": SCENARIO_SCHEMA,
        "scenario_id": scenario_id,
        "revision": revision,
        "description": "a bounded test scenario",
        "binding": {
            "source_sha256": source_sha256 or model.source_sha256,
            "signals_sha256": signals_sha256 or model.sha256,
            "project_sha256": project_sha256,
            "lock_sha256": lock_sha256,
            "target": {"host": host, "port": port, "slot": slot},
            "program": {
                "identity_command": identity_command,
                "fields": list(
                    identity_fields
                    if identity_fields is not None
                    else DEFAULT_IDENTITY_FIELDS
                ),
            },
        },
        "limits": dict(limits or DEFAULT_LIMITS),
        "snapshot": list(snapshot),
        "steps": list(steps),
    }
    return json.dumps(payload, indent=2).encode("utf-8")


def scenario(model: SignalContract, steps: Sequence[Mapping[str, Any]], **kwargs):
    return parse_scenario(document(model, steps, **kwargs))


def open_actor(tmp_path: Path, device, **kwargs) -> session_actor.SessionActor:
    return session_actor.open_session(
        TARGET,
        lambda: device,
        operation=kwargs.pop("operation", "scenario-test"),
        lease_dir=tmp_path,
        event_predicate=is_signal_event,
        **kwargs,
    )
