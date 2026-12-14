"""Write a starter typed scenario from a built program and the checks a person names."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .contract import ScenarioError, SignalContract, SignalEntry, normalize_value
from .document import (
    CAP_AGGREGATE_TIMEOUT_MS,
    CAP_OBSERVATIONS,
    CAP_SLEEP_MS,
    CAP_SNAPSHOT_SIGNALS,
    CAP_STEP_TIMEOUT_MS,
    CAP_STEPS,
    SCENARIO_SCHEMA,
    parse_scenario,
)
from .engine import plan_scenario
from .probe import DEFAULT_STEP_TIMEOUT_MS as DEFAULT_DEADLINE_MS

#: The flag each step kind is written from, in the order a person reads them.
DRAFT_FLAGS = {
    "record": "snapshot",
    "set": "stimulus",
    "wait": "sleep",
    "expect": "assert_exact",
    "eventually": "assert_eventual",
    "never": "assert_never",
}

DEFAULT_MAX_OBSERVATIONS = 512
DEFAULT_WINDOW_MS = 1_000

_ID_PART = re.compile(r"[^a-z0-9._/-]+")


@dataclass(frozen=True)
class PackageIdentity:
    """What the processor reports about the program this archive installs."""

    program_file: str
    compiled_on: str


def package_identity(path: str | Path) -> PackageIdentity:
    from simplwin_artifact.diff import ArtifactDiffError, _parse_key_values, load_lpz

    try:
        members = {entry.name: entry for entry in load_lpz(path).entries}
        fields, _ = _parse_key_values(members["boot.bt"].data)
        program_file = fields["LG_BOOT_DATA/SMWFileName"]
        compiled_on = fields["LG_BOOT_DATA/CompileDateTime"]
    except (ArtifactDiffError, KeyError, OSError, ValueError) as exc:
        raise ScenarioError(
            "SCN-DRAFT-PACKAGE",
            f"{path} is not a SIMPL Windows .lpz whose boot.bt names its program file and "
            "compile time",
        ) from exc
    if not program_file or not compiled_on:
        raise ScenarioError(
            "SCN-DRAFT-PACKAGE", f"{path}: boot.bt leaves the program file or compile time empty"
        )
    return PackageIdentity(program_file=program_file, compiled_on=compiled_on)


def _step_name(kind: str, name: str, used: set[str]) -> str:
    stem = re.sub(r"[^a-z0-9_-]+", "-", f"{kind}-{name}".lower()).strip("-_")[:56] or kind
    candidate, counter = stem, 2
    while candidate in used:
        candidate, counter = f"{stem}-{counter}", counter + 1
    used.add(candidate)
    return candidate


def _signal(entry: SignalEntry) -> dict[str, Any]:
    return {"name": entry.name, "signum": entry.signum, "type": entry.signal_type}


def _value(entry: SignalEntry, text: str, *, where: str) -> Any:
    raw: Any = text
    if entry.signal_type in ("digital", "analog"):
        try:
            raw = int(text, 0)
        except ValueError:
            raise ScenarioError(
                "SCN-DRAFT-VALUE", f"{where}: {entry.name} is {entry.signal_type}; {text!r} is not a number"
            ) from None
    return normalize_value(entry.signal_type, raw, where=where)


def _split(text: str, *, flag: str) -> tuple[str, str]:
    name, separator, value = text.partition("=")
    if not separator or not name:
        raise ScenarioError("SCN-DRAFT-VALUE", f"--{flag} takes NAME=VALUE; got {text!r}")
    return name, value


def draft_steps(
    contract: SignalContract,
    requests: Sequence[tuple[str, str]],
    *,
    deadline_ms: int,
    window_ms: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Turn ordered (flag, text) pairs into a snapshot list and steps the engine accepts."""

    snapshot: list[dict[str, Any]] = []
    steps: list[dict[str, Any]] = []
    used: set[str] = set()
    for flag, text in requests:
        kind = DRAFT_FLAGS[flag]
        where = f"--{flag} {text}"
        if kind == "snapshot":
            entry = contract.resolve_by_name(text, where=where, for_stimulus=False)
            if all(item["signum"] != entry.signum for item in snapshot):
                snapshot.append(_signal(entry))
            continue
        if kind == "sleep":
            try:
                duration = int(text, 10)
            except ValueError:
                raise ScenarioError("SCN-DRAFT-VALUE", f"--wait takes milliseconds; got {text!r}") from None
            if not 0 <= duration <= CAP_SLEEP_MS:
                raise ScenarioError("SCN-DRAFT-VALUE", f"--wait must be 0..{CAP_SLEEP_MS} ms")
            steps.append({"kind": kind, "name": _step_name("wait", str(duration), used), "duration_ms": duration})
            continue
        name, raw = _split(text, flag=flag)
        entry = contract.resolve_by_name(name, where=where, for_stimulus=kind == "stimulus")
        if entry.signal_type == "serial" and kind in ("stimulus", "assert_exact", "assert_never"):
            consequence = (
                "so the run could not learn the value to put back and would refuse before writing"
                if kind == "stimulus"
                else "so this step could never pass; check a serial value with --eventually, "
                "which waits for it to change"
            )
            raise ScenarioError(
                "SCN-DRAFT-SERIAL-READBACK",
                f"{where}: {entry.name} is a serial signal, and a 4-Series processor answers a "
                f"direct read of a serial signal with nothing, {consequence}",
            )
        step: dict[str, Any] = {
            "kind": kind,
            "name": _step_name(flag, entry.name, used),
            "signal": _signal(entry),
            "value": _value(entry, raw, where=where),
        }
        if kind == "assert_eventual":
            step["deadline_ms"] = deadline_ms
        elif kind == "assert_never":
            step["window_ms"] = window_ms
        steps.append(step)
    if not any(step["kind"].startswith("assert_") for step in steps):
        raise ScenarioError(
            "SCN-DRAFT-NO-CHECK",
            "name at least one check with --expect, --eventually or --never; a scenario "
            "that checks nothing would pass for any program that answered",
        )
    if snapshot:
        steps.insert(0, {"kind": "snapshot", "name": _step_name("record", "before", used)})
    return snapshot, steps


def _limits(snapshot: list, steps: list, *, max_observations: int) -> dict[str, int]:
    budget = sum(max(step.get("duration_ms", 0), step.get("deadline_ms", 0), step.get("window_ms", 0))
                 for step in steps)
    longest = max([step.get("deadline_ms", 0) for step in steps] + [step.get("window_ms", 0) for step in steps])
    return {
        "max_steps": min(CAP_STEPS, max(16, len(steps))),
        "max_snapshot_signals": min(CAP_SNAPSHOT_SIGNALS, max(8, len(snapshot))),
        "max_sleep_ms": max([1_000] + [step.get("duration_ms", 0) for step in steps]),
        "max_step_timeout_ms": min(CAP_STEP_TIMEOUT_MS, max(DEFAULT_DEADLINE_MS, longest)),
        "aggregate_timeout_ms": min(CAP_AGGREGATE_TIMEOUT_MS, max(60_000, budget + 30_000)),
        "max_observations": max_observations,
    }


def _default_id(program_file: str) -> str:
    stem = _ID_PART.sub("-", Path(program_file).stem.lower()).strip("-./") or "program"
    return f"{stem[:100]}/check"


def draft_scenario(
    contract: SignalContract,
    *,
    package: str | Path,
    requests: Sequence[tuple[str, str]],
    host: str,
    port: int,
    slot: int,
    project: str | Path | None = None,
    lock: str | Path | None = None,
    scenario_id: str | None = None,
    revision: int = 1,
    description: str | None = None,
    deadline_ms: int = DEFAULT_DEADLINE_MS,
    window_ms: int = DEFAULT_WINDOW_MS,
    max_observations: int = DEFAULT_MAX_OBSERVATIONS,
) -> bytes:
    """Return the scenario bytes, already parsed and planned against the same contract."""

    if not 1 <= max_observations <= CAP_OBSERVATIONS:
        raise ScenarioError("SCN-DRAFT-VALUE", f"--max-observations must be 1..{CAP_OBSERVATIONS}")
    identity = package_identity(package)
    snapshot, steps = draft_steps(contract, requests, deadline_ms=deadline_ms, window_ms=window_ms)
    project_sha256 = _file_digest(project)
    lock_sha256 = _file_digest(lock)
    document = {
        "schema_version": SCENARIO_SCHEMA,
        "scenario_id": scenario_id or _default_id(identity.program_file),
        "revision": revision,
        "description": description
        if description is not None
        else f"Checks {identity.program_file} compiled {identity.compiled_on} in program slot {slot}.",
        "binding": {
            "source_sha256": contract.source_sha256,
            "signals_sha256": contract.sha256,
            "project_sha256": project_sha256,
            "lock_sha256": lock_sha256,
            "target": {"host": host, "port": port, "slot": slot},
            "program": {
                "identity_command": "progcomments",
                "fields": [
                    {"field": "Program File", "value": identity.program_file},
                    {"field": "Compiled On", "value": identity.compiled_on},
                ],
            },
        },
        "limits": _limits(snapshot, steps, max_observations=max_observations),
        "snapshot": snapshot,
        "steps": steps,
    }
    raw = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    plan_scenario(parse_scenario(raw), contract, project_sha256=project_sha256, lock_sha256=lock_sha256)
    return raw


def _file_digest(path: str | Path | None) -> str | None:
    return None if path is None else hashlib.sha256(Path(path).read_bytes()).hexdigest()
