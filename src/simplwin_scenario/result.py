from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .contract import ScenarioError, load_contract, load_vendor_sig_contract, normalize_value
from .document import Scenario, Step, parse_scenario

RESULT_SCHEMA = "simplwin.typed-scenario-result/v1"

VERDICTS = ("passed", "failed", "refused", "aborted")

#: Time or permission exhaustion cannot establish a program failure.
ABORT_CODES = frozenset(
    {
        "SCN-CANCELLED",
        "SCN-AGGREGATE-TIMEOUT",
        "SCN-COMMAND-TIMEOUT",
        "SCN-COMMAND-CANCELLED",
    }
)


def canonical_bytes(result: Mapping[str, Any]) -> bytes:
    return (
        json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def result_sha256(result: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(result)).hexdigest()


def write_result(result: Mapping[str, Any], path: str | Path) -> Path:
    from simplwin_fsio.evidence import write_evidence

    return write_evidence(path, canonical_bytes(result))


def build_result(
    *,
    run: Any,
    identity: Mapping[str, Any],
    identity_post: Mapping[str, Any],
    refusal: tuple[str, str] | None,
    abort: tuple[str, str] | None,
    restoration: Mapping[str, Any],
    snapshots: Sequence[Mapping[str, Any]],
    started_ms: int,
    ended_ms: int,
) -> dict[str, Any]:
    scenario: Scenario = run.scenario
    steps = [record.as_dict() for record in run.steps]
    reason_code, reason = (refusal or abort or (None, None))
    verdict = compute_verdict(
        scenario=scenario,
        steps=steps,
        restoration=restoration,
        identity_pre=identity,
        identity_post=identity_post,
        reason_code=reason_code,
    )
    return {
        "schema_version": RESULT_SCHEMA,
        "scenario": {
            "scenario_id": scenario.scenario_id,
            "revision": scenario.revision,
            "description": scenario.description,
            "sha256": scenario.sha256,
            "byte_length": scenario.byte_length,
            "step_count": len(scenario.steps),
        },
        "binding": {
            "source_sha256": scenario.source_sha256,
            "signals_sha256": scenario.signals_sha256,
            "project_sha256": scenario.project_sha256,
            "lock_sha256": scenario.lock_sha256,
            "target": scenario.target.as_dict(),
            "program": dict(identity) if identity else {"matched": None},
        },
        "post_identity": dict(identity_post) if identity_post else {"checked": False},
        "session": {
            "session_id": run.actor.session_id,
            "generation": run.actor.generation,
            "prompt": run.actor.prompt,
            "transcript_sha256": None,
        },
        "timing": {
            "started_ms": started_ms,
            "ended_ms": ended_ms,
            "duration_ms": max(0, ended_ms - started_ms),
        },
        "counts": {
            "commands_read": run.commands_read,
            "commands_written": run.commands_written,
            "observations": len(run.observations),
            "dropped_observations": run.dropped_observations,
            "steps_executed": len(steps),
        },
        "prestate": [
            {
                "signum": signum,
                "value": value,
                "established": signum not in run.unestablished_prestate,
                **run.unestablished_prestate.get(signum, {}),
            }
            for signum, value in sorted(run.prestate.items())
        ],
        "steps": steps,
        "snapshots": [dict(item) for item in snapshots],
        "restoration": dict(restoration),
        "verdict": verdict,
        "reason_code": reason_code,
        "reason": reason,
    }


def compute_verdict(
    *,
    scenario: Scenario,
    steps: Sequence[Mapping[str, Any]],
    restoration: Mapping[str, Any],
    identity_pre: Mapping[str, Any] | None = None,
    identity_post: Mapping[str, Any] | None = None,
    reason_code: str | None,
) -> str:
    if restoration.get("state") in ("incomplete", "not_attempted"):
        return "failed"
    if (
        identity_post is not None
        and isinstance(identity_pre, Mapping)
        and identity_pre.get("matched") is True
    ):
        if (
            not isinstance(identity_post, Mapping)
            or identity_post.get("checked") is not True
            or identity_post.get("matched") is not True
        ):
            return "failed"
    if reason_code in ABORT_CODES:
        return "aborted"
    if reason_code is not None and not steps:
        return "refused"
    if len(steps) != len(scenario.steps):
        return "failed"
    if not all(bool(step.get("passed")) for step in steps):
        return "failed"
    if reason_code is not None:
        return "failed"
    return "passed"


@dataclass(frozen=True)
class ReplayedResult:
    path: Path
    content_sha256: str
    result: Mapping[str, Any]
    recorded_verdict: str
    recomputed_verdict: str
    step_disagreements: tuple[Mapping[str, Any], ...]
    findings: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return not self.findings and not self.step_disagreements

    def report(self) -> dict[str, Any]:
        return {
            "result": str(self.path),
            "content_sha256": self.content_sha256,
            "scenario_id": self.result["scenario"]["scenario_id"],
            "scenario_sha256": self.result["scenario"]["sha256"],
            "target": self.result["binding"]["target"],
            "transcript_sha256": (self.result.get("session") or {}).get(
                "transcript_sha256"
            ),
            "pre_identity_matched": (self.result["binding"].get("program") or {}).get(
                "matched"
            ),
            "post_identity_checked": (self.result.get("post_identity") or {}).get(
                "checked", False
            ),
            "post_identity_matched": (self.result.get("post_identity") or {}).get(
                "matched"
            ),
            "recorded_verdict": self.recorded_verdict,
            "recomputed_verdict": self.recomputed_verdict,
            "verdict_agrees": self.recorded_verdict == self.recomputed_verdict,
            "steps_checked": len(self.result.get("steps", [])),
            "step_disagreements": list(self.step_disagreements),
            "restoration_state": self.result["restoration"]["state"],
            "findings": list(self.findings),
            "passed": self.passed,
            "offline": True,
        }


def load_result(path: str | Path) -> tuple[Path, str, dict[str, Any]]:
    """Verify a result's sidecar digest, then open it."""

    source = Path(path)
    sidecar = source.with_name(source.name + ".sha256")
    if not sidecar.is_file():
        raise ScenarioError(
            "SCN-RESULT-UNBOUND", f"no content-bound digest sidecar for {source}"
        )
    raw = source.read_bytes()
    recomputed = hashlib.sha256(raw).hexdigest()
    recorded = sidecar.read_text(encoding="utf-8").strip()
    if recomputed != recorded:
        raise ScenarioError(
            "SCN-RESULT-TAMPERED",
            f"result {source} digest mismatch: recorded={recorded} "
            f"recomputed={recomputed}",
        )
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScenarioError(
            "SCN-RESULT-MALFORMED", f"result {source} is not UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise ScenarioError("SCN-RESULT-MALFORMED", f"result {source} is not an object")
    if document.get("schema_version") != RESULT_SCHEMA:
        raise ScenarioError(
            "SCN-RESULT-MALFORMED",
            f"result {source} declares schema {document.get('schema_version')!r}, "
            f"expected {RESULT_SCHEMA!r}",
        )
    return source, recomputed, document


def replay_result(
    result_path: str | Path,
    scenario_path: str | Path,
    *,
    source_path: str | Path | None = None,
    vendor_sig_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
) -> ReplayedResult:
    path, digest, document = load_result(result_path)
    findings: list[str] = []

    scenario_bytes = Path(scenario_path).read_bytes()
    declared = document["scenario"]
    if hashlib.sha256(scenario_bytes).hexdigest() != declared.get("sha256"):
        raise ScenarioError(
            "SCN-RESULT-SCENARIO-MISMATCH",
            f"result {path} names scenario {str(declared.get('sha256'))[:12]}… but "
            f"{scenario_path} hashes to "
            f"{hashlib.sha256(scenario_bytes).hexdigest()[:12]}…",
        )
    scenario = parse_scenario(scenario_bytes, path=scenario_path)
    if (scenario.scenario_id, scenario.revision) != (
        declared.get("scenario_id"),
        declared.get("revision"),
    ):
        findings.append("the result's scenario name/revision disagrees with the document")

    binding = document.get("binding", {})
    if binding.get("source_sha256") != scenario.source_sha256:
        findings.append("the result's source binding disagrees with the scenario")
    if binding.get("signals_sha256") != scenario.signals_sha256:
        findings.append("the result's signal-contract binding disagrees with the scenario")
    if binding.get("target") != scenario.target.as_dict():
        findings.append("the result's target binding disagrees with the scenario")

    if vendor_sig_path is not None:
        if source_path is None:
            raise ScenarioError(
                "SCN-BINDING-MISSING",
                "--vendor-sig requires --source too, to bind the locked source digest",
            )
        contract = load_vendor_sig_contract(vendor_sig_path, source_path)
        if contract.sha256 != scenario.signals_sha256:
            findings.append(
                "the supplied vendor .sig no longer yields the signal contract the "
                "scenario binds"
            )
        if contract.source_sha256 != scenario.source_sha256:
            findings.append("the supplied locked source is not the source the scenario binds")
    elif source_path is not None:
        contract = load_contract(source_path)
        if contract.sha256 != scenario.signals_sha256:
            findings.append(
                "the supplied locked source no longer yields the signal contract "
                "the scenario binds"
            )
        if contract.source_sha256 != scenario.source_sha256:
            findings.append("the supplied locked source is not the source the scenario binds")
    else:
        contract = None

    findings.extend(_check_identity_binding(document, scenario))
    findings.extend(_check_timing(document))
    findings.extend(_check_transcript(document, transcript_path))

    steps = list(document.get("steps", []))
    disagreements: list[dict[str, Any]] = []
    recomputed_steps: list[dict[str, Any]] = []
    for position, record in enumerate(steps):
        if position >= len(scenario.steps):
            disagreements.append(
                {
                    "index": position,
                    "reason": "more steps recorded than the scenario declares",
                }
            )
            recomputed_steps.append({**record, "passed": False})
            continue
        step = scenario.steps[position]
        if (
            record.get("index") != step.index
            or record.get("name") != step.name
            or record.get("kind") != step.kind
        ):
            disagreements.append(
                {
                    "index": position,
                    "reason": "recorded step is not the scenario's step at this position",
                    "recorded": {
                        "index": record.get("index"),
                        "name": record.get("name"),
                        "kind": record.get("kind"),
                    },
                    "declared": {
                        "index": step.index,
                        "name": step.name,
                        "kind": step.kind,
                    },
                }
            )
            recomputed_steps.append({**record, "passed": False})
            continue
        recomputed, why = recompute_step(step, record, scenario)
        recomputed_steps.append({**record, "passed": recomputed})
        if recomputed != bool(record.get("passed")):
            disagreements.append(
                {
                    "index": position,
                    "name": step.name,
                    "kind": step.kind,
                    "recorded_passed": bool(record.get("passed")),
                    "recomputed_passed": recomputed,
                    "reason": why,
                }
            )

    recomputed_verdict = compute_verdict(
        scenario=scenario,
        steps=recomputed_steps,
        restoration=document.get("restoration", {}),
        identity_pre=(document.get("binding", {}).get("program") or {}),
        identity_post=document.get("post_identity"),
        reason_code=document.get("reason_code"),
    )
    recorded_verdict = str(document.get("verdict"))
    if recorded_verdict not in VERDICTS:
        findings.append(f"unknown recorded verdict {recorded_verdict!r}")
    if recorded_verdict != recomputed_verdict:
        findings.append(
            f"the recorded verdict {recorded_verdict!r} is not the verdict the "
            f"recorded observations produce ({recomputed_verdict!r})"
        )
    findings.extend(_check_restoration(document))

    return ReplayedResult(
        path=path,
        content_sha256=digest,
        result=document,
        recorded_verdict=recorded_verdict,
        recomputed_verdict=recomputed_verdict,
        step_disagreements=tuple(disagreements),
        findings=tuple(findings),
    )


def _check_identity_record(
    record: Mapping[str, Any], declared: Mapping[str, str], *, label: str
) -> list[str]:
    fields = record.get("fields")
    if not isinstance(fields, list):
        return [f"the result records no usable {label} identity fields"]
    findings: list[str] = []
    if len(fields) != len(declared):
        findings.append(f"the result records a different number of {label} identity fields")
    seen: set[str] = set()
    for item in fields:
        if not isinstance(item, Mapping):
            findings.append(f"the result records a malformed {label} identity field")
            continue
        name = item.get("field")
        if name not in declared:
            findings.append(
                f"the result records {label} identity field {name!r}, which the "
                "scenario does not bind"
            )
            continue
        if name in seen:
            findings.append(f"the result records {label} identity field {name!r} twice")
            continue
        seen.add(name)
        expected_digest = hashlib.sha256(declared[name].encode("utf-8")).hexdigest()
        should_match = item.get("observed_sha256") == expected_digest
        if bool(item.get("matched")) != should_match:
            findings.append(
                f"{label} identity field {name!r} records matched={item.get('matched')} "
                "but its recorded observation digest says otherwise"
            )
    missing = set(declared).difference(seen)
    if missing:
        findings.append(f"the result omits {label} identity fields: {sorted(missing)!r}")
    overall = not missing and len(seen) == len(fields) and all(
        item.get("matched") is True for item in fields if isinstance(item, Mapping)
    )
    if bool(record.get("matched")) != overall:
        findings.append(f"the recorded {label} program-identity verdict disagrees with its own fields")
    return findings


def _check_identity_binding(document: Mapping[str, Any], scenario: Scenario) -> list[str]:
    declared = dict(scenario.identity_fields)
    binding = document.get("binding") or {}
    if not isinstance(binding, Mapping):
        return ["the result records no usable program binding"]
    program = binding.get("program") or {}
    if not isinstance(program, Mapping):
        return ["the result records no usable pre-connection identity"]
    findings = _check_identity_record(program, declared, label="pre-connection")

    post = document.get("post_identity")
    if post is None:
        return findings
    if not isinstance(post, Mapping):
        findings.append("the result records no usable post-connection identity")
    elif post.get("checked") is True:
        findings.extend(_check_identity_record(post, declared, label="post-connection"))
    elif program.get("matched") is True:
        findings.append(
            "the pre-connection identity matched but the result never checked "
            "identity again before closing the connection"
        )
    return findings


def _check_transcript(
    document: Mapping[str, Any], transcript_path: str | Path | None
) -> list[str]:
    """Replay the transcript's own sequence and sidecar checks before trusting its digest."""

    if transcript_path is None:
        return []
    recorded = (document.get("session") or {}).get("transcript_sha256")
    if not recorded:
        return [
            "a transcript was supplied but the result binds no transcript digest to "
            "check it against"
        ]
    from simplwin_session import transcript as session_transcript

    try:
        replayed = session_transcript.replay(transcript_path)
    except session_transcript.TranscriptError as exc:
        return [f"the supplied transcript is not a trustworthy transcript: {exc}"]
    if replayed.content_sha256 != recorded:
        return [
            "the supplied transcript is not the session this result was produced by "
            f"(binds {str(recorded)[:12]}…, supplied {replayed.content_sha256[:12]}…)"
        ]
    return []


def _check_timing(document: Mapping[str, Any]) -> list[str]:
    findings: list[str] = []
    previous = None
    for position, record in enumerate(document.get("steps", [])):
        started = record.get("started_ms")
        ended = record.get("ended_ms")
        if not isinstance(started, int) or not isinstance(ended, int):
            findings.append(f"step {position} lacks integer timing")
            continue
        if ended < started:
            findings.append(f"step {position} ends before it starts")
        if previous is not None and started < previous:
            findings.append(f"step {position} starts before the previous step ended")
        previous = ended
    timing = document.get("timing", {})
    if not isinstance(timing.get("started_ms"), int) or not isinstance(
        timing.get("ended_ms"), int
    ):
        findings.append("the run's own timing is not recorded as integers")
    return findings


def _check_restoration(document: Mapping[str, Any]) -> list[str]:
    restoration = document.get("restoration") or {}
    state = restoration.get("state")
    if state not in ("complete", "incomplete", "not_required", "not_attempted"):
        return [f"unknown restoration state {state!r}"]
    findings: list[str] = []
    unrestored = restoration.get("unrestored") or []
    verification = restoration.get("verification") or {}
    differing = verification.get("differing") or []
    complete = not unrestored and not differing
    if state == "complete" and not complete:
        findings.append(
            "restoration claims to be complete while recording unrestored or "
            "differing signals"
        )
    if state == "incomplete" and complete:
        findings.append(
            "restoration claims to be incomplete while recording nothing unrestored"
        )
    for record in restoration.get("restored") or []:
        if record.get("reread") != record.get("target"):
            findings.append(
                f"signal {record.get('signum')} is listed as restored but its "
                "recorded re-read is not its recorded target"
            )
    return findings


def recompute_step(
    step: Step, record: Mapping[str, Any], scenario: Scenario
) -> tuple[bool, str]:
    from .engine import _sequence_cursor

    if record.get("error_code"):
        return False, f"the step recorded {record['error_code']}"

    if step.kind in ("snapshot", "sleep"):
        if step.kind == "snapshot":
            values = record.get("values")
            if not isinstance(values, list) or len(values) != len(scenario.snapshot):
                return False, "the snapshot did not record one value per declared signal"
        return True, "no assertion"

    if step.kind == "stimulus":
        signal = step.signal or {}
        expected = normalize_value(
            str(signal.get("type")), step.value, where=f"step {step.name!r}"
        )
        if record.get("signum") != signal.get("signum"):
            return False, "the record names a different signum than the scenario"
        if record.get("reread") == expected:
            return True, "the independent re-read must equal the value written"
        if str(signal.get("type")) != "serial":
            return False, "the independent re-read must equal the value written"
        window = _window(record)
        seen = [
            item
            for item in record.get("observations") or []
            if item.get("signum") == signal.get("signum") and _within(item, window)
        ]
        return (
            any(item.get("value") == expected for item in seen),
            "a serial write the re-read cannot answer must be carried by an "
            "observation of that signal inside the step's own window",
        )

    if step.kind == "assert_exact":
        signal = step.signal or {}
        expected = normalize_value(
            str(signal.get("type")), step.value, where=f"step {step.name!r}"
        )
        if record.get("signum") != signal.get("signum"):
            return False, "the record names a different signum than the scenario"
        return record.get("observed") == expected, "the read must equal the expectation"

    if step.kind == "assert_eventual":
        signal = step.signal or {}
        expected = normalize_value(
            str(signal.get("type")), step.value, where=f"step {step.name!r}"
        )
        window = _window(record)
        seen = [
            item
            for item in record.get("observations") or []
            if item.get("signum") == signal.get("signum") and _within(item, window)
        ]
        return (
            any(item.get("value") == expected for item in seen),
            "some observation in the window must carry the expected value",
        )

    if step.kind == "assert_never":
        signal = step.signal or {}
        forbidden = normalize_value(
            str(signal.get("type")), step.value, where=f"step {step.name!r}"
        )
        window = _window(record)
        seen = [
            item
            for item in record.get("observations") or []
            if item.get("signum") == signal.get("signum") and _within(item, window)
        ]
        return (
            not any(item.get("value") == forbidden for item in seen)
            and record.get("final_read") != forbidden,
            "no observation in the window may carry the forbidden value, and the "
            "final read must not carry it either",
        )

    expected_pairs: list[tuple[int, Any]] = []
    for item in step.observations:
        signal = item["signal"]
        expected_pairs.append(
            (
                int(signal["signum"]),
                normalize_value(
                    str(signal["type"]), item["value"], where=f"step {step.name!r}"
                ),
            )
        )
    window = _window(record)
    observed = [
        (int(item.get("signum", -1)), item.get("value"))
        for item in record.get("observations") or []
        if _within(item, window)
    ]
    return (
        _sequence_cursor(observed, expected_pairs) >= len(expected_pairs),
        "the declared observations must appear in the declared order",
    )


def _window(record: Mapping[str, Any]) -> tuple[int | None, int | None]:
    start = record.get("window_start_ms")
    end = record.get("window_end_ms")
    return (
        start if isinstance(start, int) else None,
        end if isinstance(end, int) else None,
    )


def _within(item: Mapping[str, Any], window: tuple[int | None, int | None]) -> bool:
    start, end = window
    elapsed = item.get("elapsed_ms")
    if not isinstance(elapsed, int):
        return False
    if start is not None and elapsed < start:
        return False
    if end is not None and elapsed > end:
        return False
    return True


__all__ = [
    "ABORT_CODES",
    "RESULT_SCHEMA",
    "ReplayedResult",
    "build_result",
    "canonical_bytes",
    "compute_verdict",
    "load_result",
    "recompute_step",
    "replay_result",
    "result_sha256",
    "write_result",
]
