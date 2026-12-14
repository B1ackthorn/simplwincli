"""Live grading and offline replay derive the verdict from the same recorded gates."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

ATTESTATION_SCHEMA = "simplwin.processor-transaction-attestation/v1"

# Omitting a gate must fail grading just as recording its failure does.
REQUIRED_GATES = (
    "bind",
    "preflight",
    "preserve",
    "staged_digest",
    "deploy",
    "scenario",
    "restore",
    "poststate",
    "independent_verification",
    "commands",
    "cleanup",
)

# A precondition refusal can fail binding but still has to prove the target was left untouched.
REFUSAL_GATES = ("preflight", "poststate", "commands", "cleanup")

MAX_ATTESTATION_BYTES = 4 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def build_attestation(
    *,
    binding: Mapping[str, Any],
    inputs: Mapping[str, Any],
    session: Mapping[str, Any],
    gates: Mapping[str, Any],
    phases: Sequence[Mapping[str, Any]],
    reason_code: str | None,
    refused_before_mutation: bool = False,
    error: str | None = None,
) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA,
        "attested_at": _now(),
        "transaction": dict(binding),
        "inputs": dict(inputs),
        "session": dict(session),
        "phases": [dict(phase) for phase in phases],
        "gates": {name: dict(value) for name, value in gates.items()},
        "reason_code": reason_code,
        "refused_before_mutation": bool(refused_before_mutation),
    }
    if error:
        document["error"] = error
    verdict, findings = grade_attestation(document)
    document["verdict"] = verdict
    document["grading_findings"] = findings
    return document


def signals_left_untouched(state: Any, commands_written: Any, restored: Any) -> bool:
    """A scenario that wrote no signal has nothing to put back."""
    return state == "not_required" and commands_written == 0 and restored == 0


def grade_attestation(document: Mapping[str, Any]) -> tuple[str, list[str]]:
    """Grade the recorded gates without trusting the attestation's verdict."""

    findings: list[str] = []
    gates = document.get("gates")
    if not isinstance(gates, dict):
        return "failed", ["the attestation records no gates"]
    session = document.get("session")
    session = session if isinstance(session, dict) else {}
    reason_code = document.get("reason_code")

    def gate(name: str) -> Mapping[str, Any]:
        value = gates.get(name)
        return value if isinstance(value, Mapping) else {}

    refused = document.get("refused_before_mutation") is True

    required = REFUSAL_GATES if refused else REQUIRED_GATES
    for name in required:
        if name not in gates:
            findings.append(f"gate {name!r} is absent from the attestation")
        elif gate(name).get("passed") is not True:
            findings.append(f"gate {name!r} did not pass")

    if session.get("transport_opens") != 1:
        findings.append(
            "the run did not span exactly one physical connection "
            f"(transport_opens={session.get('transport_opens')!r})"
        )
    if session.get("generation") != 0:
        findings.append(
            "the session was replaced mid-transaction "
            f"(generation={session.get('generation')!r})"
        )
    if not refused:
        if not isinstance(session.get("sftp_channels"), int) or session["sftp_channels"] < 1:
            findings.append("no file subchannel was opened on the owned connection")
    if session.get("owner_released") is not True:
        findings.append("the in-process owner was not released")
    if session.get("lease_released") is not True:
        findings.append("the target lease was not released")

    if refused:
        restore = gate("restore")
        if restore.get("attempted") is not False and restore.get(
            "incumbent_verified"
        ) is not True:
            findings.append(
                "the run claims it refused before mutating, but its restore gate "
                "says otherwise"
            )
        if reason_code is None:
            findings.append("a refusal with no reason code is not a refusal")
    else:
        binding = document.get("transaction")
        empty = isinstance(binding, Mapping) and binding.get("incumbent") == {"state": "empty"}
        if gate("bind").get("policy_identity_matches") is not True:
            findings.append("the target policy identity was not verified")
        for name, staged in (("candidate", gate("staged_digest")),
                             ("rollback", gate("restore").get("staged_digest"))):
            if empty and name == "rollback":
                continue
            if (not isinstance(staged, Mapping) or staged.get("passed") is not True
                    or staged.get("files_checked") != 1 or staged.get("extra_archive_count") != 0
                    or staged.get("files_with_a_different_digest") != 0
                    or (empty and staged.get("slot_entry_count") != 1)):
                findings.append(f"the staged {name} digest was not verified")
        if empty:
            if gate("preserve").get("slot_unregistered") is not True or gate("preserve").get("files") != 0:
                findings.append("the empty slot prestate was not verified")
            if (gate("restore").get("unregistered") is not True or gate("restore").get("no_slot_process") is not True
                    or gate("independent_verification").get("slot_entry_count") != 0):
                findings.append("the empty slot was not independently verified after restoration")
        scenario = gate("scenario")
        if scenario.get("verdict") != "passed":
            findings.append(f"the scenario verdict was {scenario.get('verdict')!r}")
        if scenario.get("restoration_state") != "complete" and not signals_left_untouched(
            scenario.get("restoration_state"), scenario.get("commands_written"), scenario.get("restored_signal_count")
        ):
            findings.append(
                f"scenario restoration was {scenario.get('restoration_state')!r}"
            )
        if scenario.get("program_identity_matched") is not True:
            findings.append("the loaded program did not match the identity the scenario binds")
        restore = gate("restore")
        if restore.get("incumbent_verified") is not True:
            findings.append("the incumbent was not verified back in the slot")
        independent = gate("independent_verification")
        if independent.get("passed") is not True:
            findings.append("the independent slot verification did not pass")
        poststate = gate("poststate")
        if poststate.get("identity_equal") is not True:
            findings.append("the target's identity reads were not equal afterwards")

    if refused:
        verdict = "refused" if not findings else "failed"
    elif findings or reason_code is not None or document.get("error"):
        verdict = "failed"
    else:
        verdict = "passed"
    return verdict, findings


def replayed_identity(document: Mapping[str, Any]) -> dict[str, Any]:
    transaction = document.get("transaction")
    transaction = transaction if isinstance(transaction, Mapping) else {}
    target = transaction.get("target")
    target = target if isinstance(target, Mapping) else {}
    scenario = transaction.get("scenario")
    scenario = scenario if isinstance(scenario, Mapping) else {}
    return {
        "transaction_id": transaction.get("transaction_id"),
        "transaction_revision": transaction.get("revision"),
        "transaction_sha256": transaction.get("transaction_sha256"),
        "scenario_id": scenario.get("scenario_id"),
        "target": {
            "host": target.get("host"),
            "port": target.get("port"),
            "slot": target.get("slot"),
        },
    }


class AttestationReplay:
    def __init__(
        self,
        *,
        path: str,
        content_sha256: str,
        recorded_verdict: Any,
        recomputed_verdict: str,
        findings: Sequence[str],
        scenario_replay: Mapping[str, Any] | None,
        identity: Mapping[str, Any] | None = None,
    ) -> None:
        self.path = path
        self.content_sha256 = content_sha256
        self.recorded_verdict = recorded_verdict
        self.recomputed_verdict = recomputed_verdict
        self.findings = list(findings)
        self.scenario_replay = dict(scenario_replay) if scenario_replay else None
        self.identity = dict(identity) if identity else {}

    @property
    def verdict_agrees(self) -> bool:
        return self.recorded_verdict == self.recomputed_verdict

    @property
    def passed(self) -> bool:
        return (
            self.verdict_agrees
            and not self.findings
            and self.recomputed_verdict == "passed"
            and (self.scenario_replay is None or bool(self.scenario_replay.get("passed")))
        )

    def report(self) -> dict[str, Any]:
        return {
            "schema_version": ATTESTATION_SCHEMA,
            "attestation": self.path,
            "attestation_sha256": self.content_sha256,
            **self.identity,
            "recorded_verdict": self.recorded_verdict,
            "recomputed_verdict": self.recomputed_verdict,
            "verdict_agrees": self.verdict_agrees,
            "findings": self.findings,
            "scenario_replay": self.scenario_replay,
            "passed": self.passed,
            "offline": True,
        }


def load_attestation(path: str | Path) -> tuple[dict[str, Any], str]:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise ValueError("an attestation must be a regular non-symlink file")
    raw = candidate.read_bytes()
    if not raw or len(raw) > MAX_ATTESTATION_BYTES:
        raise ValueError(f"an attestation must be from 1 to {MAX_ATTESTATION_BYTES} bytes")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != ATTESTATION_SCHEMA:
        raise ValueError(f"not a {ATTESTATION_SCHEMA} document")
    return value, hashlib.sha256(raw).hexdigest()


def write_attestation(document: Mapping[str, Any], path: str | Path) -> Path:
    from simplwin_fsio.evidence import write_evidence

    return write_evidence(path, (json.dumps(document, indent=2, sort_keys=True) + "\n").encode())


def replay_attestation(
    path: str | Path,
    *,
    scenario_path: str | Path | None = None,
    source_path: str | Path | None = None,
    result_path: str | Path | None = None,
) -> AttestationReplay:
    document, content_sha256 = load_attestation(path)
    recomputed, findings = grade_attestation(document)
    findings = list(findings)

    scenario_replay: dict[str, Any] | None = None
    if result_path is not None:
        if scenario_path is None:
            raise ValueError("replaying the scenario result also needs its scenario")
        from simplwin_scenario.result import replay_result

        recorded_digest = (
            document.get("gates", {}).get("scenario", {}).get("result_sha256")
        )
        measured = hashlib.sha256(Path(result_path).read_bytes()).hexdigest()
        if recorded_digest and measured != recorded_digest:
            findings.append(
                "the supplied scenario result is not the one this attestation binds"
            )
        try:
            replayed = replay_result(
                result_path, scenario_path, source_path=source_path, transcript_path=None
            )
        except Exception as exc:  # noqa: BLE001 - an unreadable result is a finding
            scenario_replay = {"passed": False, "error": f"{type(exc).__name__}: {exc}"}
            findings.append(f"the scenario result could not be replayed: {exc}")
        else:
            scenario_replay = replayed.report()
            if not replayed.passed:
                findings.append(
                    "the scenario result did not replay to its recorded verdict"
                )

    return AttestationReplay(
        path=str(path),
        content_sha256=content_sha256,
        recorded_verdict=document.get("verdict"),
        recomputed_verdict=recomputed,
        findings=findings,
        scenario_replay=scenario_replay,
        identity=replayed_identity(document),
    )
