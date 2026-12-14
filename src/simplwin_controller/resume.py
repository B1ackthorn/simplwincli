"""Bounded offline context from selected source and a retained transaction."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from smw_parser.bounded_io import read_bounded
from simplwin_scenario.result import VERDICTS as SCENARIO_VERDICTS
from simplwin_transaction.attestation import (
    ATTESTATION_SCHEMA,
    MAX_ATTESTATION_BYTES,
    REQUIRED_GATES,
    grade_attestation,
)

from .discovery import canonical_size, program_inspection


SCHEMA_VERSION = "simplwin.program-resume-context/v1"
MAX_CANONICAL_BYTES = 8 * 1024
MAX_RECEIPT_BYTES = MAX_ATTESTATION_BYTES
REFUSAL_CODES = frozenset({
    "resume-reference-invalid",
    "resume-receipt-invalid",
    "resume-source-invalid",
    "resume-source-identity-mismatch",
    "resume-context-too-large",
})
_VERDICTS = {"passed", "failed", "refused"}
_RESTORATION_STATES = {"complete", "incomplete", "not_required", "not_attempted"}
_CURRENT_FIELDS = (
    "installed_source",
    "installed_package",
    "active_operation_owner",
    "topology",
    "owner_tested_functions",
    "known_faults",
    "fault_inventory_completeness",
)


class ResumeContextError(ValueError):
    """A stable refusal containing no source or receipt-controlled text."""


def _invalid() -> None:
    raise ResumeContextError("resume-receipt-invalid")


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        _invalid()
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _invalid()
        result[key] = value
    return result


def _digest(value: Any, *, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        _invalid()
    return value


def _boolean(value: Any) -> bool | None:
    if value is not None and type(value) is not bool:
        _invalid()
    return value


def _integer(value: Any, *, maximum: int = 1_000_000_000) -> int | None:
    if value is not None and (type(value) is not int or not 0 <= value <= maximum):
        _invalid()
    return value


def _enum(value: Any, allowed: set[str]) -> str | None:
    if value is not None and (not isinstance(value, str) or value not in allowed):
        _invalid()
    return value


def _path(value: Any, suffix: str) -> Path:
    if not isinstance(value, (str, Path)):
        raise ResumeContextError("resume-reference-invalid")
    path = Path(value).absolute()
    if path.suffix.casefold() != suffix or path.is_symlink() or not path.is_file():
        raise ResumeContextError("resume-reference-invalid")
    return path


def _timestamp(value: Any) -> str:
    if not isinstance(value, str) or re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
        value,
    ) is None:
        _invalid()
    return datetime.fromisoformat(value).astimezone(timezone.utc).isoformat()


def _recorded_context(path: Path, source_sha256: str) -> dict[str, Any]:
    try:
        raw = read_bounded(path, maximum=MAX_RECEIPT_BYTES)
        document = _object(json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=lambda value: _invalid(),
        ))
        if document.get("schema_version") != ATTESTATION_SCHEMA:
            _invalid()
        transaction = _object(document.get("transaction"))
        if transaction.get("schema_version") != "simplwin.processor-transaction/v1":
            _invalid()
        candidate = _object(transaction.get("candidate"))
        inputs = _object(document.get("inputs"))
        scenario = _object(transaction.get("scenario"))
        source_digests = [
            _digest(value.get("source_sha256"))
            for value in (candidate, inputs, scenario)
        ]
        if any(value != source_sha256 for value in source_digests):
            raise ResumeContextError("resume-source-identity-mismatch")

        package = _object(candidate.get("package"))
        package_sha256 = _digest(package.get("sha256"))
        if _digest(inputs.get("package_sha256")) != package_sha256:
            _invalid()
        identities = {}
        for key in ("build_result_sha256", "project_sha256", "lock_sha256"):
            optional = key != "build_result_sha256"
            value = _digest(candidate.get(key), optional=optional)
            if _digest(inputs.get(key), optional=optional) != value:
                _invalid()
            identities[key] = value

        gates = _object(document.get("gates"))
        session = _object(document.get("session"))
        projected_gates = {}
        for name in REQUIRED_GATES:
            if name in gates:
                projected_gates[name] = {"passed": _boolean(_object(gates[name]).get("passed"))}
        for gate_name, fields in (
            ("bind", ("policy_identity_matches",)),
            ("preserve", ("slot_unregistered",)),
            ("restore", ("attempted", "incumbent_verified", "unregistered", "no_slot_process")),
            ("poststate", ("identity_equal",)),
            ("scenario", ("program_identity_matched",)),
        ):
            if gate_name in gates:
                for field in fields:
                    projected_gates[gate_name][field] = _boolean(gates[gate_name].get(field))
        for name, fields in (
            ("scenario", ("commands_written", "restored_signal_count")),
            ("preserve", ("files",)),
            ("independent_verification", ("slot_entry_count",)),
        ):
            if name in gates:
                for field in fields:
                    if field in gates[name]:
                        projected_gates[name][field] = _integer(gates[name][field])
        for source, destination in ((gates, projected_gates), (gates.get("restore", {}), projected_gates.get("restore", {}))):
            if "staged_digest" in source:
                staged = _object(source["staged_digest"])
                destination["staged_digest"] = {
                    "passed": _boolean(staged.get("passed")),
                    **{key: _integer(staged.get(key)) for key in (
                        "files_checked", "extra_archive_count", "files_with_a_different_digest", "slot_entry_count",
                    )},
                }
        if "scenario" in gates:
            projected_gates["scenario"].update(
                verdict=_enum(gates["scenario"].get("verdict"), set(SCENARIO_VERDICTS)),
                restoration_state=_enum(
                    gates["scenario"].get("restoration_state"), _RESTORATION_STATES
                ),
            )
        projected_session = {
            key: _integer(session.get(key))
            for key in ("transport_opens", "generation", "sftp_channels")
        }
        projected_session.update({
            key: _boolean(session.get(key))
            for key in ("owner_released", "lease_released")
        })
        refused = _boolean(document.get("refused_before_mutation"))
        recorded_verdict = _enum(document.get("verdict"), _VERDICTS)
        if refused is None or recorded_verdict is None:
            _invalid()
        for field in ("reason_code", "error"):
            if document.get(field) is not None and not isinstance(document[field], str):
                _invalid()
        sanitized = {
            "gates": projected_gates,
            "transaction": {"incumbent": {"state": "empty"} if transaction.get("incumbent") == {"state": "empty"} else {}},
            "session": projected_session,
            "refused_before_mutation": refused,
            "reason_code": "recorded-reason" if document.get("reason_code") is not None else None,
            "error": "recorded-error" if document.get("error") else None,
        }
        recomputed, findings = grade_attestation(sanitized)
        target = _object(transaction.get("target"))
        slot = _integer(target.get("slot"), maximum=500)
        if slot is None or slot < 1:
            _invalid()
        return {
            "evidence": "retained-unsigned-record",
            "operation": "same-target-candidate-trial-and-restore",
            "receipt_sha256": sha256(raw).hexdigest(),
            "attested_at": _timestamp(document.get("attested_at")),
            "transaction_sha256": _digest(transaction.get("transaction_sha256")),
            "candidate": {"source_sha256": source_sha256, "package_sha256": package_sha256, **identities},
            "target": {"host_key_sha256": _digest(target.get("host_key_sha256")), "slot": slot},
            "gates": projected_gates,
            "missing_gates": [name for name in REQUIRED_GATES if name not in projected_gates],
            "unpassed_gates": [name for name, value in projected_gates.items() if value["passed"] is not True],
            "session": projected_session,
            "recorded_verdict": recorded_verdict,
            "recomputed_verdict": recomputed,
            "verdict_agrees": recorded_verdict == recomputed,
            "grading_issue_count": len(findings),
            "recorded_fault_indicator": bool(document.get("reason_code") is not None or document.get("error")),
            "refused_before_mutation": refused,
            "scenario_result_replayed": False,
            "independently_observed_now": False,
        }
    except ResumeContextError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
        raise ResumeContextError("resume-receipt-invalid") from None


def resume_context(source: str | Path, receipt: str | Path | None = None) -> dict[str, Any]:
    """Project authorized files; paths and authority are supplied by the caller."""

    try:
        path = _path(source, ".smw")
        _rows, summary, snapshot, _query = program_inspection(path, "summary", None, None)
        if summary["counts"]["raw_blocks"] < 1:
            raise ResumeContextError("resume-source-invalid")
        source_sha256 = summary["source_sha256"]
        recorded = _recorded_context(_path(receipt, ".json"), source_sha256) if receipt is not None else None
        gaps = ["current-state-not-observed", "no-action-authority-inferred"]
        if recorded is None:
            gaps.append("retained-receipt-not-supplied")
        else:
            gaps.extend(("receipt-facts-not-independently-verified", "scenario-result-not-replayed"))
            if not recorded["verdict_agrees"] or recorded["recomputed_verdict"] != "passed":
                gaps.append("recorded-transaction-does-not-establish-success")
        report = {
            "schema_version": SCHEMA_VERSION,
            "offline": True,
            "selected_source": {
                "sha256": source_sha256,
                "inspection_snapshot_sha256": snapshot,
                "counts": summary["counts"],
                "role": "recorded-candidate" if recorded else "selected-source-only",
            },
            "recorded": recorded,
            "current_state": {key: {"status": "unknown", "reason": "not-observed-offline"} for key in _CURRENT_FIELDS},
            "unresolved_evidence": gaps,
            "next_safe_action": {
                "kind": "inspect-selected-source-offline",
                "tool": "program_inspection_page",
                "section": "summary",
                "live_action_authority": "not-inferred",
            },
            "limits": [
                "Recorded restore and owner release are historical claims only.",
                "Receipt consistency does not establish current installation or runtime correctness.",
                "No cross-device recovery or fresh-client live operation status is provided.",
            ],
        }
        if canonical_size(report) > MAX_CANONICAL_BYTES:
            raise ResumeContextError("resume-context-too-large")
        return report
    except ResumeContextError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ResumeContextError("resume-source-invalid") from None
