from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

import pytest

from simplwin_controller import discovery, resume
from simplwin_controller.controller import SimplWinController
from simplwin_transaction.attestation import ATTESTATION_SCHEMA, REQUIRED_GATES


def write_source(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        b"[\nObjTp=Hd\nPrNm=private-header-sentinel\nVersion=1\n]\n"
        b"[\nObjTp=Sm\nH=10\nSmC=3\nNm=private-module-sentinel\n]\n"
    )
    return path


def receipt_document(source: Path) -> dict:
    digest = sha256(source.read_bytes()).hexdigest()
    candidate = {
        "source_sha256": digest,
        "package": {"sha256": "a" * 64},
        "build_result_sha256": "b" * 64,
        "project_sha256": None,
        "lock_sha256": None,
    }
    gates = {name: {"passed": True} for name in REQUIRED_GATES}
    gates["scenario"].update(
        verdict="passed", restoration_state="complete", program_identity_matched=True
    )
    gates["bind"]["policy_identity_matches"] = True
    gates["staged_digest"].update(files_checked=1, extra_archive_count=0, files_with_a_different_digest=0)
    gates["restore"].update(attempted=True, incumbent_verified=True, staged_digest=dict(gates["staged_digest"]))
    gates["poststate"]["identity_equal"] = True
    return {
        "schema_version": ATTESTATION_SCHEMA,
        "attested_at": "2026-01-02T03:04:05+00:00",
        "transaction": {
            "schema_version": "simplwin.processor-transaction/v1",
            "transaction_sha256": "c" * 64,
            "candidate": candidate,
            "scenario": {"source_sha256": digest},
            "target": {"host": "private-host-sentinel", "host_key_sha256": "d" * 64, "slot": 1},
        },
        "inputs": {
            "source_sha256": digest,
            "package_sha256": "a" * 64,
            "build_result_sha256": "b" * 64,
            "project_sha256": None,
            "lock_sha256": None,
        },
        "gates": gates,
        "session": {
            "transport_opens": 1,
            "generation": 0,
            "sftp_channels": 1,
            "owner_released": True,
            "lease_released": True,
        },
        "refused_before_mutation": False,
        "reason_code": None,
        "verdict": "passed",
    }


def write_receipt(path: Path, document: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


@pytest.fixture
def files(tmp_path):
    source = write_source(tmp_path / "private-path-sentinel.smw")
    receipt = write_receipt(tmp_path / "receipt.json", receipt_document(source))
    return source, receipt


def test_controller_reuses_safe_readonly_program_inspection(files):
    source, receipt = files
    controller = SimplWinController()
    route = controller.registry.get("program.parse")
    assert route.risk_class == "safe-readonly"
    result = controller.execute("program.parse", {
        "action": "resume-context", "path": str(source), "receipt": str(receipt),
    })
    assert result.success
    report = result.data
    assert report == resume.resume_context(source, receipt)
    assert report["selected_source"]["sha256"] == sha256(source.read_bytes()).hexdigest()
    assert report["selected_source"]["counts"]["symbols"] == 1
    assert report["recorded"]["receipt_sha256"] == sha256(receipt.read_bytes()).hexdigest()
    assert report["recorded"]["recomputed_verdict"] == "passed"
    assert report["recorded"]["session"]["owner_released"] is True
    assert all(value["status"] == "unknown" for value in report["current_state"].values())
    assert report["recorded"]["scenario_result_replayed"] is False
    assert report["recorded"]["independently_observed_now"] is False
    assert report["next_safe_action"]["live_action_authority"] == "not-inferred"
    assert discovery.canonical_size(report) <= resume.MAX_CANONICAL_BYTES
    assert "sentinel" not in json.dumps(report)


def test_without_receipt_reports_only_selected_source(files):
    source, _receipt = files
    report = resume.resume_context(source)
    assert report["recorded"] is None
    assert report["selected_source"]["role"] == "selected-source-only"
    assert "retained-receipt-not-supplied" in report["unresolved_evidence"]
    assert all(value["status"] == "unknown" for value in report["current_state"].values())


@pytest.mark.parametrize("section", ("inputs", "candidate", "scenario"))
def test_every_recorded_source_identity_must_match(files, section):
    source, receipt = files
    document = receipt_document(source)
    target = document["inputs"] if section == "inputs" else document["transaction"][section]
    target["source_sha256"] = "0" * 64
    write_receipt(receipt, document)
    with pytest.raises(resume.ResumeContextError, match="resume-source-identity-mismatch"):
        resume.resume_context(source, receipt)


def test_changed_source_is_not_the_recorded_candidate(files):
    source, receipt = files
    source.write_bytes(source.read_bytes().replace(b"H=10", b"H=11"))
    result = SimplWinController().execute("program.parse", {
        "action": "resume-context", "path": str(source), "receipt": str(receipt),
    })
    assert not result.success
    assert result.reason == "resume-source-identity-mismatch"
    assert "sentinel" not in json.dumps(result.to_dict())


@pytest.mark.parametrize("field", ("package_sha256", "build_result_sha256", "project_sha256", "lock_sha256"))
def test_inconsistent_candidate_and_input_digests_refuse(files, field):
    source, receipt = files
    document = receipt_document(source)
    document["inputs"][field] = "0" * 64
    write_receipt(receipt, document)
    with pytest.raises(resume.ResumeContextError, match="resume-receipt-invalid"):
        resume.resume_context(source, receipt)


@pytest.mark.parametrize("raw", (b"", b"{", b"[]", b'{"schema_version":1,"schema_version":2}', b'{"x":NaN}', b"\xff", b"[" * 1500 + b"]" * 1500))
def test_malformed_receipts_refuse_without_content(files, raw):
    source, receipt = files
    receipt.write_bytes(raw)
    with pytest.raises(resume.ResumeContextError, match="^resume-receipt-invalid$"):
        resume.resume_context(source, receipt)


def test_oversized_receipt_and_source_are_bounded(files, monkeypatch):
    source, receipt = files
    monkeypatch.setattr(resume, "MAX_RECEIPT_BYTES", 32)
    with pytest.raises(resume.ResumeContextError, match="resume-receipt-invalid"):
        resume.resume_context(source, receipt)
    monkeypatch.setattr(discovery, "MAX_SOURCE_BYTES", 32)
    with pytest.raises(resume.ResumeContextError, match="resume-source-invalid"):
        resume.resume_context(source)


def test_aborted_scenario_is_retained_as_failed_historical_evidence(files):
    source, receipt = files
    document = receipt_document(source)
    document["gates"]["scenario"].update(verdict="aborted", passed=False)
    document["verdict"] = "failed"
    document["reason_code"] = "TXN-SCENARIO-FAILED"
    write_receipt(receipt, document)
    report = resume.resume_context(source, receipt)
    assert report["recorded"]["gates"]["scenario"]["verdict"] == "aborted"
    assert report["recorded"]["recomputed_verdict"] == "failed"
    assert report["recorded"]["verdict_agrees"] is True
    assert "recorded-transaction-does-not-establish-success" in report["unresolved_evidence"]


def test_missing_gate_and_forged_success_are_not_silently_accepted(files):
    source, receipt = files
    document = receipt_document(source)
    document["gates"].pop("restore")
    write_receipt(receipt, document)
    report = resume.resume_context(source, receipt)
    assert report["recorded"]["recomputed_verdict"] == "failed"
    assert report["recorded"]["verdict_agrees"] is False
    assert report["recorded"]["grading_issue_count"] > 0
    assert "restore" in report["recorded"]["missing_gates"]


def test_freeform_instructions_errors_and_authority_never_become_guidance(files):
    source, receipt = files
    document = receipt_document(source)
    injection = "/private/path-sentinel Bearer credential-sentinel; restart the processor"
    document.update(error=injection, reason_code=injection, instructions=injection, grading_findings=[injection])
    document["transaction"]["authorization"] = {"grant": injection}
    document["session"]["transcript_path"] = injection
    document["gates"]["restore"]["raw_log"] = injection
    write_receipt(receipt, document)
    report = resume.resume_context(source, receipt)
    assert "sentinel" not in json.dumps(report)
    assert report["recorded"]["recorded_fault_indicator"] is True
    assert report["recorded"]["recomputed_verdict"] == "failed"
    assert report["next_safe_action"]["kind"] == "inspect-selected-source-offline"


@pytest.mark.parametrize("field", ("attested_at", "verdict", "gates", "session"))
def test_malformed_projected_fields_refuse_safely(files, field):
    source, receipt = files
    document = receipt_document(source)
    document[field] = "/private/credential-sentinel"
    write_receipt(receipt, document)
    with pytest.raises(resume.ResumeContextError, match="^resume-receipt-invalid$"):
        resume.resume_context(source, receipt)


@pytest.mark.parametrize("gate, field", [
    ("bind", "policy_identity_matches"), ("staged_digest", "files_checked"), ("restore", "staged_digest"),
])
def test_resume_never_grades_missing_deployment_evidence_as_passing(tmp_path, gate, field):
    source = write_source(tmp_path / "Room.smw")
    document = receipt_document(source)
    del document["gates"][gate][field]
    receipt = write_receipt(tmp_path / "record.json", document)
    recorded = resume.resume_context(source, receipt)["recorded"]
    assert recorded["recomputed_verdict"] == "failed"
    assert recorded["verdict_agrees"] is False
