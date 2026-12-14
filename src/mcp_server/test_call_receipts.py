from __future__ import annotations

import os
import json
import re
from hashlib import sha256

import pytest

pytest.importorskip("fastmcp")
from fastmcp.exceptions import ToolError

from mcp_server import receipts
from mcp_server import simpl_mcp as server
from mcp_server.diagnostics import Refusal, argument_summary, failure_summary

_CALL = re.compile(r"\[call_id ([0-9a-f]{32})\]")


def test_a_login_without_a_session_gets_no_logged_call(monkeypatch, tmp_path):
    from mcp_server.access import context, sandbox

    monkeypatch.setattr(server, "OUTPUT_ROOT", tmp_path / "outputs")
    call_id = "c" * 32
    receipts.RECENT_CALLS.record(call_id, {"tool": "fixture", "status": "failed"})
    assert server.explain_call(call_id)["terminal"]["status"] == "failed"
    _, token = context.bind(sandbox.build_principal(audience="simplwin-mcp", corpus=("*",)))
    try:
        with pytest.raises(ToolError, match=receipts.CALL_UNKNOWN):
            server.explain_call(call_id)
    finally:
        context.unbind(token)


def test_failure_logs_keep_typed_codes_and_only_safe_input_names():
    assert failure_summary(ToolError("dev-build-inputs-invalid"))["reason_code"] == "dev-build-inputs-invalid"
    assert failure_summary(RuntimeError("VA-MALFORMED-ARTIFACT: compression-ratio"))["reason_code"] == "VA-MALFORMED-ARTIFACT"
    assert failure_summary(RuntimeError("VL-MACRO-MISSING: Foo.umc"))["reason_code"] == "VL-MACRO-MISSING"
    assert "reason_code" not in failure_summary(RuntimeError("non-empty list required"))
    fields = {f"field_{i}": "required" for i in range(20)}
    refusal = Refusal("managed-inputs-invalid", input_errors=fields)
    assert len(failure_summary(refusal)["input_errors"]) == 8
    assert "field_8" not in str(refusal)
    summary = argument_summary({
        "program_smw": "/private/customer/Job/Main v2.smw", "output_name": "build-7",
    })
    assert summary["output_name"] == "build-7"
    assert summary["program_ref"] == {
        "name": "Main v2.smw", "path_sha256": sha256(b"/private/customer/Job/Main v2.smw").hexdigest()[:16],
    }
    assert "/private/customer" not in json.dumps(summary)
    assert argument_summary({"program": "prg_" + "a" * 32})["program_ref"] == {"handle": "prg_" + "a" * 32}


def test_receipts_are_bounded_private_and_refuse_a_redirected_store(tmp_path):
    report = {"success": False, "reason_code": "VL-MACRO-MISSING", "macro_preflight": {"missing": ["A.umc"]}}
    terminal = receipts.terminal_outcome(report, call_id="0" * 32, next_action="fix")
    assert terminal["stage"] == "macro-preflight" and terminal["compiler"] == {"ran": False}
    for index in range(receipts.MAX_RECEIPTS + 3):
        receipts.persist(tmp_path, call_id=f"{index:032x}", tool="fixture", report=report, terminal=terminal)
    stored = list((tmp_path / receipts.STORE_DIR).glob("*.json"))
    assert len(stored) == receipts.MAX_RECEIPTS
    assert os.name == "nt" or all(path.stat().st_mode & 0o077 == 0 for path in stored)
    assert receipts.load(tmp_path, "f" * 32) is None
    with pytest.raises(ValueError):
        receipts.load(tmp_path, "../../etc/passwd")

    redirected = tmp_path / "redirected"
    redirected.mkdir()
    (redirected / receipts.STORE_DIR).symlink_to(tmp_path)
    with pytest.raises(ValueError):
        receipts.persist(redirected, call_id="1" * 32, tool="fixture", report=report, terminal=terminal)


def test_a_preview_always_fits_and_recent_calls_are_session_scoped():
    report = {"success": False, **{f"section_{index}": ["x" * 400] * 200 for index in range(40)}}
    terminal = receipts.terminal_outcome(report, call_id=None, next_action="")
    preview = receipts.bounded(report, terminal=terminal, link=None, limit=4_096, fits=False)
    assert len(json.dumps(preview, indent=2)) <= 4_096 + receipts.ENVELOPE_BYTES
    assert preview["success"] is False and preview["summarized"] is True

    recent = receipts.RecentCalls(maximum=2)
    for index in range(3):
        recent.record(f"{index:032x}", {"session_id": "s1", "tool": "t"})
    assert recent.get(f"{0:032x}", session_id="s1") is None
    assert recent.get(f"{2:032x}", session_id="s1")["tool"] == "t"
    assert recent.get(f"{2:032x}", session_id="s2") is None
    recent.record("not-a-call-id", {"session_id": "s1"})
    assert recent.get("not-a-call-id", session_id="s1") is None


def _large_bundle_report(root: str, created: int) -> dict:
    signals = [
        {"signal_id": f"s{index}", "handle": 100 + index, "name": f"new_{index}", "signal_type": "digital"}
        for index in range(created)
    ]
    return {
        "schema_version": "simplwin.program-edit-intent-result/v2",
        "success": True,
        "intent_sha256": "1" * 64,
        "steps": [{"step_id": "add", "detail": "x" * 4000}],
        "lifecycle": {"created": [{"step_id": "add", "kind": "symbol", "handle": 21}], "deleted": []},
        "execution_result": {
            "success": True,
            "mode": "bundled",
            "transaction_id": "2" * 64,
            "created_signals": signals,
            "build_analysis": {"status": "passed", "provider": "cleanroom-native", "artifacts": ["y" * 3000]},
            "semantic": {"delta": "z" * 20000},
            "remaining_gates": ["runtime-behavior-not-checked"],
            "bundle": {
                "root_name": root, "source_path": "Program/AndGate.smw", "artifacts_directory": "artifacts",
                "artifact_filenames": ["AndGate.lpz", "AndGate.sig"],
            },
        },
        "nonclaims": {"processor_runtime_proven": False},
    }


@pytest.mark.parametrize("created", [1, 400])
def test_a_large_bundle_answer_leads_with_status_and_files_and_keeps_the_report(monkeypatch, tmp_path, created):
    from pathlib import Path
    from unittest.mock import MagicMock

    programs, outputs = tmp_path / "programs", tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    for name in ("simplwin.project.json", "simplwin.lock.json"):
        (programs / name).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    report = _large_bundle_report("candidate", created)

    def publish(capability, payload):
        Path(payload["output"]).mkdir()
        return MagicMock(success=True, data=report)

    monkeypatch.setattr(server.controller, "execute", MagicMock(side_effect=publish))
    answer = server.bundle_program_edit_intent(
        "simplwin.project.json", "simplwin.lock.json", {"schema_version": "x"}, "candidate", authorize_write=True,
    )
    assert len(json.dumps(answer, separators=(",", ":"))) <= server._EDIT_LIMIT
    assert next(iter(answer)) == "terminal"
    assert answer["terminal"]["status"] == "succeeded"
    assert answer["terminal"]["compiler"] == {"ran": True, "status": "passed"}
    assert "candidate/artifacts/" in answer["terminal"]["next"]
    assert answer["execution_result"]["bundle"]["source_path"] == "Program/AndGate.smw"
    assert answer["execution_result"]["remaining_gates"] == ["runtime-behavior-not-checked"]
    assert {"steps", "execution_result.semantic"} <= set(answer["omitted_sections"])
    assert "intent_sha256" not in answer and "transaction_id" not in answer["execution_result"]
    signals = answer["execution_result"]["created_signals"]
    if created == 1:
        assert signals == report["execution_result"]["created_signals"]
    else:
        assert signals["count"] == created and signals["omitted"] == created - len(signals["items"])
    content, digest = "", answer["receipt"]["report_sha256"]
    while True:
        page = server.explain_call(
            answer["terminal"]["call_id"], section="report", offset=len(content), expected_report_sha256=digest,
        )
        content += page["content_json"]
        if page["next_offset"] is None:
            break
    assert json.loads(content) == report
