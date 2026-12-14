import asyncio
import json
import re

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client, FastMCP

from mcp_server import simpl_mcp as server
from mcp_server.diagnostics import DiagnosticsMiddleware


@pytest.mark.parametrize(("tool", "arguments", "code", "fields"), [
    ("prepare_ir_inputs", {"program_smw": "credential-sentinel.smw", "output_name": "ir.json", "authorize_write": True},
     "ir-inputs-invalid", {"program_smw"}),
    ("prepare_managed_inputs", {"project_manifest": "p.json", "project_lock": "absent.json",
                                "output_name": "bundle", "authorize_write": True},
     "managed-inputs-invalid", {"project_lock"}),
    ("attribute_build_packages", {"baseline_lpz": "broken.lpz", "control_lpz": "broken.lpz", "edited_lpz": "broken.lpz"},
     "build-attribution-inputs-invalid", {"baseline_lpz"}),
    ("attribute_build_packages", {"baseline_lpz": "a", "control_lpz": "b", "edited_lpz": "c",
                                  "limit": 0, "offset": 2}, "build-attribution-inputs-invalid", {"limit", "offset"}),
    ("prepare_ir_inputs", {"password": "credential-sentinel", "host": "argument-sentinel"},
     "build-review-fields-invalid", {"arguments", "program_smw", "output_name"}),
])
def test_client_can_explain_a_refused_input(monkeypatch, tmp_path, tool, arguments, code, fields):
    programs = tmp_path / "programs"
    programs.mkdir()
    (programs / "p.json").write_text("{}")
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    (outputs / "broken.lpz").write_bytes(b"private-file-sentinel")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    log = tmp_path / "requests.jsonl"
    app = FastMCP("refusal-test")
    app.add_middleware(DiagnosticsMiddleware(source_sha=None, path=str(log)))
    app.add_middleware(server._BuildReviewInputGuard())
    app.tool()(getattr(server, tool))
    app.tool()(server.explain_call)

    async def run():
        async with Client(app) as client:
            refused = await client.call_tool_mcp(tool, arguments)
            assert refused.isError
            message = refused.content[0].text
            call_id = re.search(r"\[call_id ([0-9a-f]{32})\]", message).group(1)
            reply = await client.call_tool_mcp("explain_call", {"call_id": call_id})
            assert not reply.isError
            return message, reply.structuredContent

    message, report = asyncio.run(run())
    terminal = report["terminal"]
    assert report["retained"] == "log-summary"
    assert terminal["reason_code"] == code and terminal["stage"] == "inputs"
    assert set(terminal["input_errors"]) == fields
    for field, reason in terminal["input_errors"].items():
        assert reason and f"{field}: {reason}" in message
    for text in (message, json.dumps(report), log.read_text()):
        assert str(tmp_path) not in text
        assert "sentinel" not in text


def _build_fixture(monkeypatch, tmp_path, outcome):
    from unittest.mock import MagicMock

    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    for name in ("simplwin.project.json", "simplwin.lock.json"):
        (programs / name).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    monkeypatch.setattr(server.controller, "execute", MagicMock(return_value=outcome))
    return outputs


def _large_build_report(output_dir: str) -> dict:
    artifacts = [{"name": f"Room{suffix}", "bytes": 1024, "sha256": "a" * 64}
                 for suffix in (".lpz", ".sig", ".dip", ".smft", "_archive.zip", "_compiled.zip")]
    return {
        "schema_version": "simpl-compiler.project-result/v1", "success": True, "provider": "cleanroom-native",
        "operation": "program.compile.native",
        "project": {"project_id": "adopted/room", "entrypoint": "Program/Room.smw", "lock_sha256": "b" * 64},
        "execution": {"asset_digests": {f"asset/{index}": "c" * 64 for index in range(300)}},
        "catalog": {"locked_assets": 300},
        "compiler": {"route": "table-route/v1", "record_smcs": ["d" * 40] * 1500, "artifacts": artifacts},
        "artifacts": artifacts,
        "build_graph": {"components": [{"digest": "e" * 64, "detail": {"name": "f" * 80}}] * 400},
        "remaining_gates": ["not-loaded-on-processor", "runtime-behavior-not-checked"],
        "output_dir": output_dir,
    }


def test_a_build_answer_is_small_and_explain_call_reads_the_whole_report(monkeypatch, tmp_path):
    from unittest.mock import MagicMock

    outputs = _build_fixture(monkeypatch, tmp_path, None)
    report = _large_build_report(str(outputs / "build"))
    server.controller.execute.return_value = MagicMock(success=True, data=report)
    answer = server.compile_native_project("simplwin.project.json", "simplwin.lock.json", "build")

    assert len(json.dumps(answer)) < 6 * 1024 < len(json.dumps(report))
    assert answer["success"] is True and answer["output_dir"] == report["output_dir"]
    assert answer["artifacts"] == report["artifacts"] and answer["project"] == report["project"]
    terminal = answer["terminal"]
    assert terminal["status"] == "succeeded" and terminal["compiler"] == {"ran": True, "route": "table-route/v1"}
    page = server.explain_call(terminal["call_id"], section="build_graph")
    assert page["size"] == len(json.dumps(report["build_graph"], sort_keys=True, separators=(",", ":")))
    content, offset = "", 0
    while offset is not None:
        page = server.explain_call(terminal["call_id"], section="report", offset=offset,
                                   expected_report_sha256=answer["receipt"]["report_sha256"])
        content, offset = content + page["content_json"], page["next_offset"]
    assert json.loads(content) == report


INTEGRITY = ("integrity.object_device (IDE severity 3): Program data integrity: Communication port object [2] "
             "is linked to Device instance at handle [9] that does not exist. Contact Crestron. "
             "To build with this finding, use --allow-integrity-errors.")


@pytest.mark.parametrize(("tool", "reason", "code", "stage", "says"), [
    ("compile_native_project", INTEGRITY, "BUILD-INTEGRITY-FINDING", "integrity", "call again with allow_integrity_errors=true"),
    ("compile_native_candidate", INTEGRITY, "BUILD-INTEGRITY-FINDING", "integrity", "call compile_native_project with this bundle"),
    ("compile_native_candidate", "server-only asset cannot satisfy offline build: adopted/room/archive-inputs",
     "BUILD-OFFLINE-INPUT", "inputs", "Call again with offline=false"),
    ("compile_native_project", "BUILD-TABLES-MISSING: the project lock has no tables. Run simplwin setup, then adopt the program again.",
     "BUILD-TABLES-MISSING", "inputs", "Run simplwin setup"),
])
def test_a_refused_build_names_its_reason_stage_and_next_call(monkeypatch, tmp_path, tool, reason, code, stage, says):
    from unittest.mock import MagicMock

    from simplwin_assets import AssetStore, canonical_json
    from simplwin_project import ProjectLock
    from mcp_server.test_controller_integration import _published_native_candidate_root

    outputs = _build_fixture(monkeypatch, tmp_path, MagicMock(success=False, result_kind="invalid_input", reason=reason, data={}))
    if tool == "compile_native_project":
        answer = server.compile_native_project("simplwin.project.json", "simplwin.lock.json", "build")
    else:
        candidate = _published_native_candidate_root(outputs, "bundle")
        AssetStore(server.ASSET_STORE_ROOT, create=True)
        lock = ProjectLock("test/project", "a" * 64, "test/target", (), (), {})
        (candidate / "simplwin.lock.json").write_bytes(canonical_json(lock.to_dict()))
        answer = server.compile_native_candidate("bundle", "build", offline=code == "BUILD-OFFLINE-INPUT")

    terminal = answer["terminal"]
    assert answer["success"] is False and terminal["status"] == "failed"
    assert (terminal["reason_code"], terminal["stage"]) == (code, stage)
    assert says in answer["message"] + " " + terminal["next"]
    assert "--allow-integrity-errors" not in json.dumps(answer)
    explained = server.explain_call(terminal["call_id"])
    assert explained["terminal"]["reason_code"] == code and explained["retained"] == "report"


def test_a_build_refused_before_compiling_carries_a_call_id(monkeypatch, tmp_path):
    from unittest.mock import MagicMock

    _build_fixture(monkeypatch, tmp_path, MagicMock())
    app = FastMCP("build-refusal-test")
    app.add_middleware(DiagnosticsMiddleware(source_sha=None, path=str(tmp_path / "requests.jsonl")))
    app.tool()(server.compile_native_candidate)
    app.tool()(server.explain_call)

    async def run():
        async with Client(app) as client:
            refused = await client.call_tool_mcp("compile_native_candidate", {"candidate_root": "absent", "output_name": "b"})
            assert refused.isError
            message = refused.content[0].text
            call_id = re.search(r"\[call_id ([0-9a-f]{32})\]", message).group(1)
            return message, (await client.call_tool_mcp("explain_call", {"call_id": call_id})).structuredContent

    message, report = asyncio.run(run())
    assert "candidate_root must be an existing directory" in message
    assert report["terminal"]["reason_code"] == "build-inputs-invalid"
    server.controller.execute.assert_not_called()
