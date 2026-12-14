"""create_program_archive resolves every input with the server's guards and hands only those to the archive service."""

from __future__ import annotations

import asyncio
import base64
import os

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client
from fastmcp.exceptions import ToolError

import mcp_server.simpl_mcp as server
from mcp_server import access, guidance
from mcp_server.access import catalog, errors, grant as grant_mod, policy
from simplwin_authoring import ide_save

TOOL = "create_program_archive"
ARGS = {"project_manifest": "project/simplwin.project.json", "project_lock": "project/simplwin.lock.json"}
ANSWER = {
    "archive": "Job.zip", "autosave": "Job.smw.ASV", "entrypoint": "Job.smw",
    "sha256": "0" * 64, "autosave_sha256": "1" * 64, "members": ["Job.smw", "Job_Manifest.arcv"],
}


@pytest.fixture
def roots(tmp_path, monkeypatch):
    programs, outputs, store, outside = (tmp_path / name for name in ("programs", "outputs", "store", "outside"))
    for folder in (programs / "project", outputs / "build", store, outside):
        folder.mkdir(parents=True)
    for folder in (programs / "project", outside):
        for name in ("simplwin.project.json", "simplwin.lock.json"):
            (folder / name).write_text("{}", encoding="utf-8")
    for folder in (outputs / "build", outside, programs / "project"):
        (folder / "compile-result.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs.resolve())
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs.resolve())
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", store.resolve())
    calls = []

    def archive(manifest, lock, store, output, *, build_result=None, allow_integrity_errors=False):
        calls.append((manifest, lock, store, output, build_result, allow_integrity_errors))
        return dict(ANSWER)

    monkeypatch.setattr(ide_save, "create_program_archive", archive)
    return {"programs": programs.resolve(), "outputs": outputs.resolve(), "store": store.resolve(),
            "outside": outside.resolve(), "calls": calls}


def _listing(root):
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


def _symlink(link, target, **kwargs):
    try:
        link.symlink_to(target, **kwargs)
    except OSError:
        pytest.skip("this platform cannot create symlinks")


def _call(arguments):
    async def run():
        async with Client(server.mcp) as client:
            return (await client.call_tool(TOOL, arguments)).structured_content

    return asyncio.run(run())


def _principal(*operations):
    granted = grant_mod.build_grant(
        subject="agent@example.com", audience="simplwin-mcp-test", operations=list(operations),
        corpus=["Site/Building"], targets=[], output_namespace="agent",
    )
    return access.Principal(token_id="deadbeef", grant=granted, expires_utc="2099-01-01T00:00:00Z")


def test_read_and_field_only_connections_cannot_reach_it():
    assert catalog.classify(TOOL).operation == grant_mod.EDIT_BUILD
    assert TOOL not in server.FIELD_ONLY_TOOLS
    reader = _principal("read")
    verdict = policy.decide(reader, TOOL, {**ARGS, "output_name": "x", "authorize_write": True}, default_slot=1)
    assert not verdict.allowed and verdict.reason == errors.OPERATION_NOT_GRANTED
    assert policy.visible_tools(reader, [TOOL]) == []
    assert policy.visible_tools(_principal("edit-build"), [TOOL]) == [TOOL]


def test_it_is_discoverable_on_the_build_route_and_writes_only_when_authorized(roots):
    async def schemas():
        async with Client(server.mcp) as client:
            return {tool.name: tool.inputSchema for tool in await client.list_tools()}

    schema = asyncio.run(schemas())[TOOL]
    assert schema["required"] == ["project_manifest", "project_lock", "output_name"]
    assert schema["properties"]["authorize_write"]["default"] is False
    assert schema["properties"]["allow_integrity_errors"]["default"] is False
    assert TOOL in guidance.ROUTES["build"]["tools"]

    before = _listing(roots["outputs"])
    with pytest.raises(ValueError, match="authorize_write=true"):
        server.create_program_archive(**ARGS, output_name="handoff")
    with pytest.raises(ToolError, match="authorize_write=true"):
        _call({**ARGS, "output_name": "handoff", "build_result_path": "build/compile-result.json"})
    assert roots["calls"] == [] and _listing(roots["outputs"]) == before


def test_it_refuses_escaped_and_linked_inputs_before_writing(roots):
    programs, outputs, outside = roots["programs"], roots["outputs"], roots["outside"]
    _symlink(programs / "linked.project.json", outside / "simplwin.project.json")
    _symlink(outputs / "linked-build", outside, target_is_directory=True)
    _symlink(outputs / "build" / "linked-result.json", outputs / "build" / "compile-result.json")
    cases = [
        {**ARGS, "project_manifest": "../outside/simplwin.project.json"},
        {**ARGS, "project_manifest": str(outside / "simplwin.project.json")},
        {**ARGS, "project_manifest": "linked.project.json"},
        {**ARGS, "project_lock": "../outside/simplwin.lock.json"},
        {**ARGS, "build_result_path": "../outside/compile-result.json"},
        {**ARGS, "build_result_path": str(outside / "compile-result.json")},
        {**ARGS, "build_result_path": "linked-build/compile-result.json"},
        {**ARGS, "build_result_path": "build/linked-result.json"},
        # A build result is one this server wrote to the caller's outputs, never a corpus file.
        {**ARGS, "build_result_path": str(programs / "project" / "compile-result.json")},
        {**ARGS, "build_result_path": "build/missing/compile-result.json"},
    ]
    before = _listing(outputs)
    for arguments in cases:
        with pytest.raises(ValueError):
            server.create_program_archive(**arguments, output_name="handoff", authorize_write=True)
    assert roots["calls"] == [] and _listing(outputs) == before


def test_it_refuses_an_output_that_is_not_a_new_name_in_the_callers_outputs(roots):
    outputs = roots["outputs"]
    _symlink(outputs / "linked-out", roots["outside"] / "handoff", target_is_directory=True)
    _symlink(outputs / "linked-in", outputs / "different", target_is_directory=True)
    before = _listing(outputs)
    for name in ("../handoff", "nested/handoff", "", ".simplwin-assets", "build", "linked-out", "linked-in", "a" * 97):
        with pytest.raises(ValueError):
            server.create_program_archive(**ARGS, output_name=name, authorize_write=True)
    assert roots["calls"] == [] and _listing(outputs) == before
    assert not os.path.lexists(roots["outside"] / "handoff")


def test_it_hands_the_service_resolved_inputs_and_returns_its_answer_unchanged(roots):
    programs, outputs = roots["programs"], roots["outputs"]
    manifest, lock = programs / "project" / "simplwin.project.json", programs / "project" / "simplwin.lock.json"
    receipt = outputs / "build" / "compile-result.json"
    assert _call({**ARGS, "output_name": "built", "authorize_write": True,
                  "build_result_path": "build/compile-result.json"}) == ANSWER
    assert server.create_program_archive(**ARGS, output_name="aliased", authorize_write=True,
                                         build_result_path=str(receipt)) == ANSWER
    assert _call({**ARGS, "output_name": "locked", "authorize_write": True, "allow_integrity_errors": True}) == ANSWER
    assert roots["calls"] == [
        (manifest, lock, roots["store"], outputs / "built", receipt, False),
        (manifest, lock, roots["store"], outputs / "aliased", receipt, False),
        (manifest, lock, roots["store"], outputs / "locked", None, True),
    ]


def test_archive_download_is_limited_to_the_pair_in_the_callers_build_output(roots, monkeypatch):
    from mcp_server.access import context

    folder = roots["outputs"] / "agent" / "handoff"
    folder.mkdir(parents=True)
    files = {"Demo.zip": b"archive", "Demo.SMW.ASV": b"source"}
    for name, data in files.items():
        (folder / name).write_bytes(data)
    (folder / "other.zip").write_bytes(b"unrelated")
    (folder / "other.asv").write_bytes(b"other")
    _, token = context.bind(_principal("edit-build"))
    try:
        for name, data in files.items():
            page = server.read_output_artifact("handoff/" + name)
            assert base64.b64decode(page["content_base64"]) == data
        for path in ("handoff/other.zip", "handoff/other.asv", "../agent/handoff/Demo.zip"):
            with pytest.raises(ValueError):
                server.read_output_artifact(path)
        monkeypatch.setenv("SIMPLWIN_FIELD_ONLY", "1")
        with pytest.raises(ValueError, match="edit-build"):
            server.read_output_artifact("handoff/Demo.zip")
    finally:
        context.unbind(token)
    monkeypatch.delenv("SIMPLWIN_FIELD_ONLY")
    _, token = context.bind(_principal("read"))
    try:
        with pytest.raises(ValueError, match="edit-build"):
            server.read_output_artifact("handoff/Demo.SMW.ASV")
    finally:
        context.unbind(token)


def test_an_adopted_project_archives_against_its_namespace_store_only_once_that_store_exists(roots):
    outputs = roots["outputs"]
    (outputs / "adopted").mkdir()
    for name in ("simplwin.project.json", "simplwin.lock.json"):
        (outputs / "adopted" / name).write_text("{}", encoding="utf-8")
    adopted = {"project_manifest": "adopted/simplwin.project.json", "project_lock": "adopted/simplwin.lock.json"}
    with pytest.raises(ValueError, match="adopt_program_project"):
        server.create_program_archive(**adopted, output_name="handoff", authorize_write=True)
    assert roots["calls"] == []

    store = outputs / server.ADOPTED_STORE_DIR
    store.mkdir()
    (store / "registry.sqlite3").write_bytes(b"")
    server.create_program_archive(**adopted, output_name="handoff", authorize_write=True)
    assert roots["calls"] == [(outputs / "adopted" / "simplwin.project.json", outputs / "adopted" / "simplwin.lock.json",
                               store, outputs / "handoff", None, False)]
