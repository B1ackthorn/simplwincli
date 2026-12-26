"""create_program_project writes one new folder in the caller's outputs, and only when the caller authorizes it."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client
from fastmcp.exceptions import ToolError

from mcp_server import guidance, simpl_mcp as server
from mcp_server.access import catalog, context, errors, grant, policy, sandbox
from mcp_server.test_program_archive_tool import _principal, _symlink
from simplwin_authoring.tests.test_new_project import RACK, installed_store, tree
from simplwin_authoring.tests.test_program_creation import _changed
from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_project import setup
from smw_parser.parse_smw import RawDocument

TOOL = "create_program_project"
NEW = {"model": "SP-9", "output_name": "hall"}
DEVICE = {
    "op": "insert-device", "operation_id": "add", "device": {"code": 700, "model": "Peer Link"}, "name": "Lobby link", "ip_id": "04",
    "address": None, "input_lists": [4, 2, 1], "output_lists": [4, 1, 0], "parameters": {"P1": "5d"},
    "inputs": {"I1": {"signal": "Lobby_Call", "signal_type": "digital"}},
    "outputs": {"O1": {"signal": "Lobby_Busy", "signal_type": "digital"}}, "records": ["Db", "Cs"], "type_label": None,
}


def _serve(monkeypatch, tmp_path, store):
    programs, outputs = ((tmp_path / name).resolve() for name in ("programs", "outputs"))
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", store)
    monkeypatch.setattr(server, "controller", SimplWinController(ControllerConfig(repo_root=server._ROOT, profile="product-native")))
    return SimpleNamespace(programs=programs, outputs=outputs, store=store)


@pytest.fixture(autouse=True)
def _fast_stores(memoized_implementation_manifest, relaxed_store_durability):
    """Each test builds its own throwaway stores."""


@pytest.fixture
def roots(tmp_path, monkeypatch):
    return _serve(monkeypatch, tmp_path, installed_store(tmp_path, monkeypatch))


def _call(tool, **arguments):
    async def run():
        async with Client(server.mcp) as client:
            return (await client.call_tool(tool, arguments)).structured_content

    return asyncio.run(run())


@contextmanager
def _namespace(name, corpus=("*",)):
    _, binding = context.bind(sandbox.build_principal(corpus=corpus, audience="test", namespace=name))
    try:
        yield
    finally:
        context.unbind(binding)


def test_it_needs_authoring_access_and_is_absent_from_the_field_profile():
    assert catalog.classify(TOOL).operation == grant.EDIT_BUILD
    assert TOOL not in server.FIELD_ONLY_TOOLS
    assert TOOL in guidance.ROUTES["author"]["tools"]
    verdict = policy.decide(_principal("read"), TOOL, {**NEW, "authorize_write": True}, default_slot=1)
    assert not verdict.allowed and verdict.reason == errors.OPERATION_NOT_GRANTED
    assert policy.decide(_principal("edit-build"), TOOL, {**NEW, "authorize_write": True}, default_slot=1).allowed
    assert policy.visible_tools(_principal("read"), [TOOL]) == []
    assert policy.visible_tools(_principal("edit-build"), [TOOL]) == [TOOL]


def test_guidance_names_it_only_where_it_is_offered():
    registered = [TOOL, "discover_programs", "organize_program"]

    def texts(offered):
        routes = guidance.connection_routes(registered=registered, offered=offered, field={}, programs_mounted=True,
                                            crestron_database_installed=True, live_targets=0)
        return guidance.instructions(routes, source_sha=None), guidance.start_guide(routes, source_sha=None)

    assert all(TOOL in text for text in texts(registered))
    assert not any(TOOL in text for text in texts(registered[1:]))


def test_it_writes_only_when_authorized(roots, monkeypatch):
    async def schemas():
        async with Client(server.mcp) as client:
            return {tool.name: tool.inputSchema for tool in await client.list_tools()}

    schema = asyncio.run(schemas())[TOOL]
    assert schema["required"] == ["model", "output_name"]
    assert schema["properties"]["authorize_write"] == {"default": False, "type": "boolean"}
    # An unauthorized call is refused before the installation is read.
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", roots.store / "absent")
    with pytest.raises(ToolError, match="authorize_write=true"):
        _call(TOOL, **NEW)
    for value in (False, "true", 1, None):
        with pytest.raises(ToolError):
            _call(TOOL, **NEW, authorize_write=value)
    assert tree(roots.outputs) == {}


def test_a_created_project_is_built_archived_organized_linted_and_edited(roots):
    installed = tree(roots.store)
    made = _call(TOOL, **NEW, authorize_write=True)
    project = {"project_manifest": made["manifest"], "project_lock": made["lock"]}
    assert Path(made["program"]) == roots.outputs / "hall/Program/hall.smw"
    assert set(tree(roots.outputs / "hall")) == {"Program", "Program/hall.smw", "simplwin.lock.json", "simplwin.project.json"}
    assert {path.name for path in roots.outputs.iterdir()} == {"hall", server.ADOPTED_STORE_DIR}

    built = _call("compile_native_project", **project, output_name="build")
    assert built["terminal"]["status"] == "succeeded"
    archived = _call("create_program_archive", **project, output_name="handoff", authorize_write=True,
                     build_result_path="build/compile-result.json")
    assert {"hall.smw", "hall.lpz", "hall.sig"} <= set(archived["members"])

    findings = _call("lint_program", program=made["program"], **project)["findings"]
    assert {(item["severity"], item["rule"]) for item in findings if item["severity"] != "INFO"} == {("WARN", "sm.no_io")}
    listing = _call("organize_program", **project)
    assert listing["children"] == []
    layout = {"template": "standard"}
    preview = _call("organize_program", **project, layout=layout)
    saved = _call("organize_program", **project, layout=layout, plan_sha256=preview["plan_sha256"], output_name="organized",
                  authorize_write=True)
    assert Path(saved["manifest"]).parent == roots.outputs / "organized"

    draft = _call("draft_device_tree_edit", **project, operations=[DEVICE])
    _call("apply_device_tree_edit", **project, edit_plan=draft, output_name="hall-device.smw", authorize_write=True)
    again = _call("adopt_program_project", program=made["program"], output_name="hall-2", entrypoint_source="hall-device.smw")
    rebuilt = _call("compile_native_project", project_manifest=again["manifest"], project_lock=again["lock"], output_name="build-2")
    assert rebuilt["terminal"]["status"] == "succeeded"
    edited = RawDocument.parse(roots.outputs / "hall-2/Program/hall.smw")
    assert "Lobby link" in {block.get("Nm") for block in edited.of_type("Dv")}
    # Handles 1 to 3 are the header's own nodes.
    assert {block.get("Nm"): block.get("H") for block in edited.of_type("Sg")} == {"Lobby_Call": "4", "Lobby_Busy": "5"}
    assert tree(roots.store) == installed


def test_callers_with_separate_outputs_cannot_reach_each_others_projects(roots):
    made = {}
    for name in ("north", "south"):
        with _namespace(name):
            made[name] = server.create_program_project(**NEW, authorize_write=True)
    paths = {name: Path(item["manifest"]) for name, item in made.items()}
    assert paths["north"] != paths["south"] and all(path.is_relative_to(roots.outputs) for path in paths.values())
    with _namespace("south"):
        assert server.organize_program(made["south"]["manifest"], made["south"]["lock"])["children"] == []
        relative = "../" + paths["north"].relative_to(paths["south"].parents[2]).as_posix()
        for manifest in (made["north"]["manifest"], relative):
            lock = manifest.replace("simplwin.project.json", "simplwin.lock.json")
            with pytest.raises(ValueError):
                server.organize_program(manifest, lock)
            with pytest.raises(ValueError):
                server.create_program_archive(manifest, lock, "copy", authorize_write=True)
            program = manifest.replace("simplwin.project.json", "Program/hall.smw")
            with pytest.raises(ValueError, match="escapes programs root"):
                server.adopt_program_project(program, "copy")
            with pytest.raises(ValueError, match="under output root"):
                server.adopt_program_project(made["south"]["program"], "copy", entrypoint_source=program)
        _symlink(paths["south"].parents[1] / "borrowed", paths["north"].parent, target_is_directory=True)
        with pytest.raises(FileNotFoundError, match="under programs root"):
            server.adopt_program_project("borrowed/Program/hall.smw", "copy")
        assert not (paths["south"].parents[1] / "copy").exists()


def test_an_output_program_is_adopted_only_as_its_projects_locked_entry_point(roots):
    program = Path(_call(TOOL, **NEW, authorize_write=True)["program"])
    (roots.outputs / "loose.smw").write_bytes(program.read_bytes())
    (program.parent / "beside.smw").write_bytes(program.read_bytes())
    for name in ("unlocked", "changed"):
        shutil.copytree(roots.outputs / "hall", roots.outputs / name)
    (roots.outputs / "unlocked/simplwin.lock.json").unlink()
    with (roots.outputs / "changed/Program/hall.smw").open("ab") as stream:
        stream.write(b"\r\n")
    _symlink(program.parent / "link.smw", program)
    before = tree(roots.outputs)
    for name in ("loose.smw", "hall/Program/beside.smw", "unlocked/Program/hall.smw", "changed/Program/hall.smw"):
        with pytest.raises(ToolError, match="unchanged entry point of a locked project in your outputs"):
            _call("adopt_program_project", program=name, output_name="copy")
    with pytest.raises(ToolError, match="no such file under programs root"):
        _call("adopt_program_project", program="hall/Program/link.smw", output_name="copy")
    assert tree(roots.outputs) == before
    assert _call("adopt_program_project", program="hall/Program/hall.smw", output_name="copy")["entrypoint"] == "Program/hall.smw"


def test_an_output_of_the_same_name_does_not_open_a_corpus_program_outside_the_grant(roots):
    private = roots.programs / "hall/Program/hall.smw"
    private.parent.mkdir(parents=True)
    private.write_text("private")
    with _namespace("north", corpus=("shared",)):
        made = server.create_program_project(**NEW, authorize_write=True)
        for name in ("hall/Program/hall.smw", str(private)):
            with pytest.raises(errors.AccessDenied, match=errors.CORPUS_NOT_GRANTED):
                server.adopt_program_project(name, "copy")
        assert server.adopt_program_project(made["program"], "copy")["entrypoint_sha256"] == made["source_sha256"]


def test_it_refuses_a_name_that_is_not_new_in_the_callers_outputs(roots):
    (roots.outputs / "taken").mkdir()
    (roots.outputs / "taken" / "notes.txt").write_text("mine")
    (roots.outputs / "file").write_text("mine")
    _symlink(roots.outputs / "linked", roots.programs, target_is_directory=True)
    _symlink(roots.outputs / "dangling", roots.outputs / "absent", target_is_directory=True)
    before = tree(roots.outputs.parent)
    for name in ("taken", "file", "linked", "dangling", "../hall", "folder/hall", "/hall", ".hall", server.ADOPTED_STORE_DIR, "", "h" * 97):
        with pytest.raises(ToolError, match="output"):
            _call(TOOL, model="SP-9", output_name=name, authorize_write=True)
    assert tree(roots.outputs.parent) == before
    _symlink(roots.outputs / server.ADOPTED_STORE_DIR, roots.store, target_is_directory=True)
    before = tree(roots.outputs.parent)
    with pytest.raises(ToolError, match="must not be a symlink"):
        _call(TOOL, **NEW, authorize_write=True)
    assert tree(roots.outputs.parent) == before


def test_a_second_call_keeps_the_first_project(roots):
    _call(TOOL, **NEW, authorize_write=True)
    before = tree(roots.outputs)
    with pytest.raises(ToolError, match="new directory"):
        _call(TOOL, **NEW, authorize_write=True)
    assert tree(roots.outputs) == before


@pytest.mark.parametrize(("model", "message"), [
    ("sp9", "PROGRAM-MODEL-UNKNOWN.*near names: SP-9"), ("SP-1", "PROGRAM-MODEL-UNSUPPORTED"), ("", "supply one processor model")])
def test_a_model_it_cannot_create_leaves_nothing(roots, model, message):
    with pytest.raises(ToolError, match=message):
        _call(TOOL, model=model, output_name="hall", authorize_write=True)
    assert tree(roots.outputs) == {}


def test_a_processor_with_an_unproven_revision_leaves_nothing(tmp_path, monkeypatch):
    roots = _serve(monkeypatch, tmp_path, installed_store(tmp_path, monkeypatch, devices=_changed(RACK, "SP-9", SbObjRev="2")))
    with pytest.raises(ToolError, match="DEVICE-TREE-UNPROVEN"):
        _call(TOOL, **NEW, authorize_write=True)
    assert tree(roots.outputs) == {}


def test_a_server_without_an_installation_names_the_remedy(roots):
    (roots.store / setup.RECEIPT).unlink()
    with pytest.raises(ToolError, match="simplwin setup"):
        _call(TOOL, **NEW, authorize_write=True)
    assert tree(roots.outputs) == {}
