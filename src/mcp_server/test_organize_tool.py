"""The organizer is confined to projects in the caller's output namespace."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client
from fastmcp.exceptions import ToolError

from mcp_server import guidance, simpl_mcp as server
from mcp_server.access import catalog, grant, policy
from mcp_server.test_program_archive_tool import _principal, _symlink

TOOL = "organize_program"
URI = "simpl://programming-standards"
PROJECT = {"project_manifest": "job/simplwin.project.json", "project_lock": "job/simplwin.lock.json"}
LAYOUT = {"groups": [{"first": 20, "path": ["System", "Startup"]}]}


@pytest.fixture
def outputs(tmp_path, monkeypatch):
    from simplwin_authoring.tests.test_organize import locked_example

    root = (tmp_path / "outputs").resolve()
    root.mkdir()
    locked_example(root / "job", root / server.ADOPTED_STORE_DIR)
    monkeypatch.setattr(server, "OUTPUT_ROOT", root)
    monkeypatch.setattr(server, "PROGRAMS_ROOT", tmp_path / "programs")
    (tmp_path / "programs").mkdir()
    return root


def test_requires_authoring_access_and_is_absent_from_field_profile():
    assert catalog.classify(TOOL).operation == grant.EDIT_BUILD
    assert TOOL not in server.FIELD_ONLY_TOOLS
    assert TOOL in guidance.ROUTES["author"]["tools"]
    assert not policy.visible_tools(_principal("read"), [TOOL])
    assert not policy.decide(_principal("read"), TOOL, PROJECT, default_slot=1).allowed
    assert policy.visible_tools(_principal("edit-build"), [TOOL]) == [TOOL]


def test_instructions_point_authors_to_the_resource_without_loading_site_text(monkeypatch):
    note = "Use the floor number before each room name."
    monkeypatch.setattr(server, "_SITE", replace(server._SITE, programming_standards=note))

    def instructions(offered):
        routes = guidance.connection_routes(
            registered=[TOOL], offered=offered, field={}, programs_mounted=True,
            crestron_database_installed=True, live_targets=0,
        )
        return guidance.instructions(routes, source_sha=None)

    assert URI not in instructions([])
    assert instructions([TOOL]).count(URI) == 1
    assert note not in instructions([TOOL])

    async def read():
        async with Client(server.mcp) as client:
            resource, = await client.read_resource(URI)
            return resource.text

    standards = asyncio.run(read())
    assert note in standards and "Locations" in standards and "plan_sha256" in standards
    assert "0 errors, 0 warnings and 0 notices" in standards
    assert all(word in standards for word in ("pin.read_never_written", "pin.written_never_read", "spare_signals"))
    naming = server.naming_conventions()
    assert note not in naming
    assert "//Name" in naming and "debugging" in naming and "not wired" not in naming


def test_list_preview_apply_and_lint_over_mcp(outputs):
    async def exercise():
        async with Client(server.mcp) as client:
            async def call(**kwargs):
                return (await client.call_tool(TOOL, {**PROJECT, **kwargs})).structured_content

            schema = next(t.inputSchema for t in await client.list_tools() if t.name == TOOL)
            assert schema["required"] == ["project_manifest", "project_lock"]
            assert schema["properties"]["authorize_write"]["default"] is False
            listing = await call()
            assert listing["children"][0]["handle"] == 20
            preview = await call(layout=LAYOUT)
            save = dict(layout=LAYOUT, output_name="copy", plan_sha256=preview["plan_sha256"])
            for bad in (False, "true", 1):
                with pytest.raises(ToolError):
                    await call(**save, authorize_write=bad)
            assert not (outputs / "copy").exists()
            result = await call(**save, authorize_write=True)
            assert result["mode"] == "applied"
            assert Path(result["manifest"]).parent == outputs / "copy"
            with pytest.raises(ToolError):
                await call(**save, authorize_write=True)
            lint = dict(program=result["program"], project_manifest=result["manifest"], project_lock=result["lock"])
            findings = (await client.call_tool("lint_program", {**lint, "rule_set": "organization"})).structured_content
            assert findings["summary"]["errors"] == findings["summary"]["warnings"] == 0
            with pytest.raises(ToolError):
                await client.call_tool("lint_program", {**lint, **PROJECT, "rule_set": "organization"})

    asyncio.run(exercise())


def test_refuses_mixed_projects_escaped_and_linked_inputs(outputs):
    other = outputs / "other"
    other.mkdir()
    lock = outputs / PROJECT["project_lock"]
    (other / lock.name).write_bytes(lock.read_bytes())
    with pytest.raises(ValueError, match="same adopted project"):
        server.organize_program(PROJECT["project_manifest"], str(other / lock.name))
    outside = outputs.parent / lock.name
    outside.write_bytes(lock.read_bytes())
    _symlink(outputs / "linked.json", outside)
    for candidate in (str(outside), "../" + outside.name, "linked.json"):
        with pytest.raises(ValueError):
            server.organize_program(PROJECT["project_manifest"], candidate)
    for name in ("../outside", "/new", "job", ".hidden", "folder/name"):
        with pytest.raises(ValueError):
            server.organize_program(**PROJECT, layout=LAYOUT, output_name=name,
                                    plan_sha256="0" * 64, authorize_write=True)
    assert not (outputs.parent / "outside").exists()


def test_mark_reviewed_spare_from_structural_lint_over_mcp(outputs):
    async def exercise():
        async with Client(server.mcp) as client:
            async def call(name, **args):
                return (await client.call_tool(name, args)).structured_content

            program = next((outputs / "job/Program").glob("*.smw"))
            lint = await call("lint_program", program=str(program), **PROJECT)
            assert any("Sg H=6" in f["message"] for f in lint["findings"])
            layout = {"spare_signals": [{"handle": 6, "name": "Output_1"}]}
            plan = await call(TOOL, **PROJECT, layout=layout)
            assert plan["spare_signals"][0]["after"] == "//Output_1"
            args = dict(layout=layout, plan_sha256=plan["plan_sha256"], output_name="spare")
            with pytest.raises(ToolError):
                await call(TOOL, **PROJECT, **args)
            assert not (outputs / "spare").exists()
            result = await call(TOOL, **PROJECT, **args, authorize_write=True)
            after = await call("lint_program", program=result["program"],
                               project_manifest=result["manifest"], project_lock=result["lock"])
            assert after["summary"]["warnings"] == 2
            assert not any(f["rule"] == "pin.written_never_read" for f in after["findings"])

    asyncio.run(exercise())


def test_named_spare_is_resolvable_for_debugging_without_enabling_stimulus(outputs):
    from smw_parser.sig_parser import HEADER

    name = "//Lectern_[Spare]"

    def entry(label, number):
        raw = label.encode("utf-16-le")
        return ((len(raw) + 8).to_bytes(2, "little") + raw
                + number.to_bytes(4, "little") + (0x0100).to_bytes(2, "little"))

    program = server.PROGRAMS_ROOT / "Panel.sig"
    program.write_bytes(HEADER + entry(name, 400) + entry("Lectern_Press", 401))
    active, = server.resolve_signal("Panel.sig", "Lectern_Press")
    assert active["stimable"] is True
    signal, = server.resolve_signal("Panel.sig", r"Lectern_\[Spare\]")
    assert signal in server.resolve_signal("Panel.sig", "Lectern_")
    assert signal["name"] == name and signal["signum"] == 400
    assert signal["source"] == "top" and signal["stimable"] is False
    assert server.search_signals("Panel.sig", r"^//Lectern_\[Spare\]$")["signals"] == [signal]
    assert server.get_signal_map("Panel.sig")["signals"][name]["signum"] == 400
