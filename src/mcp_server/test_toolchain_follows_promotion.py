import ast
import asyncio
import json
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client, FastMCP

from mcp_server import simpl_mcp as server
from simplwin_project import crestron_update as cu

OLD = "228.65.001.00+200.470.001.00"
NEW = "228.70.002.00+200.475.002.00"


def generation(home: Path, name: str) -> Path:
    folder = home / "generations" / name
    (folder / "stock").mkdir(parents=True)
    database, device = name.split("+")
    (folder / cu.FOLDER_FILE).write_text(json.dumps({"crestron_database": database, "device_database": device}))
    (folder / "stock/DEVICE.IR").write_text(name)
    return folder


def promote(store: Path, name: str, folder: Path) -> None:
    (store / "installation.json").write_text(json.dumps({
        "tables": "t@1", "runtime": "r@1", "generation": {"id": name, "folder": str(folder)}}))


@pytest.fixture
def deployment(tmp_path, monkeypatch):
    store, home = tmp_path / "assets", tmp_path / "crestron"
    store.mkdir()
    folders = {OLD: generation(home, OLD), NEW: generation(home, NEW)}
    promote(store, OLD, folders[OLD])
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", store)
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", tmp_path / "vendor-toolchain")
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_FIXED", False)
    return store, folders


def served(path: Path) -> str:
    return path.read_text()


def app_with(*tools):
    app = FastMCP("toolchain-pin-test")
    for tool in tools:
        app.tool()(tool)
    app.add_middleware(server._ToolchainPin())
    return app


def call(app, name, arguments=None):
    async def run():
        async with Client(app) as client:
            return (await client.call_tool_mcp(name, arguments or {})).structuredContent
    return asyncio.run(run())


def database(app) -> dict:
    return call(app, "_crestron_database")["result"]


def read_ir() -> str:
    return served(server._safe_toolchain_path("stock/DEVICE.IR"))


def test_the_next_call_reads_the_promoted_generation_with_no_restart(deployment):
    store, folders = deployment
    app = app_with(read_ir)
    assert call(app, "read_ir") == {"result": OLD}
    promote(store, NEW, folders[NEW])
    assert call(app, "read_ir") == {"result": NEW}
    promote(store, OLD, folders[OLD])
    assert call(app, "read_ir") == {"result": OLD}


def test_a_call_in_flight_across_a_promotion_finishes_on_the_generation_it_started_with(deployment):
    store, folders = deployment

    def build_across_a_promotion() -> dict:
        before = read_ir()
        roots_before = server._safe_toolchain_roots(["stock"])
        promote(store, NEW, folders[NEW])
        return {"before": before, "after": read_ir(), "roots_after": server._safe_toolchain_roots(["stock"]),
                "roots_before": roots_before, "info": server._crestron_database()["folder"]}

    app = app_with(build_across_a_promotion)
    first = call(app, "build_across_a_promotion")
    assert first["before"] == first["after"] == OLD
    assert first["roots_before"] == first["roots_after"] and OLD in first["roots_before"][0]
    assert first["info"]["generation"] == OLD
    second = call(app, "build_across_a_promotion")
    assert second["before"] == second["after"] == NEW


def test_a_pin_is_not_shared_between_calls_that_overlap(deployment):
    store, folders = deployment

    async def run():
        async with Client(app_with(read_ir)) as client:
            return await asyncio.gather(*[client.call_tool_mcp("read_ir", {}) for _ in range(4)])

    assert {r.structuredContent["result"] for r in asyncio.run(run())} == {OLD}


def test_connection_info_names_the_serving_folder_generation(deployment):
    store, folders = deployment
    app = app_with(server._crestron_database)
    report = database(app)
    assert report["current"]["id"] == OLD
    assert report["folder"] == {"source": "promoted", "generation": OLD, "agrees": True, "reason": None}
    promote(store, NEW, folders[NEW])
    folder = database(app)["folder"]
    assert (folder["generation"], folder["agrees"]) == (NEW, True)


def test_an_unmounted_promoted_folder_falls_back_to_the_default_mount_and_says_why(deployment, tmp_path, monkeypatch):
    store, folders = deployment
    fallback = tmp_path / "vendor-toolchain"
    (fallback / "stock").mkdir(parents=True)
    (fallback / "stock/DEVICE.IR").write_text("default mount")
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", fallback.resolve())
    promote(store, NEW, tmp_path / "elsewhere/generations" / NEW)
    app = app_with(read_ir, server._crestron_database)
    assert call(app, "read_ir") == {"result": "default mount"}
    folder = database(app)["folder"]
    assert folder == {"source": "default-mount", "generation": None, "agrees": None, "reason": "folder-not-mounted"}


def test_a_fixed_folder_is_kept_across_promotions_and_a_disagreement_is_reported(deployment, tmp_path, monkeypatch):
    store, folders = deployment
    fixed = generation(tmp_path / "pinned-by-operator", OLD)
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", fixed.resolve())
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_FIXED", True)
    app = app_with(read_ir, server._crestron_database)
    assert call(app, "read_ir") == {"result": OLD}
    assert database(app)["folder"] == {"source": "fixed", "generation": OLD, "agrees": True, "reason": None}
    promote(store, NEW, folders[NEW])
    assert call(app, "read_ir") == {"result": OLD}
    assert database(app)["folder"] == {
        "source": "fixed", "generation": OLD, "agrees": False, "reason": "fixed-folder-differs"}


def test_a_fixed_folder_that_states_no_generation_is_reported_as_unknown(deployment, tmp_path, monkeypatch):
    fixed = tmp_path / "plain-copy"
    fixed.mkdir()
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", fixed.resolve())
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_FIXED", True)
    folder = database(app_with(server._crestron_database))["folder"]
    assert (folder["agrees"], folder["reason"]) == (None, "folder-generation-unknown")


def test_the_fixed_folder_follows_the_environment_variable():
    assert 'VENDOR_TOOLCHAIN_FIXED = "SIMPL_VENDOR_TOOLCHAIN_ROOT" in os.environ' in Path(server.__file__).read_text()


def test_only_the_selection_reads_the_startup_folder():
    tree = ast.parse(Path(server.__file__).read_text())
    readers = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(isinstance(n, ast.Name) and n.id == "VENDOR_TOOLCHAIN_ROOT" for n in ast.walk(node)):
                readers.add(node.name)
    assert readers == {"_select_toolchain"}
