import asyncio
import json
import tarfile

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client

import mcp_server.simpl_mcp as server
from simplwin_controller import ControllerConfig, SimplWinController




def test_user_import_plan_apply_and_search(tmp_path, monkeypatch, capsys):
    from fastmcp.exceptions import ToolError
    from simplwin_assets import AssetStore
    from simplwin_assets import store as store_module
    from simplwin_catalog.cli import main
    from simplwin_catalog.library_sources import edit_sources

    root = tmp_path / "libraries"
    folder = root / "demo"
    folder.mkdir(parents=True)
    (folder / "local.usp").write_text("DIGITAL_INPUT Trigger;")
    for name in ("demo.tar.gz", "demo.tgz"):
        with tarfile.open(root / name, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            archive.add(folder / "local.usp", arcname="local.usp")
    for i in range(50):
        (folder / (str(i) + "é" * 100 + ".txt")).touch()
    store = AssetStore(tmp_path / "assets", create=True)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", store.root)
    monkeypatch.setenv("SIMPLWIN_LIBRARY_IMPORT_ROOT", str(root))
    config = store.root / "library-sources.json"
    for origin in ("official", "user"):
        edit_sources(config, "add", origin, fields={"kind": "folder", "location": str(folder),
                     "origin": origin, "library_id": origin})
    monkeypatch.setattr(server, "controller", SimplWinController(ControllerConfig(repo_root=server._ROOT, profile="product-native")))
    monkeypatch.setattr(store_module, "store_is_physically_writable", lambda _: False)

    async def run():
        args = {"source": "demo", "library_id": "local"}
        async with Client(server.mcp) as client:
            assert "catalog_library_import" in {tool.name for tool in await client.list_tools()}
            async def invoke(**options):
                return (await client.call_tool("catalog_library_import", options)).structured_content
            report = await invoke(**args)
            for source in ("demo.tar.gz", "demo.tgz"):
                archived = await invoke(source=source, library_id="local")
                assert archived["version"] == report["version"]
                assert archived["counts"] == {"module": 1} and archived["source"]["kind"] == "archive"
            assert report["store"] == {"read_only": True, "authority": "physically-read-only-mount"}
            assert report["action"] == "planned" and len(json.dumps(report).encode()) <= 8192
            assert report["skipped"]["count"] == 50 and len(report["skipped"]["listed"]) <= 20
            assert report["skipped"]["truncated"]
            with pytest.raises(ToolError, match="physically read-only mount") as failure:
                await invoke(**args, plan_only=False)
            assert str(store.root) in str(failure.value)
            with pytest.raises(ToolError, match="import root"):
                await invoke(source="../outside", library_id="local")
            with pytest.raises(ToolError, match="only user libraries"):
                await invoke(source="official")
            assert not store.list_assets()
            monkeypatch.setattr(store_module, "store_is_physically_writable", lambda _: True)
            actual = await invoke(**args, plan_only=False)
            assert actual["action"] == "imported" and actual["catalog_sha256"] == report["catalog_sha256"]
            assert (await invoke(**args, plan_only=False))["action"] == "unchanged"
            assert (await invoke(source="user", plan_only=False))["library_id"] == "user"
            versions = (await client.call_tool("catalog_libraries", {})).structured_content
            assert {item["library_id"] for item in versions["libraries"]} == {"user", "local"}
            found = (await client.call_tool("catalog_library_search", {"query": "local.usp"})).structured_content
            assert {row["library_id"] for row in found["results"]} == {"user", "local"}
            return actual

    actual = asyncio.run(run())
    assert main(["library-import", "--store", str(tmp_path / "cli"), "--tree", str(folder), "--origin", "user",
                 "--library-id", "local"]) == 0
    assert actual["catalog_sha256"] == json.loads(capsys.readouterr().out)["catalog"]["sha256"]


def test_library_import_withdrawn_by_owner(tmp_path):
    from mcp_server.test_first_use import _stdio_exchange
    _, tools, _, _ = _stdio_exchange(tmp_path, {"SIMPLWIN_LIBRARY_IMPORT": "off"})
    assert "catalog_library_import" not in tools
    assert "catalog_library_search" in tools
