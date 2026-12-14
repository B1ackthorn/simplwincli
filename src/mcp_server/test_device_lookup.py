from __future__ import annotations

import asyncio
import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client

import mcp_server.simpl_mcp as server
from simplwin_assets import AssetStore
from simplwin_catalog import cli, device_generation
from simplwin_catalog.tests.test_device_generation import GENERATION, PINNED, _tree
from simplwin_controller import ControllerConfig, SimplWinController

MODELS = ["TSW-9000", "HD-PS999", "DM-NVX-363C", "DM-NVX-E20-2G-W-T", "ABSENT-1"]


@pytest.fixture
def staged(tmp_path, monkeypatch) -> Path:
    pinned = tmp_path / "pinned.json"
    pinned.write_text(json.dumps(PINNED), encoding="utf-8")
    store = AssetStore(tmp_path / "assets", create=True)
    device_generation.refresh_generation(
        out_dir=tmp_path / "out",
        pinned_cues=pinned,
        tree=_tree(tmp_path / "tree"),
        generation=GENERATION,
        store=store,
    )
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    monkeypatch.setattr(
        server,
        "controller",
        SimplWinController(ControllerConfig(repo_root=server._ROOT, profile="product-native")),
    )
    return tmp_path / "assets"


def _call(arguments: dict) -> dict:
    async def run() -> dict:
        async with Client(server.mcp) as client:
            return (await client.call_tool("catalog_lookup_device_model", arguments)).structured_content

    return asyncio.run(run())


def _cli(store: Path, models: list[str]) -> dict:
    out = io.StringIO()
    with redirect_stdout(out):
        assert cli.main(["lookup", "--store", str(store), *models]) == 0
    return json.loads(out.getvalue())


def test_mcp_cli_and_core_answers_are_identical(staged) -> None:
    over_mcp = _call({"models": MODELS})
    assert over_mcp == _cli(staged, MODELS)
    core = device_generation.lookup_in_store(AssetStore(staged, read_only=True), MODELS)
    assert over_mcp == json.loads(json.dumps(core))


def test_absent_models_are_named_absent_with_their_generation(staged) -> None:
    result = _call({"models": ["ABSENT-1"]})
    assert result["generation"] == GENERATION
    assert result["results"][0]["status"] == "absent"
    assert result["results"][0]["message"] == f"absent from generation {GENERATION}"
    assert result["provenance"]["snapshot_state"] == "candidate"


def test_a_named_generation_that_is_not_indexed_is_refused(staged) -> None:
    with pytest.raises(Exception, match="not indexed"):
        _call({"models": ["TSW-9000"], "generation": "111.11.111.11"})
