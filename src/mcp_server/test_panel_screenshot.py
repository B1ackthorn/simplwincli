import asyncio
import base64
from pathlib import Path

import pytest

fastmcp = pytest.importorskip("fastmcp")

from mcp_server import simpl_mcp  # noqa: E402
from simplwin_session import panel  # noqa: E402


def test_panel_tool_confines_the_file_and_returns_matching_image_content(tmp_path, monkeypatch):
    monkeypatch.setattr(simpl_mcp, "BENCH_ALLOWLIST", ("panel.invalid",))
    monkeypatch.setattr(simpl_mcp, "TARGET_POLICIES", ())
    monkeypatch.setattr(simpl_mcp, "OUTPUT_ROOT", tmp_path)
    pins = tmp_path / "known_hosts"
    pins.touch()
    monkeypatch.setattr(simpl_mcp, "CRESTRON_KNOWN_HOSTS", pins)
    calls = []

    def capture(host, *, port, known_hosts):
        calls.append((host, port, known_hosts))
        return panel.PanelScreenshot(b"image fixture", "2020-01-01T00:00:00+00:00")

    monkeypatch.setattr(panel, "capture_screenshot", capture)

    async def check():
        async with fastmcp.Client(simpl_mcp.mcp) as client:
            denied = await client.call_tool("panel_screenshot", {"host": "ungranted"}, raise_on_error=False)
            assert denied.is_error and not calls
            result = await client.call_tool("panel_screenshot", {"host": "panel.invalid"})
            meta = result.structured_content
            text, image = result.content
            assert meta["path"] in text.text
            assert Path(meta["path"]).name == meta["path"]
            data = (tmp_path / meta["path"]).read_bytes()
            assert image.mimeType == "image/png"
            assert base64.b64decode(image.data, validate=True) == data == b"image fixture"
            assert meta["size_bytes"] == len(data)

    asyncio.run(check())
    assert calls == [("panel.invalid", 22, pins)]
