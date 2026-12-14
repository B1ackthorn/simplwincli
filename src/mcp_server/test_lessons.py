import asyncio
import json

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client
from mcp.shared.exceptions import McpError

from mcp_server.simpl_mcp import mcp
from simplwin_cli import main


def test_client_discovers_and_reads_cli_lesson(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SIMPLWIN_LESSONS_DIR", str(tmp_path))
    assert main(["lessons", "add", "--title", "Indicator", "--symptom", "Dark",
                 "--cause", "Low input", "--check", "Read input"]) == 0
    lesson_id = capsys.readouterr().out.strip()

    async def run():
        async with Client(mcp) as client:
            assert "Read simpl://lessons before troubleshooting" in client.initialize_result.instructions
            assert "simpl://lessons" in {str(r.uri) for r in await client.list_resources()}
            assert "simpl://lessons/{lesson_id}" in {t.uriTemplate for t in await client.list_resource_templates()}
            index, = await client.read_resource("simpl://lessons")
            assert index.mimeType == "application/json"
            row, = json.loads(index.text)
            assert row["id"] == lesson_id
            content, = await client.read_resource(row["uri"])
            assert content.mimeType == "text/markdown"
            assert content.text == (tmp_path / f"{lesson_id}.md").read_text()
            assert all("lesson" not in tool.name for tool in await client.list_tools())

    asyncio.run(run())


def test_resource_refuses_invalid_id_and_edited_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_LESSONS_DIR", str(tmp_path))
    key = "a" * 32
    (tmp_path / f"{key}.md").write_text(
        "# Test\n- Symptom: Dark\n- Cause: Low\n- Check: Read input\n- Date: 2026-06-01\n\n"
        "token" + "=example\n"
    )

    async def run():
        async with Client(mcp) as client:
            for uri in ("simpl://lessons/invalid", f"simpl://lessons/{key}", "simpl://lessons"):
                with pytest.raises(McpError) as failure:
                    await client.read_resource(uri)
                assert "example" not in str(failure.value)

    asyncio.run(run())
