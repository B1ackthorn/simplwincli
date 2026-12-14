import asyncio

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client

from mcp_server import simpl_mcp as server


def _raw_call(tool: str, arguments: dict) -> dict:
    async def run() -> dict:
        async with Client(server.mcp) as client:
            result = await client.call_tool_mcp(tool, arguments)
            if result.isError:
                from fastmcp.exceptions import ToolError
                raise ToolError(str(result.content))
            if tool in {"plan_device_tree_edit", "apply_device_tree_edit"}:
                assert len(result.model_dump_json().encode()) <= 24 * 1024
            return result.structuredContent

    return asyncio.run(run())


@pytest.mark.parametrize("query", [
    {"report_offset": True}, {"report_offset": "0"}, {"report_offset": 1},
    {"report_length": 4097}, {"report_length": False}, {"expected_report_sha256": "bad"},
])
def test_invalid_report_queries_refuse_before_project_resolution(query) -> None:
    with pytest.raises(Exception, match="invalid report page"):
        _raw_call("plan_device_tree_edit", {
            "project_manifest": "project.json", "project_lock": "lock.json",
            "donor_programs": ["donor.smw"], "edit_plan": {}, **query,
        })
