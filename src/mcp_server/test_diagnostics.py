from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client, FastMCP
from mcp.types import Implementation
from mcp_server.access.context import request_metadata
from mcp_server.diagnostics import (
    DiagnosticsMiddleware,
    argument_summary,
    failure_summary,
)


def test_real_client_requests_have_correlated_bounded_logs(tmp_path):
    path = tmp_path / "requests.jsonl"
    server = FastMCP("fixture")
    server.add_middleware(DiagnosticsMiddleware(source_sha="a" * 40, path=str(path)))

    @server.tool()
    def check(capability_id: str, password: str):
        return {"success": True, "trace": request_metadata()}

    async def run():
        async with Client(
            server, client_info=Implementation(name="onsite-fixture", version="1")
        ) as client:
            first = await client.call_tool(
                "check",
                {"capability_id": "processor.scenario", "password": "private-sentinel"},
            )
            second = await client.call_tool(
                "check",
                {"capability_id": "program.deploy", "password": "private-sentinel"},
            )
            return first, second

    first, second = asyncio.run(run())
    a, b = first.data["trace"], second.data["trace"]
    assert a["session_id"] == b["session_id"]
    assert a["call_id"] != b["call_id"]
    assert a["client_name"] == "onsite-fixture"
    raw = path.read_text()
    assert "private-sentinel" not in raw and '"password"' not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    completed = [
        r for r in rows if r.get("tool") == "check" and r["event"] == "request_finished"
    ]
    assert len(completed) == 2
    assert all(r["duration_ms"] >= 0 for r in completed)
    assert completed[0]["arguments"]["capability_id"] == "processor.scenario"


def test_failure_logs_use_codes_without_exception_payloads():
    error = RuntimeError("FIELD-ROUTE-REQUIRED: password=private-sentinel")
    assert failure_summary(error) == {
        "status": "failed",
        "error_type": "RuntimeError",
        "reason_code": "FIELD-ROUTE-REQUIRED",
    }
    assert argument_summary(
        {
            "capability_id": "swm_handle.secret",
            "password": "secret",
            "stimulus": [{"value": "secret"}],
        }
    ) == {"stimulus_count": 1, "stimulus_names": []}


def test_cancelled_call_has_a_terminal_record(tmp_path):
    middleware = DiagnosticsMiddleware(source_sha=None, path=str(tmp_path / "log"))
    context = SimpleNamespace(
        method="tools/call",
        message=SimpleNamespace(name="check", arguments={}),
        fastmcp_context=None,
    )

    async def cancel(_):
        raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(middleware.on_request(context, cancel))
    rows = [json.loads(line) for line in (tmp_path / "log").read_text().splitlines()]
    assert rows[-1]["status"] == "cancelled"
    assert rows[0]["call_id"] == rows[-1]["call_id"]
    assert request_metadata() == {}
