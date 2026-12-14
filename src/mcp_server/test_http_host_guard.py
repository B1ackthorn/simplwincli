from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")

from simplwin_assets import AssetStore

ROOT = Path(__file__).resolve().parents[2]
INITIALIZE = json.dumps({
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "page", "version": "0"}},
})


def _status(port: int, transport: str, host: str, origin: str | None = None) -> int:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        if transport == "sse":
            connection.putrequest("GET", "/sse", skip_host=True)
        else:
            connection.putrequest("POST", "/mcp", skip_host=True)
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Accept", "application/json, text/event-stream")
            connection.putheader("Content-Length", str(len(INITIALIZE)))
        connection.putheader("Host", host)
        if origin:
            connection.putheader("Origin", origin)
        connection.endheaders(None if transport == "sse" else INITIALIZE.encode())
        return connection.getresponse().status
    finally:
        connection.close()


@pytest.fixture(params=["sse", "streamable-http"])
def loopback_server(request, tmp_path: Path):
    for name in ("programs", "outputs"):
        (tmp_path / name).mkdir()
    AssetStore(tmp_path / "assets", create=True)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("SIMPLWIN_MCP_", "SIMPLWIN_FIELD_", "FASTMCP_", "MCP_"))}
    env.update(
        SIMPLWIN_REPO_ROOT=str(ROOT),
        SIMPL_PROGRAMS_ROOT=str(tmp_path / "programs"),
        SIMPLWIN_ASSET_STORE=str(tmp_path / "assets"),
        SIMPLWIN_ASSET_STORE_READONLY="1",
        SIMPLWIN_OUTPUT_ROOT=str(tmp_path / "outputs"),
        MCP_BIND_HOST="127.0.0.1",
        MCP_BIND_PORT=str(port),
        MCP_TRANSPORT=request.param,
        SIMPLWIN_READINESS_FILE=str(tmp_path / "ready.json"),
        PYTHONPATH=os.pathsep.join([str(ROOT / "src"), env.get("PYTHONPATH", "")]),
    )
    server = subprocess.Popen(
        [sys.executable, "-m", "mcp_server.simpl_mcp"],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 60
        while True:
            assert server.poll() is None, "server exited during startup"
            assert time.monotonic() < deadline, "server never listened"
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.25)
        yield port, request.param
    finally:
        server.kill()
        server.wait(timeout=10)


def test_a_loopback_server_refuses_a_rebound_name_and_a_foreign_origin(loopback_server) -> None:
    port, transport = loopback_server

    assert _status(port, transport, f"127.0.0.1:{port}") == 200
    assert _status(port, transport, f"localhost:{port}") == 200
    assert _status(port, transport, f"attacker.example:{port}", f"http://attacker.example:{port}") == 421
    assert _status(port, transport, f"127.0.0.1:{port}", "https://attacker.example") == 403
