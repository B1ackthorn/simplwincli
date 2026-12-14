from __future__ import annotations

import socket
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")

from simplwin_assets import AssetStore

ROOT = Path(__file__).resolve().parents[2]


def _health(env: dict[str, str]) -> int:
    return subprocess.run(
        [sys.executable, "-m", "mcp_server.healthcheck"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    ).returncode


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")
def test_healthcheck_follows_a_running_server(tmp_path: Path, socket_dir: Path) -> None:
    for name in ("programs", "outputs"):
        (tmp_path / name).mkdir()
    AssetStore(tmp_path / "assets", create=True)
    socket_path = socket_dir / "mcp.sock"
    env = dict(os.environ)
    env.update(
        SIMPLWIN_REPO_ROOT=str(ROOT),
        SIMPL_PROGRAMS_ROOT=str(tmp_path / "programs"),
        SIMPLWIN_ASSET_STORE=str(tmp_path / "assets"),
        SIMPLWIN_ASSET_STORE_READONLY="1",
        SIMPLWIN_OUTPUT_ROOT=str(tmp_path / "outputs"),
        MCP_BIND_UDS=str(socket_path),
        MCP_TRANSPORT="streamable-http",
        SIMPLWIN_READINESS_FILE=str(tmp_path / "ready.json"),
        PYTHONPATH=os.pathsep.join([str(ROOT / "src"), env.get("PYTHONPATH", "")]),
    )
    server = subprocess.Popen(
        [sys.executable, "-m", "mcp_server.simpl_mcp"],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 60
        while _health(env) != 0:
            assert server.poll() is None, "server exited during startup"
            assert time.monotonic() < deadline, "server never became ready"
            time.sleep(0.5)
        server.send_signal(signal.SIGKILL)
        server.wait(timeout=10)
        assert socket_path.exists()
        assert _health(env) == 1
    finally:
        if server.poll() is None:
            server.kill()
            server.wait(timeout=10)
