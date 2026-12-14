from __future__ import annotations

import asyncio
import json
import os
import socket
import time
from pathlib import Path

import pytest

from mcp_server import readiness
from simplwin_assets import AssetStore

GOOD_CHECKS = {
    "native_registry": True,
    "asset_registry": True,
    "program_mount_readable": True,
}


@pytest.fixture
def roots(tmp_path: Path) -> dict[str, str]:
    programs = tmp_path / "programs"
    programs.mkdir()
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    assets = tmp_path / "assets"
    AssetStore(assets, create=True)
    return {
        "SIMPLWIN_REPO_ROOT": str(Path(readiness.__file__).resolve().parents[1]),
        "SIMPL_PROGRAMS_ROOT": str(programs),
        "SIMPLWIN_ASSET_STORE": str(assets),
        "SIMPLWIN_OUTPUT_ROOT": str(outputs),
        "SIMPLWIN_READINESS_FILE": str(tmp_path / "ready.json"),
    }


@pytest.fixture
def listener(request):
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("needs Unix domain sockets")
    path = request.getfixturevalue("socket_dir") / "mcp.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(4)
    yield str(path)
    server.close()


def _stamp(env: dict[str, str], **overrides: object) -> None:
    record = {
        "schema_version": readiness.RECORD_SCHEMA,
        "pid": os.getpid(),
        "started": time.time(),
        "stamped": time.time(),
        "checks": dict(GOOD_CHECKS),
    }
    record.update(overrides)
    Path(env["SIMPLWIN_READINESS_FILE"]).write_text(json.dumps(record), encoding="utf-8")


def _failed(report: dict) -> list[str]:
    return sorted(name for name, ok in report["checks"].items() if not ok)


def test_fresh_record_and_listener_are_ready(roots, listener) -> None:
    env = {**roots, "MCP_BIND_UDS": listener}
    _stamp(env)
    report = readiness.probe(env)
    assert report["ready"] is True
    assert report["schema_version"] == readiness.HEALTH_SCHEMA


def test_missing_record_is_unready(roots, listener) -> None:
    report = readiness.probe({**roots, "MCP_BIND_UDS": listener})
    assert _failed(report) == ["readiness_record"]


def test_unparseable_record_is_unready(roots, listener) -> None:
    env = {**roots, "MCP_BIND_UDS": listener}
    Path(env["SIMPLWIN_READINESS_FILE"]).write_text("{", encoding="utf-8")
    assert "readiness_record" in _failed(readiness.probe(env))


def test_stale_record_is_unready(roots, listener) -> None:
    env = {**roots, "MCP_BIND_UDS": listener}
    _stamp(env, stamped=time.time() - readiness.MAX_AGE_SECONDS - 5)
    assert _failed(readiness.probe(env)) == ["record_fresh"]


def test_dead_server_process_is_unready(roots, listener) -> None:
    env = {**roots, "MCP_BIND_UDS": listener}
    _stamp(env, pid=2**22 + 12345)
    assert _failed(readiness.probe(env)) == ["server_process"]


def test_failed_server_check_is_unready(roots, listener) -> None:
    env = {**roots, "MCP_BIND_UDS": listener}
    _stamp(env, checks={**GOOD_CHECKS, "asset_registry": False})
    assert _failed(readiness.probe(env)) == ["asset_registry"]


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")
def test_socket_inode_without_listener_is_unready(roots, socket_dir) -> None:
    path = socket_dir / "dead.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.close()
    assert path.exists()
    env = {**roots, "MCP_BIND_UDS": str(path)}
    _stamp(env)
    assert _failed(readiness.probe(env)) == ["listener_accepts"]


def test_tcp_listener_is_dialled(roots) -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    env = {**roots, "MCP_BIND_PORT": str(server.getsockname()[1])}
    _stamp(env)
    assert readiness.probe(env)["ready"] is True
    server.close()
    assert _failed(readiness.probe(env)) == ["listener_accepts"]


def test_missing_mounts_are_reported(roots) -> None:
    assert all(readiness.mount_checks(roots).values())
    broken = {
        **roots,
        "SIMPL_PROGRAMS_ROOT": roots["SIMPL_PROGRAMS_ROOT"] + "-gone",
        "SIMPLWIN_OUTPUT_ROOT": roots["SIMPLWIN_OUTPUT_ROOT"] + "-gone",
        "SIMPLWIN_ASSET_STORE": roots["SIMPLWIN_ASSET_STORE"] + "-gone",
    }
    assert not any(readiness.mount_checks(broken).values())


def test_unreadable_asset_registry_is_reported(roots) -> None:
    assert readiness.asset_registry_check(roots) is True
    registry = Path(roots["SIMPLWIN_ASSET_STORE"]) / "registry.sqlite3"
    registry.write_bytes(b"not a database")
    assert readiness.asset_registry_check(roots) is False


def test_broken_controller_fails_every_controller_check() -> None:
    class Broken:
        def list_capabilities(self):
            raise RuntimeError("controller gone")

    checks = readiness.controller_checks(Broken(), Path("/nonexistent"))
    assert checks and not any(checks.values())


def test_maintain_stamps_and_a_blocked_loop_stops_stamping(roots) -> None:
    class Controller:
        def list_capabilities(self):
            raise RuntimeError("unused")

    path = Path(roots["SIMPLWIN_READINESS_FILE"])

    async def scenario() -> tuple[float, float]:
        task = asyncio.create_task(
            readiness.maintain(Controller(), roots, refresh=0.05, asset_verify=0.05)
        )
        await asyncio.sleep(0.4)
        time.sleep(0.2)  # blocks the loop, as a wedged server would; a write already in a thread lands
        before = json.loads(path.read_text())["stamped"]
        time.sleep(0.5)
        after = json.loads(path.read_text())["stamped"]
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return before, after

    before, after = asyncio.run(scenario())
    assert before == after
    record = json.loads(path.read_text())
    assert record["pid"] == os.getpid()
    assert record["checks"]["asset_registry"] is True
    assert record["checks"]["native_registry"] is False
