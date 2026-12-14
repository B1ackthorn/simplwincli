"""The server stamps a readiness record from its event loop, so a wedged loop goes stale and fails the probe."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import tempfile
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from simplwin_fsio import pid_alive

RECORD_SCHEMA = "simplwin.mcp-readiness/v1"
HEALTH_SCHEMA = "simplwin.mcp-health/v1"
REFRESH_SECONDS = 10.0
MAX_AGE_SECONDS = 45.0
ASSET_VERIFY_SECONDS = 120.0
CONNECT_TIMEOUT_SECONDS = 2.0
DEFAULT_RECORD = "/tmp/simplwin-mcp-ready.json"

_INSPECTION_ROUTES = (
    "artifact.lpz.compare",
    "program.parse",
    "program.corpus.validate",
    "program.render",
    "program.config.report",
    "program.lint",
    "program.trace",
    "model.device_endpoints",
    "signal.resolve",
)


def record_path(env: dict[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("SIMPLWIN_READINESS_FILE", "").strip() or DEFAULT_RECORD)


def _roots(env: dict[str, str]) -> tuple[Path, Path, Path, Path]:
    return (
        Path(env.get("SIMPLWIN_REPO_ROOT", "/app")).resolve(),
        Path(env.get("SIMPL_PROGRAMS_ROOT", "/programs")).resolve(),
        Path(env.get("SIMPLWIN_ASSET_STORE", "/assets")).resolve(),
        Path(env.get("SIMPLWIN_OUTPUT_ROOT", "/outputs")).resolve(),
    )


def controller_checks(controller: Any, root: Path) -> dict[str, bool]:
    from simplwin_controller.registry import PRODUCT_PROVIDERS

    try:
        capabilities = controller.list_capabilities()
        checks = {
            "native_registry": bool(capabilities)
            and all(item["provider"] in PRODUCT_PROVIDERS for item in capabilities),
            "authoring_adapter": controller.describe_route("program.edit.structured").dispatch
            == "local-adapter",
            "inspection_adapters": all(
                controller.describe_route(capability_id).dispatch == "local-adapter"
                for capability_id in _INSPECTION_ROUTES
            ),
        }
        from smw_parser.semantic_ir import SEMANTIC_IR_SCHEMA

        source = root / "src" if (root / "src/smw_parser").is_dir() else root
        checks["semantic_ir_contract"] = (
            SEMANTIC_IR_SCHEMA == "simplwin.semantic-program/v1"
            and (source / "smw_parser/schemas/semantic-program-v1.schema.json").is_file()
        )
        return checks
    except Exception:
        return dict.fromkeys(
            (
                "native_registry",
                "authoring_adapter",
                "inspection_adapters",
                "semantic_ir_contract",
            ),
            False,
        )


def mount_checks(env: dict[str, str]) -> dict[str, bool]:
    _, programs, assets, outputs = _roots(env)
    return {
        "program_mount_readable": programs.is_dir() and os.access(programs, os.R_OK),
        "output_mount_writable": outputs.is_dir() and os.access(outputs, os.W_OK),
        "asset_store_readable": (assets / "registry.sqlite3").is_file()
        and os.access(assets / "registry.sqlite3", os.R_OK)
        and (assets / "blobs").is_dir(),
    }


def asset_registry_check(env: dict[str, str]) -> bool:
    from simplwin_assets import AssetStore

    try:
        return bool(AssetStore(_roots(env)[2], read_only=True).verify(full=False)["success"])
    except Exception:
        return False


def _write_record(path: Path, checks: dict[str, bool], started: float) -> None:
    document = {
        "schema_version": RECORD_SCHEMA,
        "pid": os.getpid(),
        "started": started,
        "stamped": time.time(),
        "checks": checks,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(document, stream, sort_keys=True)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


async def maintain(
    controller: Any,
    env: dict[str, str],
    *,
    refresh: float = REFRESH_SECONDS,
    asset_verify: float = ASSET_VERIFY_SECONDS,
) -> None:
    root = _roots(env)[0]
    path = record_path(env)
    started = time.time()
    asset_ok = False
    verified_at = float("-inf")
    while True:
        checks = await asyncio.to_thread(controller_checks, controller, root)
        checks.update(await asyncio.to_thread(mount_checks, env))
        if time.monotonic() - verified_at >= asset_verify:
            asset_ok = await asyncio.to_thread(asset_registry_check, env)
            verified_at = time.monotonic()
        checks["asset_registry"] = asset_ok
        try:
            await asyncio.to_thread(_write_record, path, checks, started)
        except OSError:
            pass
        await asyncio.sleep(refresh)


def lifespan(controller: Any, env: dict[str, str] | None = None):
    environment = dict(os.environ if env is None else env)

    @asynccontextmanager
    async def run(_server: Any) -> AsyncIterator[None]:
        if environment.get("MCP_TRANSPORT", "sse") == "stdio":
            yield
            return
        task = asyncio.create_task(maintain(controller, environment))
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            try:
                record_path(environment).unlink()
            except OSError:
                pass

    return run


def listener_target(env: dict[str, str]) -> str | tuple[str, int]:
    uds = env.get("MCP_BIND_UDS", "").strip()
    if uds:
        return uds
    return ("127.0.0.1", int(env.get("MCP_BIND_PORT", "8765")))


def listener_accepts(env: dict[str, str], timeout: float = CONNECT_TIMEOUT_SECONDS) -> bool:
    target = listener_target(env)
    family = socket.AF_UNIX if isinstance(target, str) else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(timeout)
            probe.connect(target)
        return True
    except (OSError, ValueError):
        return False


def _process_alive(pid: object) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    return pid_alive(pid)


def probe(env: dict[str, str] | None = None, *, now: float | None = None) -> dict[str, Any]:
    env = dict(os.environ if env is None else env)
    now = time.time() if now is None else now
    checks: dict[str, bool] = {}
    try:
        record = json.loads(record_path(env).read_text(encoding="utf-8"))
        if record.get("schema_version") != RECORD_SCHEMA or not isinstance(record.get("checks"), dict):
            raise ValueError("unrecognised readiness record")
    except (OSError, ValueError):
        record = None
    checks["readiness_record"] = record is not None
    if record is not None:
        age = now - float(record.get("stamped", float("-inf")))
        checks["record_fresh"] = -MAX_AGE_SECONDS <= age <= MAX_AGE_SECONDS
        checks["server_process"] = _process_alive(record.get("pid"))
        checks.update({str(name): value is True for name, value in record["checks"].items()})
    checks["listener_accepts"] = listener_accepts(env)
    return {"schema_version": HEALTH_SCHEMA, "ready": all(checks.values()), "checks": checks}
