from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

from simplwin_assets import AssetStore
from simplwin_controller.registry import PRODUCT_PROVIDERS


ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "src/mcp_server/Dockerfile"


def _local_copies() -> list[tuple[str, str]]:
    copies: list[tuple[str, str]] = []
    for raw in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line.startswith("COPY ") or "--from=" in line:
            continue
        arguments = line.removeprefix("COPY ").strip()
        assert not arguments.startswith("["), "JSON-array COPY must get an explicit parser"
        fields = shlex.split(arguments)
        assert len(fields) >= 2, line
        assert not any(item.startswith("--") for item in fields[:-1]), line
        copies.extend((source, fields[-1]) for source in fields[:-1])
    return copies


def test_product_image_physically_omits_oracle_plane() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    forbidden = (
        "src/simplwin_worker/",
        "src/simplwin_agent/",
        "simplwin_oracle",
        "spool_transport.py",
        "src/capabilities/registry.json",
        "native_host/",
    )
    assert all(token not in text for token in forbidden)
    assert "src/simplwin_controller/data/" in text
    assert "src/simplwin_controller/controller.py" in text
    assert "src/simplwin_controller/corpus.py" in text
    assert "src/simplwin_controller/schemas/" in text
    assert "src/simpl_compiler/" in text
    assert "src/simplwin_clz/" in text
    assert "src/simplwin_artifact/" in text
    assert "src/simplwin_authoring/" in text
    assert "src/smw_parser/" in text
    assert (ROOT / "src/smw_parser/schemas/semantic-program-v1.schema.json").is_file()
    assert "USER simplwin:simplwin" in text
    assert "HEALTHCHECK" in text
    assert "--require-hashes" in text
    assert "SIMPLWIN_OUTPUT_ROOT=/outputs" in text
    assert "src/simplwin_controller/transport.py" not in text
    controller_source = (ROOT / "src/simplwin_controller/controller.py").read_text()
    assert "_execute_windows" not in controller_source
    assert "WorkerTransport" not in controller_source


def test_smw_parser_copy_source_excludes_legacy_compile_bridge() -> None:
    assert not (ROOT / "src/smw_parser/compile_smw.py").exists()
    assert not (ROOT / "src/smw_parser/compile_smw.ps1").exists()
    assert not (ROOT / "src/smw_parser/scripts/dump_device_cues.ps1").exists()
    assert not [
        path
        for path in (ROOT / "src" / "smw_parser").rglob("compile_smw*")
        if "__pycache__" not in path.parts
    ]
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "**/__pycache__/" in dockerignore
    assert "**/*.pyc" in dockerignore
    assert "**/*.pyo" in dockerignore
    markers = (b"compile_smw", b"powershell.exe", b"cmd.exe", b"smpwin.exe")
    for path in (ROOT / "src" / "smw_parser").rglob("*.py"):
        source = path.read_bytes()
        for marker in markers:
            assert marker not in source, (path, marker)


def test_every_local_docker_copy_source_exists() -> None:
    for raw_source, _ in _local_copies():
        source = raw_source.rstrip("/")
        assert (ROOT / source).exists(), source


def test_copied_image_sources_start_mcp_without_checkout_fallback(tmp_path) -> None:
    image = tmp_path / "app"
    image.mkdir()
    for source, target in _local_copies():
        destination = image / target
        if (ROOT / source).is_dir():
            shutil.copytree(
                ROOT / source, destination, dirs_exist_ok=True,
                ignore=shutil.ignore_patterns("tests", "_re", "examples", "__pycache__", "*.pyc"),
            )
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / source, destination)

    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("SIMPL_", "SIMPLWIN_", "MCP_", "CRESTRON_"))}
    env.update(
        SIMPL_PROGRAMS_ROOT=str(tmp_path), SIMPLWIN_OUTPUT_ROOT=str(tmp_path),
        SIMPLWIN_REPO_ROOT=str(image), SIMPL_BENCH_ALLOWLIST="",
        MCP_BIND_HOST="127.0.0.1", SIMPLWIN_MCP_ACCESS_MODE="local-only",
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", """
import asyncio
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from fastmcp import Client
from mcp_server import simpl_mcp
from mcp_server.report_pages import prepare_report
from simplwin_controller import resume
from simplwin_controller.discovery import module_upgrade_schema
from simplwin_controller.registry import CapabilityRegistry
from simpl_compiler.splus_translate import requested_libraries
from simpl_compiler.splus_translate import translate_module_bytes
from simplwin_session.route import parse_routes
assert Path(simpl_mcp.__file__).is_relative_to(sys.argv[1])
assert parse_routes('host=socks5://NODE@127.0.0.1:1')['host'].kind == 'node-socks5'
assert prepare_report({'success': True}).response() == {'success': True}
assert Path(resume.__file__).is_relative_to(sys.argv[1])
assert module_upgrade_schema()['request_schema']
assert CapabilityRegistry().all()
library = b'#USER_SIMPLSHARP_LIBRARY "Example"'
source = b'DIGITAL_INPUT trigger;'
def shifted(payload):
    return b'FeSchVr=1' + bytes([10]) + bytes(byte << 1 for byte in payload)
assert requested_libraries(library) == requested_libraries(shifted(library)) == ('Example',)
plain = translate_module_bytes(source, stem='example')
encoded = translate_module_bytes(shifted(source), stem='example')
assert plain.csharp == encoded.csharp and ': SplusObject' in plain.csharp
async def check():
    async with Client(simpl_mcp.mcp) as client:
        tools = {tool.name for tool in await client.list_tools()}
        assert {'attribute_build_packages', 'program_resume_context'} <= tools, tools
asyncio.run(check())
packages = {path.name for path in Path(sys.argv[1]).iterdir() if (path / '__init__.py').is_file()}
outside = sorted(name for name, module in list(sys.modules.items())
                 if name.split('.')[0] in packages and getattr(module, '__file__', None)
                 and not Path(module.__file__).is_relative_to(sys.argv[1]))
assert not outside, outside
""", str(image)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_whole_directory_copy_sources_exclude_every_test_tree() -> None:
    dockerignore = [
        line.strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    for source, _ in _local_copies():
        if not source.endswith("/"):
            continue
        source_root = ROOT / source.rstrip("/")
        for tests in source_root.rglob("tests"):
            if tests.is_dir():
                relative = tests.relative_to(ROOT).as_posix() + "/"
                assert relative in dockerignore, relative
                exclusion = max(
                    index for index, pattern in enumerate(dockerignore) if pattern == relative
                )
                copied_root = source.rstrip("/") + "/"
                reincludes = [
                    index
                    for index, pattern in enumerate(dockerignore)
                    if pattern.startswith("!")
                    and pattern.removeprefix("!").startswith(copied_root)
                ]
                assert not reincludes or exclusion > max(reincludes), relative


def test_product_registry_contains_no_oracle_routes() -> None:
    registry = json.loads(
        (ROOT / "src/simplwin_controller/data/product_registry.json").read_text(encoding="utf-8")
    )
    assert all(item["provider"] in PRODUCT_PROVIDERS for item in registry["capabilities"])
    assert not any(item["kind"] == "worker-operation" for item in registry["surfaces"])


def test_dockerfile_uses_module_safe_entrypoints_and_readonly_assets() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    # The script form puts only src/mcp_server/ on sys.path; `-m` resolves imports against the WORKDIR.
    assert 'CMD ["python", "-m", "mcp_server.healthcheck"]' in text
    assert 'CMD ["python", "-m", "mcp_server.simpl_mcp"]' in text
    assert 'CMD ["python", "src/mcp_server/healthcheck.py"]' not in text
    assert 'CMD ["python", "src/mcp_server/simpl_mcp.py"]' not in text
    assert "COPY src/mcp_server/__init__.py ./mcp_server/__init__.py" in text
    assert "SIMPLWIN_ASSET_STORE_READONLY=1" in text
    assert (ROOT / "src" / "mcp_server" / "__init__.py").is_file()


def _chmod_tree_readonly(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        try:
            path.chmod(stat.S_IMODE(path.stat().st_mode) & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        except FileNotFoundError:
            continue
    root.chmod(stat.S_IMODE(root.stat().st_mode) & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _chmod_tree_writable(root: Path) -> None:
    root.chmod(0o755)
    for path in sorted(root.rglob("*")):
        try:
            path.chmod(0o755 if path.is_dir() else 0o644)
        except FileNotFoundError:
            continue


def _stamped_listener(tmp_path: Path, socket_dir: Path, env: dict[str, str]):
    import socket

    import pytest

    from mcp_server import readiness

    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("needs Unix domain sockets")

    sock_path = socket_dir / "mcp.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(sock_path))
    listener.listen(1)
    env["MCP_BIND_UDS"] = str(sock_path)
    env["SIMPLWIN_READINESS_FILE"] = str(tmp_path / "ready.json")
    checks = {
        **readiness.mount_checks(env),
        "asset_registry": readiness.asset_registry_check(env),
    }
    readiness._write_record(readiness.record_path(env), checks, time.time())
    return listener


def test_healthcheck_module_invocation_survives_a_readonly_asset_mount(tmp_path, socket_dir) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    assets = tmp_path / "assets"
    AssetStore(assets, create=True)
    outputs = tmp_path / "outputs"
    outputs.mkdir()

    _chmod_tree_readonly(assets)
    listener = None
    try:
        env = dict(os.environ)
        env.update(
            {
                "SIMPLWIN_REPO_ROOT": str(ROOT),
                "SIMPL_PROGRAMS_ROOT": str(programs),
                "SIMPLWIN_ASSET_STORE": str(assets),
                "SIMPLWIN_ASSET_STORE_READONLY": "1",
                "SIMPLWIN_OUTPUT_ROOT": str(outputs),
            }
        )
        listener = _stamped_listener(tmp_path, socket_dir, env)
        result = subprocess.run(
            [sys.executable, "-m", "mcp_server.healthcheck"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        report = json.loads(result.stdout)
        assert report["ready"] is True
        assert report["checks"]["asset_registry"] is True
    finally:
        if listener is not None:
            listener.close()
        _chmod_tree_writable(assets)


def test_semantic_healthcheck_accepts_initialized_mounts(monkeypatch, tmp_path, socket_dir, capsys) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    assets = tmp_path / "assets"
    AssetStore(assets, create=True)
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    env = {
        "SIMPLWIN_REPO_ROOT": str(ROOT),
        "SIMPL_PROGRAMS_ROOT": str(programs),
        "SIMPLWIN_ASSET_STORE": str(assets),
        "SIMPLWIN_OUTPUT_ROOT": str(outputs),
    }
    listener = _stamped_listener(tmp_path, socket_dir, env)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from mcp_server.healthcheck import main

    try:
        assert main() == 0
    finally:
        listener.close()
    report = json.loads(capsys.readouterr().out)
    assert report["ready"] is True
    assert all(report["checks"].values())
