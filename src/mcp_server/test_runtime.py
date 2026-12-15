from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

import pytest

import mcp_server.runtime as runtime
from simplwin_fsio import write_atomic
from mcp_server.runtime import _parser, build_environment


@pytest.fixture(autouse=True)
def _stub_fastmcp_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    env_dir = tmp_path / "stub-fastmcp-env"
    env_dir.mkdir()
    monkeypatch.setattr(runtime, "ensure_environment", lambda digest: env_dir)
    return env_dir


def _args(tmp_path: Path, **overrides) -> argparse.Namespace:
    programs = tmp_path / "programs"
    assets = tmp_path / "assets"
    output = tmp_path / "outputs"
    known_hosts = tmp_path / "known_hosts"
    toolchain = tmp_path / "vendor-toolchain"
    for directory in (programs, assets, toolchain):
        directory.mkdir()
    known_hosts.write_text("", encoding="utf-8")
    argv = [
        "--programs-root", str(programs),
        "--asset-store", str(assets),
        "--output-root", str(output),
        "--known-hosts", str(known_hosts),
        "--vendor-toolchain-root", str(toolchain),
    ]
    args = _parser().parse_args(argv)
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def test_build_environment_matches_the_docker_compose_contract(tmp_path: Path) -> None:
    args = _args(tmp_path)
    env = build_environment(args)

    assert env["SIMPL_PROGRAMS_ROOT"] == str(args.programs_root)
    assert env["SIMPLWIN_ASSET_STORE"] == str(args.asset_store)
    assert env["SIMPLWIN_ASSET_STORE_READONLY"] == "1"
    assert env["SIMPLWIN_OUTPUT_ROOT"] == str((tmp_path / "outputs").resolve())
    assert env["SIMPL_KNOWN_HOSTS"] == str(args.known_hosts)
    assert env["SIMPL_VENDOR_TOOLCHAIN_ROOT"] == str(args.vendor_toolchain_root)
    assert env["SIMPL_BENCH_ALLOWLIST"] == ""
    assert env["MCP_BIND_HOST"] == "127.0.0.1"
    assert env["MCP_BIND_PORT"] == "8765"
    assert env["MCP_TRANSPORT"] == "sse"


def test_build_environment_creates_a_missing_output_root(tmp_path: Path) -> None:
    args = _args(tmp_path)
    assert not args.output_root.exists()

    build_environment(args)

    assert args.output_root.is_dir()


def test_build_environment_passes_through_the_allowlist(
    tmp_path: Path,
) -> None:
    args = _args(tmp_path, bench_allowlist="bench-1,bench-2")
    env = build_environment(args)

    assert env["SIMPL_BENCH_ALLOWLIST"] == "bench-1,bench-2"


def test_parser_rejects_a_programs_root_that_is_not_a_directory(tmp_path: Path) -> None:
    args = _args(tmp_path)
    argv = [
        "--programs-root", str(tmp_path / "missing"),
        "--asset-store", str(args.asset_store),
        "--output-root", str(args.output_root),
        "--known-hosts", str(args.known_hosts),
        "--vendor-toolchain-root", str(args.vendor_toolchain_root),
    ]
    with pytest.raises(SystemExit):
        _parser().parse_args(argv)


def test_build_environment_passes_the_deployment_boundary_through_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIMPLWIN_MCP_DISCOVERY_IDENTITY", "/run/keys/discovery.json")
    monkeypatch.setenv("SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION", "3")
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_MODE", "authenticated")

    env = build_environment(_args(tmp_path))

    assert env["SIMPLWIN_MCP_DISCOVERY_IDENTITY"] == "/run/keys/discovery.json"
    assert env["SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION"] == "3"
    assert env["SIMPLWIN_MCP_ACCESS_MODE"] == "authenticated"


def test_build_environment_invents_no_discovery_identity_of_its_own(tmp_path: Path) -> None:
    env = build_environment(_args(tmp_path))

    assert "SIMPLWIN_MCP_DISCOVERY_IDENTITY" not in env
    assert "SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION" not in env


def _credential_file(tmp_path: Path, text: str, mode: int = 0o600) -> Path:
    path = tmp_path / "live.env"
    write_atomic(path, text.encode())
    if mode != 0o600:
        path.chmod(mode)
    return path


def test_live_configuration_reaches_the_server_and_never_argv(tmp_path: Path) -> None:
    secret = _credential_file(tmp_path, "# console\nCRESTRON_USER=operator\nCRESTRON_PASS=s3cret\n")
    args = _args(
        tmp_path,
        credential_env_file=secret,
        target_routes="192.0.2.5=socks5://SITE-NODE@127.0.0.1:7213",
        target_policies="targets/site.json",
        transport="stdio",
    )

    env = build_environment(args)

    assert env["CRESTRON_USER"] == "operator"
    assert env["CRESTRON_PASS"] == "s3cret"
    assert env["SIMPLWIN_TARGET_ROUTES"] == "192.0.2.5=socks5://SITE-NODE@127.0.0.1:7213"
    assert env["SIMPL_TARGET_POLICIES"] == "targets/site.json"
    assert not any("s3cret" in str(value) for value in vars(args).values())


def test_the_server_never_imports_from_the_client_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}

    def _execve(path: str, argv: list[str], env: dict[str, str]) -> None:
        captured.update(path=path, argv=argv, env=env)

    monkeypatch.setattr(runtime.os, "execve", _execve)
    args = _args(tmp_path)
    monkeypatch.setattr(runtime, "_parser", lambda: _Fixed(args))

    monkeypatch.setattr(sys, "platform", "linux")
    runtime.main([])

    assert captured["argv"][1:] == ["-P", "-m", "mcp_server.simpl_mcp"]
    assert captured["env"]["PYTHONSAFEPATH"] == "1"
    assert captured["env"]["PYTHONPATH"].split(os.pathsep)[1] == str(runtime.ROOT)


def test_windows_launcher_loads_locked_site_paths_and_returns_server_status(tmp_path, monkeypatch, capfd):
    from mcp_server.environment import run_server

    locked = tmp_path / "locked dependencies"
    extensions = locked / "extensions"
    extensions.mkdir(parents=True)
    (extensions / "fixture_extension.py").write_text("message = 'ready'\n")
    (locked / "extensions.pth").write_text("extensions\n")
    package = locked / "mcp_server"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "simpl_mcp.py").write_text(
        "import sys\nfrom fixture_extension import message\n"
        "print(message, sys.flags.safe_path)\nraise SystemExit(7)\n"
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(locked), str(runtime.ROOT)))}
    monkeypatch.setattr(sys, "platform", "win32")

    assert run_server(env) == 7
    assert capfd.readouterr().out.strip() == "ready True"


class _Fixed:
    def __init__(self, args: argparse.Namespace) -> None:
        self._args = args

    def parse_args(self, argv: list[str] | None) -> argparse.Namespace:
        return self._args


def test_the_launcher_sets_no_lease_or_ledger_of_its_own(tmp_path: Path) -> None:
    env = build_environment(_args(tmp_path))

    for name in ("SIMPLWIN_SESSION_LEASE_DIR", "SIMPLWIN_AUTH_LEDGER_DIR", "TMPDIR"):
        assert env.get(name) == os.environ.get(name)


@pytest.mark.parametrize(
    ("text", "mode", "message"),
    [
        pytest.param("CRESTRON_PASS=x\n", 0o640, "mode 0600",
                     marks=pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")),
        ("CRESTRON_PASS=x\nPATH=/tmp\n", 0o600, "line 2"),
        ("CRESTRON_PASS=x\nCRESTRON_PASS=y\n", 0o600, "twice"),
        ("CRESTRON_USER=operator\n", 0o600, "no CRESTRON_PASS"),
    ],
)
def test_credential_env_file_is_refused_unless_owner_only_and_closed(
    tmp_path: Path, text: str, mode: int, message: str
) -> None:
    path = _credential_file(tmp_path, text, mode)
    with pytest.raises(ValueError, match=message) as refused:
        runtime.read_credential_env(path)
    assert "=x" not in str(refused.value) and "=y" not in str(refused.value)


def test_credential_env_file_may_not_be_a_symlink(tmp_path: Path) -> None:
    real = _credential_file(tmp_path, "CRESTRON_PASS=x\n")
    link = tmp_path / "link.env"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="regular non-symlink"):
        runtime.read_credential_env(link)


def test_a_malformed_route_table_is_refused_by_the_launcher(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="SIMPLWIN_TARGET_ROUTES"):
        build_environment(_args(tmp_path, target_routes="192.0.2.5=http://proxy:1"))


def test_field_launcher_runs_by_absolute_path_from_an_unrelated_directory(tmp_path: Path) -> None:
    from mcp_server import field_runtime

    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    result = subprocess.run(
        [sys.executable, str(Path(field_runtime.__file__).resolve()), "--help"],
        cwd=tmp_path, env=env, capture_output=True, text=True,
        timeout=60,  # Allow cold launcher imports on a contended runner.
    )
    assert result.returncode == 0, result.stderr
    assert "--direct" in result.stdout


def test_direct_field_launcher_does_not_inherit_a_remote_route_or_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp_server import field_runtime

    programs = tmp_path / "programs"
    programs.mkdir()
    monkeypatch.setenv("SIMPLWIN_REPO_ROOT", "/unavailable/remote/checkout")
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", "192.0.2.5=socks5://SITE@proxy:7103")
    monkeypatch.setenv("SIMPLWIN_FIELD_PROXY", "proxy:7103")
    monkeypatch.setenv("SIMPL_TARGET_POLICIES", "development-only.json")
    args = argparse.Namespace(
        programs_root=programs, state_dir=tmp_path / "state", credential_env_file=None,
        direct=True, proxy=None, nodes="*",
    )

    env = field_runtime.build_environment(args)

    assert env["SIMPLWIN_FIELD_ALLOW_DIRECT"] == "1"
    assert env["SIMPLWIN_FIELD_PROXY"] == ""
    assert env["SIMPLWIN_REPO_ROOT"] == str(field_runtime.ROOT.parent)
    assert "SIMPLWIN_TARGET_ROUTES" not in env
    assert "SIMPL_TARGET_POLICIES" not in env
    assert env["MCP_TRANSPORT"] == "stdio"
    assert env["SIMPLWIN_FIELD_HOSTS"] == ""

    args.field_hosts = "192.0.2.0/24, processor.example"
    assert field_runtime.build_environment(args)["SIMPLWIN_FIELD_HOSTS"] == args.field_hosts
    args.field_hosts = "192.0.2.300"
    with pytest.raises(ValueError, match="--field-hosts"):
        field_runtime.build_environment(args)
    args.field_hosts, args.direct, args.proxy = "192.0.2.0/24", False, "127.0.0.1:7213"
    with pytest.raises(ValueError, match="only with --direct"):
        field_runtime.build_environment(args)


def test_mounted_processor_file_is_private_and_loaded_only_at_startup(monkeypatch, tmp_path):
    from mcp_server import simpl_mcp as server

    secret = _credential_file(tmp_path, "CRESTRON_USER=operator\nCRESTRON_PASS=fixture-login\n")
    monkeypatch.setenv("SIMPLWIN_CREDENTIAL_ENV_FILE", str(secret))
    for name in ("CRESTRON_USER", "CRESTRON_PASS"):
        monkeypatch.setattr(server, name, "")
        monkeypatch.setenv(name, "")
    if os.name != "nt":
        secret.chmod(0o644)
        with pytest.raises(ValueError, match="mode 0600"):
            server._load_processor_login()
        assert not server.CRESTRON_PASS
        secret.chmod(0o600)
    server._load_processor_login()
    assert server.CRESTRON_USER == "operator" and server.CRESTRON_PASS == "fixture-login"
    assert os.environ["CRESTRON_PASS"] == server.CRESTRON_PASS
