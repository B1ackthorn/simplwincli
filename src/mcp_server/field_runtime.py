"""Start a field MCP on an on-site computer without a compiler or asset store."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_server.runtime import read_credential_env  # noqa: E402
from mcp_server.environment import ensure_environment, lock_digest, run_server  # noqa: E402


def _field_hosts(args) -> str:
    listed = getattr(args, "field_hosts", None)
    if listed is None:
        return ""
    if not args.direct:
        raise ValueError("--field-hosts applies only with --direct")
    from simplwin_session.host_scope import HostScope

    try:
        HostScope.parse(listed)
    except ValueError as exc:
        raise ValueError(f"--field-hosts: {exc}") from None
    return listed


def build_environment(args) -> dict[str, str]:
    hosts = _field_hosts(args)
    root = args.programs_root.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(
            "programs-root must be a directory containing the job's SMW and SIG"
        )
    state = args.state_dir.expanduser().absolute()
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ("outputs", "assets", "toolchain"):
        (state / name).mkdir(exist_ok=True, mode=0o700)
    known_hosts = state / "known_hosts"
    descriptor = os.open(
        known_hosts, os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600
    )
    os.close(descriptor)
    env = dict(os.environ)
    for name in tuple(env):
        if name.startswith("SIMPLWIN_MCP_ACCESS_") or name in (
            "SIMPLWIN_MCP_REQUIRE_ACCESS",
            "SIMPLWIN_FIELD_OAUTH_CONFIG",
            "SIMPLWIN_FIELD_PASSWORD_AUTH",
        ):
            env.pop(name)
    if args.credential_env_file:
        env.update(read_credential_env(args.credential_env_file.expanduser()))
    env.update(
        {
            "SIMPL_PROGRAMS_ROOT": str(root),
            "SIMPLWIN_REPO_ROOT": str(ROOT.parent),
            "SIMPLWIN_OUTPUT_ROOT": str(state / "outputs"),
            "SIMPLWIN_ASSET_STORE": str(state / "assets"),
            "SIMPL_VENDOR_TOOLCHAIN_ROOT": str(state / "toolchain"),
            "SIMPLWIN_FIELD_ENABLED": "1",
            "SIMPLWIN_FIELD_KNOWN_HOSTS": str(known_hosts),
            "SIMPLWIN_FIELD_ALLOW_DIRECT": "1" if args.direct else "0",
            "SIMPLWIN_FIELD_HOSTS": hosts,
            "SIMPLWIN_FIELD_PROXY": args.proxy or "",
            "SIMPLWIN_FIELD_NODES": args.nodes,
            "SIMPLWIN_MCP_DIAGNOSTICS": str(state / f"requests-{os.getpid()}.jsonl"),
            "SIMPLWIN_MCP_ACCESS_MODE": "local-only",
            "SIMPLWIN_FIELD_ONLY": "1",
            "SIMPLWIN_AUTH_LEDGER_DIR": str(state / "auth-ledger"),
            "MCP_TRANSPORT": "stdio",
            "MCP_BIND_HOST": "127.0.0.1",
        }
    )
    for name in (
        "SIMPL_BENCH_ALLOWLIST",
        "SIMPL_TARGET_POLICIES",
        "SIMPLWIN_TARGET_ROUTES",
    ):
        env.pop(name, None)
    return env


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--programs-root", type=Path, required=True)
    parser.add_argument(
        "--state-dir", type=Path, default=Path.home() / ".local/state/simplwin/field"
    )
    parser.add_argument("--credential-env-file", type=Path)
    route = parser.add_mutually_exclusive_group(required=True)
    route.add_argument(
        "--direct", action="store_true", help="use this computer's on-site LAN"
    )
    route.add_argument("--proxy", help="remote operator SOCKS host:port")
    parser.add_argument(
        "--nodes", default="*", help="comma-separated allowed site node IDs"
    )
    parser.add_argument(
        "--field-hosts",
        help="with --direct: comma-separated addresses, CIDR ranges and hostnames field_open "
        "may reach, replacing the default of this computer's connected subnets",
    )
    args = parser.parse_args(argv)
    try:
        env = build_environment(args)
    except ValueError as exc:
        parser.error(str(exc))
    env["PYTHONPATH"] = os.pathsep.join(
        (
            str(ensure_environment(lock_digest())),
            str(ROOT),
        )
    )
    return run_server(env)


if __name__ == "__main__":
    raise SystemExit(main())
