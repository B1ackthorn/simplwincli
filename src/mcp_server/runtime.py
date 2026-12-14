"""Host-native launcher for the MCP service.

The smallest supportable runtime on a Linux host that already carries the
Crestron installation folder but has no Docker daemon: this
derives (or reuses) the same hash-verified FastMCP dependency environment
`src/mcp_server/environment.py` derives from `src/mcp_server/requirements.lock`,
points the *unchanged* `mcp_server.simpl_mcp` entrypoint at the operator's
real programs/assets/output/installation roots via the same environment
variables `docker-compose.yml` sets, and execs it in this process. No new
server logic exists here -- every safety gate (path confinement, read-only
programs/assets, empty-allowlist/empty-known-hosts fail-closed, installation-root
confinement) is the unchanged code in `src/mcp_server/simpl_mcp.py`.

    python3 -m mcp_server.runtime \\
        --programs-root /path/to/programs \\
        --asset-store /path/to/assets \\
        --output-root /path/to/outputs \\
        --known-hosts /path/to/crestron_known_hosts \\
        --vendor-toolchain-root /path/to/crestron-installation

The access boundary (`SIMPLWIN_MCP_ACCESS_*`) and the durable discovery
identity (`SIMPLWIN_MCP_DISCOVERY_IDENTITY` plus its anti-rollback floor
`SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION`) are inherited from
the launching environment rather than restated as flags here: they are one
deployment decision with one construction site, and a second copy of the rule
in this launcher is a second place for it to disagree. Export them beside the
command, or omit both discovery variables for the documented local-development
posture -- handles and cursors then derive from a published constant, computable
by anyone who can reach the port, and refused outright by any authenticated
runtime. That posture follows from the absence of key state, not from the bind
address: it is defensible on this launcher's default `--bind-host 127.0.0.1`,
and startup warns when `--bind-host` puts it anywhere else. A half-configured
pair is refused by name
(`MCPD-IDENTITY-NOT-CONFIGURED`) rather than guessed at. Keep the key state
outside the repository, mode 0600, and give every replica of one installation
the same bytes.

A live host server adds three pieces of server configuration,
none of them a tool argument: `--credential-env-file`, an owner-only file of
`CRESTRON_USER=`/`CRESTRON_PASS=` lines, so no secret reaches argv or a client
registration; `--target-routes`, the `SIMPLWIN_TARGET_ROUTES` table; and
`--target-policies`, which binds every live call to one per-site policy. The
login ledger and console lease are not configured here: the server inherits
the operator's defaults, so the CLI and this server share one ledger and one
lease per processor.

`--asset-store` and `--programs-root` are read by the server only; nothing
in this module or in `simpl_mcp.py` opens them for writing. Give the operator
account no write permission on those two paths (e.g. a read-only bind mount
or `chmod -R a-w`) for the same guarantee Compose's `:ro` volumes provide --
this launcher does not remount anything itself.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from simplwin_session.credentials import read_credential_env  # noqa: E402
from simplwin_session.route import parse_routes  # noqa: E402
from mcp_server.environment import ensure_environment, lock_digest, run_server  # noqa: E402


def _existing_dir(value: str) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"not a directory: {value!r}")
    return path


def _existing_file(value: str) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"not a file: {value!r}")
    return path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m mcp_server.runtime",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--programs-root", type=_existing_dir, required=True,
        help="read-only SIMPL program checkout (SIMPL_PROGRAMS_ROOT)",
    )
    parser.add_argument(
        "--asset-store", type=_existing_dir, required=True,
        help="read-only immutable asset store mirror (SIMPLWIN_ASSET_STORE)",
    )
    parser.add_argument(
        "--output-root", type=Path, required=True,
        help="writable output root for builds/candidates (SIMPLWIN_OUTPUT_ROOT); "
        "created if it does not already exist",
    )
    parser.add_argument(
        "--known-hosts", type=_existing_file, required=True,
        help="operator-maintained pinned SSH host-key file (SIMPL_KNOWN_HOSTS); "
        "an empty file disables deployment safely",
    )
    parser.add_argument(
        "--vendor-toolchain-root", type=_existing_dir, required=True,
        help="the plain Crestron installation folder (SIMPL_VENDOR_TOOLCHAIN_ROOT)",
    )
    parser.add_argument(
        "--bench-allowlist", default="",
        help="comma-separated live bench hosts (SIMPL_BENCH_ALLOWLIST); "
        "empty disables bench and deploy operations; field sessions use their own settings",
    )
    parser.add_argument(
        "--credential-env-file", type=Path, default=None,
        help="owner-only file of CRESTRON_USER=/CRESTRON_PASS= lines; the "
        "console login, kept out of argv and client registrations",
    )
    parser.add_argument(
        "--target-routes", default="",
        help="SIMPLWIN_TARGET_ROUTES: HOST=socks5://NODE@127.0.0.1:PORT,...",
    )
    parser.add_argument(
        "--target-policies", default="",
        help="SIMPL_TARGET_POLICIES: comma-separated per-site target policies "
        "under --programs-root; binds every live call to one of them",
    )
    parser.add_argument("--bind-host", default="127.0.0.1")
    parser.add_argument("--bind-port", type=int, default=8765)
    parser.add_argument(
        "--bind-uds", default="",
        help="Unix domain socket path (MCP_BIND_UDS); binds there instead of "
        "--bind-host/--bind-port when set. See src/mcp_server/simpl_mcp.py "
        "_run_server and the docker-compose.yml public-sandbox profile.",
    )
    parser.add_argument("--transport", default="sse", choices=("sse", "stdio", "streamable-http"))
    return parser


def build_environment(args: argparse.Namespace) -> dict[str, str]:
    output_root = args.output_root.expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    digest = lock_digest()
    env_dir = ensure_environment(digest)

    env = dict(os.environ)
    pythonpath = [str(env_dir), str(ROOT)]
    existing = env.get("PYTHONPATH")
    if existing:
        pythonpath.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    # Isolate module search so a checkout in the client's working directory cannot shadow the installed server.
    env["PYTHONSAFEPATH"] = "1"
    env["SIMPLWIN_REPO_ROOT"] = str(ROOT.parent)
    env["SIMPL_PROGRAMS_ROOT"] = str(args.programs_root)
    env["SIMPLWIN_ASSET_STORE"] = str(args.asset_store)
    env["SIMPLWIN_ASSET_STORE_READONLY"] = "1"
    env["SIMPLWIN_OUTPUT_ROOT"] = str(output_root)
    env["SIMPL_KNOWN_HOSTS"] = str(args.known_hosts)
    env["SIMPL_VENDOR_TOOLCHAIN_ROOT"] = str(args.vendor_toolchain_root)
    env["SIMPL_BENCH_ALLOWLIST"] = args.bench_allowlist
    env["MCP_BIND_HOST"] = args.bind_host
    env["MCP_BIND_PORT"] = str(args.bind_port)
    env["MCP_TRANSPORT"] = args.transport
    if args.credential_env_file is not None:
        path = args.credential_env_file.expanduser().absolute()
        env.update(read_credential_env(path))
        env["SIMPLWIN_CREDENTIAL_ENV_FILE"] = str(path)
    if args.target_routes:
        parse_routes(args.target_routes)
        env["SIMPLWIN_TARGET_ROUTES"] = args.target_routes
    if args.target_policies:
        env["SIMPL_TARGET_POLICIES"] = args.target_policies
    if args.bind_uds:
        env["MCP_BIND_UDS"] = args.bind_uds
    return env


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    env = build_environment(args)
    return run_server(env)


if __name__ == "__main__":
    raise SystemExit(main())
