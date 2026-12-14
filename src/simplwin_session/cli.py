from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .lease import (
    SessionLeaseError,
    TargetKey,
    force_release,
    lease_path,
    peek_holder,
    pid_alive,
)
from simplwin_fsio import cli_help

from .auth_ledger import AccountKey, AuthLedger
from .transcript import Expectation, TranscriptError, replay
from .probe import probe_banner, read_host_key
from .diagnostics import diagnose_processor
from .route import inspect_route


def _route(args: argparse.Namespace) -> int:
    print(json.dumps(inspect_route(args.host, args.port, expected_node=args.expect_node), indent=2, sort_keys=True))
    return 0


def _probe(args: argparse.Namespace) -> int:
    report = probe_banner(
        args.host, args.port, timeout=args.timeout, lease_dir=args.lease_dir
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ssh_banner_received"] else 1


def _auth(args: argparse.Namespace) -> int:
    key = AccountKey(args.host, args.port, args.username)
    book = AuthLedger(args.ledger_dir)
    if args.action == "clear-refusal":
        if not args.acknowledge_lockout_risk:
            print(json.dumps({
                "cleared": False,
                "reason": "clearing a refusal hold re-enables logins for an account the processor refused",
                "hint": "confirm the credential and that the account is not locked out, then pass --acknowledge-lockout-risk",
            }, indent=2))
            return 1
        print(json.dumps({"cleared": book.clear_refusal(key), "account": str(key)}, indent=2))
        return 0
    report = book.status(key)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["admissible"] else 1


def _hostkey(args: argparse.Namespace) -> int:
    report = read_host_key(
        args.host, args.port, timeout=args.timeout, pinned=args.pinned,
        pinned_as=args.pinned_as, lease_dir=args.lease_dir,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("matches_pinned", True) else 1


def _diagnose(args: argparse.Namespace) -> int:
    report = diagnose_processor(
        args.host, port=args.port, slot=args.slot, username=args.username,
        credential_ref=args.credential_ref, credential_file=args.credential_file, known_hosts=args.known_hosts,
        timeout=args.timeout, lease_dir=args.lease_dir, error_log=args.error_log, log_offset=args.log_offset,
        log_limit=args.log_limit, contains=args.contains, console_seconds=args.console_seconds,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "complete" else 1


def _status(args: argparse.Namespace) -> int:
    target = TargetKey(args.host, args.port)
    holder = peek_holder(target, args.lease_dir)
    if holder is None:
        print(json.dumps({"leased": False, "target": str(target)}, indent=2))
        return 0
    report = {
        "leased": True,
        "target": str(target),
        "lease_path": str(lease_path(target, args.lease_dir)),
        "holder_pid_alive": (
            None if holder.get("unreadable") else pid_alive(int(holder.get("pid", -1)))
        ),
        **holder,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def _release(args: argparse.Namespace) -> int:
    target = TargetKey(args.host, args.port)
    holder = peek_holder(target, args.lease_dir)
    if holder is None:
        print(json.dumps({"released": False, "reason": "not leased"}, indent=2))
        return 0
    alive = None if holder.get("unreadable") else pid_alive(int(holder.get("pid", -1)))
    if alive is not False and not args.force:
        print(
            json.dumps(
                {
                    "released": False,
                    "reason": (
                        "holder is alive"
                        if alive
                        else "holder record is unreadable, so liveness is unknown"
                    ),
                    "hint": "pass --force only once you know no session is running",
                },
                indent=2,
            )
        )
        return 1
    released = force_release(target, args.lease_dir)
    print(json.dumps({"released": released, "target": str(target)}, indent=2))
    return 0 if released else 1


def _replay(args: argparse.Namespace) -> int:
    verified = replay(args.transcript)
    expectations: list[Expectation] = []
    if args.expect_file:
        raw = json.loads(Path(args.expect_file).read_text(encoding="utf-8"))
        for item in raw:
            expectations.append(
                Expectation(
                    command=item["command"],
                    contains=item.get("contains"),
                    status=item.get("status", "ok"),
                )
            )
    failures = verified.verify_expected(expectations) if expectations else []
    report = {
        "transcript": str(verified.path),
        "content_sha256": verified.content_sha256,
        "schema": verified.header.get("schema"),
        "target": str(verified.target),
        "operation": verified.operation,
        "session_id": verified.header.get("session_id"),
        "commands": len(verified.commands()),
        "events": len(verified.events()),
        "verbs": len(verified.verbs()),
        "reconnects": len(verified.of_kind("reconnect")),
        "truncation": verified.of_kind("truncation"),
        "expectations_checked": len(expectations),
        "expectation_failures": failures,
        "passed": not failures,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not failures else 1


HOST = "the processor's address"
PORT = "the processor's SSH port"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin session",
        description=(
            "See who holds a processor's console, read its SSH banner or host key without logging in, "
            "read its errors and console output, and check a console transcript offline."
        ),
    )
    parser.add_argument(
        "--lease-dir",
        default=None,
        help=cli_help.LEASE_DIR,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    route = sub.add_parser("route", help="show how a processor is reached and the name its host key is pinned under; contacts nothing")
    route.add_argument("host", help=HOST)
    route.add_argument("--port", type=int, default=22, help=PORT)
    route.add_argument("--expect-node", default=None, help="refuse unless the configured route selects this site node")
    route.set_defaults(func=_route)

    probe = sub.add_parser("probe", help="read a processor's SSH banner without logging in")
    probe.add_argument("host", help=HOST)
    probe.add_argument("port", nargs="?", type=int, default=22, help=PORT)
    probe.add_argument("--timeout", type=float, default=5, help="deadline in seconds (max 60)")
    probe.set_defaults(func=_probe)

    hostkey = sub.add_parser(
        "hostkey",
        help="read the host key a processor presents, without logging in, and compare it with a pinned one",
    )
    hostkey.add_argument("host", help=HOST)
    hostkey.add_argument("port", nargs="?", type=int, default=22, help=PORT)
    hostkey.add_argument("--timeout", type=float, default=10, help="seconds to wait for the host key")
    hostkey.add_argument("--pinned", type=Path, default=None, help="known_hosts file holding the out-of-band pin")
    hostkey.add_argument("--pinned-as", default=None, help="the name the pin is recorded under, if not HOST")
    hostkey.set_defaults(func=_hostkey)

    diagnose = sub.add_parser(
        "diagnose", help="read a slot's program information, errors and console output over SSH; changes nothing"
    )
    diagnose.add_argument("host", help=HOST)
    diagnose.add_argument("--port", type=int, default=22, help=PORT)
    diagnose.add_argument("--slot", type=int, required=True, help=cli_help.SLOT)
    diagnose.add_argument("--username", default="crestron", help=cli_help.USERNAME)
    credential = diagnose.add_mutually_exclusive_group(required=True)
    credential.add_argument("--credential-ref", help=cli_help.CREDENTIAL_REF)
    credential.add_argument("--credential-file", type=Path, help=cli_help.CREDENTIAL_FILE)
    diagnose.add_argument("--error-log", action="store_true", help="also read the error-log entries that name the slot")
    diagnose.add_argument("--log-offset", type=int, default=0, help="matching entries to skip, counted from the newest")
    diagnose.add_argument("--log-limit", type=int, default=50, help="entries per page, 1-100")
    diagnose.add_argument("--console-seconds", type=int, default=0,
                          help="also watch the console for this long (1-30) and report what the processor prints")
    diagnose.add_argument("--contains", help="keep only log entries and console lines holding this text")
    diagnose.add_argument("--known-hosts", type=Path, required=True, help=cli_help.KNOWN_HOSTS)
    diagnose.add_argument("--timeout", type=float, default=8.0, help="per-command deadline, 1-12 seconds")
    diagnose.set_defaults(func=_diagnose)

    auth = sub.add_parser(
        "auth",
        help="show the logins recorded for a console account, or lift the hold a refused login set",
    )
    auth.add_argument("action", choices=["status", "clear-refusal"], help="status shows the record; clear-refusal lifts the hold")
    auth.add_argument("host", help=HOST)
    auth.add_argument("--port", type=int, default=22, help=PORT)
    auth.add_argument("--username", required=True, help="console user of the account")
    auth.add_argument("--ledger-dir", default=None, help="default: $SIMPLWIN_AUTH_LEDGER_DIR or ~/.local/state/simplwin/auth-ledger")
    auth.add_argument(
        "--acknowledge-lockout-risk", action="store_true",
        help="confirm clearing the hold may let a refused login lock the account; clear-refusal needs it",
    )
    auth.set_defaults(func=_auth)

    status = sub.add_parser("status", help="show who holds a processor's console, if anyone")
    status.add_argument("host", help=HOST)
    status.add_argument("port", type=int, help=PORT)
    status.set_defaults(func=_status)

    release = sub.add_parser(
        "release", help="free a processor's console for others; refuses a live holder without --force"
    )
    release.add_argument("host", help=HOST)
    release.add_argument("port", type=int, help=PORT)
    release.add_argument(
        "--force",
        action="store_true",
        help="release even though the holder may still be running",
    )
    release.set_defaults(func=_release)

    replay_cmd = sub.add_parser(
        "replay",
        help="check a console transcript has not been altered, and grade it, offline",
    )
    replay_cmd.add_argument("transcript", help="a transcript a run wrote with --transcript")
    replay_cmd.add_argument(
        "--expect-file",
        default=None,
        help="JSON list of {command, contains?, status?} expectations to grade against",
    )
    replay_cmd.set_defaults(func=_replay)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (SessionLeaseError, TranscriptError, ValueError, RuntimeError) as exc:
        print(f"simplwin session: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
