from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from simplwin_fsio.privacy import PrivateFileError, private_input

from .audit import verify_chain
from .basic import MAX_PASSWORD, BasicCredentialStore
from .errors import AccessContractError
from .grant import OPERATIONS, build_grant
from .service import DEFAULT_AUDIENCE
from .tokens import PREFIX, McpTokenStore


def _target(spec: str) -> dict[str, object]:
    """A Home log is processor-wide, independent of SIMPL slots."""

    host, _, slots = spec.partition(":")
    if not host or not slots:
        raise argparse.ArgumentTypeError(
            f"--target must be HOST:SLOTS, e.g. '192.0.2.100:1', got {spec!r}"
        )
    try:
        parts = slots.split(",")
        parsed = [int(item) for item in parts if item and item not in ("home-logs", "home-log-refresh")]
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"--target accepts slot numbers, home-logs or home-logs,home-log-refresh, got {slots!r}"
        ) from None
    target = {"host": host, "slots": parsed}
    if "home-logs" in parts:
        target["home_logs"] = True
    if "home-log-refresh" in parts:
        target["home_log_refresh"] = True
    return target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m mcp_server.access.cli",
        description="Mint, list and revoke MCP access credentials, and verify "
        "the access audit chain.",
    )
    parser.add_argument("--store", help="credential store JSON path")
    parser.add_argument("--audit", help="access audit JSON-lines path")
    parser.add_argument("--basic", help="username/password store JSON path")
    sub = parser.add_subparsers(dest="command", required=True)

    mint = sub.add_parser("mint", help="mint one scoped credential")
    mint.add_argument("--subject", required=True, help="who this credential is for")
    mint.add_argument("--label", default="", help="free-text operator note")
    mint.add_argument(
        "--operation",
        action="append",
        default=[],
        metavar="CLASS",
        required=True,
        help=f"repeatable; one of {list(OPERATIONS)}",
    )
    mint.add_argument(
        "--corpus",
        action="append",
        default=[],
        metavar="PREFIX",
        required=True,
        help="repeatable programs-root path prefix, e.g. 'Site/Building'. "
        "'*' is the explicit owner-wide form.",
    )
    mint.add_argument(
        "--target",
        action="append",
        default=[],
        type=_target,
        metavar="HOST:SLOTS",
        help="repeatable, e.g. '192.0.2.100:1' or '192.0.2.101:home-logs'. Add ,home-log-refresh to permit "
             "a filtered console log request on that Home host.",
    )
    mint.add_argument("--output-namespace", required=True)
    mint.add_argument("--ttl-days", type=int, default=7)
    mint.add_argument("--audience", default=DEFAULT_AUDIENCE)
    mint.add_argument("--created-by", default="operator")

    sub.add_parser("list", help="credential metadata (never a secret or its hash)")

    revoke = sub.add_parser("revoke", help="revoke one credential by handle")
    revoke.add_argument("handle", help="the `swm_<id>` handle, or the bare id")
    revoke.add_argument("--by", default="operator")

    sub.add_parser("verify", help="replay the audit chain and count its records")

    basic_set = sub.add_parser(
        "basic-set", help="bind one username/password to an existing live handle"
    )
    basic_set.add_argument("--username", required=True)
    basic_set.add_argument(
        "--handle", required=True, help="the swm_<id> handle this login maps to"
    )
    basic_set.add_argument(
        "--password-file",
        required=True,
        help="path to a file holding the password, or '-' to read one line from stdin",
    )
    basic_set.add_argument("--created-by", default="operator")

    sub.add_parser(
        "basic-list", help="username/handle/created metadata (never a password or its hash)"
    )

    basic_remove = sub.add_parser("basic-remove", help="remove one username/password login")
    basic_remove.add_argument("username")

    return parser


def _read_password(path: str) -> str:
    """Read one bounded line from the file or stdin, preserving significant password whitespace."""

    if path == "-":
        line = sys.stdin.readline(MAX_PASSWORD + 2)
    else:
        file_path = Path(path)
        try:
            with private_input(file_path, label="password file") as stream:
                line = stream.readline(4 * MAX_PASSWORD + 2).decode("utf-8")
        except (OSError, UnicodeError, PrivateFileError) as exc:
            raise AccessContractError("the password file must be a private regular file in UTF-8") from exc
    password = line[:-1] if line.endswith("\n") else line
    password = password[:-1] if password.endswith("\r") else password
    if not password:
        raise AccessContractError("the password file/stdin produced an empty password")
    if len(password) > MAX_PASSWORD:
        raise AccessContractError("the password file/stdin exceeds the bounded password length")
    return password


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "verify":
        if not args.audit:
            parser.error("verify requires --audit")
        print(json.dumps({"records": verify_chain(args.audit)}, indent=2))
        return 0

    if args.command in ("basic-list", "basic-remove", "basic-set"):
        if not args.basic:
            parser.error(f"{args.command} requires --basic")
        basic_store = BasicCredentialStore(args.basic)

        if args.command == "basic-list":
            print(json.dumps(basic_store.list_users(), indent=2, sort_keys=True))
            return 0

        if args.command == "basic-remove":
            removed = basic_store.remove_user(args.username)
            print(json.dumps({"username": args.username, "removed": removed}))
            return 0 if removed else 1

        if not args.store:
            parser.error("basic-set requires --store, to check the handle it binds")
        token_id = args.handle.removeprefix(PREFIX)
        status = McpTokenStore(args.store).token_status(token_id)
        if status != "live":
            print(f"refused: handle {args.handle!r} is {status}", file=sys.stderr)
            return 2
        try:
            password = _read_password(args.password_file)
            basic_store.set_user(
                args.username,
                password,
                handle=PREFIX + token_id,
                created_by=args.created_by,
            )
        except AccessContractError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"username": args.username, "handle": PREFIX + token_id}))
        return 0

    if not args.store:
        parser.error(f"{args.command} requires --store")
    store = McpTokenStore(args.store)

    if args.command == "list":
        print(json.dumps(store.list_tokens(), indent=2, sort_keys=True))
        return 0

    if args.command == "revoke":
        revoked = store.revoke(args.handle, by=args.by)
        print(json.dumps({"handle": args.handle, "revoked": revoked}))
        return 0 if revoked else 1

    try:
        grant = build_grant(
            subject=args.subject,
            audience=args.audience,
            operations=args.operation,
            corpus=args.corpus,
            targets=args.target,
            output_namespace=args.output_namespace,
        )
        minted = store.mint(
            grant=grant,
            label=args.label,
            created_by=args.created_by,
            ttl_days=args.ttl_days,
        )
    except AccessContractError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "handle": minted.handle,
                "credential": minted.token,
                "audience": grant.audience,
                "expires_utc": minted.expires_utc,
                "grant": grant.to_dict(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
