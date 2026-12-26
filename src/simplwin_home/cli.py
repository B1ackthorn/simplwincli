from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Sequence

from simplwin_assets import AssetStoreError, SourceError
from simplwin_fsio import cli_help

from .corpus import HomeCorpusContract, validate_home_corpus
from .diagnostics import (
    DEFAULT_DEADLINE_SECONDS,
    DEFAULT_MAX_RESPONSE_BYTES,
    HomeDiagnosticsError,
    probe_home_rest,
)
from .importer import HomeImportError, handoff_home_import, plan_home_import
from .extension import fetch_extension_packages
from .logs import DEFAULT_LIMIT, KINDS, MAX_LIMIT, HomeLogError, build_query, read_saved
from .project_build import build_locked_home_project, discover_home_toolchain
from .ui_definition import UiDefinitionError, lint_ui_definition, load_vocabulary


def _add_log_filters(command: argparse.ArgumentParser) -> None:
    command.add_argument("--today", action="store_true", help="only the newest current log")
    command.add_argument("--date", action="append", dest="dates", help="a log date, YYYY-MM-DD; repeat for more")
    command.add_argument("--from-date", help="first date of a range; needs --to-date")
    command.add_argument("--to-date", help="last date of a range, within 31 days of --from-date")
    command.add_argument("--since", help="HH:MM[:SS] or YYYY-MM-DDTHH:MM[:SS] in processor local time")
    command.add_argument("--until", help="inclusive end, written like --since")
    command.add_argument(
        "--kind", action="append", dest="kinds", choices=KINDS, metavar="KIND",
        help="repeat to combine %(choices)s. Use trace for event logic, IF results, native operations, "
             "Do Not Disturb changes and callbacks. Use timeline for the default records and trace together",
    )
    command.add_argument(
        "--trace-details", action="store_true",
        help="include private trace labels, IF values and route arguments. Selects trace if no kind is given",
    )
    command.add_argument("--contains", help="keep records whose redacted line contains this text")
    command.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help=f"records to return, 1 to {MAX_LIMIT}")
    command.add_argument("--offset", type=int, default=0, help="records to skip; pass the reply's next_offset")
    command.add_argument("--newest-first", action="store_true", help="page back from the latest record")
    command.add_argument(
        "--list", action="store_true", dest="list_only", help="list the log files without reading their records",
    )


def _log_query(args: argparse.Namespace):
    return build_query(
        today=args.today, dates=args.dates, from_date=args.from_date, to_date=args.to_date, since=args.since,
        until=args.until, kinds=args.kinds, contains=args.contains, limit=args.limit, offset=args.offset,
        newest_first=args.newest_first, trace_details=args.trace_details, console=getattr(args, "console", False),
    )


def _fetch_logs(args: argparse.Namespace) -> dict:
    from simplwin_session.credentials import read_credential_file
    from simplwin_session.diagnostics import _password
    from simplwin_session.transports import pinned_known_hosts, validated_sftp_factory, validated_ssh_factory

    from .log_fetch import fetch_logs
    from .log_watch import validate_fetch

    query = _log_query(args)
    if not 1 <= args.timeout <= 60 or not 1 <= args.deadline <= 600:
        raise ValueError("--timeout is 1 to 60 seconds and --deadline 1 to 600")
    validate_fetch(query, args.watch_seconds, list_only=args.list_only, deadline=args.deadline, stream=args.stream,
                   refresh=args.refresh_log)
    username = args.username
    if args.credential_file is not None:
        file_username, password = read_credential_file(args.credential_file)
        username = file_username or username
    else:
        password = _password(args.credential_ref)
    if not username:
        raise ValueError("supply a username in the credential file or with --username")
    if args.refresh_log:
        factory = validated_ssh_factory(
            args.host, args.port, username=username, password=password, identity_file=None,
            known_hosts=args.known_hosts, timeout=args.timeout,
        )
    else:
        factory = validated_sftp_factory(
            args.host, args.port, username=username, password=password,
            known_hosts_snapshot=pinned_known_hosts(args.known_hosts).read_bytes(), timeout=args.timeout,
        )
    return fetch_logs(
        host=args.host, port=args.port, query=query, factory=factory, list_only=args.list_only,
        capture=args.output, secrets=(password,), lease_dir=args.lease_dir, deadline_seconds=args.deadline,
        watch_seconds=args.watch_seconds, emit=_stream_event if args.stream else None, refresh_log=args.refresh_log,
    )


def _stream_event(event: dict) -> None:
    print(json.dumps(event, sort_keys=True), flush=True)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin home",
        description="Build and hand off Crestron Home drivers and extensions, check devices, read logs and search Setup maps.",
    )
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate-corpus", help="check a Home driver checkout against its pinned corpus file")
    validate.add_argument("contract", type=Path, help="the corpus JSON that pins the repository and its commit")
    validate.add_argument("--checkout", type=Path, required=True, help="the driver's Git checkout at that commit")
    lint = commands.add_parser(
        "ui-lint", help="check an extension UI definition's structure, cross-references and vocabulary",
    )
    lint.add_argument("definition", type=Path, help="the extension's UI definition file")
    lint.add_argument("--translations", type=Path, help="translations JSON whose keys the definition must use")
    lint.add_argument(
        "--reference", type=Path,
        help="your copy of Crestron's published icons-and-colors reference, or its skill directory",
    )
    toolchain = commands.add_parser("toolchain-profile", help="describe the local .NET SDK for a Home package profile")
    toolchain.add_argument("--dotnet", type=Path, required=True, help="the dotnet executable")
    fetch = commands.add_parser("fetch", help="fetch the extension project's hash-pinned NuGet packages into a store")
    fetch.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    fetch.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    build = commands.add_parser("build", help="build a locked Home DLL and package with the selected local .NET SDK")
    build.add_argument("--provider", choices=("ide",), required=True, help="the build route; ide is the only one")
    build.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    build.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    build.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    build.add_argument("--output", type=Path, required=True, help="the build folder to create")
    build.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    build.add_argument("--dotnet", type=Path, default=Path("dotnet"), help="the dotnet executable; defaults to dotnet on PATH")
    cli_help.hide_spellings(build, build.add_argument(
        "--timeout", "--timeout-seconds", dest="timeout_seconds", type=int, default=600,
        help="seconds each .NET restore or build step may take, 30 to 3600",
    ), "--timeout-seconds")
    for name, text in (
        ("import-plan", "plan copying a built .pkg to the Home processor's import folder; contacts nothing"),
        ("import-handoff", "copy a planned .pkg to the Home processor's import folder over SFTP; changes the processor"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("--package", type=Path, required=True, help="the built Home .pkg")
        command.add_argument("--build-result", type=Path, required=True, help="the build result home build wrote for it")
        command.add_argument("--host", required=True, help="the Home processor's address")
        command.add_argument("--port", type=int, default=22, help="the processor's SSH port")
        command.add_argument("--known-hosts", type=Path, required=True, help=cli_help.KNOWN_HOSTS)
    handoff = commands.choices["import-handoff"]
    handoff.add_argument("--plan-sha256", required=True, help="the plan digest import-plan printed")
    handoff.add_argument("--authorize-write", action="store_true", help="confirm the processor may be changed; without it, the command refuses")
    handoff.add_argument("--username", help="console user, unless the credential file names one")
    auth = handoff.add_mutually_exclusive_group(required=True)
    auth.add_argument("--credential-ref", help=cli_help.CREDENTIAL_REF)
    auth.add_argument("--credential-file", type=Path, help=cli_help.CREDENTIAL_FILE)
    handoff.add_argument("--timeout", type=float, default=20.0,
                         help="bound for each SSH handshake phase and each SFTP request, 1-60 seconds")
    cli_help.hide_spellings(handoff, handoff.add_argument(
        "--deadline-seconds", "--deadline", dest="deadline", type=float, default=300.0,
        help="seconds the whole handoff may take, from login to the final check, 10 to 900",
    ), "--deadline")
    handoff.add_argument("--lease-dir", type=Path, help=cli_help.LEASE_DIR)
    diagnostics = commands.add_parser(
        "diagnostics", help="check a Crestron Home processor's web API answers and lists its devices; reads only",
    )
    diagnostics.add_argument("--host", required=True, help="the Home processor's address")
    diagnostics.add_argument("--port", type=int, default=443, help="the web API's HTTPS port")
    diagnostics.add_argument(
        "--auth-token-ref", required=True,
        help="env-dev:NAME reference to the Web API Settings auth token, never a literal",
    )
    diagnostics.add_argument("--proxy", help="SOCKS5 proxy as host:port, e.g. 127.0.0.1:7103")
    diagnostics.add_argument("--proxy-username", help="SOCKS5 RFC1929 username; requires --proxy-password-ref")
    diagnostics.add_argument(
        "--proxy-password-ref", help="env-dev:NAME reference to the SOCKS5 RFC1929 password, never a literal",
    )
    diagnostics.add_argument(
        "--ca-file", type=Path, help="pinned CA certificate; omit to use the normal system trust store",
    )
    diagnostics.add_argument(
        "--tls-server-name", help="TLS SNI/hostname-verification name, if it differs from --host",
    )
    diagnostics.add_argument("--timeout", type=float, default=10.0, help="seconds each request may take")
    diagnostics.add_argument(
        "--deadline-seconds", type=float, default=DEFAULT_DEADLINE_SECONDS, help="seconds the whole check may take"
    )
    diagnostics.add_argument(
        "--max-response-bytes", type=int, default=DEFAULT_MAX_RESPONSE_BYTES, help="largest reply accepted, in bytes"
    )
    log_read = commands.add_parser(
        "log-read", help="read saved Home diagnostic logs or a saved capture; contacts nothing",
    )
    log_read.add_argument(
        "paths", type=Path, nargs="+",
        help="YYYY-MM-DD.log or Log-YYYY-MM-DD.bac files, folders of them, or one capture folder",
    )
    log_read.add_argument(
        "--console", action="store_true",
        help="read recognized Home trace messages from one saved YYYY-MM-DD.log console transcript",
    )
    _add_log_filters(log_read)
    log_fetch = commands.add_parser(
        "log-fetch", help="read a Home processor's diagnostic logs over SFTP, today's by default; changes nothing on it",
    )
    log_fetch.add_argument("--host", required=True, help="the Home processor's address")
    log_fetch.add_argument("--port", type=int, default=22, help="the processor's SSH port")
    log_fetch.add_argument("--known-hosts", type=Path, required=True, help=cli_help.KNOWN_HOSTS)
    log_fetch.add_argument("--username", help="console user, unless the credential file names one")
    log_auth = log_fetch.add_mutually_exclusive_group(required=True)
    log_auth.add_argument("--credential-ref", help=cli_help.CREDENTIAL_REF)
    log_auth.add_argument("--credential-file", type=Path, help=cli_help.CREDENTIAL_FILE)
    log_fetch.add_argument(
        "--output", type=Path, help="new owner-only folder keeping the redacted lines, to page again without a login",
    )
    log_fetch.add_argument("--timeout", type=float, default=20.0, help="seconds each SSH handshake phase may take, 1 to 60")
    log_fetch.add_argument("--deadline", type=float, default=120.0, help="seconds for SFTP after login, 1 to 600")
    log_fetch.add_argument("--lease-dir", help=cli_help.LEASE_DIR)
    log_fetch.add_argument(
        "--watch-seconds", type=int, help="follow only new lines for 1 to 60 seconds in one read-only session",
    )
    log_fetch.add_argument(
        "--refresh-log", action="store_true",
        help="ask Home once for a filtered console listing before reading the current log or ending a watch. "
             "Requires Program 0 command support already on. Acknowledgement cannot guarantee a flush.",
    )
    log_fetch.add_argument(
        "--stream", action="store_true",
        help="during a watch print ready, matching records up to the page limit, then a summary as JSON Lines",
    )
    _add_log_filters(log_fetch)
    map_items = commands.add_parser("map-items", help="list or find items in a saved Setup map")
    map_callers = commands.add_parser("map-callers", help="show what is configured to run an item in a saved Setup map")
    map_actions = commands.add_parser("map-actions", help="show what an item in a saved Setup map is configured to run")
    map_gaps = commands.add_parser("map-gaps", help="list everything a saved Setup map leaves open")
    for command in (map_items, map_callers, map_actions, map_gaps):
        command.add_argument("map", type=Path, help="a JSON map someone recorded from Home Setup")
    for command in (map_items, map_callers, map_actions):
        command.add_argument("item", nargs="?", help="the item's ID in the map")
        command.add_argument("--label", help="the item's name as Setup shows it, in any letter case")
        command.add_argument("--kind", help="button, schedule, event, quick-action, sequence, scene or device")
        command.add_argument("--room", help="the item's room, to tell repeated names apart")
    map_items.add_argument("--native-id", metavar="ID", help="an ID that Home displayed or logged, such as a scene_id")
    map_diff = commands.add_parser("map-diff", help="show what changed between two saved Setup maps of one system")
    map_diff.add_argument("before", type=Path, help="the older map")
    map_diff.add_argument("after", type=Path, help="the newer map")
    for command in (map_items, map_callers, map_actions, map_gaps, map_diff):
        command.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help=f"rows to return, 1 to {MAX_LIMIT}")
        command.add_argument("--offset", type=int, default=0, help="rows to skip. Pass the reply's next_offset")
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "validate-corpus":
        try:
            report = validate_home_corpus(
                HomeCorpusContract.load(args.contract),
                args.checkout,
                lock_root=args.contract.expanduser().absolute().parent,
            )
        except (OSError, ValueError) as exc:
            print(f"home validate-corpus refused: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        return 0 if report.success else 2
    if args.command == "ui-lint":
        try:
            translations = None
            if args.translations is not None:
                translations = json.loads(args.translations.read_text(encoding="utf-8-sig"))
                if not isinstance(translations, dict):
                    raise ValueError("translations must be a JSON object")
            vocabulary = load_vocabulary(args.reference) if args.reference is not None else None
            report = lint_ui_definition(
                args.definition.read_bytes(), translations=translations, vocabulary=vocabulary,
            )
        except (OSError, ValueError, UiDefinitionError) as exc:
            print(f"home ui-lint refused: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["success"] else 1
    if args.command == "toolchain-profile":
        print(json.dumps({
            "schema_version": "simplwin.home-toolchain-profile/v1",
            "toolchain": discover_home_toolchain(args.dotnet),
        }, indent=2, sort_keys=True))
        return 0
    if args.command == "fetch":
        try:
            packages = fetch_extension_packages(args.manifest, args.store)
        except (OSError, ValueError, SourceError, AssetStoreError) as exc:
            print(f"home fetch refused: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"packages": packages}, indent=2))
        return 0
    if args.command == "build":
        try:
            result = build_locked_home_project(
                args.manifest, args.lock, args.store, args.output,
                project_root=args.project_root,
                dotnet_exe=args.dotnet,
                timeout_seconds=args.timeout_seconds,
            )
        except (OSError, ValueError, AssetStoreError) as exc:
            print(f"home build refused: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result.report, indent=2, sort_keys=True))
        return 0
    if args.command in {"import-plan", "import-handoff"}:
        try:
            if args.command == "import-plan":
                document = plan_home_import(
                    args.package, args.build_result, host=args.host, port=args.port, known_hosts=args.known_hosts,
                )
            else:
                document = handoff_home_import(
                    args.package, args.build_result, host=args.host, port=args.port,
                    known_hosts=args.known_hosts, expected_plan_sha256=args.plan_sha256,
                    authorize_write=args.authorize_write, username=args.username,
                    credential_ref=args.credential_ref, credential_file=args.credential_file, timeout=args.timeout,
                    deadline_seconds=args.deadline, lease_dir=args.lease_dir,
                )
        except HomeImportError as exc:
            print(f"home import refused ({exc.code}): {exc}", file=sys.stderr)
            return 2
        print(json.dumps(document, indent=2, sort_keys=True))
        if args.command == "import-plan":
            return 0
        return {"handed-off": 0, "uncertain": 3}.get(document["status"], 1)
    if args.command == "diagnostics":
        try:
            report = probe_home_rest(
                args.host, port=args.port, auth_token_ref=args.auth_token_ref,
                proxy=args.proxy, proxy_username=args.proxy_username, proxy_password_ref=args.proxy_password_ref,
                ca_file=args.ca_file, tls_server_name=args.tls_server_name, timeout=args.timeout,
                deadline_seconds=args.deadline_seconds, max_response_bytes=args.max_response_bytes,
            )
        except HomeDiagnosticsError as exc:
            print(f"home diagnostics refused ({exc.code}): {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2, sort_keys=True))
        return {"ok": 0, "partial": 1, "malformed": 2, "size_limit": 3, "error": 4}.get(report["status"], 4)
    if args.command in {"log-read", "log-fetch"}:
        try:
            if args.command == "log-read":
                report = read_saved(args.paths, _log_query(args), list_only=args.list_only, now=time.time())
            else:
                report = _fetch_logs(args)
        except HomeLogError as exc:
            print(f"home {args.command} refused ({exc.code}): {exc.message}", file=sys.stderr)
            return 2
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"home {args.command} refused: {exc}", file=sys.stderr)
            return 2
        if args.command == "log-fetch" and args.stream:
            report.pop("records")
            _stream_event({"type": "summary", "report": report})
        else:
            print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.command in {"map-items", "map-callers", "map-actions", "map-gaps", "map-diff"}:
        from .setup_queries import HomeMapError, compare_maps, read_map

        try:
            if args.command == "map-diff":
                report = compare_maps(args.before, args.after, limit=args.limit, offset=args.offset)
            elif args.command == "map-gaps":
                report = read_map(args.map, "gaps", limit=args.limit, offset=args.offset)
            else:
                report = read_map(
                    args.map, args.command.removeprefix("map-"), item_id=args.item, label=args.label, kind=args.kind,
                    room=args.room, native_id=getattr(args, "native_id", None), limit=args.limit, offset=args.offset,
                )
        except HomeMapError as exc:
            print(f"home {args.command} refused ({exc.code}): {exc.message}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    raise AssertionError(args.command)
