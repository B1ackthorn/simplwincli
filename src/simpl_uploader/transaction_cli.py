from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

from simplwin_fsio import canonical_directory, cli_help

from ._identity import inspect_target_identity
from ._transport import UploadError
from .build_deploy import (
    DEFAULT_COMPILED_ON,
    build_and_deploy_transactional,
)
from .transaction import deploy_transactional, restore_locked_rollback


def _connection(parser: argparse.ArgumentParser) -> None:
    parser.allow_abbrev = False
    cli_help.hide_spellings(
        parser, parser.add_argument("--username", "--user", dest="user", default="admin", help=cli_help.USERNAME), "--user"
    )
    parser.add_argument("--known-hosts", type=Path, required=True, help=cli_help.KNOWN_HOSTS)
    parser.add_argument(
        "--password-env", default="CRESTRON_PASS",
        help="environment variable holding the console password, when there is no --credential-file",
    )
    parser.add_argument("--credential-file", type=Path, default=None, help=cli_help.CREDENTIAL_FILE)
    parser.add_argument("--connect-timeout", type=float, default=10.0, help="seconds to wait for the SSH connection")
    parser.add_argument("--op-timeout", type=float, default=120.0, help="seconds each console operation may take")


ROLLBACK_LPZ = "the .lpz the slot runs now, as locked by project adopt --rollback-lpz"
RESULT = "a new file to write the result record to, as well as printing it"
ALLOW_INTEGRITY_ERRORS = "build even when SIMPL Windows' integrity check finds severity-3 problems"

_BUILD_DEPLOY_EXIT = {
    "committed": 0,
    "planned": 0,
    "build_failed": 3,
    "deploy_refused": 2,
    "aborted": 5,
    "rolled_back": 5,
    "rollback_failed": 6,
}

_RESTORE_EXIT = {
    "restored": 0,
    "aborted": 2,
    "restore_failed": 6,
}


_CPZ_EXIT = {"planned": 0, "committed": 0, "restored": 0, "refused": 2, "rolled_back": 5,
             "rollback_failed": 6, "restore_failed": 6}


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin deploy",
        description="Read a processor's identity, write its target policy, and load programs into its slots.",
    )
    commands = root.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser(
        "inspect", help="read a processor's identity over SSH; sends only ver and hostname and changes nothing"
    )
    inspect.add_argument("--host", required=True, help="the processor's address")
    inspect.add_argument("--port", type=int, default=22, help="the processor's SSH port")
    _connection(inspect)
    policy = commands.add_parser(
        "target-policy",
        help="write a target policy for one processor from its `deploy inspect` record; contacts nothing",
    )
    policy.add_argument("--identity", type=Path, required=True, help="what `simplwin deploy inspect` printed")
    policy.add_argument("--host", required=True, help="the processor's address, as given to `deploy inspect`")
    policy.add_argument("--port", type=int, default=22, help="the processor's SSH port")
    policy.add_argument("--slot", type=int, action="append", required=True,
                        help="a program slot loads may use; repeat for more than one")
    policy.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK + "; its target profile is used")
    policy.add_argument("--target-id", default=None, help="a name for this processor; defaults to lab/HOSTNAME")
    policy.add_argument("--production", action="store_true",
                        help="a processor in a working room: test builds are refused and "
                        "build-and-run needs a truth table")
    policy.add_argument("--output", type=Path, required=True, help="the policy file to create")
    run = commands.add_parser(
        "run",
        help="load an .lpz built earlier into a slot, with rollback; changes the processor. Prefer build-and-run",
    )
    cli_help.hide_spellings(
        run, run.add_argument("--package", "--lpz", dest="lpz", type=Path, required=True, help=cli_help.PACKAGE), "--lpz"
    )
    run.add_argument("--build-result", type=Path, required=True, help=cli_help.BUILD_RESULT)
    run.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    run.add_argument("--rollback-lpz", type=Path, required=True, help=ROLLBACK_LPZ)
    run.add_argument("--target-policy", type=Path, required=True, help=cli_help.TARGET_POLICY)
    run.add_argument(
        "--truth-table",
        type=Path,
        help="project-locked digital runtime truth table required by production policy",
    )
    run.add_argument("--actor-id", required=True, help=cli_help.ACTOR_ID)
    run.add_argument("--slot", type=int, required=True, help=cli_help.SLOT)
    run.add_argument("--result", type=Path, help=RESULT)
    run.add_argument(
        "--authorize-live",
        action="store_true",
        help="confirm the processor may be changed; without it, the command refuses",
    )
    run.add_argument(
        "--acknowledge-source-freshness-unproven",
        action="store_true",
        help="confirm you know this command cannot prove the .lpz matches the current source",
    )
    _connection(run)
    build_run = commands.add_parser(
        "build-and-run",
        help="build a locked program and load that build into a slot, reloading the rollback if it fails; "
        "changes the processor",
    )
    build_run.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    build_run.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    build_run.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    build_run.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    build_run.add_argument(
        "--work-root", type=Path,
        help="an existing folder for temporary build files; defaults to the system's temporary folder",
    )
    build_run.add_argument("--offline", action="store_true", help=cli_help.OFFLINE)
    build_run.add_argument("--allow-integrity-errors", action="store_true", help=ALLOW_INTEGRITY_ERRORS)
    build_run.add_argument(
        "--compiled-on", default=DEFAULT_COMPILED_ON,
        help="compile time to stamp, as M/D/YYYY h:mm AM, for a reproducible build; defaults to now",
    )
    build_run.add_argument(
        "--event-mask", type=lambda value: int(value, 0),
        help="event scheduler bit mask to stamp, 0 to 0xFFFF; defaults to one derived from the built program",
    )
    build_run.add_argument(
        "--build-output",
        type=Path,
        required=True,
        help="the new directory this run publishes its own build into; it "
        "must not already exist",
    )
    build_run.add_argument("--rollback-lpz", type=Path, required=True, help=ROLLBACK_LPZ)
    build_run.add_argument("--target-policy", type=Path, required=True, help=cli_help.TARGET_POLICY)
    build_run.add_argument(
        "--truth-table",
        type=Path,
        help="project-locked digital runtime truth table required by production policy",
    )
    build_run.add_argument("--actor-id", required=True, help=cli_help.ACTOR_ID)
    build_run.add_argument("--slot", type=int, required=True, help=cli_help.SLOT)
    build_run.add_argument("--result", type=Path, help=RESULT)
    build_run.add_argument(
        "--authorize-live",
        action="store_true",
        help="confirm the processor may be changed; without it, the command refuses",
    )
    build_run.add_argument(
        "--plan-only",
        action="store_true",
        help="build and run every check made before contact, then stop; needs no login and contacts nothing",
    )
    build_run.add_argument(
        "--running-compiled-on",
        help="with --plan-only: the Compiled On the slot reports, to check "
        "the rollback is the running program",
    )
    _connection(build_run)
    for name, text in (
        ("cpz", "load a SIMPL# Pro .cpz into an unregistered slot, putting the slot back if it does not start; "
                "changes the processor"),
        ("cpz-restore", "take a loaded SIMPL# Pro program out and put the slot back as it was found; changes the processor"),
    ):
        sharp = commands.add_parser(name, help=text, allow_abbrev=False)
        sharp.add_argument("--target-policy", type=Path, required=True, help=cli_help.TARGET_POLICY)
        sharp.add_argument("--slot", type=int, required=True, help=cli_help.SLOT)
        sharp.add_argument("--preserve-to", type=Path, required=True,
                           help="where the slot's own files are kept: new for cpz, the same directory for cpz-restore")
        sharp.add_argument("--known-hosts", type=Path, help=cli_help.KNOWN_HOSTS)
        cli_help.hide_spellings(
            sharp, sharp.add_argument("--username", "--user", dest="user", default="crestron", help=cli_help.USERNAME),
            "--user",
        )
        sharp.add_argument("--credential-ref", help=cli_help.CREDENTIAL_REF)
        sharp.add_argument("--credential-file", type=Path, help=cli_help.CREDENTIAL_FILE)
        sharp.add_argument("--lease-dir", type=Path, help=cli_help.LEASE_DIR)
        sharp.add_argument("--result", type=Path, help=RESULT)
        sharp.add_argument("--authorize-live", action="store_true",
                           help="contact the target; without it cpz prints its plan and contacts nothing")
        if name == "cpz":
            sharp.add_argument("--cpz", type=Path, required=True, help="the SIMPL# Pro .cpz to load")
            sharp.add_argument("--build-result", type=Path, required=True, help="the compile-result.json the build wrote beside the .cpz")
            sharp.add_argument("--expect-console", help="text the program must print as it starts")
            sharp.add_argument("--start-timeout", type=float, default=60.0, help="seconds to wait for the program to start")
    from simplwin_transaction.cli import add_binding_arguments, add_connection_arguments

    first_load = commands.add_parser(
        "first-load", help="load a program into a confirmed empty slot and check it; changes the processor"
    )
    first_restore = commands.add_parser(
        "first-load-restore", help="remove a first load and confirm the slot is empty; changes the processor"
    )
    for first in (first_load, first_restore):
        add_binding_arguments(first)
        add_connection_arguments(first)
        first.add_argument("--transcript", default=None, help="a new file to write the console conversation to")
    first_load.add_argument("--result", default=None, help="a new file to write the scenario's step-by-step result to")
    restore = commands.add_parser(
        "restore-rollback",
        help="load the project's locked rollback .lpz back into a slot; changes the processor, builds nothing",
    )
    restore.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    restore.add_argument("--rollback-lpz", type=Path, required=True, help="the lock-pinned LPZ to restore")
    restore.add_argument("--current-lpz", type=Path,
                         help="the LPZ expected in the slot now (defaults to the locked rollback LPZ)")
    restore.add_argument("--target-policy", type=Path, required=True, help=cli_help.TARGET_POLICY)
    restore.add_argument("--actor-id", required=True, help=cli_help.ACTOR_ID)
    restore.add_argument("--slot", type=int, required=True, help=cli_help.SLOT)
    restore.add_argument("--result", type=Path, help=RESULT)
    restore.add_argument(
        "--authorize-live",
        action="store_true",
        help="confirm the processor may be changed; without it, the command refuses",
    )
    _connection(restore)
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    # A first load writes its scenario result to --result itself; the other commands write their record there.
    record_path = None if args.command in ("first-load", "first-load-restore") else getattr(args, "result", None)
    if getattr(args, "result", None) is not None:
        # Refuse before the run if its record cannot be written.
        try:
            _new_destination(Path(args.result))
        except (OSError, ValueError) as exc:
            sys.stderr.write(render_record(_error_record(exc)))
            return 2
    try:
        if args.command == "inspect":
            user, password = _login(args)
            value = inspect_target_identity(
                args.host,
                user,
                password,
                str(args.known_hosts),
                port=args.port,
                connect_timeout_sec=args.connect_timeout,
                op_timeout_sec=min(args.op_timeout, 30.0),
            )
            code = 0
        elif args.command == "target-policy":
            from simplwin_transaction.draft import draft_target_policy, write_target_policy

            value = write_target_policy(
                draft_target_policy(
                    identity=args.identity,
                    host=args.host,
                    port=args.port,
                    slots=args.slot,
                    lock=args.lock,
                    target_id=args.target_id,
                    production=args.production,
                ),
                args.output,
            )
            code = 0
        elif args.command == "run":
            if not args.authorize_live:
                raise ValueError("transactional deploy requires --authorize-live")
            if not args.acknowledge_source_freshness_unproven:
                raise ValueError(
                    "simplwin deploy run deploys a pre-existing artifact that "
                    "this invocation cannot prove reflects current source; "
                    "pass --acknowledge-source-freshness-unproven to proceed, "
                    "or use build-and-run for a same-invocation build"
                )
            user, password = _login(args)
            value = deploy_transactional(
                lpz_path=args.lpz,
                build_result_path=args.build_result,
                lock_path=args.lock,
                rollback_lpz_path=args.rollback_lpz,
                target_policy_path=args.target_policy,
                truth_table_path=args.truth_table,
                actor_id=args.actor_id,
                user=user,
                password=password,
                known_hosts=args.known_hosts,
                slot=args.slot,
                connect_timeout_sec=args.connect_timeout,
                op_timeout_sec=args.op_timeout,
            ).to_dict()
            value = {
                **value,
                "source_freshness": {
                    "established": False,
                    "basis": "caller_supplied_artifact",
                    "note": (
                        "this invocation deployed an artifact it did not "
                        "build; same-invocation source freshness is not "
                        "established. digest binding, lock membership, "
                        "target identity, prestate verification, and "
                        "rollback are unaffected."
                    ),
                },
            }
            code = (
                0
                if value["success"]
                else (6 if value["state"] == "rollback_failed" else 5)
            )
        elif args.command == "build-and-run":
            if args.plan_only and args.authorize_live:
                raise ValueError("--plan-only contacts nothing; drop --authorize-live")
            if not args.plan_only and not args.authorize_live:
                raise ValueError(
                    "transactional build-and-deploy requires --authorize-live"
                )
            if args.running_compiled_on is not None and not args.plan_only:
                raise ValueError(
                    "--running-compiled-on is for --plan-only; a deployment reads the slot itself"
                )
            user, password = (args.user, "") if args.plan_only else _login(args)
            value = build_and_deploy_transactional(
                allow_integrity_errors=args.allow_integrity_errors,
                manifest_path=args.manifest,
                lock_path=args.lock,
                store_path=args.store,
                build_output_dir=args.build_output,
                rollback_lpz_path=args.rollback_lpz,
                target_policy_path=args.target_policy,
                truth_table_path=args.truth_table,
                actor_id=args.actor_id,
                user=user,
                password=password,
                known_hosts=args.known_hosts,
                slot=args.slot,
                project_root=args.project_root,
                work_root=args.work_root,
                offline=args.offline,
                compiled_on=args.compiled_on,
                event_sched_bit_mask=args.event_mask,
                connect_timeout_sec=args.connect_timeout,
                op_timeout_sec=args.op_timeout,
                plan_only=args.plan_only,
                running_compiled_on=args.running_compiled_on,
            ).to_dict()
            code = _BUILD_DEPLOY_EXIT.get(str(value["state"]), 5)
        elif args.command in ("cpz", "cpz-restore"):
            from . import cpz_deploy as cpz

            session = {"username": args.user, "credential_ref": args.credential_ref,
                       "credential_file": args.credential_file, "known_hosts": args.known_hosts,
                       "lease_dir": args.lease_dir}
            if args.command == "cpz":
                plan = cpz.plan_cpz_deploy(args.target_policy, args.cpz, args.build_result, args.slot, args.preserve_to)
                if args.authorize_live:
                    value = cpz.deploy_cpz(plan, expect_console=args.expect_console,
                                           start_timeout=args.start_timeout, **session)
                else:
                    value = {"schema_version": cpz.RESULT_SCHEMA, "state": "planned", "success": True, **plan.report()}
            else:
                if not args.authorize_live:
                    raise ValueError("cpz-restore requires --authorize-live")
                value = cpz.restore_cpz_slot(args.target_policy, args.preserve_to, args.slot, **session)
            code = _CPZ_EXIT.get(str(value["state"]), 5)
        elif args.command in ("first-load", "first-load-restore"):
            from simplwin_transaction.cli import first_load

            value = first_load(args)
            code = 0 if value.get("planned") else _CPZ_EXIT.get(value.get("state"), 5)
        elif args.command == "restore-rollback":
            if not args.authorize_live:
                raise ValueError("rollback restore requires --authorize-live")
            user, password = _login(args)
            value = restore_locked_rollback(
                lock_path=args.lock,
                current_lpz_path=args.current_lpz,
                rollback_lpz_path=args.rollback_lpz,
                target_policy_path=args.target_policy,
                actor_id=args.actor_id,
                user=user,
                password=password,
                known_hosts=args.known_hosts,
                slot=args.slot,
                connect_timeout_sec=args.connect_timeout,
                op_timeout_sec=args.op_timeout,
            ).to_dict()
            code = _RESTORE_EXIT.get(str(value["state"]), 5)
        else:
            raise AssertionError(args.command)
    except (OSError, ValueError, RuntimeError, UploadError) as exc:
        value = _error_record(exc)
        code = 2
    if value.get("evidence_errors"):
        code = code or 2
    payload = render_record(value)
    if record_path is not None:
        try:
            _write_new(record_path, payload)
        except (OSError, ValueError) as exc:
            sys.stderr.write(payload)
            sys.stderr.write(render_record(_error_record(exc)))
            return code or 2
    stream = sys.stdout if code == 0 else sys.stderr
    stream.write(payload)
    return code


def _error_record(exc: BaseException) -> dict[str, Any]:
    return {
        "schema_version": "simplwin.deploy-cli-error/v1",
        "success": False,
        "error": type(exc).__name__,
        "detail": str(exc),
        **(
            {"fail_stage": exc.fail_stage}
            if isinstance(getattr(exc, "fail_stage", None), str)
            else {}
        ),
    }


def _login(args: argparse.Namespace) -> tuple[str, str]:
    if args.credential_file is None:
        return args.user, _password(args.password_env)
    from simplwin_session.credentials import read_credential_file

    file_user, password = read_credential_file(args.credential_file)
    return file_user or args.user, password


def _password(variable: str) -> str:
    if not isinstance(variable, str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*", variable
    ):
        raise ValueError("password environment reference is invalid")
    value = os.environ.get(variable, "")
    if not value:
        raise RuntimeError(f"credential environment variable is unset: {variable}")
    return value


def render_record(value: Mapping[str, Any]) -> str:
    """The exact bytes `--result` writes. MCP deploy tools write the same."""

    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_record(path: Path, value: Mapping[str, Any]) -> None:
    _write_new(path, render_record(value))


def _new_destination(path: Path) -> Path:
    destination = path.expanduser().absolute()
    if destination.exists() or destination.is_symlink() or destination.is_junction():
        raise ValueError("result path must not already exist")
    try:
        parent = canonical_directory(destination.parent)
    except (OSError, RuntimeError) as exc:
        raise ValueError("result parent must be an existing non-symlink directory") from exc
    return parent / destination.name


def _write_new(path: Path, payload: str) -> None:
    destination = _new_destination(path)
    from simplwin_fsio import write_atomic
    write_atomic(destination, payload.encode(), expect_new=True)
