"""Only the transaction run subcommand opens a processor connection."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from simplwin_fsio import cli_help
from simplwin_session import actor as session_actor

from .document import TransactionError
from .plan import TransactionInputs
from .service import (
    DEFAULT_USERNAME,
    execute_transaction,
    replay_transaction,
    validate_transaction,
)


BOUND_IF_GIVEN = "; needed when the transaction records its digest"
RECORDED_IF_GIVEN = "; when given, the transaction records its digest"


def _inputs(args: argparse.Namespace) -> TransactionInputs:
    return TransactionInputs(
        transaction=args.transaction,
        package=args.package,
        build_result=args.build_result,
        source=args.source,
        scenario=args.scenario,
        target_policy=args.target_policy,
        known_hosts=args.known_hosts,
        preserve_to=args.preserve_to,
        project=args.project,
        lock=args.lock,
    )


def _emit(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _validate(args: argparse.Namespace) -> int:
    _emit(validate_transaction(_inputs(args)))
    return 0


def _run(args: argparse.Namespace) -> int:
    report = execute_transaction(
        _inputs(args),
        username=args.username,
        credential_ref=args.credential_ref,
        identity_file=args.identity_file,
        credential_file=args.credential_file,
        authorize_live=args.authorize_live,
        lease_dir=args.lease_dir,
        attestation_path=args.attestation,
        result_path=args.result,
        transcript_path=args.transcript,
        plan_only=not args.authorize_live,
    )
    _emit(report)
    if report.get("opened") is False:
        return 0
    return 0 if report["verdict"] == "passed" and not report.get("evidence_errors") else 1


def _draft(args: argparse.Namespace) -> int:
    from .draft import draft_transaction, write_transaction

    document = draft_transaction(
        package=args.package,
        build_result=args.build_result,
        source=args.source,
        scenario=args.scenario,
        target_policy=args.target_policy,
        known_hosts=args.known_hosts,
        grant=args.grant,
        running=args.running,
        project=args.project,
        lock=args.lock,
        identity=args.identity,
        hostname=args.hostname,
        ver_contains=args.ver_contains,
        transaction_id=args.id,
        revision=args.revision,
        description=args.description,
    )
    inputs = TransactionInputs(
        transaction=args.output,
        package=args.package,
        build_result=args.build_result,
        source=args.source,
        scenario=args.scenario,
        target_policy=args.target_policy,
        known_hosts=args.known_hosts,
        preserve_to="",
        project=args.project,
        lock=args.lock,
    )
    # write_transaction binds a scratch copy with its own preserve folder before it creates --output.
    _emit(write_transaction(document, args.output, inputs))
    return 0


def _replay(args: argparse.Namespace) -> int:
    report = replay_transaction(
        args.attestation,
        scenario=args.scenario,
        source=args.source,
        result=args.result,
    )
    _emit(report)
    return 0 if report["passed"] else 1


def add_binding_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("transaction", help=cli_help.TRANSACTION)
    parser.add_argument("--package", required=True, help=cli_help.PACKAGE)
    parser.add_argument("--build-result", required=True, help=cli_help.BUILD_RESULT)
    parser.add_argument("--source", required=True, help=cli_help.SOURCE)
    parser.add_argument("--scenario", required=True, help=cli_help.SCENARIO)
    parser.add_argument("--target-policy", required=True, help=cli_help.TARGET_POLICY)
    parser.add_argument("--known-hosts", required=True, help=cli_help.KNOWN_HOSTS)
    parser.add_argument("--preserve-to", required=True, help=cli_help.PRESERVE_TO)
    cli_help.hide_spellings(parser, parser.add_argument(
        "--manifest", "--project", dest="project", default=None, help=cli_help.MANIFEST + BOUND_IF_GIVEN,
    ), "--project")
    parser.add_argument("--lock", default=None, help=cli_help.LOCK + BOUND_IF_GIVEN)


def add_connection_arguments(parser: argparse.ArgumentParser, *, with_plan: bool = False) -> None:
    parser.allow_abbrev = False
    parser.add_argument("--username", default=DEFAULT_USERNAME, help=cli_help.USERNAME)
    parser.add_argument("--credential-ref", default=None, help=cli_help.CREDENTIAL_REF)
    parser.add_argument("--identity-file", default=None, help=cli_help.IDENTITY_FILE)
    parser.add_argument("--lease-dir", default=None, help=cli_help.LEASE_DIR)
    parser.add_argument("--credential-file", help=cli_help.CREDENTIAL_FILE)
    live = parser.add_mutually_exclusive_group()
    if with_plan:
        live.add_argument(
            "--plan-only", action="store_true", help="check the inputs offline (the default)",
        )
    live.add_argument(
        "--authorize-live", action="store_true",
        help="change the processor; without it, check the files, print the plan and contact nothing",
    )


def first_load(args: argparse.Namespace) -> dict:
    return execute_transaction(
        _inputs(args), username=args.username, credential_ref=args.credential_ref,
        credential_file=args.credential_file, identity_file=args.identity_file, lease_dir=args.lease_dir,
        first_load_action="restore" if args.command == "first-load-restore" else "commit",
        plan_only=not args.authorize_live, authorize_live=args.authorize_live,
        result_path=getattr(args, "result", None), transcript_path=getattr(args, "transcript", None),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin transaction",
        description=(
            "Write, check, run and replay a transaction: one load of one package into one slot, "
            "checked by a scenario, with the slot put back afterwards."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser(
        "validate", help="check a transaction against its files and print what a run would do; contacts nothing"
    )
    add_binding_arguments(validate)
    validate.set_defaults(func=_validate)

    draft = sub.add_parser(
        "draft",
        help="write the transaction for a package from the files it will run with; it validates as written",
        description=(
            "Write a new processor transaction. Every digest, the slot and the processor's "
            "address come from the files; you state the grant and what the slot holds now."
        ),
    )
    draft.add_argument("--output", required=True, help="the transaction file to create; an existing file is refused")
    draft.add_argument("--package", required=True, help=cli_help.PACKAGE)
    draft.add_argument("--build-result", required=True, help=cli_help.BUILD_RESULT)
    draft.add_argument("--source", required=True, help=cli_help.SOURCE)
    draft.add_argument("--scenario", required=True, help=cli_help.SCENARIO + "; it names the processor and slot")
    draft.add_argument("--target-policy", required=True, help=cli_help.TARGET_POLICY)
    draft.add_argument("--known-hosts", required=True, help=cli_help.KNOWN_HOSTS)
    cli_help.hide_spellings(draft, draft.add_argument(
        "--manifest", "--project", dest="project", default=None, help=cli_help.MANIFEST + RECORDED_IF_GIVEN,
    ), "--project")
    draft.add_argument("--lock", default=None, help=cli_help.LOCK + RECORDED_IF_GIVEN)
    draft.add_argument("--grant", required=True, help="who allowed this change to this processor and slot, in words")
    incumbent = draft.add_mutually_exclusive_group(required=True)
    incumbent.add_argument("--empty", action="store_true", help="the slot holds no program (deploy first-load)")
    incumbent.add_argument("--running", metavar="COMPILED_ON", default=None,
                           help="the Compile Date/Time the slot's program reports now (transaction run)")
    draft.add_argument("--identity", default=None, help="the record `simplwin deploy inspect` printed for this processor")
    draft.add_argument("--hostname", default=None, help="the processor's host name, without --identity")
    draft.add_argument("--ver-contains", default=None, help="text the processor's ver reply carries, without --identity")
    draft.add_argument("--id", default=None, help="transaction id; defaults to PACKAGE/slot-N")
    draft.add_argument("--revision", type=int, default=1, help="the transaction's revision number")
    draft.add_argument("--description", default=None, help="a sentence about the transaction, recorded in it")
    draft.set_defaults(func=_draft)

    run = sub.add_parser(
        "run", help="plan a trial offline or use --authorize-live to load, check and restore the slot"
    )
    add_binding_arguments(run)
    add_connection_arguments(run, with_plan=True)
    run.add_argument("--attestation", default=None, help="a new file to write the record of every check to")
    run.add_argument("--result", default=None, help="a new file to write the scenario's step-by-step result to")
    run.add_argument("--transcript", default=None, help="a new file to write the console conversation to")
    run.set_defaults(func=_run)

    replay = sub.add_parser(
        "replay", help="grade a run again from its attestation, offline"
    )
    replay.add_argument("--attestation", required=True, help="the attestation transaction run wrote")
    replay.add_argument("--scenario", default=None, help=cli_help.SCENARIO + "; checked against the attestation")
    replay.add_argument("--result", default=None, help="the scenario result the run wrote; checked against the attestation")
    replay.add_argument("--source", default=None, help="the program's .smw; checked against the attestation")
    replay.set_defaults(func=_replay)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except TransactionError as exc:
        print(f"simplwin transaction: {exc}", file=sys.stderr)
        return 2
    except session_actor.SessionActorError as exc:
        print(f"simplwin transaction: session refused: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"simplwin transaction: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
