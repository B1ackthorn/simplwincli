from __future__ import annotations

import argparse
from pathlib import Path
import json
import sys
from typing import Sequence

from simplwin_fsio import cli_help
from simplwin_session import actor as session_actor

from .contract import ScenarioError
from .engine import DEFAULT_COMMAND_TIMEOUT
from . import service as scenario_service

DEFAULT_PORT = scenario_service.DEFAULT_PORT
DEFAULT_USERNAME = scenario_service.DEFAULT_USERNAME

VENDOR_SIG = "a .sig file SIMPL Windows wrote for the program; numbers the signals instead of the .smw"
TIMEOUT = "seconds each console command may take"
TRANSCRIPT = "a new file to write the console conversation to"


def _emit(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _contract(args: argparse.Namespace) -> int:
    _emit(scenario_service.contract_report(args.source, vendor_sig=args.vendor_sig))
    return 0


def _validate(args: argparse.Namespace) -> int:
    _emit(
        scenario_service.validate_scenario(
            args.scenario,
            args.source,
            vendor_sig=args.vendor_sig,
            project=args.project,
            lock=args.lock,
        )
    )
    return 0


def _resolve(args: argparse.Namespace) -> int:
    _emit(
        scenario_service.resolve_signals(
            args.source,
            args.names,
            vendor_sig=args.vendor_sig,
            for_stimulus=args.for_stimulus,
        )
    )
    return 0


def _rebind(args: argparse.Namespace) -> int:
    _emit(
        scenario_service.rebind_scenario(
            args.scenario,
            args.to,
            output=args.output,
            vendor_sig=args.vendor_sig,
            from_source=getattr(args, "from"),
            from_vendor_sig=args.from_vendor_sig,
            revision=args.revision,
        )
    )
    return 0


def _draft(args: argparse.Namespace) -> int:
    _emit(
        scenario_service.draft_scenario(
            args.source,
            package=args.package,
            output=args.output,
            requests=args.checks or [],
            slot=args.slot,
            target_policy=args.target_policy,
            host=args.host,
            port=args.port,
            vendor_sig=args.vendor_sig,
            project=args.project,
            lock=args.lock,
            scenario_id=args.id,
            revision=args.revision,
            description=args.description,
            deadline_ms=args.deadline_ms,
            window_ms=args.window_ms,
            max_observations=args.max_observations,
        )
    )
    return 0


class _OrderedCheck(argparse.Action):
    """Keep every check flag in one list so the steps run in the order they were typed."""

    def __call__(self, parser, namespace, values, option_string=None):
        collected = getattr(namespace, self.dest, None) or []
        collected.append((str(option_string).lstrip("-"), str(values)))
        setattr(namespace, self.dest, collected)


def _replay(args: argparse.Namespace) -> int:
    replayed = scenario_service.replay_scenario(
        args.result,
        args.scenario,
        source=args.source,
        vendor_sig=args.vendor_sig,
        transcript=args.transcript,
    )
    _emit(replayed)
    return 0 if replayed["passed"] else 1


class _TypedStimulus(argparse.Action):
    """The flag supplies the type because the literal 1 is valid for digital, analog and serial signals."""

    def __call__(self, parser, namespace, values, option_string=None):  # noqa: D102
        signal_type = str(option_string or "").rsplit("-", 1)[-1]
        name, separator, raw = str(values).partition("=")
        if not separator or not name:
            raise argparse.ArgumentError(self, f"expected NAME=VALUE; got {values!r}")
        if signal_type in ("digital", "analog"):
            try:
                value: object = int(raw, 0)
            except ValueError:
                raise argparse.ArgumentError(
                    self, f"{name}: {raw!r} is not an integer {signal_type} value"
                ) from None
        else:
            value = raw
        collected = getattr(namespace, self.dest, None) or []
        collected.append({"name": name, "value": value, "type": signal_type})
        setattr(namespace, self.dest, collected)


def _probe(args: argparse.Namespace) -> int:
    report = scenario_service.probe_signals(
        args.source,
        deploy_record=args.deploy_record,
        lock=args.lock,
        target_policy=args.target_policy,
        build_result=args.build_result,
        host=args.host,
        read=args.read or [],
        stimulus=args.stimulus or [],
        identity_fields=args.identity_field or [],
        slot=args.slot,
        settle_ms=args.settle_ms,
        step_timeout_ms=args.step_timeout_ms,
        budget_ms=args.budget_ms,
        identity_command=args.identity_command,
        vendor_sig=args.vendor_sig,
        project=args.project,
        port=args.port,
        username=args.username,
        credential_ref=args.credential_ref,
        credential_file=args.credential_file,
        identity_file=args.identity_file,
        known_hosts=args.known_hosts,
        lease_dir=args.lease_dir,
        timeout=args.timeout,
        result_path=args.result,
        transcript_path=args.transcript,
        plan_only=args.plan_only or (bool(args.stimulus) and not args.authorize_live),
    )
    _emit(report)
    if report.get("opened") is not True:
        return 0
    return 0 if report["verdict"] == "passed" and not report.get("evidence_errors") else 1


def _run(args: argparse.Namespace) -> int:
    result = scenario_service.execute_scenario(
        args.scenario,
        args.source,
        vendor_sig=args.vendor_sig,
        project=args.project,
        lock=args.lock,
        port=args.port,
        username=args.username,
        credential_ref=args.credential_ref,
        credential_file=args.credential_file,
        identity_file=args.identity_file,
        known_hosts=args.known_hosts,
        lease_dir=args.lease_dir,
        timeout=args.timeout,
        result_path=args.result,
        transcript_path=args.transcript,
        plan_only=not args.authorize_live,
    )
    _emit(result)
    if result.get("opened") is False:
        return 0
    return 0 if result["verdict"] == "passed" and not result.get("evidence_errors") else 1


def _watch_names(args: argparse.Namespace) -> list[str]:
    names = list(args.signal or [])
    if args.signals_file:
        text = Path(args.signals_file).read_text(encoding="utf-8")
        names.extend(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))
    return names


def _watch(args: argparse.Namespace) -> int:
    report = scenario_service.watch_signals(
        args.source,
        vendor_sig=args.vendor_sig,
        names=_watch_names(args),
        duration_s=args.duration,
        record=args.record,
        target_policy=args.target_policy,
        deploy_record=args.deploy_record,
        lock=args.lock,
        build_result=args.build_result,
        unverified_host=args.unverified_host,
        unverified_slot=args.unverified_slot,
        port=args.port,
        username=args.username,
        credential_ref=args.credential_ref,
        credential_file=args.credential_file,
        identity_file=args.identity_file,
        known_hosts=args.known_hosts,
        lease_dir=args.lease_dir,
        timeout=args.timeout,
        transcript_path=args.transcript,
        probe_interval=args.probe_interval,
        recovery_window=args.recovery_window,
        plan_only=args.plan_only,
    )
    _emit(report)
    if report.get("opened") is False:
        return 0
    return 0 if report["passed"] else 1


def _watch_replay(args: argparse.Namespace) -> int:
    report = scenario_service.replay_watch(args.record, vendor_sig=args.vendor_sig, source=args.source)
    _emit(report)
    return 0 if report["passed"] else 1


CHECKED_IF_BOUND = "; needed when the scenario records its digest"


def _login_arguments(parser: argparse.ArgumentParser, *, required_known_hosts: bool) -> None:
    parser.add_argument("--username", default=DEFAULT_USERNAME, help=cli_help.USERNAME)
    parser.add_argument("--credential-ref", default=None, help=cli_help.CREDENTIAL_REF)
    parser.add_argument("--credential-file", default=None, help=cli_help.CREDENTIAL_FILE)
    parser.add_argument("--identity-file", default=None, help=cli_help.IDENTITY_FILE)
    parser.add_argument("--known-hosts", default=None, help=cli_help.KNOWN_HOSTS + ("; required" if required_known_hosts else ""))
    parser.add_argument("--lease-dir", default=None, help=cli_help.LEASE_DIR)
    parser.add_argument("--timeout", type=float, default=DEFAULT_COMMAND_TIMEOUT, help=TIMEOUT)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin scenario",
        description=(
            "Write, check, run and replay scenarios: the signals to drive and the values to expect "
            "from a running program."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    contract = sub.add_parser(
        "contract", help="list a program's signals with their numbers, types and directions"
    )
    contract.add_argument("source", help=cli_help.SOURCE)
    contract.add_argument("--vendor-sig", default=None, help=VENDOR_SIG)
    contract.set_defaults(func=_contract)

    resolve = sub.add_parser(
        "resolve",
        help="show the number, type and direction of named signals in the program",
    )
    resolve.add_argument("names", nargs="+", help="the signal names to resolve")
    resolve.add_argument("--source", required=True, help=cli_help.SOURCE)
    resolve.add_argument("--vendor-sig", default=None, help=VENDOR_SIG)
    resolve.add_argument(
        "--for-stimulus",
        action="store_true",
        help="report a signal a scenario may not drive as the refusal --set would get",
    )
    resolve.set_defaults(func=_resolve)

    probe = sub.add_parser(
        "probe", allow_abbrev=False,
        help="read live signals or plan a stimulus. Driving signals requires --authorize-live",
    )
    probe.add_argument("--source", required=True, help=cli_help.SOURCE)
    probe.add_argument(
        "--deploy-record",
        required=True,
        help="the --result record of the deploy that loaded this program; it names the processor and slot",
    )
    probe.add_argument(
        "--lock",
        required=True,
        help=cli_help.LOCK + "; the one the deploy record names",
    )
    probe.add_argument(
        "--target-policy",
        required=True,
        help=cli_help.TARGET_POLICY + "; the one the deploy record used",
    )
    probe.add_argument(
        "--build-result",
        required=True,
        help=cli_help.BUILD_RESULT + "; the one the deploy record names",
    )
    probe.add_argument(
        "--host",
        default=None,
        help="the processor's address; refused if it differs from the deploy record's",
    )
    probe.add_argument(
        "--read",
        action="append",
        default=None,
        metavar="NAME",
        help="a signal name to read; repeatable",
    )
    for signal_type in ("digital", "analog", "serial"):
        probe.add_argument(
            f"--stim-{signal_type}",
            dest="stimulus",
            action=_TypedStimulus,
            default=None,
            metavar="NAME=VALUE",
            help=f"drive a {signal_type} signal; repeatable",
        )
    probe.add_argument(
        "--identity-field",
        action="append",
        default=None,
        metavar="FIELD=VALUE",
        help="a further field the running program's report must carry; repeatable",
    )
    probe.add_argument(
        "--identity-command",
        default="progcomments",
        choices=("progcomments",),
        help="the console command whose reply identifies the running program",
    )
    probe.add_argument(
        "--slot",
        type=int,
        default=None,
        help="the program slot; refused if it differs from the deploy record's",
    )
    probe.add_argument(
        "--settle-ms",
        type=int,
        default=scenario_service.DEFAULT_SETTLE_MS,
        help="milliseconds the program is given to settle after a drive, before reading again",
    )
    probe.add_argument(
        "--step-timeout-ms", type=int, default=scenario_service.DEFAULT_STEP_TIMEOUT_MS,
        help="milliseconds each read or drive may take",
    )
    probe.add_argument(
        "--budget-ms",
        type=int,
        default=scenario_service.DEFAULT_BUDGET_MS,
        help="milliseconds the whole probe may take",
    )
    probe.add_argument("--vendor-sig", default=None, help=VENDOR_SIG)
    cli_help.hide_spellings(probe, probe.add_argument(
        "--manifest", "--project", dest="project", default=None, help=cli_help.MANIFEST + CHECKED_IF_BOUND,
    ), "--project")
    probe.add_argument(
        "--port",
        type=int,
        default=None,
        help="the processor's SSH port; refused if it differs from the target policy's",
    )
    _login_arguments(probe, required_known_hosts=True)
    probe.add_argument("--result", default=None, help="a new file to write the step-by-step result to")
    probe.add_argument("--transcript", default=None, help=TRANSCRIPT)
    probe_mode = probe.add_mutually_exclusive_group()
    probe_mode.add_argument("--plan-only", action="store_true", help="check the probe offline")
    probe_mode.add_argument(
        "--authorize-live", action="store_true", help="drive the requested signals after operator approval",
    )
    probe.set_defaults(func=_probe)

    watch = sub.add_parser(
        "watch",
        help="record the changes of named signals for a set time into a record file; reads only",
    )
    watch.add_argument("--source", required=True, help="the .smw SIMPL Windows wrote the .sig for")
    watch.add_argument("--vendor-sig", required=True, help="the .sig SIMPL Windows wrote for the running program")
    watch.add_argument("--target-policy", required=True, help=cli_help.TARGET_POLICY)
    watch.add_argument("--deploy-record", default=None, help="the --result record of the deploy that loaded the program")
    watch.add_argument("--lock", default=None, help=cli_help.LOCK + "; with --deploy-record, the one it names")
    watch.add_argument("--build-result", default=None, help=cli_help.BUILD_RESULT + "; with --deploy-record")
    watch.add_argument(
        "--unverified-host", default=None,
        help="the processor's address, without a deploy record; the record says the program was not verified",
    )
    watch.add_argument("--unverified-slot", type=int, default=None, help="the program slot, with --unverified-host")
    watch.add_argument("--signal", action="append", metavar="NAME", help="a signal name; repeatable")
    watch.add_argument("--signals-file", default=None, help="one signal name per line")
    watch.add_argument("--duration", type=float, required=True, help="seconds to watch")
    watch.add_argument("--record", required=True, help="the watch record to create; must not exist")
    watch.add_argument("--transcript", default=None, help=TRANSCRIPT)
    watch.add_argument("--probe-interval", type=float, default=15.0,
                       help="seconds between checks, without logging in, while the processor is unreachable")
    watch.add_argument("--recovery-window", type=float, default=900.0,
                       help="seconds an unreachable processor may take to come back")
    watch.add_argument("--port", type=int, default=None, help="the processor's SSH port; defaults to the target policy's")
    _login_arguments(watch, required_known_hosts=False)
    watch.add_argument("--plan-only", action="store_true", help="check the files and signals; contact nothing")
    watch.set_defaults(func=_watch)

    watch_replay = sub.add_parser(
        "watch-replay", help="check a watch record has not been altered, offline"
    )
    watch_replay.add_argument("record", help="the record scenario watch wrote")
    watch_replay.add_argument("--vendor-sig", default=None, help="also re-derive every name's signum and type")
    watch_replay.add_argument("--source", default=None, help="the .smw SIMPL Windows wrote the .sig for")
    watch_replay.set_defaults(func=_watch_replay)

    validate = sub.add_parser(
        "validate",
        help="check a scenario offline and show the console commands it would send",
    )
    validate.add_argument("scenario", help=cli_help.SCENARIO)
    validate.add_argument("--source", required=True, help=cli_help.SOURCE)
    validate.add_argument("--vendor-sig", default=None, help=VENDOR_SIG)
    cli_help.hide_spellings(validate, validate.add_argument(
        "--manifest", "--project", dest="project", default=None, help=cli_help.MANIFEST + CHECKED_IF_BOUND,
    ), "--project")
    validate.add_argument("--lock", default=None, help=cli_help.LOCK + CHECKED_IF_BOUND)
    validate.set_defaults(func=_validate)

    draft = sub.add_parser(
        "draft",
        help="write a starter scenario for a built program from the signals you name; "
        "it validates as written",
        description=(
            "Write a new typed scenario. Every digest and the program identity come from "
            "the files; you name the processor, the slot and the checks. Check flags "
            "become steps in the order given."
        ),
    )
    draft.add_argument("--source", required=True, help=cli_help.SOURCE)
    draft.add_argument("--package", required=True, help=cli_help.PACKAGE + "; it names the program and compile time the slot will report")
    draft.add_argument("--output", required=True, help="the scenario file to create; an existing file is refused")
    draft.add_argument("--slot", type=int, required=True, help=cli_help.SLOT)
    target = draft.add_mutually_exclusive_group(required=True)
    target.add_argument("--target-policy", default=None, help=cli_help.TARGET_POLICY + "; its host and port are used")
    target.add_argument("--host", default=None, help="the processor's address, when there is no target policy")
    draft.add_argument("--port", type=int, default=DEFAULT_PORT, help="console port with --host")
    cli_help.hide_spellings(draft, draft.add_argument(
        "--manifest", "--project", dest="project", default=None, help=cli_help.MANIFEST + "; when given, the scenario records its digest",
    ), "--project")
    draft.add_argument("--lock", default=None, help=cli_help.LOCK + "; when given, the scenario records its digest")
    draft.add_argument("--vendor-sig", default=None, help=VENDOR_SIG)
    draft.add_argument("--id", default=None, help="scenario id; defaults to PROGRAM/check")
    draft.add_argument("--revision", type=int, default=1, help="the scenario's revision number")
    draft.add_argument("--description", default=None, help="a sentence about the scenario, recorded in it")
    for flag, metavar, text in (
        ("--record", "NAME", "read this signal before the checks and keep its value in the result"),
        ("--set", "NAME=VALUE", "drive an input signal (digital or analog); it is put back when the run ends"),
        ("--wait", "MS", "pause for MS milliseconds"),
        ("--expect", "NAME=VALUE", "read the signal now; it must hold VALUE (digital or analog)"),
        ("--eventually", "NAME=VALUE", "wait up to --deadline-ms for the signal to change to VALUE (any type)"),
        ("--never", "NAME=VALUE", "for --window-ms the signal must not take VALUE (digital or analog)"),
    ):
        draft.add_argument(flag, dest="checks", action=_OrderedCheck, metavar=metavar, help=f"{text}; repeatable")
    draft.add_argument("--deadline-ms", type=int, default=scenario_service.DEFAULT_STEP_TIMEOUT_MS,
                       help="how long each --eventually step waits")
    draft.add_argument("--window-ms", type=int, default=scenario_service.draft_module.DEFAULT_WINDOW_MS,
                       help="how long each --never step watches")
    draft.add_argument("--max-observations", type=int, default=scenario_service.draft_module.DEFAULT_MAX_OBSERVATIONS,
                       help="signal changes a run may record; a signal that changes many times a second uses them up")
    draft.set_defaults(func=_draft)

    run = sub.add_parser(
        "run", allow_abbrev=False, help="plan a scenario offline or use --authorize-live to run it on the processor"
    )
    run.add_argument("scenario", help=cli_help.SCENARIO)
    run.add_argument("--source", required=True, help=cli_help.SOURCE)
    run.add_argument("--vendor-sig", default=None, help=VENDOR_SIG)
    cli_help.hide_spellings(run, run.add_argument(
        "--manifest", "--project", dest="project", default=None, help=cli_help.MANIFEST + CHECKED_IF_BOUND,
    ), "--project")
    run.add_argument("--lock", default=None, help=cli_help.LOCK + CHECKED_IF_BOUND)
    run.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="the processor's SSH port; the host and slot come from the scenario",
    )
    _login_arguments(run, required_known_hosts=True)
    run.add_argument("--result", default=None, help="a new file to write the step-by-step result to")
    run.add_argument("--transcript", default=None, help=TRANSCRIPT)
    run_mode = run.add_mutually_exclusive_group()
    run_mode.add_argument("--plan-only", action="store_true", help="check the scenario offline (the default)")
    run_mode.add_argument(
        "--authorize-live", action="store_true", help="run the approved scenario, including any signal writes",
    )
    run.set_defaults(func=_run)

    replay = sub.add_parser(
        "replay",
        help="grade a run again from the result it wrote, offline",
    )
    replay.add_argument("--result", required=True, help="the result scenario run wrote")
    replay.add_argument("--scenario", required=True, help=cli_help.SCENARIO)
    replay.add_argument(
        "--source",
        default=None,
        help="the program's .smw; also checks the signals against it",
    )
    replay.add_argument(
        "--vendor-sig",
        default=None,
        help="a .sig SIMPL Windows wrote for the program, to check the signals against instead; needs --source",
    )
    replay.add_argument(
        "--transcript",
        default=None,
        help="the transcript the run wrote; also checks it against the result",
    )
    replay.set_defaults(func=_replay)

    rebind = sub.add_parser(
        "rebind",
        help="point a scenario at a corrected .smw whose signals are unchanged, writing a new scenario",
    )
    rebind.add_argument("scenario", help="the scenario to point at the new .smw")
    rebind.add_argument(
        "--to", required=True, help="the corrected .smw to bind the scenario to"
    )
    rebind.add_argument(
        "--output",
        required=True,
        help="write the rebound scenario here; an existing path is refused",
    )
    rebind.add_argument(
        "--from",
        default=None,
        help="the scenario's previous .smw, to check its signals from the file instead of the scenario",
    )
    rebind.add_argument(
        "--vendor-sig",
        default=None,
        help="a .sig SIMPL Windows wrote for the new .smw, to number its signals",
    )
    rebind.add_argument(
        "--from-vendor-sig",
        default=None,
        help="the .sig SIMPL Windows wrote for the previous .smw; defaults to --vendor-sig",
    )
    rebind.add_argument(
        "--revision",
        type=int,
        default=None,
        help="the rebound scenario's revision; defaults to one past the current",
    )
    rebind.set_defaults(func=_rebind)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except ScenarioError as exc:
        print(f"simplwin scenario: {exc}", file=sys.stderr)
        return 2
    except session_actor.SessionActorError as exc:
        print(f"simplwin scenario: session refused: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"simplwin scenario: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
