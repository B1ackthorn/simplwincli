from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from simplwin_fsio import cli_help

from .engine import AuthoringError, apply_edit, bundle_edit, plan_edit, write_result
from .planner_v2 import dispatch_program_edit_intent, draft_program_edit_intent
from .upgrade import bundle_module_upgrade, plan_module_upgrade
from .impact import inspect_module_upgrade

RESULT = "also write the report to this new file"
AUTHORIZE_WRITE = "confirm the command may write --output; without it, it refuses"
NEW_SMW = "the new .smw file to write"
NEW_PROJECT = "a new project folder to write"
DONOR = "a reference program .smw the plan names (repeatable)"


_INTENT_COMMANDS = {
    "intent-plan": "plan",
    "intent-apply": "apply",
    "intent-bundle": "bundle",
}


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin author", description="Plan and make edits to a locked project's program, writing the result as new files."
    )
    commands = root.add_subparsers(dest="command", required=True)
    planned = commands.add_parser(
        "plan", help="check an edit plan and describe it, writing nothing"
    )
    applied = commands.add_parser(
        "apply", help="write an edit plan's result to a new .smw"
    )
    bundled = commands.add_parser(
        "bundle", help="write an edit plan's result as a new project folder"
    )
    for command in (planned, applied, bundled):
        command.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--edit", type=Path, required=True, help="the edit plan JSON")
        command.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    for command in (applied, bundled):
        command.add_argument("--output", type=Path, required=True, help=NEW_SMW if command is applied else NEW_PROJECT)
        command.add_argument("--result", type=Path, help=RESULT)
        command.add_argument("--authorize-write", action="store_true", help=AUTHORIZE_WRITE)
    upgrade_plan = commands.add_parser(
        "upgrade-plan",
        help="check a module upgrade that changes no program source, writing nothing",
    )
    upgrade_bundle = commands.add_parser(
        "upgrade-bundle",
        help="write a module upgrade that changes no program source as a new project folder",
    )
    upgrade_impact = commands.add_parser(
        "upgrade-impact", help="show which pins and parameters of one module instance an upgrade affects"
    )
    upgrade_impact.add_argument("--symbol-handle", type=int, required=True, help="the module instance's symbol handle in the program")
    upgrade_impact.add_argument(
        "--section", choices=("summary", "inputs", "outputs", "parameters"),
        default="summary", help="the part of the report to print",
    )
    for command in (upgrade_plan, upgrade_bundle, upgrade_impact):
        command.add_argument("--before-manifest", type=Path, required=True, help="simplwin.project.json before the upgrade")
        command.add_argument("--before-lock", type=Path, required=True, help="simplwin.lock.json before the upgrade")
        command.add_argument("--after-manifest", type=Path, required=True, help="simplwin.project.json with the upgraded module")
        command.add_argument("--after-lock", type=Path, required=True, help="simplwin.lock.json with the upgraded module")
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--request", type=Path, required=True, help="the upgrade request JSON: the module before and after, and the expected result")
        command.add_argument("--project-root", type=Path, help="the project folder; defaults to the folder holding --before-manifest")
    upgrade_bundle.add_argument("--output", type=Path, required=True, help=NEW_PROJECT)
    upgrade_bundle.add_argument("--result", type=Path, help=RESULT)
    upgrade_bundle.add_argument("--authorize-write", action="store_true", help=AUTHORIZE_WRITE)
    intent_draft = commands.add_parser(
        "intent-draft",
        help="turn a list of edit operations into an intent for this project, printed to stdout",
    )
    intent_draft.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    intent_draft.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    intent_draft.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    intent_draft.add_argument("--operations", type=Path, required=True, help="JSON array of edit operations, such as insert-module")
    intent_draft.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    intent_plan = commands.add_parser(
        "intent-plan",
        help="preview what an intent from intent-draft would change, writing nothing",
    )
    intent_apply = commands.add_parser(
        "intent-apply",
        help="make an intent's changes and write the edited program to a new .smw",
    )
    intent_bundle = commands.add_parser(
        "intent-bundle",
        help="make an intent's changes and write them as a new project folder",
    )
    for command in (intent_plan, intent_apply, intent_bundle):
        command.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--intent", type=Path, required=True, help="the intent JSON that intent-draft wrote")
        command.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
        command.add_argument(
            "--provider",
            choices=("native", "ide"),
            default="native",
            help="native edits the program as SimplWinCLI does; ide edits it as SIMPL Windows would, for a v2 intent",
        )
    for command in (intent_apply, intent_bundle):
        command.add_argument("--output", type=Path, required=True, help=NEW_SMW if command is intent_apply else NEW_PROJECT)
        command.add_argument("--result", type=Path, help=RESULT)
        command.add_argument("--authorize-write", action="store_true", help=AUTHORIZE_WRITE)
    device_draft = commands.add_parser(
        "device-tree-draft",
        help="turn a list of device operations into a device edit plan, printed to stdout",
    )
    device_plan = commands.add_parser(
        "device-tree-plan",
        help="check a device edit plan from device-tree-draft and describe it, writing nothing",
    )
    device_apply = commands.add_parser(
        "device-tree-apply",
        help="make a device edit plan's changes and write the program to a new .smw",
    )
    for command in (device_draft, device_plan, device_apply):
        command.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
        command.add_argument("--donor", type=Path, action="append", default=[], metavar="REFERENCE", help=DONOR)
    device_draft.add_argument("--operations", type=Path, required=True, help="JSON array of device operations, such as adding a device")
    for command in (device_plan, device_apply):
        command.add_argument("--edit", type=Path, required=True, help="the device edit plan that device-tree-draft wrote")
        command.add_argument(
            "--provider",
            choices=("native", "ide"),
            help="native also builds the edited program and refuses if that fails; ide builds nothing; unset, "
                 "builds when the lock has the installed tables",
        )
    device_apply.add_argument("--output", type=Path, required=True, help=NEW_SMW)
    device_apply.add_argument("--result", type=Path, help=RESULT)
    device_apply.add_argument("--authorize-write", action="store_true", help=AUTHORIZE_WRITE)
    template_plan = commands.add_parser(
        "room-template-plan",
        help="check copying a room template as many times as a map says, writing nothing",
    )
    template_apply = commands.add_parser(
        "room-template-apply",
        help="copy a room template as many times as a map says and write the program to a new .smw",
    )
    for command in (template_plan, template_apply):
        command.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
        command.add_argument("--map", type=Path, required=True, help="the room template map JSON: the template and the values for each copy")
        command.add_argument(
            "--donor", type=Path, action="append", default=[], metavar="REFERENCE",
            help="the reference program .smw a template names",
        )
    template_apply.add_argument("--output", type=Path, required=True, help=NEW_SMW)
    template_apply.add_argument("--result", type=Path, help=RESULT)
    template_apply.add_argument("--authorize-write", action="store_true", help=AUTHORIZE_WRITE)
    timer_plan = commands.add_parser(
        "timer-profile-plan",
        help="check scaling a program's delays by a timer profile, writing nothing",
    )
    timer_apply = commands.add_parser(
        "timer-profile-apply",
        help="write a project folder with delays scaled for a test, or unchanged with --mode off",
    )
    for command in (timer_plan, timer_apply):
        command.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
        command.add_argument("--profile", type=Path, required=True, help="the timer profile JSON: the delays to scale and the divisor for all of them")
        command.add_argument(
            "--mode", choices=("test", "off"), required=True, help="test scales the delays; off keeps the program as it is"
        )
    timer_apply.add_argument("--output", type=Path, required=True, help=NEW_PROJECT)
    timer_apply.add_argument("--result", type=Path, help=RESULT)
    timer_apply.add_argument("--authorize-write", action="store_true", help=AUTHORIZE_WRITE)
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "plan":
            outcome = plan_edit(
                args.manifest,
                args.lock,
                args.store,
                args.edit,
                project_root=args.project_root,
            )
        elif args.command == "apply":
            if not args.authorize_write:
                raise AuthoringError("apply requires --authorize-write")
            outcome = apply_edit(
                args.manifest,
                args.lock,
                args.store,
                args.edit,
                args.output,
                project_root=args.project_root,
            )
            if args.result is not None:
                write_result(args.result, outcome.report)
        elif args.command == "bundle":
            if not args.authorize_write:
                raise AuthoringError("bundle requires --authorize-write")
            outcome = bundle_edit(
                args.manifest,
                args.lock,
                args.store,
                args.edit,
                args.output,
                project_root=args.project_root,
            )
            if args.result is not None:
                write_result(args.result, outcome.report)
        elif args.command == "upgrade-impact":
            report = inspect_module_upgrade(
                args.before_manifest,
                args.before_lock,
                args.after_manifest,
                args.after_lock,
                args.store,
                args.request,
                project_root=args.project_root,
                symbol_handle=args.symbol_handle,
                section=args.section,
            )
            print(json.dumps(report, sort_keys=True, separators=(",", ":")))
            return 0
        elif args.command == "upgrade-plan":
            outcome = plan_module_upgrade(
                args.before_manifest,
                args.before_lock,
                args.after_manifest,
                args.after_lock,
                args.store,
                args.request,
                project_root=args.project_root,
            )
        elif args.command == "upgrade-bundle":
            if not args.authorize_write:
                raise AuthoringError("upgrade-bundle requires --authorize-write")
            outcome = bundle_module_upgrade(
                args.before_manifest,
                args.before_lock,
                args.after_manifest,
                args.after_lock,
                args.store,
                args.request,
                args.output,
                project_root=args.project_root,
            )
            if args.result is not None:
                write_result(args.result, outcome.report)
        elif args.command == "device-tree-draft":
            from .device_tree import draft_device_tree_plan

            operations = json.loads(args.operations.read_text(encoding="utf-8"))
            if not isinstance(operations, list):
                raise AuthoringError("--operations must hold a JSON array")
            plan = draft_device_tree_plan(
                args.manifest,
                args.lock,
                args.store,
                operations,
                donor_programs=args.donor,
                project_root=args.project_root,
            )
            print(json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=False))
            return 0
        elif args.command in {"device-tree-plan", "device-tree-apply"}:
            from .device_tree import apply_device_tree_edit, plan_device_tree_edit

            if args.command == "device-tree-plan":
                outcome = plan_device_tree_edit(
                    args.manifest,
                    args.lock,
                    args.store,
                    args.edit,
                    donor_programs=args.donor,
                    project_root=args.project_root,
                    provider=args.provider,
                )
            else:
                if not args.authorize_write:
                    raise AuthoringError("device-tree-apply requires --authorize-write")
                outcome = apply_device_tree_edit(
                    args.manifest,
                    args.lock,
                    args.store,
                    args.edit,
                    args.output,
                    donor_programs=args.donor,
                    project_root=args.project_root,
                    provider=args.provider,
                )
                if args.result is not None:
                    write_result(args.result, outcome.report)
        elif args.command in {"room-template-plan", "room-template-apply"}:
            from .room_template import apply_room_template, plan_room_template

            if args.command == "room-template-plan":
                outcome = plan_room_template(
                    args.manifest,
                    args.lock,
                    args.store,
                    args.map,
                    donor_programs=args.donor,
                    project_root=args.project_root,
                )
            else:
                if not args.authorize_write:
                    raise AuthoringError("room-template-apply requires --authorize-write")
                outcome = apply_room_template(
                    args.manifest,
                    args.lock,
                    args.store,
                    args.map,
                    args.output,
                    donor_programs=args.donor,
                    project_root=args.project_root,
                )
                if args.result is not None:
                    write_result(args.result, outcome.report)
        elif args.command in {"timer-profile-plan", "timer-profile-apply"}:
            from .timer_profile import apply_timer_profile, plan_timer_profile

            if args.command == "timer-profile-plan":
                outcome = plan_timer_profile(
                    args.manifest,
                    args.lock,
                    args.store,
                    args.profile,
                    mode=args.mode,
                    project_root=args.project_root,
                )
            else:
                outcome = apply_timer_profile(
                    args.manifest,
                    args.lock,
                    args.store,
                    args.profile,
                    args.output,
                    mode=args.mode,
                    project_root=args.project_root,
                    authorize_write=args.authorize_write,
                )
                if args.result is not None:
                    write_result(args.result, outcome.report)
        elif args.command == "intent-draft":
            document = draft_program_edit_intent(
                args.manifest,
                args.lock,
                args.store,
                json.loads(args.operations.read_text(encoding="utf-8")),
                project_root=args.project_root,
            )
            print(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False))
            return 0
        elif args.command in _INTENT_COMMANDS:
            action = _INTENT_COMMANDS[args.command]
            if action != "plan" and not args.authorize_write:
                raise AuthoringError(f"{args.command} requires --authorize-write")
            outcome = dispatch_program_edit_intent(
                args.manifest,
                args.lock,
                args.store,
                args.intent,
                project_root=args.project_root,
                action=action,
                output=None if action == "plan" else args.output,
                provider=args.provider,
            )
            if action != "plan" and args.result is not None:
                write_result(args.result, outcome.report)
        else:  # pragma: no cover - argparse subparsers is exhaustive
            raise AuthoringError(f"unknown command: {args.command}")
    except (OSError, ValueError, RuntimeError) as exc:
        print(
            json.dumps(
                {
                    "schema_version": "simplwin.program-edit-error/v1",
                    "success": False,
                    "error": str(exc)[:2000],
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(outcome.report, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if outcome.report.get("success") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
