"""Locked native product build commands."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from simplwin_clz.errors import ClzError
from simplwin_fsio import cli_help

from .result import UnsupportedProgram, write_result
from .project_build import LockedProjectBuildError, compile_locked_project

BUILD_OUTPUT = "the build folder to create, for the .lpz and compile-result.json"
WORK_ROOT = "an existing folder for temporary build files; defaults to the system's temporary folder"
DOTNET = "the dotnet executable; defaults to $SIMPLWIN_OPEN_DOTNET, then dotnet on PATH"
CSC = "Roslyn csc.dll; defaults to $SIMPLWIN_OPEN_CSC, then the one in the .NET SDK"
NET472 = ".NET Framework 4.7.2 reference assemblies folder; defaults to $SIMPLWIN_NET472_REFERENCE_DIR"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin build", description="Build a locked project into a processor program, and compare built programs."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    smw = commands.add_parser(
        "smw",
        help="build a locked SIMPL Windows program into an .lpz",
    )
    smw.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    smw.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    smw.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    smw.add_argument("--output", type=Path, required=True, help=BUILD_OUTPUT)
    smw.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    smw.add_argument("--work-root", type=Path, help=WORK_ROOT)
    smw.add_argument("--offline", action="store_true", help=cli_help.OFFLINE)
    smw.add_argument("--diagnostic", action="store_true", help="native converter outputs for diagnosis, without IDE publication")
    smw.add_argument(
        "--compiled-on", help="compile time to stamp, as M/D/YYYY h:mm AM, for a reproducible build; defaults to now"
    )
    smw.add_argument(
        "--event-mask", type=lambda value: int(value, 0),
        help="event scheduler bit mask to stamp, 0 to 0xFFFF; defaults to one derived from the built program",
    )
    smw.add_argument("--provider", choices=("native",), default="native", help="the native build, selected by the project lock")
    sharp = commands.add_parser(
        "simplsharp",
        help="build a locked SIMPL# project into a DLL and, for a SIMPL# Pro program, a .cpz",
    )
    sharp.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    sharp.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    sharp.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    sharp.add_argument("--output", type=Path, required=True, help="the build folder to create")
    sharp.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    sharp.add_argument("--work-root", type=Path, help=WORK_ROOT)
    sharp.add_argument("--offline", action="store_true", help=cli_help.OFFLINE)
    sharp.add_argument("--deadline-seconds", type=int, default=60, help="seconds the C# compile may take")
    sharp.add_argument("--dotnet", type=Path, help=DOTNET)
    sharp.add_argument("--csc", type=Path, help=CSC)
    sharp.add_argument("--net472-reference-directory", type=Path, help=NET472)
    profile = commands.add_parser(
        "simplsharp-profile",
        help="print the C# compiler profile of this machine's .NET SDK, to import into the asset store",
    )
    profile.add_argument("--target-profile", required=True, help="the profile name the project will lock, such as cleanroom/simplsharp/minimal-v1")
    profile.add_argument("--dotnet", type=Path, help=DOTNET)
    profile.add_argument("--csc", type=Path, help=CSC)
    profile.add_argument("--net472-reference-directory", type=Path, help=NET472)
    inputs = commands.add_parser(
        "simplsharp-pro-inputs",
        help="create the compiler and package snapshots a SIMPL# Pro program locks, in --store",
    )
    inputs.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    inputs.add_argument("--target-profile", required=True, help="the profile name the project will lock, such as example/simplsharp-pro/net472-v1")
    inputs.add_argument("--program-version", default="1.0.0.0", help="the program version the package records")
    inputs.add_argument("--compiled-on", help="ISO-8601 compile time with a UTC offset (default: now)")
    inputs.add_argument("--manifest", type=Path, help=cli_help.MANIFEST + "; its snapshot list is replaced")
    inputs.add_argument("--dotnet", type=Path, help=DOTNET)
    inputs.add_argument("--csc", type=Path, help=CSC)
    inputs.add_argument("--net472-reference-directory", type=Path, help=NET472)
    safety = commands.add_parser(
        "simplsharp-safety",
        help="check that a set of SIMPL# assemblies can safely give SIMPL+ headers",
    )
    safety.add_argument(
        "--assembly",
        type=Path,
        action="append",
        required=True,
        help="one assembly in the exact set; repeat for every assembly",
    )
    preview = commands.add_parser(
        "simplsharp-header-preview",
        help="show the SIMPL+ headers a set of SIMPL# assemblies would give",
    )
    preview.add_argument(
        "--assembly",
        type=Path,
        action="append",
        required=True,
        help="one assembly in the exact set; repeat for every assembly",
    )
    header_diff = commands.add_parser(
        "simplsharp-header-diff",
        help="compare the SIMPL+ headers two sets of SIMPL# assemblies would give",
    )
    header_diff.add_argument(
        "--baseline-assembly",
        type=Path,
        action="append",
        required=True,
        help="one assembly in the baseline set; repeat for every assembly",
    )
    header_diff.add_argument(
        "--upgrade-assembly",
        type=Path,
        action="append",
        required=True,
        help="one assembly in the upgraded set; repeat for every assembly",
    )
    clz = commands.add_parser(
        "simplsharp-clz",
        help="package an already-built SIMPL# assembly and its files as a .clz library",
    )
    clz.add_argument("--name", required=True, help="the library's name; its DLL is packaged as NAME.dll")
    clz.add_argument(
        "--series", type=int, choices=(3, 4),
        help="target processor series. Select 3 to check Compact Framework references and embedded signatures",
    )
    clz.add_argument("--input-root", type=Path, required=True, help="the folder holding the built assembly and its files")
    clz.add_argument(
        "--assembly",
        required=True,
        help="POSIX-relative main assembly path beneath --input-root",
    )
    clz.add_argument("--documentation", help="POSIX-relative XML documentation file beneath --input-root, packaged as NAME.xml")
    clz.add_argument(
        "--dependency",
        action="append",
        default=[],
        metavar="MEMBER=PATH",
        help="explicit archive member and POSIX-relative source; repeat as needed",
    )
    clz.add_argument(
        "--resource",
        action="append",
        default=[],
        metavar="MEMBER=PATH",
        help="explicit archive member and POSIX-relative source; repeat as needed",
    )
    clz.add_argument("--minimum-firmware", required=True, help="the oldest processor firmware the library runs on, such as 1.007.0017")
    clz.add_argument("--version", default="0.0.0.0", help="the library version the package records")
    clz.add_argument("--compiler-rev", default="", help="a compiler revision to record in the package; left out when empty")
    clz.add_argument("--output", type=Path, required=True, help="the .clz file to create")
    clz.add_argument(
        "--replace-sha256",
        help="request replacement; currently refused because portable atomic compare-and-swap is unavailable",
    )
    attribution = commands.add_parser("attribute", help="separate an edit's changes from rebuild changes, across three existing .lpz files")
    for stage in ("baseline", "control", "edited"):
        attribution.add_argument(f"--{stage}-lpz", type=Path, required=True, help=ATTRIBUTION_STAGES[stage])
    attribution.add_argument(
        "--baseline-source-unchanged", action="store_true",
        help="confirm the control was built from the baseline's unchanged source",
    )
    attribution.add_argument(
        "--section", choices=("summary", "manifest", "boot_scalars"), default="summary", help="the part of the report to print"
    )
    attribution.add_argument("--offset", type=int, default=0, help="rows of the section to skip, 0 to 512; not for summary")
    attribution.add_argument("--limit", type=int, default=10, help="rows of the section to print, 1 to 20")
    attribution.add_argument("--expected-report-sha256", help="refuse unless the report digest matches this one, from an earlier page")
    compare = commands.add_parser(
        "compare", help="classify the differences between two existing .lpz files",
        description="Print a summary on stderr and the detailed JSON report on stdout.",
        epilog="Exit codes: 0 identical or classified-rebuild-variance-only, 1 different, "
               "2 input error, 3 core-matched (assembly behaviour unchecked), 4 unclassified.",
    )
    for side in ("before", "after"):
        compare.add_argument(f"--{side}-lpz", type=Path, required=True, help=f"the .lpz to compare, {side}")
    smw.add_argument("--allow-integrity-errors", action="store_true", help="build even when SIMPL Windows' integrity check finds severity-3 problems")
    return parser


ATTRIBUTION_STAGES = {
    "baseline": "the .lpz of the program before the edit",
    "control": "the .lpz of the unedited program, built again the same way as the edited one",
    "edited": "the .lpz of the edited program",
}


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "smw":
            result = compile_locked_project(
                args.manifest,
                args.lock,
                args.store,
                allow_integrity_errors=args.allow_integrity_errors,
                project_root=args.project_root,
                work_root=args.work_root,
                offline=args.offline,
                compiled_on=args.compiled_on,
                event_sched_bit_mask=args.event_mask,
                **({"converter_outputs": True} if args.diagnostic else {}),
            )
            destination = write_result(result, args.output)
            value = dict(result.report)
            value["output_dir"] = str(destination.absolute())
            code = 0
        elif args.command == "simplsharp":
            from simplwin_clz.project_build import compile_locked_simplsharp_project

            result = compile_locked_simplsharp_project(
                args.manifest,
                args.lock,
                args.store,
                args.output,
                project_root=args.project_root,
                work_root=args.work_root,
                offline=args.offline,
                deadline_seconds=args.deadline_seconds,
                dotnet_exe=args.dotnet,
                csc_dll=args.csc,
                reference_assemblies_dir=args.net472_reference_directory,
            )
            value = dict(result.report)
            if result.output_directory is not None:
                value["output_dir"] = str(result.output_directory)
            code = 0 if result.success else 3
        elif args.command == "simplsharp-profile":
            from simplwin_clz.project_build import create_simplsharp_toolchain_profile

            value = create_simplsharp_toolchain_profile(
                args.target_profile,
                dotnet_exe=args.dotnet,
                csc_dll=args.csc,
                reference_assemblies_dir=args.net472_reference_directory,
            )
            code = 0
        elif args.command == "simplsharp-pro-inputs":
            from datetime import datetime, timezone
            from simplwin_clz.project_build import create_simplsharp_pro_inputs

            value = create_simplsharp_pro_inputs(
                args.store,
                args.target_profile,
                program_version=args.program_version,
                compiled_on=args.compiled_on or datetime.now(timezone.utc).isoformat(timespec="seconds"),
                manifest_path=args.manifest,
                dotnet_exe=args.dotnet,
                csc_dll=args.csc,
                reference_assemblies_dir=args.net472_reference_directory,
            )
            code = 0
        elif args.command == "simplsharp-safety":
            from simplwin_clz.assembly_safety import analyze_assembly_paths

            result = analyze_assembly_paths(args.assembly)
            value = result.to_dict()
            code = 0 if result.safe else 3
        elif args.command == "simplsharp-header-preview":
            from simplwin_clz.header_preview import preview_assembly_paths

            result = preview_assembly_paths(args.assembly)
            value = result.to_dict()
            # Exit 3 whenever packaging would be refused, as simplsharp-safety does, even if a preview rendered.
            code = 0 if result.success and result.safety.safe else 3
        elif args.command == "simplsharp-header-diff":
            from simplwin_clz.header_preview import diff_assembly_paths

            diff = diff_assembly_paths(
                args.baseline_assembly, args.upgrade_assembly
            )
            value = diff.to_dict()
            code = 0 if diff.success and diff.upgrade.safety.safe else 3
        elif args.command == "simplsharp-clz":
            from simplwin_clz.clz_package import (
                ClzFileRequest,
                package_clz_files,
            )

            value = package_clz_files(
                ClzFileRequest(
                    name=args.name,
                    series=args.series,
                    input_root=args.input_root,
                    assembly=args.assembly,
                    documentation=args.documentation,
                    dependencies=_member_sources(args.dependency, "--dependency"),
                    resources=_member_sources(args.resource, "--resource"),
                    minimum_firmware=args.minimum_firmware,
                    version=args.version,
                    compiler_rev=args.compiler_rev,
                    output=args.output,
                    replace_sha256=args.replace_sha256,
                )
            )
            code = 0
        elif args.command == "attribute":
            from simplwin_artifact.attribution_view import compare_build_packages

            value = compare_build_packages(
                args.baseline_lpz, args.control_lpz, args.edited_lpz,
                baseline_source_unchanged=args.baseline_source_unchanged,
                section=args.section, offset=args.offset, limit=args.limit,
                expected_report_sha256=args.expected_report_sha256,
            )
            code = 0
        elif args.command == "compare":
            from simplwin_artifact import compare_lpz
            from simplwin_artifact.verdict import format_summary

            value = compare_lpz(args.before_lpz, args.after_lpz)
            print(format_summary(value), file=sys.stderr, flush=True)
            print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
            return {"identical": 0, "classified-rebuild-variance-only": 0, "different": 1,
                    "core-matched": 3, "unclassified": 4}[value["status"]]
        else:
            raise AssertionError(args.command)
    except UnsupportedProgram as exc:
        value, code = exc.report, 3
    except ClzError as exc:
        value, code = exc.to_dict(), 3
    except (LockedProjectBuildError, OSError, ValueError) as exc:
        value = {
            "schema_version": "simpl-compiler.project-error/v1",
            "success": False,
            "error": type(exc).__name__,
            "detail": str(exc),
        }
        diagnostic_code = getattr(exc, "code", None)
        if diagnostic_code:
            value["code"] = diagnostic_code
        diagnostics = getattr(exc, "diagnostics", ())
        if diagnostics:
            value["diagnostics"] = [
                item.to_dict() if hasattr(item, "to_dict") else str(item)
                for item in diagnostics
            ]
        code = 2
    print(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False),
        file=sys.stdout if code == 0 else sys.stderr,
    )
    return code


def _member_sources(values: Sequence[str], flag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for value in values:
        member, separator, source = value.partition("=")
        if not separator or not member or not source:
            raise ValueError(f"{flag} requires MEMBER=PATH")
        if member in out:
            raise ValueError(f"{flag} repeats archive member {member!r}")
        out[member] = source
    return out


if __name__ == "__main__":
    raise SystemExit(main())
