from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from simplwin_fsio import cli_help
from smw_parser.parse_smw import Program

from .report import ConfigReportError, build_config_report
from .cci import load_snapshot
from .schema import RelationshipSchema, RelationshipSchemaError

MAX_PATH_LENGTH = 4096


def _load_program(path: str) -> tuple[Program, Path]:
    resolved = Path(path).expanduser().absolute()
    if resolved.is_symlink() or not resolved.is_file():
        raise ConfigReportError(f"{path}: must be a regular non-symlink file")
    if resolved.suffix.casefold() != ".smw":
        raise ConfigReportError(f"{path}: must be a .smw file")
    try:
        program = Program.load(resolved)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ConfigReportError(f"cannot parse {path}: {str(exc)[:300]}") from exc
    return program, resolved.parent


def _run_config(args: argparse.Namespace) -> dict[str, Any]:
    if len(args.path) > MAX_PATH_LENGTH:
        raise ConfigReportError("path exceeds the bounded length limit")
    program, program_dir = _load_program(args.path)
    if args.schema:
        schema = RelationshipSchema.load(args.schema)
    elif args.example_schema:
        schema = RelationshipSchema.default()
    else:
        schema = RelationshipSchema.empty()
    return build_config_report(
        program, program_dir, schema=schema, max_instances=args.limit,
        cci_snapshot=load_snapshot(args.cci_config) if args.cci_config else None,
        cci_processor_handle=args.cci_processor_handle,
    )


def _fmt_scope(scope_path: list[str]) -> str:
    return " / ".join(scope_path) if scope_path else "(root)"


def _fmt_params(instance: dict[str, Any]) -> str:
    parts = []
    for param in instance["parameters"]:
        name = param["name"] if param["resolved"] else f"P{param['index']}(unresolved)"
        tag = f" [{param['role']}:{param['scope_key']}]" if param["role"] else ""
        parts.append(f"{name}={param['raw_value']!r}{tag}")
    return ", ".join(parts) if parts else "(none)"


def _fmt_instance_ref(entry: dict[str, Any]) -> str:
    return f"h{entry['handle']} {entry['label']!r} @ {_fmt_scope(entry['scope_path'])}"


def render_config_table(report: dict[str, Any]) -> str:
    lines = [
        f"{report['schema_version']}  schema={report['relationship_schema_id']}"
        f" ({report['relationship_schema_sha256'][:12]})",
        report["summary"],
        "",
    ]
    header = f"{'HANDLE':<8}{'SCOPE':<28}{'MODULE':<24}{'LABEL':<20}PARAMETERS"
    lines.append(header)
    for instance in report["instances"]:
        lines.append(
            f"{'h' + str(instance['handle']):<8}"
            f"{_fmt_scope(instance['scope_path']):<28}"
            f"{instance['module']:<24}"
            f"{instance['label']:<20}"
            f"{_fmt_params(instance)}"
        )

    findings = report["findings"]
    cci = report["cci_configuration"]
    if cci["processors"] or cci["items"] or cci["snapshot"]:
        lines.extend(["", "CCI CONFIGURATION", cci["coverage"]])
        for item in cci["items"]:
            lines.append(
                f"  h{item['handle']} {item['id']!r}: default={item['source_default']!r} "
                f"saved={item.get('saved_value', '(not read)')!r} [{item['comparison']}]"
            )
        lines.append("Saved file values do not verify the running program or panel state.")
    if any(findings.values()):
        lines.append("")
        lines.append("FINDINGS")
        for dup in findings["duplicates"]:
            claimants = ", ".join(_fmt_instance_ref(i) for i in dup["instances"])
            lines.append(
                f"  duplicate   {dup['scope_key']}={dup['raw_value']!r}  claimed by {claimants}"
            )
        for item in findings["dangling"]:
            lines.append(
                f"  dangling    {item['scope_key']}={item['raw_value']!r}  referenced by "
                f"{_fmt_instance_ref(item['consumer'])} param {item['parameter']}"
            )
        for item in findings["cross_scope"]:
            lines.append(
                f"  cross_scope {item['scope_key']}={item['raw_value']!r}  referenced by "
                f"{_fmt_instance_ref(item['consumer'])} param {item['parameter']} "
                f"-> producer {_fmt_instance_ref(item['producer'])}"
            )
        for item in findings["ambiguous"]:
            candidates = ", ".join(
                _fmt_instance_ref(i) for i in item["candidate_producers"]
            )
            lines.append(
                f"  ambiguous   {item['scope_key']}={item['raw_value']!r}  referenced by "
                f"{_fmt_instance_ref(item['consumer'])} param {item['parameter']} "
                f"-> candidates {candidates}"
            )
    return "\n".join(lines)


def _config(args: argparse.Namespace) -> int:
    report = _run_config(args)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_config_table(report))
    return 0


def _inputs(args: argparse.Namespace) -> int:
    from simplwin_project.input_references import inspect_program_inputs

    report = inspect_program_inputs(
        args.path, manifest_path=args.manifest, lock_path=args.lock,
        asset_store=args.store, entrypoint=args.entrypoint,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin render",
        description=(
            "Show a program's configuration and the files outside it that it references."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)
    inputs = sub.add_parser("inputs", help="list the files a program references and, with a lock, how the lock resolves them")
    inputs.add_argument("path", help=".smw file to inspect")
    inputs.add_argument("--manifest", help=cli_help.MANIFEST + "; needs --lock and --store")
    inputs.add_argument("--lock", help=cli_help.LOCK)
    inputs.add_argument("--store", help=cli_help.STORE)
    inputs.add_argument("--entrypoint", help="select a locked source when identical entrypoints exist")
    inputs.set_defaults(func=_inputs)

    config = sub.add_parser(
        "config", help="show a program's parameters by symbol, and check the relationships a schema states"
    )
    config.add_argument("path", help=".smw file to inspect")
    schema_group = config.add_mutually_exclusive_group()
    schema_group.add_argument(
        "--schema",
        default=None,
        help=(
            "a relationship schema JSON to check the parameters against; without it, only list them"
        ),
    )
    schema_group.add_argument(
        "--example-schema",
        action="store_true",
        help="use the bundled synthetic example schema instead of a real one",
    )
    config.add_argument(
        "--limit", type=int, default=20_000, help="most symbol instances a program may have; a larger one is refused"
    )
    config.add_argument("--cci-config", help="supplied CCI .ccp snapshot; no processor connection")
    config.add_argument("--cci-processor-handle", type=int, help="source CCI processor for the supplied snapshot")
    config.add_argument("--json", action="store_true", help="emit the machine-readable report")
    config.set_defaults(func=_config)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (ConfigReportError, RelationshipSchemaError) as exc:
        print(f"simplwin render: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"simplwin render: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
