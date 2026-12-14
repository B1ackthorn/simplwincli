from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from simplwin_fsio import cli_help


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin toolchain", description="Prepare the exact IR driver and SIMPL+ library inputs a build locks."
    )
    commands = root.add_subparsers(dest="command", required=True)

    ir_lock = commands.add_parser(
        "ir-lock", help="find the IR drivers a program declares and write a lock of the exact files"
    )
    ir_lock.add_argument("source", type=Path, help="the program's .smw")
    ir_lock.add_argument("--output", type=Path, required=True, help="the IR input lock JSON to create")
    ir_lock.add_argument("--stock-archive", type=Path, help=cli_help.STOCK_ARCHIVE)
    ir_lock.add_argument("--stock-root", type=Path, action="append", default=[], help=cli_help.STOCK_ROOT)
    cli_help.hide_spellings(ir_lock, ir_lock.add_argument(
        "--user-db", "--user-root", dest="user_root", type=Path, action="append", default=[], help=cli_help.USER_DB,
    ), "--user-root")
    ir_lock.add_argument(
        "--project-root", type=Path, action="append", default=[], help="a folder of the project's own IR drivers (repeatable)"
    )

    managed = commands.add_parser(
        "managed-inputs", help="gather the SIMPL# library (.clz) and SIMPL+ header (.ush) files a locked project needs"
    )
    managed.add_argument("--manifest", type=Path, required=True, help=cli_help.MANIFEST)
    managed.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
    managed.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    managed.add_argument("--output", type=Path, required=True, help="the inputs JSON to create")
    managed.add_argument("--project-root", type=Path, help="a folder of the project's own .clz and .ush files")
    managed.add_argument(
        "--interface-root", type=Path, action="append", default=[], help="a further folder of .clz and .ush files (repeatable)"
    )
    managed.add_argument("--no-project-inputs", action="store_true", help="use none of the project folder's own files")

    return root


def _print(value: dict[str, Any]) -> int:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _error(code: str, message: str) -> int:
    print(
        json.dumps({"success": False, "error": code, "detail": message}, indent=2, sort_keys=True),
        file=sys.stderr,
    )
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)

    if args.command == "managed-inputs":
        from .managed_inputs import ManagedInputError, prepare_managed_inputs

        try:
            report = prepare_managed_inputs(
                args.manifest, args.lock, args.store, args.output, project_root=args.project_root,
                interface_search_roots=args.interface_root, include_project_inputs=not args.no_project_inputs,
            )
        except ManagedInputError as exc:
            return _error(exc.code, str(exc))
        return _print(report)

    if args.command == "ir-lock":
        from .ir_discovery import prepare_ir_lock
        from .ir_inputs import IrInputError

        try:
            report = prepare_ir_lock(
                args.source, args.output,
                stock_archive_path=args.stock_archive,
                stock_search_roots=args.stock_root,
                user_search_roots=args.user_root,
                project_search_roots=args.project_root,
            )
        except IrInputError as exc:
            return _error(exc.code, str(exc))
        except OSError as exc:
            return _error("VL-IR-INPUT-UNREADABLE", str(exc))
        return _print(report)

    raise AssertionError(args.command)


if __name__ == "__main__":
    raise SystemExit(main())
