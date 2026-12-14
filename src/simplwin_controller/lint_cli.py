from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

from simplwin_fsio import cli_help

from .controller import ControllerConfig, SimplWinController

_EXIT_CLEAN, _EXIT_ERRORS, _EXIT_UNUSABLE = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin lint",
        description="Check a SIMPL Windows .smw or .umc for structural and pin-level problems.",
    )
    parser.add_argument("program", help=".smw or .umc to lint")
    parser.add_argument(
        "--rule-set", choices=("structural", "integrity", "organization"), default="structural",
        help=("Check program logic (structural), IDE pre-save rules (integrity) "
              "or folder layout and comments (organization, advisory only)."),
    )
    parser.add_argument("--json", action="store_true", help="emit program-lint/v1 data")
    parser.add_argument("--limit", type=int, default=10000, help="findings to return")
    parser.add_argument(
        "--against", metavar="REFERENCE",
        help="lint REFERENCE too and report only the findings PROGRAM adds",
    )
    parser.add_argument("--symbol-library-lock", type=Path, metavar="PATH",
                        help="device-symbol-lock/v1 selector JSON; with "
                             "--symbol-library-search-root, adds sm.pin_declared_unwired")
    parser.add_argument("--symbol-library-search-root", action="append", default=[],
                        metavar="DIR", help="a folder to find the locked device symbol library in (repeatable)")
    parser.add_argument("--managed-lock", metavar="PATH",
                        help="splus-managed-lock/v1; with --interface-search-root, "
                             "compares SIMPL+ extents and pin types to the locked interface")
    parser.add_argument("--interface-search-root", action="append", default=[],
                        metavar="DIR", help="a folder to find the locked SIMPL+ interface files in (repeatable)")
    parser.add_argument("--interface-authority",
                        choices=("pairing-only", "operator-attested-authored"),
                        help="whether you vouch for the interface files you wrote, or they only pair with the program")
    with_integrity = "; with --rule-set integrity, library codes are checked against it"
    cli_help.hide_spellings(parser, parser.add_argument(
        "--manifest", "--module-manifest", dest="module_manifest", help=cli_help.MANIFEST + with_integrity,
    ), "--module-manifest")
    cli_help.hide_spellings(parser, parser.add_argument(
        "--lock", "--module-lock", dest="module_lock", help=cli_help.LOCK + "; with --manifest",
    ), "--module-lock")
    cli_help.hide_spellings(parser, parser.add_argument(
        "--store", "--module-store", dest="module_store", help=cli_help.STORE + "; with --manifest",
    ), "--module-store")
    return parser


def _payload(args: argparse.Namespace, program: str) -> dict[str, Any]:
    payload: dict[str, Any] = {"path": program, "limit": args.limit}
    if args.rule_set != "structural":
        payload["rule_set"] = args.rule_set
    if args.symbol_library_lock is not None:
        payload["symbol_library"] = json.loads(
            args.symbol_library_lock.read_text(encoding="utf-8-sig")
        )
    if args.symbol_library_search_root:
        payload["symbol_library_search_roots"] = args.symbol_library_search_root
    if args.managed_lock is not None:
        payload["splus_managed_lock"] = args.managed_lock
    if args.interface_search_root:
        payload["splus_interface_search_roots"] = args.interface_search_root
    if args.interface_authority is not None:
        payload["splus_interface_authority"] = args.interface_authority
    for key in ("module_manifest", "module_lock", "module_store"):
        if getattr(args, key) is not None:
            payload[key] = getattr(args, key)
    return payload


def _key(finding: dict[str, Any]) -> tuple[Any, ...]:
    return (finding["rule"], finding["obj_type"], finding["handle"], finding["message"])


def _summary(data: dict[str, Any]) -> str:
    counts = data["summary"]
    return (f"{counts['errors']} errors, {counts['warnings']} warnings, "
            f"{counts['info']} info")


def _print_findings(findings: list[dict[str, Any]]) -> None:
    for item in findings:
        where = "" if item["block_index"] is None else f" [block #{item['block_index']}]"
        severity = f"IDE {item['ide_severity']}" if "ide_severity" in item else item["severity"]
        print(f"  {severity:<5}  {item['rule']:<25}  {item['message']}{where}")


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    controller = SimplWinController(ControllerConfig(profile="product-native"))
    try:
        payload = _payload(args, args.program)
    except (OSError, ValueError) as exc:
        print(f"simplwin lint: {exc}", file=sys.stderr)
        return _EXIT_UNUSABLE
    outcome = controller.execute("program.lint", payload)
    if not outcome.data:
        print(f"simplwin lint: {outcome.reason}", file=sys.stderr)
        return _EXIT_UNUSABLE
    data = dict(outcome.data)
    code = _EXIT_CLEAN if outcome.success else _EXIT_ERRORS

    donor: dict[str, Any] | None = None
    if args.against:
        donor_outcome = controller.execute("program.lint", {**payload, "path": args.against})
        if not donor_outcome.data:
            print(f"simplwin lint: {donor_outcome.reason}", file=sys.stderr)
            return _EXIT_UNUSABLE
        donor = dict(donor_outcome.data)
        known = Counter(_key(f) for f in donor["findings"])
        added = []
        for finding in data["findings"]:
            if known[_key(finding)] > 0:
                known[_key(finding)] -= 1
            else:
                added.append(finding)
        data["against"] = {
            "path": donor["path"],
            "summary": donor["summary"],
            "findings_total": donor["findings_total"],
            "added_findings": added,
        }

    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))
        return code
    if donor is None:
        _print_findings(data["findings"])
    else:
        _print_findings(data["against"]["added_findings"])
        print(f"\nAgainst: {_summary(donor)}")
    print(f"\nSummary: {_summary(data)}"
          + ("  (findings truncated)" if data["findings_truncated"] else ""))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
