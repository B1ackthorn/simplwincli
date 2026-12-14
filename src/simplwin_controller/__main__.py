from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Sequence

from .controller import ControllerConfig, SimplWinController


CAPABILITY_ID = "a capability ID, as simplwin capability capabilities lists it"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin capability",
        description="List what SimplWinCLI can do, show how each capability runs, and run one directly.",
    )
    parser.add_argument(
        "--repo-root", type=Path,
        help="folder holding the capability registry; defaults to $SIMPLWIN_REPO_ROOT, then this installation",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    capabilities = commands.add_parser("capabilities", help="list every capability and how it runs")
    capabilities.add_argument("--provider", help="only capabilities of this provider")
    capabilities.add_argument("--status", help="only capabilities with this status")
    route = commands.add_parser("route", help="show how one capability runs")
    route.add_argument("capability_id", help=CAPABILITY_ID)
    parse = commands.add_parser("parse", help="parse a program and print its symbols, modules and devices")
    parse.add_argument("path", help="the .smw or .umc to parse")
    parse_view = parse.add_mutually_exclusive_group()
    parse_view.add_argument("--summary-only", action="store_true", help="leave out the modules and devices")
    parse_view.add_argument("--semantic-ir", action="store_true", help="print a summary of the program's logic model instead")
    parse_view.add_argument("--semantic-ir-full", action="store_true", help="print the program's whole logic model instead")
    parse_view.add_argument(
        "--semantic-identities", action="store_true", help="print the stable identities of the program's logic model instead"
    )
    corpus = commands.add_parser("corpus", help="check every program a corpus manifest lists")
    corpus.add_argument("manifest", type=Path, help="the corpus manifest JSON")
    corpus.add_argument(
        "--source-root", type=Path, default=Path("."), help="the folder the manifest's paths start from; defaults to here"
    )
    run = commands.add_parser("run", help="run one capability with a JSON payload")
    run.add_argument("capability_id", help=CAPABILITY_ID)
    run.add_argument("--payload", type=Path, required=True, help="a JSON object of the capability's inputs")
    run.add_argument(
        "--authorize-live", action="store_true", help="allow a capability that changes a processor; without it, it refuses"
    )
    return parser


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("payload must be a JSON object")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    controller = SimplWinController(
        ControllerConfig(repo_root=args.repo_root, profile="product-native")
    )
    if args.command == "capabilities":
        value: Any = controller.list_capabilities(
            provider=args.provider, status=args.status
        )
        code = 0
    elif args.command == "route":
        value = controller.describe_route(args.capability_id).to_dict()
        code = 0
    elif args.command == "parse":
        semantic = args.semantic_ir or args.semantic_ir_full
        action = (
            "semantic-identities"
            if args.semantic_identities
            else "semantic-ir" if semantic else "summary"
        )
        outcome = controller.execute(
            "program.parse",
            {
                "path": args.path,
                "action": action,
                "detail": "full" if args.semantic_ir_full else "summary",
                "include_modules": not args.summary_only,
                "include_devices": not args.summary_only,
            },
        )
        value, code = outcome.to_dict(), 0 if outcome.success else 2
    elif args.command == "corpus":
        outcome = controller.execute(
            "program.corpus.validate",
            {
                "manifest": str(args.manifest),
                "source_root": str(args.source_root),
            },
        )
        value, code = outcome.to_dict(), 0 if outcome.success else 2
    else:
        outcome = controller.execute(
            args.capability_id,
            _load(args.payload),
            authorize_live=args.authorize_live,
        )
        value, code = outcome.to_dict(), 0 if outcome.success else 2
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
