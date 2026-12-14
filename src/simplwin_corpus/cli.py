"""Corpus queries hide local paths by default but can still disclose program values and cue names."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .index import CorpusIndexError
from .query import CorpusQueryError
from . import service as corpus_service


INDEX = "the index file simplwin corpus index wrote"
SOURCE_ROOT = "a folder holding the indexed programs, to read them again (repeatable)"
SMC = "the symbol's type number (SmC)"
DIGEST = "only the program with this digest, from an occurrence result (repeatable, up to 50)"
REVEAL_PATHS = "show each program's file path; hidden by default"


def _emit(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _index(args: argparse.Namespace) -> int:
    _emit(
        corpus_service.build_corpus_index(
            args.roots,
            index_id=args.index_id,
            merge_index=args.merge_index,
            output=args.output,
        )
    )
    return 0


def _query_occurrence(args: argparse.Namespace) -> int:
    _emit(
        corpus_service.query_corpus(
            args.index,
            "occurrence",
            kind=args.kind,
            identifier=args.identifier,
            reveal_paths=args.reveal_paths,
        )
    )
    return 0


def _query_compare_parameters(args: argparse.Namespace) -> int:
    _emit(
        corpus_service.query_corpus(
            args.index,
            "compare-parameters",
            source_roots=args.source_root,
            smc=args.smc,
            digests=args.digest or None,
            reveal_paths=args.reveal_paths,
        )
    )
    return 0


def _query_compare_wiring(args: argparse.Namespace) -> int:
    _emit(
        corpus_service.query_corpus(
            args.index,
            "compare-wiring",
            source_roots=args.source_root,
            smc=args.smc,
            digests=args.digest or None,
            reveal_paths=args.reveal_paths,
        )
    )
    return 0


def _query_cues(args: argparse.Namespace) -> int:
    _emit(
        corpus_service.query_corpus(
            args.index,
            "cues",
            source_roots=args.source_root,
            smc=args.smc,
            pin=args.pin,
            digests=args.digest or None,
            reveal_paths=args.reveal_paths,
        )
    )
    return 0


def _report(args: argparse.Namespace) -> int:
    _emit(
        corpus_service.report_corpus(
            args.index,
            smc=args.smc,
            pin=args.pin,
            source_roots=args.source_root or None,
            digests=args.digest or None,
            reveal_paths=args.reveal_paths,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin corpus",
        description=(
            "Index a folder of SIMPL Windows programs you may read, then search and compare "
            "how they use a symbol, module or device."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    index_cmd = sub.add_parser("index", help="index folders of programs into an index file")
    index_cmd.add_argument("roots", nargs="+", help="folders of programs you may read")
    index_cmd.add_argument("--index-id", required=True, help="a name for the index, recorded in it")
    index_cmd.add_argument("--output", required=True, help="the index file to write")
    index_cmd.add_argument(
        "--merge-index",
        default=None,
        help="an earlier index file to extend",
    )
    index_cmd.set_defaults(func=_index)

    query = sub.add_parser("query", help="run one query against an index file")
    query_sub = query.add_subparsers(dest="query_command", required=True)

    occ = query_sub.add_parser("occurrence", help="count where a symbol type, module or device occurs")
    occ.add_argument("--index", required=True, help=INDEX)
    occ.add_argument("--kind", required=True, choices=("smc", "module", "device"), help="what to count")
    occ.add_argument("--identifier", default=None, help="the symbol number, module or device to count; all when left out")
    occ.add_argument("--reveal-paths", action="store_true", help=REVEAL_PATHS)
    occ.set_defaults(func=_query_occurrence)

    params = query_sub.add_parser(
        "compare-parameters", help="compare one symbol type's parameter values across programs"
    )
    params.add_argument("--index", required=True, help=INDEX)
    params.add_argument("--source-root", action="append", required=True, help=SOURCE_ROOT)
    params.add_argument("--smc", required=True, type=int, help=SMC)
    params.add_argument("--digest", action="append", default=[], help=DIGEST)
    params.add_argument("--reveal-paths", action="store_true", help=REVEAL_PATHS)
    params.set_defaults(func=_query_compare_parameters)

    wiring = query_sub.add_parser(
        "compare-wiring", help="compare how one symbol type is wired across programs"
    )
    wiring.add_argument("--index", required=True, help=INDEX)
    wiring.add_argument("--source-root", action="append", required=True, help=SOURCE_ROOT)
    wiring.add_argument("--smc", required=True, type=int, help=SMC)
    wiring.add_argument("--digest", action="append", default=[], help=DIGEST)
    wiring.add_argument("--reveal-paths", action="store_true", help=REVEAL_PATHS)
    wiring.set_defaults(func=_query_compare_wiring)

    cues = query_sub.add_parser(
        "cues", help="rank likely names for one pin of a symbol type, from the programs' signal names"
    )
    cues.add_argument("--index", required=True, help=INDEX)
    cues.add_argument("--source-root", action="append", required=True, help=SOURCE_ROOT)
    cues.add_argument("--smc", required=True, type=int, help=SMC)
    cues.add_argument("--pin", required=True, help="e.g. I3 or O12")
    cues.add_argument("--digest", action="append", default=[], help=DIGEST)
    cues.add_argument("--reveal-paths", action="store_true", help=REVEAL_PATHS)
    cues.set_defaults(func=_query_cues)

    report = sub.add_parser(
        "report",
        help="occurrences, parameters, wiring and pin names of one symbol type in one report",
    )
    report.add_argument("--index", required=True, help=INDEX)
    report.add_argument("--smc", required=True, type=int, help=SMC)
    report.add_argument("--pin", default=None, help="e.g. I3 or O12; requires --source-root")
    report.add_argument(
        "--source-root",
        action="append",
        default=[],
        help=SOURCE_ROOT + "; without it, the report counts occurrences only",
    )
    report.add_argument("--digest", action="append", default=[], help=DIGEST)
    report.add_argument("--reveal-paths", action="store_true", help=REVEAL_PATHS)
    report.set_defaults(func=_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (CorpusIndexError, CorpusQueryError) as exc:
        print(f"simplwin corpus: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"simplwin corpus: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
