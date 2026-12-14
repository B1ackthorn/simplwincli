from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from .index import CorpusIndex, build_index
from .query import (
    CorpusQueryError,
    compare_parameters,
    compare_wiring,
    inferred_cues,
    occurrence,
)

CORPUS_REPORT_SCHEMA = "simplwin.corpus-report/v1"

QUERY_ACTIONS = frozenset(
    {"occurrence", "compare-parameters", "compare-wiring", "cues"}
)
def build_corpus_index(
    roots: Sequence[str],
    *,
    index_id: str,
    merge_index: str | None = None,
    output: str | None = None,
) -> dict[str, Any]:
    merge = CorpusIndex.load(merge_index) if merge_index else None
    index = build_index(roots, index_id=index_id, merge=merge)
    report = index.report()
    if output:
        report["output"] = str(index.save(output))
    return report


def _run_query(
    index: CorpusIndex,
    action: str,
    *,
    source_roots: Sequence[str] | None,
    kind: str | None,
    identifier: str | None,
    smc: int | None,
    pin: str | None,
    digests: Sequence[str] | None,
    reveal_paths: bool,
) -> dict[str, Any]:
    if action not in QUERY_ACTIONS:
        raise CorpusQueryError(f"action must be one of {sorted(QUERY_ACTIONS)}")
    if not isinstance(reveal_paths, bool):
        raise CorpusQueryError("reveal_paths must be a boolean")

    if action == "occurrence":
        if kind is None:
            raise CorpusQueryError("occurrence requires kind")
        return occurrence(index, kind=kind, identifier=identifier, reveal_paths=reveal_paths)

    if not source_roots:
        raise CorpusQueryError(f"{action} requires at least one source_root")
    roots = [Path(root) for root in source_roots]
    if smc is None:
        raise CorpusQueryError(f"{action} requires smc")

    if action == "compare-parameters":
        return compare_parameters(
            index, roots, smc=smc, digests=digests, reveal_paths=reveal_paths
        )
    if action == "compare-wiring":
        return compare_wiring(
            index, roots, smc=smc, digests=digests, reveal_paths=reveal_paths
        )
    if pin is None:
        raise CorpusQueryError("cues requires pin")
    return inferred_cues(
        index, roots, smc=smc, pin=pin, digests=digests, reveal_paths=reveal_paths
    )


def query_corpus(
    index_path: str,
    action: str,
    *,
    source_roots: Sequence[str] | None = None,
    kind: str | None = None,
    identifier: str | None = None,
    smc: int | None = None,
    pin: str | None = None,
    digests: Sequence[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    """Pass each contributing root to resolve the index's relative paths for comparisons."""

    index = CorpusIndex.load(index_path)
    return _run_query(
        index,
        action,
        source_roots=source_roots,
        kind=kind,
        identifier=identifier,
        smc=smc,
        pin=pin,
        digests=digests,
        reveal_paths=reveal_paths,
    )


def report_corpus(
    index_path: str,
    *,
    smc: int,
    pin: str | None = None,
    source_roots: Sequence[str] | None = None,
    digests: Sequence[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    """Occurrence counts cover the whole index even when digest selection narrows the other results."""

    if pin is not None and not source_roots:
        raise CorpusQueryError("pin requires at least one source_root")

    index = CorpusIndex.load(index_path)

    occurrence_result = _run_query(
        index,
        "occurrence",
        source_roots=None,
        kind="smc",
        identifier=str(smc),
        smc=None,
        pin=None,
        digests=None,
        reveal_paths=reveal_paths,
    )

    parameters_result: dict[str, Any] | None = None
    wiring_result: dict[str, Any] | None = None
    cues_result: dict[str, Any] | None = None
    if source_roots:
        parameters_result = _run_query(
            index,
            "compare-parameters",
            source_roots=source_roots,
            kind=None,
            identifier=None,
            smc=smc,
            pin=None,
            digests=digests,
            reveal_paths=reveal_paths,
        )
        wiring_result = _run_query(
            index,
            "compare-wiring",
            source_roots=source_roots,
            kind=None,
            identifier=None,
            smc=smc,
            pin=None,
            digests=digests,
            reveal_paths=reveal_paths,
        )
        if pin is not None:
            cues_result = _run_query(
                index,
                "cues",
                source_roots=source_roots,
                kind=None,
                identifier=None,
                smc=smc,
                pin=pin,
                digests=digests,
                reveal_paths=reveal_paths,
            )

    for component in (parameters_result, wiring_result, cues_result):
        if component is not None and (
            component["index_id"] != occurrence_result["index_id"]
            or component["index_sha256"] != occurrence_result["index_sha256"]
        ):
            raise CorpusQueryError(
                "report_corpus: component results disagree on index identity"
            )

    return {
        "schema_version": CORPUS_REPORT_SCHEMA,
        "index_id": occurrence_result["index_id"],
        "index_sha256": occurrence_result["index_sha256"],
        "smc": smc,
        "pin": pin,
        "occurrence": occurrence_result,
        "parameters": parameters_result,
        "wiring": wiring_result,
        "cues": cues_result,
        "summary": _summarize_report(
            smc, occurrence_result, parameters_result, wiring_result, cues_result
        ),
    }


def _summarize_report(
    smc: int,
    occurrence_result: dict[str, Any],
    parameters_result: dict[str, Any] | None,
    wiring_result: dict[str, Any] | None,
    cues_result: dict[str, Any] | None,
) -> str:
    """The summary omits paths and raw values even if the structured result includes them."""

    lines = [
        f"SmC {smc}: {occurrence_result['total_occurrences']} occurrence(s) across "
        f"{occurrence_result['distinct_objects']} indexed object(s)."
    ]
    if parameters_result is not None:
        lines.append(
            f"Parameters: {parameters_result['compared_objects']} of "
            f"{parameters_result['selected_objects']} selected object(s) compared "
            f"({len(parameters_result['unavailable_objects'])} unavailable)."
        )
    if wiring_result is not None:
        lines.append(
            f"Wiring: {wiring_result['total_instances']} instance(s) across "
            f"{wiring_result['distinct_shapes']} distinct shape(s)."
        )
    if cues_result is not None:
        if cues_result["top_cue"]:
            lines.append(
                f"Cue {cues_result['pin']}: top hypothesis '{cues_result['top_cue']}' "
                f"(confidence {cues_result['confidence']:.2f}, {cues_result['bound_count']} of "
                f"{cues_result['sample_count']} sample(s), {cues_result['claim_class']})."
            )
        else:
            lines.append(f"Cue {cues_result['pin']}: no bound samples -- no hypothesis.")
    if parameters_result is None and wiring_result is None:
        lines.append("Parameter/wiring detail skipped: no --source-root supplied.")
    return " ".join(lines)
