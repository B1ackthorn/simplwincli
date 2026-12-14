from __future__ import annotations

from collections import Counter
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
from typing import Any, Sequence

from smw_parser.bounded_io import BoundedReadError, read_bounded
from smw_parser.parse_smw import Program, RawDocument, Symbol

from .index import CORPUS_INDEX_SCHEMA, CorpusIndex, CorpusObjectSummary, MAX_SOURCE_BYTES

MAX_QUERY_OBJECTS = 200
MAX_SELECTED_DIGESTS = 50
MAX_DISTRIBUTION_ITEMS = 8
MAX_CONFLICT_ITEMS = 8

_PIN_RE = re.compile(r"^([IO])(\d+)$")
_TRAILING_NUMBER = re.compile(r"[_\-]?\d+$")

_OCCURRENCE_KINDS = {"smc", "module", "device"}


class CorpusQueryError(ValueError):
    """A corpus query request or its inputs are invalid."""


def cue_token(name: str) -> str:
    """Group instance-numbered siblings for cue inference by folding case and dropping a trailing number."""

    stripped = name.strip()
    if not stripped:
        return ""
    reduced = _TRAILING_NUMBER.sub("", stripped)
    return (reduced or stripped).casefold()


def _resolve_source(
    roots: Sequence[Path], digest: str, paths: Sequence[str]
) -> Path | None:
    """Indexed paths are relative to whichever root supplied the matching bytes."""

    for root in roots:
        for relative in paths:
            candidate = root
            for part in PurePosixPath(relative).parts:
                candidate = candidate / part
                if candidate.is_symlink():
                    candidate = None
                    break
            if candidate is None or not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if resolved != root and root not in resolved.parents:
                continue
            try:
                data = read_bounded(resolved, maximum=MAX_SOURCE_BYTES)
            except (BoundedReadError, OSError):
                continue
            if sha256(data).hexdigest() != digest:
                continue
            return resolved
    return None


def _select_summaries(
    index: CorpusIndex, digests: Sequence[str] | None
) -> list[CorpusObjectSummary]:
    by_digest = index.by_digest()
    if digests is not None:
        if not digests:
            raise CorpusQueryError("digests must be non-empty when supplied")
        if len(digests) > MAX_SELECTED_DIGESTS:
            raise CorpusQueryError(
                f"at most {MAX_SELECTED_DIGESTS} digests may be selected per query"
            )
        missing = [digest for digest in digests if digest not in by_digest]
        if missing:
            raise CorpusQueryError(f"digests not present in index: {sorted(missing)}")
        return [by_digest[digest] for digest in digests]
    objects = sorted(index.objects, key=lambda item: item.digest)
    if len(objects) > MAX_QUERY_OBJECTS:
        raise CorpusQueryError(
            f"index has {len(objects)} objects, over the {MAX_QUERY_OBJECTS}-object "
            "query bound; pass an explicit digests= selection"
        )
    return objects


def _load_programs(
    source_roots: Sequence[Path], summaries: Sequence[CorpusObjectSummary]
) -> tuple[dict[str, Program], list[str]]:
    roots: list[Path] = []
    for root in source_roots:
        if root.is_symlink() or not root.is_dir():
            raise CorpusQueryError("source_root must be a regular non-symlink directory")
        roots.append(root.resolve())

    programs: dict[str, Program] = {}
    unavailable: list[str] = []
    for summary in summaries:
        if not summary.parse_ok:
            unavailable.append(summary.digest)
            continue
        source = _resolve_source(roots, summary.digest, summary.paths)
        if source is None:
            unavailable.append(summary.digest)
            continue
        try:
            raw = RawDocument.parse(source)
            programs[summary.digest] = Program.from_raw(raw, str(source))
        except (OSError, UnicodeError, ValueError):
            unavailable.append(summary.digest)
    return programs, unavailable


def _index_identity(index: CorpusIndex) -> dict[str, Any]:
    """Use the index report's field names so a result can be checked against the index itself."""

    return {
        "schema_version": CORPUS_INDEX_SCHEMA,
        "index_id": index.index_id,
        "index_sha256": index.sha256,
    }


def _reveal(summary: CorpusObjectSummary, reveal_paths: bool) -> dict[str, Any]:
    if not reveal_paths:
        return {}
    return {"paths": list(summary.paths), "paths_truncated": summary.paths_truncated}


def occurrence(
    index: CorpusIndex,
    *,
    kind: str,
    identifier: str | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    if kind not in _OCCURRENCE_KINDS:
        raise CorpusQueryError(f"kind must be one of {sorted(_OCCURRENCE_KINDS)}")

    matches: list[dict[str, Any]] = []
    total = 0
    for summary in sorted(index.objects, key=lambda item: item.digest):
        table = {
            "smc": summary.smc_counts,
            "module": summary.module_occurrences,
            "device": summary.device_occurrences,
        }[kind]
        if identifier is None:
            count = sum(table.values())
        else:
            count = table.get(identifier, 0)
        if count <= 0:
            continue
        total += count
        matches.append(
            {"digest": summary.digest, "count": count, **_reveal(summary, reveal_paths)}
        )

    return {
        **_index_identity(index),
        "kind": kind,
        "identifier": identifier,
        "matches": matches,
        "distinct_objects": len(matches),
        "total_occurrences": total,
    }


def _instances_of(program: Program, smc: int) -> list[Symbol]:
    return [symbol for symbol in program.symbols.values() if symbol.smc == smc]


def compare_parameters(
    index: CorpusIndex,
    source_roots: Sequence[Path],
    *,
    smc: int,
    digests: Sequence[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    summaries = _select_summaries(index, digests)
    summary_by_digest = {item.digest: item for item in summaries}
    programs, unavailable = _load_programs(source_roots, summaries)

    per_object: dict[str, Any] = {}
    aggregate: dict[str, Counter[str]] = {}
    for digest, program in programs.items():
        instances = _instances_of(program, smc)
        object_view: dict[str, list[str]] = {}
        for instance in instances:
            for index_key, value in instance.params.items():
                key = str(index_key)
                object_view.setdefault(key, []).append(value)
                aggregate.setdefault(key, Counter())[value] += 1
        if object_view:
            per_object[digest] = {
                "instance_count": len(instances),
                "parameters": dict(sorted(object_view.items(), key=lambda kv: int(kv[0]))),
                **_reveal(summary_by_digest[digest], reveal_paths),
            }

    distribution = {
        key: [
            {"value": value, "count": count}
            for value, count in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        for key, counter in sorted(aggregate.items(), key=lambda kv: int(kv[0]))
    }

    return {
        **_index_identity(index),
        "smc": smc,
        "selected_objects": len(summaries),
        "compared_objects": len(programs),
        "unavailable_objects": sorted(unavailable),
        "parameter_distribution": distribution,
        "per_object": per_object,
    }


def _wired_pin_labels(instance: Symbol) -> tuple[str, ...]:
    labels = [f"I{pin}" for pin in instance.inputs] + [f"O{pin}" for pin in instance.outputs]
    return tuple(sorted(labels, key=lambda label: (label[0], int(label[1:]))))


def compare_wiring(
    index: CorpusIndex,
    source_roots: Sequence[Path],
    *,
    smc: int,
    digests: Sequence[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    """Cluster instances of one SmC family by which pins are bound (their "shape")."""

    summaries = _select_summaries(index, digests)
    programs, unavailable = _load_programs(source_roots, summaries)

    shape_counts: Counter[tuple[str, ...]] = Counter()
    shape_objects: dict[tuple[str, ...], set[str]] = {}
    total_instances = 0
    for digest, program in programs.items():
        for instance in _instances_of(program, smc):
            shape = _wired_pin_labels(instance)
            shape_counts[shape] += 1
            shape_objects.setdefault(shape, set()).add(digest)
            total_instances += 1

    def _shape_entry(shape: tuple[str, ...], count: int) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "bound_pins": list(shape),
            "instance_count": count,
            "distinct_objects": len(shape_objects[shape]),
        }
        if reveal_paths:
            entry["objects"] = sorted(shape_objects[shape])
        return entry

    shapes = [
        _shape_entry(shape, count)
        for shape, count in sorted(shape_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return {
        **_index_identity(index),
        "smc": smc,
        "selected_objects": len(summaries),
        "compared_objects": len(programs),
        "unavailable_objects": sorted(unavailable),
        "total_instances": total_instances,
        "distinct_shapes": len(shapes),
        "shapes": shapes,
    }


def inferred_cues(
    index: CorpusIndex,
    source_roots: Sequence[Path],
    *,
    smc: int,
    pin: str,
    digests: Sequence[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    match = _PIN_RE.fullmatch(pin.strip().upper()) if isinstance(pin, str) else None
    if match is None:
        raise CorpusQueryError("pin must look like 'I3' or 'O12'")
    direction, index_text = match.group(1), match.group(2)
    pin_number = int(index_text)

    summaries = _select_summaries(index, digests)
    programs, unavailable = _load_programs(source_roots, summaries)

    cue_counter: Counter[str] = Counter()
    raw_name_by_cue: dict[str, str] = {}
    sample_count = 0
    bound_count = 0
    contributing_objects: set[str] = set()
    for digest, program in programs.items():
        for instance in _instances_of(program, smc):
            sample_count += 1
            pins = instance.inputs if direction == "I" else instance.outputs
            signal_handle = pins.get(pin_number)
            if signal_handle is None:
                continue
            signal = program.signals.get(signal_handle)
            name = signal.name if signal is not None else ""
            if not name:
                continue
            token = cue_token(name)
            if not token:
                continue
            bound_count += 1
            cue_counter[token] += 1
            raw_name_by_cue.setdefault(token, name)
            contributing_objects.add(digest)

    ranked = sorted(cue_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    distribution = [
        {"cue": cue, "count": count, "example": raw_name_by_cue[cue]}
        for cue, count in ranked[:MAX_DISTRIBUTION_ITEMS]
    ]
    top_cue, top_count = (ranked[0] if ranked else (None, 0))
    conflicts = [
        {"cue": cue, "count": count, "example": raw_name_by_cue[cue]}
        for cue, count in ranked[1 : MAX_CONFLICT_ITEMS + 1]
        if count > 1
    ]
    confidence = (top_count / bound_count) if bound_count else 0.0

    result: dict[str, Any] = {
        **_index_identity(index),
        "claim_class": "inferred_hypothesis",
        "note": (
            "a ranked naming hypothesis derived from observed signal names; "
            "never catalog truth, and never binding on an authoring or edit decision"
        ),
        "smc": smc,
        "pin": f"{direction}{pin_number}",
        "sample_count": sample_count,
        "bound_count": bound_count,
        "source_scope": len(contributing_objects),
        "top_cue": top_cue,
        "confidence": confidence,
        "distribution": distribution,
        "conflicts": conflicts,
        "compared_objects": len(programs),
        "unavailable_objects": sorted(unavailable),
    }
    if reveal_paths:
        by_digest = index.by_digest()
        result["source_paths"] = {
            digest: list(by_digest[digest].paths)
            for digest in sorted(contributing_objects)
            if digest in by_digest
        }
    return result
