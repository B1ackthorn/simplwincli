from __future__ import annotations

from hashlib import sha256
import re
from typing import Any, Mapping, Sequence

from simplwin_assets import canonical_json
from smw_parser.semantic_ir import (
    BOUNDARY_POLICY,
    RECORD_DIGEST_ALGORITHM,
    SemanticProgramIR,
)


SEMANTIC_SCHEMA = "simplwin.program-edit-semantic/v1"
SEMANTIC_DELTA_SCHEMA = "simplwin.program-edit-semantic-delta/v1"

_PARENT_HIERARCHY_FIELDS = frozenset(
    {"declared_children", "actual_children", "opaque_fields"}
)
_SIGNAL_REFERENCE_FIELDS = frozenset({"drivers", "consumers"})
_CHILD_INDEX_KEY = re.compile(r"^C[1-9][0-9]*$")


class SemanticDeltaError(ValueError):
    """The observed IR delta does not match the resolved edit operations."""


def semantic_entity_sha256(kind: str, entity: Mapping[str, Any]) -> str:
    """Bind each entity digest to its kind so identical JSON cannot pin a different entity family."""

    if kind not in {"signal", "symbol", "device"}:
        raise SemanticDeltaError(
            "semantic entity kind must be signal, symbol or device"
        )
    prefix = b"simplwin.semantic-entity/v1\0" + kind.encode("ascii") + b"\0"
    return sha256(prefix + canonical_json(dict(entity))).hexdigest()


def semantic_facts(ir: SemanticProgramIR) -> dict[str, Any]:
    summary = ir.summary()
    return {
        "source_sha256": ir.source_sha256,
        "model_sha256": ir.model_sha256,
        "source_format": ir.source_format,
        "boundary_policy": BOUNDARY_POLICY,
        "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
        "counts": dict(ir.counts),
        "boundary_counts": dict(summary["boundary_counts"]),
        "record_coverage_counts": dict(summary["record_coverage_counts"]),
        "graph_integrity": {
            "dangling_bindings": summary["dangling_bindings"],
            "opaque_records": summary["opaque_records"],
            "opaque_fields": summary["opaque_fields"],
            "duplicate_fields": summary["duplicate_fields"],
        },
    }


def _entities(ir: SemanticProgramIR, family: str) -> dict[Any, dict[str, Any]]:
    return {item.handle: item.to_dict() for item in getattr(ir, family)}


def _family_delta(
    before: Mapping[Any, dict[str, Any]], after: Mapping[Any, dict[str, Any]]
) -> dict[str, Any]:
    before_ids = set(before)
    after_ids = set(after)
    added = [after[handle] for handle in sorted(after_ids - before_ids)]
    removed = [before[handle] for handle in sorted(before_ids - after_ids)]
    changed: list[dict[str, Any]] = []
    for handle in sorted(before_ids & after_ids):
        prior, current = before[handle], after[handle]
        if prior == current:
            continue
        fields = sorted(set(prior) | set(current))
        diff = [field for field in fields if prior.get(field) != current.get(field)]
        changed.append(
            {
                "handle": handle,
                "changed_fields": diff,
                "before": {field: prior.get(field) for field in diff},
                "after": {field: current.get(field) for field in diff},
            }
        )
    return {"added": added, "removed": removed, "changed": changed}


def _count_delta(
    before: Mapping[str, int], after: Mapping[str, int]
) -> dict[str, Any]:
    keys = sorted(set(before) | set(after))
    return {
        "before": {key: before.get(key, 0) for key in keys},
        "after": {key: after.get(key, 0) for key in keys},
        "delta": {
            key: after.get(key, 0) - before.get(key, 0)
            for key in keys
            if after.get(key, 0) != before.get(key, 0)
        },
    }


def compute_semantic_delta(
    before_ir: SemanticProgramIR, after_ir: SemanticProgramIR
) -> dict[str, Any]:
    before_summary = before_ir.summary()
    after_summary = after_ir.summary()
    return {
        "schema_version": SEMANTIC_DELTA_SCHEMA,
        "boundary_policy": BOUNDARY_POLICY,
        "before": {
            "source_sha256": before_ir.source_sha256,
            "model_sha256": before_ir.model_sha256,
        },
        "after": {
            "source_sha256": after_ir.source_sha256,
            "model_sha256": after_ir.model_sha256,
        },
        "signals": _family_delta(
            _entities(before_ir, "signals"), _entities(after_ir, "signals")
        ),
        "symbols": _family_delta(
            _entities(before_ir, "symbols"), _entities(after_ir, "symbols")
        ),
        "devices": _family_delta(
            _entities(before_ir, "devices"), _entities(after_ir, "devices")
        ),
        "controls": _family_delta(
            _entities(before_ir, "controls"), _entities(after_ir, "controls")
        ),
        "header_changed": before_ir.header != after_ir.header,
        "signature_changed": before_ir.signature != after_ir.signature,
        "counts": _count_delta(before_ir.counts, after_ir.counts),
        "boundary_counts": _count_delta(
            before_summary["boundary_counts"], after_summary["boundary_counts"]
        ),
        "record_coverage_counts": _count_delta(
            before_summary["record_coverage_counts"],
            after_summary["record_coverage_counts"],
        ),
    }


def _reference_set(entries: Sequence[Mapping[str, int]]) -> set[tuple[int, int]]:
    return {(entry["symbol_handle"], entry["pin"]) for entry in entries}


def validate_delta_against_operations(
    delta: Mapping[str, Any], expected: Mapping[str, Any]
) -> None:
    for family in ("signals", "symbols", "devices", "controls"):
        if delta[family]["removed"]:
            raise SemanticDeltaError(
                f"semantic delta removed {family}: unexpected deletion"
            )
    for family in ("devices", "controls"):
        if delta[family]["added"] or delta[family]["changed"]:
            raise SemanticDeltaError(
                f"semantic delta mutated {family}; edit v1 does not touch {family}"
            )
    if delta["header_changed"]:
        raise SemanticDeltaError("semantic delta mutated the program header")
    if delta["signature_changed"]:
        raise SemanticDeltaError("semantic delta mutated the program signature")

    _validate_added_symbols(delta, expected["added_symbols"])
    _validate_added_signals(delta, expected["added_signals"])
    _validate_hierarchy(delta, expected["child_additions"])
    _validate_signal_references(delta, expected["signal_ref_additions"])
    _validate_counts(delta, expected)


def validate_removal_delta(
    delta: Mapping[str, Any], expected: Mapping[str, Any]
) -> None:
    """Removal has its own footprint because its surviving edges differ from insertion edges."""

    for family in ("signals", "symbols", "devices", "controls"):
        if delta[family]["added"]:
            raise SemanticDeltaError(
                f"semantic removal delta added {family}: unexpected insertion"
            )
    for family in ("devices", "controls"):
        if delta[family]["removed"] or delta[family]["changed"]:
            raise SemanticDeltaError(
                f"semantic removal delta mutated {family}"
            )
    if delta["header_changed"]:
        raise SemanticDeltaError("semantic removal delta mutated the program header")
    if delta["signature_changed"]:
        raise SemanticDeltaError("semantic removal delta mutated the program signature")

    removed_symbol = expected["removed_symbol"]
    if delta["symbols"]["removed"] != [removed_symbol]:
        raise SemanticDeltaError("removed symbol identity disagrees with the operation")

    removed_signals = expected["removed_signals"]
    observed_removed_signals = {
        item["handle"]: item for item in delta["signals"]["removed"]
    }
    if observed_removed_signals != removed_signals:
        raise SemanticDeltaError("removed signal identities disagree with the operation")

    _validate_removed_parent(delta, expected)
    _validate_removed_signal_references(delta, expected)
    _validate_removal_counts(delta, expected)


def validate_rebind_delta(
    delta: Mapping[str, Any], expected: Mapping[str, Any]
) -> None:
    """A rebind preserves its symbol handle and can change only the specified binding and signal footprint."""

    for family in ("devices", "controls"):
        if any(delta[family][kind] for kind in ("added", "removed", "changed")):
            raise SemanticDeltaError(f"semantic rebind delta mutated {family}")
    if delta["header_changed"]:
        raise SemanticDeltaError("semantic rebind delta mutated the program header")
    if delta["signature_changed"]:
        raise SemanticDeltaError("semantic rebind delta mutated the program signature")

    if delta["symbols"]["added"] or delta["symbols"]["removed"]:
        raise SemanticDeltaError("semantic rebind delta added or removed symbols")
    before_symbol = expected["before_symbol"]
    after_symbol = expected["after_symbol"]
    wanted_symbol = _exact_changed_entity(before_symbol, after_symbol)
    if wanted_symbol is None or delta["symbols"]["changed"] != [wanted_symbol]:
        raise SemanticDeltaError("rebound symbol fields disagree with the operation")

    added_signal = expected.get("added_signal")
    wanted_added = [] if added_signal is None else [added_signal]
    if delta["signals"]["added"] != wanted_added:
        raise SemanticDeltaError("created replacement signal disagrees with the operation")

    removed_signal = expected.get("removed_signal")
    wanted_removed = [] if removed_signal is None else [removed_signal]
    if delta["signals"]["removed"] != wanted_removed:
        raise SemanticDeltaError("deleted old signal disagrees with the operation")

    wanted_changed = []
    for handle in sorted(expected["changed_signals"]):
        change = expected["changed_signals"][handle]
        wanted = _exact_changed_entity(change["before"], change["after"])
        if wanted is None:
            raise SemanticDeltaError(
                f"expected retained signal {handle} has no semantic change"
            )
        wanted_changed.append(wanted)
    if delta["signals"]["changed"] != wanted_changed:
        raise SemanticDeltaError("retained signal reference changes disagree")

    signal_delta = (1 if added_signal is not None else 0) - (
        1 if removed_signal is not None else 0
    )
    _validate_rebind_counts(delta, signal_delta)


def validate_composite_chain(
    step_deltas: Sequence[Mapping[str, Any]],
    combined_delta: Mapping[str, Any],
) -> None:
    if not 2 <= len(step_deltas) <= 32:
        raise SemanticDeltaError("composite semantic chain must contain 2 through 32 steps")
    for index, delta in enumerate(step_deltas):
        if delta.get("schema_version") != SEMANTIC_DELTA_SCHEMA:
            raise SemanticDeltaError(f"composite step {index + 1} has an invalid delta schema")
        if delta["before"] == delta["after"]:
            raise SemanticDeltaError(f"composite step {index + 1} is a semantic no-op")
        if index and delta["before"] != step_deltas[index - 1]["after"]:
            raise SemanticDeltaError(
                f"composite step {index + 1} semantic identity is not contiguous"
            )
    if combined_delta["before"] != step_deltas[0]["before"]:
        raise SemanticDeltaError("composite before identity disagrees with the first step")
    if combined_delta["after"] != step_deltas[-1]["after"]:
        raise SemanticDeltaError("composite after identity disagrees with the last step")
    if combined_delta["before"] == combined_delta["after"]:
        raise SemanticDeltaError("composite final semantic state must differ from its input")

    for ledger in ("counts", "boundary_counts", "record_coverage_counts"):
        summed: dict[str, int] = {}
        for delta in step_deltas:
            for key, value in delta[ledger]["delta"].items():
                summed[key] = summed.get(key, 0) + value
        summed = {key: value for key, value in sorted(summed.items()) if value}
        if combined_delta[ledger]["delta"] != summed:
            raise SemanticDeltaError(
                f"composite {ledger} is not the sum of its ordered steps"
            )


def _exact_changed_entity(
    before: Mapping[str, Any], after: Mapping[str, Any]
) -> dict[str, Any] | None:
    fields = sorted(
        field
        for field in set(before) | set(after)
        if before.get(field) != after.get(field)
    )
    if not fields:
        return None
    return {
        "handle": before["handle"],
        "changed_fields": fields,
        "before": {field: before.get(field) for field in fields},
        "after": {field: after.get(field) for field in fields},
    }


def _validate_rebind_counts(delta: Mapping[str, Any], signal_delta: int) -> None:
    counts = delta["counts"]["delta"]
    wanted_counts = {}
    if signal_delta:
        wanted_counts = {"raw_records": signal_delta, "signals": signal_delta}
    if counts != wanted_counts:
        raise SemanticDeltaError("rebind entity/raw-record counts disagree")

    if delta["boundary_counts"]["delta"]:
        raise SemanticDeltaError("rebind changed a semantic boundary count")

    wanted_coverage = {"typed-entity": signal_delta} if signal_delta else {}
    if delta["record_coverage_counts"]["delta"] != wanted_coverage:
        raise SemanticDeltaError("rebind record-coverage counts disagree")


def _validate_removed_parent(
    delta: Mapping[str, Any], expected: Mapping[str, Any]
) -> None:
    target_handle = expected["removed_symbol"]["handle"]
    parent_handle = expected["parent_handle"]
    changed = {item["handle"]: item for item in delta["symbols"]["changed"]}
    if set(changed) != {parent_handle}:
        raise SemanticDeltaError(
            "hierarchy removals disagree with the resolved parent handle"
        )
    got = changed[parent_handle]
    changed_fields = set(got["changed_fields"])
    if changed_fields != _PARENT_HIERARCHY_FIELDS:
        raise SemanticDeltaError(
            f"parent {parent_handle} removal changed non-exact hierarchy fields"
        )
    for field in ("actual_children", "declared_children"):
        before = list(got["before"][field])
        after = list(got["after"][field])
        if before.count(target_handle) != 1:
            raise SemanticDeltaError(
                f"parent {parent_handle} did not contain target exactly once"
            )
        if after != [handle for handle in before if handle != target_handle]:
            raise SemanticDeltaError(
                f"parent {parent_handle} {field} removal disagrees"
            )
    before_opaque = set(got["before"]["opaque_fields"])
    after_opaque = set(got["after"]["opaque_fields"])
    if after_opaque - before_opaque:
        raise SemanticDeltaError(f"parent {parent_handle} gained opaque fields")
    lost = before_opaque - after_opaque
    child_keys = {key for key in before_opaque if _CHILD_INDEX_KEY.match(key)}
    if lost != {f"C{len(child_keys)}"}:
        raise SemanticDeltaError(
            f"parent {parent_handle} opaque child-field removal disagrees"
        )


def _validate_removed_signal_references(
    delta: Mapping[str, Any], expected: Mapping[str, Any]
) -> None:
    wanted = expected["retained_signal_ref_removals"]
    observed = {item["handle"]: item for item in delta["signals"]["changed"]}
    if set(observed) != set(wanted):
        raise SemanticDeltaError(
            "retained-signal reference removals disagree with the target bindings"
        )
    for handle, refs in wanted.items():
        got = observed[handle]
        changed_fields = set(got["changed_fields"])
        expected_fields = {kind for kind, entries in refs.items() if entries}
        if changed_fields != expected_fields:
            raise SemanticDeltaError(
                f"retained signal {handle} changed non-exact reference fields"
            )
        for kind in ("drivers", "consumers"):
            removed = {tuple(reference) for reference in refs.get(kind, ())}
            before = _reference_set(got["before"].get(kind, ()))
            after = _reference_set(got["after"].get(kind, ()))
            if after - before or before - after != removed:
                raise SemanticDeltaError(
                    f"retained signal {handle} {kind} removals disagree"
                )


def _validate_removal_counts(
    delta: Mapping[str, Any], expected: Mapping[str, Any]
) -> None:
    removed_signal_count = len(expected["removed_signals"])
    counts = delta["counts"]["delta"]
    if counts.get("symbols", 0) != -1:
        raise SemanticDeltaError("symbol removal count disagrees")
    if counts.get("signals", 0) != -removed_signal_count:
        raise SemanticDeltaError("signal removal count disagrees")
    if counts.get("raw_records", 0) != -(1 + removed_signal_count):
        raise SemanticDeltaError("raw-record removal count disagrees")
    if counts.get("devices", 0) or counts.get("controls", 0):
        raise SemanticDeltaError("device/control counts changed unexpectedly")

    boundaries = delta["boundary_counts"]["delta"]
    if boundaries.get("opaque-executable", 0) != -1:
        raise SemanticDeltaError("opaque-executable removal count disagrees")
    if any(key != "opaque-executable" and value for key, value in boundaries.items()):
        raise SemanticDeltaError("unexpected boundary-class removal")

    coverage = delta["record_coverage_counts"]["delta"]
    if coverage.get("typed-entity", 0) != -(1 + removed_signal_count):
        raise SemanticDeltaError("typed-entity removal count disagrees")
    if any(key != "typed-entity" and value for key, value in coverage.items()):
        raise SemanticDeltaError("unexpected record-coverage removal")


def _validate_added_symbols(
    delta: Mapping[str, Any], expected: Mapping[int, Mapping[str, Any]]
) -> None:
    observed = {item["handle"]: item for item in delta["symbols"]["added"]}
    if set(observed) != set(expected):
        raise SemanticDeltaError(
            "inserted symbol handles disagree with resolved operations"
        )
    for handle, want in expected.items():
        got = observed[handle]
        if got == want:
            continue
        differing = sorted(
            field
            for field in set(got) | set(want)
            if got.get(field) != want.get(field)
        )
        if set(differing) & {"carriage", "boundary"}:
            raise SemanticDeltaError(
                f"inserted symbol {handle} carriage/boundary disagrees"
            )
        if "inputs" in differing:
            raise SemanticDeltaError(f"inserted symbol {handle} input bindings disagree")
        if "outputs" in differing:
            raise SemanticDeltaError(f"inserted symbol {handle} output bindings disagree")
        if "parameters" in differing:
            raise SemanticDeltaError(f"inserted symbol {handle} parameters disagree")
        raise SemanticDeltaError(
            f"inserted symbol {handle} semantic fields disagree: {differing}"
        )


def _validate_added_signals(
    delta: Mapping[str, Any], expected: Mapping[int, Mapping[str, Any]]
) -> None:
    observed = {item["handle"]: item for item in delta["signals"]["added"]}
    if set(observed) != set(expected):
        raise SemanticDeltaError(
            "created signal handles disagree with resolved operations"
        )
    for handle, want in expected.items():
        got = observed[handle]
        if got != want:
            differing = sorted(
                field
                for field in set(got) | set(want)
                if got.get(field) != want.get(field)
            )
            raise SemanticDeltaError(
                f"created signal {handle} semantic fields disagree: {differing}"
            )


def _validate_hierarchy(
    delta: Mapping[str, Any], expected: Mapping[int, Sequence[int]]
) -> None:
    observed = {item["handle"]: item for item in delta["symbols"]["changed"]}
    if set(observed) != set(expected):
        raise SemanticDeltaError(
            "hierarchy changes disagree with the resolved parent handles"
        )
    for handle, children in expected.items():
        got = observed[handle]
        changed_fields = set(got["changed_fields"])
        if not changed_fields <= _PARENT_HIERARCHY_FIELDS:
            raise SemanticDeltaError(
                f"parent {handle} changed non-hierarchy fields: unrelated mutation"
            )
        if changed_fields != _PARENT_HIERARCHY_FIELDS:
            raise SemanticDeltaError(
                f"parent {handle} hierarchy change is incomplete or malformed"
            )
        added = list(children)
        before_actual = set(got["before"]["actual_children"])
        after_actual = set(got["after"]["actual_children"])
        if before_actual - after_actual or after_actual - before_actual != set(added):
            raise SemanticDeltaError(f"parent {handle} actual_children delta disagrees")
        before_declared = list(got["before"]["declared_children"])
        after_declared = list(got["after"]["declared_children"])
        if (
            after_declared[: len(before_declared)] != before_declared
            or after_declared[len(before_declared):] != added
        ):
            raise SemanticDeltaError(
                f"parent {handle} declared_children delta disagrees"
            )
        before_opaque = set(got["before"]["opaque_fields"])
        after_opaque = set(got["after"]["opaque_fields"])
        if before_opaque - after_opaque:
            raise SemanticDeltaError(f"parent {handle} lost opaque fields")
        new_opaque = after_opaque - before_opaque
        new_child_keys = {key for key in new_opaque if _CHILD_INDEX_KEY.match(key)}
        if len(new_child_keys) != len(added) or not (new_opaque - new_child_keys) <= {"mC"}:
            raise SemanticDeltaError(
                f"parent {handle} opaque field additions are not child-index keys"
            )


def _validate_signal_references(
    delta: Mapping[str, Any], expected: Mapping[int, Mapping[str, Any]]
) -> None:
    observed = {item["handle"]: item for item in delta["signals"]["changed"]}
    if set(observed) != set(expected):
        raise SemanticDeltaError(
            "existing-signal reference changes disagree with resolved bindings"
        )
    for handle, refs in expected.items():
        got = observed[handle]
        changed_fields = set(got["changed_fields"])
        if not changed_fields <= _SIGNAL_REFERENCE_FIELDS:
            raise SemanticDeltaError(
                f"existing signal {handle} changed non-reference fields"
            )
        for kind in ("drivers", "consumers"):
            wanted = {tuple(reference) for reference in refs.get(kind, ())}
            present = kind in changed_fields
            if not wanted:
                if present:
                    raise SemanticDeltaError(
                        f"existing signal {handle} {kind} changed unexpectedly"
                    )
                continue
            if not present:
                raise SemanticDeltaError(
                    f"existing signal {handle} expected {kind} additions missing"
                )
            before = _reference_set(got["before"][kind])
            after = _reference_set(got["after"][kind])
            if before - after:
                raise SemanticDeltaError(
                    f"existing signal {handle} lost {kind} references"
                )
            if after - before != wanted:
                raise SemanticDeltaError(
                    f"existing signal {handle} {kind} additions disagree"
                )


def _validate_counts(delta: Mapping[str, Any], expected: Mapping[str, Any]) -> None:
    added_symbols = len(expected["added_symbols"])
    added_signals = len(expected["added_signals"])
    counts = delta["counts"]["delta"]
    if counts.get("symbols", 0) != added_symbols:
        raise SemanticDeltaError("symbol count delta disagrees with operations")
    if counts.get("signals", 0) != added_signals:
        raise SemanticDeltaError("signal count delta disagrees with operations")
    if counts.get("raw_records", 0) != added_symbols + added_signals:
        raise SemanticDeltaError("raw-record count delta disagrees with operations")
    if counts.get("devices", 0) or counts.get("controls", 0):
        raise SemanticDeltaError("device/control counts changed unexpectedly")

    boundaries = delta["boundary_counts"]["delta"]
    expected_boundaries: dict[str, int] = {}
    for symbol in expected["added_symbols"].values():
        expected_boundaries[symbol["boundary"]] = expected_boundaries.get(symbol["boundary"], 0) + 1
    if boundaries.get("opaque-executable", 0) != expected_boundaries.get("opaque-executable", 0):
        raise SemanticDeltaError("opaque-executable boundary delta disagrees")
    if any(boundaries.get(key, 0) != expected_boundaries.get(key, 0) for key in {*boundaries, *expected_boundaries}):
        raise SemanticDeltaError("unexpected boundary-class change")

    coverage = delta["record_coverage_counts"]["delta"]
    if coverage.get("typed-entity", 0) != added_symbols + added_signals:
        raise SemanticDeltaError("typed-entity coverage delta disagrees")
    if any(key != "typed-entity" and value for key, value in coverage.items()):
        raise SemanticDeltaError("unexpected record-coverage change")
