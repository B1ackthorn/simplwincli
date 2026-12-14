"""Rebind scenario source identity only when the entire signal contract remains identical."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from .contract import CONTRACT_SCHEMA, ScenarioError, SignalContract, contract_rows
from .document import (
    MAX_REVISION,
    MAX_SCENARIO_BYTES,
    Scenario,
    load_scenario,
    parse_scenario,
)
from .engine import plan_scenario

REBIND_SCHEMA = "simplwin.scenario-rebind/v1"

_MAX_REPORTED_ROW_DIFFERENCES = 12


def _refuse(code: str, message: str) -> ScenarioError:
    return ScenarioError(code, message)


@dataclass(frozen=True)
class ScenarioRebind:
    scenario: Scenario
    contract: SignalContract
    document: dict[str, Any]
    raw: bytes
    prior_source_sha256: str
    prior_revision: int
    prior_source_reverified: bool

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    def report(self) -> dict[str, Any]:
        return {
            "schema_version": REBIND_SCHEMA,
            "scenario_id": self.scenario.scenario_id,
            "revision": {"from": self.prior_revision, "to": self.scenario.revision},
            "name": {
                "from": f"{self.scenario.scenario_id}@{self.prior_revision}",
                "to": self.scenario.name,
            },
            "source_sha256": {
                "from": self.prior_source_sha256,
                "to": self.contract.source_sha256,
            },
            "signals_sha256": self.scenario.signals_sha256,
            "contract": {
                "schema_version": CONTRACT_SCHEMA,
                "derivation": self.contract.derivation,
                "reserved_signal_count": self.contract.reserved_signal_count,
                "signal_count": len(self.contract.entries),
                "settable_count": sum(1 for e in self.contract.entries if e.settable),
                "signals": contract_rows(self.contract.entries),
            },
            "fields_changed": ["binding.source_sha256", "revision"],
            "fields_unchanged": [
                "binding.signals_sha256",
                "binding.program",
                "binding.target",
                "binding.lock_sha256",
                "binding.project_sha256",
                "description",
                "limits",
                "scenario_id",
                "snapshot",
                "steps",
            ],
            "prior_source_reverified": self.prior_source_reverified,
            "document_sha256": self.sha256,
            "document_bytes": len(self.raw),
        }

    def write(self, output: str | Path) -> Path:
        """Write the rebound scenario, refusing to replace anything."""

        path = Path(output).expanduser().absolute()
        if path.exists() or path.is_symlink():
            raise _refuse(
                "SCN-REBIND-OUTPUT-EXISTS",
                f"{path} already exists; a rebind writes a new scenario document "
                "and never replaces one, because the document it would overwrite "
                "is the evidence of what a previous run proved",
            )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.raw)
        return path


def _contract_row_differences(
    bound: SignalContract, candidate: SignalContract
) -> list[str]:
    differences: list[str] = []
    if bound.reserved_signal_count != candidate.reserved_signal_count:
        differences.append(
            f"reserved signal floor {bound.reserved_signal_count} -> "
            f"{candidate.reserved_signal_count}"
        )
    was = {entry.name: entry for entry in bound.entries}
    now = {entry.name: entry for entry in candidate.entries}
    for name in sorted(set(was) | set(now)):
        before, after = was.get(name), now.get(name)
        if before is not None and after is not None:
            if before.as_row() != after.as_row():
                differences.append(
                    f"{name}: signum {before.signum}/{before.signal_type}/"
                    f"{before.direction} -> {after.signum}/{after.signal_type}/"
                    f"{after.direction}"
                )
        elif before is None:
            differences.append(f"{name}: added ({after.signal_type})")
        else:
            differences.append(f"{name}: removed ({before.signal_type})")
    return differences


def _serialize(document: dict[str, Any]) -> bytes:
    """Preserve original key order so a rebind diff shows only the fields that changed."""

    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _changed_paths(before: Any, after: Any, prefix: str = "") -> list[str]:
    if isinstance(before, dict) and isinstance(after, dict):
        changed: list[str] = []
        for key in sorted(set(before) | set(after)):
            where = f"{prefix}.{key}" if prefix else str(key)
            if key not in before or key not in after:
                changed.append(where)
            else:
                changed.extend(_changed_paths(before[key], after[key], where))
        return changed
    if isinstance(before, list) and isinstance(after, list):
        if len(before) != len(after):
            return [prefix or "<root>"]
        changed = []
        for index, (left, right) in enumerate(zip(before, after)):
            changed.extend(_changed_paths(left, right, f"{prefix}[{index}]"))
        return changed
    if before != after or type(before) is not type(after):
        return [prefix or "<root>"]
    return []


def plan_rebind(
    scenario_path: str | Path,
    source: str | Path,
    *,
    vendor_sig: str | Path | None = None,
    from_source: str | Path | None = None,
    from_vendor_sig: str | Path | None = None,
    revision: int | None = None,
) -> ScenarioRebind:
    # Defer the service import to keep the offline path independent of the session transport.
    from .service import _load_contract

    scenario = load_scenario(scenario_path)
    # Bind lineage and output to the same bounded read so a file replacement cannot split them.
    original = scenario.raw

    contract = _load_contract(source, vendor_sig)
    if contract.source_sha256 == scenario.source_sha256:
        raise _refuse(
            "SCN-REBIND-SOURCE-UNCHANGED",
            f"scenario {scenario.name} already binds source "
            f"{contract.source_sha256[:12]}…; there is nothing to rebind, and "
            "bumping a revision without a change would make the lineage a "
            "record of nothing",
        )
    if contract.sha256 != scenario.signals_sha256:
        # Only a prior source supplies rows for a per-signal drift report.
        detail = ""
        if from_source is not None:
            moved = _contract_row_differences(
                _load_contract(from_source, from_vendor_sig or vendor_sig), contract
            )
            if moved:
                shown = moved[:_MAX_REPORTED_ROW_DIFFERENCES]
                detail = "; " + "; ".join(shown) + (
                    f"; and {len(moved) - len(shown)} more"
                    if len(moved) > len(shown)
                    else ""
                )
        raise _refuse(
            "SCN-REBIND-CONTRACT-CHANGED",
            f"scenario {scenario.name} binds signal contract "
            f"{scenario.signals_sha256[:12]}… and the new source yields "
            f"{contract.sha256[:12]}…; a rebind may only re-point a scenario "
            "whose complete signal contract is unchanged, so this program has "
            "to be re-authored against rather than re-pointed at" + detail,
        )

    prior_source_reverified = False
    if from_source is not None:
        prior = _load_contract(from_source, from_vendor_sig or vendor_sig)
        if prior.source_sha256 != scenario.source_sha256:
            raise _refuse(
                "SCN-REBIND-FROM-DRIFT",
                f"scenario {scenario.name} binds source "
                f"{scenario.source_sha256[:12]}… and the supplied prior source is "
                f"{prior.source_sha256[:12]}…; a lineage that named the wrong "
                "predecessor would be worse than none",
            )
        if prior.sha256 != scenario.signals_sha256:
            raise _refuse(
                "SCN-REBIND-FROM-CONTRACT-DRIFT",
                f"the supplied prior source yields signal contract "
                f"{prior.sha256[:12]}… and scenario {scenario.name} binds "
                f"{scenario.signals_sha256[:12]}…; the scenario does not hold "
                "against the source it names, so it is not in a state to rebind",
            )
        prior_source_reverified = True

    next_revision = scenario.revision + 1 if revision is None else int(revision)
    if not scenario.revision < next_revision <= MAX_REVISION:
        raise _refuse(
            "SCN-REBIND-REVISION",
            f"a rebind's revision must be greater than {scenario.revision} and at "
            f"most {MAX_REVISION}; got {next_revision}. A revision that did not "
            "advance would give two different scenarios the same name",
        )

    document = json.loads(json.dumps(original))
    document["revision"] = next_revision
    document["binding"]["source_sha256"] = contract.source_sha256

    changed = _changed_paths(original, document)
    if sorted(changed) != ["binding.source_sha256", "revision"]:
        raise _refuse(
            "SCN-REBIND-DOCUMENT-DRIFT",
            f"a rebind changes exactly binding.source_sha256 and revision; this "
            f"one would change {sorted(changed)}",
        )

    raw = _serialize(document)
    if len(raw) > MAX_SCENARIO_BYTES:
        raise _refuse(
            "SCN-REBIND-DOCUMENT-DRIFT",
            f"the rebound scenario would be {len(raw)} bytes, over the "
            f"{MAX_SCENARIO_BYTES}-byte document bound",
        )
    if json.loads(raw.decode("utf-8")) != document:
        raise _refuse(
            "SCN-REBIND-DOCUMENT-DRIFT",
            "the rebound scenario did not survive its own serialization "
            "unchanged, so the document that would be written is not the one "
            "that was checked",
        )

    rebound = parse_scenario(raw, path=scenario_path)
    plan_scenario(
        rebound,
        contract,
        project_sha256=rebound.project_sha256,
        lock_sha256=rebound.lock_sha256,
    )

    return ScenarioRebind(
        scenario=rebound,
        contract=contract,
        document=document,
        raw=raw,
        prior_source_sha256=scenario.source_sha256,
        prior_revision=scenario.revision,
        prior_source_reverified=prior_source_reverified,
    )
