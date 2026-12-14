from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


from .contracts import EditPlanV6
from .engine import (
    AuthoringError,
    _load_edit_plan,
    _prepare_candidate,
)

IDE_EDIT_PACKAGE_SCHEMA = "simplwin.ide-edit-package/v2"

VLEP_CHAIN_LOCK_DRIFT = "VLEP-CHAIN-LOCK-DRIFT"



class IdeEditPackageError(AuthoringError):
    def __init__(
        self, message: str, *, code: str | None = None, diagnostics: tuple = ()
    ) -> None:
        self.code = code
        self.diagnostics = tuple(diagnostics)
        super().__init__(message)


@dataclass(frozen=True)
class IdeEditPackagePlan:
    report: Mapping[str, Any]
    candidate_source: bytes


def _prepare(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: Any,
    *,
    project_root: str | Path | None,
    device_symbol_search_roots: Sequence[str | Path] = (),
    managed_lock_path: str | Path | None = None,
    interface_search_roots: Sequence[str | Path] = (),
):
    loaded = _load_edit_plan(edit_plan)
    return loaded, _prepare_candidate(
        manifest_path,
        lock_path,
        asset_store,
        loaded,
        project_root=project_root,
        native_build=False,
        allow_composite=True,
        device_symbol_search_roots=device_symbol_search_roots,
        managed_lock_path=managed_lock_path,
        interface_search_roots=interface_search_roots,
    )


def _plan_schema_version(loaded: Any) -> str:
    return str(loaded.to_dict()["schema_version"])


def _composition(prepared: Any, loaded: Any) -> dict[str, Any] | None:
    if not isinstance(loaded, EditPlanV6):
        return None
    steps = [dict(item) for item in prepared.operation_evidence]
    ledgers = {step.get("ordered_raw_ledger_sha256") for step in steps}
    if len(ledgers) != 1:
        raise IdeEditPackageError(
            "composition steps do not share one ordered raw ledger",
            code=VLEP_CHAIN_LOCK_DRIFT,
        )
    return {
        "step_count": len(steps),
        "ordered_raw_ledger_sha256": steps[0]["ordered_raw_ledger_sha256"],
        "source_chain": [
            steps[0]["before_source_sha256"],
            *(step["after_source_sha256"] for step in steps),
        ],
        "lock_chain": [
            steps[0]["before_lock_sha256"],
            *(step["after_lock_sha256"] for step in steps),
        ],
        "semantic_ir_chain": [
            steps[0]["before_semantic_ir_sha256"],
            *(step["after_semantic_ir_sha256"] for step in steps),
        ],
        "intermediate_builds": "deferred",
        "intermediate_publications": 0,
        "steps": steps,
    }


def _flat_operations(prepared: Any, loaded: Any) -> list[dict[str, Any]]:
    if not isinstance(loaded, EditPlanV6):
        return [dict(item) for item in prepared.operation_evidence]
    return [
        {**dict(operation), "step_id": step["step_id"], "step_index": step["index"]}
        for step in prepared.operation_evidence
        for operation in step["operations"]
    ]


def _planned_document(prepared: Any, loaded: Any) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    composition = _composition(prepared, loaded)
    document = {
        "schema_version": IDE_EDIT_PACKAGE_SCHEMA,
        "success": True,
        "mode": "planned",
        "provider": "ide",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan": {
            "schema_version": _plan_schema_version(loaded),
            "sha256": plan.sha256,
        },
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "created_signal": (
            dict(prepared.created_signals[0]) if prepared.created_signals else None
        ),
        "deleted_signal": (
            dict(prepared.deleted_signals[0]) if prepared.deleted_signals else None
        ),
        "operations": _flat_operations(prepared, loaded),
        "semantic": dict(prepared.semantic_report),
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "operation_kind_validation": "passed",
            "untouched_raw_blocks": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "native_build_analysis": "not-performed",
        },
        "catalog_policy": {
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "build": None,
        "package": None,
        "publication": {
            "authorized": False,
            "performed": False,
            "root_name": None,
            "existing_source_modified": False,
        },
        "claims": {
            "candidate_ir_matches_native_build": None,
            "ide_provider": "ide",
            "runtime_behavior_verified": False,
            "processor_load_verified": False,
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }
    if composition is not None:
        document["composition"] = composition
        document["validation"]["composition_step_preconditions"] = "passed"
        document["validation"]["composition_combined_delta"] = "passed"
    return document


def plan_ide_edit_package(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: Any,
    *,
    project_root: str | Path | None = None,
    device_symbol_search_roots: Sequence[str | Path] = (),
    managed_lock_path: str | Path | None = None,
    interface_search_roots: Sequence[str | Path] = (),
) -> IdeEditPackagePlan:
    """Prove the candidate through the provider-independent gates without building or publishing it."""

    loaded, prepared = _prepare(
        manifest_path,
        lock_path,
        asset_store,
        edit_plan,
        project_root=project_root,
        device_symbol_search_roots=device_symbol_search_roots,
        managed_lock_path=managed_lock_path,
        interface_search_roots=interface_search_roots,
    )
    return IdeEditPackagePlan(
        report=_planned_document(prepared, loaded),
        candidate_source=prepared.candidate_source,
    )
