from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path, PurePosixPath
import json
import tempfile
from typing import Any, Mapping

from simplwin_assets import AssetStore, canonical_json
from simplwin_assets.models import require_digest
from simplwin_catalog.stock_symbols import StockSymbolCatalogResolver
from simplwin_project import ProjectLock

from .contracts import (
    EDIT_RESULT_SCHEMA_V6,
    AuthoringContractError,
    EditPlanV2,
    EditPlanV4,
    EditPlanV5,
    EditPlanV6,
    StockSymbolSelector,
)
from .engine import (
    AuthoringError,
    _load_locked_source,
    advance_primitive_step,
    apply_edit,
    bundle_edit,
    plan_edit,
)
from .intent import (
    INTENT_RESULT_SCHEMA,
    InsertStockSymbolIntentOp,
    ProgramEditIntent,
    RebindStockPinIntentOp,
    RemoveStockSymbolIntentOp,
)
from .semantic import semantic_entity_sha256


class _PlannerState:
    """Numeric references resolve only against the pinned original state."""

    def __init__(
        self,
        initial_symbol_handles: frozenset[int],
        initial_signal_handles: frozenset[int],
        step_index_by_id: Mapping[str, int],
    ) -> None:
        self.initial_symbol_handles = initial_symbol_handles
        self.initial_signal_handles = initial_signal_handles
        self.step_index_by_id = step_index_by_id
        # The primitive engine may reuse a deleted handle. Later creations must be referenced by producer.
        self.created_symbol_by_step: dict[str, int] = {}
        self.created_signal_by_step: dict[tuple[str, str], int] = {}
        self.symbol_provenance: dict[int, str] = {}
        self.signal_provenance: dict[int, tuple[str, str]] = {}
        self.dead_original_symbols: set[int] = set()
        self.dead_original_signals: set[int] = set()
        self.dead_created_symbols: set[str] = set()
        self.dead_created_signals: set[tuple[str, str]] = set()
        self.current_index = 0

    def record_created_symbol(self, step_id: str, handle: int) -> None:
        self.created_symbol_by_step[step_id] = handle
        self.symbol_provenance[handle] = step_id

    def record_created_signal(self, step_id: str, signal_id: str, handle: int) -> None:
        self.created_signal_by_step[(step_id, signal_id)] = handle
        self.signal_provenance[handle] = (step_id, signal_id)

    def record_deleted_symbol(self, handle: int) -> None:
        provenance = self.symbol_provenance.get(handle)
        if provenance is None:
            self.dead_original_symbols.add(handle)
        else:
            self.dead_created_symbols.add(provenance)

    def record_deleted_signal(self, handle: int) -> None:
        provenance = self.signal_provenance.get(handle)
        if provenance is None:
            self.dead_original_signals.add(handle)
        else:
            self.dead_created_signals.add(provenance)


INTENT_ACTIONS = ("plan", "apply", "bundle")
_MODE_BY_ACTION = {"plan": "planned", "apply": "applied", "bundle": "bundled"}
_LOCK_STATUS_BY_MODE = {
    "planned": "requires-resolve-after-adoption",
    "applied": "requires-resolve-after-adoption",
    "bundled": "locked",
}


def _resolve_action(action: str, output: str | Path | None) -> tuple[str, str | None]:
    """Validate the action's publication authority before resolving any input files."""

    if action not in INTENT_ACTIONS:
        raise AuthoringError(
            "program-edit intent action must be plan, apply, or bundle"
        )
    if action == "plan":
        if output is not None:
            raise AuthoringError("program-edit intent plan accepts no output")
        return _MODE_BY_ACTION[action], None
    if output is None:
        raise AuthoringError(
            f"program-edit intent {action} requires an explicit output"
        )
    return _MODE_BY_ACTION[action], Path(output).expanduser().absolute().name


def _reconcile_publication(
    report: Mapping[str, Any],
    *,
    expected_mode: str,
    expected_output_name: str | None,
    label: str,
) -> None:
    publication = report.get("publication") or {}
    if publication.get("lock_status") != _LOCK_STATUS_BY_MODE[expected_mode]:
        raise AuthoringError(f"{label} publication lock status is inconsistent")
    if expected_mode == "planned":
        if publication.get("performed") is not False:
            raise AuthoringError(f"{label} unexpectedly performed a publication")
        if publication.get("output_filename") is not None:
            raise AuthoringError(f"{label} names an output it never published")
        if "bundle" in report:
            raise AuthoringError(f"{label} unexpectedly carries bundle evidence")
        return
    if publication.get("performed") is not True:
        raise AuthoringError(
            f"{label} did not perform the authorized {expected_mode} publication"
        )
    if publication.get("output_filename") != expected_output_name:
        raise AuthoringError(
            f"{label} published a different output than this action authorized"
        )
    if publication.get("existing_source_modified") is not False:
        raise AuthoringError(f"{label} reports a modified existing source")
    if expected_mode == "applied":
        if "bundle" in report:
            raise AuthoringError(f"{label} unexpectedly carries bundle evidence")
        return
    bundle = report.get("bundle")
    if not isinstance(bundle, Mapping):
        raise AuthoringError(f"{label} carries no bundle evidence")
    if bundle.get("root_name") != expected_output_name:
        raise AuthoringError(
            f"{label} bundle root disagrees with the authorized output"
        )
    try:
        require_digest(bundle.get("evidence_sha256"), f"{label} evidence_sha256")
    except ValueError as exc:
        raise AuthoringError(str(exc)) from exc


@dataclass(frozen=True)
class IntentOutcome:
    """Only the executor may publish the candidate bytes."""

    report: Mapping[str, Any]


def _load_intent(
    intent: ProgramEditIntent | str | Path | Mapping[str, Any],
) -> ProgramEditIntent:
    if isinstance(intent, ProgramEditIntent):
        return intent
    try:
        if isinstance(intent, Mapping):
            return ProgramEditIntent.from_dict(intent)
        return ProgramEditIntent.load(intent)
    except (OSError, AuthoringContractError) as exc:
        raise AuthoringError(str(exc)) from exc


def _resolve_original_symbol_handle(
    handle: int, state: _PlannerState, program: Any, label: str
) -> int:
    if handle not in state.initial_symbol_handles:
        raise AuthoringError(
            f"{label}: original handle {handle} is not a pinned base symbol"
        )
    if handle in state.dead_original_symbols:
        raise AuthoringError(
            f"{label}: original handle {handle} has already been removed"
        )
    if handle not in program.symbols:
        raise AuthoringError(
            f"{label}: original handle {handle} is not currently present"
        )
    return handle


def _resolve_created_symbol_ref(step_id: str, state: _PlannerState, label: str) -> int:
    index = state.step_index_by_id.get(step_id)
    if index is None or index >= state.current_index:
        raise AuthoringError(
            f"{label}: created reference must name a strictly earlier step, not {step_id!r}"
        )
    if step_id in state.dead_created_symbols:
        raise AuthoringError(
            f"{label}: created symbol from step {step_id!r} has been removed"
        )
    handle = state.created_symbol_by_step.get(step_id)
    if handle is None:
        raise AuthoringError(f"{label}: step {step_id!r} did not create a symbol")
    return handle


def _resolve_symbol_ref(
    ref: Any, state: _PlannerState, program: Any, label: str
) -> int:
    if ref.kind == "original":
        return _resolve_original_symbol_handle(ref.handle, state, program, label)
    return _resolve_created_symbol_ref(ref.step_id, state, label)


def _resolve_original_signal_handle(
    handle: int, state: _PlannerState, program: Any, label: str
) -> int:
    if handle not in state.initial_signal_handles:
        raise AuthoringError(
            f"{label}: original handle {handle} is not a pinned base signal"
        )
    if handle in state.dead_original_signals:
        raise AuthoringError(
            f"{label}: original handle {handle} has already been removed"
        )
    if handle not in program.signals:
        raise AuthoringError(
            f"{label}: original handle {handle} is not currently present"
        )
    return handle


def _resolve_created_signal_ref(
    step_id: str, signal_id: str, state: _PlannerState, label: str
) -> int:
    index = state.step_index_by_id.get(step_id)
    if index is None or index >= state.current_index:
        own = (
            f"; a signal this step declares is bound as "
            f'{{"ref": "local", "signal_id": {json.dumps(signal_id)}}}'
            if index == state.current_index else ""
        )
        raise AuthoringError(
            f"{label}: created reference must name a strictly earlier step, not {step_id!r}{own}"
        )
    if (step_id, signal_id) in state.dead_created_signals:
        raise AuthoringError(
            f"{label}: created signal {signal_id!r} from step {step_id!r} has been removed"
        )
    handle = state.created_signal_by_step.get((step_id, signal_id))
    if handle is None:
        raise AuthoringError(
            f"{label}: step {step_id!r} did not create signal {signal_id!r}"
        )
    return handle


def _resolve_signal_ref(
    ref: Any, state: _PlannerState, program: Any, label: str
) -> int:
    if ref.kind == "original":
        return _resolve_original_signal_handle(ref.handle, state, program, label)
    return _resolve_created_signal_ref(ref.step_id, ref.signal_id, state, label)


def _resolve_stock_symbol(
    store: AssetStore, lock: ProjectLock, query: str, label: str
) -> tuple[StockSymbolSelector, Any]:
    try:
        resolution = StockSymbolCatalogResolver(store, lock).resolve(query)
    except RuntimeError as exc:
        raise AuthoringError(f"{label}: {exc}") from exc
    descriptor = resolution.descriptor
    entry = resolution.entry
    selector = StockSymbolSelector(
        query=query,
        version=descriptor.version,
        expected_asset_id=descriptor.asset_id,
        expected_sha256=descriptor.sha256,
        expected_entry_digest=entry.entry_digest,
        expected_shape_digest=entry.shape_digest,
        code=entry.code,
        encoder_profile=entry.encoder_profile,
    )
    return selector, entry


def _symbol_ir(ir: Any, handle: int) -> Any | None:
    return next((item for item in ir.symbols if item.handle == handle), None)


def _signal_ir(ir: Any, handle: int) -> Any | None:
    return next((item for item in ir.signals if item.handle == handle), None)


def _load_edit_plan_v2(document: Mapping[str, Any]) -> EditPlanV2:
    try:
        return EditPlanV2.from_dict(document)
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc


def _load_edit_plan_v4(document: Mapping[str, Any]) -> EditPlanV4:
    try:
        return EditPlanV4.from_dict(document)
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc


def _load_edit_plan_v5(document: Mapping[str, Any]) -> EditPlanV5:
    try:
        return EditPlanV5.from_dict(document)
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc


def _build_insert_child(
    op: InsertStockSymbolIntentOp,
    *,
    project_id: str,
    entrypoint: str,
    current_lock_sha256: str,
    current_source_sha256: str,
    current_semantic_sha256: str,
    store: AssetStore,
    lock: ProjectLock,
    program: Any,
    state: _PlannerState,
) -> EditPlanV2:
    label = f"operation {op.operation_id}"
    selector, _entry = _resolve_stock_symbol(store, lock, op.query, label)
    parent_handle = _resolve_symbol_ref(op.parent, state, program, f"{label} parent")

    signals: list[dict[str, Any]] = []
    local_ids: set[str] = set()
    # Sort cues so JSON key order cannot change signal declarations or handle allocation.
    handle_to_signal_id: dict[int, str] = {}
    used_ids: set[str] = set()
    for decl in op.signals:
        local_ids.add(decl.signal_id)
        used_ids.add(decl.signal_id)
        if decl.mode == "create":
            signals.append(
                {
                    "signal_id": decl.signal_id,
                    "mode": "create",
                    "name": decl.name,
                    "signal_type": decl.signal_type,
                    "handle": None,
                }
            )
        else:
            handle = _resolve_original_signal_handle(
                decl.handle, state, program, f"{label} signal {decl.signal_id!r}"
            )
            signal = program.signals[handle]
            signals.append(
                {
                    "signal_id": decl.signal_id,
                    "mode": "existing",
                    "name": signal.name,
                    "signal_type": signal.sig_type,
                    "handle": handle,
                }
            )
            handle_to_signal_id.setdefault(handle, decl.signal_id)

    def resolve_cue(ref: Any, cue_label: str) -> str:
        if ref.kind == "local":
            if ref.signal_id not in local_ids:
                raise AuthoringError(
                    f"{cue_label}: local signal_id {ref.signal_id!r} is not declared "
                    "on this operation"
                )
            return ref.signal_id
        if ref.kind == "original":
            handle = _resolve_original_signal_handle(
                ref.handle, state, program, cue_label
            )
        else:
            handle = _resolve_created_signal_ref(
                ref.step_id, ref.signal_id, state, cue_label
            )
        existing_id = handle_to_signal_id.get(handle)
        if existing_id is not None:
            return existing_id
        signal = program.signals[handle]
        candidate = f"ref-{handle}"
        suffix = 1
        while candidate in used_ids:
            suffix += 1
            candidate = f"ref-{handle}-{suffix}"
        used_ids.add(candidate)
        handle_to_signal_id[handle] = candidate
        signals.append(
            {
                "signal_id": candidate,
                "mode": "existing",
                "name": signal.name,
                "signal_type": signal.sig_type,
                "handle": handle,
            }
        )
        return candidate

    input_bindings = {
        cue: resolve_cue(ref, f"{label} input cue {cue!r}")
        for cue, ref in sorted(op.input_cues.items())
    }
    output_bindings = {
        cue: resolve_cue(ref, f"{label} output cue {cue!r}")
        for cue, ref in sorted(op.output_cues.items())
    }

    document = {
        "schema_version": "simplwin.program-edit/v2",
        "project_id": project_id,
        "expected_lock_sha256": current_lock_sha256,
        "entrypoint": entrypoint,
        "expected_source_sha256": current_source_sha256,
        "signals": signals,
        "operations": [
            {
                "op": "insert-stock-symbol",
                "operation_id": op.operation_id,
                "stock_symbol": selector.to_dict(),
                "parent_handle": parent_handle,
                "comment": op.comment,
                "input_bindings": input_bindings,
                "output_bindings": output_bindings,
            }
        ],
        "expected_semantic_ir_sha256": current_semantic_sha256,
    }
    return _load_edit_plan_v2(document)


def _build_rebind_child(
    op: RebindStockPinIntentOp,
    *,
    project_id: str,
    entrypoint: str,
    current_lock_sha256: str,
    current_source_sha256: str,
    current_semantic_sha256: str,
    store: AssetStore,
    lock: ProjectLock,
    program: Any,
    ir: Any,
    state: _PlannerState,
) -> EditPlanV5:
    label = f"operation {op.operation_id}"
    selector, entry = _resolve_stock_symbol(store, lock, op.query, label)
    target_handle = _resolve_symbol_ref(op.target, state, program, f"{label} target")
    target = program.symbols.get(target_handle)
    if target is None:
        raise AuthoringError(f"{label}: target symbol is absent")
    target_ir = _symbol_ir(ir, target_handle)
    if target_ir is None:
        raise AuthoringError(f"{label}: target symbol lacks semantic IR")
    expected_symbol_semantic_sha256 = semantic_entity_sha256(
        "symbol", target_ir.to_dict()
    )

    pin_catalog = entry.input_pins if op.direction == "input" else entry.output_pins
    selected = [pin for pin in pin_catalog if pin.index == op.pin]
    if len(selected) != 1:
        raise AuthoringError(
            f"{label}: pin {op.pin} is not declared for {op.direction} on {op.query!r}"
        )
    cue = selected[0].cue

    target_handles = target.inputs if op.direction == "input" else target.outputs
    current_signal_handle = target_handles.get(op.pin)
    if current_signal_handle is None:
        raise AuthoringError(
            f"{label}: target has no current binding at {op.direction} pin {op.pin}"
        )
    current_signal_typed = program.signals.get(current_signal_handle)
    current_signal_entity = _signal_ir(ir, current_signal_handle)
    if current_signal_typed is None or current_signal_entity is None:
        raise AuthoringError(f"{label}: current signal is absent")
    current_signal = {
        "handle": current_signal_handle,
        "name": current_signal_typed.name,
        "signal_type": current_signal_typed.sig_type,
        "expected_semantic_sha256": semantic_entity_sha256(
            "signal", current_signal_entity.to_dict()
        ),
    }

    replacement = op.replacement
    if replacement.kind == "new":
        replacement_signal = {
            "mode": "create",
            "handle": None,
            "name": replacement.name,
            "signal_type": replacement.signal_type,
            "expected_semantic_sha256": None,
        }
    else:
        if replacement.kind == "original":
            handle = _resolve_original_signal_handle(
                replacement.handle, state, program, f"{label} replacement"
            )
        else:
            handle = _resolve_created_signal_ref(
                replacement.step_id,
                replacement.signal_id,
                state,
                f"{label} replacement",
            )
        typed = program.signals.get(handle)
        entity = _signal_ir(ir, handle)
        if typed is None or entity is None:
            raise AuthoringError(f"{label}: replacement signal is absent")
        replacement_signal = {
            "mode": "existing",
            "handle": handle,
            "name": typed.name,
            "signal_type": typed.sig_type,
            "expected_semantic_sha256": semantic_entity_sha256(
                "signal", entity.to_dict()
            ),
        }

    document = {
        "schema_version": "simplwin.program-edit/v5",
        "project_id": project_id,
        "expected_lock_sha256": current_lock_sha256,
        "entrypoint": entrypoint,
        "expected_source_sha256": current_source_sha256,
        "operations": [
            {
                "op": "rebind-stock-pin",
                "operation_id": op.operation_id,
                "stock_symbol": selector.to_dict(),
                "symbol_handle": target_handle,
                "parent_handle": target.parent,
                "expected_symbol_semantic_sha256": expected_symbol_semantic_sha256,
                "direction": op.direction,
                "pin": op.pin,
                "cue": cue,
                "current_signal": current_signal,
                "replacement_signal": replacement_signal,
                "delete_old_signal": op.delete_old_signal,
            }
        ],
        "expected_semantic_ir_sha256": current_semantic_sha256,
    }
    return _load_edit_plan_v5(document)


def _build_remove_child(
    op: RemoveStockSymbolIntentOp,
    *,
    project_id: str,
    entrypoint: str,
    current_lock_sha256: str,
    current_source_sha256: str,
    current_semantic_sha256: str,
    store: AssetStore,
    lock: ProjectLock,
    program: Any,
    ir: Any,
    state: _PlannerState,
) -> tuple[EditPlanV4, int]:
    label = f"operation {op.operation_id}"
    selector, _entry = _resolve_stock_symbol(store, lock, op.query, label)
    target_handle = _resolve_symbol_ref(op.target, state, program, f"{label} target")
    target = program.symbols.get(target_handle)
    if target is None:
        raise AuthoringError(f"{label}: target symbol is absent")
    target_ir = _symbol_ir(ir, target_handle)
    if target_ir is None:
        raise AuthoringError(f"{label}: target symbol lacks semantic IR")
    expected_symbol_semantic_sha256 = semantic_entity_sha256(
        "symbol", target_ir.to_dict()
    )

    delete_signals = []
    for index, ref in enumerate(op.delete_signals):
        handle = _resolve_signal_ref(
            ref, state, program, f"{label} delete_signals[{index}]"
        )
        typed = program.signals.get(handle)
        entity = _signal_ir(ir, handle)
        if typed is None or entity is None:
            raise AuthoringError(f"{label}: delete-signal is absent")
        delete_signals.append(
            {
                "handle": handle,
                "name": typed.name,
                "signal_type": typed.sig_type,
                "expected_semantic_sha256": semantic_entity_sha256(
                    "signal", entity.to_dict()
                ),
            }
        )

    document = {
        "schema_version": "simplwin.program-edit/v4",
        "project_id": project_id,
        "expected_lock_sha256": current_lock_sha256,
        "entrypoint": entrypoint,
        "expected_source_sha256": current_source_sha256,
        "operations": [
            {
                "op": "remove-stock-symbol",
                "operation_id": op.operation_id,
                "stock_symbol": selector.to_dict(),
                "symbol_handle": target_handle,
                "parent_handle": target.parent,
                "expected_symbol_semantic_sha256": expected_symbol_semantic_sha256,
                "delete_signals": delete_signals,
            }
        ],
        "expected_semantic_ir_sha256": current_semantic_sha256,
    }
    return _load_edit_plan_v4(document), target_handle


def _validate_harvested_entities(
    created_entities: list[dict[str, Any]],
    deleted_entities: list[dict[str, Any]],
    program: Any,
    ir: Any,
    *,
    label: str,
) -> None:
    for entity in created_entities:
        handle = entity["handle"]
        if entity["kind"] == "symbol":
            if handle not in program.symbols or _symbol_ir(ir, handle) is None:
                raise AuthoringError(
                    f"{label}: created symbol handle {handle} is absent from the "
                    "reloaded after-program or after-IR"
                )
        else:
            signal = program.signals.get(handle)
            signal_ir = _signal_ir(ir, handle)
            if (
                signal is None
                or signal.name != entity["name"]
                or signal.sig_type != entity["signal_type"]
                or signal_ir is None
                or signal_ir.name != entity["name"]
                or signal_ir.signal_type != entity["signal_type"]
            ):
                raise AuthoringError(
                    f"{label}: created signal handle {handle} disagrees with the "
                    "reloaded after-program or after-IR"
                )
    for entity in deleted_entities:
        handle = entity["handle"]
        if entity["kind"] == "symbol":
            if handle in program.symbols or _symbol_ir(ir, handle) is not None:
                raise AuthoringError(
                    f"{label}: deleted symbol handle {handle} is still present in "
                    "the reloaded after-program or after-IR"
                )
        elif handle in program.signals or _signal_ir(ir, handle) is not None:
            raise AuthoringError(
                f"{label}: deleted signal handle {handle} is still present in the "
                "reloaded after-program or after-IR"
            )


def _reconcile_final_outcome(
    report: Mapping[str, Any],
    *,
    source_bytes: bytes,
    v6_plan_sha256: str,
    expected_initial_source_sha256: str,
    expected_final_source_sha256: str,
    expected_final_semantic_ir_sha256: str,
    expected_step_count: int,
    expected_mode: str = "planned",
    expected_output_name: str | None = None,
) -> None:
    if report.get("schema_version") != EDIT_RESULT_SCHEMA_V6:
        raise AuthoringError(
            "final v6 executor result has an unexpected schema_version"
        )
    if report.get("success") is not True:
        raise AuthoringError("final v6 executor result is not a success")
    if report.get("mode") != expected_mode:
        raise AuthoringError(
            f"final v6 executor result mode must be {expected_mode}"
        )
    if report.get("edit_plan_sha256") != v6_plan_sha256:
        raise AuthoringError(
            "final v6 executor result edit_plan_sha256 disagrees with the assembled plan"
        )
    source = report.get("source") or {}
    if source.get("before_sha256") != expected_initial_source_sha256:
        raise AuthoringError(
            "final v6 executor result before-source identity disagrees with the assembled plan"
        )
    if source.get("after_sha256") != expected_final_source_sha256:
        raise AuthoringError(
            "final v6 executor result source identity disagrees with the planner's "
            "own simulated chain"
        )
    if sha256(source_bytes).hexdigest() != expected_final_source_sha256:
        raise AuthoringError(
            "final v6 executor candidate bytes disagree with the planner's simulated chain"
        )
    if (
        source.get("size") != len(source_bytes)
        or source.get("source_replaced") is not False
    ):
        raise AuthoringError("final v6 executor result source metadata is inconsistent")
    steps = report.get("steps")
    if not isinstance(steps, list) or len(steps) != expected_step_count:
        raise AuthoringError(
            "final v6 executor result step count disagrees with the assembled plan"
        )
    semantic_after = (report.get("semantic") or {}).get("after") or {}
    if semantic_after.get("model_sha256") != expected_final_semantic_ir_sha256:
        raise AuthoringError(
            "final v6 executor result semantic identity disagrees with the planner's "
            "own simulated chain"
        )
    if semantic_after.get("source_sha256") != expected_final_source_sha256:
        raise AuthoringError(
            "final v6 executor semantic after-source identity disagrees with the candidate bytes"
        )
    build_semantic = (report.get("build_analysis") or {}).get("semantic_ir") or {}
    if build_semantic.get("model_sha256") != expected_final_semantic_ir_sha256:
        raise AuthoringError(
            "final v6 executor native-build semantic identity disagrees with the simulated chain"
        )
    _reconcile_publication(
        report,
        expected_mode=expected_mode,
        expected_output_name=expected_output_name,
        label="final v6 executor result",
    )
    validation = report.get("validation") or {}
    if validation.get("exactly_one_final_native_build") != "passed":
        raise AuthoringError(
            "final v6 executor result does not verify exactly one final native build"
        )


def plan_intent_to_v6(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    intent: ProgramEditIntent | str | Path | Mapping[str, Any],
    *,
    project_root: str | Path | None = None,
    action: str = "plan",
    output: str | Path | None = None,
) -> IntentOutcome:
    expected_mode, expected_output_name = _resolve_action(action, output)
    loaded_intent = _load_intent(intent)
    loaded = _load_locked_source(
        manifest_path,
        lock_path,
        asset_store,
        project_id=loaded_intent.project_id,
        entrypoint=loaded_intent.entrypoint,
        expected_lock_sha256=loaded_intent.expected_lock_sha256,
        expected_source_sha256=loaded_intent.expected_source_sha256,
        expected_semantic_ir_sha256=loaded_intent.expected_semantic_ir_sha256,
        project_root=project_root,
    )
    context = loaded.context
    store = loaded.store

    initial_symbol_handles = frozenset(loaded.program.symbols)
    initial_signal_handles = frozenset(loaded.program.signals)
    step_index_by_id = {
        op.step_id: index for index, op in enumerate(loaded_intent.operations)
    }
    state = _PlannerState(
        initial_symbol_handles, initial_signal_handles, step_index_by_id
    )

    steps: list[dict[str, Any]] = []
    step_report: list[dict[str, Any]] = []
    lifecycle_created: list[dict[str, Any]] = []
    lifecycle_deleted: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="simplwin-author-intent-") as raw:
        root = Path(raw)
        manifest_sim_path = root / "simplwin.project.json"
        lock_sim_path = root / "simplwin.lock.json"
        source_sim_path = root.joinpath(*PurePosixPath(loaded_intent.entrypoint).parts)
        source_sim_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_sim_path.write_bytes(canonical_json(context.manifest.to_dict()))
        source_sim_path.write_bytes(loaded.source_bytes)
        lock_sim_path.write_bytes(canonical_json(context.lock.to_dict()))

        current_lock_sha256 = loaded_intent.expected_lock_sha256
        current_source_sha256 = loaded_intent.expected_source_sha256
        current_semantic_sha256 = loaded_intent.expected_semantic_ir_sha256
        current_lock_obj = context.lock
        current_program = loaded.program
        current_ir = loaded.before_ir
        aggregate_signal_count = 0

        for index, op in enumerate(loaded_intent.operations):
            state.current_index = index
            before_lock_sha256 = current_lock_sha256
            before_source_sha256 = current_source_sha256
            before_semantic_sha256 = current_semantic_sha256
            created_entities: list[dict[str, Any]] = []
            deleted_entities: list[dict[str, Any]] = []

            if isinstance(op, InsertStockSymbolIntentOp):
                child = _build_insert_child(
                    op,
                    project_id=loaded_intent.project_id,
                    entrypoint=loaded_intent.entrypoint,
                    current_lock_sha256=current_lock_sha256,
                    current_source_sha256=current_source_sha256,
                    current_semantic_sha256=current_semantic_sha256,
                    store=store,
                    lock=current_lock_obj,
                    program=current_program,
                    state=state,
                )
            elif isinstance(op, RebindStockPinIntentOp):
                child = _build_rebind_child(
                    op,
                    project_id=loaded_intent.project_id,
                    entrypoint=loaded_intent.entrypoint,
                    current_lock_sha256=current_lock_sha256,
                    current_source_sha256=current_source_sha256,
                    current_semantic_sha256=current_semantic_sha256,
                    store=store,
                    lock=current_lock_obj,
                    program=current_program,
                    ir=current_ir,
                    state=state,
                )
            else:
                child, removed_symbol_handle = _build_remove_child(
                    op,
                    project_id=loaded_intent.project_id,
                    entrypoint=loaded_intent.entrypoint,
                    current_lock_sha256=current_lock_sha256,
                    current_source_sha256=current_source_sha256,
                    current_semantic_sha256=current_semantic_sha256,
                    store=store,
                    lock=current_lock_obj,
                    program=current_program,
                    ir=current_ir,
                    state=state,
                )

            aggregate_signal_count += len(getattr(child, "signals", ()))
            if aggregate_signal_count > 4096:
                raise AuthoringError(
                    f"operation {op.operation_id}: aggregate edit-plan/v6 signal specs "
                    "across all steps must not exceed 4096"
                )

            advance = advance_primitive_step(
                root,
                manifest_sim_path,
                lock_sim_path,
                source_sim_path,
                store,
                context,
                child,
                label=f"operation {op.operation_id}",
            )
            prepared = advance.prepared

            if isinstance(op, InsertStockSymbolIntentOp):
                created_symbol_handle = prepared.operation_evidence[0]["symbol_handle"]
                state.record_created_symbol(op.step_id, created_symbol_handle)
                created_entities.append(
                    {"kind": "symbol", "handle": created_symbol_handle}
                )
                for signal in prepared.created_signals:
                    state.record_created_signal(
                        op.step_id, signal["signal_id"], signal["handle"]
                    )
                    created_entities.append({"kind": "signal", **dict(signal)})
            elif isinstance(op, RebindStockPinIntentOp):
                if op.replacement.kind == "new":
                    handle = prepared.created_signals[0]["handle"]
                    state.record_created_signal(
                        op.step_id, op.replacement.signal_id, handle
                    )
                for signal in prepared.created_signals:
                    created_entities.append(
                        {
                            "kind": "signal",
                            "signal_id": op.replacement.signal_id,
                            **dict(signal),
                        }
                    )
                for signal in prepared.deleted_signals:
                    state.record_deleted_signal(signal["handle"])
                    deleted_entities.append({"kind": "signal", **dict(signal)})
            else:
                state.record_deleted_symbol(removed_symbol_handle)
                deleted_entities.append(
                    {"kind": "symbol", "handle": removed_symbol_handle}
                )
                for signal in prepared.deleted_signals:
                    state.record_deleted_signal(signal["handle"])
                    deleted_entities.append({"kind": "signal", **dict(signal)})

            steps.append(
                {
                    "step_id": op.step_id,
                    "depends_on": (
                        []
                        if index == 0
                        else [loaded_intent.operations[index - 1].step_id]
                    ),
                    "edit_plan": child.to_dict(),
                    "expected_after_source_sha256": advance.after_source_sha256,
                    "expected_after_semantic_ir_sha256": advance.after_semantic_ir_sha256,
                }
            )
            step_report.append(
                {
                    "step_id": op.step_id,
                    "operation_id": op.operation_id,
                    "op": op.op,
                    "child_schema_version": child.to_dict()["schema_version"],
                    "child_edit_plan_sha256": child.sha256,
                    "before_lock_sha256": before_lock_sha256,
                    "after_lock_sha256": advance.next_lock.sha256,
                    "before_source_sha256": before_source_sha256,
                    "after_source_sha256": advance.after_source_sha256,
                    "before_semantic_ir_sha256": before_semantic_sha256,
                    "after_semantic_ir_sha256": advance.after_semantic_ir_sha256,
                    "operations": [dict(item) for item in prepared.operation_evidence],
                    "created_entities": created_entities,
                    "deleted_entities": deleted_entities,
                }
            )
            for entity in created_entities:
                lifecycle_created.append({"step_id": op.step_id, **entity})
            for entity in deleted_entities:
                lifecycle_deleted.append({"step_id": op.step_id, **entity})

            current_lock_sha256 = advance.next_lock.sha256
            current_source_sha256 = advance.after_source_sha256
            current_semantic_sha256 = advance.after_semantic_ir_sha256
            current_lock_obj = advance.next_lock
            reloaded = _load_locked_source(
                manifest_sim_path,
                lock_sim_path,
                store.root,
                project_id=loaded_intent.project_id,
                entrypoint=loaded_intent.entrypoint,
                expected_lock_sha256=current_lock_sha256,
                expected_source_sha256=current_source_sha256,
                expected_semantic_ir_sha256=current_semantic_sha256,
                project_root=root,
            )
            _validate_harvested_entities(
                created_entities,
                deleted_entities,
                reloaded.program,
                reloaded.before_ir,
                label=f"operation {op.operation_id}",
            )
            current_program = reloaded.program
            current_ir = reloaded.before_ir

    v6_document = {
        "schema_version": "simplwin.program-edit/v6",
        "project_id": loaded_intent.project_id,
        "expected_lock_sha256": loaded_intent.expected_lock_sha256,
        "entrypoint": loaded_intent.entrypoint,
        "expected_source_sha256": loaded_intent.expected_source_sha256,
        "expected_semantic_ir_sha256": loaded_intent.expected_semantic_ir_sha256,
        "steps": steps,
    }
    try:
        v6_plan = EditPlanV6.from_dict(v6_document)
    except AuthoringContractError as exc:
        raise AuthoringError(
            f"assembled edit-plan/v6 document is invalid: {exc}"
        ) from exc

    if action == "plan":
        final_outcome = plan_edit(
            manifest_path,
            lock_path,
            asset_store,
            v6_plan,
            project_root=project_root,
        )
    elif action == "apply":
        final_outcome = apply_edit(
            manifest_path,
            lock_path,
            asset_store,
            v6_plan,
            output,
            project_root=project_root,
        )
    else:
        final_outcome = bundle_edit(
            manifest_path,
            lock_path,
            asset_store,
            v6_plan,
            output,
            project_root=project_root,
        )
    _reconcile_final_outcome(
        final_outcome.report,
        source_bytes=final_outcome.source_bytes,
        v6_plan_sha256=v6_plan.sha256,
        expected_initial_source_sha256=loaded_intent.expected_source_sha256,
        expected_final_source_sha256=current_source_sha256,
        expected_final_semantic_ir_sha256=current_semantic_sha256,
        expected_step_count=len(steps),
        expected_mode=expected_mode,
        expected_output_name=expected_output_name,
    )
    v6_result_sha256 = sha256(canonical_json(final_outcome.report)).hexdigest()

    result = {
        "schema_version": INTENT_RESULT_SCHEMA,
        "success": True,
        "intent_sha256": loaded_intent.sha256,
        "before": {
            "project_id": loaded_intent.project_id,
            "entrypoint": loaded_intent.entrypoint,
            "lock_sha256": loaded_intent.expected_lock_sha256,
            "source_sha256": loaded_intent.expected_source_sha256,
            "semantic_ir_sha256": loaded_intent.expected_semantic_ir_sha256,
        },
        "steps": step_report,
        "lifecycle": {
            "created": lifecycle_created,
            "deleted": lifecycle_deleted,
        },
        "v6_plan": v6_document,
        "v6_plan_sha256": v6_plan.sha256,
        "v6_result": final_outcome.report,
        "v6_result_sha256": v6_result_sha256,
        "final": {
            "source_sha256": final_outcome.report["source"]["after_sha256"],
            "semantic_ir_sha256": final_outcome.report["semantic"]["after"][
                "model_sha256"
            ],
            "native_build": "passed",
        },
        "nonclaims": {
            "published_source": action == "apply",
            "published_bundle": action == "bundle",
            "processor_runtime_proven": False,
            "inferred_conflict_resolution": False,
            "inferred_orphan_cleanup": False,
            "new_catalog_or_compiler_support": False,
            "authorized_by_intent_alone": False,
        },
    }
    return IntentOutcome(result)
