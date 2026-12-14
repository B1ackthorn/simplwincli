from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path, PurePosixPath
import tempfile
from types import SimpleNamespace
from typing import Any, Mapping

from simplwin_assets import canonical_json
from simplwin_catalog import CatalogResolver
from simplwin_catalog.catalog import is_library_simplplus
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.semantic_ir import SemanticIRError, SemanticProgramIR

from .contracts import (
    EDIT_PLAN_SCHEMA,
    EDIT_PLAN_SCHEMA_V2,
    EDIT_PLAN_SCHEMA_V3,
    EDIT_PLAN_SCHEMA_V4,
    EDIT_PLAN_SCHEMA_V5,
    EDIT_RESULT_SCHEMA,
    EDIT_RESULT_SCHEMA_V2,
    EDIT_RESULT_SCHEMA_V3,
    EDIT_RESULT_SCHEMA_V4,
    EDIT_RESULT_SCHEMA_V5,
    EDIT_RESULT_SCHEMA_V6,
    AuthoringContractError,
    EditPlan,
    EditPlanV3,
    EditPlanV6,
    ModuleSelector,
    _load_edit_plan_document,
)
from .engine import (
    AuthoringError,
    _load_locked_source,
    advance_primitive_step,
    apply_edit,
    bundle_edit,
    constant_node_name,
    plan_edit,
)
from .intent import (
    INTENT_SCHEMA,
    InsertStockSymbolIntentOp,
    ProgramEditIntent,
    RebindStockPinIntentOp,
    RemoveStockSymbolIntentOp,
)
from .intent_v2 import (
    INTENT_RESULT_SCHEMA_V2,
    INTENT_SCHEMA_V2,
    EditDeviceParameterIntentOp,
    InsertModuleIntentOp,
    InsertStockSymbolPolicyIntentOp,
    ProgramEditIntentV2,
    RebindPinIntentOp,
)
from .planner import (
    _PlannerState,
    _build_insert_child,
    _build_rebind_child,
    _build_remove_child,
    _reconcile_publication,
    _resolve_action,
    _resolve_created_signal_ref,
    _resolve_original_signal_handle,
    _resolve_stock_symbol,
    _resolve_symbol_ref,
    _validate_harvested_entities,
)

_PLAN_TO_RESULT_SCHEMA = {
    EDIT_PLAN_SCHEMA: EDIT_RESULT_SCHEMA,
    EDIT_PLAN_SCHEMA_V2: EDIT_RESULT_SCHEMA_V2,
    EDIT_PLAN_SCHEMA_V3: EDIT_RESULT_SCHEMA_V3,
    EDIT_PLAN_SCHEMA_V4: EDIT_RESULT_SCHEMA_V4,
    EDIT_PLAN_SCHEMA_V5: EDIT_RESULT_SCHEMA_V5,
}


class _PlannerStateV2(_PlannerState):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.terminal_created_symbol_steps: set[str] = set()
        self.terminal_signal_handles: set[int] = set()


def _assert_symbol_ref_not_terminal(ref: Any, state: _PlannerStateV2, label: str) -> None:
    if ref.kind == "created" and ref.step_id in state.terminal_created_symbol_steps:
        raise AuthoringError(
            f"{label}: step {ref.step_id!r} created a module or policy symbol, which "
            "is terminal in intent v2 and cannot be referenced by a later operation"
        )


def _assert_signal_handle_not_terminal(handle: int, state: _PlannerStateV2, label: str) -> None:
    if handle in state.terminal_signal_handles:
        raise AuthoringError(
            f"{label}: signal handle {handle} was bound as a v3 policy dummy by an "
            "earlier step and is terminal"
        )


def _assert_declared_signal_not_terminal(
    decl: Any, state: _PlannerStateV2, label: str
) -> None:
    if decl.mode == "existing" and decl.handle in state.terminal_signal_handles:
        raise AuthoringError(
            f"{label}: signal handle {decl.handle} was bound as a v3 policy dummy by "
            "an earlier step and is terminal"
        )


def _assert_cue_map_not_terminal(
    cues: Mapping[str, Any], state: _PlannerStateV2, label: str
) -> None:
    for cue, ref in sorted(cues.items()):
        cue_label = f"{label} cue {cue!r}"
        if ref.kind == "original":
            _assert_signal_handle_not_terminal(ref.handle, state, cue_label)
        elif ref.kind == "created":
            handle = state.created_signal_by_step.get((ref.step_id, ref.signal_id))
            if handle is not None:
                _assert_signal_handle_not_terminal(handle, state, cue_label)


def _assert_replacement_not_terminal(
    replacement: Any, state: _PlannerStateV2, label: str
) -> None:
    if replacement.kind == "original":
        _assert_signal_handle_not_terminal(replacement.handle, state, label)
    elif replacement.kind == "created":
        handle = state.created_signal_by_step.get(
            (replacement.step_id, replacement.signal_id)
        )
        if handle is not None:
            _assert_signal_handle_not_terminal(handle, state, label)


def _assert_signal_refs_not_terminal(
    refs: tuple[Any, ...], state: _PlannerStateV2, label: str
) -> None:
    for index, ref in enumerate(refs):
        item_label = f"{label}[{index}]"
        if ref.kind == "original":
            _assert_signal_handle_not_terminal(ref.handle, state, item_label)
        else:
            handle = state.created_signal_by_step.get((ref.step_id, ref.signal_id))
            if handle is not None:
                _assert_signal_handle_not_terminal(handle, state, item_label)


def _resolve_local_signals(
    signals_decl: tuple[Any, ...],
    state: _PlannerStateV2,
    program: Any,
    label: str,
) -> tuple[list[dict[str, Any]], set[str], set[str], dict[int, str]]:
    signals: list[dict[str, Any]] = []
    local_ids: set[str] = set()
    used_ids: set[str] = set()
    handle_to_signal_id: dict[int, str] = {}
    for decl in signals_decl:
        decl_label = f"{label} signal {decl.signal_id!r}"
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
            _assert_declared_signal_not_terminal(decl, state, decl_label)
            handle = _resolve_original_signal_handle(
                decl.handle, state, program, decl_label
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
    return signals, local_ids, used_ids, handle_to_signal_id


def _make_cue_resolver(
    signals: list[dict[str, Any]],
    local_ids: set[str],
    used_ids: set[str],
    handle_to_signal_id: dict[int, str],
    state: _PlannerStateV2,
    program: Any,
):
    def resolve_cue(ref: Any, cue_label: str, *, constants: bool = False) -> str:
        if ref.kind == "local":
            if ref.signal_id not in local_ids:
                raise AuthoringError(
                    f"{cue_label}: local signal_id {ref.signal_id!r} is not declared "
                    "on this operation"
                )
            return ref.signal_id
        constant = constant_node_name(program, ref.handle) if constants and ref.kind == "original" else None
        if constant is not None:
            candidate = handle_to_signal_id.get(ref.handle)
            if candidate is None:
                candidate = f"ref-{ref.handle}"
                suffix = 1
                while candidate in used_ids:
                    suffix += 1
                    candidate = f"ref-{ref.handle}-{suffix}"
                used_ids.add(candidate)
                handle_to_signal_id[ref.handle] = candidate
                signals.append(
                    {
                        "signal_id": candidate,
                        "mode": "existing",
                        "name": constant,
                        "signal_type": "digital",
                        "handle": ref.handle,
                    }
                )
            return candidate
        if ref.kind == "original":
            _assert_signal_handle_not_terminal(ref.handle, state, cue_label)
            handle = _resolve_original_signal_handle(
                ref.handle, state, program, cue_label
            )
        else:
            handle = state.created_signal_by_step.get((ref.step_id, ref.signal_id))
            if handle is not None:
                _assert_signal_handle_not_terminal(handle, state, cue_label)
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

    return resolve_cue


def _resolve_module(
    store: Any, lock: Any, query: str, version: str, label: str
) -> ModuleSelector:
    try:
        resolver = CatalogResolver(store, lock)
        resolution = (
            resolver.resolve_library_simplplus(query, version=version).resolution
            if is_library_simplplus(query)
            else resolver.resolve_module(query, version=version)
        )
    except RuntimeError as exc:
        raise AuthoringError(f"{label}: {exc}") from exc
    descriptor = resolution.descriptor
    interface = resolution.interface
    if interface is None:
        raise AuthoringError(f"{label}: module resolution lacks an interface")
    return ModuleSelector(
        query=query,
        version=descriptor.version,
        expected_asset_id=descriptor.asset_id,
        expected_sha256=descriptor.sha256,
        expected_interface_sha256=interface.interface_sha256,
    )


def _build_module_child(
    op: InsertModuleIntentOp,
    *,
    project_id: str,
    entrypoint: str,
    current_lock_sha256: str,
    current_source_sha256: str,
    current_semantic_sha256: str,
    store: Any,
    lock: Any,
    program: Any,
    state: _PlannerStateV2,
) -> EditPlan:
    label = f"operation {op.operation_id}"
    _assert_symbol_ref_not_terminal(op.parent, state, f"{label} parent")
    parent_handle = _resolve_symbol_ref(op.parent, state, program, f"{label} parent")
    selector = _resolve_module(store, lock, op.query, op.version, label)

    signals, local_ids, used_ids, handle_to_signal_id = _resolve_local_signals(
        op.signals, state, program, label
    )
    resolve_cue = _make_cue_resolver(
        signals, local_ids, used_ids, handle_to_signal_id, state, program
    )
    input_bindings = {
        cue: resolve_cue(ref, f"{label} input cue {cue!r}", constants=True)
        for cue, ref in sorted(op.input_cues.items())
    }
    output_bindings = {
        cue: resolve_cue(ref, f"{label} output cue {cue!r}", constants=is_library_simplplus(op.query))
        for cue, ref in sorted(op.output_cues.items())
    }

    document = {
        "schema_version": "simplwin.program-edit/v1",
        "project_id": project_id,
        "expected_lock_sha256": current_lock_sha256,
        "entrypoint": entrypoint,
        "expected_source_sha256": current_source_sha256,
        "signals": signals,
        "operations": [
            {
                "op": "insert-module",
                "operation_id": op.operation_id,
                "module": selector.to_dict(),
                "parent_handle": parent_handle,
                "comment": op.comment,
                "input_bindings": input_bindings,
                "output_bindings": output_bindings,
                "parameters": dict(op.parameters),
            }
        ],
        "expected_semantic_ir_sha256": current_semantic_sha256,
    }
    try:
        return EditPlan.from_dict(document)
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc


def _build_policy_child(
    op: InsertStockSymbolPolicyIntentOp,
    *,
    project_id: str,
    entrypoint: str,
    current_lock_sha256: str,
    current_source_sha256: str,
    current_semantic_sha256: str,
    store: Any,
    lock: Any,
    program: Any,
    state: _PlannerStateV2,
) -> EditPlanV3:
    label = f"operation {op.operation_id}"
    _assert_symbol_ref_not_terminal(op.parent, state, f"{label} parent")
    parent_handle = _resolve_symbol_ref(op.parent, state, program, f"{label} parent")
    selector, _entry = _resolve_stock_symbol(store, lock, op.query, label)

    signals, local_ids, used_ids, handle_to_signal_id = _resolve_local_signals(
        op.signals, state, program, label
    )
    resolve_cue = _make_cue_resolver(
        signals, local_ids, used_ids, handle_to_signal_id, state, program
    )
    input_bindings = {
        cue: resolve_cue(ref, f"{label} input cue {cue!r}")
        for cue, ref in sorted(op.input_cues.items())
    }
    output_bindings = {
        cue: resolve_cue(ref, f"{label} output cue {cue!r}")
        for cue, ref in sorted(op.output_cues.items())
    }
    dummy_bindings = {
        cue: resolve_cue(ref, f"{label} dummy cue {cue!r}")
        for cue, ref in sorted(op.dummy_cues.items())
    }

    document = {
        "schema_version": "simplwin.program-edit/v3",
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
                "dummy_bindings": dummy_bindings,
                "parameters": dict(op.parameters),
            }
        ],
        "expected_semantic_ir_sha256": current_semantic_sha256,
    }
    try:
        return EditPlanV3.from_dict(document)
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc


def _pre_validate_terminal_references(
    op: Any, state: _PlannerStateV2, label: str
) -> None:
    """Resolve terminal references before shared builders can reinterpret a reused numeric handle."""

    if isinstance(op, InsertStockSymbolIntentOp):
        _assert_symbol_ref_not_terminal(op.parent, state, f"{label} parent")
        for decl in op.signals:
            _assert_declared_signal_not_terminal(decl, state, f"{label} signal {decl.signal_id!r}")
        _assert_cue_map_not_terminal(op.input_cues, state, f"{label} input")
        _assert_cue_map_not_terminal(op.output_cues, state, f"{label} output")
    elif isinstance(op, RebindStockPinIntentOp):
        _assert_symbol_ref_not_terminal(op.target, state, f"{label} target")
        _assert_replacement_not_terminal(op.replacement, state, f"{label} replacement")
    elif isinstance(op, RemoveStockSymbolIntentOp):
        _assert_symbol_ref_not_terminal(op.target, state, f"{label} target")
        _assert_signal_refs_not_terminal(op.delete_signals, state, f"{label} delete_signals")
    elif isinstance(op, InsertModuleIntentOp):
        _assert_symbol_ref_not_terminal(op.parent, state, f"{label} parent")
        for decl in op.signals:
            _assert_declared_signal_not_terminal(decl, state, f"{label} signal {decl.signal_id!r}")
        _assert_cue_map_not_terminal(op.input_cues, state, f"{label} input")
        _assert_cue_map_not_terminal(op.output_cues, state, f"{label} output")
    elif isinstance(op, InsertStockSymbolPolicyIntentOp):
        _assert_symbol_ref_not_terminal(op.parent, state, f"{label} parent")
        for decl in op.signals:
            _assert_declared_signal_not_terminal(decl, state, f"{label} signal {decl.signal_id!r}")
        _assert_cue_map_not_terminal(op.input_cues, state, f"{label} input")
        _assert_cue_map_not_terminal(op.output_cues, state, f"{label} output")
        _assert_cue_map_not_terminal(op.dummy_cues, state, f"{label} dummy")
    else:  # pragma: no cover - operation dispatch is exhaustive
        raise AuthoringError(f"{label}: unrecognized intent v2 operation")


def _build_child(
    op: Any,
    *,
    project_id: str,
    entrypoint: str,
    current_lock_sha256: str,
    current_source_sha256: str,
    current_semantic_sha256: str,
    store: Any,
    lock: Any,
    program: Any,
    ir: Any,
    state: _PlannerStateV2,
) -> tuple[Any, int | None]:
    label = f"operation {op.operation_id}"
    _pre_validate_terminal_references(op, state, label)
    if isinstance(op, InsertStockSymbolIntentOp):
        return (
            _build_insert_child(
                op,
                project_id=project_id,
                entrypoint=entrypoint,
                current_lock_sha256=current_lock_sha256,
                current_source_sha256=current_source_sha256,
                current_semantic_sha256=current_semantic_sha256,
                store=store,
                lock=lock,
                program=program,
                state=state,
            ),
            None,
        )
    if isinstance(op, RebindStockPinIntentOp):
        return (
            _build_rebind_child(
                op,
                project_id=project_id,
                entrypoint=entrypoint,
                current_lock_sha256=current_lock_sha256,
                current_source_sha256=current_source_sha256,
                current_semantic_sha256=current_semantic_sha256,
                store=store,
                lock=lock,
                program=program,
                ir=ir,
                state=state,
            ),
            None,
        )
    if isinstance(op, RemoveStockSymbolIntentOp):
        child, removed_handle = _build_remove_child(
            op,
            project_id=project_id,
            entrypoint=entrypoint,
            current_lock_sha256=current_lock_sha256,
            current_source_sha256=current_source_sha256,
            current_semantic_sha256=current_semantic_sha256,
            store=store,
            lock=lock,
            program=program,
            ir=ir,
            state=state,
        )
        return child, removed_handle
    if isinstance(op, InsertModuleIntentOp):
        return (
            _build_module_child(
                op,
                project_id=project_id,
                entrypoint=entrypoint,
                current_lock_sha256=current_lock_sha256,
                current_source_sha256=current_source_sha256,
                current_semantic_sha256=current_semantic_sha256,
                store=store,
                lock=lock,
                program=program,
                state=state,
            ),
            None,
        )
    if isinstance(op, InsertStockSymbolPolicyIntentOp):
        return (
            _build_policy_child(
                op,
                project_id=project_id,
                entrypoint=entrypoint,
                current_lock_sha256=current_lock_sha256,
                current_source_sha256=current_source_sha256,
                current_semantic_sha256=current_semantic_sha256,
                store=store,
                lock=lock,
                program=program,
                state=state,
            ),
            None,
        )
    raise AuthoringError(f"{label}: unrecognized intent v2 operation")  # pragma: no cover


def _harvest_step(
    op: Any,
    child: Any,
    prepared: Any,
    removed_symbol_handle: int | None,
    state: _PlannerStateV2,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool, tuple[int, ...]]:
    created_entities: list[dict[str, Any]] = []
    deleted_entities: list[dict[str, Any]] = []
    terminal_created_symbol = False
    newly_terminal_handles: tuple[int, ...] = ()

    if isinstance(op, InsertStockSymbolIntentOp):
        created_symbol_handle = prepared.operation_evidence[0]["symbol_handle"]
        state.record_created_symbol(op.step_id, created_symbol_handle)
        created_entities.append({"kind": "symbol", "handle": created_symbol_handle})
        for signal in prepared.created_signals:
            state.record_created_signal(op.step_id, signal["signal_id"], signal["handle"])
            created_entities.append({"kind": "signal", **dict(signal)})
    elif isinstance(op, RebindStockPinIntentOp):
        if op.replacement.kind == "new":
            handle = prepared.created_signals[0]["handle"]
            state.record_created_signal(op.step_id, op.replacement.signal_id, handle)
        for signal in prepared.created_signals:
            created_entities.append(
                {"kind": "signal", "signal_id": op.replacement.signal_id, **dict(signal)}
            )
        for signal in prepared.deleted_signals:
            state.record_deleted_signal(signal["handle"])
            deleted_entities.append({"kind": "signal", **dict(signal)})
    elif isinstance(op, RemoveStockSymbolIntentOp):
        assert removed_symbol_handle is not None
        state.record_deleted_symbol(removed_symbol_handle)
        deleted_entities.append({"kind": "symbol", "handle": removed_symbol_handle})
        for signal in prepared.deleted_signals:
            state.record_deleted_signal(signal["handle"])
            deleted_entities.append({"kind": "signal", **dict(signal)})
    elif isinstance(op, InsertModuleIntentOp):
        created_symbol_handle = prepared.operation_evidence[0]["symbol_handle"]
        state.record_created_symbol(op.step_id, created_symbol_handle)
        state.terminal_created_symbol_steps.add(op.step_id)
        terminal_created_symbol = True
        created_entities.append({"kind": "symbol", "handle": created_symbol_handle})
        for signal in prepared.created_signals:
            state.record_created_signal(op.step_id, signal["signal_id"], signal["handle"])
            created_entities.append({"kind": "signal", **dict(signal)})
    elif isinstance(op, InsertStockSymbolPolicyIntentOp):
        created_symbol_handle = prepared.operation_evidence[0]["symbol_handle"]
        state.record_created_symbol(op.step_id, created_symbol_handle)
        state.terminal_created_symbol_steps.add(op.step_id)
        terminal_created_symbol = True
        created_entities.append({"kind": "symbol", "handle": created_symbol_handle})
        for signal in prepared.created_signals:
            state.record_created_signal(op.step_id, signal["signal_id"], signal["handle"])
            created_entities.append({"kind": "signal", **dict(signal)})
        dummy_handles = tuple(
            sorted(set(prepared.operation_evidence[0]["dummy_output_handles"].values()))
        )
        for handle in dummy_handles:
            state.terminal_signal_handles.add(handle)
        newly_terminal_handles = dummy_handles
    else:  # pragma: no cover - operation dispatch is exhaustive
        raise AuthoringError(f"operation {op.operation_id}: unrecognized intent v2 operation")

    return created_entities, deleted_entities, terminal_created_symbol, newly_terminal_handles


def _harvest_signals_from_report(
    report: Mapping[str, Any],
) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...]]:
    """Single-pin replacement reports a singular signal entry where insertions and removals report lists."""

    if "created_signal" in report or "deleted_signal" in report:
        created = (report["created_signal"],) if report.get("created_signal") else ()
        deleted = (report["deleted_signal"],) if report.get("deleted_signal") else ()
        return created, deleted
    return tuple(report.get("created_signals", ())), tuple(report.get("deleted_signals", ()))


def _load_intent(
    intent: ProgramEditIntentV2 | str | Path | Mapping[str, Any],
) -> ProgramEditIntentV2:
    if isinstance(intent, ProgramEditIntentV2):
        return intent
    try:
        if isinstance(intent, Mapping):
            return ProgramEditIntentV2.from_dict(intent)
        return ProgramEditIntentV2.load(intent)
    except (OSError, AuthoringContractError) as exc:
        raise AuthoringError(str(exc)) from exc


@dataclass(frozen=True)
class IntentOutcomeV2:
    report: Mapping[str, Any]


def _reparse_after_source(
    source_bytes: bytes,
    *,
    entrypoint: str,
    expected_source_sha256: str,
    expected_semantic_ir_sha256: str,
    label: str,
) -> tuple[Program, SemanticProgramIR]:
    with tempfile.TemporaryDirectory(prefix="simplwin-author-intent-v2-reparse-") as raw:
        source_path = Path(raw).joinpath(*PurePosixPath(entrypoint).parts)
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_bytes(source_bytes)
        try:
            document = RawDocument.parse(source_path)
        except (OSError, ValueError) as exc:
            raise AuthoringError(
                f"{label}: after-source is not a strict editable SMW: {exc}"
            ) from exc
        if document.to_bytes() != source_bytes:
            raise AuthoringError(
                f"{label}: after-source does not pass byte-faithful round trip"
            )
        program = Program.from_raw(document, path=entrypoint)
        try:
            after_ir = SemanticProgramIR.from_program(program)
        except SemanticIRError as exc:
            raise AuthoringError(
                f"{label}: after-source is not expressible as semantic-program/v1: {exc}"
            ) from exc
    if after_ir.source_sha256 != expected_source_sha256:
        raise AuthoringError(
            f"{label}: reparsed after-source digest disagrees with the reported "
            "after-source identity"
        )
    if after_ir.model_sha256 != expected_semantic_ir_sha256:
        raise AuthoringError(
            f"{label}: reparsed after-semantic identity disagrees with the reported "
            "after-semantic identity"
        )
    return program, after_ir


def _reconcile_single_operation_outcome(
    report: Mapping[str, Any],
    *,
    child_plan_schema_version: str,
    child_plan_sha256: str,
    source_bytes: bytes,
    expected_initial_source_sha256: str,
    expected_mode: str = "planned",
    expected_output_name: str | None = None,
) -> None:
    """Match the executor's report to the single child plan without simulating or compiling it twice."""

    if report.get("success") is not True:
        raise AuthoringError("final executor result is not a success")
    if report.get("mode") != expected_mode:
        raise AuthoringError(f"final executor result mode must be {expected_mode}")
    expected_result_schema_version = _PLAN_TO_RESULT_SCHEMA.get(child_plan_schema_version)
    if report.get("schema_version") != expected_result_schema_version:
        raise AuthoringError(
            "final executor result schema_version disagrees with the emitted child plan"
        )
    if report.get("edit_plan_sha256") != child_plan_sha256:
        raise AuthoringError(
            "final executor result edit_plan_sha256 disagrees with the emitted child plan"
        )
    source = report.get("source") or {}
    if source.get("before_sha256") != expected_initial_source_sha256:
        raise AuthoringError(
            "final executor result before-source identity disagrees with the pinned intent"
        )
    after_source_sha256 = source.get("after_sha256")
    if sha256(source_bytes).hexdigest() != after_source_sha256:
        raise AuthoringError(
            "final executor candidate bytes disagree with the reported after-source identity"
        )
    if (
        source.get("size") != len(source_bytes)
        or source.get("source_replaced") is not False
    ):
        raise AuthoringError("final executor result source metadata is inconsistent")
    semantic_after = (report.get("semantic") or {}).get("after") or {}
    after_semantic_sha256 = semantic_after.get("model_sha256")
    if semantic_after.get("source_sha256") != after_source_sha256:
        raise AuthoringError(
            "final executor semantic after-source identity disagrees with the candidate bytes"
        )
    build_analysis = report.get("build_analysis") or {}
    if build_analysis.get("source_sha256") != after_source_sha256:
        raise AuthoringError(
            "final executor native-build source identity disagrees with the candidate bytes"
        )
    build_semantic = build_analysis.get("semantic_ir") or {}
    if build_semantic.get("model_sha256") != after_semantic_sha256:
        raise AuthoringError(
            "final executor native-build semantic identity disagrees with the reported "
            "semantic identity"
        )
    _reconcile_publication(
        report,
        expected_mode=expected_mode,
        expected_output_name=expected_output_name,
        label="final executor result",
    )
    validation = report.get("validation") or {}
    if not validation or any(value != "passed" for value in validation.values()):
        raise AuthoringError(
            "final executor result does not verify every native-build validation gate"
        )


def _execute(
    action: str,
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    plan: Any,
    output: str | Path | None,
    *,
    project_root: str | Path | None,
) -> Any:
    """Each assembled plan has exactly one authoritative execution."""

    if action == "plan":
        return plan_edit(
            manifest_path, lock_path, asset_store, plan, project_root=project_root
        )
    if action == "apply":
        return apply_edit(
            manifest_path,
            lock_path,
            asset_store,
            plan,
            output,
            project_root=project_root,
        )
    return bundle_edit(
        manifest_path,
        lock_path,
        asset_store,
        plan,
        output,
        project_root=project_root,
    )


def plan_intent_to_v2(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    intent: ProgramEditIntentV2 | str | Path | Mapping[str, Any],
    *,
    project_root: str | Path | None = None,
    action: str = "plan",
    output: str | Path | None = None,
) -> IntentOutcomeV2:
    expected_mode, expected_output_name = _resolve_action(action, output)
    loaded_intent = _load_intent(intent)
    vendor_only = sorted(
        {op.op for op in loaded_intent.operations if isinstance(op, (RebindPinIntentOp, EditDeviceParameterIntentOp))}
    )
    if vendor_only:
        raise AuthoringError(f"{', '.join(vendor_only)} is lowered only by the ide intent provider: state provider ide")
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
    state = _PlannerStateV2(
        initial_symbol_handles, initial_signal_handles, step_index_by_id
    )

    if len(loaded_intent.operations) == 1:
        op = loaded_intent.operations[0]
        child, removed_symbol_handle = _build_child(
            op,
            project_id=loaded_intent.project_id,
            entrypoint=loaded_intent.entrypoint,
            current_lock_sha256=loaded_intent.expected_lock_sha256,
            current_source_sha256=loaded_intent.expected_source_sha256,
            current_semantic_sha256=loaded_intent.expected_semantic_ir_sha256,
            store=store,
            lock=context.lock,
            program=loaded.program,
            ir=loaded.before_ir,
            state=state,
        )
        final_outcome = _execute(
            action,
            manifest_path,
            lock_path,
            asset_store,
            child,
            output,
            project_root=project_root,
        )
        _reconcile_single_operation_outcome(
            final_outcome.report,
            child_plan_schema_version=child.to_dict()["schema_version"],
            child_plan_sha256=child.sha256,
            source_bytes=final_outcome.source_bytes,
            expected_initial_source_sha256=loaded_intent.expected_source_sha256,
            expected_mode=expected_mode,
            expected_output_name=expected_output_name,
        )

        created_signals, deleted_signals = _harvest_signals_from_report(
            final_outcome.report
        )
        harvest_source = SimpleNamespace(
            operation_evidence=tuple(final_outcome.report["operations"]),
            created_signals=created_signals,
            deleted_signals=deleted_signals,
        )
        created_entities, deleted_entities, terminal_symbol, terminal_handles = (
            _harvest_step(op, child, harvest_source, removed_symbol_handle, state)
        )
        after_source_sha256 = final_outcome.report["source"]["after_sha256"]
        after_semantic_sha256 = final_outcome.report["semantic"]["after"]["model_sha256"]

        after_program, after_ir = _reparse_after_source(
            final_outcome.source_bytes,
            entrypoint=loaded_intent.entrypoint,
            expected_source_sha256=after_source_sha256,
            expected_semantic_ir_sha256=after_semantic_sha256,
            label=f"operation {op.operation_id}",
        )
        _validate_harvested_entities(
            created_entities,
            deleted_entities,
            after_program,
            after_ir,
            label=f"operation {op.operation_id}",
        )
        step_report = [
            {
                "step_id": op.step_id,
                "operation_id": op.operation_id,
                "op": op.op,
                "child_schema_version": child.to_dict()["schema_version"],
                "child_edit_plan_sha256": child.sha256,
                "before_source_sha256": loaded_intent.expected_source_sha256,
                "after_source_sha256": after_source_sha256,
                "before_semantic_ir_sha256": loaded_intent.expected_semantic_ir_sha256,
                "after_semantic_ir_sha256": after_semantic_sha256,
                "operations": list(final_outcome.report["operations"]),
                "created_entities": created_entities,
                "deleted_entities": deleted_entities,
                "terminal_created_symbol": terminal_symbol,
                "terminal_signal_handles": list(terminal_handles),
            }
        ]
        lifecycle_created = [{"step_id": op.step_id, **entity} for entity in created_entities]
        lifecycle_deleted = [{"step_id": op.step_id, **entity} for entity in deleted_entities]
        emitted_plan_document = child.to_dict()
        emitted_plan_schema_version = emitted_plan_document["schema_version"]
        emitted_plan_sha256 = child.sha256
        execution_result = final_outcome.report
        execution_result_schema_version = final_outcome.report["schema_version"]
        execution_result_sha256 = sha256(canonical_json(final_outcome.report)).hexdigest()
        final_native_build = "passed"
    else:
        steps: list[dict[str, Any]] = []
        step_report = []
        lifecycle_created = []
        lifecycle_deleted = []

        with tempfile.TemporaryDirectory(prefix="simplwin-author-intent-v2-") as raw:
            root = Path(raw)
            manifest_sim_path = root / "simplwin.project.json"
            lock_sim_path = root / "simplwin.lock.json"
            source_sim_path = root.joinpath(
                *PurePosixPath(loaded_intent.entrypoint).parts
            )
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

                child, removed_symbol_handle = _build_child(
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
                        f"operation {op.operation_id}: aggregate edit-plan/v6 signal "
                        "specs across all steps must not exceed 4096"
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

                created_entities, deleted_entities, terminal_symbol, terminal_handles = (
                    _harvest_step(op, child, prepared, removed_symbol_handle, state)
                )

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
                        "expected_after_semantic_ir_sha256": (
                            advance.after_semantic_ir_sha256
                        ),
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
                        "terminal_created_symbol": terminal_symbol,
                        "terminal_signal_handles": list(terminal_handles),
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

        final_outcome = _execute(
            action,
            manifest_path,
            lock_path,
            asset_store,
            v6_plan,
            output,
            project_root=project_root,
        )
        _reconcile_v6_outcome(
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
        emitted_plan_document = v6_document
        emitted_plan_schema_version = "simplwin.program-edit/v6"
        emitted_plan_sha256 = v6_plan.sha256
        execution_result = final_outcome.report
        execution_result_schema_version = final_outcome.report["schema_version"]
        execution_result_sha256 = sha256(canonical_json(final_outcome.report)).hexdigest()
        after_source_sha256 = final_outcome.report["source"]["after_sha256"]
        after_semantic_sha256 = final_outcome.report["semantic"]["after"]["model_sha256"]
        final_native_build = "passed"

    result = {
        "schema_version": INTENT_RESULT_SCHEMA_V2,
        "success": True,
        "intent_sha256": loaded_intent.sha256,
        "before": {
            "project_id": loaded_intent.project_id,
            "entrypoint": loaded_intent.entrypoint,
            "lock_sha256": loaded_intent.expected_lock_sha256,
            "source_sha256": loaded_intent.expected_source_sha256,
            "semantic_ir_sha256": loaded_intent.expected_semantic_ir_sha256,
        },
        "execution_mode": (
            "single-operation"
            if len(loaded_intent.operations) == 1
            else "multi-operation"
        ),
        "steps": step_report,
        "lifecycle": {
            "created": lifecycle_created,
            "deleted": lifecycle_deleted,
            "terminal_symbol_steps": sorted(state.terminal_created_symbol_steps),
            "terminal_signal_handles": sorted(state.terminal_signal_handles),
        },
        "emitted_plan": emitted_plan_document,
        "emitted_plan_schema_version": emitted_plan_schema_version,
        "emitted_plan_sha256": emitted_plan_sha256,
        "execution_result": execution_result,
        "execution_result_schema_version": execution_result_schema_version,
        "execution_result_sha256": execution_result_sha256,
        "final": {
            "source_sha256": after_source_sha256,
            "semantic_ir_sha256": after_semantic_sha256,
            "native_build": final_native_build,
        },
        "nonclaims": {
            "published_source": action == "apply",
            "published_bundle": action == "bundle",
            "processor_runtime_proven": False,
            "inferred_conflict_resolution": False,
            "inferred_orphan_cleanup": False,
            "inferred_dummy_or_default_policy": False,
            "new_catalog_or_compiler_support": False,
            "authorized_by_intent_alone": False,
        },
    }
    return IntentOutcomeV2(result)


def _reconcile_v6_outcome(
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
        raise AuthoringError("final v6 executor result has an unexpected schema_version")
    if report.get("success") is not True:
        raise AuthoringError("final v6 executor result is not a success")
    if report.get("mode") != expected_mode:
        raise AuthoringError(f"final v6 executor result mode must be {expected_mode}")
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
            "final v6 executor semantic after-source identity disagrees with the "
            "candidate bytes"
        )
    build_analysis = report.get("build_analysis") or {}
    if build_analysis.get("source_sha256") != expected_final_source_sha256:
        raise AuthoringError(
            "final v6 executor native-build source identity disagrees with the "
            "simulated chain"
        )
    build_semantic = build_analysis.get("semantic_ir") or {}
    if build_semantic.get("model_sha256") != expected_final_semantic_ir_sha256:
        raise AuthoringError(
            "final v6 executor native-build semantic identity disagrees with the "
            "simulated chain"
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


def draft_program_edit_intent(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    operations: Any,
    *,
    project_root: str | Path | None = None,
) -> dict[str, Any]:
    """Bind the operations to the locked entrypoint without executing them."""

    from .device_tree import locked_entrypoint

    if not isinstance(operations, list):
        raise AuthoringError("intent operations must be an array")
    entry = locked_entrypoint(manifest_path, lock_path, asset_store, project_root)
    try:
        program = Program.from_raw(RawDocument.parse_bytes(entry.source, label=entry.entrypoint), path=entry.entrypoint)
        ir = SemanticProgramIR.from_program(program)
    except (ValueError, SemanticIRError) as exc:
        raise AuthoringError(f"entrypoint is not a strict editable SMW: {exc}") from exc
    document = {
        "schema_version": INTENT_SCHEMA_V2,
        "project_id": entry.context.lock.project_id,
        "entrypoint": entry.entrypoint,
        "expected_lock_sha256": entry.context.lock.sha256,
        "expected_source_sha256": sha256(entry.source).hexdigest(),
        "expected_semantic_ir_sha256": ir.model_sha256,
        "operations": operations,
    }
    try:
        intent = ProgramEditIntentV2.from_dict(document)
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc
    _check_draft_insertions(intent, program, entry)
    return intent.to_dict()


def _check_draft_insertions(intent: ProgramEditIntentV2, program: Program, entry: Any) -> None:
    """Refuse at draft time what every provider refuses: an unresolvable symbol, cue or parent."""
    from simplwin_catalog.stock_symbols import StockSymbolCatalogError, StockSymbolCatalogResolver

    resolver = StockSymbolCatalogResolver(entry.store, entry.context.lock)
    for op in intent.operations:
        if op.op not in {"insert-stock-symbol", "insert-stock-symbol-policy"}:
            continue
        label = f"operation {op.operation_id}"
        if op.parent.kind == "original" and op.parent.handle not in program.symbols:
            raise AuthoringError(f"{label} parent: symbol handle {op.parent.handle} does not exist")
        try:
            catalog_entry = resolver.resolve(op.query).entry
        except (StockSymbolCatalogError, RuntimeError) as exc:
            raise AuthoringError(f"{label}: {exc}") from exc
        for direction, cues, pins in (
            ("input", op.input_cues, catalog_entry.input_pins),
            ("output", op.output_cues, catalog_entry.output_pins),
        ):
            undeclared = sorted(set(cues) - {pin.cue for pin in pins})
            if undeclared:
                raise AuthoringError(
                    f"{label}: {direction} cues {', '.join(undeclared)} are not declared by "
                    f"{catalog_entry.canonical_name}, whose {direction} cues are "
                    f"{', '.join(pin.cue for pin in pins)}"
                )


def dispatch_program_edit_intent(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    intent: Any,
    *,
    project_root: str | Path | None = None,
    action: str = "plan",
    output: str | Path | None = None,
    provider: str = "native",
) -> Any:
    import simplwin_authoring as _package
    from .intent_ide import PROVIDERS, run_intent_ide

    if provider not in PROVIDERS:
        raise AuthoringError(f"intent provider must be one of {list(PROVIDERS)}")
    if provider == "ide":
        return run_intent_ide(
            manifest_path,
            lock_path,
            asset_store,
            _load_intent(intent),
            project_root=project_root,
            action=action,
            output=output,
        )

    # Check publication authority before opening the caller's files.
    _resolve_action(action, output)

    if isinstance(intent, ProgramEditIntent):
        return _package.plan_intent_to_v6(
            manifest_path,
            lock_path,
            asset_store,
            intent,
            project_root=project_root,
            action=action,
            output=output,
        )
    if isinstance(intent, ProgramEditIntentV2):
        return _package.plan_intent_to_v2(
            manifest_path,
            lock_path,
            asset_store,
            intent,
            project_root=project_root,
            action=action,
            output=output,
        )
    if isinstance(intent, Mapping):
        schema_version = intent.get("schema_version")
        try:
            if schema_version == INTENT_SCHEMA:
                typed_intent: Any = ProgramEditIntent.from_dict(intent)
            elif schema_version == INTENT_SCHEMA_V2:
                typed_intent = ProgramEditIntentV2.from_dict(intent)
            else:
                typed_intent = None
        except AuthoringContractError as exc:
            raise AuthoringError(str(exc)) from exc
        if schema_version == INTENT_SCHEMA:
            return _package.plan_intent_to_v6(
                manifest_path,
                lock_path,
                asset_store,
                typed_intent,
                project_root=project_root,
                action=action,
                output=output,
            )
        if schema_version == INTENT_SCHEMA_V2:
            return _package.plan_intent_to_v2(
                manifest_path,
                lock_path,
                asset_store,
                typed_intent,
                project_root=project_root,
                action=action,
                output=output,
            )
        raise AuthoringError(
            f"program-edit intent schema_version must be {INTENT_SCHEMA!r} or "
            f"{INTENT_SCHEMA_V2!r}"
        )

    try:
        document = _load_edit_plan_document(intent)
    except (OSError, AuthoringContractError) as exc:
        raise AuthoringError(str(exc)) from exc
    schema_version = document.get("schema_version") if isinstance(document, Mapping) else None
    if schema_version == INTENT_SCHEMA:
        return _package.plan_intent_to_v6(
            manifest_path,
            lock_path,
            asset_store,
            intent,
            project_root=project_root,
            action=action,
            output=output,
        )
    if schema_version == INTENT_SCHEMA_V2:
        return _package.plan_intent_to_v2(
            manifest_path,
            lock_path,
            asset_store,
            intent,
            project_root=project_root,
            action=action,
            output=output,
        )
    raise AuthoringError(
        f"program-edit intent schema_version must be {INTENT_SCHEMA!r} or "
        f"{INTENT_SCHEMA_V2!r}"
    )
