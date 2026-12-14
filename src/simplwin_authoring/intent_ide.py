from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from simplwin_assets import canonical_json
from simplwin_catalog.device_symbols import DeviceSymbolCatalogError, DeviceSymbolCatalogResolver
from simplwin_catalog.stock_symbols import StockSymbolCatalogError, StockSymbolCatalogResolver
from smw_parser.module_inline import RESERVED_SIGNAL_NAMES, reserved_signal_role
from smw_parser.parse_smw import RawDocument

from .contracts import EDIT_PLAN_SCHEMA, EDIT_PLAN_SCHEMA_V17, AuthoringContractError, EditPlanV17
from .device_tree import _lint_profile, plan_device_tree_edit, publish_device_tree_outcome
from .engine import AuthoringError, EditOutcome, _load_locked_source, _publish_new_file
from .intent import InsertStockSymbolIntentOp, RebindStockPinIntentOp, RemoveStockSymbolIntentOp
from .intent_v2 import (
    EditDeviceParameterIntentOp,
    InsertModuleIntentOp,
    InsertStockSymbolPolicyIntentOp,
    ProgramEditIntentV2,
    RebindPinIntentOp,
)

INTENT_IDE_RESULT_SCHEMA = "simplwin.program-edit-intent-ide-result/v1"
PROVIDERS = ("native", "ide")

_UNLOWERED = {
    RebindStockPinIntentOp: "rebind-stock-pin is lowered natively; the ide provider takes rebind-pin",
    RemoveStockSymbolIntentOp: "remove-stock-symbol is not lowered by the ide provider",
}


@dataclass
class _Names:
    """Signal names as the lowered plan will see them, step by step."""

    by_handle: dict[int, tuple[str, str]]
    created: dict[tuple[str, str], tuple[str, str]]
    taken: set[str]

    def original(self, handle: int, label: str) -> tuple[str, str]:
        found = self.by_handle.get(handle)
        if found is None:
            raise AuthoringError(f"{label}: signal handle {handle} does not exist")
        return found

    def create(self, step_id: str, signal_id: str, name: str, signal_type: str, label: str) -> tuple[str, str]:
        if reserved_signal_role(name) is not None:
            raise AuthoringError(f"{label}: {name!r} is a SIMPL reserved signal name; bind the original instead")
        if name.casefold() in self.taken:
            raise AuthoringError(f"{label}: a new signal named {name!r} already exists or is created twice")
        self.taken.add(name.casefold())
        self.created[(step_id, signal_id)] = (name, signal_type)
        return name, signal_type

    def from_step(self, step_id: str, signal_id: str, label: str) -> tuple[str, str]:
        found = self.created.get((step_id, signal_id))
        if found is None:
            raise AuthoringError(f"{label}: no earlier step {step_id!r} created signal {signal_id!r}")
        return found


def _original_symbol(ref: Any, program: Any, label: str) -> int:
    if ref.kind != "original":
        raise AuthoringError(
            f"{label}: the ide provider refers only to original symbols; a created "
            "symbol's handle is assigned by the writer"
        )
    if ref.handle not in program.symbols:
        raise AuthoringError(f"{label}: symbol handle {ref.handle} does not exist")
    return ref.handle


def _insert(
    op: InsertStockSymbolIntentOp | InsertStockSymbolPolicyIntentOp,
    program: Any,
    names: _Names,
    resolver: StockSymbolCatalogResolver,
) -> dict[str, Any]:
    label = f"operation {op.operation_id}"
    if getattr(op, "dummy_cues", None):
        raise AuthoringError(f"{label}: optional-dummy pins are not carried by the ide provider")
    parent = _original_symbol(op.parent, program, f"{label} parent")
    try:
        resolution = resolver.resolve(op.query)
    except (StockSymbolCatalogError, RuntimeError) as exc:
        raise AuthoringError(f"{label}: {exc}") from exc
    entry, descriptor = resolution.entry, resolution.descriptor
    local: dict[str, tuple[str, str]] = {}
    for decl in op.signals:
        decl_label = f"{label} signal {decl.signal_id!r}"
        if decl.mode == "create":
            local[decl.signal_id] = names.create(op.step_id, decl.signal_id, decl.name, decl.signal_type, decl_label)
        else:
            local[decl.signal_id] = names.original(decl.handle, decl_label)

    def resolve(ref: Any, cue_label: str) -> tuple[str, str]:
        if ref.kind == "local":
            if ref.signal_id not in local:
                raise AuthoringError(f"{cue_label}: local signal_id {ref.signal_id!r} is not declared")
            return local[ref.signal_id]
        if ref.kind == "original":
            return names.original(ref.handle, cue_label)
        return names.from_step(ref.step_id, ref.signal_id, cue_label)

    def pins(cues: Mapping[str, Any], declared: Any, direction: str) -> dict[str, dict[str, str]]:
        index = {pin.cue: pin.index for pin in declared}
        out: dict[str, dict[str, str]] = {}
        for cue, ref in sorted(cues.items()):
            if cue not in index:
                raise AuthoringError(f"{label}: {direction} cue {cue!r} is not declared by {entry.canonical_name}")
            name, signal_type = resolve(ref, f"{label} {direction} cue {cue!r}")
            out[f"{direction[0].upper()}{index[cue]}"] = {"signal": name, "signal_type": signal_type}
        return out

    return {
        "op": "insert-stock-symbol",
        "operation_id": op.operation_id,
        "stock_symbol": {
            "query": op.query,
            "version": descriptor.version,
            "expected_asset_id": descriptor.asset_id,
            "expected_sha256": descriptor.sha256,
            "expected_entry_digest": entry.entry_digest,
            "expected_shape_digest": entry.shape_digest,
            "code": entry.code,
            "encoder_profile": entry.encoder_profile,
        },
        "parent_handle": parent,
        "comment": op.comment,
        "inputs": pins(op.input_cues, entry.input_pins, "input"),
        "outputs": pins(op.output_cues, entry.output_pins, "output"),
        "parameters": dict(getattr(op, "parameters", {}) or {}),
    }


def _rebind(op: RebindPinIntentOp, program: Any, names: _Names, wiring: dict[tuple[int, str], str | None]) -> dict[str, Any]:
    label = f"operation {op.operation_id}"
    handle = _original_symbol(op.target, program, f"{label} target")
    pin = f"{'I' if op.direction == 'input' else 'O'}{op.pin}"
    replacement = op.replacement
    if replacement.kind == "original":
        name, signal_type = names.original(replacement.handle, f"{label} replacement")
    elif replacement.kind == "created":
        name, signal_type = names.from_step(replacement.step_id, replacement.signal_id, f"{label} replacement")
    else:
        name, signal_type = names.create(
            op.step_id, replacement.signal_id, replacement.name, replacement.signal_type, f"{label} replacement"
        )
    symbol = program.symbols[handle]
    key = (handle, pin)
    if key not in wiring:
        pins = symbol.inputs if op.direction == "input" else symbol.outputs
        current = pins.get(op.pin)
        wiring[key] = None if current is None else names.original(current, f"{label} current signal")[0]
    edit = {
        "symbol_handle": handle,
        "symbol_name": op.symbol_name,
        "pin": pin,
        "current_signal": wiring[key],
        "signal": name,
        "signal_type": signal_type,
    }
    wiring[key] = name
    return {"op": "edit-pins", "operation_id": op.operation_id, "edits": [edit]}


def _device_parameter(op: EditDeviceParameterIntentOp, program: Any, resolver: DeviceSymbolCatalogResolver) -> dict[str, Any]:
    label = f"operation {op.operation_id}"
    handle = _original_symbol(op.target, program, f"{label} target")
    try:
        resolution = resolver.resolve(op.query)
    except (DeviceSymbolCatalogError, RuntimeError) as exc:
        raise AuthoringError(f"{label}: {exc}") from exc
    return {
        "op": "edit-device-parameter",
        "operation_id": op.operation_id,
        "symbol_handle": handle,
        "symbol_name": op.symbol_name,
        "device_symbol": {
            "query": op.query,
            "version": resolution.descriptor.version,
            "expected_asset_id": resolution.descriptor.asset_id,
            "expected_sha256": resolution.descriptor.sha256,
            "expected_entry_digest": resolution.entry.entry_digest,
            "code": resolution.entry.code,
        },
        "parameter": op.parameter,
        "cue": op.cue,
        "domain": op.domain,
        "current_literal": op.current_literal,
        "new_literal": op.new_literal,
    }


def lower_intent_ide(intent: ProgramEditIntentV2, loaded: Any) -> dict[str, Any]:
    program = loaded.program
    if any(isinstance(op, InsertModuleIntentOp) for op in intent.operations):
        if len(intent.operations) != 1:
            raise AuthoringError("ide insert-module requires a single-operation intent")
        from .planner_v2 import _PlannerStateV2, _build_module_child

        op = intent.operations[0]
        state = _PlannerStateV2(
            frozenset(program.symbols), frozenset(program.signals), {op.step_id: 0}
        )
        return _build_module_child(
            op, project_id=intent.project_id, entrypoint=intent.entrypoint,
            current_lock_sha256=intent.expected_lock_sha256,
            current_source_sha256=intent.expected_source_sha256,
            current_semantic_sha256=intent.expected_semantic_ir_sha256,
            store=loaded.store, lock=loaded.context.lock, program=program, state=state,
        ).to_dict()
    reserved = {}
    for role, name in RESERVED_SIGNAL_NAMES.items():
        raw = str(program.header.get(role) or "")
        if raw.isdigit():
            reserved[int(raw)] = (name, "digital")
    names = _Names(
        reserved | {handle: (signal.name, signal.sig_type) for handle, signal in program.signals.items()},
        {},
        {signal.name.casefold() for signal in program.signals.values()},
    )
    stock = StockSymbolCatalogResolver(loaded.store, loaded.context.lock)
    devices = DeviceSymbolCatalogResolver(loaded.store, loaded.context.lock)
    wiring: dict[tuple[int, str], str | None] = {}
    operations = []
    for op in intent.operations:
        reason = _UNLOWERED.get(type(op))
        if reason is not None:
            raise AuthoringError(f"operation {op.operation_id}: {reason}")
        if isinstance(op, (InsertStockSymbolIntentOp, InsertStockSymbolPolicyIntentOp)):
            operations.append(_insert(op, program, names, stock))
        elif isinstance(op, RebindPinIntentOp):
            operations.append(_rebind(op, program, names, wiring))
        elif isinstance(op, EditDeviceParameterIntentOp):
            operations.append(_device_parameter(op, program, devices))
        else:  # pragma: no cover - operation dispatch is exhaustive
            raise AuthoringError(f"operation {op.operation_id}: unrecognized intent v2 operation")
    document = {
        "schema_version": EDIT_PLAN_SCHEMA_V17,
        "project_id": intent.project_id,
        "expected_lock_sha256": intent.expected_lock_sha256,
        "entrypoint": intent.entrypoint,
        "expected_source_sha256": intent.expected_source_sha256,
        "expected_semantic_ir_sha256": intent.expected_semantic_ir_sha256,
        "operations": operations,
    }
    try:
        return EditPlanV17.from_dict(document).to_dict()
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc


def run_intent_ide(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    intent: ProgramEditIntentV2,
    *,
    project_root: str | Path | None = None,
    action: str = "plan",
    output: str | Path | None = None,
) -> EditOutcome:
    """Lower, prove and (for ``apply``) publish one intent through the ide provider."""

    if not isinstance(intent, ProgramEditIntentV2):
        raise AuthoringError("the ide provider takes a simplwin.program-edit-intent/v2 document")
    if action == "bundle":
        raise AuthoringError(
            "the ide provider publishes one candidate .smw (intent-apply); compile it with "
            "`simplwin build smw`"
        )
    if action not in {"plan", "apply"}:
        raise AuthoringError(f"unknown intent action {action!r}")
    if (action == "apply") != (output is not None):
        raise AuthoringError("apply needs an output; plan takes none")
    loaded = _load_locked_source(
        manifest_path,
        lock_path,
        asset_store,
        project_id=intent.project_id,
        entrypoint=intent.entrypoint,
        expected_lock_sha256=intent.expected_lock_sha256,
        expected_source_sha256=intent.expected_source_sha256,
        expected_semantic_ir_sha256=intent.expected_semantic_ir_sha256,
        project_root=project_root,
    )
    lowered = lower_intent_ide(intent, loaded)
    if lowered["schema_version"] == EDIT_PLAN_SCHEMA:
        from .ide_package import plan_ide_edit_package

        planned = plan_ide_edit_package(
            manifest_path, lock_path, asset_store, lowered, project_root=project_root
        )
        source_bytes, inner = planned.candidate_source, planned.report
        before = _lint_profile(loaded.program.raw)
        after = _lint_profile(RawDocument.parse_bytes(source_bytes))
        new_warnings = sorted(set(after["WARN"]) - set(before["WARN"]))
        worse_errors = sorted(rule for rule, count in after["ERROR"].items() if count > before["ERROR"].get(rule, 0))
        if new_warnings or worse_errors:
            raise AuthoringError(f"lint regression: new warning classes {new_warnings}, new errors {worse_errors}")
        lint_report = {"before": before, "after": after,
                       "new_warning_classes": new_warnings, "increased_error_rules": worse_errors}
        published = {"output_filename": _publish_new_file(output, source_bytes, smw=True).name} if action == "apply" else None
        mode, result_key = "applied" if published else "planned", "module_edit_result"
        remaining_gates = ["candidate-not-compiled", "runtime-behavior-not-checked"]
    else:
        outcome = plan_device_tree_edit(manifest_path, lock_path, asset_store, lowered, project_root=project_root, provider="ide")
        if action == "apply":
            outcome = publish_device_tree_outcome(outcome, output)
        source_bytes, inner = outcome.source_bytes, outcome.report
        lint_report = dict(inner["lint"])
        published = {"output_filename": inner["publication"]["output_filename"]} if inner["publication"]["performed"] else None
        mode, result_key = inner["mode"], "device_tree_result"
        remaining_gates = list(inner["remaining_gates"])
    report = {
        "schema_version": INTENT_IDE_RESULT_SCHEMA,
        "success": True,
        "provider": "ide",
        "mode": mode,
        "intent_sha256": intent.sha256,
        "lowered_plan": lowered,
        "lowered_plan_sha256": sha256(canonical_json(lowered)).hexdigest(),
        "steps": [
            {"step_id": op.step_id, "operation_id": op.operation_id, "op": op.op}
            for op in intent.operations
        ],
        "source": dict(inner["source"]),
        "lint": lint_report,
        "published_source": published,
        result_key: inner,
        "remaining_gates": remaining_gates,
    }
    return EditOutcome(source_bytes, report)
