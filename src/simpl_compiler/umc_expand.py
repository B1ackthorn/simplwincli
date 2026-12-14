"""Expand supported plaintext macros into instance-scoped primitive records without CDM rows."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterable

from smw_parser.module_inline import (
    CARRIAGE_REASON_CODES,
    module_carriage_reasons,
    module_identity_digest,
    resolve_plaintext_umc,
)
from smw_parser.parse_smw import Program, Signal, Symbol


MAX_UMC_DEPTH = 32
MAX_UMC_PLACEMENT_DEPTH = 4
MAX_UMC_RECORDS = 0xFFFF
MAX_UMC_PRIVATE_SIGNALS = 0xFFFF
MAX_UNSUPPORTED_CHILD_CODES = 20

_RESOLUTION_REASON_BY_STATUS = {
    "not_found": "resolution_not_found",
    "compiled_only": "resolution_compiled_only",
    "identity_mismatch": "resolution_identity_mismatch",
    "ambiguous": "resolution_ambiguous",
    "unreadable": "resolution_unreadable",
}

UMC_EXPANSION_REASON_CODES: frozenset[str] = CARRIAGE_REASON_CODES | frozenset(
    {
        "not_directly_under_logic_root",
        "logic_container_invalid",
        "placement_ancestry_invalid",
        "placement_depth_unproven",
        "placement_intermediate_unproven",
        "placement_scope_unproven",
        *_RESOLUTION_REASON_BY_STATUS.values(),
        "resolution_invalid_result",
        "resolution_unrecognized",
        "module_cycle_detected",
        "module_depth_limit",
        "module_parse_failed",
        "interface_boundary_unresolved",
        "empty_logic_children",
        "nested_logic_container_unproven",
        "unsupported_child",
        "resource_limit",
        "parameter_binding_failed",
        "nested_expansion_failed",
        "child_signal_unresolved",
        "rolled_back_with_parent",
    }
)


@dataclass(frozen=True)
class UmcExpansionAttempt:
    """Record a decision for each visited instance using only identity digests and bounded reasons."""

    scope: tuple[str, ...]
    handle: int
    module_identity_digest: str | None
    expanded: bool
    reasons: tuple[str, ...]
    unsupported_children: tuple[int, ...]
    unsupported_children_truncated: bool


@dataclass(frozen=True)
class UmcExpansionResult:
    program: Program
    expanded_instances: int
    signum_priority: tuple[int, ...]
    sig_prelude_handles: frozenset[int]
    attempts: tuple[UmcExpansionAttempt, ...] = ()


@dataclass
class _ExpansionState:
    next_symbol_handle: int
    next_signal_handle: int
    symbols: list[Symbol]
    signals: dict[int, Signal]
    signum_priority: list[int]
    sig_prelude_handles: list[int]
    attempts: list[UmcExpansionAttempt]
    expanded_instances: int = 0


@dataclass(frozen=True)
class _PlacementDecision:
    """Defer a sibling-shape refusal for diagnostics only: the instance still cannot emit records."""

    scope: tuple[str, ...] | None
    reason: str | None = None
    deferred_reason: str | None = None


def _captured_single_child_chain(
    program: Program, chain: tuple[tuple[Symbol, int], ...]
) -> bool:
    """The placement oracle covers single-child PrH chains only; the editor's reciprocal list is optional."""

    children_by_parent: dict[int, list[int]] = {}
    for symbol in program.symbols.values():
        if symbol.parent is not None:
            children_by_parent.setdefault(symbol.parent, []).append(symbol.handle)
    if not chain:
        return True
    outermost = chain[-1][0].handle
    return children_by_parent.get(4) == [outermost] and all(
        children_by_parent.get(container.handle) == [child]
        for container, child in chain
    )


def _placement_decision(
    instance: Symbol, program: Program, direct_scope: tuple[str, ...]
) -> _PlacementDecision:
    logic = program.symbols.get(4)
    if logic is None or logic.smc != 156 or logic.name.casefold() != "logic":
        return _PlacementDecision(None, reason="logic_container_invalid")
    if instance.parent == 4:
        return _PlacementDecision(direct_scope)

    chain: list[tuple[Symbol, int]] = []
    seen = {instance.handle}
    child_handle = instance.handle
    parent_handle = instance.parent
    while parent_handle != 4:
        if parent_handle is None or parent_handle in seen:
            return _PlacementDecision(None, reason="placement_ancestry_invalid")
        parent = program.symbols.get(parent_handle)
        if parent is None:
            return _PlacementDecision(None, reason="placement_ancestry_invalid")
        if parent.smc != 156:
            return _PlacementDecision(None, reason="placement_intermediate_unproven")
        chain.append((parent, child_handle))
        if len(chain) > MAX_UMC_PLACEMENT_DEPTH:
            return _PlacementDecision(None, reason="placement_depth_unproven")
        seen.add(parent_handle)
        child_handle = parent.handle
        parent_handle = parent.parent

    depth = len(chain)
    captured_scope = (f"DefineArguments.{'.'.join('1' for _ in range(depth))}",)
    captured_chain = tuple(chain)
    if not _captured_single_child_chain(program, captured_chain):
        return _PlacementDecision(None, deferred_reason="placement_scope_unproven")
    return _PlacementDecision(captured_scope)


def _record_attempt(
    state: "_ExpansionState",
    scope: tuple[str, ...],
    instance: Symbol,
    reasons: Iterable[str],
    *,
    expanded: bool = False,
    unsupported_children: Iterable[int] = (),
) -> None:
    ordered_reasons = tuple(dict.fromkeys(reasons))
    unknown_reasons = set(ordered_reasons).difference(UMC_EXPANSION_REASON_CODES)
    if unknown_reasons:
        raise ValueError(
            f"unregistered UMC expansion reason(s): {sorted(unknown_reasons)!r}"
        )
    if expanded == bool(ordered_reasons):
        raise ValueError(
            "expanded attempts must have no reasons; blocked attempts need reasons"
        )
    child_codes = tuple(sorted(set(unsupported_children)))
    bounded_children = child_codes[:MAX_UNSUPPORTED_CHILD_CODES]
    state.attempts.append(
        UmcExpansionAttempt(
            scope=scope,
            handle=instance.handle,
            module_identity_digest=module_identity_digest(instance.name),
            expanded=expanded,
            reasons=ordered_reasons,
            unsupported_children=bounded_children,
            unsupported_children_truncated=len(child_codes) > len(bounded_children),
        )
    )


def _clone_symbol(symbol: Symbol, **changes: object) -> Symbol:
    values: dict[str, object] = {
        "handle": symbol.handle,
        "name": symbol.name,
        "smc": symbol.smc,
        "parent": symbol.parent,
        "comment": symbol.comment,
        "inputs": dict(symbol.inputs),
        "outputs": dict(symbol.outputs),
        "params": dict(symbol.params),
        "device_handle": symbol.device_handle,
        "extras": dict(symbol.extras),
    }
    values.update(changes)
    return Symbol(**values)  # type: ignore[arg-type]


def _interface_fields(module: Program) -> dict[str, str]:
    for block in module.raw.blocks:
        if block.obj_type == "Symbol":
            return {
                key: str(value)
                for key, value in block.to_dict().items()
                if not isinstance(value, list)
            }
    return {}


def _integer(value: object, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _cue(fields: dict[str, str], pin: int, first_count: int, stem: str) -> str | None:
    if pin <= first_count or first_count <= 0:
        key = f"{stem}Cue{pin}"
    else:
        key = f"{stem}List2Cue{pin - first_count}"
    return fields.get(key)


def _boundary_handles(
    instance: Symbol,
    parent_signal_map: dict[int, int],
    module: Program,
    fields: dict[str, str],
) -> dict[int, int] | None:
    argument_definitions = [
        symbol for symbol in module.symbols.values() if symbol.smc == 55
    ]
    if len(argument_definitions) == 1:
        argument_definition = argument_definitions[0]
        mapping: dict[int, int] = {}
        for pins, definitions in (
            (instance.inputs, argument_definition.inputs),
            (instance.outputs, argument_definition.outputs),
        ):
            for pin, parent_local_handle in pins.items():
                module_handle = definitions.get(pin)
                parent_handle = parent_signal_map.get(parent_local_handle)
                if module_handle is None or parent_handle is None:
                    return None
                mapping[module_handle] = parent_handle
        return mapping

    by_name: dict[str, list[int]] = {}
    for signal in module.signals.values():
        by_name.setdefault(signal.name, []).append(signal.handle)
    mapping: dict[int, int] = {}
    for pins, first_count, stem in (
        (instance.inputs, _integer(instance.extras.get("n1I")), "Input"),
        (instance.outputs, _integer(instance.extras.get("n1O")), "Output"),
    ):
        for pin, parent_local_handle in pins.items():
            cue = _cue(fields, pin, first_count, stem)
            matches = by_name.get(cue or "", [])
            parent_handle = parent_signal_map.get(parent_local_handle)
            if len(matches) != 1 or parent_handle is None:
                return None
            mapping[matches[0]] = parent_handle
    return mapping


def _parameter_values(
    instance: Symbol, fields: dict[str, str]
) -> dict[str, str] | None:
    """The reference compiler rejects duplicate public cue names, which a dictionary would silently collapse."""

    cue_by_pin: dict[int, str] = {}
    for key, cue in fields.items():
        if not key.startswith("ParamCue"):
            continue
        suffix = key.removeprefix("ParamCue")
        if not suffix.isdigit() or int(suffix) <= 0:
            return None
        cue_by_pin[int(suffix)] = cue
    if set(cue_by_pin) != set(instance.params):
        return None

    values: dict[str, str] = {}
    seen: set[str] = set()
    for pin in sorted(instance.params):
        cue = cue_by_pin[pin]
        if not cue.strip():
            return None
        identity = cue.casefold()
        if identity in seen:
            return None
        seen.add(identity)
        values[cue] = instance.params[pin]
    return values


def _logic_children(module: Program) -> tuple[Symbol, ...]:
    logic = module.symbols.get(4)
    if logic is not None and (
        logic.smc != 156 or logic.name.casefold() != "logic"
    ):
        logic = None
    if logic is None:
        return ()
    return tuple(
        symbol for symbol in module.symbols.values() if symbol.parent == logic.handle
    )


def _substitute_params(
    symbol: Symbol, public_params: dict[str, str]
) -> dict[int, str] | None:
    params: dict[int, str] = {}
    for pin, raw in symbol.params.items():
        if raw.startswith("#"):
            replacement = public_params.get(raw[1:])
            if replacement is None:
                return None
            params[pin] = replacement
        else:
            params[pin] = raw
    return params


def _expand_instance(
    instance: Symbol,
    parent: Program,
    parent_signal_map: dict[int, int],
    search_dirs: tuple[Path, ...],
    supported_smcs: frozenset[int],
    scope: tuple[str, ...],
    state: _ExpansionState,
    *,
    include_interface_priority: bool,
    resolution_stack: tuple[tuple[int, int], ...],
) -> bool:
    carriage_reasons = module_carriage_reasons(instance, parent)
    if carriage_reasons:
        _record_attempt(state, scope, instance, carriage_reasons)
        return False
    placement = _placement_decision(instance, parent, scope)
    if placement.reason is not None:
        _record_attempt(state, scope, instance, (placement.reason,))
        return False
    resolution = resolve_plaintext_umc(instance.name, search_dirs)
    if resolution.status != "resolved" or resolution.path is None:
        if resolution.status == "resolved":
            reason = "resolution_invalid_result"
        else:
            reason = _RESOLUTION_REASON_BY_STATUS.get(
                resolution.status, "resolution_unrecognized"
            )
        _record_attempt(state, scope, instance, (reason,))
        return False
    try:
        info = resolution.path.stat()
    except OSError:
        _record_attempt(state, scope, instance, ("module_parse_failed",))
        return False
    identity = info.st_dev, info.st_ino
    if identity in resolution_stack:
        _record_attempt(state, scope, instance, ("module_cycle_detected",))
        return False
    if len(resolution_stack) >= MAX_UMC_DEPTH:
        _record_attempt(state, scope, instance, ("module_depth_limit",))
        return False
    try:
        module = Program.load(resolution.path, tolerant=True)
    except (OSError, ValueError):
        _record_attempt(state, scope, instance, ("module_parse_failed",))
        return False
    fields = _interface_fields(module)
    boundary = _boundary_handles(instance, parent_signal_map, module, fields)
    if boundary is None:
        _record_attempt(state, scope, instance, ("interface_boundary_unresolved",))
        return False
    children = _logic_children(module)
    if any(child.smc == 156 for child in children):
        _record_attempt(
            state,
            scope,
            instance,
            ("nested_logic_container_unproven",),
            unsupported_children=(156,),
        )
        return False
    unsupported_child_smcs = {
        child.smc for child in children if child.smc != 155 and child.smc not in supported_smcs
    }
    if not children or unsupported_child_smcs:
        _record_attempt(
            state,
            scope,
            instance,
            ("empty_logic_children",) if not children else ("unsupported_child",),
            unsupported_children=unsupported_child_smcs,
        )
        return False
    if placement.deferred_reason is not None:
        _record_attempt(state, scope, instance, (placement.deferred_reason,))
        return False
    if placement.scope is None:
        _record_attempt(state, scope, instance, ("placement_ancestry_invalid",))
        return False
    scope = placement.scope
    referenced = {
        handle
        for child in children
        for handle in (*child.inputs.values(), *child.outputs.values())
    }
    private_handles = referenced.difference(boundary)
    if (
        len(state.symbols) + len(children) > MAX_UMC_RECORDS
        or len(state.signals) + len(private_handles) > MAX_UMC_PRIVATE_SIGNALS
    ):
        _record_attempt(state, scope, instance, ("resource_limit",))
        return False

    signal_map = dict(boundary)
    for local_handle in module.signals:
        if local_handle not in private_handles:
            continue
        local_signal = module.signals[local_handle]
        global_handle = state.next_signal_handle
        state.next_signal_handle -= 1
        scoped_name = (
            f"::{local_signal.name}:{':'.join(scope)}.{{signum:08X}}"
        )
        state.signals[global_handle] = Signal(
            global_handle, scoped_name, local_signal.sig_type
        )
        state.sig_prelude_handles.append(global_handle)
        signal_map[local_handle] = global_handle

    # The caller allocates top-level interfaces first; nested ones join here to keep the observed input/output-group order.
    if include_interface_priority:
        for pins in (instance.inputs, instance.outputs):
            for pin in sorted(pins):
                mapped = parent_signal_map.get(pins[pin])
                if mapped is None:
                    _record_attempt(
                        state, scope, instance, ("interface_boundary_unresolved",)
                    )
                    return False
                state.signum_priority.append(mapped)

    public_params = _parameter_values(instance, fields)
    if public_params is None:
        _record_attempt(state, scope, instance, ("parameter_binding_failed",))
        return False
    for inner_index, child in enumerate(children, start=1):
        params = _substitute_params(child, public_params)
        if params is None:
            _record_attempt(state, scope, instance, ("parameter_binding_failed",))
            return False
        child_scope = (*scope, f"S-{inner_index}")
        resolved_child = _clone_symbol(child, params=params)
        if child.smc == 155:
            nested_dirs = tuple(
                dict.fromkeys((resolution.path.parent, *search_dirs))
            )
            if not _expand_instance(
                resolved_child,
                module,
                signal_map,
                nested_dirs,
                supported_smcs,
                child_scope,
                state,
                include_interface_priority=True,
                resolution_stack=(*resolution_stack, identity),
            ):
                _record_attempt(state, scope, instance, ("nested_expansion_failed",))
                return False
            continue
        extras = dict(child.extras)
        extras.update(
            {
                "_native_record_name": ":".join(child_scope),
                "_native_skip_cdm": True,
                "_native_umc_expanded": True,
            }
        )
        try:
            inputs = {pin: signal_map[handle] for pin, handle in child.inputs.items()}
            outputs = {pin: signal_map[handle] for pin, handle in child.outputs.items()}
        except KeyError:
            _record_attempt(state, scope, instance, ("child_signal_unresolved",))
            return False
        state.symbols.append(
            _clone_symbol(
                child,
                handle=state.next_symbol_handle,
                parent=instance.parent,
                inputs=inputs,
                outputs=outputs,
                params=params,
                extras=extras,
            )
        )
        state.next_symbol_handle -= 1
        for pins in (inputs, outputs):
            state.signum_priority.extend(pins[pin] for pin in sorted(pins))
    state.expanded_instances += 1
    _record_attempt(state, scope, instance, (), expanded=True)
    return True


def expand_plaintext_umcs(
    program: Program,
    *,
    source_path: Path,
    module_dirs: Iterable[str | Path],
    supported_smcs: frozenset[int],
    include_source_dir: bool = True,
) -> UmcExpansionResult:
    """Replace safely expandable SmC=155 instances with primitive symbols."""

    roots: list[Path] = [source_path.parent] if include_source_dir else []
    roots.extend(Path(path) for path in module_dirs)
    search_dirs = tuple(dict.fromkeys(path.absolute() for path in roots))
    next_handle = min((0, *program.symbols, *program.signals)) - 1
    symbols: dict[int, Symbol] = {}
    expanded_instances = 0
    boundary_signum_priority: list[int] = []
    internal_signum_priority: list[int] = []
    sig_prelude_handles: list[int] = []
    added_signals: dict[int, Signal] = {}
    attempts: list[UmcExpansionAttempt] = []
    outer_index = 0
    for symbol in program.symbols.values():
        if symbol.smc == 156:
            symbols[symbol.handle] = _clone_symbol(symbol)
            continue
        outer_index += 1
        if symbol.smc != 155:
            extras = dict(symbol.extras)
            extras.setdefault("_native_record_name", f"S-{outer_index}")
            symbols[symbol.handle] = _clone_symbol(symbol, extras=extras)
            boundary_signum_priority.extend(
                symbol.inputs[pin] for pin in sorted(symbol.inputs)
            )
            boundary_signum_priority.extend(
                symbol.outputs[pin] for pin in sorted(symbol.outputs)
            )
            continue
        trial = _ExpansionState(
            next_symbol_handle=next_handle,
            next_signal_handle=next_handle,
            symbols=[],
            signals={},
            signum_priority=[],
            sig_prelude_handles=[],
            attempts=[],
        )
        expansion_succeeded = _expand_instance(
            symbol,
            program,
            {handle: handle for handle in program.signals},
            search_dirs,
            supported_smcs,
            (f"S-{outer_index}",),
            trial,
            include_interface_priority=False,
            resolution_stack=(),
        )
        if not expansion_succeeded:
            # A nested success is discarded when a later sibling fails the top-level trial; report what was retained.
            attempts.extend(
                replace(
                    attempt,
                    expanded=False,
                    reasons=("rolled_back_with_parent",),
                )
                if attempt.expanded
                else attempt
                for attempt in trial.attempts
            )
            symbols[symbol.handle] = _clone_symbol(symbol)
            continue
        attempts.extend(trial.attempts)
        next_handle = min(trial.next_symbol_handle, trial.next_signal_handle)
        boundary_signum_priority.extend(
            symbol.inputs[pin] for pin in sorted(symbol.inputs)
        )
        boundary_signum_priority.extend(
            symbol.outputs[pin] for pin in sorted(symbol.outputs)
        )
        internal_signum_priority.extend(trial.signum_priority)
        sig_prelude_handles.extend(trial.sig_prelude_handles)
        added_signals.update(trial.signals)
        for child in trial.symbols:
            symbols[child.handle] = child
        expanded_instances += trial.expanded_instances

    signals = {
        handle: Signal(handle, signal.name, signal.sig_type)
        for handle, signal in program.signals.items()
    }
    signals.update(added_signals)
    for symbol in symbols.values():
        for pin, handle in symbol.inputs.items():
            if handle in signals:
                signals[handle].consumers.append((symbol.handle, pin))
        for pin, handle in symbol.outputs.items():
            if handle in signals:
                signals[handle].drivers.append((symbol.handle, pin))
    expanded_program = Program(
        path=program.path,
        raw=program.raw,
        header=dict(program.header),
        signals=signals,
        symbols=symbols,
        devices=dict(program.devices),
        ced_controls=list(program.ced_controls),
    )
    return UmcExpansionResult(
        expanded_program,
        expanded_instances,
        tuple((*boundary_signum_priority, *internal_signum_priority)),
        frozenset(sig_prelude_handles),
        tuple(attempts),
    )
