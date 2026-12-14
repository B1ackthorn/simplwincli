from __future__ import annotations

from importlib import resources
import json
from typing import Any

from .semantic_ir import BOUNDARY_POLICY, SemanticProgramIR

SEMANTIC_TRACE_SCHEMA = "simplwin.semantic-trace/v1"
PROPAGATION_SEMANTICS = "may-affect-across-opaque-executables"
_PROPAGATION_NOTE = (
    "module input->output propagation is may-affect-all-outputs, "
    "not proven causal"
)
_SCHEMA_RESOURCE = "semantic-trace-v1.schema.json"
_DIRECTIONS = ("forward", "backward", "both")
_MAX_ALTERNATIVES = 10

__all__ = [
    "SEMANTIC_TRACE_SCHEMA",
    "PROPAGATION_SEMANTICS",
    "TraceQueryError",
    "select_seed",
    "trace_semantic_program",
    "load_trace_schema",
]


class TraceQueryError(ValueError):
    """The signal query does not resolve to any signal in the IR."""


def load_trace_schema() -> dict[str, Any]:
    text = (
        resources.files("smw_parser")
        .joinpath("schemas", _SCHEMA_RESOURCE)
        .read_text(encoding="utf-8")
    )
    return json.loads(text)


def select_seed(
    ir: SemanticProgramIR, query: str
) -> tuple[str, list[int]] | None:
    """Match a signal name exactly before trying substrings in handle order or interpreting it as a handle."""

    exact = sorted(
        signal.handle for signal in ir.signals if signal.name == query
    )
    if exact:
        return "exact", exact
    lowered = query.lower()
    substring = sorted(
        signal.handle
        for signal in ir.signals
        if lowered in signal.name.lower()
    )
    if substring:
        return "substring", substring
    if query.lstrip("-").isdigit():
        try:
            handle = int(query)
        except ValueError:
            # str.isdigit() accepts strings int() rejects ("--1", "²").
            return None
        if any(signal.handle == handle for signal in ir.signals):
            return "handle", [handle]
    return None


def trace_semantic_program(
    ir: SemanticProgramIR,
    *,
    query: str,
    direction: str = "forward",
    depth: int = 2,
    max_branch: int = 12,
) -> dict[str, Any]:
    if direction not in _DIRECTIONS:
        raise ValueError("direction must be forward, backward, or both")
    if not 0 <= depth <= 8:
        raise ValueError("depth must be from 0 to 8")
    if not 1 <= max_branch <= 64:
        raise ValueError("max_branch must be from 1 to 64")

    selection = select_seed(ir, query)
    if selection is None:
        raise TraceQueryError(f"no signal matching {query!r}")
    match_kind, handles = selection
    seed = handles[0]

    signal_index = {signal.handle: signal for signal in ir.signals}
    symbol_index = {symbol.handle: symbol for symbol in ir.symbols}

    signal_depth: dict[int, int] = {seed: 0}
    symbol_nodes: set[int] = set()
    edges: set[tuple[int, int, str, int, str]] = set()
    revisited_signals: set[int] = set()
    revisited_symbols: set[int] = set()
    sites: set[tuple[str, int, str, int, int]] = set()

    def ensure_signal(handle: int, level: int) -> None:
        current = signal_depth.get(handle)
        if current is None or level < current:
            signal_depth[handle] = level

    def walk(forward: bool) -> bool:
        visited: set[int] = {seed}
        expanded: set[int] = set()
        frontier = [seed]
        for level in range(depth):
            following: list[int] = []
            for signal_handle in frontier:
                signal = signal_index[signal_handle]
                refs = signal.consumers if forward else signal.drivers
                near = sorted((ref.symbol_handle, ref.pin) for ref in refs)
                window = near[:max_branch]
                # A hand-built IR can hold a dangling symbol ref; count it so "shown" stays truthful.
                shown = sum(
                    1 for symbol_handle, _pin in window if symbol_handle in symbol_index
                )
                if len(near) > max_branch or shown < len(window):
                    sites.add(
                        (
                            "signal",
                            signal_handle,
                            "consumers" if forward else "drivers",
                            shown,
                            len(near),
                        )
                    )
                near_port = "input" if forward else "output"
                near_relation = "consumed-by" if forward else "driven-by"
                for symbol_handle, pin in window:
                    symbol = symbol_index.get(symbol_handle)
                    if symbol is None:
                        continue
                    symbol_nodes.add(symbol_handle)
                    edges.add(
                        (
                            signal_handle,
                            symbol_handle,
                            near_port,
                            pin,
                            near_relation,
                        )
                    )
                    if symbol_handle in expanded:
                        revisited_symbols.add(symbol_handle)
                        continue
                    expanded.add(symbol_handle)
                    far = symbol.outputs if forward else symbol.inputs
                    onward = sorted(
                        (binding.pin, binding.signal_handle)
                        for binding in far
                        if binding.resolution == "resolved"
                        and binding.signal_handle in signal_index
                    )
                    if len(onward) > max_branch:
                        sites.add(
                            (
                                "symbol",
                                symbol_handle,
                                "outputs" if forward else "inputs",
                                max_branch,
                                len(onward),
                            )
                        )
                    far_port = "output" if forward else "input"
                    far_relation = "driven-by" if forward else "consumed-by"
                    for far_pin, target in onward[:max_branch]:
                        edges.add(
                            (
                                target,
                                symbol_handle,
                                far_port,
                                far_pin,
                                far_relation,
                            )
                        )
                        ensure_signal(target, level + 1)
                        if target in visited:
                            revisited_signals.add(target)
                            continue
                        visited.add(target)
                        following.append(target)
            frontier = following
            if not frontier:
                break
        return any(
            (signal_index[handle].consumers if forward else signal_index[handle].drivers)
            for handle in frontier
        )

    depth_truncated = False
    if direction in ("backward", "both"):
        depth_truncated |= walk(forward=False)
    if direction in ("forward", "both"):
        depth_truncated |= walk(forward=True)

    signals_out = [
        {
            "handle": handle,
            "name": signal_index[handle].name,
            "signal_type": signal_index[handle].signal_type,
            "role": "seed" if handle == seed else "visited",
            "depth": signal_depth[handle],
            "revisited": handle in revisited_signals,
        }
        for handle in sorted(signal_depth)
    ]

    boundary_counts: dict[str, int] = {}
    symbols_out = []
    for handle in sorted(symbol_nodes):
        symbol = symbol_index[handle]
        boundary_counts[symbol.boundary] = (
            boundary_counts.get(symbol.boundary, 0) + 1
        )
        symbols_out.append(
            {
                "handle": handle,
                "name": symbol.name,
                "carriage": symbol.carriage,
                "boundary": symbol.boundary,
                "causal_semantics": symbol.causal_semantics,
                "opaque": symbol.boundary == "opaque-executable",
                "opaque_reason": symbol.opaque_reason,
                "revisited": handle in revisited_symbols,
            }
        )

    edges_out = [
        {
            "signal": signal_handle,
            "symbol": symbol_handle,
            "port": port,
            "pin": pin,
            "relation": relation,
        }
        for signal_handle, symbol_handle, port, pin, relation in sorted(edges)
    ]

    sites_out = [
        {
            "node_kind": node_kind,
            "handle": handle,
            "side": side,
            "shown": shown,
            "total": total,
        }
        for node_kind, handle, side, shown, total in sorted(sites)
    ]

    alternatives = handles[1 : 1 + _MAX_ALTERNATIVES]
    depth_reached = max(signal_depth.values(), default=0)

    return {
        "schema_version": SEMANTIC_TRACE_SCHEMA,
        "source_format": ir.source_format,
        "source_sha256": ir.source_sha256,
        "model_sha256": ir.model_sha256,
        "boundary_policy": BOUNDARY_POLICY,
        "propagation_semantics": PROPAGATION_SEMANTICS,
        "query": query,
        "direction": direction,
        "depth": depth,
        "max_branch": max_branch,
        "seed": seed,
        "selection": {
            "match": match_kind,
            "seed": seed,
            "alternatives": [
                {
                    "handle": handle,
                    "name": signal_index[handle].name,
                    "signal_type": signal_index[handle].signal_type,
                }
                for handle in alternatives
            ],
            "alternatives_truncated": len(handles) > 1 + _MAX_ALTERNATIVES,
        },
        "signals": signals_out,
        "symbols": symbols_out,
        "edges": edges_out,
        "boundary": {
            "policy": BOUNDARY_POLICY,
            "opaque_symbols": boundary_counts.get("opaque-executable", 0),
            "counts": dict(sorted(boundary_counts.items())),
            "propagation": _PROPAGATION_NOTE,
        },
        "truncation": {
            "depth": depth,
            "depth_reached": depth_reached,
            "depth_truncated": depth_truncated,
            "max_branch": max_branch,
            "branch_truncated": bool(sites),
            "sites": sites_out,
        },
        "revisits": {
            "signals": sorted(revisited_signals),
            "symbols": sorted(revisited_symbols),
            # A revisited node may be shared by two paths without either path returning to the seed.
            "cycle_through_seed": seed in revisited_signals,
        },
        "counts": {
            "signals": len(signals_out),
            "symbols": len(symbols_out),
            "edges": len(edges_out),
        },
    }
