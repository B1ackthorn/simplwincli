from __future__ import annotations

import ast
from pathlib import Path
import re

import jsonschema
import pytest

from smw_parser.parse_smw import Program
from smw_parser.render_smw import Renderer
from smw_parser.semantic_ir import SemanticProgramIR
from smw_parser.trace_semantic import (
    SEMANTIC_TRACE_SCHEMA,
    TraceQueryError,
    load_trace_schema,
    select_seed,
    trace_semantic_program,
)


ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = ROOT / "src" / "smw_parser" / "trace_semantic.py"

_ALLOWED_IMPORT_ROOTS = {"__future__", "importlib", "json", "typing"}
_ALLOWED_RELATIVE_IMPORTS = {"semantic_ir"}


def _write(tmp_path: Path, name: str, raw: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(raw)
    return path


def _sg(handle: int, name: str, sig_type: str | None = None) -> bytes:
    type_field = f"SgTp={sig_type}\r\n".encode() if sig_type else b""
    return (
        b"[\r\nObjTp=Sg\r\nH=" + str(handle).encode() + b"\r\nNm="
        + name.encode() + b"\r\n" + type_field + b"]\r\n"
    )


def _sm(handle: int, name: str, pins: dict[str, int]) -> bytes:
    body = b"".join(
        f"{key}={value}\r\n".encode() for key, value in pins.items()
    )
    return (
        b"[\r\nObjTp=Sm\r\nH=" + str(handle).encode() + b"\r\nNm="
        + name.encode() + b"\r\n" + body + b"]\r\n"
    )


def _chain_fixture(tmp_path: Path) -> Path:
    raw = (
        _sg(1, "Seed")
        + _sg(2, "Mid1")
        + _sg(3, "Mid2")
        + _sg(4, "Tail")
        + _sm(100, "SymA", {"I1": 1, "O1": 2})
        + _sm(101, "SymB", {"I1": 2, "O1": 3})
        + _sm(102, "SymC", {"I1": 3, "O1": 4})
    )
    return _write(tmp_path, "chain.smw", raw)


def _cycle_fixture(tmp_path: Path) -> Path:
    raw = (
        _sg(1, "Seed")
        + _sg(2, "Loop")
        + _sm(100, "SymA", {"I1": 1, "O1": 2})
        + _sm(101, "SymB", {"I1": 2, "O1": 1})
    )
    return _write(tmp_path, "cycle.smw", raw)


def _branch_fixture(tmp_path: Path, n: int) -> Path:
    raw = _sg(1, "Seed")
    for i in range(n):
        raw += _sm(100 + i, f"Sym{i}", {"I1": 1})
    return _write(tmp_path, "branch.smw", raw)


def _dangling_fixture(tmp_path: Path) -> Path:
    raw = (
        _sg(1, "Seed")
        + _sg(2, "Resolved")
        + _sm(100, "SymA", {"I1": 1, "O1": 2, "O2": 9999})
    )
    return _write(tmp_path, "dangling.smw", raw)


def _duplicate_name_fixture(tmp_path: Path) -> Path:
    raw = _sg(10, "Dup") + _sg(3, "Dup") + _sg(1, "Other")
    return _write(tmp_path, "duplicate.smw", raw)


def _many_matches_fixture(tmp_path: Path, n: int) -> Path:
    raw = b"".join(_sg(i, f"Query{i}") for i in range(1, n + 1))
    return _write(tmp_path, "many.smw", raw)


def _ir(path: Path) -> SemanticProgramIR:
    return SemanticProgramIR.from_program(Program.load(path))


def _schema() -> dict:
    return load_trace_schema()


def _validate(value: dict) -> None:
    jsonschema.Draft202012Validator(_schema()).validate(value)


def test_module_imports_only_semantic_ir_and_stdlib() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in _ALLOWED_IMPORT_ROOTS, alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                assert node.module in _ALLOWED_RELATIVE_IMPORTS, node.module
            else:
                root = (node.module or "").split(".")[0]
                assert root in _ALLOWED_IMPORT_ROOTS, node.module


def test_module_never_names_forbidden_symbols() -> None:
    text = MODULE_PATH.read_text(encoding="utf-8")
    for forbidden in ("parse_smw", r"\bProgram\b", "RawBlock", "Renderer", "render_smw"):
        assert re.search(forbidden, text) is None, forbidden


def test_packaged_schema_is_loadable_and_matches_id() -> None:
    schema = _schema()
    assert schema["properties"]["schema_version"]["const"] == SEMANTIC_TRACE_SCHEMA


def test_select_seed_exact_substring_numeric_precedence(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    assert select_seed(ir, "Seed") == ("exact", [1])
    assert select_seed(ir, "id") == ("substring", [2, 3])
    assert select_seed(ir, "3") == ("handle", [3])
    assert select_seed(ir, "nope") is None


def test_select_seed_matches_renderer_for_single_and_substring_hits(
    tmp_path: Path,
) -> None:
    path = _chain_fixture(tmp_path)
    program = Program.load(path)
    ir = SemanticProgramIR.from_program(program)
    renderer = Renderer(program)
    for query in ("Seed", "Mid", "Tail", "2"):
        legacy = renderer.find_signals(query)
        canonical = select_seed(ir, query)
        assert canonical is not None
        assert canonical[1] == legacy, query


def test_exact_match_ordering_diverges_from_legacy_only_at_a_disclosed_boundary(
    tmp_path: Path,
) -> None:
    path = _duplicate_name_fixture(tmp_path)
    program = Program.load(path)
    ir = SemanticProgramIR.from_program(program)

    legacy_order = Renderer(program).find_signals("Dup")
    assert legacy_order == [10, 3], "raw encounter order: H=10 declared first"

    canonical = select_seed(ir, "Dup")
    assert canonical == ("exact", [3, 10]), "IR normalizes to ascending handle"

    assert legacy_order != canonical[1]


def test_ambiguous_alternatives_are_capped_and_flagged(tmp_path: Path) -> None:
    path = _many_matches_fixture(tmp_path, 15)
    ir = _ir(path)
    graph = trace_semantic_program(ir, query="Query", direction="forward")
    selection = graph["selection"]
    assert selection["match"] == "substring"
    assert selection["seed"] == 1
    assert len(selection["alternatives"]) == 10
    assert selection["alternatives_truncated"] is True
    assert [item["handle"] for item in selection["alternatives"]] == list(
        range(2, 12)
    )


def test_unmatched_query_raises_trace_query_error(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    with pytest.raises(TraceQueryError):
        trace_semantic_program(ir, query="does-not-exist")


def test_forward_direction_walks_signal_symbol_output_hops(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    graph = trace_semantic_program(
        ir, query="Seed", direction="forward", depth=2, max_branch=12
    )
    _validate(graph)
    assert graph["seed"] == 1
    assert {s["handle"]: s["depth"] for s in graph["signals"]} == {1: 0, 2: 1, 3: 2}
    assert {s["handle"] for s in graph["symbols"]} == {100, 101}
    assert (1, 100, "input", 1, "consumed-by") in {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in graph["edges"]
    }
    assert (2, 100, "output", 1, "driven-by") in {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in graph["edges"]
    }
    assert graph["truncation"]["depth_truncated"] is True


def test_backward_direction_walks_signal_symbol_input_hops(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    graph = trace_semantic_program(
        ir, query="Tail", direction="backward", depth=2, max_branch=12
    )
    _validate(graph)
    assert graph["seed"] == 4
    assert {s["handle"]: s["depth"] for s in graph["signals"]} == {4: 0, 3: 1, 2: 2}
    assert {s["handle"] for s in graph["symbols"]} == {102, 101}
    assert (4, 102, "output", 1, "driven-by") in {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in graph["edges"]
    }
    assert (3, 102, "input", 1, "consumed-by") in {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in graph["edges"]
    }


def test_both_direction_is_the_deterministic_union(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    forward = trace_semantic_program(ir, query="Mid1", direction="forward", depth=1)
    backward = trace_semantic_program(ir, query="Mid1", direction="backward", depth=1)
    both = trace_semantic_program(ir, query="Mid1", direction="both", depth=1)
    _validate(both)
    expected_signals = {s["handle"] for s in forward["signals"]} | {
        s["handle"] for s in backward["signals"]
    }
    expected_symbols = {s["handle"] for s in forward["symbols"]} | {
        s["handle"] for s in backward["symbols"]
    }
    expected_edges = {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in (*forward["edges"], *backward["edges"])
    }
    assert {s["handle"] for s in both["signals"]} == expected_signals
    assert {s["handle"] for s in both["symbols"]} == expected_symbols
    assert {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in both["edges"]
    } == expected_edges
    again = trace_semantic_program(ir, query="Mid1", direction="both", depth=1)
    assert again == both


def test_depth_zero_is_seed_only_and_disclosed_as_a_distinct_policy_from_the_legacy_text(
    tmp_path: Path,
) -> None:
    path = _chain_fixture(tmp_path)
    program = Program.load(path)
    ir = SemanticProgramIR.from_program(program)

    graph = trace_semantic_program(ir, query="Seed", direction="forward", depth=0)
    _validate(graph)
    assert graph["signals"] == [
        {
            "handle": 1,
            "name": "Seed",
            "signal_type": "digital",
            "role": "seed",
            "depth": 0,
            "revisited": False,
        }
    ]
    assert graph["symbols"] == []
    assert graph["edges"] == []
    assert graph["truncation"]["depth_reached"] == 0
    assert graph["truncation"]["depth_truncated"] is True

    legacy_depth0 = Renderer(program).trace(1, direction="forward", depth=0)
    legacy_depth1 = Renderer(program).trace(1, direction="forward", depth=1)
    assert legacy_depth0 == legacy_depth1
    assert any("SymA" in line for line in legacy_depth0)


def test_max_branch_truncates_fan_out_and_records_the_site(tmp_path: Path) -> None:
    path = _branch_fixture(tmp_path, 6)
    ir = _ir(path)
    graph = trace_semantic_program(
        ir, query="Seed", direction="forward", depth=1, max_branch=2
    )
    _validate(graph)
    assert len(graph["symbols"]) == 2
    assert graph["truncation"]["branch_truncated"] is True
    site = graph["truncation"]["sites"][0]
    assert site == {
        "node_kind": "signal",
        "handle": 1,
        "side": "consumers",
        "shown": 2,
        "total": 6,
    }


def test_cycles_are_recorded_as_revisits_not_infinite_or_duplicated(
    tmp_path: Path,
) -> None:
    path = _cycle_fixture(tmp_path)
    ir = _ir(path)
    graph = trace_semantic_program(
        ir, query="Seed", direction="forward", depth=4, max_branch=12
    )
    _validate(graph)
    assert graph["revisits"]["cycle_through_seed"] is True
    assert 1 in graph["revisits"]["signals"]
    assert len({s["handle"] for s in graph["signals"]}) == len(graph["signals"])
    assert len({s["handle"] for s in graph["symbols"]}) == len(graph["symbols"])


def test_dangling_bindings_never_fabricate_signal_nodes(tmp_path: Path) -> None:
    path = _dangling_fixture(tmp_path)
    ir = _ir(path)
    graph = trace_semantic_program(ir, query="Seed", direction="forward", depth=2)
    _validate(graph)
    handles = {s["handle"] for s in graph["signals"]}
    assert handles == {1, 2}
    assert 9999 not in handles
    edge_signals = {e["signal"] for e in graph["edges"]}
    assert 9999 not in edge_signals


def test_symbol_nodes_disclose_opaque_boundary_and_never_claim_proven_causality(
    tmp_path: Path,
) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    graph = trace_semantic_program(ir, query="Seed", direction="forward", depth=2)
    for symbol in graph["symbols"]:
        assert symbol["boundary"] == "opaque-executable"
        assert symbol["causal_semantics"] == "may-affect-all-outputs"
        assert symbol["opaque"] is True
        assert symbol["opaque_reason"]
    assert graph["propagation_semantics"] == "may-affect-across-opaque-executables"
    assert "causal" not in graph["propagation_semantics"].replace(
        "may-affect-across-opaque-executables", ""
    )
    assert graph["boundary"]["propagation"].startswith(
        "module input->output propagation is may-affect-all-outputs"
    )


def test_edges_are_sufficient_to_reconstruct_every_hop_unambiguously(
    tmp_path: Path,
) -> None:
    path = _chain_fixture(tmp_path)
    ir = _ir(path)
    graph = trace_semantic_program(
        ir, query="Seed", direction="forward", depth=3, max_branch=12
    )
    _validate(graph)

    expected_edges = set()
    symbol_index = {symbol.handle: symbol for symbol in ir.symbols}
    for symbol_handle in (100, 101, 102):
        symbol = symbol_index[symbol_handle]
        for binding in symbol.inputs:
            expected_edges.add(
                (binding.signal_handle, symbol_handle, "input", binding.pin, "consumed-by")
            )
        for binding in symbol.outputs:
            expected_edges.add(
                (binding.signal_handle, symbol_handle, "output", binding.pin, "driven-by")
            )
    actual_edges = {
        (e["signal"], e["symbol"], e["port"], e["pin"], e["relation"])
        for e in graph["edges"]
    }
    assert actual_edges == expected_edges

    seen_ports: dict[tuple[int, str, int], str] = {}
    for _signal, symbol, port, pin, relation in actual_edges:
        key = (symbol, port, pin)
        if key in seen_ports:
            assert seen_ports[key] == relation
        seen_ports[key] = relation
        expected_relation = "consumed-by" if port == "input" else "driven-by"
        assert relation == expected_relation


def test_model_and_source_identity_match_the_ir(tmp_path: Path) -> None:
    path = _chain_fixture(tmp_path)
    ir = _ir(path)
    graph = trace_semantic_program(ir, query="Seed")
    assert graph["model_sha256"] == ir.model_sha256
    assert graph["source_sha256"] == ir.source_sha256
    assert graph["source_format"] == ir.source_format
    assert graph["boundary_policy"] == "explicit-opaque-executable-boundaries/v1"


@pytest.mark.parametrize("direction", ["forward", "backward", "both"])
def test_schema_validates_across_all_directions_and_depths(
    tmp_path: Path, direction: str
) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    for depth in (0, 1, 2, 3, 8):
        graph = trace_semantic_program(
            ir, query="Seed", direction=direction, depth=depth, max_branch=4
        )
        _validate(graph)


def test_invalid_direction_and_bounds_are_rejected(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    with pytest.raises(ValueError, match="direction"):
        trace_semantic_program(ir, query="Seed", direction="sideways")
    with pytest.raises(ValueError, match="depth"):
        trace_semantic_program(ir, query="Seed", depth=-1)
    with pytest.raises(ValueError, match="max_branch"):
        trace_semantic_program(ir, query="Seed", max_branch=0)


def test_depth_and_max_branch_upper_bounds_are_enforced(tmp_path: Path) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    with pytest.raises(ValueError, match="depth"):
        trace_semantic_program(ir, query="Seed", depth=9)
    with pytest.raises(ValueError, match="max_branch"):
        trace_semantic_program(ir, query="Seed", max_branch=65)
    trace_semantic_program(ir, query="Seed", depth=8, max_branch=64)
    trace_semantic_program(ir, query="Seed", depth=0, max_branch=1)


def test_select_seed_rejects_numeric_looking_strings_int_cannot_parse(
    tmp_path: Path,
) -> None:
    ir = _ir(_chain_fixture(tmp_path))
    assert select_seed(ir, "--1") is None
    assert select_seed(ir, "²") is None
    with pytest.raises(TraceQueryError):
        trace_semantic_program(ir, query="--1")
    with pytest.raises(TraceQueryError):
        trace_semantic_program(ir, query="²")
