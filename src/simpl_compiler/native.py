"""Emit complete native artifacts only for the oracle-backed SIMPL subset."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence as _SequenceABC
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import operator
from pathlib import Path
import struct
import time
from typing import Any, Iterable, Mapping, Sequence
import zipfile
import zlib

from simpl_compiler.codegen.bin_gen import (
    EXTENT_RECORD_SMC,
    TimedDigitalPrimitive,
    program_bin,
    program_from_parsed_smw,
)
from smw_parser.parse_smw import Program, Signal, Symbol
from smw_parser.semantic_ir import (
    BOUNDARY_POLICY,
    RECORD_DIGEST_ALGORITHM,
    SEMANTIC_IR_SCHEMA,
    SemanticProgramIR,
)
from . import cosign
from .result import CompileResult, UnsupportedProgram, write_result as write_result
from .closure import ClosureIssue, DocumentClosure, analyze_document_closure
from .exact_device_prefix import (
    EXACT_PREFIX_RECORD_SMCS,
    match_exact_smc7051_prefix,
)
from .exact_smc633 import EXACT_SMC633_RECORD_SMCS, match_exact_smc633
from .exact_smc6973 import EXACT_SMC6973_RECORD_SMCS, match_exact_smc6973
from .exact_smc6972 import match_exact_smc6972
from .exact_smc7052 import children as exact_children
from .exact_smc7052 import match_exact_smc7052
from .exact_smc2942 import match_exact_smc2942
from .exact_lateral_base import match_exact_lateral_base
from .ir_selection import (
    CONTAINER_SMCS,
    SUPPORTED_RECORD_SMCS,
    TRUTH_TABLE_SMCS,
    IRSelection,
    cross_check_closure,
    reconcile_selection,
    select_families,
)
from .shape_profile import NATIVE_SHAPE_PROFILE as _NATIVE_SHAPE_PROFILE
from .umc_expand import UmcExpansionAttempt, expand_plaintext_umcs


SIG_HEADER = b"[LOGOSSIG001.000]"
RESERVED_SIGNAL_COUNT = 32
ROUTE_HEADER = struct.pack("<II", 0x8009, 0)
ROUTE_TYPE = {"digital": 5, "analog": 0x105, "serial": 0x205}
SIG_TYPE_LOW = {"digital": 0, "analog": 1, "serial": 2}


@dataclass(frozen=True)
class Finding:
    code: str
    detail: str
    symbol_handle: int | None = None
    smc: int | None = None
    signal_handle: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            key: value
            for key, value in (
                ("code", self.code),
                ("detail", self.detail),
                ("symbol_handle", self.symbol_handle),
                ("smc", self.smc),
                ("signal_handle", self.signal_handle),
            )
            if value is not None
        }


def _map_closure_issue(issue: ClosureIssue) -> Finding:
    return Finding(f"whole_document_{issue.code}", issue.detail)


_INDEX_STOP_OMITTED = object()


class _FindingsView(_SequenceABC):
    """Map closure issues lazily to avoid allocating a duplicate finding for every issue."""

    __slots__ = ("_closure_issues", "_native")

    def __init__(
        self,
        closure_issues: tuple[ClosureIssue, ...],
        native: tuple[Finding, ...],
    ) -> None:
        self._closure_issues = closure_issues
        self._native = native

    def __setattr__(self, name: str, value: object) -> None:
        if name in self.__slots__ and hasattr(self, name):
            raise AttributeError("_FindingsView is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise AttributeError("_FindingsView is immutable")

    def _at(self, position: int) -> Finding:
        closure_len = len(self._closure_issues)
        if position < closure_len:
            return _map_closure_issue(self._closure_issues[position])
        return self._native[position - closure_len]

    def __len__(self) -> int:
        return len(self._closure_issues) + len(self._native)

    def __getitem__(self, index: int | slice) -> Any:
        length = len(self)
        if isinstance(index, slice):
            start, stop, step = index.indices(length)
            return tuple(self._at(i) for i in range(start, stop, step))
        try:
            position = operator.index(index)
        except TypeError:
            raise TypeError(
                "_FindingsView indices must be integers or slices, "
                f"not {type(index).__name__}"
            ) from None
        position = position + length if position < 0 else position
        if not 0 <= position < length:
            raise IndexError("_FindingsView index out of range")
        return self._at(position)

    def __iter__(self):
        for issue in self._closure_issues:
            yield _map_closure_issue(issue)
        yield from self._native

    def count(self, value: object, /) -> int:
        return sum(1 for item in self if item == value)

    def index(
        self,
        value: object,
        start: object = 0,
        stop: object = _INDEX_STOP_OMITTED,
        /,
    ) -> int:
        length = len(self)
        start_index = operator.index(start)
        stop_index = length if stop is _INDEX_STOP_OMITTED else operator.index(stop)
        begin, end, _ = slice(start_index, stop_index).indices(length)
        for position in range(begin, end):
            if self._at(position) == value:
                return position
        raise ValueError("tuple.index(x): x not in tuple")

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _FindingsView):
            return tuple(self) == tuple(other)
        if isinstance(other, tuple):
            return tuple(self) == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash(tuple(self))

    def __repr__(self) -> str:
        return (
            f"<_FindingsView closure_issues={len(self._closure_issues)} "
            f"native={len(self._native)}>"
        )

    def __reduce__(self):
        return (_FindingsView, (self._closure_issues, self._native))


@dataclass(frozen=True)
class SignalBinding:
    handle: int
    name: str
    signal_type: str
    signum: int
    type_marker: int
    consumer_count: int


@dataclass(frozen=True)
class HiddenSignal:
    signum: int
    signal_type: str
    consumer_count: int
    purpose: str


UMC_EXPANSION_PREFLIGHT_SCHEMA = "simpl-compiler.umc-expansion-preflight/v1"


def _umc_expansion_preflight(attempts: Sequence[UmcExpansionAttempt]) -> dict[str, Any]:
    """Count expansion attempts using bounded reasons that reveal no module names."""

    top_level = sum(1 for attempt in attempts if len(attempt.scope) == 1)
    expanded = sum(1 for attempt in attempts if attempt.expanded)
    blocked_attempts = [attempt for attempt in attempts if not attempt.expanded]
    reason_counts: Counter[str] = Counter()
    reason_set_counts: Counter[str] = Counter()
    digest_blocked_counts: Counter[str] = Counter()
    for attempt in blocked_attempts:
        reason_counts.update(attempt.reasons)
        reason_set_counts["+".join(attempt.reasons)] += 1
        if attempt.module_identity_digest is not None:
            digest_blocked_counts[attempt.module_identity_digest] += 1
    return {
        "schema_version": UMC_EXPANSION_PREFLIGHT_SCHEMA,
        "top_level_attempts": top_level,
        "total_attempts": len(attempts),
        "expanded_attempts": expanded,
        "blocked_attempts": len(blocked_attempts),
        "reason_counts": dict(sorted(reason_counts.items())),
        "reason_set_counts": dict(sorted(reason_set_counts.items())),
        "blocked_module_identities": dict(sorted(digest_blocked_counts.items())),
    }


@dataclass
class Analysis:
    source_path: Path
    program: Program
    # Expansion normalizes extras, so the independent co-signer needs the pre-expansion parse.
    source_program: Program
    record_symbols: tuple[Symbol, ...]
    record_index_by_handle: dict[int, int]
    signum_by_handle: dict[int, int]
    visible_signals: tuple[SignalBinding, ...]
    hidden_signals: tuple[HiddenSignal, ...]
    findings: Sequence[Finding]
    document_closure: DocumentClosure
    semantic_ir_sha256: str
    semantic_ir_source_sha256: str
    semantic_ir_boundary_counts: Mapping[str, int]
    ir_selection: IRSelection
    parse_ms: float
    expanded_umc_instances: int = 0
    sig_prelude_signums: frozenset[int] = frozenset()
    umc_attempts: tuple[UmcExpansionAttempt, ...] = ()

    @property
    def number_signals(self) -> int:
        return (
            RESERVED_SIGNAL_COUNT + len(self.visible_signals) + len(self.hidden_signals)
        )

    def report(self, *, max_details: int = 100) -> dict[str, Any]:
        view = self.findings
        if isinstance(view, _FindingsView):
            native: Sequence[Finding] = view._native
            finding_counts = Counter(
                f"whole_document_{issue.code}"
                for issue in self.document_closure.issues
            )
            finding_counts.update(finding.code for finding in native)
        else:
            native = view
            finding_counts = Counter(finding.code for finding in view)
        oracle_queue_by_smc = Counter(
            finding.smc for finding in native if finding.smc is not None
        )
        unsupported_by_smc = Counter(
            finding.smc
            for finding in native
            if finding.code == "unsupported_smc" and finding.smc is not None
        )
        return {
            "schema_version": "simpl-compiler.analysis/v1",
            "source": str(self.source_path),
            "native_runtime": True,
            "proprietary_binary_dependencies": [],
            "supported": not view,
            "parse_ms": round(self.parse_ms, 3),
            "source_counts": {
                "symbols": len(self.program.symbols),
                "signals": len(self.program.signals),
                "devices": len(self.program.devices),
            },
            "whole_document_closure": self.document_closure.to_dict(
                max_issues=max_details
            ),
            "semantic_ir": {
                "schema_version": SEMANTIC_IR_SCHEMA,
                "model_sha256": self.semantic_ir_sha256,
                "boundary_policy": BOUNDARY_POLICY,
                "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
                "boundary_counts": dict(sorted(self.semantic_ir_boundary_counts.items())),
            },
            "ir_selection": self.ir_selection.to_dict(),
            "compiled_counts": {
                "records": 1 + len(self.record_symbols),
                "visible_signals": len(self.visible_signals),
                "hidden_signals": len(self.hidden_signals),
                "number_signals": self.number_signals,
                "expanded_umc_instances": self.expanded_umc_instances,
            },
            "finding_counts": dict(sorted(finding_counts.items())),
            "umc_expansion_preflight": _umc_expansion_preflight(self.umc_attempts),
            "unsupported_smcs": {
                str(smc): count for smc, count in sorted(unsupported_by_smc.items())
            },
            "oracle_queue_by_smc": {
                str(smc): count for smc, count in sorted(oracle_queue_by_smc.items())
            },
            "findings": [finding.to_dict() for finding in view[:max_details]],
            "findings_truncated": max(0, len(view) - max_details),
        }


def _shape_signature(
    symbol: Symbol,
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    return (
        tuple(sorted(symbol.inputs)),
        tuple(sorted(symbol.outputs)),
        tuple(sorted(symbol.params)),
    )


_DECLARED_FAMILY_CONTRACTS = {
    12: {
        shape: {
            "n1I": 2,
            "n1O": 2,
            "mI": 2,
            "mO": 2,
            "tO": 2,
            "CF": 2,
            "ObjVer": 1,
        }
        for shape in _NATIVE_SHAPE_PROFILE[12]
    },
    99: {
        ((1,), (1,), ()): {
            "n1I": 1,
            "n1O": 1,
            "mI": 1,
            "mO": 1,
            "tO": 1,
            "CF": 2,
            "ObjVer": 1,
        },
        ((1,), (1, 2, 3, 4, 5, 6), ()): {
            "n1I": 1,
            "n1O": 6,
            "mI": 1,
            "mO": 6,
            "tO": 6,
            "CF": 2,
            "ObjVer": 1,
        },
    },
}


def _signal_marker(signal: Signal, program: Program) -> int:
    low = SIG_TYPE_LOW[signal.sig_type]
    if not signal.drivers:
        if signal.sig_type != "digital" and any(
            program.symbols[symbol_handle].smc == 56
            for symbol_handle, _ in signal.consumers
            if symbol_handle in program.symbols
        ):
            return 0x400 | low
        return low
    driver = program.symbols[signal.drivers[0][0]]
    if driver.smc == 56:
        return (0x100 if signal.sig_type == "digital" else 0x700) | low
    if driver.smc in {23, 32}:
        return 0x700 | low
    if driver.smc in {20, 50, 74, 98, 99}:
        return 0x300 | low
    return 0x100 | low


def _declared_pin_count_mismatch(symbol: Symbol) -> str | None:
    """NOR and Debounce distinguish true 1x1 declarations from partially wired 2-pin forms."""

    if symbol.smc not in {4, 50, 56}:
        return None
    expected = {
        "n1I": len(symbol.inputs),
        "mI": len(symbol.inputs),
        "n1O": len(symbol.outputs),
        "mO": len(symbol.outputs),
        "tO": len(symbol.outputs),
    }
    mismatches = []
    for key, wanted in expected.items():
        raw = symbol.extras.get(key)
        if raw is None:
            continue
        try:
            actual = int(raw)
        except (TypeError, ValueError):
            mismatches.append(f"{key}={raw!r} is not an integer")
            continue
        if actual != wanted:
            mismatches.append(f"{key}={actual}, wired={wanted}")
    return "; ".join(mismatches) or None


def _declared_pin_range_mismatch(symbol: Symbol) -> str | None:
    """Pulse Stretcher admits sparse outputs; the range check still excludes out-of-bounds pins."""

    if symbol.smc not in {11, 32, 98}:
        return None
    groups = (
        ("n1I", symbol.inputs),
        ("mI", symbol.inputs),
        ("n1O", symbol.outputs),
        ("mO", symbol.outputs),
        ("tO", symbol.outputs),
        ("mP", symbol.params),
    )
    mismatches: list[str] = []
    for key, pins in groups:
        raw = symbol.extras.get(key)
        if raw is None or not pins:
            continue
        try:
            declared = int(raw)
        except (TypeError, ValueError):
            mismatches.append(f"{key}={raw!r} is not an integer")
            continue
        highest = max(pins)
        if highest > declared:
            mismatches.append(f"{key}={declared}, highest wired pin={highest}")
    return "; ".join(mismatches) or None


def _declared_family_contract_mismatch(symbol: Symbol) -> str | None:
    """A sparse Set/Reset Latch still declares two inputs and two outputs."""

    declarations = _DECLARED_FAMILY_CONTRACTS.get(symbol.smc)
    if declarations is None:
        return None
    expected = declarations.get(_shape_signature(symbol))
    if expected is None:
        return None
    mismatches: list[str] = []
    for key, wanted in expected.items():
        raw = symbol.extras.get(key)
        if raw is None:
            mismatches.append(f"{key} is absent, expected {wanted}")
            continue
        try:
            actual = int(raw)
        except (TypeError, ValueError):
            mismatches.append(f"{key}={raw!r} is not an integer")
            continue
        if actual != wanted:
            mismatches.append(f"{key}={actual}, expected={wanted}")
    return "; ".join(mismatches) or None


def _missing_required_parameters(symbol: Symbol) -> str | None:
    """The vendor compiler rejects omitted instance parameters for the admitted timing and analog records."""

    if symbol.smc in EXTENT_RECORD_SMC:
        return None if set(symbol.params) == {1} else "kind 213/214 requires exactly P1"
    raw_count = symbol.extras.get("mP")
    if raw_count is None:
        input_pins, output_pins, _parameter_pins = _shape_signature(symbol)
        candidates = {
            parameter_pins
            for valid_inputs, valid_outputs, parameter_pins in _NATIVE_SHAPE_PROFILE[
                symbol.smc
            ]
            if valid_inputs == input_pins and valid_outputs == output_pins
        }
        if len(candidates) != 1:
            return None
        required = next(iter(candidates))
        if not required:
            return None
        missing = [pin for pin in required if pin not in symbol.params]
        prefix = "mP is absent; the proven input/output shape"
    else:
        try:
            count = int(raw_count)
        except (TypeError, ValueError):
            return f"mP={raw_count!r} is not an integer"
        if count < 0:
            return f"mP={count} is negative"
        missing = [pin for pin in range(1, count + 1) if pin not in symbol.params]
        prefix = f"mP={count}"
    if not missing:
        return None
    rendered = ", ".join(f"P{pin}" for pin in missing[:20])
    if len(missing) > 20:
        rendered += f", ... ({len(missing) - 20} more)"
    return f"{prefix} requires explicit instance parameter(s): {rendered}"


def _has_smc56_endpoint(signal: Signal, program: Program) -> bool:
    endpoints = (*signal.drivers, *signal.consumers)
    return any(
        symbol_handle in program.symbols and program.symbols[symbol_handle].smc == 56
        for symbol_handle, _ in endpoints
    )


def analyze_smw(
    path: str | Path,
    *,
    module_dirs: Iterable[str | Path] = (),
    allow_source_modules: bool = True,
) -> Analysis:
    source_path = Path(path).resolve(strict=True)
    started = time.perf_counter()
    source_program = Program.load(source_path)
    document_closure = analyze_document_closure(source_program, source_path)
    semantic_ir = SemanticProgramIR.from_program(source_program)
    semantic_summary = semantic_ir.summary()
    source_exact_lateral = match_exact_lateral_base(source_program)
    source_exact_lateral_handles = (
        frozenset(
            record.symbol.handle for record in source_exact_lateral.admission.records
        )
        if source_exact_lateral.admission is not None
        else frozenset()
    )
    source_exact_7052 = match_exact_smc7052(source_program)
    source_exact_6972 = match_exact_smc6972(source_program)
    source_exact_2942 = match_exact_smc2942(source_program)
    source_exact_chain_handles = frozenset(
        symbol.handle
        for match in (source_exact_7052, source_exact_6972, source_exact_2942)
        if match.admission is not None
        for symbol in match.admission.record_symbols
    )
    source_suppressed_2942 = (
        frozenset(symbol.handle for symbol in source_exact_2942.admission.suppressed)
        if source_exact_2942.admission is not None
        else frozenset()
    )
    ir_selection = select_families(
        semantic_ir,
        exact_supported_handles=source_exact_lateral_handles | source_exact_chain_handles,
        exact_structural_handles=source_suppressed_2942,
    )
    cross_check_closure(
        ir_selection,
        closure_source_sha256=document_closure.source_sha256,
        closure_block_count=sum(document_closure.object_counts.values()),
    )
    expansion = expand_plaintext_umcs(
        source_program,
        source_path=source_path,
        module_dirs=module_dirs,
        supported_smcs=SUPPORTED_RECORD_SMCS,
        include_source_dir=allow_source_modules,
    )
    program = expansion.program
    parse_ms = (time.perf_counter() - started) * 1000
    findings: list[Finding] = []

    exact_prefix = match_exact_smc7051_prefix(program)
    exact_smc633 = match_exact_smc633(program)
    exact_smc6973 = match_exact_smc6973(program)
    exact_smc7052 = match_exact_smc7052(program)
    exact_smc6972 = match_exact_smc6972(program)
    exact_smc2942 = match_exact_smc2942(program)
    exact_lateral = match_exact_lateral_base(program)
    exact_lateral_handles = (
        frozenset(record.symbol.handle for record in exact_lateral.admission.records)
        if exact_lateral.admission is not None
        else frozenset()
    )
    exact_prefix_symbols = (
        exact_prefix.admission.record_symbols
        if exact_prefix.admission is not None
        else ()
    )
    exact_lateral_symbols = (
        exact_lateral.admission.record_symbols
        if exact_lateral.admission is not None
        else ()
    )
    exact_smc7052_symbols = (
        exact_smc7052.admission.record_symbols
        if exact_smc7052.admission is not None
        else ()
    )
    exact_smc6972_symbols = (
        exact_smc6972.admission.record_symbols
        if exact_smc6972.admission is not None
        else ()
    )
    exact_smc2942_symbols = (
        exact_smc2942.admission.record_symbols
        if exact_smc2942.admission is not None
        else ()
    )
    suppressed_smc2942_handles = (
        frozenset(symbol.handle for symbol in exact_smc2942.admission.suppressed)
        if exact_smc2942.admission is not None
        else frozenset()
    )
    exact_record_handles = frozenset(
        symbol.handle
        for symbol in (
            *exact_prefix_symbols,
            *exact_smc7052_symbols,
            *exact_lateral_symbols,
            *exact_smc6972_symbols,
            *exact_smc2942_symbols,
        )
    ) | frozenset(
        record.symbol.handle
        for match in (exact_smc633, exact_smc6973)
        if match.admission is not None
        for record in match.admission.records
    )
    if exact_prefix.reasons:
        detail = "exact retained prefix refused: " + ", ".join(exact_prefix.reasons)
        for handle in sorted(exact_prefix.candidate_handles):
            symbol = program.symbols[handle]
            findings.append(
                Finding(
                    "unvalidated_exact_device_prefix",
                    detail,
                    symbol_handle=handle,
                    smc=symbol.smc,
                )
            )
    if exact_smc633.reasons:
        detail = "exact retained SmC633 refused: " + ", ".join(exact_smc633.reasons)
        for handle in sorted(exact_smc633.candidate_handles):
            findings.append(
                Finding(
                    "unvalidated_exact_smc633",
                    detail,
                    symbol_handle=handle,
                    smc=633,
                )
            )
    if exact_smc6973.reasons:
        detail = "exact retained SmC6973 refused: " + ", ".join(exact_smc6973.reasons)
        for handle in sorted(exact_smc6973.candidate_handles):
            findings.append(
                Finding(
                    "unvalidated_exact_smc6973",
                    detail,
                    symbol_handle=handle,
                    smc=6973,
                )
            )
    if exact_lateral.reasons:
        detail = "exact retained lateral base refused: " + ", ".join(
            exact_lateral.reasons
        )
        for handle in sorted(exact_lateral.candidate_handles):
            symbol = program.symbols[handle]
            findings.append(
                Finding(
                    "unvalidated_exact_lateral_base",
                    detail,
                    symbol_handle=handle,
                    smc=symbol.smc,
                )
            )
    for match, code, label in (
        (exact_smc7052, "unvalidated_exact_smc7052", "SmC7052"),
        (exact_smc6972, "unvalidated_exact_smc6972", "SmC6972"),
        (exact_smc2942, "unvalidated_exact_smc2942", "SmC2942"),
    ):
        if match.reasons:
            detail = f"exact retained {label} refused: " + ", ".join(match.reasons)
            for handle in sorted(match.candidate_handles):
                symbol = program.symbols[handle]
                findings.append(Finding(code, detail, symbol_handle=handle, smc=symbol.smc))

    target_chain_symbols: list[Symbol] = []
    if exact_smc7052.admission is not None:
        carrier = exact_smc7052.admission.carrier
        owned = exact_children(program, carrier)
        target_handles = frozenset(
            symbol.handle for symbol in (*exact_smc6972_symbols, *exact_smc2942_symbols)
        ) | frozenset(
            record.symbol.handle
            for match in (exact_smc633, exact_smc6973)
            if match.admission is not None
            for record in match.admission.records
        )

        def append_admitted_preorder(symbol: Symbol) -> None:
            if symbol.handle in target_handles:
                target_chain_symbols.append(symbol)
            descendants = exact_children(program, symbol)
            if descendants is not None:
                for descendant in descendants:
                    append_admitted_preorder(descendant)

        for branch in owned[8:11] if owned is not None else ():
            append_admitted_preorder(branch)

    record_symbols: list[Symbol] = []
    ordered_symbols = (
        (
            *exact_prefix_symbols,
            *exact_smc7052_symbols,
            *exact_lateral_symbols,
            *target_chain_symbols,
            *(
                symbol
                for symbol in program.symbols.values()
                if symbol.handle not in exact_record_handles
            ),
        )
        if exact_record_handles
        else tuple(program.symbols.values())
    )
    for symbol in ordered_symbols:
        if symbol.handle in suppressed_smc2942_handles:
            continue
        if symbol.smc in CONTAINER_SMCS:
            continue
        if symbol.handle not in exact_record_handles and symbol.smc not in (
            SUPPORTED_RECORD_SMCS
            | TRUTH_TABLE_SMCS
            | EXACT_PREFIX_RECORD_SMCS
            | EXACT_SMC633_RECORD_SMCS
            | EXACT_SMC6973_RECORD_SMCS
        ):
            findings.append(
                Finding(
                    "unsupported_smc",
                    f"no oracle-backed record encoder for {symbol.name!r}",
                    symbol_handle=symbol.handle,
                    smc=symbol.smc,
                )
            )
            continue
        record_symbols.append(symbol)
        if symbol.handle in exact_lateral_handles or symbol.smc in (
            EXACT_PREFIX_RECORD_SMCS
            | EXACT_SMC633_RECORD_SMCS
            | EXACT_SMC6973_RECORD_SMCS
        ) or symbol.handle in exact_record_handles:
            continue
        shape = _shape_signature(symbol)
        missing_parameters = _missing_required_parameters(symbol)
        declared_mismatch = (
            _declared_family_contract_mismatch(symbol)
            or _declared_pin_count_mismatch(symbol)
            or _declared_pin_range_mismatch(symbol)
        )
        if missing_parameters:
            findings.append(
                Finding(
                    "missing_required_parameter",
                    missing_parameters,
                    symbol_handle=symbol.handle,
                    smc=symbol.smc,
                )
            )
        elif declared_mismatch:
            findings.append(
                Finding(
                    "declared_pin_shape_mismatch",
                    declared_mismatch,
                    symbol_handle=symbol.handle,
                    smc=symbol.smc,
                )
            )
        elif (
            symbol.smc not in TRUTH_TABLE_SMCS
            and symbol.smc not in EXTENT_RECORD_SMC
            and shape not in _NATIVE_SHAPE_PROFILE[symbol.smc]
        ):
            findings.append(
                Finding(
                    "unvalidated_pin_shape",
                    "inputs/outputs/parameters "
                    f"{shape!r} are not in the fixture corpus",
                    symbol_handle=symbol.handle,
                    smc=symbol.smc,
                )
            )
        if (
            any(not value.strip() for value in symbol.params.values())
            and symbol.smc != 43
        ):
            findings.append(
                Finding(
                    "unvalidated_blank_parameter",
                    "blank literal parameter is only proven for Clock Driver",
                    symbol_handle=symbol.handle,
                    smc=symbol.smc,
                )
            )

    record_index_by_handle = {
        symbol.handle: index for index, symbol in enumerate(record_symbols, start=1)
    }
    if exact_smc633.admission is not None:
        for record in exact_smc633.admission.records:
            if record.parent.handle not in record_index_by_handle:
                findings.append(
                    Finding(
                        "exact_parent_record_unavailable",
                        "exact SmC633 requires its native SmC6972 parent index",
                        symbol_handle=record.symbol.handle,
                        smc=record.symbol.smc,
                    )
                )
    if exact_smc6973.admission is not None:
        for record in exact_smc6973.admission.records:
            if record.parent.handle not in record_index_by_handle:
                findings.append(
                    Finding(
                        "exact_parent_record_unavailable",
                        "exact SmC6973 requires its native SmC6972 parent index",
                        symbol_handle=record.symbol.handle,
                        smc=record.symbol.smc,
                    )
                )
    if exact_lateral.admission is not None:
        for record in exact_lateral.admission.records:
            if record.parent.handle not in record_index_by_handle:
                findings.append(
                    Finding(
                        "exact_parent_record_unavailable",
                        "exact lateral base record requires its native parent index",
                        symbol_handle=record.symbol.handle,
                        smc=record.symbol.smc,
                    )
                )
    if exact_smc6972.admission is not None:
        for record in exact_smc6972.admission.records:
            if record.symbol.parent not in record_index_by_handle:
                findings.append(
                    Finding(
                        "exact_parent_record_unavailable",
                        "exact SmC6972 requires its native SmC7052 parent index",
                        symbol_handle=record.symbol.handle,
                        smc=record.symbol.smc,
                    )
                )
    if exact_smc2942.admission is not None:
        for record in exact_smc2942.admission.records:
            if record.parent.handle not in record_index_by_handle:
                findings.append(
                    Finding(
                        "exact_parent_record_unavailable",
                        "exact SmC2942 requires its native SmC6972 parent index",
                        symbol_handle=record.symbol.handle,
                        smc=record.symbol.smc,
                    )
                )
    signum_by_handle: dict[int, int] = {}
    connected_handles: set[int] = set()
    next_signum = RESERVED_SIGNAL_COUNT
    for handle in expansion.signum_priority:
        connected_handles.add(handle)
        if handle not in signum_by_handle:
            signum_by_handle[handle] = next_signum
            next_signum += 1
    for symbol in record_symbols:
        for pins in (symbol.inputs, symbol.outputs):
            for pin in sorted(pins):
                handle = pins[pin]
                connected_handles.add(handle)
                if handle not in signum_by_handle:
                    signum_by_handle[handle] = next_signum
                    next_signum += 1

    visible: list[SignalBinding] = []
    for handle, signal in program.signals.items():
        if handle not in signum_by_handle:
            continue
        if signal.sig_type not in ROUTE_TYPE:
            findings.append(
                Finding(
                    "unsupported_signal_type",
                    f"signal type {signal.sig_type!r} is not encoded",
                    signal_handle=handle,
                )
            )
            continue
        smc56_route = _has_smc56_endpoint(signal, program)
        if signal.sig_type == "serial" and not smc56_route:
            findings.append(
                Finding(
                    "unvalidated_serial_signal",
                    "serial routing has no minimal oracle fixture",
                    signal_handle=handle,
                )
            )
        for symbol_handle, _ in (*signal.drivers, *signal.consumers):
            if symbol_handle not in record_index_by_handle:
                findings.append(
                    Finding(
                        "route_to_uncompiled_symbol",
                        f"signal references symbol handle {symbol_handle}",
                        signal_handle=handle,
                    )
                )
        analog_driver_is_proven = bool(signal.drivers) and all(
            symbol_handle in program.symbols
            and program.symbols[symbol_handle].smc in {23, 32}
            for symbol_handle, _ in signal.drivers
        )
        umc_analog_route_is_proven = any(
            symbol_handle in program.symbols
            and program.symbols[symbol_handle].extras.get("_native_umc_expanded") is True
            for symbol_handle, _ in (*signal.drivers, *signal.consumers)
        )
        if signal.sig_type == "analog" and not (
            analog_driver_is_proven or smc56_route or umc_analog_route_is_proven
        ):
            findings.append(
                Finding(
                    "analog_role_unvalidated",
                    "only Analog Initialize/Preset output signals are proven",
                    signal_handle=handle,
                )
            )

        visible.append(
            SignalBinding(
                handle=handle,
                name=(
                    signal.name.format(signum=signum_by_handle[handle])
                    if handle in expansion.sig_prelude_handles
                    else signal.name
                ),
                signal_type=signal.sig_type,
                signum=signum_by_handle[handle],
                type_marker=_signal_marker(signal, program),
                consumer_count=sum(
                    symbol_handle in record_index_by_handle
                    for symbol_handle, _ in signal.consumers
                ),
            )
        )

    missing_handles = connected_handles.difference(program.signals)
    for handle in sorted(missing_handles):
        findings.append(
            Finding(
                "missing_signal",
                "compiled pin references a missing or unsupported signal",
                signal_handle=handle,
            )
        )

    hidden: list[HiddenSignal] = []
    for symbol in record_symbols:
        if symbol.smc != 409:
            continue
        hidden.append(
            HiddenSignal(
                signum=next_signum,
                signal_type="analog",
                consumer_count=1,
                purpose="logic_wave_pulse_internal",
            )
        )
        next_signum += 1

    if next_signum > 0x10000:
        findings.append(
            Finding(
                "sig_signum_overflow",
                "the observed .sig entry encoding uses a 16-bit signum",
            )
        )

    reconcile_selection(
        ir_selection,
        source_symbol_handles=frozenset(source_program.symbols),
        encoded_handles=frozenset(record_index_by_handle),
        surviving_symbol_handles=frozenset(program.symbols),
        expanded_umc_handles=frozenset(
            symbol.handle
            for symbol in program.symbols.values()
            if symbol.extras.get("_native_umc_expanded") is True
        ),
        flagged_symbol_handles=frozenset(
            finding.symbol_handle
            for finding in findings
            if finding.symbol_handle is not None
        ),
    )

    return Analysis(
        source_path=source_path,
        program=program,
        source_program=source_program,
        record_symbols=tuple(record_symbols),
        record_index_by_handle=record_index_by_handle,
        signum_by_handle=signum_by_handle,
        visible_signals=tuple(visible),
        hidden_signals=tuple(hidden),
        findings=_FindingsView(document_closure.issues, tuple(findings)),
        document_closure=document_closure,
        semantic_ir_sha256=semantic_ir.model_sha256,
        semantic_ir_source_sha256=semantic_ir.source_sha256,
        semantic_ir_boundary_counts=semantic_summary["boundary_counts"],
        ir_selection=ir_selection,
        parse_ms=parse_ms,
        expanded_umc_instances=expansion.expanded_instances,
        sig_prelude_signums=frozenset(
            signum_by_handle[handle]
            for handle in expansion.sig_prelude_handles
            if handle in signum_by_handle
        ),
        umc_attempts=expansion.attempts,
    )


def _sig_entry(name: str, signum: int, type_marker: int) -> bytes:
    encoded_name = name.encode("utf-16le")
    size = 2 + len(encoded_name) + 6
    if size > 0xFFFF:
        raise ValueError(f"signal name is too long for .sig: {name!r}")
    if not 0 <= signum <= 0xFFFF:
        raise ValueError(f"signal signum is out of .sig range: {signum}")
    return (
        struct.pack("<H", size)
        + encoded_name
        + struct.pack("<HHH", signum, 0, type_marker)
    )


def build_sig(
    bindings: Sequence[SignalBinding], *, prelude_signums: frozenset[int] = frozenset()
) -> bytes:
    out = bytearray(SIG_HEADER)
    for binding in sorted(
        (item for item in bindings if item.signum in prelude_signums),
        key=lambda item: item.signum,
    ):
        out += _sig_entry(binding.name, binding.signum, binding.type_marker)
    out += _sig_entry("0", 0, 0x180)
    out += _sig_entry("1", 1, 0x180)
    for binding in bindings:
        if binding.signum in prelude_signums:
            continue
        out += _sig_entry(binding.name, binding.signum, binding.type_marker)
    return bytes(out)


def _route_entry(signal_type: str, consumer_count: int) -> bytes:
    return struct.pack("<HI", ROUTE_TYPE[signal_type], consumer_count)


def build_rte(
    bindings: Sequence[SignalBinding],
    hidden_signals: Sequence[HiddenSignal],
    *,
    reserved_route_word: int = 0x8009,
) -> bytes:
    out = bytearray(ROUTE_HEADER)
    out += struct.pack("<HI", 0, reserved_route_word)
    out += struct.pack("<HI", 0, 1)
    for _ in range(2, RESERVED_SIGNAL_COUNT):
        out += _route_entry("digital", 0)
    for binding in sorted(bindings, key=lambda item: item.signum):
        out += _route_entry(binding.signal_type, binding.consumer_count)
    for hidden in hidden_signals:
        out += _route_entry(hidden.signal_type, hidden.consumer_count)
    return bytes(out)


def _reserved_route_word(record_symbols: Sequence[Symbol]) -> int:
    if (
        len(record_symbols) == 1
        and record_symbols[0].smc == 9
        and tuple(sorted(record_symbols[0].outputs)) == (1,)
    ):
        return 0x18009
    return 0x8009


def build_cdm(
    record_symbols: Sequence[Symbol], record_index_by_handle: Mapping[int, int]
) -> bytes:
    return b"".join(
        struct.pack("<II", symbol.handle, record_index_by_handle[symbol.handle])
        for symbol in record_symbols
        if not symbol.extras.get("_native_skip_cdm")
    )


def _target_rack(program: Program) -> str:
    for device in program.devices.values():
        if device.parent == "1":
            return device.name or "CP4N"
    return next((device.name for device in program.devices.values()), "CP4N")


def _nonblank_parameter_count(symbols: Sequence[Symbol]) -> int:
    return sum(
        1 for symbol in symbols for value in symbol.params.values() if value.strip()
    )


# boot.bt names these runtime files; the owner's licensed toolchain supplies them.
SPLUS_RUNTIME_BLOCK = (
    "SplusManagerApp.exe",
    "SplusLibrary.dll",
    "SplusObjects.dll",
    "SimplSharpHelperInterface.dll",
    "SimplSharpCustomAttributesInterface.dll",
    "SimplSharpData.dat",
    "SimplSharpData.dat.der",
)


class SplusBootCountUnverified(NotImplementedError):
    """The c-splus-executable-route golden establishes boot counts only for an isolated parameterless module."""


def build_boot(
    analysis: Analysis,
    *,
    stem: str,
    compiled_on: str,
    event_sched_bit_mask: int,
    splus_files: Sequence[str] = (),
    manifest_extra_members: Sequence[str] | None = None,
) -> bytes:
    splus_symbols = tuple(
        symbol for symbol in analysis.record_symbols if symbol.smc == 103
    )
    if splus_files or splus_symbols:
        supported_splus_profile = (
            len(splus_files) == 1
            and len(splus_symbols) == 1
            and len(analysis.record_symbols) == 1
            and not any(value.strip() for value in splus_symbols[0].params.values())
        )
        if not supported_splus_profile:
            raise SplusBootCountUnverified(
                "build_boot only has golden parameter-count evidence for one "
                "SIMPL+ module file, one kind-103 instance, zero nonblank declared "
                "parameters, and no other record symbols"
            )
    program = analysis.program
    header = program.header
    type_counts = Counter(binding.signal_type for binding in analysis.visible_signals)
    type_counts.update(hidden.signal_type for hidden in analysis.hidden_signals)
    type_counts["digital"] += RESERVED_SIGNAL_COUNT
    # A SIMPL+ kind -48 record carries two fixed string fields beyond its parameters, so the vendor writes 3, not 1.
    integral_params = _nonblank_parameter_count(analysis.record_symbols)
    string_params = 3 if splus_symbols else 1
    lines = [
        "[LG_BOOT_DATA]",
        f"BinFileName={stem}.bin",
        f"SMWFileName={analysis.source_path.name}",
        f"NumberSymbols={1 + len(analysis.record_symbols)}",
        f"NumberSignals={analysis.number_signals}",
        f"RouteFileName={stem}.rte",
        "CUZ=1.000.0021",
        f"RackType={_target_rack(program)}",
        "SymParamVersion=21.000.0021",
        f"NumberParameters={integral_params + string_params}",
        f"NumRealIntegralParams={integral_params}",
        f"NumRealStringParams={string_params}",
        "NVRAMUsed=0",
        "SplusNVRAMUsed=0",
        f"CompileDateTime={compiled_on}",
        f"EventSchedBitMask={event_sched_bit_mask}",
        f"NumberDigitalSigs={type_counts['digital']}",
        f"NumberAnalogSigs={type_counts['analog']}",
        f"NumberSerialSigs={type_counts['serial']}",
        f"CompilerVersion={header.get('CmVr', '3.03') or '3.03'}",
        "SourceEnvironmentVersion=SIMPL Windows v4.3000",
        f"SymbolLibraryVersion={header.get('SmVr', '1234') or '1234'}",
        f"IOLibraryVersion={header.get('DvVr', '1234') or '1234'}",
        "CmcvtbinCfgVersion=22",
        "InputSigFileVersion=4",
        "OutputSigFileVersion=1",
        "ParamFileVersion=76",
        f"CresDBVersion={header.get('DbVr', '228.35.001.00') or '228.35.001.00'}",
        "DeviceDBVersion=",
        "IllegalJamStatus=0",
        "AccurateSigCounts=True",
        "IncludeDatVersion=2.21.184",
        "HighestNodeType=0",
        "NumActiveNodes=0",
        "NumConsoleSyms=0",
        "NumTmsgSyms=0",
        f"LogosSPlusExists={'True' if splus_files else 'False'}",
        "NumDevicesToRegister=0",
        f"FriendlyName={header.get('PIT', 'Main') or 'Main'}",
        "IsProdigy=FALSE",
        "NumProgramsSupported=10",
        "ProductID=1",
        "DevelopmentToolID=1",
        "",
        "[LG_SLAVE_INFO]",
        "LogosNumSlaveEntries=0",
        "",
        "[LG_MANIFEST_INFO]",
    ]
    # The vendor manifest includes runtime assemblies and ends with boot.bt; LogosSplusFilename lists only user modules.
    manifest_members = (
        splus_files if manifest_extra_members is None else manifest_extra_members
    )
    manifest = [f"{stem}.bin", f"{stem}.rte", f"{stem}.cdm", *manifest_members, "boot.bt"]
    lines.append(f"NumFilesInManifest={len(manifest)}")
    lines.extend(f"ManifestEntry{i}={name}" for i, name in enumerate(manifest, 1))
    lines += [
        "",
        "[LG_SPLUS_INFO]",
        "SPlusWriteParamsToBinFile=TRUE",
        # The vendor names the SPP here even when the archive omits it.
        "SPlusWriteParamsToExternalFile=TRUE",
        f"SPlusParametersFile={stem}.spp",
        f"LogosNumSplusFiles={len(splus_files)}",
    ]
    lines.extend(
        f"LogosSplusFilename{i}={name}" for i, name in enumerate(splus_files, 1)
    )
    lines += [
        "",
        "[SNIPPET_INFO]",
        "NumSnippets=2",
    ]
    symlib = header.get("SmVr", "1234") or "1234"
    main = "\r\n".join(lines) + "\r\n"
    snippets = f"SnippetInfo1=Symlib2.Tio {symlib}\nSnippetInfo2=Symlib2.Tio {symlib}\n"
    return (main + snippets).encode("ascii")


def build_lpz(
    stem: str,
    artifacts: Mapping[str, bytes],
    *,
    extra_members: Sequence[str] = (),
) -> bytes:
    """Preserve boot.bt manifest order when adding SIMPL+ modules and runtime files."""

    out = BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        members = (f"{stem}.bin", f"{stem}.rte", f"{stem}.cdm", *extra_members, "boot.bt")
        for name in members:
            info = zipfile.ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, artifacts[name])
    return out.getvalue()


def _artifact_report(artifacts: Mapping[str, bytes]) -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "bytes": len(content),
            "sha256": sha256(content).hexdigest(),
        }
        for name, content in sorted(artifacts.items())
    ]


CO_SIGN_REPORT_SCHEMA = "simpl-compiler.co-sign/v1"

# CoSignCatalogError is deliberately absent: catalog drift must fail closed, never become a no-claim report.
_CO_SIGN_PROJECTION_REASON_CLASS: Mapping[type[Exception], str] = {
    cosign.CoSignScopeError: "projection_scope_refusal",
    cosign.CoSignSourceError: "projection_source_refusal",
    cosign.CoSignLimitError: "projection_limit_refusal",
}


def _co_sign_projection_reason_class(exc: cosign.CoSignError) -> str:
    for reason_class, reason in _CO_SIGN_PROJECTION_REASON_CLASS.items():
        if isinstance(exc, reason_class):
            return reason
    raise AssertionError(f"unreachable: {type(exc)!r} is not a registered projection reason class")


class CoSignDisagreementError(RuntimeError):
    """Any disagreement after admission invalidates the compile."""


def _co_sign_role(name: str) -> str:
    return "boot.bt" if name == "boot.bt" else name.rsplit(".", 1)[-1]


def _co_sign_verify(
    analysis: Analysis,
    artifacts: Mapping[str, bytes],
    *,
    stem: str,
    source_identity: str,
    compiled_on: str,
    event_sched_bit_mask: int | None,
) -> dict[str, Any]:
    """Compare to the independent artifacts before publication and always discard the verifier's output."""

    if analysis.source_path.name != f"{stem}.smw":
        return {
            "schema_version": CO_SIGN_REPORT_SCHEMA,
            "decision": "outside-verified-domain",
            "reason_class": "source_filename_envelope",
        }

    try:
        cosign.validate_request_envelope(
            stem=stem,
            source_identity=source_identity,
            compiled_on=compiled_on,
            event_sched_bit_mask=event_sched_bit_mask,
        )
    except cosign.CoSignError:
        return {
            "schema_version": CO_SIGN_REPORT_SCHEMA,
            "decision": "outside-verified-domain",
            "reason_class": "request_envelope_refusal",
        }

    try:
        facts = cosign.project_co_sign_facts(analysis.source_program)
    except tuple(_CO_SIGN_PROJECTION_REASON_CLASS) as exc:
        return {
            "schema_version": CO_SIGN_REPORT_SCHEMA,
            "decision": "outside-verified-domain",
            "reason_class": _co_sign_projection_reason_class(exc),
        }

    build = cosign.compose_co_sign(
        facts,
        stem=stem,
        source_identity=source_identity,
        compiled_on=compiled_on,
        event_sched_bit_mask=event_sched_bit_mask,
    )

    if set(build.artifacts) != set(artifacts):
        raise CoSignDisagreementError(
            "co-sign disagreement: incumbent and co-sign artifact role sets differ"
        )
    for name, incumbent_content in artifacts.items():
        co_sign_content = build.artifacts[name]
        if incumbent_content != co_sign_content:
            raise CoSignDisagreementError(
                f"co-sign disagreement on artifact role {_co_sign_role(name)!r}: "
                f"incumbent {len(incumbent_content)} bytes "
                f"sha256={sha256(incumbent_content).hexdigest()}, "
                f"co-sign {len(co_sign_content)} bytes "
                f"sha256={sha256(co_sign_content).hexdigest()}"
            )

    return {
        "schema_version": CO_SIGN_REPORT_SCHEMA,
        "decision": "co-signed",
        "catalog_digest": facts.catalog_digest,
        "projection_digest": facts.projection_digest,
    }


def compile_smw(
    path: str | Path,
    *,
    compiled_on: str = "1/1/2000 12:00 AM",
    event_sched_bit_mask: int | None = None,
    module_dirs: Iterable[str | Path] = (),
    allow_source_modules: bool = True,
    source_identity: str | None = None,
    allow_integrity_errors: bool = False,
) -> CompileResult:
    # Capture the caller's request before mutation so the independent verifier sees the same inputs.
    caller_event_sched_bit_mask = event_sched_bit_mask

    started = time.perf_counter()
    analysis = analyze_smw(
        path,
        module_dirs=module_dirs,
        allow_source_modules=allow_source_modules,
    )
    analysis_report = analysis.report()
    if analysis.findings:
        raise UnsupportedProgram(analysis_report)
    from smw_parser.integrity import require_integrity

    require_integrity(analysis.source_program.raw, allow_integrity_errors=allow_integrity_errors)

    # Resolved once here so the build and the co-sign check see the same string.
    resolved_source_identity = (
        source_identity
        if source_identity is not None
        else str(analysis.source_path.with_suffix("").resolve())
    )

    model_started = time.perf_counter()
    model = program_from_parsed_smw(
        analysis.program,
        smw_path=analysis.source_path,
        signum_by_handle=analysis.signum_by_handle,
        compiled_on=compiled_on,
        strict=True,
        source_identity=resolved_source_identity,
        record_symbols=analysis.record_symbols,
        record_index_by_handle=analysis.record_index_by_handle,
    )
    bin_blob = program_bin(model)
    model_ms = (time.perf_counter() - model_started) * 1000

    expected_hidden = [
        primitive.input_words[-1]
        for primitive in model.records
        if isinstance(primitive, TimedDigitalPrimitive) and primitive.smc == 409
    ]
    actual_hidden = [hidden.signum for hidden in analysis.hidden_signals]
    if expected_hidden != actual_hidden:
        raise RuntimeError(
            f"internal hidden-signum disagreement: {expected_hidden} != {actual_hidden}"
        )

    if not 0 <= (event_sched_bit_mask or 0) <= 0xFFFF:
        raise ValueError("event_sched_bit_mask must fit in u16")
    if event_sched_bit_mask is None:
        event_sched_bit_mask = 0x4000 | (zlib.crc32(bin_blob) & 0x3FFF)

    stem = analysis.source_path.stem
    artifacts: dict[str, bytes] = {
        f"{stem}.bin": bin_blob,
        f"{stem}.sig": build_sig(
            analysis.visible_signals,
            prelude_signums=analysis.sig_prelude_signums,
        ),
        f"{stem}.rte": build_rte(
            analysis.visible_signals,
            analysis.hidden_signals,
            reserved_route_word=_reserved_route_word(analysis.record_symbols),
        ),
        f"{stem}.cdm": build_cdm(
            analysis.record_symbols, analysis.record_index_by_handle
        ),
    }
    artifacts["boot.bt"] = build_boot(
        analysis,
        stem=stem,
        compiled_on=compiled_on,
        event_sched_bit_mask=event_sched_bit_mask,
    )
    artifacts[f"{stem}.lpz"] = build_lpz(stem, artifacts)

    co_sign_report = _co_sign_verify(
        analysis,
        artifacts,
        stem=stem,
        source_identity=resolved_source_identity,
        compiled_on=compiled_on,
        event_sched_bit_mask=caller_event_sched_bit_mask,
    )

    duration_ms = (time.perf_counter() - started) * 1000
    report = {
        "schema_version": "simpl-compiler.result/v1",
        "success": True,
        "provider": "cleanroom-native",
        "source": str(analysis.source_path),
        "source_sha256": analysis.document_closure.source_sha256,
        "proprietary_binary_dependencies": [],
        "whole_document_closure": analysis.document_closure.to_dict(),
        "semantic_ir": {
            "schema_version": SEMANTIC_IR_SCHEMA,
            "model_sha256": analysis.semantic_ir_sha256,
            "boundary_policy": BOUNDARY_POLICY,
            "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
            "boundary_counts": dict(sorted(analysis.semantic_ir_boundary_counts.items())),
        },
        "ir_selection": analysis.ir_selection.to_dict(),
        "record_smcs": [symbol.smc for symbol in analysis.record_symbols],
        "expanded_umc_instances": analysis.expanded_umc_instances,
        "umc_expansion_preflight": _umc_expansion_preflight(analysis.umc_attempts),
        "timing": {
            "parse_ms": round(analysis.parse_ms, 3),
            "model_and_bin_ms": round(model_ms, 3),
            "total_ms": round(duration_ms, 3),
        },
        "event_sched_bit_mask": event_sched_bit_mask,
        "artifacts": _artifact_report(artifacts),
        "validation_scope": (
            "format and byte-level oracle equivalence for the committed primitive "
            "corpus; processor-load validation remains open"
        ),
        "co_sign": co_sign_report,
    }
    return CompileResult(analysis.source_path, artifacts, report)


def benchmark(
    paths: Iterable[str | Path],
    *,
    iterations: int = 10,
    module_dirs: Iterable[str | Path] = (),
) -> dict[str, Any]:
    if iterations <= 0:
        raise ValueError("iterations must be positive")
    resolved = [Path(path).resolve(strict=True) for path in paths]
    resolved_module_dirs = tuple(module_dirs)
    samples: list[float] = []
    artifact_bytes = 0
    started = time.perf_counter()
    for _ in range(iterations):
        for path in resolved:
            one = time.perf_counter()
            result = compile_smw(path, module_dirs=resolved_module_dirs)
            samples.append((time.perf_counter() - one) * 1000)
            artifact_bytes += sum(len(blob) for blob in result.artifacts.values())
    elapsed = time.perf_counter() - started
    ordered = sorted(samples)

    def percentile(fraction: float) -> float:
        if not ordered:
            return 0.0
        return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * fraction))]

    return {
        "schema_version": "simpl-compiler.benchmark/v1",
        "provider": "cleanroom-native",
        "fixtures": len(resolved),
        "iterations": iterations,
        "compiles": len(samples),
        "elapsed_ms": round(elapsed * 1000, 3),
        "mean_ms": round(sum(samples) / len(samples), 3) if samples else 0.0,
        "p50_ms": round(percentile(0.50), 3),
        "p95_ms": round(percentile(0.95), 3),
        "max_ms": round(max(samples), 3) if samples else 0.0,
        "compiles_per_second": round(len(samples) / elapsed, 1) if elapsed else 0.0,
        "artifact_bytes": artifact_bytes,
    }


def inventory(
    paths: Iterable[str | Path], *, module_dirs: Iterable[str | Path] = ()
) -> dict[str, Any]:
    resolved_module_dirs = tuple(module_dirs)
    analyses = [
        analyze_smw(path, module_dirs=resolved_module_dirs) for path in paths
    ]
    finding_counts: Counter[str] = Counter()
    unsupported_smcs: Counter[int] = Counter()
    oracle_queue: Counter[int] = Counter()
    source_counts: Counter[str] = Counter()
    umc_attempts: list[UmcExpansionAttempt] = []
    for analysis in analyses:
        umc_attempts.extend(analysis.umc_attempts)
        source_counts.update(
            {
                "symbols": len(analysis.program.symbols),
                "signals": len(analysis.program.signals),
                "devices": len(analysis.program.devices),
            }
        )
        if isinstance(analysis.findings, _FindingsView):
            for issue in analysis.document_closure.issues:
                finding_counts[f"whole_document_{issue.code}"] += 1
            findings_for_native_counts: Sequence[Finding] = analysis.findings._native
        else:
            findings_for_native_counts = analysis.findings
        for finding in findings_for_native_counts:
            finding_counts[finding.code] += 1
            if finding.smc is not None:
                oracle_queue[finding.smc] += 1
                if finding.code == "unsupported_smc":
                    unsupported_smcs[finding.smc] += 1
    return {
        "schema_version": "simpl-compiler.inventory/v1",
        "provider": "cleanroom-native",
        "files": len(analyses),
        "supported_files": sum(not analysis.findings for analysis in analyses),
        "source_counts": dict(sorted(source_counts.items())),
        "finding_counts": dict(sorted(finding_counts.items())),
        "umc_expansion_preflight": _umc_expansion_preflight(umc_attempts),
        "unsupported_smcs": {
            str(smc): count
            for smc, count in sorted(
                unsupported_smcs.items(), key=lambda item: (-item[1], item[0])
            )
        },
        "oracle_queue_by_smc": {
            str(smc): count
            for smc, count in sorted(
                oracle_queue.items(), key=lambda item: (-item[1], item[0])
            )
        },
        "programs": [
            {
                "source": str(analysis.source_path),
                "supported": not analysis.findings,
                "findings": len(analysis.findings),
                "parse_ms": round(analysis.parse_ms, 3),
            }
            for analysis in analyses
        ],
    }
