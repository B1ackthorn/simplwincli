"""Reconcile IR family selection with both the raw closure ledger and the encoder's outcome."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any, Mapping

from simpl_compiler.codegen.bin_gen import (
    EXTENT_RECORD_SMC,
    SMC_TO_ANALOG_RECORD_KIND,
    SMC_TO_DIGITAL_RECORD_KIND,
    SMC_TO_TIMED_RECORD_KIND,
)
from simpl_compiler.exact_device_prefix import EXACT_PREFIX_RECORD_SMCS
from simpl_compiler.exact_smc633 import EXACT_SMC633_RECORD_SMCS
from simpl_compiler.exact_smc6973 import EXACT_SMC6973_RECORD_SMCS
from smw_parser.semantic_ir import SemanticProgramIR, SymbolIR

from .result import IR_SELECTION_SCHEMA

SELECTION_PROFILE = "simpl-native/logic-micro-v1"

SHAPE_PROFILE_RECORD_SMCS = frozenset(
    (
        *SMC_TO_DIGITAL_RECORD_KIND,
        *SMC_TO_TIMED_RECORD_KIND,
        *SMC_TO_ANALOG_RECORD_KIND,
    )
)
SUPPORTED_RECORD_SMCS = SHAPE_PROFILE_RECORD_SMCS | EXTENT_RECORD_SMC
TRUTH_TABLE_SMCS = frozenset({28})
CONTAINER_SMCS = frozenset({156})
MODULE_SMCS = frozenset({155})

FAMILY_STRUCTURAL_CONTAINER = "structural-container"
FAMILY_SUPPORTED_PRIMITIVE = "supported-primitive"
FAMILY_EXPANDABLE_MODULE = "expandable-module"
FAMILY_OPAQUE_DEVICE = "opaque-executable-device"
FAMILY_OPAQUE_SIMPL_PLUS = "opaque-executable-simpl-plus"
FAMILY_OPAQUE_SIMPL_SHARP = "opaque-executable-simpl-sharp"
FAMILY_UNSUPPORTED_CLASS = "unsupported-symbol-class"

DISPOSITION_ENCODE = "select-record"
DISPOSITION_STRUCTURE = "structural-passthrough"
DISPOSITION_EXPAND = "expand-module"
DISPOSITION_REJECT = "reject-unsupported"

SUPPORTED_FAMILIES = frozenset(
    {
        FAMILY_STRUCTURAL_CONTAINER,
        FAMILY_SUPPORTED_PRIMITIVE,
        FAMILY_EXPANDABLE_MODULE,
    }
)

_DISPOSITION_BY_FAMILY: Mapping[str, str] = {
    FAMILY_STRUCTURAL_CONTAINER: DISPOSITION_STRUCTURE,
    FAMILY_SUPPORTED_PRIMITIVE: DISPOSITION_ENCODE,
    FAMILY_EXPANDABLE_MODULE: DISPOSITION_EXPAND,
    FAMILY_OPAQUE_DEVICE: DISPOSITION_REJECT,
    FAMILY_OPAQUE_SIMPL_PLUS: DISPOSITION_REJECT,
    FAMILY_OPAQUE_SIMPL_SHARP: DISPOSITION_REJECT,
    FAMILY_UNSUPPORTED_CLASS: DISPOSITION_REJECT,
}

_KNOWN_COVERAGE = frozenset(
    {"metadata-passthrough", "typed-entity", "opaque-record", "transparent-structure"}
)


class IRSelectionError(ValueError):
    """The semantic IR presents a node family or coverage this slice cannot map."""


class SelectionClosureError(ValueError):
    """The IR, closure ledger and encoder must agree on every selected symbol."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def classify_symbol_family(
    symbol: SymbolIR,
    *,
    exact_supported_handles: frozenset[int] = frozenset(),
    exact_structural_handles: frozenset[int] = frozenset(),
) -> str:
    """Keep family precedence aligned with the profile encoder."""

    smc = symbol.symbol_class
    if smc in CONTAINER_SMCS:
        return FAMILY_STRUCTURAL_CONTAINER
    if symbol.handle in exact_structural_handles:
        return FAMILY_STRUCTURAL_CONTAINER
    if smc in MODULE_SMCS:
        return FAMILY_EXPANDABLE_MODULE
    if symbol.handle in exact_supported_handles:
        return FAMILY_SUPPORTED_PRIMITIVE
    if (
        smc in SUPPORTED_RECORD_SMCS
        or smc in TRUTH_TABLE_SMCS
        or smc in EXACT_PREFIX_RECORD_SMCS
        or smc in EXACT_SMC633_RECORD_SMCS
        or smc in EXACT_SMC6973_RECORD_SMCS
    ):
        return FAMILY_SUPPORTED_PRIMITIVE
    if symbol.carriage == "device" or symbol.device_handle is not None:
        return FAMILY_OPAQUE_DEVICE
    if symbol.carriage == "simpl-plus":
        return FAMILY_OPAQUE_SIMPL_PLUS
    if symbol.carriage == "simpl-sharp":
        return FAMILY_OPAQUE_SIMPL_SHARP
    return FAMILY_UNSUPPORTED_CLASS


@dataclass(frozen=True)
class SymbolSelection:
    handle: int
    symbol_class: int
    family: str
    disposition: str
    boundary: str
    carriage: str
    causal_semantics: str

    @property
    def eligible(self) -> bool:
        return self.family in SUPPORTED_FAMILIES

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "symbol_class": self.symbol_class,
            "family": self.family,
            "disposition": self.disposition,
            "eligible": self.eligible,
            "boundary": self.boundary,
            "carriage": self.carriage,
            "causal_semantics": self.causal_semantics,
        }


@dataclass(frozen=True)
class RecordSelection:
    index: int
    object_type: str
    coverage: str
    entity_kind: str | None
    entity_id: str | None
    opaque_field_count: int
    duplicate_field_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "object_type": self.object_type or "<document>",
            "coverage": self.coverage,
            "entity_kind": self.entity_kind,
            "entity_id": self.entity_id,
            "opaque_field_count": self.opaque_field_count,
            "duplicate_field_count": self.duplicate_field_count,
        }


@dataclass(frozen=True)
class IRSelection:
    schema_version: str
    profile: str
    source_sha256: str
    model_sha256: str
    symbols: tuple[SymbolSelection, ...]
    records: tuple[RecordSelection, ...]

    @property
    def selected_record_handles(self) -> frozenset[int]:
        return frozenset(
            item.handle
            for item in self.symbols
            if item.family == FAMILY_SUPPORTED_PRIMITIVE
        )

    @property
    def structural_handles(self) -> frozenset[int]:
        return frozenset(
            item.handle
            for item in self.symbols
            if item.family == FAMILY_STRUCTURAL_CONTAINER
        )

    @property
    def expandable_handles(self) -> frozenset[int]:
        return frozenset(
            item.handle
            for item in self.symbols
            if item.family == FAMILY_EXPANDABLE_MODULE
        )

    @property
    def rejected_handles(self) -> frozenset[int]:
        return frozenset(item.handle for item in self.symbols if not item.eligible)

    @property
    def family_counts(self) -> dict[str, int]:
        return dict(sorted(Counter(item.family for item in self.symbols).items()))

    @property
    def coverage_counts(self) -> dict[str, int]:
        return dict(sorted(Counter(item.coverage for item in self.records).items()))

    @property
    def opaque_field_count(self) -> int:
        return sum(item.opaque_field_count for item in self.records)

    @property
    def selection_sha256(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "profile": self.profile,
            "source_sha256": self.source_sha256,
            "model_sha256": self.model_sha256,
            "supported_families": sorted(SUPPORTED_FAMILIES),
            "symbols": [
                item.to_dict()
                for item in sorted(self.symbols, key=lambda entry: entry.handle)
            ],
            "records": [
                item.to_dict()
                for item in sorted(self.records, key=lambda entry: entry.index)
            ],
        }
        return sha256(_canonical(payload)).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "profile": self.profile,
            "source_sha256": self.source_sha256,
            "model_sha256": self.model_sha256,
            "selection_sha256": self.selection_sha256,
            "supported_families": sorted(SUPPORTED_FAMILIES),
            "symbol_count": len(self.symbols),
            "record_count": len(self.records),
            "selected_records": len(self.selected_record_handles),
            "structural_containers": len(self.structural_handles),
            "expandable_modules": len(self.expandable_handles),
            "rejected_symbols": len(self.rejected_handles),
            "family_counts": self.family_counts,
            "coverage_counts": self.coverage_counts,
            "opaque_fields": self.opaque_field_count,
        }


def select_families(
    semantic_ir: SemanticProgramIR,
    *,
    exact_supported_handles: frozenset[int] = frozenset(),
    exact_structural_handles: frozenset[int] = frozenset(),
) -> IRSelection:
    symbols: list[SymbolSelection] = []
    for symbol in semantic_ir.symbols:
        family = classify_symbol_family(
            symbol,
            exact_supported_handles=exact_supported_handles,
            exact_structural_handles=exact_structural_handles,
        )
        disposition = _DISPOSITION_BY_FAMILY.get(family)
        if disposition is None:  # pragma: no cover - taxonomy is total
            raise IRSelectionError(
                f"symbol handle {symbol.handle} produced unmapped family {family!r}"
            )
        symbols.append(
            SymbolSelection(
                handle=symbol.handle,
                symbol_class=symbol.symbol_class,
                family=family,
                disposition=disposition,
                boundary=symbol.boundary,
                carriage=symbol.carriage,
                causal_semantics=symbol.causal_semantics,
            )
        )

    records: list[RecordSelection] = []
    for record in semantic_ir.records:
        if record.coverage not in _KNOWN_COVERAGE:
            raise IRSelectionError(
                f"record {record.index} ({record.object_type or '<document>'}) has "
                f"unclassifiable coverage {record.coverage!r}"
            )
        records.append(
            RecordSelection(
                index=record.index,
                object_type=record.object_type,
                coverage=record.coverage,
                entity_kind=record.entity_kind,
                entity_id=record.entity_id,
                opaque_field_count=len(record.opaque_fields),
                duplicate_field_count=len(record.duplicate_fields),
            )
        )

    return IRSelection(
        IR_SELECTION_SCHEMA,
        SELECTION_PROFILE,
        semantic_ir.source_sha256,
        semantic_ir.model_sha256,
        tuple(symbols),
        tuple(records),
    )


def cross_check_closure(
    selection: IRSelection,
    *,
    closure_source_sha256: str,
    closure_block_count: int,
) -> None:
    if selection.source_sha256 != closure_source_sha256:
        raise SelectionClosureError(
            "IR model and whole-document closure disagree on source bytes: "
            f"{selection.source_sha256} != {closure_source_sha256}"
        )
    if len(selection.records) != closure_block_count:
        raise SelectionClosureError(
            "IR record coverage and closure block ledger disagree on block count: "
            f"{len(selection.records)} != {closure_block_count}"
        )


def reconcile_selection(
    selection: IRSelection,
    *,
    source_symbol_handles: frozenset[int],
    encoded_handles: frozenset[int],
    surviving_symbol_handles: frozenset[int],
    expanded_umc_handles: frozenset[int],
    flagged_symbol_handles: frozenset[int],
) -> None:
    by_handle = {item.handle: item for item in selection.symbols}
    if frozenset(by_handle) != source_symbol_handles:
        raise SelectionClosureError(
            "IR symbol population differs from the parsed source symbol set"
        )

    for handle, entry in by_handle.items():
        family = entry.family
        flagged = handle in flagged_symbol_handles
        encoded = handle in encoded_handles
        surviving = handle in surviving_symbol_handles

        if family == FAMILY_STRUCTURAL_CONTAINER:
            if encoded or flagged:
                raise SelectionClosureError(
                    f"structural container {handle} was encoded or rejected"
                )
        elif family == FAMILY_SUPPORTED_PRIMITIVE:
            if not encoded:
                raise SelectionClosureError(
                    f"supported primitive {handle} disappeared from the record set"
                )
        elif family == FAMILY_EXPANDABLE_MODULE:
            if encoded:
                raise SelectionClosureError(
                    f"module {handle} was encoded as a record instead of expanded"
                )
            if surviving and not flagged:
                raise SelectionClosureError(
                    f"module {handle} neither expanded nor produced a rejection"
                )
        else:
            if encoded:
                raise SelectionClosureError(
                    f"{family} symbol {handle} leaked into the encoded record set"
                )
            if not flagged:
                raise SelectionClosureError(
                    f"{family} symbol {handle} was skipped without a rejection"
                )

    for handle in encoded_handles:
        if handle in by_handle:
            if by_handle[handle].family != FAMILY_SUPPORTED_PRIMITIVE:
                raise SelectionClosureError(
                    f"encoded record {handle} maps to non-supported family "
                    f"{by_handle[handle].family}"
                )
        elif handle not in expanded_umc_handles:
            raise SelectionClosureError(
                f"encoded record {handle} has no source family and is not an "
                "expanded module product"
            )
