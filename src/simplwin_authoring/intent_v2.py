from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from simplwin_assets import canonical_json
from simplwin_assets.models import require_digest, require_identifier, require_version

from .contracts import (
    AuthoringContractError,
    _bounded_latin1,
    _exact,
    _load_edit_plan_document,
    _mapping,
    _safe_entrypoint,
    _string_map,
)
from .intent import (
    InsertCueRef,
    InsertStockSymbolIntentOp,
    IntentSignalDecl,
    RebindStockPinIntentOp,
    RemoveStockSymbolIntentOp,
    ReplacementRef,
    SymbolRef,
    parse_with_example,
)


INTENT_SCHEMA_V2 = "simplwin.program-edit-intent/v2"
INTENT_RESULT_SCHEMA_V2 = "simplwin.program-edit-intent-result/v2"
_MAX_OPERATIONS = 32
_MIN_OPERATIONS = 1
_MAX_QUERY = 512
_MAX_COMMENT = 2048
_MAX_CUES = 4096
_MAX_CUE_KEY = 128


def _cue_map(value: object, label: str) -> dict[str, InsertCueRef]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise AuthoringContractError(f"{label} must be an object")
    if len(value) > _MAX_CUES:
        raise AuthoringContractError(
            f"{label} must contain at most {_MAX_CUES} entries"
        )
    return {
        _bounded_latin1(
            key, f"{label} cue name", maximum=_MAX_CUE_KEY
        ): InsertCueRef.from_dict(_mapping(item, f"{label}[{key}]"), f"{label}[{key}]")
        for key, item in value.items()
    }


def _query(value: object) -> str:
    return _bounded_latin1(value, "query", maximum=_MAX_QUERY)


def _comment(value: object) -> str:
    comment = _bounded_latin1(
        value, "comment", maximum=_MAX_COMMENT, allow_empty=True
    )
    if "\\" in comment:
        raise AuthoringContractError("comment backslash escaping is not supported")
    return comment


def _signals_from_list(value: object) -> tuple[IntentSignalDecl, ...]:
    if not isinstance(value, list) or len(value) > 4096:
        raise AuthoringContractError(
            "intent signals must be an array with at most 4096 entries"
        )
    signals = tuple(
        IntentSignalDecl.from_dict(_mapping(item, "intent signal")) for item in value
    )
    signal_ids = [item.signal_id for item in signals]
    if len(signal_ids) != len(set(signal_ids)):
        raise AuthoringContractError(
            "intent signal_id values must be unique within one operation"
        )
    return signals


@dataclass(frozen=True)
class InsertModuleIntentOp:
    step_id: str
    operation_id: str
    op: str
    query: str
    version: str
    parent: SymbolRef
    comment: str
    signals: tuple[IntentSignalDecl, ...]
    input_cues: Mapping[str, InsertCueRef]
    output_cues: Mapping[str, InsertCueRef]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertModuleIntentOp":
        _exact(
            value,
            {
                "op",
                "step_id",
                "operation_id",
                "query",
                "version",
                "parent",
                "comment",
                "signals",
                "input_cues",
                "output_cues",
                "parameters",
            },
            "insert-module intent operation",
        )
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "insert-module",
            _query(value.get("query")),
            require_version(value.get("version")),
            SymbolRef.from_dict(_mapping(value.get("parent"), "parent"), "parent"),
            _comment(value.get("comment")),
            _signals_from_list(value.get("signals")),
            _cue_map(value.get("input_cues"), "input_cues"),
            _cue_map(value.get("output_cues"), "output_cues"),
            _string_map(value.get("parameters"), "parameters", latin1_values=True),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-module",
            "step_id": self.step_id,
            "operation_id": self.operation_id,
            "query": self.query,
            "version": self.version,
            "parent": self.parent.to_dict(),
            "comment": self.comment,
            "signals": [item.to_dict() for item in self.signals],
            "input_cues": {
                key: value.to_dict() for key, value in sorted(self.input_cues.items())
            },
            "output_cues": {
                key: value.to_dict() for key, value in sorted(self.output_cues.items())
            },
            "parameters": dict(sorted(self.parameters.items())),
        }


@dataclass(frozen=True)
class InsertStockSymbolPolicyIntentOp:
    """Every dummy binding and parameter must be explicit for a policy-bearing stock insertion."""

    step_id: str
    operation_id: str
    op: str
    query: str
    parent: SymbolRef
    comment: str
    signals: tuple[IntentSignalDecl, ...]
    input_cues: Mapping[str, InsertCueRef]
    output_cues: Mapping[str, InsertCueRef]
    dummy_cues: Mapping[str, InsertCueRef]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertStockSymbolPolicyIntentOp":
        _exact(
            value,
            {
                "op",
                "step_id",
                "operation_id",
                "query",
                "parent",
                "comment",
                "signals",
                "input_cues",
                "output_cues",
                "dummy_cues",
                "parameters",
            },
            "insert-stock-symbol-policy intent operation",
        )
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "insert-stock-symbol-policy",
            _query(value.get("query")),
            SymbolRef.from_dict(_mapping(value.get("parent"), "parent"), "parent"),
            _comment(value.get("comment")),
            _signals_from_list(value.get("signals")),
            _cue_map(value.get("input_cues"), "input_cues"),
            _cue_map(value.get("output_cues"), "output_cues"),
            _cue_map(value.get("dummy_cues"), "dummy_cues"),
            _string_map(
                value.get("parameters"), "parameters", latin1_values=True, maximum=128
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-stock-symbol-policy",
            "step_id": self.step_id,
            "operation_id": self.operation_id,
            "query": self.query,
            "parent": self.parent.to_dict(),
            "comment": self.comment,
            "signals": [item.to_dict() for item in self.signals],
            "input_cues": {
                key: value.to_dict() for key, value in sorted(self.input_cues.items())
            },
            "output_cues": {
                key: value.to_dict() for key, value in sorted(self.output_cues.items())
            },
            "dummy_cues": {
                key: value.to_dict() for key, value in sorted(self.dummy_cues.items())
            },
            "parameters": dict(sorted(self.parameters.items())),
        }


@dataclass(frozen=True)
class RebindPinIntentOp:
    """The symbol name cross-checks the handle before lowering to an IDE pin edit."""

    step_id: str
    operation_id: str
    op: str
    target: SymbolRef
    symbol_name: str
    direction: str
    pin: int
    replacement: ReplacementRef

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RebindPinIntentOp":
        _exact(
            value,
            {"op", "step_id", "operation_id", "target", "symbol_name", "direction", "pin", "replacement"},
            "rebind-pin intent operation",
        )
        direction = value.get("direction")
        if direction not in {"input", "output"}:
            raise AuthoringContractError("rebind-pin direction must be input or output")
        pin = value.get("pin")
        if isinstance(pin, bool) or not isinstance(pin, int) or pin < 1:
            raise AuthoringContractError("rebind-pin pin must be a positive integer")
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "rebind-pin",
            SymbolRef.from_dict(_mapping(value.get("target"), "target"), "target"),
            _bounded_latin1(value.get("symbol_name"), "symbol_name", maximum=255),
            direction,
            pin,
            ReplacementRef.from_dict(_mapping(value.get("replacement"), "replacement"), "replacement"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "rebind-pin",
            "step_id": self.step_id,
            "operation_id": self.operation_id,
            "target": self.target.to_dict(),
            "symbol_name": self.symbol_name,
            "direction": self.direction,
            "pin": self.pin,
            "replacement": self.replacement.to_dict(),
        }


@dataclass(frozen=True)
class EditDeviceParameterIntentOp:
    step_id: str
    operation_id: str
    op: str
    target: SymbolRef
    symbol_name: str
    query: str
    parameter: int
    cue: str
    domain: str
    current_literal: str
    new_literal: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditDeviceParameterIntentOp":
        _exact(
            value,
            {"op", "step_id", "operation_id", "target", "symbol_name", "query", "parameter", "cue",
             "domain", "current_literal", "new_literal"},
            "edit-device-parameter intent operation",
        )
        parameter = value.get("parameter")
        if isinstance(parameter, bool) or not isinstance(parameter, int) or parameter < 1:
            raise AuthoringContractError("edit-device-parameter parameter must be a positive integer")
        domain = value.get("domain")
        if domain not in {"constant-literal"}:
            raise AuthoringContractError("edit-device-parameter domain must be constant-literal")
        current = _bounded_latin1(value.get("current_literal"), "current_literal", maximum=512)
        new = _bounded_latin1(value.get("new_literal"), "new_literal", maximum=512)
        if current == new:
            raise AuthoringContractError("new_literal must differ from current_literal")
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "edit-device-parameter",
            SymbolRef.from_dict(_mapping(value.get("target"), "target"), "target"),
            _bounded_latin1(value.get("symbol_name"), "symbol_name", maximum=255),
            _query(value.get("query")),
            parameter,
            _bounded_latin1(value.get("cue"), "cue", maximum=512),
            domain,
            current,
            new,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "edit-device-parameter",
            "step_id": self.step_id,
            "operation_id": self.operation_id,
            "target": self.target.to_dict(),
            "symbol_name": self.symbol_name,
            "query": self.query,
            "parameter": self.parameter,
            "cue": self.cue,
            "domain": self.domain,
            "current_literal": self.current_literal,
            "new_literal": self.new_literal,
        }


IntentOperationV2 = (
    InsertStockSymbolIntentOp
    | RebindStockPinIntentOp
    | RemoveStockSymbolIntentOp
    | InsertModuleIntentOp
    | InsertStockSymbolPolicyIntentOp
    | RebindPinIntentOp
    | EditDeviceParameterIntentOp
)


_OPERATION_PARSERS = {
    "insert-stock-symbol": InsertStockSymbolIntentOp.from_dict,
    "rebind-stock-pin": RebindStockPinIntentOp.from_dict,
    "remove-stock-symbol": RemoveStockSymbolIntentOp.from_dict,
    "insert-module": InsertModuleIntentOp.from_dict,
    "insert-stock-symbol-policy": InsertStockSymbolPolicyIntentOp.from_dict,
    "rebind-pin": RebindPinIntentOp.from_dict,
    "edit-device-parameter": EditDeviceParameterIntentOp.from_dict,
}


def _operation_v2_from_dict(value: Mapping[str, Any]) -> IntentOperationV2:
    op = value.get("op") if isinstance(value, Mapping) else None
    if isinstance(op, str) and op in _OPERATION_PARSERS:
        return parse_with_example(op, _OPERATION_PARSERS[op], value)
    raise AuthoringContractError(
        "intent v2 operation 'op' must be insert-stock-symbol, rebind-stock-pin, "
        "remove-stock-symbol, insert-module, insert-stock-symbol-policy, rebind-pin, "
        "or edit-device-parameter"
    )


@dataclass(frozen=True)
class ProgramEditIntentV2:
    """A bounded 1..32 step operation intent lowering to a v1-v5 primitive or v6 chain."""

    project_id: str
    entrypoint: str
    expected_lock_sha256: str
    expected_source_sha256: str
    expected_semantic_ir_sha256: str
    operations: tuple[IntentOperationV2, ...]

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": INTENT_SCHEMA_V2,
            "project_id": self.project_id,
            "entrypoint": self.entrypoint,
            "expected_lock_sha256": self.expected_lock_sha256,
            "expected_source_sha256": self.expected_source_sha256,
            "expected_semantic_ir_sha256": self.expected_semantic_ir_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProgramEditIntentV2":
        if not isinstance(value, Mapping):
            raise AuthoringContractError("program-edit intent must be an object")
        try:
            canonical_size = len(canonical_json(value))
        except (TypeError, ValueError) as exc:
            raise AuthoringContractError(
                f"program-edit intent is not canonically serializable: {exc}"
            ) from exc
        if canonical_size > 4 * 1024 * 1024:
            raise AuthoringContractError(
                "program-edit intent exceeds the 4 MiB canonical bound"
            )
        _exact(
            value,
            {
                "schema_version",
                "project_id",
                "entrypoint",
                "expected_lock_sha256",
                "expected_source_sha256",
                "expected_semantic_ir_sha256",
                "operations",
            },
            "program-edit intent",
        )
        if value.get("schema_version") != INTENT_SCHEMA_V2:
            raise AuthoringContractError(f"schema_version must be {INTENT_SCHEMA_V2!r}")
        raw_operations = value.get("operations")
        if (
            not isinstance(raw_operations, list)
            or not _MIN_OPERATIONS <= len(raw_operations) <= _MAX_OPERATIONS
        ):
            raise AuthoringContractError(
                f"intent operations must contain {_MIN_OPERATIONS} through "
                f"{_MAX_OPERATIONS} entries"
            )
        operations = tuple(
            _operation_v2_from_dict(_mapping(item, "intent operation"))
            for item in raw_operations
        )
        step_ids = [item.step_id for item in operations]
        operation_ids = [item.operation_id for item in operations]
        if len(step_ids) != len(set(step_ids)):
            raise AuthoringContractError("intent step_id values must be unique")
        if len(operation_ids) != len(set(operation_ids)):
            raise AuthoringContractError("intent operation_id values must be unique")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            require_digest(
                value.get("expected_semantic_ir_sha256"), "expected_semantic_ir_sha256"
            ),
            operations,
        )

    @classmethod
    def load(cls, path: str | Path) -> "ProgramEditIntentV2":
        return cls.from_dict(_load_edit_plan_document(path))
