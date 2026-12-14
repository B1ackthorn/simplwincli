from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from simplwin_assets import canonical_json
from simplwin_assets.models import require_digest, require_identifier

from .contracts import (
    SIGNAL_TYPES,
    AuthoringContractError,
    _bounded_latin1,
    _exact,
    _load_edit_plan_document,
    _mapping,
    _safe_entrypoint,
    parse_operation,
)


INTENT_SCHEMA = "simplwin.program-edit-intent/v1"
INTENT_RESULT_SCHEMA = "simplwin.program-edit-intent-result/v1"
_MAX_OPERATIONS = 32
_MIN_OPERATIONS = 2
_MAX_QUERY = 512
_MAX_COMMENT = 2048
_MAX_NAME = 512
_MAX_CUES = 4096
_MAX_CUE_KEY = 128
_MAX_INLINE_BYTES = 4 * 1024 * 1024


def _positive_handle(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise AuthoringContractError(f"{label} must be a positive integer")
    return value


@dataclass(frozen=True)
class SymbolRef:
    kind: str
    handle: int | None
    step_id: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "SymbolRef":
        kind = value.get("ref")
        if kind == "original":
            _exact(value, {"ref", "handle"}, label)
            return cls(
                "original",
                _positive_handle(value.get("handle"), f"{label} handle"),
                None,
            )
        if kind == "created":
            _exact(value, {"ref", "step_id"}, label)
            return cls(
                "created",
                None,
                require_identifier(value.get("step_id"), f"{label} step_id"),
            )
        raise AuthoringContractError(f"{label} ref must be original or created")

    def to_dict(self) -> dict[str, Any]:
        if self.kind == "original":
            return {"ref": "original", "handle": self.handle}
        return {"ref": "created", "step_id": self.step_id}


@dataclass(frozen=True)
class SignalRef:
    kind: str
    handle: int | None
    step_id: str | None
    signal_id: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "SignalRef":
        kind = value.get("ref")
        if kind == "original":
            _exact(value, {"ref", "handle"}, label)
            return cls(
                "original",
                _positive_handle(value.get("handle"), f"{label} handle"),
                None,
                None,
            )
        if kind == "created":
            _exact(value, {"ref", "step_id", "signal_id"}, label)
            return cls(
                "created",
                None,
                require_identifier(value.get("step_id"), f"{label} step_id"),
                require_identifier(value.get("signal_id"), f"{label} signal_id"),
            )
        raise AuthoringContractError(f"{label} ref must be original or created")

    def to_dict(self) -> dict[str, Any]:
        if self.kind == "original":
            return {"ref": "original", "handle": self.handle}
        return {"ref": "created", "step_id": self.step_id, "signal_id": self.signal_id}


@dataclass(frozen=True)
class InsertCueRef:
    kind: str
    signal_id: str | None
    handle: int | None
    step_id: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "InsertCueRef":
        kind = value.get("ref")
        if kind == "local":
            _exact(value, {"ref", "signal_id"}, label)
            return cls(
                "local",
                require_identifier(value.get("signal_id"), f"{label} signal_id"),
                None,
                None,
            )
        if kind == "original":
            _exact(value, {"ref", "handle"}, label)
            return cls(
                "original",
                None,
                _positive_handle(value.get("handle"), f"{label} handle"),
                None,
            )
        if kind == "created":
            _exact(value, {"ref", "step_id", "signal_id"}, label)
            return cls(
                "created",
                require_identifier(value.get("signal_id"), f"{label} signal_id"),
                None,
                require_identifier(value.get("step_id"), f"{label} step_id"),
            )
        raise AuthoringContractError(f"{label} ref must be local, original, or created")

    def to_dict(self) -> dict[str, Any]:
        if self.kind == "local":
            return {"ref": "local", "signal_id": self.signal_id}
        if self.kind == "original":
            return {"ref": "original", "handle": self.handle}
        return {"ref": "created", "step_id": self.step_id, "signal_id": self.signal_id}


@dataclass(frozen=True)
class ReplacementRef:
    kind: str
    handle: int | None
    step_id: str | None
    signal_id: str | None
    name: str | None
    signal_type: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "ReplacementRef":
        kind = value.get("ref")
        if kind == "original":
            _exact(value, {"ref", "handle"}, label)
            return cls(
                "original",
                _positive_handle(value.get("handle"), f"{label} handle"),
                None,
                None,
                None,
                None,
            )
        if kind == "created":
            _exact(value, {"ref", "step_id", "signal_id"}, label)
            return cls(
                "created",
                None,
                require_identifier(value.get("step_id"), f"{label} step_id"),
                require_identifier(value.get("signal_id"), f"{label} signal_id"),
                None,
                None,
            )
        if kind == "new":
            _exact(value, {"ref", "signal_id", "name", "signal_type"}, label)
            signal_type = value.get("signal_type")
            if signal_type not in SIGNAL_TYPES:
                raise AuthoringContractError(
                    f"{label} signal_type must be digital, analog, or serial"
                )
            return cls(
                "new",
                None,
                None,
                require_identifier(value.get("signal_id"), f"{label} signal_id"),
                _bounded_latin1(value.get("name"), f"{label} name", maximum=_MAX_NAME),
                signal_type,
            )
        raise AuthoringContractError(f"{label} ref must be original, created, or new")

    def to_dict(self) -> dict[str, Any]:
        if self.kind == "original":
            return {"ref": "original", "handle": self.handle}
        if self.kind == "created":
            return {
                "ref": "created",
                "step_id": self.step_id,
                "signal_id": self.signal_id,
            }
        return {
            "ref": "new",
            "signal_id": self.signal_id,
            "name": self.name,
            "signal_type": self.signal_type,
        }


@dataclass(frozen=True)
class IntentSignalDecl:
    signal_id: str
    mode: str
    handle: int | None
    name: str | None
    signal_type: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "IntentSignalDecl":
        _exact(
            value,
            {"signal_id", "mode", "handle", "name", "signal_type"},
            "intent signal",
        )
        signal_id = require_identifier(value.get("signal_id"), "signal_id")
        mode = value.get("mode")
        if mode == "existing":
            if value.get("name") is not None or value.get("signal_type") is not None:
                raise AuthoringContractError(
                    "existing intent signal name/signal_type must be null; the "
                    "planner derives them from the observed engine state"
                )
            return cls(
                signal_id,
                "existing",
                _positive_handle(value.get("handle"), "intent signal handle"),
                None,
                None,
            )
        if mode == "create":
            if value.get("handle") is not None:
                raise AuthoringContractError(
                    "created intent signal handle must be null"
                )
            signal_type = value.get("signal_type")
            if signal_type not in SIGNAL_TYPES:
                raise AuthoringContractError(
                    "intent signal_type must be digital, analog, or serial"
                )
            return cls(
                signal_id,
                "create",
                None,
                _bounded_latin1(
                    value.get("name"), "intent signal name", maximum=_MAX_NAME
                ),
                signal_type,
            )
        raise AuthoringContractError("intent signal mode must be existing or create")

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "mode": self.mode,
            "handle": self.handle,
            "name": self.name,
            "signal_type": self.signal_type,
        }


def _query(value: object) -> str:
    return _bounded_latin1(value, "query", maximum=_MAX_QUERY)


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


@dataclass(frozen=True)
class InsertStockSymbolIntentOp:
    step_id: str
    operation_id: str
    op: str
    query: str
    parent: SymbolRef
    comment: str
    signals: tuple[IntentSignalDecl, ...]
    input_cues: Mapping[str, InsertCueRef]
    output_cues: Mapping[str, InsertCueRef]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertStockSymbolIntentOp":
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
            },
            "insert-stock-symbol intent operation",
        )
        raw_signals = value.get("signals")
        if not isinstance(raw_signals, list) or len(raw_signals) > 4096:
            raise AuthoringContractError(
                "intent signals must be an array with at most 4096 entries"
            )
        signals = tuple(
            IntentSignalDecl.from_dict(_mapping(item, "intent signal"))
            for item in raw_signals
        )
        signal_ids = [item.signal_id for item in signals]
        if len(signal_ids) != len(set(signal_ids)):
            raise AuthoringContractError(
                "intent signal_id values must be unique within one operation"
            )
        comment = _bounded_latin1(
            value.get("comment"), "comment", maximum=_MAX_COMMENT, allow_empty=True
        )
        if "\\" in comment:
            raise AuthoringContractError("comment backslash escaping is not supported")
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "insert-stock-symbol",
            _query(value.get("query")),
            SymbolRef.from_dict(_mapping(value.get("parent"), "parent"), "parent"),
            comment,
            signals,
            _cue_map(value.get("input_cues"), "input_cues"),
            _cue_map(value.get("output_cues"), "output_cues"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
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
        }


@dataclass(frozen=True)
class RebindStockPinIntentOp:
    step_id: str
    operation_id: str
    op: str
    query: str
    target: SymbolRef
    direction: str
    pin: int
    replacement: ReplacementRef
    delete_old_signal: bool

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RebindStockPinIntentOp":
        _exact(
            value,
            {
                "op",
                "step_id",
                "operation_id",
                "query",
                "target",
                "direction",
                "pin",
                "replacement",
                "delete_old_signal",
            },
            "rebind-stock-pin intent operation",
        )
        direction = value.get("direction")
        if direction not in {"input", "output"}:
            raise AuthoringContractError("direction must be input or output")
        delete_old_signal = value.get("delete_old_signal")
        if not isinstance(delete_old_signal, bool):
            raise AuthoringContractError("delete_old_signal must be boolean")
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "rebind-stock-pin",
            _query(value.get("query")),
            SymbolRef.from_dict(_mapping(value.get("target"), "target"), "target"),
            direction,
            _positive_handle(value.get("pin"), "pin"),
            ReplacementRef.from_dict(
                _mapping(value.get("replacement"), "replacement"), "replacement"
            ),
            delete_old_signal,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
            "step_id": self.step_id,
            "operation_id": self.operation_id,
            "query": self.query,
            "target": self.target.to_dict(),
            "direction": self.direction,
            "pin": self.pin,
            "replacement": self.replacement.to_dict(),
            "delete_old_signal": self.delete_old_signal,
        }


@dataclass(frozen=True)
class RemoveStockSymbolIntentOp:
    step_id: str
    operation_id: str
    op: str
    query: str
    target: SymbolRef
    delete_signals: tuple[SignalRef, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RemoveStockSymbolIntentOp":
        _exact(
            value,
            {"op", "step_id", "operation_id", "query", "target", "delete_signals"},
            "remove-stock-symbol intent operation",
        )
        raw_delete = value.get("delete_signals")
        if not isinstance(raw_delete, list) or len(raw_delete) > 4096:
            raise AuthoringContractError(
                "delete_signals must be an array with at most 4096 entries"
            )
        delete_signals = tuple(
            SignalRef.from_dict(
                _mapping(item, "delete_signals item"), "delete_signals item"
            )
            for item in raw_delete
        )
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            require_identifier(value.get("operation_id"), "operation_id"),
            "remove-stock-symbol",
            _query(value.get("query")),
            SymbolRef.from_dict(_mapping(value.get("target"), "target"), "target"),
            delete_signals,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
            "step_id": self.step_id,
            "operation_id": self.operation_id,
            "query": self.query,
            "target": self.target.to_dict(),
            "delete_signals": [item.to_dict() for item in self.delete_signals],
        }


IntentOperation = (
    InsertStockSymbolIntentOp | RebindStockPinIntentOp | RemoveStockSymbolIntentOp
)


_TARGET = {"ref": "original", "handle": 20}
_INSERT = {
    "parent": {"ref": "original", "handle": 1},
    "comment": "",
    "signals": [
        {"signal_id": "in1", "mode": "existing", "handle": 4, "name": None, "signal_type": None},
        {"signal_id": "out", "mode": "create", "handle": None, "name": "either", "signal_type": "digital"},
    ],
    "input_cues": {"I1": {"ref": "local", "signal_id": "in1"}, "I2": {"ref": "original", "handle": 5}},
    "output_cues": {"O1": {"ref": "local", "signal_id": "out"}},
}
OPERATION_EXAMPLES: dict[str, dict[str, Any]] = {
    kind: {"op": kind, "step_id": "s1", "operation_id": "op1", **body}
    for kind, body in {
        "insert-stock-symbol": {"query": "or-2", **_INSERT},
        "rebind-stock-pin": {
            "query": "or-2", "target": _TARGET, "direction": "input", "pin": 1,
            "replacement": {"ref": "new", "signal_id": "n", "name": "new_in", "signal_type": "digital"},
            "delete_old_signal": False,
        },
        "remove-stock-symbol": {
            "query": "or-2", "target": _TARGET, "delete_signals": [{"ref": "original", "handle": 6}],
        },
        "insert-module": {"query": "MyModule.umc", "version": "228.70.002.00", **_INSERT, "parameters": {}},
        "insert-stock-symbol-policy": {
            "query": "pulse-stretcher-1x2-dummy", **_INSERT, "dummy_cues": {}, "parameters": {},
        },
        "rebind-pin": {
            "target": _TARGET, "symbol_name": "OR", "direction": "input", "pin": 2,
            "replacement": {"ref": "original", "handle": 5},
        },
        "edit-device-parameter": {
            "target": {"ref": "original", "handle": 30}, "symbol_name": "TSW-770", "query": "6840",
            "parameter": 1, "cue": "PermanentStringSize", "domain": "constant-literal",
            "current_literal": "255d", "new_literal": "512d",
        },
    }.items()
}


_HANDLES = (
    'Handles: in the .smw, the H= of a record; over MCP, program_inspection_page section "symbols" lists '
    'symbol_handle and parent_handle, and "inputs"/"outputs" with symbol_handle list signal_handle.'
)
_MODULE_SOURCE = (
    " query is the module's filename and version its catalog version, as catalog_resolve_module(module_name) "
    'returns them. The cue keys are the module\'s own, as catalog_library_describe section "construction" lists '
    "them; I1, I2 and O1 stand for them here."
)


_NEW_SIGNAL = ' A replacement {"ref": "new", "signal_id", "name", "signal_type"} makes a new signal.'
_IDE_ONLY = " Plan and apply this operation with provider ide."


def parse_with_example(op: str, parse: Any, value: Mapping[str, Any]) -> Any:
    note = _HANDLES + {
        "insert-module": _MODULE_SOURCE, "rebind-pin": _NEW_SIGNAL + _IDE_ONLY, "edit-device-parameter": _IDE_ONLY,
    }.get(op, "")
    return parse_operation(op, parse, value, OPERATION_EXAMPLES[op], note)


def _operation_from_dict(value: Mapping[str, Any]) -> IntentOperation:
    op = value.get("op") if isinstance(value, Mapping) else None
    if op == "insert-stock-symbol":
        return parse_with_example(op, InsertStockSymbolIntentOp.from_dict, value)
    if op == "rebind-stock-pin":
        return parse_with_example(op, RebindStockPinIntentOp.from_dict, value)
    if op == "remove-stock-symbol":
        return parse_with_example(op, RemoveStockSymbolIntentOp.from_dict, value)
    raise AuthoringContractError(
        "intent operation 'op' must be insert-stock-symbol, rebind-stock-pin, or remove-stock-symbol"
    )


@dataclass(frozen=True)
class ProgramEditIntent:
    """A bounded 2..32 step stock-operation intent lowering to edit-plan/v6."""

    project_id: str
    entrypoint: str
    expected_lock_sha256: str
    expected_source_sha256: str
    expected_semantic_ir_sha256: str
    operations: tuple[IntentOperation, ...]

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": INTENT_SCHEMA,
            "project_id": self.project_id,
            "entrypoint": self.entrypoint,
            "expected_lock_sha256": self.expected_lock_sha256,
            "expected_source_sha256": self.expected_source_sha256,
            "expected_semantic_ir_sha256": self.expected_semantic_ir_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProgramEditIntent":
        if not isinstance(value, Mapping):
            raise AuthoringContractError("program-edit intent must be an object")
        try:
            canonical_size = len(canonical_json(value))
        except (TypeError, ValueError) as exc:
            raise AuthoringContractError(
                f"program-edit intent is not canonically serializable: {exc}"
            ) from exc
        if canonical_size > _MAX_INLINE_BYTES:
            raise AuthoringContractError(
                f"program-edit intent exceeds the {_MAX_INLINE_BYTES} byte canonical bound"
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
        if value.get("schema_version") != INTENT_SCHEMA:
            raise AuthoringContractError(f"schema_version must be {INTENT_SCHEMA!r}")
        raw_operations = value.get("operations")
        if (
            not isinstance(raw_operations, list)
            or not _MIN_OPERATIONS <= len(raw_operations) <= _MAX_OPERATIONS
        ):
            raise AuthoringContractError(
                f"intent operations must contain {_MIN_OPERATIONS} through {_MAX_OPERATIONS} entries"
            )
        operations = tuple(
            _operation_from_dict(_mapping(item, "intent operation"))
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
    def load(cls, path: str | Path) -> "ProgramEditIntent":
        return cls.from_dict(_load_edit_plan_document(path))
