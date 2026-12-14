from __future__ import annotations

from dataclasses import dataclass, field
from functools import partial
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, ClassVar, Mapping

from simplwin_assets import canonical_json
from simplwin_assets.models import AssetContractError, require_digest, require_identifier, require_version


EDIT_PLAN_SCHEMA = "simplwin.program-edit/v1"
EDIT_RESULT_SCHEMA = "simplwin.program-edit-result/v1"
WORKFLOW_EVIDENCE_SCHEMA = "simplwin.workflow-evidence/v1"
SIGNAL_TYPES = frozenset({"digital", "analog", "serial"})


class AuthoringContractError(ValueError):
    pass


@dataclass(frozen=True)
class SignalSpec:
    signal_id: str
    mode: str
    name: str
    signal_type: str
    handle: int | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignalSpec":
        _exact(value, {"signal_id", "mode", "name", "signal_type", "handle"}, "signal")
        signal_id = require_identifier(value.get("signal_id"), "signal_id")
        mode = value.get("mode")
        if mode not in {"create", "existing"}:
            raise AuthoringContractError("signal mode must be create or existing")
        name = _bounded_latin1(value.get("name"), "signal name", maximum=512)
        signal_type = value.get("signal_type")
        if signal_type not in SIGNAL_TYPES:
            raise AuthoringContractError(
                "signal_type must be digital, analog, or serial"
            )
        handle = value.get("handle")
        if mode == "create":
            if handle is not None:
                raise AuthoringContractError("created signal handle must be null")
        elif isinstance(handle, bool) or not isinstance(handle, int) or handle <= 0:
            raise AuthoringContractError(
                "existing signal handle must be a positive integer"
            )
        return cls(signal_id, mode, name, signal_type, handle)

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "mode": self.mode,
            "name": self.name,
            "signal_type": self.signal_type,
            "handle": self.handle,
        }


@dataclass(frozen=True)
class ModuleSelector:
    query: str
    version: str
    expected_asset_id: str
    expected_sha256: str
    expected_interface_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ModuleSelector":
        _exact(
            value,
            {
                "query",
                "version",
                "expected_asset_id",
                "expected_sha256",
                "expected_interface_sha256",
            },
            "module selector",
        )
        return cls(
            _bounded_latin1(value.get("query"), "module query", maximum=512),
            require_version(value.get("version")),
            require_identifier(value.get("expected_asset_id"), "expected_asset_id"),
            require_digest(value.get("expected_sha256"), "expected_sha256"),
            require_digest(
                value.get("expected_interface_sha256"),
                "expected_interface_sha256",
            ),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "query": self.query,
            "version": self.version,
            "expected_asset_id": self.expected_asset_id,
            "expected_sha256": self.expected_sha256,
            "expected_interface_sha256": self.expected_interface_sha256,
        }


@dataclass(frozen=True)
class InsertModuleOperation:
    operation_id: str
    module: ModuleSelector
    parent_handle: int
    comment: str
    input_bindings: Mapping[str, str]
    output_bindings: Mapping[str, str]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertModuleOperation":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "module",
                "parent_handle",
                "comment",
                "input_bindings",
                "output_bindings",
                "parameters",
            },
            "insert-module operation",
        )
        if value.get("op") != "insert-module":
            raise AuthoringContractError("only insert-module is supported by edit v1")
        parent_handle = value.get("parent_handle")
        if (
            isinstance(parent_handle, bool)
            or not isinstance(parent_handle, int)
            or parent_handle <= 0
        ):
            raise AuthoringContractError("parent_handle must be a positive integer")
        comment = _bounded_latin1(
            value.get("comment"), "comment", maximum=2048, allow_empty=True
        )
        if "\\" in comment:
            raise AuthoringContractError(
                "comment backslash escaping is not supported in edit v1"
            )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            ModuleSelector.from_dict(_mapping(value.get("module"), "module")),
            parent_handle,
            comment,
            _string_map(value.get("input_bindings"), "input_bindings"),
            _string_map(value.get("output_bindings"), "output_bindings"),
            _string_map(value.get("parameters"), "parameters", latin1_values=True),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-module",
            "operation_id": self.operation_id,
            "module": self.module.to_dict(),
            "parent_handle": self.parent_handle,
            "comment": self.comment,
            "input_bindings": dict(sorted(self.input_bindings.items())),
            "output_bindings": dict(sorted(self.output_bindings.items())),
            "parameters": dict(sorted(self.parameters.items())),
        }


@dataclass(frozen=True)
class EditPlan:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    signals: tuple[SignalSpec, ...]
    operations: tuple[InsertModuleOperation, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "signals": [item.to_dict() for item in self.signals],
            "operations": [item.to_dict() for item in self.operations],
        }
        # Omitting an absent IR digest preserves the plan's canonical hash.
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlan":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "signals",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA:
            raise AuthoringContractError(f"schema_version must be {EDIT_PLAN_SCHEMA}")
        raw_signals = value.get("signals")
        raw_operations = value.get("operations")
        if not isinstance(raw_signals, list) or len(raw_signals) > 4096:
            raise AuthoringContractError(
                "signals must be an array with at most 4096 entries"
            )
        if (
            not isinstance(raw_operations, list)
            or not raw_operations
            or len(raw_operations) > 256
        ):
            raise AuthoringContractError("operations must contain 1 to 256 entries")
        signals = tuple(
            SignalSpec.from_dict(_mapping(item, "signal")) for item in raw_signals
        )
        operations = tuple(
            InsertModuleOperation.from_dict(_mapping(item, "operation"))
            for item in raw_operations
        )
        signal_ids = [item.signal_id for item in signals]
        operation_ids = [item.operation_id for item in operations]
        if len(signal_ids) != len(set(signal_ids)):
            raise AuthoringContractError("signal_id values must be unique")
        if len(operation_ids) != len(set(operation_ids)):
            raise AuthoringContractError("operation_id values must be unique")
        entrypoint = _safe_entrypoint(value.get("entrypoint"))
        raw_semantic = value.get("expected_semantic_ir_sha256")
        expected_semantic_ir_sha256 = (
            require_digest(raw_semantic, "expected_semantic_ir_sha256")
            if raw_semantic is not None
            else None
        )
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            entrypoint,
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            signals,
            operations,
            expected_semantic_ir_sha256,
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlan":
        return cls.from_dict(_load_edit_plan_document(path))


def _safe_entrypoint(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise AuthoringContractError("entrypoint must be a relative POSIX .smw path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.suffix.casefold() != ".smw"
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise AuthoringContractError("entrypoint must be a relative POSIX .smw path")
    return value


def _bounded_latin1(
    value: object,
    label: str,
    *,
    maximum: int,
    allow_empty: bool = False,
) -> str:
    if (
        not isinstance(value, str)
        or (not allow_empty and not value)
        or len(value) > maximum
        or any(character in value for character in "\x00\r\n")
    ):
        raise AuthoringContractError(f"{label} must be a bounded single-line string")
    try:
        value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise AuthoringContractError(
            f"{label} is not representable in SMW latin-1"
        ) from exc
    return value


def _string_map(
    value: object,
    label: str,
    *,
    latin1_values: bool = False,
    maximum: int = 2048,
) -> dict[str, str]:
    mapping = _mapping(value, label)
    result: dict[str, str] = {}
    for key, item in mapping.items():
        normalized_key = _bounded_latin1(key, f"{label} cue", maximum=512)
        normalized_value = _bounded_latin1(
            item,
            f"{label} value",
            maximum=maximum,
            allow_empty=latin1_values,
        )
        result[normalized_key] = normalized_value
    return result


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise AuthoringContractError(f"{label} must be an object")
    return value


_KEY_NAMES_SHOWN = 12
_KEY_NAME_CHARS = 48


def _key_list(names: set[str]) -> str:
    ordered = sorted(names)
    shown = [
        "".join(ch if ch.isprintable() else "?" for ch in name[:_KEY_NAME_CHARS])
        for name in ordered[:_KEY_NAMES_SHOWN]
    ]
    more = len(ordered) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def describe_key_mismatch(
    keys: set[str], required: set[str], optional: set[str] = frozenset()
) -> str:
    """Return ': missing ...; unknown ...' for a mapping whose keys break its contract."""
    missing = required - keys
    unknown = keys - required - optional
    parts = []
    if missing:
        parts.append(f"missing {_key_list(missing)}")
    if unknown:
        parts.append(f"unknown {_key_list(unknown)}")
        if optional - keys:
            parts.append(f"optional {_key_list(optional - keys)}")
    return ": " + "; ".join(parts) if parts else ""


def _exact(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    if set(value) != expected:
        raise AuthoringContractError(
            f"{label} contains unknown/missing keys{describe_key_mismatch(set(value), expected)}"
        )


def _exact_with_optional(
    value: Mapping[str, Any],
    required: set[str],
    optional: set[str],
    label: str,
) -> None:
    keys = set(value)
    if not required <= keys or not (keys - required) <= optional:
        raise AuthoringContractError(
            f"{label} contains unknown/missing keys"
            f"{describe_key_mismatch(keys, required, optional)}"
        )


def parse_operation(op: str, parse: Any, value: Mapping[str, Any], example: Mapping[str, Any], note: str) -> Any:
    """Append one whole valid operation of the refused kind to its shape refusal."""
    try:
        return parse(value)
    except (AuthoringContractError, AssetContractError) as exc:
        shown = json.dumps(example, separators=(",", ":"))
        raise type(exc)(f"{exc}. A valid {op} operation: {shown}. {note}") from exc


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuthoringContractError(f"duplicate edit-plan key: {key}")
        result[key] = value
    return result


EDIT_PLAN_SCHEMA_V2 = "simplwin.program-edit/v2"
EDIT_RESULT_SCHEMA_V2 = "simplwin.program-edit-result/v2"
WORKFLOW_EVIDENCE_SCHEMA_V2 = "simplwin.workflow-evidence/v2"


@dataclass(frozen=True)
class StockSymbolSelector:
    query: str
    version: str
    expected_asset_id: str
    expected_sha256: str
    expected_entry_digest: str
    expected_shape_digest: str
    code: int
    encoder_profile: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "StockSymbolSelector":
        _exact(
            value,
            {
                "query",
                "version",
                "expected_asset_id",
                "expected_sha256",
                "expected_entry_digest",
                "expected_shape_digest",
                "code",
                "encoder_profile",
            },
            "stock-symbol selector",
        )
        code = value.get("code")
        if isinstance(code, bool) or not isinstance(code, int) or code < 0:
            raise AuthoringContractError(
                "stock-symbol selector code must be a non-negative integer"
            )
        return cls(
            _bounded_latin1(value.get("query"), "stock-symbol query", maximum=512),
            require_version(value.get("version")),
            require_identifier(value.get("expected_asset_id"), "expected_asset_id"),
            require_digest(value.get("expected_sha256"), "expected_sha256"),
            require_digest(value.get("expected_entry_digest"), "expected_entry_digest"),
            require_digest(value.get("expected_shape_digest"), "expected_shape_digest"),
            code,
            _bounded_latin1(
                value.get("encoder_profile"), "encoder_profile", maximum=128
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "version": self.version,
            "expected_asset_id": self.expected_asset_id,
            "expected_sha256": self.expected_sha256,
            "expected_entry_digest": self.expected_entry_digest,
            "expected_shape_digest": self.expected_shape_digest,
            "code": self.code,
            "encoder_profile": self.encoder_profile,
        }


@dataclass(frozen=True)
class InsertStockSymbolOperation:
    operation_id: str
    stock_symbol: StockSymbolSelector
    parent_handle: int
    comment: str
    input_bindings: Mapping[str, str]
    output_bindings: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertStockSymbolOperation":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "stock_symbol",
                "parent_handle",
                "comment",
                "input_bindings",
                "output_bindings",
            },
            "insert-stock-symbol operation",
        )
        if value.get("op") != "insert-stock-symbol":
            raise AuthoringContractError(
                "only insert-stock-symbol is supported by this constructor"
            )
        parent_handle = value.get("parent_handle")
        if (
            isinstance(parent_handle, bool)
            or not isinstance(parent_handle, int)
            or parent_handle <= 0
        ):
            raise AuthoringContractError("parent_handle must be a positive integer")
        comment = _bounded_latin1(
            value.get("comment"), "comment", maximum=2048, allow_empty=True
        )
        if "\\" in comment:
            raise AuthoringContractError(
                "comment backslash escaping is not supported in edit v2"
            )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            StockSymbolSelector.from_dict(
                _mapping(value.get("stock_symbol"), "stock_symbol")
            ),
            parent_handle,
            comment,
            _string_map(value.get("input_bindings"), "input_bindings"),
            _string_map(value.get("output_bindings"), "output_bindings"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-stock-symbol",
            "operation_id": self.operation_id,
            "stock_symbol": self.stock_symbol.to_dict(),
            "parent_handle": self.parent_handle,
            "comment": self.comment,
            "input_bindings": dict(sorted(self.input_bindings.items())),
            "output_bindings": dict(sorted(self.output_bindings.items())),
        }


EditOperationV2 = InsertModuleOperation | InsertStockSymbolOperation


def _operation_v2_from_dict(value: Mapping[str, Any]) -> EditOperationV2:
    op = value.get("op") if isinstance(value, Mapping) else None
    if op == "insert-module":
        return InsertModuleOperation.from_dict(value)
    if op == "insert-stock-symbol":
        return InsertStockSymbolOperation.from_dict(value)
    raise AuthoringContractError(
        "edit v2 operation 'op' must be insert-module or insert-stock-symbol"
    )


@dataclass(frozen=True)
class EditPlanV2:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    signals: tuple[SignalSpec, ...]
    operations: tuple[EditOperationV2, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V2,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "signals": [item.to_dict() for item in self.signals],
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV2":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "signals",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V2:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V2}"
            )
        raw_signals = value.get("signals")
        raw_operations = value.get("operations")
        if not isinstance(raw_signals, list) or len(raw_signals) > 4096:
            raise AuthoringContractError(
                "signals must be an array with at most 4096 entries"
            )
        if (
            not isinstance(raw_operations, list)
            or not raw_operations
            or len(raw_operations) > 256
        ):
            raise AuthoringContractError("operations must contain 1 to 256 entries")
        signals = tuple(
            SignalSpec.from_dict(_mapping(item, "signal")) for item in raw_signals
        )
        operations = tuple(
            _operation_v2_from_dict(_mapping(item, "operation"))
            for item in raw_operations
        )
        signal_ids = [item.signal_id for item in signals]
        operation_ids = [item.operation_id for item in operations]
        if len(signal_ids) != len(set(signal_ids)):
            raise AuthoringContractError("signal_id values must be unique")
        if len(operation_ids) != len(set(operation_ids)):
            raise AuthoringContractError("operation_id values must be unique")
        entrypoint = _safe_entrypoint(value.get("entrypoint"))
        raw_semantic = value.get("expected_semantic_ir_sha256")
        expected_semantic_ir_sha256 = (
            require_digest(raw_semantic, "expected_semantic_ir_sha256")
            if raw_semantic is not None
            else None
        )
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            entrypoint,
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            signals,
            operations,
            expected_semantic_ir_sha256,
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV2":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V3 = "simplwin.program-edit/v3"
EDIT_RESULT_SCHEMA_V3 = "simplwin.program-edit-result/v3"


@dataclass(frozen=True)
class InsertStockSymbolOperationV3:
    operation_id: str
    stock_symbol: StockSymbolSelector
    parent_handle: int
    comment: str
    input_bindings: Mapping[str, str]
    output_bindings: Mapping[str, str]
    dummy_bindings: Mapping[str, str]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertStockSymbolOperationV3":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "stock_symbol",
                "parent_handle",
                "comment",
                "input_bindings",
                "output_bindings",
                "dummy_bindings",
                "parameters",
            },
            "insert-stock-symbol operation",
        )
        if value.get("op") != "insert-stock-symbol":
            raise AuthoringContractError(
                "only insert-stock-symbol is supported by this constructor"
            )
        parent_handle = value.get("parent_handle")
        if (
            isinstance(parent_handle, bool)
            or not isinstance(parent_handle, int)
            or parent_handle <= 0
        ):
            raise AuthoringContractError("parent_handle must be a positive integer")
        comment = _bounded_latin1(
            value.get("comment"), "comment", maximum=2048, allow_empty=True
        )
        if "\\" in comment:
            raise AuthoringContractError(
                "comment backslash escaping is not supported in edit v3"
            )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            StockSymbolSelector.from_dict(
                _mapping(value.get("stock_symbol"), "stock_symbol")
            ),
            parent_handle,
            comment,
            _string_map(value.get("input_bindings"), "input_bindings"),
            _string_map(value.get("output_bindings"), "output_bindings"),
            _string_map(value.get("dummy_bindings"), "dummy_bindings"),
            _string_map(
                value.get("parameters"),
                "parameters",
                latin1_values=True,
                maximum=128,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-stock-symbol",
            "operation_id": self.operation_id,
            "stock_symbol": self.stock_symbol.to_dict(),
            "parent_handle": self.parent_handle,
            "comment": self.comment,
            "input_bindings": dict(sorted(self.input_bindings.items())),
            "output_bindings": dict(sorted(self.output_bindings.items())),
            "dummy_bindings": dict(sorted(self.dummy_bindings.items())),
            "parameters": dict(sorted(self.parameters.items())),
        }


EditOperationV3 = InsertModuleOperation | InsertStockSymbolOperationV3


def _operation_v3_from_dict(value: Mapping[str, Any]) -> EditOperationV3:
    op = value.get("op") if isinstance(value, Mapping) else None
    if op == "insert-module":
        return InsertModuleOperation.from_dict(value)
    if op == "insert-stock-symbol":
        return InsertStockSymbolOperationV3.from_dict(value)
    raise AuthoringContractError(
        "edit v3 operation 'op' must be insert-module or insert-stock-symbol"
    )


@dataclass(frozen=True)
class EditPlanV3:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    signals: tuple[SignalSpec, ...]
    operations: tuple[EditOperationV3, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V3,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "signals": [item.to_dict() for item in self.signals],
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV3":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "signals",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V3:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V3}"
            )
        raw_signals = value.get("signals")
        raw_operations = value.get("operations")
        if not isinstance(raw_signals, list) or len(raw_signals) > 4096:
            raise AuthoringContractError(
                "signals must be an array with at most 4096 entries"
            )
        if (
            not isinstance(raw_operations, list)
            or not raw_operations
            or len(raw_operations) > 256
        ):
            raise AuthoringContractError("operations must contain 1 to 256 entries")
        signals = tuple(
            SignalSpec.from_dict(_mapping(item, "signal")) for item in raw_signals
        )
        operations = tuple(
            _operation_v3_from_dict(_mapping(item, "operation"))
            for item in raw_operations
        )
        signal_ids = [item.signal_id for item in signals]
        operation_ids = [item.operation_id for item in operations]
        if len(signal_ids) != len(set(signal_ids)):
            raise AuthoringContractError("signal_id values must be unique")
        if len(operation_ids) != len(set(operation_ids)):
            raise AuthoringContractError("operation_id values must be unique")
        entrypoint = _safe_entrypoint(value.get("entrypoint"))
        raw_semantic = value.get("expected_semantic_ir_sha256")
        expected_semantic_ir_sha256 = (
            require_digest(raw_semantic, "expected_semantic_ir_sha256")
            if raw_semantic is not None
            else None
        )
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            entrypoint,
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            signals,
            operations,
            expected_semantic_ir_sha256,
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV3":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V4 = "simplwin.program-edit/v4"
EDIT_RESULT_SCHEMA_V4 = "simplwin.program-edit-result/v4"
WORKFLOW_EVIDENCE_SCHEMA_V4 = "simplwin.workflow-evidence/v4"


@dataclass(frozen=True)
class DeleteSignalPreconditionV4:
    handle: int
    name: str
    signal_type: str
    expected_semantic_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DeleteSignalPreconditionV4":
        _exact(
            value,
            {"handle", "name", "signal_type", "expected_semantic_sha256"},
            "delete-signal precondition",
        )
        handle = value.get("handle")
        if isinstance(handle, bool) or not isinstance(handle, int) or handle <= 0:
            raise AuthoringContractError(
                "delete-signal handle must be a positive integer"
            )
        signal_type = value.get("signal_type")
        if signal_type not in SIGNAL_TYPES:
            raise AuthoringContractError(
                "delete-signal signal_type must be digital, analog, or serial"
            )
        return cls(
            handle,
            _bounded_latin1(value.get("name"), "delete-signal name", maximum=512),
            signal_type,
            require_digest(
                value.get("expected_semantic_sha256"),
                "delete-signal expected_semantic_sha256",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "name": self.name,
            "signal_type": self.signal_type,
            "expected_semantic_sha256": self.expected_semantic_sha256,
        }


@dataclass(frozen=True)
class RemoveStockSymbolOperationV4:
    operation_id: str
    stock_symbol: StockSymbolSelector
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    delete_signals: tuple[DeleteSignalPreconditionV4, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RemoveStockSymbolOperationV4":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "stock_symbol",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "delete_signals",
            },
            "remove-stock-symbol operation",
        )
        if value.get("op") != "remove-stock-symbol":
            raise AuthoringContractError(
                "only remove-stock-symbol is supported by edit v4"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        raw_delete_signals = value.get("delete_signals")
        if not isinstance(raw_delete_signals, list) or len(raw_delete_signals) > 4096:
            raise AuthoringContractError(
                "delete_signals must be an array with at most 4096 entries"
            )
        delete_signals = tuple(
            DeleteSignalPreconditionV4.from_dict(
                _mapping(item, "delete-signal precondition")
            )
            for item in raw_delete_signals
        )
        signal_handles = [item.handle for item in delete_signals]
        if len(signal_handles) != len(set(signal_handles)):
            raise AuthoringContractError("delete-signal handles must be unique")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            StockSymbolSelector.from_dict(
                _mapping(value.get("stock_symbol"), "stock_symbol")
            ),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            delete_signals,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "remove-stock-symbol",
            "operation_id": self.operation_id,
            "stock_symbol": self.stock_symbol.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "delete_signals": [item.to_dict() for item in self.delete_signals],
        }


@dataclass(frozen=True)
class EditPlanV4:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[RemoveStockSymbolOperationV4, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V4,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV4":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V4:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V4}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v4 operations must contain exactly one removal"
            )
        operations = tuple(
            RemoveStockSymbolOperationV4.from_dict(_mapping(item, "operation"))
            for item in raw_operations
        )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            operations,
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV4":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V5 = "simplwin.program-edit/v5"
EDIT_RESULT_SCHEMA_V5 = "simplwin.program-edit-result/v5"
WORKFLOW_EVIDENCE_SCHEMA_V5 = "simplwin.workflow-evidence/v5"


@dataclass(frozen=True)
class SignalIdentityV5:
    handle: int
    name: str
    signal_type: str
    expected_semantic_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignalIdentityV5":
        _exact(
            value,
            {"handle", "name", "signal_type", "expected_semantic_sha256"},
            "signal identity",
        )
        handle = value.get("handle")
        if isinstance(handle, bool) or not isinstance(handle, int) or handle <= 0:
            raise AuthoringContractError("signal identity handle must be positive")
        signal_type = value.get("signal_type")
        if signal_type not in SIGNAL_TYPES:
            raise AuthoringContractError(
                "signal identity type must be digital, analog, or serial"
            )
        return cls(
            handle,
            _bounded_latin1(value.get("name"), "signal identity name", maximum=512),
            signal_type,
            require_digest(
                value.get("expected_semantic_sha256"),
                "signal identity expected_semantic_sha256",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "name": self.name,
            "signal_type": self.signal_type,
            "expected_semantic_sha256": self.expected_semantic_sha256,
        }


@dataclass(frozen=True)
class ReplacementSignalV5:
    mode: str
    handle: int | None
    name: str
    signal_type: str
    expected_semantic_sha256: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReplacementSignalV5":
        _exact(
            value,
            {"mode", "handle", "name", "signal_type", "expected_semantic_sha256"},
            "replacement signal",
        )
        mode = value.get("mode")
        if mode not in {"existing", "create"}:
            raise AuthoringContractError(
                "replacement signal mode must be existing or create"
            )
        signal_type = value.get("signal_type")
        if signal_type not in SIGNAL_TYPES:
            raise AuthoringContractError(
                "replacement signal type must be digital, analog, or serial"
            )
        handle = value.get("handle")
        digest = value.get("expected_semantic_sha256")
        if mode == "create":
            if handle is not None or digest is not None:
                raise AuthoringContractError(
                    "created replacement handle and semantic digest must be null"
                )
        else:
            if isinstance(handle, bool) or not isinstance(handle, int) or handle <= 0:
                raise AuthoringContractError(
                    "existing replacement handle must be positive"
                )
            digest = require_digest(digest, "replacement expected_semantic_sha256")
        return cls(
            mode,
            handle,
            _bounded_latin1(value.get("name"), "replacement signal name", maximum=512),
            signal_type,
            digest,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "handle": self.handle,
            "name": self.name,
            "signal_type": self.signal_type,
            "expected_semantic_sha256": self.expected_semantic_sha256,
        }


@dataclass(frozen=True)
class RebindStockPinOperationV5:
    operation_id: str
    stock_symbol: StockSymbolSelector
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    direction: str
    pin: int
    cue: str
    current_signal: SignalIdentityV5
    replacement_signal: ReplacementSignalV5
    delete_old_signal: bool

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RebindStockPinOperationV5":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "stock_symbol",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "direction",
                "pin",
                "cue",
                "current_signal",
                "replacement_signal",
                "delete_old_signal",
            },
            "rebind-stock-pin operation",
        )
        if value.get("op") != "rebind-stock-pin":
            raise AuthoringContractError(
                "only rebind-stock-pin is supported by edit v5"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle", "pin"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        direction = value.get("direction")
        if direction not in {"input", "output"}:
            raise AuthoringContractError("direction must be input or output")
        delete_old_signal = value.get("delete_old_signal")
        if not isinstance(delete_old_signal, bool):
            raise AuthoringContractError("delete_old_signal must be boolean")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            StockSymbolSelector.from_dict(
                _mapping(value.get("stock_symbol"), "stock_symbol")
            ),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            direction,
            handles["pin"],
            _bounded_latin1(value.get("cue"), "pin cue", maximum=512),
            SignalIdentityV5.from_dict(
                _mapping(value.get("current_signal"), "current_signal")
            ),
            ReplacementSignalV5.from_dict(
                _mapping(value.get("replacement_signal"), "replacement_signal")
            ),
            delete_old_signal,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "rebind-stock-pin",
            "operation_id": self.operation_id,
            "stock_symbol": self.stock_symbol.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "direction": self.direction,
            "pin": self.pin,
            "cue": self.cue,
            "current_signal": self.current_signal.to_dict(),
            "replacement_signal": self.replacement_signal.to_dict(),
            "delete_old_signal": self.delete_old_signal,
        }


@dataclass(frozen=True)
class EditPlanV5:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[RebindStockPinOperationV5, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V5,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV5":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V5:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V5}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v5 operations must contain exactly one rebind"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                RebindStockPinOperationV5.from_dict(_mapping(item, "operation"))
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV5":
        return cls.from_dict(_load_edit_plan_document(path))


# A sparse module instance gets its pin indices from declared counts in its locked interface.

EDIT_PLAN_SCHEMA_V7 = "simplwin.program-edit/v7"
EDIT_RESULT_SCHEMA_V7 = "simplwin.program-edit-result/v7"
WORKFLOW_EVIDENCE_SCHEMA_V7 = "simplwin.workflow-evidence/v7"


@dataclass(frozen=True)
class RebindModulePinOperationV7:
    operation_id: str
    module: ModuleSelector
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    direction: str
    pin: int
    cue: str
    current_signal: SignalIdentityV5
    replacement_signal: ReplacementSignalV5
    delete_old_signal: bool

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RebindModulePinOperationV7":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "module",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "direction",
                "pin",
                "cue",
                "current_signal",
                "replacement_signal",
                "delete_old_signal",
            },
            "rebind-module-pin operation",
        )
        if value.get("op") != "rebind-module-pin":
            raise AuthoringContractError(
                "only rebind-module-pin is supported by edit v7"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle", "pin"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        direction = value.get("direction")
        if direction not in {"input", "output"}:
            raise AuthoringContractError("direction must be input or output")
        delete_old_signal = value.get("delete_old_signal")
        if not isinstance(delete_old_signal, bool):
            raise AuthoringContractError("delete_old_signal must be boolean")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            ModuleSelector.from_dict(_mapping(value.get("module"), "module")),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            direction,
            handles["pin"],
            _bounded_latin1(value.get("cue"), "pin cue", maximum=512),
            SignalIdentityV5.from_dict(
                _mapping(value.get("current_signal"), "current_signal")
            ),
            ReplacementSignalV5.from_dict(
                _mapping(value.get("replacement_signal"), "replacement_signal")
            ),
            delete_old_signal,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "rebind-module-pin",
            "operation_id": self.operation_id,
            "module": self.module.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "direction": self.direction,
            "pin": self.pin,
            "cue": self.cue,
            "current_signal": self.current_signal.to_dict(),
            "replacement_signal": self.replacement_signal.to_dict(),
            "delete_old_signal": self.delete_old_signal,
        }


@dataclass(frozen=True)
class EditPlanV7:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[RebindModulePinOperationV7, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V7,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV7":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V7:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V7}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v7 operations must contain exactly one rebind"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                RebindModulePinOperationV7.from_dict(_mapping(item, "operation"))
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV7":
        return cls.from_dict(_load_edit_plan_document(path))


# A device symbol has no module interface or stock row. Its pin contract comes from the build's locked symbol library.
EDIT_PLAN_SCHEMA_V8 = "simplwin.program-edit/v8"

_LIBRARY_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_LIBRARY_RELEASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DEVICE_HANDLE = re.compile(r"^[0-9]{1,12}$")
_MODEL_CODE = re.compile(r"^[1-9][0-9]{0,9}$")


@dataclass(frozen=True)
class DeviceSymbolSelectorV8:
    """Pin the derived contract as well as its inputs so a change in derivation invalidates the plan."""

    enumerated_filename: str
    enumerated_sha256: str
    compact_filename: str
    compact_sha256: str
    library_release: str
    symbol_code: int
    device_model_code: str
    expected_contract_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DeviceSymbolSelectorV8":
        _exact(
            value,
            {
                "library",
                "symbol_code",
                "device_model_code",
                "expected_contract_sha256",
            },
            "device symbol selector",
        )
        library = _mapping(value.get("library"), "library")
        _exact(library, {"enumerated", "compact", "release"}, "library")
        views: dict[str, tuple[str, str]] = {}
        for label in ("enumerated", "compact"):
            view = _mapping(library.get(label), f"{label} library view")
            _exact(view, {"filename", "sha256"}, f"{label} library view")
            filename = view.get("filename")
            if not isinstance(filename, str) or not _LIBRARY_FILENAME.fullmatch(
                filename
            ):
                raise AuthoringContractError(
                    f"{label} library filename must be a flat name"
                )
            views[label] = (
                filename,
                require_digest(view.get("sha256"), f"{label} library sha256"),
            )
        release = library.get("release")
        if not isinstance(release, str) or not _LIBRARY_RELEASE.fullmatch(release):
            raise AuthoringContractError("library release is malformed")
        code = value.get("symbol_code")
        if isinstance(code, bool) or not isinstance(code, int) or code <= 0:
            raise AuthoringContractError("symbol_code must be a positive integer")
        model = value.get("device_model_code")
        if not isinstance(model, str) or not _MODEL_CODE.fullmatch(model):
            raise AuthoringContractError("device_model_code is malformed")
        return cls(
            views["enumerated"][0],
            views["enumerated"][1],
            views["compact"][0],
            views["compact"][1],
            release,
            code,
            model,
            require_digest(
                value.get("expected_contract_sha256"), "expected_contract_sha256"
            ),
        )

    def library_selector(self) -> dict[str, Any]:
        return {
            "enumerated": {
                "filename": self.enumerated_filename,
                "sha256": self.enumerated_sha256,
            },
            "compact": {
                "filename": self.compact_filename,
                "sha256": self.compact_sha256,
            },
            "release": self.library_release,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "library": self.library_selector(),
            "symbol_code": self.symbol_code,
            "device_model_code": self.device_model_code,
            "expected_contract_sha256": self.expected_contract_sha256,
        }


@dataclass(frozen=True)
class RebindDevicePinOperationV8:
    operation_id: str
    device_symbol: DeviceSymbolSelectorV8
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    device_handle: str
    expected_device_semantic_sha256: str
    direction: str
    pin: int
    cue: str
    current_signal: SignalIdentityV5
    replacement_signal: ReplacementSignalV5
    delete_old_signal: bool

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RebindDevicePinOperationV8":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "device_symbol",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "device_handle",
                "expected_device_semantic_sha256",
                "direction",
                "pin",
                "cue",
                "current_signal",
                "replacement_signal",
                "delete_old_signal",
            },
            "rebind-device-pin operation",
        )
        if value.get("op") != "rebind-device-pin":
            raise AuthoringContractError(
                "only rebind-device-pin is supported by edit v8"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle", "pin"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        device_handle = value.get("device_handle")
        if not isinstance(device_handle, str) or not _DEVICE_HANDLE.fullmatch(
            device_handle
        ):
            raise AuthoringContractError(
                "device_handle must be a decimal handle string"
            )
        direction = value.get("direction")
        if direction not in {"input", "output"}:
            raise AuthoringContractError("direction must be input or output")
        delete_old_signal = value.get("delete_old_signal")
        if not isinstance(delete_old_signal, bool):
            raise AuthoringContractError("delete_old_signal must be boolean")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            DeviceSymbolSelectorV8.from_dict(
                _mapping(value.get("device_symbol"), "device_symbol")
            ),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            device_handle,
            require_digest(
                value.get("expected_device_semantic_sha256"),
                "expected_device_semantic_sha256",
            ),
            direction,
            handles["pin"],
            _bounded_latin1(value.get("cue"), "pin cue", maximum=512),
            SignalIdentityV5.from_dict(
                _mapping(value.get("current_signal"), "current_signal")
            ),
            ReplacementSignalV5.from_dict(
                _mapping(value.get("replacement_signal"), "replacement_signal")
            ),
            delete_old_signal,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "rebind-device-pin",
            "operation_id": self.operation_id,
            "device_symbol": self.device_symbol.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "device_handle": self.device_handle,
            "expected_device_semantic_sha256": self.expected_device_semantic_sha256,
            "direction": self.direction,
            "pin": self.pin,
            "cue": self.cue,
            "current_signal": self.current_signal.to_dict(),
            "replacement_signal": self.replacement_signal.to_dict(),
            "delete_old_signal": self.delete_old_signal,
        }


@dataclass(frozen=True)
class EditPlanV8:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[RebindDevicePinOperationV8, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V8,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV8":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V8:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V8}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v8 operations must contain exactly one rebind"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                RebindDevicePinOperationV8.from_dict(_mapping(item, "operation"))
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV8":
        return cls.from_dict(_load_edit_plan_document(path))


# Expanding a panel changes its join space without changing the library row's digest.
EDIT_PLAN_SCHEMA_V9 = "simplwin.program-edit/v9"

_MAX_PIN_EXTENT = 65_536


def _pin_extents(value: Any, label: str) -> tuple[int, int, int]:
    if not isinstance(value, list) or len(value) != 3:
        raise AuthoringContractError(f"{label} must be three list extents")
    extents: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise AuthoringContractError(f"{label} entries must be whole numbers")
        if item > _MAX_PIN_EXTENT:
            raise AuthoringContractError(f"{label} entries are out of range")
        extents.append(item)
    return (extents[0], extents[1], extents[2])


@dataclass(frozen=True)
class RebindExpandableDevicePinOperationV9:
    operation_id: str
    device_symbol: DeviceSymbolSelectorV8
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    device_handle: str
    expected_device_semantic_sha256: str
    expected_input_extents: tuple[int, int, int]
    expected_output_extents: tuple[int, int, int]
    direction: str
    pin: int
    cue: str
    current_signal: SignalIdentityV5
    replacement_signal: ReplacementSignalV5
    delete_old_signal: bool

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "RebindExpandableDevicePinOperationV9":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "device_symbol",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "device_handle",
                "expected_device_semantic_sha256",
                "expected_pin_extents",
                "direction",
                "pin",
                "cue",
                "current_signal",
                "replacement_signal",
                "delete_old_signal",
            },
            "rebind-expandable-device-pin operation",
        )
        if value.get("op") != "rebind-expandable-device-pin":
            raise AuthoringContractError(
                "only rebind-expandable-device-pin is supported by edit v9"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle", "pin"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        device_handle = value.get("device_handle")
        if not isinstance(device_handle, str) or not _DEVICE_HANDLE.fullmatch(
            device_handle
        ):
            raise AuthoringContractError(
                "device_handle must be a decimal handle string"
            )
        extents = _mapping(value.get("expected_pin_extents"), "expected_pin_extents")
        _exact(extents, {"input", "output"}, "expected_pin_extents")
        direction = value.get("direction")
        if direction not in {"input", "output"}:
            raise AuthoringContractError("direction must be input or output")
        delete_old_signal = value.get("delete_old_signal")
        if not isinstance(delete_old_signal, bool):
            raise AuthoringContractError("delete_old_signal must be boolean")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            DeviceSymbolSelectorV8.from_dict(
                _mapping(value.get("device_symbol"), "device_symbol")
            ),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            device_handle,
            require_digest(
                value.get("expected_device_semantic_sha256"),
                "expected_device_semantic_sha256",
            ),
            _pin_extents(extents.get("input"), "expected_pin_extents input"),
            _pin_extents(extents.get("output"), "expected_pin_extents output"),
            direction,
            handles["pin"],
            _bounded_latin1(value.get("cue"), "pin cue", maximum=512),
            SignalIdentityV5.from_dict(
                _mapping(value.get("current_signal"), "current_signal")
            ),
            ReplacementSignalV5.from_dict(
                _mapping(value.get("replacement_signal"), "replacement_signal")
            ),
            delete_old_signal,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "rebind-expandable-device-pin",
            "operation_id": self.operation_id,
            "device_symbol": self.device_symbol.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "device_handle": self.device_handle,
            "expected_device_semantic_sha256": self.expected_device_semantic_sha256,
            "expected_pin_extents": {
                "input": list(self.expected_input_extents),
                "output": list(self.expected_output_extents),
            },
            "direction": self.direction,
            "pin": self.pin,
            "cue": self.cue,
            "current_signal": self.current_signal.to_dict(),
            "replacement_signal": self.replacement_signal.to_dict(),
            "delete_old_signal": self.delete_old_signal,
        }


@dataclass(frozen=True)
class EditPlanV9:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[RebindExpandableDevicePinOperationV9, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V9,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV9":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V9:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V9}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v9 operations must contain exactly one rebind"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                RebindExpandableDevicePinOperationV9.from_dict(
                    _mapping(item, "operation")
                )
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV9":
        return cls.from_dict(_load_edit_plan_document(path))


# Stock parameter edits require both literals to decode under the catalog's duration contract.

EDIT_PLAN_SCHEMA_V10 = "simplwin.program-edit/v10"
EDIT_RESULT_SCHEMA_V10 = "simplwin.program-edit-result/v10"
WORKFLOW_EVIDENCE_SCHEMA_V10 = "simplwin.workflow-evidence/v10"


@dataclass(frozen=True)
class EditParameterValueOperationV10:
    operation_id: str
    stock_symbol: StockSymbolSelector
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    parameter: int
    cue: str
    current_literal: str
    new_literal: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditParameterValueOperationV10":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "stock_symbol",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "parameter",
                "cue",
                "current_literal",
                "new_literal",
            },
            "edit-parameter-value operation",
        )
        if value.get("op") != "edit-parameter-value":
            raise AuthoringContractError(
                "only edit-parameter-value is supported by edit v10"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle", "parameter"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        current_literal = _bounded_latin1(
            value.get("current_literal"), "current_literal", maximum=512
        )
        new_literal = _bounded_latin1(
            value.get("new_literal"), "new_literal", maximum=512
        )
        if new_literal == current_literal:
            raise AuthoringContractError(
                "edit v10 new_literal must differ from current_literal"
            )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            StockSymbolSelector.from_dict(
                _mapping(value.get("stock_symbol"), "stock_symbol")
            ),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            handles["parameter"],
            _bounded_latin1(value.get("cue"), "parameter cue", maximum=512),
            current_literal,
            new_literal,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "edit-parameter-value",
            "operation_id": self.operation_id,
            "stock_symbol": self.stock_symbol.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "parameter": self.parameter,
            "cue": self.cue,
            "current_literal": self.current_literal,
            "new_literal": self.new_literal,
        }


@dataclass(frozen=True)
class EditPlanV10:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[EditParameterValueOperationV10, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V10,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV10":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V10:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V10}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v10 operations must contain exactly one parameter edit"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                EditParameterValueOperationV10.from_dict(_mapping(item, "operation"))
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV10":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V11 = "simplwin.program-edit/v11"
EDIT_RESULT_SCHEMA_V11 = "simplwin.program-edit-result/v11"
WORKFLOW_EVIDENCE_SCHEMA_V11 = "simplwin.workflow-evidence/v11"


@dataclass(frozen=True)
class RetypeStockSymbolOperationV11:
    operation_id: str
    current_stock_symbol: StockSymbolSelector
    replacement_stock_symbol: StockSymbolSelector
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RetypeStockSymbolOperationV11":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "current_stock_symbol",
                "replacement_stock_symbol",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
            },
            "retype-stock-symbol operation",
        )
        if value.get("op") != "retype-stock-symbol":
            raise AuthoringContractError(
                "only retype-stock-symbol is supported by edit v11"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        current = StockSymbolSelector.from_dict(
            _mapping(value.get("current_stock_symbol"), "current_stock_symbol")
        )
        replacement = StockSymbolSelector.from_dict(
            _mapping(value.get("replacement_stock_symbol"), "replacement_stock_symbol")
        )
        if replacement.code == current.code:
            raise AuthoringContractError(
                "edit v11 replacement_stock_symbol must name a different code "
                "than current_stock_symbol"
            )
        if replacement.expected_entry_digest == current.expected_entry_digest:
            raise AuthoringContractError(
                "edit v11 replacement_stock_symbol must name a different catalog "
                "entry than current_stock_symbol"
            )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            current,
            replacement,
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "retype-stock-symbol",
            "operation_id": self.operation_id,
            "current_stock_symbol": self.current_stock_symbol.to_dict(),
            "replacement_stock_symbol": self.replacement_stock_symbol.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
        }


@dataclass(frozen=True)
class EditPlanV11:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[RetypeStockSymbolOperationV11, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V11,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV11":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V11:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V11}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v11 operations must contain exactly one retype"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                RetypeStockSymbolOperationV11.from_dict(_mapping(item, "operation"))
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV11":
        return cls.from_dict(_load_edit_plan_document(path))


# A module parameter has no catalog domain. The current value must decode under the plan's declared domain.

EDIT_PLAN_SCHEMA_V12 = "simplwin.program-edit/v12"

PARAMETER_VALUE_DOMAINS = frozenset(
    {
        "text-literal",
        "ipv4-address-literal",
        "tcp-port-literal",
        "byte-sequence-literal",
    }
)


@dataclass(frozen=True)
class NewParameterValueV12:
    mode: str
    literal: str | None
    bytes_hex: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "NewParameterValueV12":
        _exact(value, {"mode", "literal", "bytes_hex"}, "new parameter value")
        mode = value.get("mode")
        if mode not in {"literal", "bytes"}:
            raise AuthoringContractError(
                "new parameter value mode must be literal or bytes"
            )
        literal = value.get("literal")
        bytes_hex = value.get("bytes_hex")
        if mode == "literal":
            if bytes_hex is not None:
                raise AuthoringContractError(
                    "new parameter value bytes_hex must be null in literal mode"
                )
            literal = _bounded_latin1(literal, "new parameter literal", maximum=512)
        else:
            if literal is not None:
                raise AuthoringContractError(
                    "new parameter value literal must be null in bytes mode"
                )
            if not isinstance(bytes_hex, str) or len(bytes_hex) > 256:
                raise AuthoringContractError(
                    "new parameter value bytes_hex must be a bounded string"
                )
        return cls(mode, literal, bytes_hex)

    def to_dict(self) -> dict[str, Any]:
        return {"mode": self.mode, "literal": self.literal, "bytes_hex": self.bytes_hex}


@dataclass(frozen=True)
class EditModuleParameterValueOperationV12:
    operation_id: str
    module: ModuleSelector
    symbol_handle: int
    parent_handle: int
    expected_symbol_semantic_sha256: str
    parameter: int
    cue: str
    domain: str
    current_literal: str
    new_value: NewParameterValueV12

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "EditModuleParameterValueOperationV12":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "module",
                "symbol_handle",
                "parent_handle",
                "expected_symbol_semantic_sha256",
                "parameter",
                "cue",
                "domain",
                "current_literal",
                "new_value",
            },
            "edit-module-parameter-value operation",
        )
        if value.get("op") != "edit-module-parameter-value":
            raise AuthoringContractError(
                "only edit-module-parameter-value is supported by edit v12"
            )
        handles: dict[str, int] = {}
        for label in ("symbol_handle", "parent_handle", "parameter"):
            candidate = value.get(label)
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate <= 0
            ):
                raise AuthoringContractError(f"{label} must be a positive integer")
            handles[label] = candidate
        domain = value.get("domain")
        if domain not in PARAMETER_VALUE_DOMAINS:
            raise AuthoringContractError(
                f"domain must be one of {sorted(PARAMETER_VALUE_DOMAINS)}"
            )
        new_value = NewParameterValueV12.from_dict(
            _mapping(value.get("new_value"), "new_value")
        )
        expected_mode = "bytes" if domain == "byte-sequence-literal" else "literal"
        if new_value.mode != expected_mode:
            raise AuthoringContractError(
                f"domain {domain!r} requires new_value mode {expected_mode!r}"
            )
        current_literal = _bounded_latin1(
            value.get("current_literal"), "current_literal", maximum=512
        )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            ModuleSelector.from_dict(_mapping(value.get("module"), "module")),
            handles["symbol_handle"],
            handles["parent_handle"],
            require_digest(
                value.get("expected_symbol_semantic_sha256"),
                "expected_symbol_semantic_sha256",
            ),
            handles["parameter"],
            _bounded_latin1(value.get("cue"), "parameter cue", maximum=512),
            domain,
            current_literal,
            new_value,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "edit-module-parameter-value",
            "operation_id": self.operation_id,
            "module": self.module.to_dict(),
            "symbol_handle": self.symbol_handle,
            "parent_handle": self.parent_handle,
            "expected_symbol_semantic_sha256": self.expected_symbol_semantic_sha256,
            "parameter": self.parameter,
            "cue": self.cue,
            "domain": self.domain,
            "current_literal": self.current_literal,
            "new_value": self.new_value.to_dict(),
        }


@dataclass(frozen=True)
class EditPlanV12:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[EditModuleParameterValueOperationV12, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V12,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV12":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V12:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V12}"
            )
        raw_operations = value.get("operations")
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v12 operations must contain exactly one parameter edit"
            )
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            tuple(
                EditModuleParameterValueOperationV12.from_dict(
                    _mapping(item, "operation")
                )
                for item in raw_operations
            ),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV12":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V13 = "simplwin.program-edit/v13"


@dataclass(frozen=True)
class SimplPlusModuleSelectorV13:
    query: str
    version: str
    expected_asset_id: str
    expected_usp_sha256: str
    expected_ush_sha256: str
    expected_interface_sha256: str
    library_name: str
    container_filename: str
    container_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SimplPlusModuleSelectorV13":
        _exact(
            value,
            {
                "query",
                "version",
                "expected_asset_id",
                "expected_usp_sha256",
                "expected_ush_sha256",
                "expected_interface_sha256",
                "simplsharp_library",
            },
            "SIMPL+ module selector",
        )
        query = _bounded_latin1(value.get("query"), "module query", maximum=512)
        if (
            "/" in query
            or "\\" in query
            or PurePosixPath(query).name != query
            or PurePosixPath(query).suffix.casefold() != ".usp"
        ):
            raise AuthoringContractError(
                "SIMPL+ module query must be a flat .usp filename"
            )
        library = _mapping(value.get("simplsharp_library"), "simplsharp_library")
        _exact(library, {"name", "container", "sha256"}, "simplsharp_library")
        name = _bounded_latin1(library.get("name"), "SIMPL# library name", maximum=256)
        container = _bounded_latin1(
            library.get("container"), "SIMPL# container filename", maximum=256
        )
        if (
            "/" in container
            or "\\" in container
            or PurePosixPath(container).name != container
            or PurePosixPath(container).suffix.casefold() != ".clz"
        ):
            raise AuthoringContractError(
                "SIMPL# container must be a flat .clz filename"
            )
        return cls(
            query,
            require_version(value.get("version")),
            require_identifier(value.get("expected_asset_id"), "expected_asset_id"),
            require_digest(value.get("expected_usp_sha256"), "expected_usp_sha256"),
            require_digest(value.get("expected_ush_sha256"), "expected_ush_sha256"),
            require_digest(
                value.get("expected_interface_sha256"),
                "expected_interface_sha256",
            ),
            name,
            container,
            require_digest(library.get("sha256"), "SIMPL# container sha256"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "version": self.version,
            "expected_asset_id": self.expected_asset_id,
            "expected_usp_sha256": self.expected_usp_sha256,
            "expected_ush_sha256": self.expected_ush_sha256,
            "expected_interface_sha256": self.expected_interface_sha256,
            "simplsharp_library": {
                "name": self.library_name,
                "container": self.container_filename,
                "sha256": self.container_sha256,
            },
        }


@dataclass(frozen=True)
class InsertSimplPlusModuleOperationV13:
    operation_id: str
    module: SimplPlusModuleSelectorV13
    parent_handle: int
    comment: str
    input_bindings: Mapping[str, str]
    output_bindings: Mapping[str, str]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertSimplPlusModuleOperationV13":
        _exact(
            value,
            {
                "op",
                "operation_id",
                "module",
                "parent_handle",
                "comment",
                "input_bindings",
                "output_bindings",
                "parameters",
            },
            "insert-simplplus-module operation",
        )
        if value.get("op") != "insert-simplplus-module":
            raise AuthoringContractError(
                "only insert-simplplus-module is supported by edit v13"
            )
        parent_handle = value.get("parent_handle")
        if (
            isinstance(parent_handle, bool)
            or not isinstance(parent_handle, int)
            or parent_handle <= 0
        ):
            raise AuthoringContractError("parent_handle must be a positive integer")
        comment = _bounded_latin1(
            value.get("comment"), "comment", maximum=2048, allow_empty=True
        )
        if "\\" in comment:
            raise AuthoringContractError(
                "comment backslash escaping is not supported in edit v13"
            )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            SimplPlusModuleSelectorV13.from_dict(
                _mapping(value.get("module"), "module")
            ),
            parent_handle,
            comment,
            _string_map(value.get("input_bindings"), "input_bindings"),
            _string_map(value.get("output_bindings"), "output_bindings"),
            _string_map(value.get("parameters"), "parameters", latin1_values=True),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-simplplus-module",
            "operation_id": self.operation_id,
            "module": self.module.to_dict(),
            "parent_handle": self.parent_handle,
            "comment": self.comment,
            "input_bindings": dict(sorted(self.input_bindings.items())),
            "output_bindings": dict(sorted(self.output_bindings.items())),
            "parameters": dict(sorted(self.parameters.items())),
        }


@dataclass(frozen=True)
class EditPlanV13:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    signals: tuple[SignalSpec, ...]
    operations: tuple[InsertSimplPlusModuleOperationV13, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": EDIT_PLAN_SCHEMA_V13,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "signals": [item.to_dict() for item in self.signals],
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV13":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "signals",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V13:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V13}"
            )
        raw_signals = value.get("signals")
        raw_operations = value.get("operations")
        if not isinstance(raw_signals, list) or len(raw_signals) > 4096:
            raise AuthoringContractError(
                "signals must be an array with at most 4096 entries"
            )
        if not isinstance(raw_operations, list) or len(raw_operations) != 1:
            raise AuthoringContractError(
                "edit v13 operations must contain exactly one SIMPL+ insertion"
            )
        signals = tuple(
            SignalSpec.from_dict(_mapping(item, "signal")) for item in raw_signals
        )
        operations = tuple(
            InsertSimplPlusModuleOperationV13.from_dict(_mapping(item, "operation"))
            for item in raw_operations
        )
        signal_ids = [item.signal_id for item in signals]
        if len(signal_ids) != len(set(signal_ids)):
            raise AuthoringContractError("signal_id values must be unique")
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(
                value.get("expected_source_sha256"), "expected_source_sha256"
            ),
            signals,
            operations,
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV13":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V14 = "simplwin.program-edit/v14"
EDIT_RESULT_SCHEMA_V14 = "simplwin.program-edit-result/v14"
DEVICE_TREE_SIGNAL_POLICIES = frozenset({"refuse", "unbind", "same-name"})
DEVICE_TREE_SIGNAL_TYPES = frozenset({"digital", "analog", "serial"})
_IP_ID_TEXT = re.compile(r"^[0-9A-Fa-f]{2}$")
_PIN_KEY = re.compile(r"^[IO][1-9][0-9]{0,8}$")
_MAX_V14_OPERATIONS = 256
_MAX_V14_ITEMS = 4096


def _positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise AuthoringContractError(f"{label} must be a positive integer")
    return value


def _ip_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _IP_ID_TEXT.fullmatch(value):
        raise AuthoringContractError(f"{label} must be two hex digits")
    return value.upper()


def _bounded_list(value: object, label: str, maximum: int) -> list[Any]:
    if not isinstance(value, list) or len(value) > maximum:
        raise AuthoringContractError(f"{label} must be an array of at most {maximum}")
    return value


@dataclass(frozen=True)
class DonorProgramV14:
    sha256: str
    label: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DonorProgramV14":
        _exact(value, {"sha256", "label"}, "donor")
        return cls(
            require_digest(value.get("sha256"), "donor sha256"),
            _bounded_latin1(value.get("label"), "donor label", maximum=255),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"sha256": self.sha256, "label": self.label}


@dataclass(frozen=True)
class EthernetDeviceImportV14:
    donor_symbol_handle: int
    donor_ip_id: str
    model: str
    ip_id: str
    name: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EthernetDeviceImportV14":
        _exact(
            value,
            {"donor_symbol_handle", "donor_ip_id", "model", "ip_id", "name"},
            "ethernet device import",
        )
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            _ip_id(value.get("donor_ip_id"), "donor_ip_id"),
            _bounded_latin1(value.get("model"), "model", maximum=255),
            _ip_id(value.get("ip_id"), "ip_id"),
            _bounded_latin1(value.get("name"), "device name", maximum=255),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "donor_ip_id": self.donor_ip_id,
            "model": self.model,
            "ip_id": self.ip_id,
            "name": self.name,
        }


@dataclass(frozen=True)
class LogicSubtreeImportV14:
    donor_symbol_handle: int
    parent_handle: int

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "LogicSubtreeImportV14":
        _exact(value, {"donor_symbol_handle", "parent_handle"}, "logic subtree import")
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            _positive_int(value.get("parent_handle"), "parent_handle"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "parent_handle": self.parent_handle,
        }


@dataclass(frozen=True)
class SignalBindingV14:
    """``target_signal`` null leaves every pin on ``donor_signal`` unwired."""

    donor_signal: str
    target_signal: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignalBindingV14":
        _exact(value, {"donor_signal", "target_signal"}, "signal binding")
        target = value.get("target_signal")
        return cls(
            _bounded_latin1(value.get("donor_signal"), "donor_signal", maximum=255),
            None
            if target is None
            else _bounded_latin1(target, "target_signal", maximum=255),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"donor_signal": self.donor_signal, "target_signal": self.target_signal}


@dataclass(frozen=True)
class PinBindingV14:
    donor_symbol_handle: int
    pin: str
    signal: str
    signal_type: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PinBindingV14":
        _exact(value, {"donor_symbol_handle", "pin", "signal", "signal_type"}, "pin binding")
        pin = value.get("pin")
        if not isinstance(pin, str) or not _PIN_KEY.fullmatch(pin):
            raise AuthoringContractError("pin must be I<n> or O<n>")
        signal_type = value.get("signal_type")
        if signal_type not in DEVICE_TREE_SIGNAL_TYPES:
            raise AuthoringContractError(
                f"signal_type must be one of {sorted(DEVICE_TREE_SIGNAL_TYPES)}"
            )
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            pin,
            _bounded_latin1(value.get("signal"), "signal", maximum=255),
            signal_type,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "pin": self.pin,
            "signal": self.signal,
            "signal_type": self.signal_type,
        }


@dataclass(frozen=True)
class SymbolCommentV15:
    donor_symbol_handle: int
    comment: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SymbolCommentV15":
        _exact(value, {"donor_symbol_handle", "comment"}, "symbol comment")
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            _bounded_latin1(value.get("comment"), "symbol comment", maximum=255),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"donor_symbol_handle": self.donor_symbol_handle, "comment": self.comment}


@dataclass(frozen=True)
class ImportedModuleParameterV15:
    donor_symbol_handle: int
    module: ModuleSelector
    parameter: int
    cue: str
    domain: str
    current_literal: str
    new_value: NewParameterValueV12

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ImportedModuleParameterV15":
        _exact(
            value,
            {
                "donor_symbol_handle",
                "module",
                "parameter",
                "cue",
                "domain",
                "current_literal",
                "new_value",
            },
            "imported module parameter",
        )
        domain = value.get("domain")
        if domain not in PARAMETER_VALUE_DOMAINS:
            raise AuthoringContractError(
                f"domain must be one of {sorted(PARAMETER_VALUE_DOMAINS)}"
            )
        new_value = NewParameterValueV12.from_dict(_mapping(value.get("new_value"), "new_value"))
        expected_mode = "bytes" if domain == "byte-sequence-literal" else "literal"
        if new_value.mode != expected_mode:
            raise AuthoringContractError(
                f"domain {domain!r} requires new_value mode {expected_mode!r}"
            )
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            ModuleSelector.from_dict(_mapping(value.get("module"), "module")),
            _positive_int(value.get("parameter"), "parameter"),
            _bounded_latin1(value.get("cue"), "parameter cue", maximum=512),
            domain,
            _bounded_latin1(value.get("current_literal"), "current_literal", maximum=512),
            new_value,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "module": self.module.to_dict(),
            "parameter": self.parameter,
            "cue": self.cue,
            "domain": self.domain,
            "current_literal": self.current_literal,
            "new_value": self.new_value.to_dict(),
        }


@dataclass(frozen=True)
class SimplPlusSelectorV15:
    query: str
    version: str
    expected_asset_id: str
    expected_usp_sha256: str
    expected_ush_asset_id: str
    expected_ush_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SimplPlusSelectorV15":
        _exact(
            value,
            {"query", "version", "expected_asset_id", "expected_usp_sha256", "expected_ush_asset_id",
             "expected_ush_sha256"},
            "SIMPL+ selector",
        )
        query = _bounded_latin1(value.get("query"), "SIMPL+ query", maximum=512)
        if PurePosixPath(query).suffix.casefold() != ".usp" or "/" in query or "\\" in query:
            raise AuthoringContractError("SIMPL+ query must be a flat .usp filename")
        return cls(
            query,
            require_version(value.get("version")),
            require_identifier(value.get("expected_asset_id"), "expected_asset_id"),
            require_digest(value.get("expected_usp_sha256"), "expected_usp_sha256"),
            require_identifier(value.get("expected_ush_asset_id"), "expected_ush_asset_id"),
            require_digest(value.get("expected_ush_sha256"), "expected_ush_sha256"),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "query": self.query,
            "version": self.version,
            "expected_asset_id": self.expected_asset_id,
            "expected_usp_sha256": self.expected_usp_sha256,
            "expected_ush_asset_id": self.expected_ush_asset_id,
            "expected_ush_sha256": self.expected_ush_sha256,
        }


SIMPLPLUS_STRING_DOMAINS = frozenset({"text-literal", "ipv4-address-literal"})


@dataclass(frozen=True)
class SimplPlusParameterV15:
    donor_symbol_handle: int
    module: SimplPlusSelectorV15
    parameter: int
    cue: str
    domain: str
    current_literal: str
    new_value: NewParameterValueV12

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SimplPlusParameterV15":
        _exact(
            value,
            {"donor_symbol_handle", "module", "parameter", "cue", "domain", "current_literal", "new_value"},
            "SIMPL+ parameter",
        )
        domain = value.get("domain")
        if domain not in SIMPLPLUS_STRING_DOMAINS:
            raise AuthoringContractError(
                f"SIMPL+ parameter domain must be one of {sorted(SIMPLPLUS_STRING_DOMAINS)}"
            )
        new_value = NewParameterValueV12.from_dict(_mapping(value.get("new_value"), "new_value"))
        if new_value.mode != "literal":
            raise AuthoringContractError("SIMPL+ parameter new_value mode must be 'literal'")
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            SimplPlusSelectorV15.from_dict(_mapping(value.get("module"), "module")),
            _positive_int(value.get("parameter"), "parameter"),
            _bounded_latin1(value.get("cue"), "parameter cue", maximum=512),
            domain,
            _bounded_latin1(value.get("current_literal"), "current_literal", maximum=512, allow_empty=True),
            new_value,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "module": self.module.to_dict(),
            "parameter": self.parameter,
            "cue": self.cue,
            "domain": self.domain,
            "current_literal": self.current_literal,
            "new_value": self.new_value.to_dict(),
        }


@dataclass(frozen=True)
class PanelProjectV15:
    """Target panel-project paths for one imported device's VTP record; null clears a field."""

    donor_symbol_handle: int
    vtp_file: str | None
    sgd_file: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PanelProjectV15":
        _exact(value, {"donor_symbol_handle", "vtp_file", "sgd_file"}, "panel project")
        paths = []
        for label in ("vtp_file", "sgd_file"):
            raw = value.get(label)
            paths.append(None if raw is None else _bounded_latin1(raw, label, maximum=255))
        return cls(_positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"), *paths)

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "vtp_file": self.vtp_file,
            "sgd_file": self.sgd_file,
        }


_V15_IMPORT_KEYS = ("symbol_comments", "module_parameters", "panel_projects", "simplplus_parameters")


@dataclass(frozen=True)
class ImportSubtreesOperationV14:
    operation_id: str
    donor: DonorProgramV14
    ethernet_devices: tuple[EthernetDeviceImportV14, ...]
    logic_subtrees: tuple[LogicSubtreeImportV14, ...]
    signal_bindings: tuple[SignalBindingV14, ...]
    unmapped_signals: str
    pin_bindings: tuple[PinBindingV14, ...]
    reuse_existing_signals: bool
    keep_donor_addresses: bool
    symbol_comments: tuple[SymbolCommentV15, ...] = ()
    module_parameters: tuple[ImportedModuleParameterV15, ...] = ()
    panel_projects: tuple[PanelProjectV15, ...] = ()
    simplplus_parameters: tuple[SimplPlusParameterV15, ...] = ()
    extended: bool = False
    slot_devices: tuple["SlotDeviceImportV16", ...] = ()
    slotted: bool = False
    device_parameters: tuple["ImportedDeviceParameterV17", ...] = ()
    device_typed: bool = False

    @classmethod
    def from_dict(
        cls,
        value: Mapping[str, Any],
        *,
        extended: bool = False,
        slotted: bool = False,
        device_typed: bool = False,
    ) -> "ImportSubtreesOperationV14":
        keys = {
            "op",
            "operation_id",
            "donor",
            "ethernet_devices",
            "logic_subtrees",
            "signal_bindings",
            "unmapped_signals",
            "pin_bindings",
            "reuse_existing_signals",
            "keep_donor_addresses",
        }
        if extended:
            keys |= set(_V15_IMPORT_KEYS)
        if slotted:
            keys |= {"slot_devices"}
        if device_typed:
            keys |= {"device_parameters"}
        _exact(value, keys, "import-subtrees operation")
        flags = {}
        for label in ("reuse_existing_signals", "keep_donor_addresses"):
            if not isinstance(value.get(label), bool):
                raise AuthoringContractError(f"{label} must be a boolean")
            flags[label] = value[label]
        devices = tuple(
            EthernetDeviceImportV14.from_dict(_mapping(item, "ethernet device"))
            for item in _bounded_list(value.get("ethernet_devices"), "ethernet_devices", 64)
        )
        logic = tuple(
            LogicSubtreeImportV14.from_dict(_mapping(item, "logic subtree"))
            for item in _bounded_list(value.get("logic_subtrees"), "logic_subtrees", 64)
        )
        slot_devices: tuple[SlotDeviceImportV16, ...] = ()
        if slotted:
            slot_devices = tuple(
                SlotDeviceImportV16.from_dict(_mapping(item, "slot device"))
                for item in _bounded_list(value.get("slot_devices"), "slot_devices", 64)
            )
            places = [(item.family, item.address) for item in slot_devices]
            if len(set(places)) != len(places):
                raise AuthoringContractError("slot_devices names a slot twice")
        if not devices and not logic and not slot_devices:
            raise AuthoringContractError("import-subtrees needs at least one root")
        bindings = tuple(
            SignalBindingV14.from_dict(_mapping(item, "signal binding"))
            for item in _bounded_list(value.get("signal_bindings"), "signal_bindings", _MAX_V14_ITEMS)
        )
        names = [item.donor_signal.casefold() for item in bindings]
        if len(names) != len(set(names)):
            raise AuthoringContractError("signal_bindings donor_signal values must be unique")
        policy = value.get("unmapped_signals")
        if policy not in DEVICE_TREE_SIGNAL_POLICIES:
            raise AuthoringContractError(
                f"unmapped_signals must be one of {sorted(DEVICE_TREE_SIGNAL_POLICIES)}"
            )
        pins = tuple(
            PinBindingV14.from_dict(_mapping(item, "pin binding"))
            for item in _bounded_list(value.get("pin_bindings"), "pin_bindings", _MAX_V14_ITEMS)
        )
        comments: tuple[SymbolCommentV15, ...] = ()
        parameters: tuple[ImportedModuleParameterV15, ...] = ()
        projects: tuple[PanelProjectV15, ...] = ()
        splus: tuple[SimplPlusParameterV15, ...] = ()
        if extended:
            comments = tuple(
                SymbolCommentV15.from_dict(_mapping(item, "symbol comment"))
                for item in _bounded_list(
                    value.get("symbol_comments"), "symbol_comments", _MAX_V14_ITEMS
                )
            )
            if len({item.donor_symbol_handle for item in comments}) != len(comments):
                raise AuthoringContractError("symbol_comments names a symbol twice")
            parameters = tuple(
                ImportedModuleParameterV15.from_dict(_mapping(item, "module parameter"))
                for item in _bounded_list(
                    value.get("module_parameters"), "module_parameters", _MAX_V14_ITEMS
                )
            )
            if len({(p.donor_symbol_handle, p.parameter) for p in parameters}) != len(parameters):
                raise AuthoringContractError("module_parameters names a parameter twice")
            projects = tuple(
                PanelProjectV15.from_dict(_mapping(item, "panel project"))
                for item in _bounded_list(value.get("panel_projects"), "panel_projects", 64)
            )
            if len({p.donor_symbol_handle for p in projects}) != len(projects):
                raise AuthoringContractError("panel_projects names a device twice")
            splus = tuple(
                SimplPlusParameterV15.from_dict(_mapping(item, "SIMPL+ parameter"))
                for item in _bounded_list(value.get("simplplus_parameters"), "simplplus_parameters", _MAX_V14_ITEMS)
            )
            pairs = [(p.donor_symbol_handle, p.parameter) for p in (*parameters, *splus)]
            if len(set(pairs)) != len(pairs):
                raise AuthoringContractError("a parameter is named twice")
        device_parameters: tuple[ImportedDeviceParameterV17, ...] = ()
        if device_typed:
            device_parameters = tuple(
                ImportedDeviceParameterV17.from_dict(_mapping(item, "device parameter"))
                for item in _bounded_list(value.get("device_parameters"), "device_parameters", _MAX_V14_ITEMS)
            )
            pairs = [(p.donor_symbol_handle, p.parameter) for p in (*parameters, *splus)]
            pairs += [(p.donor_symbol_handle, p.change.parameter) for p in device_parameters]
            if len(set(pairs)) != len(pairs):
                raise AuthoringContractError("a parameter is named twice")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            DonorProgramV14.from_dict(_mapping(value.get("donor"), "donor")),
            devices,
            logic,
            bindings,
            policy,
            pins,
            flags["reuse_existing_signals"],
            flags["keep_donor_addresses"],
            comments,
            parameters,
            projects,
            splus,
            extended,
            slot_devices,
            slotted,
            device_parameters,
            device_typed,
        )

    def to_dict(self) -> dict[str, Any]:
        result = {
            "op": "import-subtrees",
            "operation_id": self.operation_id,
            "donor": self.donor.to_dict(),
            "ethernet_devices": [item.to_dict() for item in self.ethernet_devices],
            "logic_subtrees": [item.to_dict() for item in self.logic_subtrees],
            "signal_bindings": [item.to_dict() for item in self.signal_bindings],
            "unmapped_signals": self.unmapped_signals,
            "pin_bindings": [item.to_dict() for item in self.pin_bindings],
            "reuse_existing_signals": self.reuse_existing_signals,
            "keep_donor_addresses": self.keep_donor_addresses,
        }
        if self.extended:
            result["symbol_comments"] = [item.to_dict() for item in self.symbol_comments]
            result["module_parameters"] = [item.to_dict() for item in self.module_parameters]
            result["panel_projects"] = [item.to_dict() for item in self.panel_projects]
            result["simplplus_parameters"] = [item.to_dict() for item in self.simplplus_parameters]
        if self.slotted:
            result["slot_devices"] = [item.to_dict() for item in self.slot_devices]
        if self.device_typed:
            result["device_parameters"] = [item.to_dict() for item in self.device_parameters]
        return result


@dataclass(frozen=True)
class SetEthernetIpIdOperationV14:
    operation_id: str
    model: str
    current_ip_id: str
    new_ip_id: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SetEthernetIpIdOperationV14":
        _exact(
            value,
            {"op", "operation_id", "model", "current_ip_id", "new_ip_id"},
            "set-ethernet-ip-id operation",
        )
        current = _ip_id(value.get("current_ip_id"), "current_ip_id")
        new = _ip_id(value.get("new_ip_id"), "new_ip_id")
        if current == new:
            raise AuthoringContractError("new_ip_id must differ from current_ip_id")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            _bounded_latin1(value.get("model"), "model", maximum=255),
            current,
            new,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "set-ethernet-ip-id",
            "operation_id": self.operation_id,
            "model": self.model,
            "current_ip_id": self.current_ip_id,
            "new_ip_id": self.new_ip_id,
        }


@dataclass(frozen=True)
class SetEthernetAddressOperationV14:
    operation_id: str
    model: str
    ip_id: str
    current_address: str
    new_address: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SetEthernetAddressOperationV14":
        _exact(
            value,
            {"op", "operation_id", "model", "ip_id", "current_address", "new_address"},
            "set-ethernet-address operation",
        )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            _bounded_latin1(value.get("model"), "model", maximum=255),
            _ip_id(value.get("ip_id"), "ip_id"),
            _bounded_latin1(value.get("current_address"), "current_address", maximum=253),
            _bounded_latin1(value.get("new_address"), "new_address", maximum=253),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "set-ethernet-address",
            "operation_id": self.operation_id,
            "model": self.model,
            "ip_id": self.ip_id,
            "current_address": self.current_address,
            "new_address": self.new_address,
        }


DeviceTreeOperationV14 = (
    ImportSubtreesOperationV14
    | SetEthernetIpIdOperationV14
    | SetEthernetAddressOperationV14
)

_V14_OPERATIONS = {
    "import-subtrees": ImportSubtreesOperationV14,
    "set-ethernet-ip-id": SetEthernetIpIdOperationV14,
    "set-ethernet-address": SetEthernetAddressOperationV14,
}


@dataclass(frozen=True)
class EditPlanV14:
    SCHEMA = EDIT_PLAN_SCHEMA_V14
    EXTENDED = False
    SLOTTED = False
    DEVICE_TYPED = False
    OPERATIONS: ClassVar[Mapping[str, Any]] = _V14_OPERATIONS

    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    operations: tuple[DeviceTreeOperationV14, ...]
    expected_semantic_ir_sha256: str | None = None

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    @property
    def donor_digests(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    item.donor.sha256
                    for item in self.operations
                    if isinstance(item, ImportSubtreesOperationV14)
                }
            )
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": self.SCHEMA,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "operations": [item.to_dict() for item in self.operations],
        }
        if self.expected_semantic_ir_sha256 is not None:
            result["expected_semantic_ir_sha256"] = self.expected_semantic_ir_sha256
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV14":
        _exact_with_optional(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "operations",
            },
            {"expected_semantic_ir_sha256"},
            "edit plan",
        )
        if value.get("schema_version") != cls.SCHEMA:
            raise AuthoringContractError(f"schema_version must be {cls.SCHEMA}")
        raw_operations = value.get("operations")
        if (
            not isinstance(raw_operations, list)
            or not 1 <= len(raw_operations) <= _MAX_V14_OPERATIONS
        ):
            raise AuthoringContractError(
                f"edit v14 operations must contain 1..{_MAX_V14_OPERATIONS} entries"
            )
        operations = []
        for item in raw_operations:
            mapping = _mapping(item, "operation")
            kind = cls.OPERATIONS.get(mapping.get("op"))  # type: ignore[arg-type]
            if kind is None:
                raise AuthoringContractError(
                    f"edit {cls.SCHEMA.rsplit('/', 1)[-1]} op must be one of {sorted(cls.OPERATIONS)}"
                )
            op = mapping["op"]
            example = dict(DEVICE_TREE_EXAMPLES[op])
            parse = kind.from_dict
            if kind is ImportSubtreesOperationV14:
                parse = partial(kind.from_dict, extended=cls.EXTENDED, slotted=cls.SLOTTED, device_typed=cls.DEVICE_TYPED)
                for stated, keys in ((cls.EXTENDED, _V15_IMPORT_KEYS), (cls.SLOTTED, ("slot_devices",)),
                                     (cls.DEVICE_TYPED, ("device_parameters",))):
                    example.update({key: [] for key in keys if stated})
            operations.append(parse_operation(op, parse, mapping, example, _DEVICE_TREE_NOTES.get(op, _SYMBOL_HANDLES)))
        identifiers = [item.operation_id for item in operations]
        if len(identifiers) != len(set(identifiers)):
            raise AuthoringContractError("operation_id values must be unique")
        raw_semantic = value.get("expected_semantic_ir_sha256")
        return cls(
            require_identifier(value.get("project_id"), "project_id"),
            require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
            _safe_entrypoint(value.get("entrypoint")),
            require_digest(value.get("expected_source_sha256"), "expected_source_sha256"),
            tuple(operations),
            (
                require_digest(raw_semantic, "expected_semantic_ir_sha256")
                if raw_semantic is not None
                else None
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV14":
        return cls.from_dict(_load_edit_plan_document(path))


EDIT_PLAN_SCHEMA_V15 = "simplwin.program-edit/v15"
EDIT_RESULT_SCHEMA_V15 = "simplwin.program-edit-result/v15"


@dataclass(frozen=True)
class EditPlanV15(EditPlanV14):
    SCHEMA = EDIT_PLAN_SCHEMA_V15
    EXTENDED = True


EDIT_PLAN_SCHEMA_V16 = "simplwin.program-edit/v16"
EDIT_RESULT_SCHEMA_V16 = "simplwin.program-edit-result/v16"
SLOT_DEVICE_FAMILIES = frozenset({"cresnet", "ir"})


@dataclass(frozen=True)
class SlotDeviceImportV16:
    donor_symbol_handle: int
    model: str
    family: str
    address: str
    name: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SlotDeviceImportV16":
        _exact(value, {"donor_symbol_handle", "model", "family", "address", "name"}, "slot device import")
        family = value.get("family")
        if family not in SLOT_DEVICE_FAMILIES:
            raise AuthoringContractError(f"slot device family must be one of {sorted(SLOT_DEVICE_FAMILIES)}")
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            _bounded_latin1(value.get("model"), "model", maximum=255),
            family,
            _ip_id(value.get("address"), "slot address"),
            _bounded_latin1(value.get("name"), "device name", maximum=255),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "donor_symbol_handle": self.donor_symbol_handle,
            "model": self.model,
            "family": self.family,
            "address": self.address,
            "name": self.name,
        }


@dataclass(frozen=True)
class RemovalRootV16:
    symbol_handle: int
    model: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RemovalRootV16":
        _exact(value, {"symbol_handle", "model"}, "removal root")
        return cls(
            _positive_int(value.get("symbol_handle"), "symbol_handle"),
            _bounded_latin1(value.get("model"), "model", maximum=255),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"symbol_handle": self.symbol_handle, "model": self.model}


@dataclass(frozen=True)
class RemoveSubtreesOperationV16:
    operation_id: str
    roots: tuple[RemovalRootV16, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RemoveSubtreesOperationV16":
        _exact(value, {"op", "operation_id", "roots"}, "remove-subtrees operation")
        roots = tuple(
            RemovalRootV16.from_dict(_mapping(item, "removal root"))
            for item in _bounded_list(value.get("roots"), "roots", 256)
        )
        if not roots:
            raise AuthoringContractError("remove-subtrees needs at least one root")
        if len({item.symbol_handle for item in roots}) != len(roots):
            raise AuthoringContractError("remove-subtrees names a root twice")
        return cls(require_identifier(value.get("operation_id"), "operation_id"), roots)

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "remove-subtrees",
            "operation_id": self.operation_id,
            "roots": [item.to_dict() for item in self.roots],
        }


@dataclass(frozen=True)
class PinEditV16:
    """``current_signal``/``signal`` null mean unwired before/after."""

    symbol_handle: int
    symbol_name: str
    pin: str
    current_signal: str | None
    signal: str | None
    signal_type: str | None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PinEditV16":
        _exact(
            value,
            {"symbol_handle", "symbol_name", "pin", "current_signal", "signal", "signal_type"},
            "pin edit",
        )
        pin = value.get("pin")
        if not isinstance(pin, str) or not _PIN_KEY.fullmatch(pin):
            raise AuthoringContractError("pin must be I<n> or O<n>")
        current, signal, signal_type = value.get("current_signal"), value.get("signal"), value.get("signal_type")
        if signal is None:
            if signal_type is not None:
                raise AuthoringContractError("a pin removal carries no signal_type")
            if current is None:
                raise AuthoringContractError("a pin edit must change the pin")
        elif signal_type not in DEVICE_TREE_SIGNAL_TYPES:
            raise AuthoringContractError(f"signal_type must be one of {sorted(DEVICE_TREE_SIGNAL_TYPES)}")
        return cls(
            _positive_int(value.get("symbol_handle"), "symbol_handle"),
            _bounded_latin1(value.get("symbol_name"), "symbol_name", maximum=255),
            pin,
            None if current is None else _bounded_latin1(current, "current_signal", maximum=255),
            None if signal is None else _bounded_latin1(signal, "signal", maximum=255),
            signal_type,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_handle": self.symbol_handle,
            "symbol_name": self.symbol_name,
            "pin": self.pin,
            "current_signal": self.current_signal,
            "signal": self.signal,
            "signal_type": self.signal_type,
        }


@dataclass(frozen=True)
class EditPinsOperationV16:
    operation_id: str
    edits: tuple[PinEditV16, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPinsOperationV16":
        _exact(value, {"op", "operation_id", "edits"}, "edit-pins operation")
        edits = tuple(
            PinEditV16.from_dict(_mapping(item, "pin edit"))
            for item in _bounded_list(value.get("edits"), "edits", _MAX_V14_ITEMS)
        )
        if not edits:
            raise AuthoringContractError("edit-pins needs at least one edit")
        return cls(require_identifier(value.get("operation_id"), "operation_id"), edits)

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "edit-pins",
            "operation_id": self.operation_id,
            "edits": [item.to_dict() for item in self.edits],
        }


@dataclass(frozen=True)
class EditPlanV16(EditPlanV15):
    SCHEMA = EDIT_PLAN_SCHEMA_V16
    EXTENDED = True
    SLOTTED = True
    OPERATIONS: ClassVar[Mapping[str, Any]] = {
        **_V14_OPERATIONS,
        "remove-subtrees": RemoveSubtreesOperationV16,
        "edit-pins": EditPinsOperationV16,
    }


EDIT_PLAN_SCHEMA_V17 = "simplwin.program-edit/v17"
EDIT_RESULT_SCHEMA_V17 = "simplwin.program-edit-result/v17"
CATALOG_PARAMETER_DOMAINS = frozenset({"duration-literal", "constant-literal"})


@dataclass(frozen=True)
class StockPinBindingV17:
    signal: str
    signal_type: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "StockPinBindingV17":
        _exact(value, {"signal", "signal_type"}, label)
        signal_type = value.get("signal_type")
        if signal_type not in DEVICE_TREE_SIGNAL_TYPES:
            raise AuthoringContractError(f"{label} signal_type must be one of {sorted(DEVICE_TREE_SIGNAL_TYPES)}")
        return cls(_bounded_latin1(value.get("signal"), f"{label} signal", maximum=255), signal_type)

    def to_dict(self) -> dict[str, str]:
        return {"signal": self.signal, "signal_type": self.signal_type}


def _pin_binding_map(value: object, label: str, *, maximum: int = 999) -> dict[str, StockPinBindingV17]:
    if not isinstance(value, Mapping) or len(value) > maximum:
        raise AuthoringContractError(f"{label} must be an object with at most {maximum} entries")
    out: dict[str, StockPinBindingV17] = {}
    for cue, item in value.items():
        if not isinstance(cue, str) or not _PIN_KEY.fullmatch(cue):
            raise AuthoringContractError(f"{label} keys must be pin cues")
        out[cue] = StockPinBindingV17.from_dict(_mapping(item, f"{label}[{cue}]"), f"{label}[{cue}]")
    return out


@dataclass(frozen=True)
class InsertStockSymbolOperationV17:
    operation_id: str
    stock_symbol: StockSymbolSelector
    parent_handle: int
    comment: str
    inputs: Mapping[str, StockPinBindingV17]
    outputs: Mapping[str, StockPinBindingV17]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertStockSymbolOperationV17":
        _exact(
            value,
            {"op", "operation_id", "stock_symbol", "parent_handle", "comment", "inputs", "outputs", "parameters"},
            "insert-stock-symbol operation",
        )
        comment = _bounded_latin1(value.get("comment"), "comment", maximum=2048, allow_empty=True)
        if "\\" in comment:
            raise AuthoringContractError("comment backslash escaping is not supported")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            StockSymbolSelector.from_dict(_mapping(value.get("stock_symbol"), "stock_symbol")),
            _positive_int(value.get("parent_handle"), "parent_handle"),
            comment,
            _pin_binding_map(value.get("inputs"), "inputs"),
            _pin_binding_map(value.get("outputs"), "outputs"),
            _string_map(value.get("parameters"), "parameters", latin1_values=True, maximum=128),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "insert-stock-symbol",
            "operation_id": self.operation_id,
            "stock_symbol": self.stock_symbol.to_dict(),
            "parent_handle": self.parent_handle,
            "comment": self.comment,
            "inputs": {cue: item.to_dict() for cue, item in sorted(self.inputs.items(), key=_pin_order)},
            "outputs": {cue: item.to_dict() for cue, item in sorted(self.outputs.items(), key=_pin_order)},
            "parameters": dict(sorted(self.parameters.items())),
        }


def _pin_order(item: tuple[str, Any]) -> tuple[str, int]:
    return item[0][0], int(item[0][1:])


@dataclass(frozen=True)
class DeviceSymbolSelectorV17:
    query: str
    version: str
    expected_asset_id: str
    expected_sha256: str
    expected_entry_digest: str
    code: int

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DeviceSymbolSelectorV17":
        _exact(
            value,
            {"query", "version", "expected_asset_id", "expected_sha256", "expected_entry_digest", "code"},
            "device-symbol selector",
        )
        code = value.get("code")
        if isinstance(code, bool) or not isinstance(code, int) or code < 0:
            raise AuthoringContractError("device-symbol selector code must be a non-negative integer")
        return cls(
            _bounded_latin1(value.get("query"), "device-symbol query", maximum=255),
            require_version(value.get("version")),
            require_identifier(value.get("expected_asset_id"), "expected_asset_id"),
            require_digest(value.get("expected_sha256"), "expected_sha256"),
            require_digest(value.get("expected_entry_digest"), "expected_entry_digest"),
            code,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "version": self.version,
            "expected_asset_id": self.expected_asset_id,
            "expected_sha256": self.expected_sha256,
            "expected_entry_digest": self.expected_entry_digest,
            "code": self.code,
        }


def _catalog_domain(value: object) -> str:
    if value not in CATALOG_PARAMETER_DOMAINS:
        raise AuthoringContractError(f"domain must be one of {sorted(CATALOG_PARAMETER_DOMAINS)}")
    return str(value)


@dataclass(frozen=True)
class DeviceParameterChangeV17:
    device_symbol: DeviceSymbolSelectorV17
    parameter: int
    cue: str
    domain: str
    current_literal: str
    new_literal: str

    KEYS: ClassVar[frozenset[str]] = frozenset(
        {"device_symbol", "parameter", "cue", "domain", "current_literal", "new_literal"}
    )

    @classmethod
    def parse(cls, value: Mapping[str, Any]) -> "DeviceParameterChangeV17":
        current = _bounded_latin1(value.get("current_literal"), "current_literal", maximum=512)
        new = _bounded_latin1(value.get("new_literal"), "new_literal", maximum=512)
        if current == new:
            raise AuthoringContractError("new_literal must differ from current_literal")
        return cls(
            DeviceSymbolSelectorV17.from_dict(_mapping(value.get("device_symbol"), "device_symbol")),
            _positive_int(value.get("parameter"), "parameter"),
            _bounded_latin1(value.get("cue"), "parameter cue", maximum=512),
            _catalog_domain(value.get("domain")),
            current,
            new,
        )

    def change_dict(self) -> dict[str, Any]:
        return {
            "device_symbol": self.device_symbol.to_dict(),
            "parameter": self.parameter,
            "cue": self.cue,
            "domain": self.domain,
            "current_literal": self.current_literal,
            "new_literal": self.new_literal,
        }


@dataclass(frozen=True)
class EditDeviceParameterOperationV17:
    operation_id: str
    symbol_handle: int
    symbol_name: str
    change: DeviceParameterChangeV17

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditDeviceParameterOperationV17":
        _exact(
            value,
            {"op", "operation_id", "symbol_handle", "symbol_name", *DeviceParameterChangeV17.KEYS},
            "edit-device-parameter operation",
        )
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            _positive_int(value.get("symbol_handle"), "symbol_handle"),
            _bounded_latin1(value.get("symbol_name"), "symbol_name", maximum=255),
            DeviceParameterChangeV17.parse(value),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "edit-device-parameter",
            "operation_id": self.operation_id,
            "symbol_handle": self.symbol_handle,
            "symbol_name": self.symbol_name,
            **self.change.change_dict(),
        }


@dataclass(frozen=True)
class ImportedDeviceParameterV17:
    donor_symbol_handle: int
    change: DeviceParameterChangeV17

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ImportedDeviceParameterV17":
        _exact(value, {"donor_symbol_handle", *DeviceParameterChangeV17.KEYS}, "imported device parameter")
        return cls(
            _positive_int(value.get("donor_symbol_handle"), "donor_symbol_handle"),
            DeviceParameterChangeV17.parse(value),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"donor_symbol_handle": self.donor_symbol_handle, **self.change.change_dict()}


@dataclass(frozen=True)
class EditPlanV17(EditPlanV16):
    SCHEMA = EDIT_PLAN_SCHEMA_V17
    DEVICE_TYPED = True
    OPERATIONS: ClassVar[Mapping[str, Any]] = {
        **EditPlanV16.OPERATIONS,
        "insert-stock-symbol": InsertStockSymbolOperationV17,
        "edit-device-parameter": EditDeviceParameterOperationV17,
    }


EDIT_PLAN_SCHEMA_V18 = "simplwin.program-edit/v18"
EDIT_RESULT_SCHEMA_V18 = "simplwin.program-edit-result/v18"
LABEL_FIELDS_V18: Mapping[str, tuple[str, ...]] = {
    "Sm": ("Cmn1", "Nm"),
    "Dv": ("Nm",),
    "Hd": ("PrNm", "PgmNm", "DlrNm", "CltNm"),
}
#: Keep these bounds in sync with smw_parser.relabel.
LABEL_BOUNDS_V18: Mapping[tuple[str, str], int] = {
    ("Sm", "Cmn1"): 128,
    ("Dv", "Nm"): 80,
    **{("Hd", field): 64 for field in LABEL_FIELDS_V18["Hd"]},
}
PROJECT_NAME_BOUND_V18 = 64


def _printable_ascii(value: object, label: str, *, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(not " " <= character <= "~" for character in value)
    ):
        raise AuthoringContractError(f"{label} must be 1-{maximum} printable ASCII characters")
    return value


@dataclass(frozen=True)
class LabelEntryV18:
    """``handle`` is None for a header field."""

    kind: str
    handle: int | None
    field: str
    current: str
    new: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "LabelEntryV18":
        kind = value.get("kind")
        if kind not in LABEL_FIELDS_V18:
            raise AuthoringContractError(f"label kind must be one of {sorted(LABEL_FIELDS_V18)}")
        keys = {"kind", "field", "current", "new"} | ({"handle"} if kind != "Hd" else set())
        _exact(value, keys, f"{kind} label")
        field = value.get("field")
        if field not in LABEL_FIELDS_V18[kind]:
            raise AuthoringContractError(f"{kind} label field must be one of {list(LABEL_FIELDS_V18[kind])}")
        current = _bounded_latin1(value.get("current"), "label current", maximum=255)
        new = _printable_ascii(value.get("new"), "label new", maximum=LABEL_BOUNDS_V18.get((kind, str(field)), 255))
        if current == new:
            raise AuthoringContractError("label new must differ from current")
        handle = None if kind == "Hd" else _positive_int(value.get("handle"), "label handle")
        return cls(kind, handle, str(field), current, new)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            **({} if self.handle is None else {"handle": self.handle}),
            "field": self.field,
            "current": self.current,
            "new": self.new,
        }


@dataclass(frozen=True)
class SmartObjectProjectRenameV18:
    symbol_handles: tuple[int, ...]
    current: str
    new: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SmartObjectProjectRenameV18":
        _exact(value, {"symbol_handles", "current", "new"}, "smart-object project rename")
        handles = tuple(
            _positive_int(item, "smart-object symbol handle")
            for item in _bounded_list(value.get("symbol_handles"), "symbol_handles", _MAX_V14_ITEMS)
        )
        if not handles or len(set(handles)) != len(handles):
            raise AuthoringContractError("smart-object project symbol_handles must be non-empty and distinct")
        current = _bounded_latin1(value.get("current"), "smart-object project current", maximum=255)
        new = _printable_ascii(value.get("new"), "smart-object project new", maximum=PROJECT_NAME_BOUND_V18)
        if current == new:
            raise AuthoringContractError("smart-object project new must differ from current")
        return cls(handles, current, new)

    def to_dict(self) -> dict[str, Any]:
        return {"symbol_handles": list(self.symbol_handles), "current": self.current, "new": self.new}


@dataclass(frozen=True)
class SetLabelsOperationV18:
    operation_id: str
    labels: tuple[LabelEntryV18, ...]
    smart_object_projects: tuple[SmartObjectProjectRenameV18, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SetLabelsOperationV18":
        _exact(value, {"op", "operation_id", "labels", "smart_object_projects"}, "set-labels operation")
        labels = tuple(
            LabelEntryV18.from_dict(_mapping(item, "label"))
            for item in _bounded_list(value.get("labels"), "labels", _MAX_V14_ITEMS)
        )
        projects = tuple(
            SmartObjectProjectRenameV18.from_dict(_mapping(item, "smart-object project rename"))
            for item in _bounded_list(value.get("smart_object_projects"), "smart_object_projects", 64)
        )
        if not labels and not projects:
            raise AuthoringContractError("set-labels needs at least one label or smart-object project rename")
        targets = [(item.kind, item.handle, item.field) for item in labels]
        if len(targets) != len(set(targets)):
            raise AuthoringContractError("set-labels names one field twice")
        renamed = [handle for item in projects for handle in item.symbol_handles]
        if len(renamed) != len(set(renamed)):
            raise AuthoringContractError("set-labels renames one smart-object symbol twice")
        return cls(require_identifier(value.get("operation_id"), "operation_id"), labels, projects)

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": "set-labels",
            "operation_id": self.operation_id,
            "labels": [item.to_dict() for item in self.labels],
            "smart_object_projects": [item.to_dict() for item in self.smart_object_projects],
        }


@dataclass(frozen=True)
class EditPlanV18(EditPlanV17):
    SCHEMA = EDIT_PLAN_SCHEMA_V18
    OPERATIONS: ClassVar[Mapping[str, Any]] = {
        **EditPlanV17.OPERATIONS,
        "set-labels": SetLabelsOperationV18,
    }


EDIT_PLAN_SCHEMA_V19 = "simplwin.program-edit/v19"
EDIT_RESULT_SCHEMA_V19 = "simplwin.program-edit-result/v19"


@dataclass(frozen=True)
class InsertLibraryComponentOperationV19:
    operation_id: str
    selection: Mapping[str, str]
    shape: Mapping[str, int]
    parent_handle: int
    comment: str
    inputs: Mapping[str, StockPinBindingV17]
    outputs: Mapping[str, StockPinBindingV17]
    parameters: Mapping[str, Mapping[str, str]]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertLibraryComponentOperationV19":
        _exact_with_optional(value, {"op", "operation_id", "selection", "parent_handle", "inputs", "outputs", "parameters"},
                             {"shape", "comment"}, "insert-library-component operation")
        selection = _mapping(value.get("selection"), "selection")
        _exact(selection, {"library_id", "version", "entry_id"}, "selection")
        selection = {"library_id": require_identifier(selection.get("library_id"), "library_id"),
                     "version": require_version(selection.get("version")),
                     "entry_id": _bounded_latin1(selection.get("entry_id"), "entry_id", maximum=128)}
        shape = _mapping(value.get("shape", {}), "shape")
        if set(shape) - {"inputs", "outputs", "parameters"} or any(type(n) is not int or not 0 <= n <= 4096 for n in shape.values()):
            raise AuthoringContractError("shape must give input/output/parameter counts in 0..4096")
        parameters = _mapping(value.get("parameters"), "parameters")
        if len(parameters) > 4096:
            raise AuthoringContractError("at most 4096 library parameters may be bound")
        converted = {}
        for key, raw in parameters.items():
            if not isinstance(key, str) or not re.fullmatch(r"P[1-9][0-9]*", key):
                raise AuthoringContractError("library parameter keys must be P1, P2, ...")
            item = _mapping(raw, key)
            if len(item) != 1 or not set(item) <= {"literal", "text", "bytes_hex"}:
                raise AuthoringContractError(f"{key} requires exactly one of literal, text or bytes_hex")
            converted[key] = {k: _bounded_latin1(v, key, maximum=512, allow_empty=True) for k, v in item.items()}
        comment = _bounded_latin1(value.get("comment", ""), "comment", maximum=2048, allow_empty=True)
        if "\\" in comment:
            raise AuthoringContractError("comment backslash escaping is not supported")
        return cls(require_identifier(value.get("operation_id"), "operation_id"), selection, dict(shape),
                   _positive_int(value.get("parent_handle"), "parent_handle"), comment,
                   _pin_binding_map(value.get("inputs"), "inputs", maximum=4096),
                   _pin_binding_map(value.get("outputs"), "outputs", maximum=4096), converted)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "insert-library-component", "operation_id": self.operation_id,
                "selection": dict(self.selection), "shape": dict(self.shape),
                "parent_handle": self.parent_handle, "comment": self.comment,
                "inputs": {k: v.to_dict() for k, v in sorted(self.inputs.items(), key=_pin_order)},
                "outputs": {k: v.to_dict() for k, v in sorted(self.outputs.items(), key=_pin_order)},
                "parameters": {k: dict(v) for k, v in sorted(self.parameters.items(), key=_pin_order)}}


@dataclass(frozen=True)
class NormalizeIrOperationV19:
    operation_id: str
    symbol_handle: int
    shape: str
    rebind: Mapping[str, str] | None = None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "NormalizeIrOperationV19":
        from simplwin_toolchain.ir_inputs import _flat_name

        _exact_with_optional(value, {"op", "operation_id", "symbol_handle", "shape"}, {"rebind"}, "normalize-ir")
        if value["shape"] not in ("driver", "vendor"):
            raise AuthoringContractError("IR shape must be driver or vendor")
        replacement = None
        if "rebind" in value:
            item = _mapping(value["rebind"], "IR rebind")
            _exact(item, {"filename", "origin", "sha256"}, "IR rebind")
            if value["shape"] != "driver" or item["origin"] not in ("project", "user", "stock"):
                raise AuthoringContractError("IR rebind needs driver shape and an explicit origin")
            try:
                name = _flat_name(item["filename"])
            except ValueError as exc:
                raise AuthoringContractError(str(exc)) from exc
            replacement = {"filename": name, "origin": item["origin"], "sha256": require_digest(item["sha256"], "IR driver SHA-256")}
        return cls(require_identifier(value["operation_id"], "operation_id"),
                   _positive_int(value["symbol_handle"], "symbol_handle"), value["shape"], replacement)

    def to_dict(self):
        return {"op": "normalize-ir", "operation_id": self.operation_id, "symbol_handle": self.symbol_handle,
                "shape": self.shape, **({"rebind": dict(self.rebind)} if self.rebind else {})}


@dataclass(frozen=True)
class EditPlanV19(EditPlanV18):
    SCHEMA = EDIT_PLAN_SCHEMA_V19
    OPERATIONS: ClassVar[Mapping[str, Any]] = {
        **EditPlanV18.OPERATIONS,
        "insert-library-component": InsertLibraryComponentOperationV19,
        "normalize-ir": NormalizeIrOperationV19,
    }


EDIT_PLAN_SCHEMA_V20 = "simplwin.program-edit/v20"
EDIT_RESULT_SCHEMA_V20 = "simplwin.program-edit-result/v20"
DEVICE_RECORDS_V20 = ("Db", "Cs")


def _list_sizes(value: object, label: str) -> tuple[int, int, int]:
    sizes = _bounded_list(value, label, 3)
    if len(sizes) != 3 or any(isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 65535 for n in sizes):
        raise AuthoringContractError(f"{label} must hold the three list sizes")
    return tuple(sizes)  # type: ignore[return-value]


_SLOT_PATH = re.compile(r"[1-9][0-9]{0,3}(?:/[1-9][0-9]{0,3}){0,7}")
_NODE_KEYS = {"name", "input_lists", "output_lists", "inputs", "outputs", "parameters"}
MAX_DEVICE_CHOICES = 512


def _slot_path(value: str, label: str) -> tuple[int, ...]:
    if not _SLOT_PATH.fullmatch(value):
        raise AuthoringContractError(f"{label} keys are slot numbers from the device, joined by '/'")
    return tuple(int(part) for part in value.split("/"))


@dataclass(frozen=True)
class DeviceNodeChoicesV20:
    """What one device below the inserted one states; an unstated list size is the definition's fixed one."""

    name: str | None
    input_lists: tuple[int, int, int] | None
    output_lists: tuple[int, int, int] | None
    inputs: Mapping[str, StockPinBindingV17]
    outputs: Mapping[str, StockPinBindingV17]
    parameters: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "DeviceNodeChoicesV20":
        _exact_with_optional(value, set(), _NODE_KEYS, label)
        inputs, outputs = (_pin_binding_map(value.get(side, {}), f"{label} {side}") for side in ("inputs", "outputs"))
        if any(key[0] != "I" for key in inputs) or any(key[0] != "O" for key in outputs):
            raise AuthoringContractError("inputs bind I<n> and outputs bind O<n>")
        return cls(
            _printable_ascii(value["name"], f"{label} name", maximum=80) if "name" in value else None,
            _list_sizes(value["input_lists"], f"{label} input_lists") if "input_lists" in value else None,
            _list_sizes(value["output_lists"], f"{label} output_lists") if "output_lists" in value else None,
            inputs,
            outputs,
            _string_map(value.get("parameters", {}), f"{label} parameters", latin1_values=True, maximum=128),
        )

    def to_dict(self) -> dict[str, Any]:
        stated: dict[str, Any] = {}
        if self.name is not None:
            stated["name"] = self.name
        for key, sizes in (("input_lists", self.input_lists), ("output_lists", self.output_lists)):
            if sizes is not None:
                stated[key] = list(sizes)
        for key, pins in (("inputs", self.inputs), ("outputs", self.outputs)):
            if pins:
                stated[key] = {cue: item.to_dict() for cue, item in sorted(pins.items(), key=_pin_order)}
        if self.parameters:
            stated["parameters"] = dict(sorted(self.parameters.items()))
        return stated


@dataclass(frozen=True)
class PortDeviceV20:
    """The device a configurable slot holds, and the port settings that differ from the slot's defaults."""

    code: int
    model: str
    node: DeviceNodeChoicesV20
    port: Mapping[str, str]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], label: str) -> "PortDeviceV20":
        _exact_with_optional(value, {"device"}, _NODE_KEYS | {"port"}, label)
        device = _mapping(value.get("device"), f"{label} device")
        _exact(device, {"code", "model"}, f"{label} device")
        return cls(
            _positive_int(device.get("code"), "device code"),
            _bounded_latin1(device.get("model"), "device model", maximum=255),
            DeviceNodeChoicesV20.from_dict({key: item for key, item in value.items() if key in _NODE_KEYS}, label),
            _string_map(value.get("port", {}), f"{label} port", maximum=64),
        )

    def to_dict(self) -> dict[str, Any]:
        stated = {"device": {"code": self.code, "model": self.model}, **self.node.to_dict()}
        if self.port:
            stated["port"] = dict(sorted(self.port.items()))
        return stated


def _path_text(path: tuple[int, ...]) -> str:
    return "/".join(str(part) for part in path)


@dataclass(frozen=True)
class InsertDeviceOperationV20:
    operation_id: str
    code: int
    model: str
    name: str
    ip_id: str
    address: str | None
    input_lists: tuple[int, int, int]
    output_lists: tuple[int, int, int]
    inputs: Mapping[str, StockPinBindingV17]
    outputs: Mapping[str, StockPinBindingV17]
    parameters: Mapping[str, str]
    records: tuple[str, ...]
    type_label: str | None
    children: Mapping[tuple[int, ...], DeviceNodeChoicesV20] = field(default_factory=dict)
    slots: Mapping[tuple[int, ...], PortDeviceV20 | None] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "InsertDeviceOperationV20":
        _exact_with_optional(
            value,
            {"op", "operation_id", "device", "name", "ip_id", "address", "input_lists", "output_lists", "inputs",
             "outputs", "parameters", "records", "type_label"},
            {"children", "slots"},
            "insert-device operation",
        )
        device = _mapping(value.get("device"), "device")
        _exact(device, {"code", "model"}, "device")
        records = tuple(_bounded_list(value.get("records"), "records", len(DEVICE_RECORDS_V20)))
        if any(item not in DEVICE_RECORDS_V20 for item in records) or len(set(records)) != len(records):
            raise AuthoringContractError(f"records must be distinct members of {list(DEVICE_RECORDS_V20)}")
        address, label = value.get("address"), value.get("type_label")
        inputs, outputs = (_pin_binding_map(value.get(side), side) for side in ("inputs", "outputs"))
        if any(key[0] != "I" for key in inputs) or any(key[0] != "O" for key in outputs):
            raise AuthoringContractError("inputs bind I<n> and outputs bind O<n>")
        children, slots = (_mapping(value.get(key, {}), key) for key in ("children", "slots"))
        if len(children) > MAX_DEVICE_CHOICES or len(slots) > MAX_DEVICE_CHOICES:
            raise AuthoringContractError(f"children and slots each hold at most {MAX_DEVICE_CHOICES} entries")
        return cls(
            require_identifier(value.get("operation_id"), "operation_id"),
            _positive_int(device.get("code"), "device code"),
            _bounded_latin1(device.get("model"), "device model", maximum=255),
            _printable_ascii(value.get("name"), "device name", maximum=80),
            _bounded_latin1(value.get("ip_id"), "ip_id", maximum=2),
            None if address is None else _bounded_latin1(address, "address", maximum=255),
            _list_sizes(value.get("input_lists"), "input_lists"),
            _list_sizes(value.get("output_lists"), "output_lists"),
            inputs,
            outputs,
            _string_map(value.get("parameters"), "parameters", latin1_values=True, maximum=128),
            records,
            None if label is None else _bounded_latin1(label, "type_label", maximum=255),
            {_slot_path(key, "children"): DeviceNodeChoicesV20.from_dict(_mapping(item, f"children[{key}]"), f"children[{key}]")
             for key, item in children.items()},
            {_slot_path(key, "slots"): None if item is None else PortDeviceV20.from_dict(_mapping(item, f"slots[{key}]"), f"slots[{key}]")
             for key, item in slots.items()},
        )

    def to_dict(self) -> dict[str, Any]:
        stated = {
            "op": "insert-device",
            "operation_id": self.operation_id,
            "device": {"code": self.code, "model": self.model},
            "name": self.name,
            "ip_id": self.ip_id,
            "address": self.address,
            "input_lists": list(self.input_lists),
            "output_lists": list(self.output_lists),
            "inputs": {cue: item.to_dict() for cue, item in sorted(self.inputs.items(), key=_pin_order)},
            "outputs": {cue: item.to_dict() for cue, item in sorted(self.outputs.items(), key=_pin_order)},
            "parameters": dict(sorted(self.parameters.items())),
            "records": list(self.records),
            "type_label": self.type_label,
        }
        if self.children:
            stated["children"] = {_path_text(path): item.to_dict() for path, item in sorted(self.children.items())}
        if self.slots:
            stated["slots"] = {_path_text(path): None if item is None else item.to_dict()
                               for path, item in sorted(self.slots.items())}
        return stated


@dataclass(frozen=True)
class EditPlanV20(EditPlanV19):
    SCHEMA = EDIT_PLAN_SCHEMA_V20
    OPERATIONS: ClassVar[Mapping[str, Any]] = {
        **EditPlanV19.OPERATIONS,
        "insert-device": InsertDeviceOperationV20,
    }


_DIGEST = "0" * 64
_PINS = {"inputs": {"I1": {"signal": "Room_On", "signal_type": "digital"}},
         "outputs": {"O1": {"signal": "Room_Pulse", "signal_type": "digital"}}}
DEVICE_TREE_EXAMPLES: Mapping[str, Mapping[str, Any]] = {
    kind: {"op": kind, **body} for kind, body in {
        "import-subtrees": {
            "operation_id": "import-logic", "donor": {"sha256": _DIGEST, "label": "Donor.smw"}, "ethernet_devices": [],
            "logic_subtrees": [{"donor_symbol_handle": 20, "parent_handle": 1}], "signal_bindings": [],
            "unmapped_signals": "same-name", "pin_bindings": [], "reuse_existing_signals": True,
            "keep_donor_addresses": False,
        },
        "set-ethernet-ip-id": {"operation_id": "move-peer", "model": "Ethernet Intersystem Communications",
                               "current_ip_id": "40", "new_ip_id": "41"},
        "set-ethernet-address": {"operation_id": "readdress-peer", "model": "Ethernet Intersystem Communications",
                                 "ip_id": "41", "current_address": "127.0.0.1", "new_address": "192.0.2.10"},
        "remove-subtrees": {"operation_id": "remove-panel", "roots": [{"symbol_handle": 30, "model": "TSW-770"}]},
        "edit-pins": {"operation_id": "wire", "edits": [{"symbol_handle": 52, "symbol_name": "NOR", "pin": "I2",
                                                         "current_signal": "Shared", "signal": "Panel_Fb",
                                                         "signal_type": "digital"}]},
        "insert-stock-symbol": {
            "operation_id": "pulse", "stock_symbol": {
                "query": "one-shot-trig-out", "version": "228.70.002.00", "expected_asset_id": "stock-symbols",
                "expected_sha256": _DIGEST, "expected_entry_digest": _DIGEST, "expected_shape_digest": _DIGEST,
                "code": 1, "encoder_profile": "one-shot"},
            "parent_handle": 1, "comment": "", **_PINS, "parameters": {"pulse_time": ".5s"},
        },
        "edit-device-parameter": {
            "operation_id": "panel-size", "symbol_handle": 30, "symbol_name": "TSW-770", "device_symbol": {
                "query": "6840", "version": "228.70.002.00", "expected_asset_id": "device-symbols",
                "expected_sha256": _DIGEST, "expected_entry_digest": _DIGEST, "code": 6840},
            "parameter": 1, "cue": "PermanentStringSize", "domain": "constant-literal", "current_literal": "255d",
            "new_literal": "1024d",
        },
        "set-labels": {"operation_id": "relabel", "labels": [
            {"kind": "Dv", "handle": 30, "field": "Nm", "current": "Panel", "new": "Lobby Panel"}],
            "smart_object_projects": []},
        "insert-library-component": {
            "operation_id": "buffer", "selection": {"library_id": "crestron-official-modules",
                                                    "version": "228.70.002.00", "entry_id": "symbol/buffer"},
            "parent_handle": 1, **_PINS, "parameters": {},
        },
        "normalize-ir": {"operation_id": "trim", "symbol_handle": 20, "shape": "vendor"},
        "insert-device": {
            "operation_id": "add-peer", "device": {"code": 232, "model": "Ethernet Intersystem Communications"},
            "name": "Peer", "ip_id": "40", "address": None, "input_lists": [32, 33, 32], "output_lists": [32, 32, 32],
            "inputs": {"I2": {"signal": "Peer_Ready", "signal_type": "digital"}}, "outputs": {}, "parameters": {},
            "records": ["Db", "Cs"], "type_label": None,
        },
    }.items()
}
_DEVICE_TREE_NOTES = {
    "insert-device": "device: a code and model from catalog_library_search kinds [\"device\"]; list sizes: the "
                     "three input and three output list lengths, which a size refusal bounds; ip_id: two hex digits; "
                     "address null keeps the device's default.",
    "import-subtrees": "donor.label is a file named in donor_programs; draft fills donor.sha256.",
    "insert-library-component": "selection: a library_id, version and entry_id as catalog_library_search returns them.",
}
_SYMBOL_HANDLES = 'Handles: program_inspection_page section "symbols" lists symbol_handle and parent_handle.'


EDIT_PLAN_SCHEMA_V6 = "simplwin.program-edit/v6"
EDIT_RESULT_SCHEMA_V6 = "simplwin.program-edit-result/v6"
WORKFLOW_EVIDENCE_SCHEMA_V6 = "simplwin.workflow-evidence/v6"


@dataclass(frozen=True)
class CompositeStepV6:
    step_id: str
    depends_on: tuple[str, ...]
    edit_plan: EditPlanPrimitive
    expected_after_source_sha256: str
    expected_after_semantic_ir_sha256: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CompositeStepV6":
        _exact(
            value,
            {
                "step_id",
                "depends_on",
                "edit_plan",
                "expected_after_source_sha256",
                "expected_after_semantic_ir_sha256",
            },
            "edit v6 step",
        )
        raw_dependencies = value.get("depends_on")
        if not isinstance(raw_dependencies, list) or len(raw_dependencies) > 1:
            raise AuthoringContractError(
                "edit v6 step depends_on must contain zero or one step ID"
            )
        dependencies = tuple(
            require_identifier(item, "depends_on step ID") for item in raw_dependencies
        )
        child = _edit_plan_primitive_from_dict(
            _mapping(value.get("edit_plan"), "edit v6 child plan")
        )
        if len(child.operations) != 1:
            raise AuthoringContractError(
                "each edit v6 child plan must contain exactly one operation"
            )
        return cls(
            require_identifier(value.get("step_id"), "step_id"),
            dependencies,
            child,
            require_digest(
                value.get("expected_after_source_sha256"),
                "expected_after_source_sha256",
            ),
            require_digest(
                value.get("expected_after_semantic_ir_sha256"),
                "expected_after_semantic_ir_sha256",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "depends_on": list(self.depends_on),
            "edit_plan": self.edit_plan.to_dict(),
            "expected_after_source_sha256": self.expected_after_source_sha256,
            "expected_after_semantic_ir_sha256": (
                self.expected_after_semantic_ir_sha256
            ),
        }


@dataclass(frozen=True)
class EditPlanV6:
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    expected_semantic_ir_sha256: str
    steps: tuple[CompositeStepV6, ...]

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": EDIT_PLAN_SCHEMA_V6,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "expected_semantic_ir_sha256": self.expected_semantic_ir_sha256,
            "steps": [step.to_dict() for step in self.steps],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EditPlanV6":
        _exact(
            value,
            {
                "schema_version",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "expected_semantic_ir_sha256",
                "steps",
            },
            "edit plan",
        )
        if value.get("schema_version") != EDIT_PLAN_SCHEMA_V6:
            raise AuthoringContractError(
                f"schema_version must be {EDIT_PLAN_SCHEMA_V6}"
            )
        raw_steps = value.get("steps")
        if not isinstance(raw_steps, list) or not 2 <= len(raw_steps) <= 32:
            raise AuthoringContractError(
                "edit v6 steps must contain 2 through 32 items"
            )
        steps = tuple(
            CompositeStepV6.from_dict(_mapping(item, "edit v6 step"))
            for item in raw_steps
        )
        step_ids = [step.step_id for step in steps]
        if len(step_ids) != len(set(step_ids)):
            raise AuthoringContractError("edit v6 step IDs must be unique")
        if steps[0].depends_on:
            raise AuthoringContractError(
                "the first edit v6 step must have no dependency"
            )
        for index, step in enumerate(steps[1:], start=1):
            if step.depends_on != (steps[index - 1].step_id,):
                raise AuthoringContractError(
                    "each later edit v6 step must depend on its immediate predecessor"
                )
        project_id = require_identifier(value.get("project_id"), "project_id")
        entrypoint = _safe_entrypoint(value.get("entrypoint"))
        expected_lock = require_digest(
            value.get("expected_lock_sha256"), "expected_lock_sha256"
        )
        expected_source = require_digest(
            value.get("expected_source_sha256"), "expected_source_sha256"
        )
        expected_semantic = require_digest(
            value.get("expected_semantic_ir_sha256"),
            "expected_semantic_ir_sha256",
        )
        for step in steps:
            child = step.edit_plan
            if child.project_id != project_id or child.entrypoint != entrypoint:
                raise AuthoringContractError(
                    "edit v6 child project/entrypoint must equal the transaction"
                )
            if child.expected_semantic_ir_sha256 is None:
                raise AuthoringContractError(
                    "edit v6 child plans require expected_semantic_ir_sha256"
                )
        aggregate_signals = sum(
            len(getattr(step.edit_plan, "signals", ())) for step in steps
        )
        if aggregate_signals > 4096:
            raise AuthoringContractError(
                "edit v6 child plans may contain at most 4096 signal specs in total"
            )
        first = steps[0].edit_plan
        if (
            first.expected_lock_sha256 != expected_lock
            or first.expected_source_sha256 != expected_source
            or first.expected_semantic_ir_sha256 != expected_semantic
        ):
            raise AuthoringContractError(
                "the first edit v6 child must pin the transaction before-state"
            )
        return cls(
            project_id,
            expected_lock,
            entrypoint,
            expected_source,
            expected_semantic,
            steps,
        )

    @property
    def operations(self) -> tuple[object, ...]:
        return tuple(step.edit_plan.operations[0] for step in self.steps)

    @classmethod
    def load(cls, path: str | Path) -> "EditPlanV6":
        return cls.from_dict(_load_edit_plan_document(path))


EditPlanV1V5 = EditPlan | EditPlanV2 | EditPlanV3 | EditPlanV4 | EditPlanV5
EditPlanPrimitive = (
    EditPlanV1V5
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
)
EditPlanContract = EditPlanPrimitive | EditPlanV6


def _edit_plan_primitive_from_dict(value: Mapping[str, Any]) -> EditPlanPrimitive:
    schema_version = value.get("schema_version")
    if schema_version == EDIT_PLAN_SCHEMA:
        return EditPlan.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V2:
        return EditPlanV2.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V3:
        return EditPlanV3.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V4:
        return EditPlanV4.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V5:
        return EditPlanV5.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V7:
        return EditPlanV7.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V8:
        return EditPlanV8.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V9:
        return EditPlanV9.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V10:
        return EditPlanV10.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V11:
        return EditPlanV11.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V12:
        return EditPlanV12.from_dict(value)
    raise AuthoringContractError(
        "edit v6 child schema must be edit-plan/v1 through v5, v7 through v12"
    )


def edit_plan_from_dict(value: Mapping[str, Any]) -> EditPlanContract:
    schema_version = value.get("schema_version")
    if schema_version == EDIT_PLAN_SCHEMA:
        return EditPlan.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V2:
        return EditPlanV2.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V3:
        return EditPlanV3.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V4:
        return EditPlanV4.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V5:
        return EditPlanV5.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V6:
        return EditPlanV6.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V7:
        return EditPlanV7.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V8:
        return EditPlanV8.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V9:
        return EditPlanV9.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V10:
        return EditPlanV10.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V11:
        return EditPlanV11.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V12:
        return EditPlanV12.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V13:
        return EditPlanV13.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V14:
        return EditPlanV14.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V15:
        return EditPlanV15.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V16:
        return EditPlanV16.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V17:
        return EditPlanV17.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V18:
        return EditPlanV18.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V19:
        return EditPlanV19.from_dict(value)
    if schema_version == EDIT_PLAN_SCHEMA_V20:
        return EditPlanV20.from_dict(value)
    raise AuthoringContractError(
        f"schema_version must be {EDIT_PLAN_SCHEMA!r}, {EDIT_PLAN_SCHEMA_V2!r}, "
        f"{EDIT_PLAN_SCHEMA_V3!r}, {EDIT_PLAN_SCHEMA_V4!r}, "
        f"{EDIT_PLAN_SCHEMA_V5!r}, {EDIT_PLAN_SCHEMA_V6!r}, "
        f"{EDIT_PLAN_SCHEMA_V7!r}, {EDIT_PLAN_SCHEMA_V8!r}, "
        f"{EDIT_PLAN_SCHEMA_V9!r}, {EDIT_PLAN_SCHEMA_V10!r}, "
        f"{EDIT_PLAN_SCHEMA_V11!r}, {EDIT_PLAN_SCHEMA_V12!r}, "
        f"{EDIT_PLAN_SCHEMA_V13!r}, {EDIT_PLAN_SCHEMA_V14!r}, {EDIT_PLAN_SCHEMA_V15!r}, "
        f"{EDIT_PLAN_SCHEMA_V16!r}, {EDIT_PLAN_SCHEMA_V17!r}, {EDIT_PLAN_SCHEMA_V18!r}, {EDIT_PLAN_SCHEMA_V19!r}, or {EDIT_PLAN_SCHEMA_V20!r}"
    )


def load_edit_plan(path: str | Path) -> EditPlanContract:
    return edit_plan_from_dict(_load_edit_plan_document(path))


def _load_edit_plan_document(path: str | Path) -> Mapping[str, Any]:
    candidate = Path(path).expanduser().absolute()
    if (
        candidate.is_symlink()
        or not candidate.is_file()
        or candidate.stat().st_size > 4 * 1024 * 1024
    ):
        raise AuthoringContractError(
            "edit plan must be a bounded regular non-symlink file"
        )
    try:
        value = json.loads(candidate.read_bytes(), object_pairs_hook=_unique_json)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AuthoringContractError(f"edit plan is invalid JSON: {exc}") from exc
    return _mapping(value, "edit plan")
