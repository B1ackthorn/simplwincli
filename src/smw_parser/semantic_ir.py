from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Mapping

from .bounded_io import BoundedReadError, read_verified
from .parse_smw import PIN_RE, LossyDocumentError, Program, RawBlock


SEMANTIC_IR_SCHEMA = "simplwin.semantic-program/v1"
SEMANTIC_IR_SUMMARY_SCHEMA = "simplwin.semantic-program-summary/v1"
BOUNDARY_POLICY = "explicit-opaque-executable-boundaries/v1"
RECORD_DIGEST_ALGORITHM = "sha256-length-prefixed-latin1-pairs/v1"

_CHILD = re.compile(r"^C([1-9][0-9]*)$")
_PARAMETER = re.compile(r"^P([1-9][0-9]*)$")
_EMPTY_FIELDS = frozenset()
_MAX_RECORD_FRAGMENT_CACHE = 65_536
_MAX_CACHED_FRAGMENT_CHARS = 1_024
_MODULE_SUFFIXES = {
    ".umc": "user-macro",
    ".usp": "simpl-plus",
    ".clz": "simpl-sharp",
}

_REPRESENTED_FIELDS: Mapping[str, frozenset[str]] = {
    "": frozenset({"Version"}),
    "FSgntr": frozenset(
        {
            "ObjTp",
            "Sgntr",
            "RelVrs",
            "IntStrVrs",
            "MinSMWVrs",
            "MinTIOVrs",
            "SavedBy",
        }
    ),
    "Hd": frozenset(
        {
            "ObjTp",
            "CnC",
            "CnH",
            "S0Nd",
            "S1Nd",
            "SLNd",
            "PrNm",
            "CmVr",
            "DbVr",
            "DvcDbVr",
            "PgmNm",
            "DlrNm",
            "CltNm",
            "SmVr",
            "DvVr",
            "OpVr",
            "PIT",
            "Cmn1",
        }
    ),
    "Sg": frozenset({"ObjTp", "H", "Nm", "SgTp"}),
    "Sm": frozenset({"ObjTp", "H", "Nm", "SmC", "PrH", "Cmn1", "DvH"}),
    "Dv": frozenset({"ObjTp", "H", "Nm", "PrH", "DvC", "Ad"}),
    "CED": frozenset(
        {
            "ObjTp",
            "H",
            "SmH",
            "SGControlType",
            "SGControlName",
            "Hint",
            "GUID",
        }
    ),
}


class SemanticIRError(ValueError):
    """The parsed source cannot produce a strict semantic-program/v1 model."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _pairs(block: RawBlock | None, *, exclude_obj_type: bool = False) -> tuple[tuple[str, str], ...]:
    if block is None:
        return ()
    return tuple(
        (key, value)
        for key, value in block.pairs
        if not (exclude_obj_type and key == "ObjTp")
    )


def _pair_objects(pairs: tuple[tuple[str, str], ...]) -> list[dict[str, str]]:
    return [{"key": key, "value": value} for key, value in pairs]


def _declared_children(block: RawBlock) -> tuple[int, ...]:
    children: list[tuple[int, int]] = []
    for key, value in block.pairs:
        if key[:1] != "C":
            continue
        match = _CHILD.fullmatch(key)
        if not match:
            continue
        try:
            children.append((int(match.group(1)), int(value)))
        except ValueError:
            continue
    return tuple(value for _, value in sorted(children))


def _record_hash(
    block: RawBlock,
    object_type: str,
    key_fragments: dict[str, tuple[bytes, bytes]],
    value_fragments: dict[str, tuple[bytes, bytes]],
) -> str:
    # Hash length-prefixed fragments in one update (sha256 equals sequential updates); Latin-1 fragments are reused only within one model build.
    obj_type_encoded = object_type.encode("latin-1")
    parts = [
        b"simplwin.record/v1\0",
        b"T",
        len(obj_type_encoded).to_bytes(8, "big"),
        obj_type_encoded,
    ]
    for key, value in block.pairs:
        key_fragment = key_fragments.get(key)
        if key_fragment is None:
            key_encoded = key.encode("latin-1")
            key_fragment = (len(key_encoded).to_bytes(8, "big"), key_encoded)
            if (
                len(key_fragments) < _MAX_RECORD_FRAGMENT_CACHE
                and len(key) <= _MAX_CACHED_FRAGMENT_CHARS
            ):
                key_fragments[key] = key_fragment
        value_fragment = value_fragments.get(value)
        if value_fragment is None:
            value_encoded = value.encode("latin-1")
            value_fragment = (
                len(value_encoded).to_bytes(8, "big"),
                value_encoded,
            )
            if (
                len(value_fragments) < _MAX_RECORD_FRAGMENT_CACHE
                and len(value) <= _MAX_CACHED_FRAGMENT_CHARS
            ):
                value_fragments[value] = value_fragment
        parts.extend(
            (
                b"K",
                key_fragment[0],
                key_fragment[1],
                b"V",
                value_fragment[0],
                value_fragment[1],
            )
        )
    return sha256(b"".join(parts)).hexdigest()


def _looks_integer(value: str) -> bool:
    try:
        int(value)
    except ValueError:
        return False
    return True


def _represented(key: str, value: str, object_type: str) -> bool:
    if key in _REPRESENTED_FIELDS.get(object_type, _EMPTY_FIELDS):
        return True
    # Route to the one regex that can match by first character; the patterns are mutually exclusive.
    first = key[:1]
    if object_type == "Sm":
        if first == "P":
            return _PARAMETER.fullmatch(key) is not None
        if first == "I" or first == "O":
            return PIN_RE.fullmatch(key) is not None and _looks_integer(value)
        if first == "C":
            return _CHILD.fullmatch(key) is not None and _looks_integer(value)
        return False
    if object_type == "Dv":
        return first == "C" and _CHILD.fullmatch(key) is not None and _looks_integer(value)
    return False


@dataclass(frozen=True)
class PortBindingIR:
    pin: int
    signal_handle: int
    resolution: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "pin": self.pin,
            "signal_handle": self.signal_handle,
            "resolution": self.resolution,
        }


@dataclass(frozen=True)
class PortReferenceIR:
    symbol_handle: int
    pin: int

    def to_dict(self) -> dict[str, int]:
        return {"symbol_handle": self.symbol_handle, "pin": self.pin}


@dataclass(frozen=True)
class SignalIR:
    handle: int
    name: str
    signal_type: str
    drivers: tuple[PortReferenceIR, ...]
    consumers: tuple[PortReferenceIR, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "name": self.name,
            "signal_type": self.signal_type,
            "drivers": [item.to_dict() for item in self.drivers],
            "consumers": [item.to_dict() for item in self.consumers],
        }


@dataclass(frozen=True)
class SymbolIR:
    handle: int
    name: str
    comment: str
    symbol_class: int
    parent_handle: int | None
    actual_children: tuple[int, ...]
    declared_children: tuple[int, ...]
    carriage: str
    boundary: str
    causal_semantics: str
    opaque_reason: str | None
    device_handle: int | None
    inputs: tuple[PortBindingIR, ...]
    outputs: tuple[PortBindingIR, ...]
    parameters: tuple[tuple[int, str], ...]
    opaque_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "name": self.name,
            "comment": self.comment,
            "symbol_class": self.symbol_class,
            "parent_handle": self.parent_handle,
            "actual_children": list(self.actual_children),
            "declared_children": list(self.declared_children),
            "carriage": self.carriage,
            "boundary": self.boundary,
            "causal_semantics": self.causal_semantics,
            "opaque_reason": self.opaque_reason,
            "device_handle": self.device_handle,
            "inputs": [item.to_dict() for item in self.inputs],
            "outputs": [item.to_dict() for item in self.outputs],
            "parameters": [
                {"index": index, "value": value} for index, value in self.parameters
            ],
            "opaque_fields": list(self.opaque_fields),
        }


@dataclass(frozen=True)
class DeviceIR:
    handle: str
    name: str
    parent_handle: str | None
    device_class: str | None
    address: str | None
    declared_children: tuple[int, ...]
    opaque_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "name": self.name,
            "parent_handle": self.parent_handle,
            "device_class": self.device_class,
            "address": self.address,
            "declared_children": list(self.declared_children),
            "opaque_fields": list(self.opaque_fields),
        }


@dataclass(frozen=True)
class ControlIR:
    handle: int
    symbol_handle: int
    control_type: str
    control_name: str
    hint: str
    guid: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "symbol_handle": self.symbol_handle,
            "control_type": self.control_type,
            "control_name": self.control_name,
            "hint": self.hint,
            "guid": self.guid,
        }


@dataclass(frozen=True)
class RecordCoverageIR:
    index: int
    object_type: str
    record_sha256: str
    coverage: str
    entity_kind: str | None
    entity_id: str | None
    represented_fields: tuple[str, ...]
    opaque_fields: tuple[str, ...]
    duplicate_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "object_type": self.object_type or "<document>",
            "record_sha256": self.record_sha256,
            "coverage": self.coverage,
            "entity_kind": self.entity_kind,
            "entity_id": self.entity_id,
            "represented_fields": list(self.represented_fields),
            "opaque_fields": list(self.opaque_fields),
            "duplicate_fields": list(self.duplicate_fields),
        }


@dataclass(frozen=True)
class SemanticProgramIR:
    source_format: str
    source_sha256: str
    header: tuple[tuple[str, str], ...]
    signature: tuple[tuple[str, str], ...]
    signals: tuple[SignalIR, ...]
    symbols: tuple[SymbolIR, ...]
    devices: tuple[DeviceIR, ...]
    controls: tuple[ControlIR, ...]
    records: tuple[RecordCoverageIR, ...]

    @classmethod
    def from_program(cls, program: Program, *, require_source: bool = False) -> "SemanticProgramIR":
        try:
            source = program.raw.to_bytes()
        except LossyDocumentError as exc:
            raise SemanticIRError(
                "semantic-program/v1 requires a strict byte-faithful source"
            ) from exc
        source_format = Path(program.path).suffix.casefold().lstrip(".") or "unknown"
        if program.path or require_source:
            path = Path(program.path)
            if require_source or path.is_file():
                try:
                    actual = read_verified(
                        path,
                        expected_bytes=len(source),
                    )
                except (OSError, BoundedReadError) as exc:
                    raise SemanticIRError(
                        "semantic-program/v1 requires a strict byte-faithful source"
                    ) from exc
                if actual != source:
                    raise SemanticIRError(
                        "semantic-program/v1 requires a strict byte-faithful source"
                    )
                source = actual

        raw_by_symbol: dict[int, RawBlock] = {}
        raw_by_device: dict[str, RawBlock] = {}
        actual_children: dict[int, list[int]] = {}
        for block in program.raw.blocks:
            if block.obj_type == "Sm":
                handle = block.get_int("H")
                if handle is not None:
                    raw_by_symbol.setdefault(handle, block)
                    parent = block.get_int("PrH")
                    if parent is not None:
                        actual_children.setdefault(parent, []).append(handle)
            elif block.obj_type == "Dv":
                handle = block.get("H")
                if handle:
                    raw_by_device.setdefault(handle, block)

        min_signal = min(program.signals, default=1)

        def binding(pin: int, handle: int) -> PortBindingIR:
            resolution = (
                "resolved"
                if handle in program.signals
                else "sentinel"
                if handle < min_signal
                else "dangling"
            )
            return PortBindingIR(pin, handle, resolution)

        signals = tuple(
            SignalIR(
                signal.handle,
                signal.name,
                signal.sig_type,
                tuple(
                    PortReferenceIR(symbol, pin)
                    for symbol, pin in sorted(signal.drivers)
                ),
                tuple(
                    PortReferenceIR(symbol, pin)
                    for symbol, pin in sorted(signal.consumers)
                ),
            )
            for signal in sorted(program.signals.values(), key=lambda item: item.handle)
        )

        symbols: list[SymbolIR] = []
        for symbol in sorted(program.symbols.values(), key=lambda item: item.handle):
            block = raw_by_symbol.get(symbol.handle, RawBlock())
            carriage, boundary, causal, reason = _symbol_boundary(symbol)
            symbols.append(
                SymbolIR(
                    symbol.handle,
                    symbol.name,
                    symbol.comment,
                    symbol.smc,
                    symbol.parent,
                    tuple(sorted(actual_children.get(symbol.handle, ()))),
                    _declared_children(block),
                    carriage,
                    boundary,
                    causal,
                    reason,
                    symbol.device_handle,
                    tuple(binding(pin, handle) for pin, handle in sorted(symbol.inputs.items())),
                    tuple(binding(pin, handle) for pin, handle in sorted(symbol.outputs.items())),
                    tuple(sorted(symbol.params.items())),
                    tuple(sorted(str(key) for key in symbol.extras)),
                )
            )

        devices = tuple(
            DeviceIR(
                device.handle,
                device.name,
                device.parent,
                device.dvc,
                device.address,
                _declared_children(raw_by_device.get(device.handle, RawBlock())),
                tuple(sorted(str(key) for key in device.extras)),
            )
            for device in sorted(program.devices.values(), key=lambda item: item.handle)
        )
        controls = tuple(
            ControlIR(
                control.handle,
                control.symbol_handle,
                control.sg_control_type,
                control.sg_control_name,
                control.hint,
                control.guid,
            )
            for control in sorted(program.ced_controls, key=lambda item: item.handle)
        )

        ced_handles = frozenset(item.handle for item in program.ced_controls)
        record_key_fragments: dict[str, tuple[bytes, bytes]] = {}
        record_value_fragments: dict[str, tuple[bytes, bytes]] = {}
        records = tuple(
            _record_coverage(
                index,
                block,
                program,
                ced_handles,
                record_key_fragments,
                record_value_fragments,
            )
            for index, block in enumerate(program.raw.blocks)
        )
        header = next((block for block in program.raw.blocks if block.obj_type == "Hd"), None)
        signature = next(
            (block for block in program.raw.blocks if block.obj_type == "FSgntr"),
            None,
        )
        return cls(
            source_format,
            sha256(source).hexdigest(),
            _pairs(header, exclude_obj_type=True),
            _pairs(signature, exclude_obj_type=True),
            signals,
            tuple(symbols),
            devices,
            controls,
            records,
        )

    def _model_payload(self) -> dict[str, Any]:
        return {
            "source_format": self.source_format,
            "boundary_policy": BOUNDARY_POLICY,
            "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
            "header": _pair_objects(self.header),
            "signature": _pair_objects(self.signature),
            "signals": [item.to_dict() for item in self.signals],
            "symbols": [item.to_dict() for item in self.symbols],
            "devices": [item.to_dict() for item in self.devices],
            "controls": [item.to_dict() for item in self.controls],
            "records": [item.to_dict() for item in self.records],
        }

    @cached_property
    def model_sha256(self) -> str:
        return sha256(_canonical_json(self._model_payload())).hexdigest()

    @property
    def counts(self) -> dict[str, int]:
        return {
            "raw_records": len(self.records),
            "signals": len(self.signals),
            "symbols": len(self.symbols),
            "devices": len(self.devices),
            "controls": len(self.controls),
        }

    @property
    def boundary_counts(self) -> dict[str, int]:
        return dict(sorted(Counter(item.boundary for item in self.symbols).items()))

    def summary(self) -> dict[str, Any]:
        coverage = Counter(item.coverage for item in self.records)
        dangling = sum(
            item.resolution == "dangling"
            for symbol in self.symbols
            for item in (*symbol.inputs, *symbol.outputs)
        )
        return {
            "schema_version": SEMANTIC_IR_SUMMARY_SCHEMA,
            "source_format": self.source_format,
            "source_sha256": self.source_sha256,
            "model_sha256": self.model_sha256,
            "boundary_policy": BOUNDARY_POLICY,
            "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
            "counts": self.counts,
            "boundary_counts": self.boundary_counts,
            "record_coverage_counts": dict(sorted(coverage.items())),
            "opaque_records": coverage.get("opaque-record", 0),
            "opaque_fields": sum(len(item.opaque_fields) for item in self.records),
            "duplicate_fields": sum(len(item.duplicate_fields) for item in self.records),
            "dangling_bindings": dangling,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SEMANTIC_IR_SCHEMA,
            "source_sha256": self.source_sha256,
            "model_sha256": self.model_sha256,
            "counts": self.counts,
            **self._model_payload(),
        }


def _symbol_boundary(symbol: Any) -> tuple[str, str, str, str | None]:
    lower = (symbol.name or "").casefold()
    for suffix, carriage in _MODULE_SUFFIXES.items():
        if lower.endswith(suffix):
            return (
                carriage,
                "opaque-executable",
                "may-affect-all-outputs",
                "module body is outside the program source",
            )
    if symbol.device_handle is not None:
        return (
            "device",
            "opaque-executable",
            "may-affect-all-outputs",
            "device behavior requires a locked catalog/runtime profile",
        )
    if not symbol.inputs and not symbol.outputs:
        return "container", "transparent-structure", "structure-only", None
    return (
        "builtin",
        "opaque-executable",
        "may-affect-all-outputs",
        "stock symbol behavior is not encoded in semantic-program/v1",
    )


def _record_coverage(
    index: int,
    block: RawBlock,
    program: Program,
    ced_handles: frozenset[int],
    record_key_fragments: dict[str, tuple[bytes, bytes]],
    record_value_fragments: dict[str, tuple[bytes, bytes]],
) -> RecordCoverageIR:
    # Read obj_type once (it rescans); a key with disagreeing occurrences lands in both sets.
    object_type = block.obj_type
    seen_keys: set[str] = set()
    duplicate_keys: set[str] = set()
    represented_keys: set[str] = set()
    opaque_keys: set[str] = set()
    for key, value in block.pairs:
        if key in seen_keys:
            duplicate_keys.add(key)
        else:
            seen_keys.add(key)
        if _represented(key, value, object_type):
            represented_keys.add(key)
        else:
            opaque_keys.add(key)
    represented = tuple(sorted(represented_keys))
    opaque = tuple(sorted(opaque_keys))
    duplicates = tuple(sorted(duplicate_keys))
    entity_kind: str | None = None
    entity_id: str | None = None
    coverage = "opaque-record"
    if object_type in {"", "FSgntr", "Hd"}:
        coverage = "metadata-passthrough"
    elif object_type == "Sg":
        handle = block.get_int("H")
        if handle is not None and handle in program.signals:
            coverage, entity_kind, entity_id = "typed-entity", "signal", str(handle)
    elif object_type == "Sm":
        handle = block.get_int("H")
        if handle is not None and handle in program.symbols:
            coverage, entity_kind, entity_id = "typed-entity", "symbol", str(handle)
    elif object_type == "Dv":
        handle = block.get("H")
        if handle and handle in program.devices:
            coverage, entity_kind, entity_id = "typed-entity", "device", handle
    elif object_type == "CED":
        handle = block.get_int("H")
        if handle is not None and handle in ced_handles:
            coverage, entity_kind, entity_id = "typed-entity", "control", str(handle)

    return RecordCoverageIR(
        index,
        object_type,
        _record_hash(
            block,
            object_type,
            record_key_fragments,
            record_value_fragments,
        ),
        coverage,
        entity_kind,
        entity_id,
        represented,
        opaque,
        duplicates,
    )
