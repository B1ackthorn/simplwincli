"""Read-only public-position observations over an identity-bound module transition."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
from typing import Any, Mapping

from simplwin_assets import canonical_json
from simplwin_catalog import authoritative_source_name
from smw_parser.module_inline import plaintext_region
from smw_parser.parse_smw import Program, RawBlock, RawDocument, SIG_TYPE_MAP

from .upgrade import (
    ModuleUpgradeError,
    ModuleUpgradeRequest,
    _load_request,
    _parse_program_bytes,
    _prepare_module_upgrade,
    _read_asset_payload,
)


IMPACT_SCHEMA = "simplwin.module-upgrade-impact/v1"
_MAX_POSITIONS = 16_384
_SIGNAL_TYPES = frozenset({"digital", "analog", "serial"})
_CUE_FAMILIES = {
    "inputs": (
        ("InputCue", "DigitalInputCue"),
        ("InputList2Cue", "AnalogInputCue"),
        ("InputList3Cue", "SerialInputCue"),
    ),
    "outputs": (
        ("OutputCue", "DigitalOutputCue"),
        ("OutputList2Cue", "AnalogOutputCue"),
        ("OutputList3Cue", "SerialOutputCue"),
    ),
    "parameters": (("ParameterCue", "ParamCue"),),
}


def _digest_text(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def _unique_fields(block: RawBlock) -> dict[str, str]:
    fields = dict(block.pairs)
    if len(fields) != len(block.pairs):
        raise ModuleUpgradeError("impact public graph has duplicate fields")
    return fields


def _cues(fields: dict[str, str], section: str) -> list[str]:
    result = []
    for aliases in _CUE_FAMILIES[section]:
        family = {}
        for key, value in fields.items():
            for prefix in aliases:
                match = re.fullmatch(re.escape(prefix) + r"([0-9]+)", key)
                if match is None:
                    continue
                index = int(match[1])
                if index in family or not 1 <= index <= _MAX_POSITIONS:
                    raise ModuleUpgradeError("impact public cue ordinal is ambiguous")
                family[index] = value.strip().strip("'").strip('"')
        if set(family) != set(range(1, len(family) + 1)):
            raise ModuleUpgradeError("impact public cue ordinals are sparse")
        result.extend(family[index] for index in sorted(family))
    if len(result) > _MAX_POSITIONS:
        raise ModuleUpgradeError("impact public positions exceed the limit")
    return result


def _raw_graph(
    payload: bytes, *, symbol_handle: int | None = None
) -> tuple[Program, dict[int, dict[str, str]]]:
    raw = RawDocument.parse_bytes(plaintext_region(payload), tolerant=True)
    if raw.lossy:
        raise ModuleUpgradeError("impact public graph is not lossless")
    seen = set()
    signals = {}
    for block in raw.blocks:
        if block.obj_type not in {"Sm", "Sg"}:
            continue
        fields = _unique_fields(block)
        handle = block.get_int("H")
        identity = (block.obj_type, handle)
        if handle is None or handle <= 0 or identity in seen:
            raise ModuleUpgradeError("impact public graph handle is ambiguous")
        seen.add(identity)
        if block.obj_type == "Sg":
            signals[handle] = fields
        elif (
            handle == symbol_handle
            if symbol_handle is not None
            else fields.get("SmC") == "55"
        ):
            slots = set()
            for key, value in fields.items():
                match = re.fullmatch(r"([IOP])([0-9]+)", key)
                if match is None:
                    continue
                ordinal = int(match[2])
                slot = (match[1], ordinal)
                if not 1 <= ordinal <= _MAX_POSITIONS or slot in slots:
                    raise ModuleUpgradeError("impact binding ordinal is ambiguous")
                slots.add(slot)
                if match[1] != "P" and (not value.isdecimal() or int(value) <= 0):
                    raise ModuleUpgradeError("impact binding is not a signal handle")
    return Program.from_raw(raw), signals


def _parameter_contracts(
    raw: RawDocument, fields: dict[str, str], count: int
) -> list[str | None]:
    """Hash linked raw declarations without interpreting value domains."""
    records = {}
    for block in raw.blocks:
        if block.obj_type != "Dp":
            continue
        record = _unique_fields(block)
        handle = block.get_int("H")
        if handle is None or handle <= 0 or handle in records:
            raise ModuleUpgradeError("impact parameter definition handle is ambiguous")
        records[handle] = {k: v for k, v in record.items() if k != "H"}
    families = {}
    for prefix in ("Pp", "ParamSigType"):
        entries = {}
        for key, value in fields.items():
            match = re.fullmatch(re.escape(prefix) + r"([0-9]+)", key)
            if match is None:
                continue
            index = int(match[1])
            if index in entries or not 1 <= index <= count:
                raise ModuleUpgradeError(
                    "impact parameter declaration ordinal is ambiguous"
                )
            entries[index] = value
        families[prefix] = entries
    links, types = families["Pp"], families["ParamSigType"]
    if not records and not links and fields.get("MPp") in (None, "0"):
        return [None] * count
    positions = set(range(1, count + 1))
    if (
        fields.get("MPp") != str(count)
        or set(links) != positions
        or set(types) != positions
    ):
        raise ModuleUpgradeError(
            "impact parameter contract declarations are incomplete"
        )
    handles = []
    for index in range(1, count + 1):
        value = links[index]
        if not value.isdecimal() or len(value) > 10 or int(value) not in records:
            raise ModuleUpgradeError("impact parameter definition is missing")
        handles.append(int(value))
    if len(set(handles)) != count or set(handles) != set(records):
        raise ModuleUpgradeError("impact parameter definition references are ambiguous")
    return [
        sha256(
            canonical_json({"signal_type": types[index], "definition": records[handle]})
        ).hexdigest()
        for index, handle in enumerate(handles, 1)
    ]


def _public_slots(payload: bytes, source_name: str) -> dict[str, list[dict[str, Any]]]:
    if not source_name.lower().endswith(".umc"):
        raise ModuleUpgradeError("impact supports plaintext UMC public positions only")
    program, signals = _raw_graph(payload)
    declarations = [b for b in program.raw.blocks if b.obj_type == "Symbol"]
    definitions = [s for s in program.symbols.values() if s.smc == 55]
    if len(declarations) != 1 or len(definitions) != 1:
        raise ModuleUpgradeError(
            "impact requires one public declaration and definition"
        )
    fields = _unique_fields(declarations[0])
    definition = definitions[0]
    for name in (
        "MinVariableInputs",
        "MinVariableInputsList2",
        "MinVariableInputsList3",
        "MinVariableOutputs",
        "MinVariableOutputsList2",
        "MinVariableOutputsList3",
        "MinVariableParams",
    ):
        if fields.get(name) != "0":
            raise ModuleUpgradeError(
                "impact requires fixed public position declarations"
            )

    def checked_cues(
        section: str, public_count: str, definition_count: str
    ) -> list[str]:
        cues = _cues(fields, section)
        try:
            counts = (
                int(fields[public_count]),
                int(definition.extras[definition_count]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise ModuleUpgradeError(
                "impact public position count is unavailable"
            ) from exc
        if counts != (len(cues), len(cues)):
            raise ModuleUpgradeError(
                "impact declared public positions disagree with cues"
            )
        return cues

    result = {}
    for section, bindings in (
        ("inputs", definition.inputs),
        ("outputs", definition.outputs),
    ):
        cues = checked_cues(
            section,
            "NumFixedInputs" if section == "inputs" else "NumFixedOutputs",
            "n1I" if section == "inputs" else "n1O",
        )
        if set(bindings) != set(range(1, len(cues) + 1)):
            raise ModuleUpgradeError("impact public cue and binding ordinals disagree")
        rows = []
        for index, cue in enumerate(cues, 1):
            signal = signals.get(bindings[index])
            if signal is None:
                raise ModuleUpgradeError("impact public signal is missing")
            raw_type = signal.get("SgTp")
            if raw_type is not None and len(raw_type) > 32:
                raise ModuleUpgradeError("impact raw signal type exceeds the limit")
            signal_type = SIG_TYPE_MAP.get(raw_type)
            kind = "signal" if signal_type in _SIGNAL_TYPES else "unsupported"
            marker = None
            if signal_type == "group_marker":
                kind = "marker"
                name = signal.get("Nm", "")
                marker = next(
                    (
                        token.lower()
                        for token in ("BEGINGROUP", "ENDGROUP", "UNUSED")
                        if name.startswith(f"[~{token}~]")
                    ),
                    "unspecified",
                )
            rows.append(
                {
                    "kind": kind,
                    "signal_type": signal_type,
                    "raw_type": raw_type,
                    "marker": marker,
                    "cue_sha256": _digest_text(cue),
                }
            )
        result[section] = rows
    cues = checked_cues("parameters", "NumFixedParams", "mP")
    contracts = _parameter_contracts(program.raw, fields, len(cues))
    result["parameters"] = [
        {"cue_sha256": _digest_text(cue), "contract_sha256": contract}
        for cue, contract in zip(cues, contracts, strict=True)
    ]
    return result


def inspect_module_upgrade(
    before_manifest: str | Path,
    before_lock: str | Path,
    after_manifest: str | Path,
    after_lock: str | Path,
    asset_store: str | Path,
    request: ModuleUpgradeRequest | str | Path | Mapping[str, Any],
    *,
    project_root: str | Path | None = None,
    symbol_handle: int,
    section: str = "summary",
) -> dict[str, Any]:
    """Observe one affected instance without compiling or changing eligibility."""
    if (
        isinstance(symbol_handle, bool)
        or not isinstance(symbol_handle, int)
        or symbol_handle <= 0
    ):
        raise ModuleUpgradeError("impact requires a positive symbol handle")
    if not isinstance(section, str) or section not in {
        "summary",
        "inputs",
        "outputs",
        "parameters",
    }:
        raise ModuleUpgradeError("impact section is unsupported")
    request = _load_request(request)
    prepared = _prepare_module_upgrade(
        before_manifest,
        before_lock,
        after_manifest,
        after_lock,
        asset_store,
        request,
        project_root=project_root,
        compile_candidate=False,
    )
    if symbol_handle not in request.expected_affected_handles:
        raise ModuleUpgradeError("impact symbol is outside the affected handle set")
    program, _ir = _parse_program_bytes(prepared.source_bytes, request.entrypoint)
    _raw_graph(prepared.source_bytes, symbol_handle=symbol_handle)
    instance = program.symbols[symbol_handle]
    interfaces = []
    for context, ref in (
        (prepared.before, request.before_module),
        (prepared.after, request.after_module),
    ):
        key = (ref.asset_id, ref.version)
        descriptor = context.descriptors[key]
        payload = _read_asset_payload(
            context.blobs[key], descriptor.size, descriptor.sha256
        )
        interfaces.append(_public_slots(payload, authoritative_source_name(descriptor)))
    before, after = interfaces
    collections = {}
    counts = Counter(
        {
            key: 0
            for key in (
                "bound_marker_collisions",
                "bound_supported_type_changes",
                "bound_cue_changes",
                "bound_removed_positions",
                "bound_unsupported_positions",
                "parameter_cue_changes",
                "parameter_contract_changes",
                "parameter_contract_unavailable",
                "marker_topology_changes",
            )
        }
    )
    for direction, bindings in (
        ("inputs", instance.inputs),
        ("outputs", instance.outputs),
    ):
        rows = []
        size = max(
            len(before[direction]), len(after[direction]), max(bindings, default=0)
        )
        for index in range(1, size + 1):
            left = (
                before[direction][index - 1]
                if index <= len(before[direction])
                else None
            )
            right = (
                after[direction][index - 1] if index <= len(after[direction]) else None
            )
            handle = bindings.get(index)
            signal = program.signals.get(handle)
            if handle is not None and signal is None:
                raise ModuleUpgradeError("impact instance signal is missing")
            changes = []
            if handle is not None:
                if right is None:
                    changes.append("bound_removed_positions")
                elif right["kind"] == "marker" and signal.sig_type in _SIGNAL_TYPES:
                    changes.append("bound_marker_collisions")
                if (
                    left is None
                    or (left["kind"] == "unsupported")
                    or (right and right["kind"] == "unsupported")
                    or signal.sig_type not in _SIGNAL_TYPES | {"group_marker"}
                ):
                    changes.append("bound_unsupported_positions")
                if (
                    left
                    and right
                    and left["kind"] == right["kind"] == "signal"
                    and left["signal_type"] != right["signal_type"]
                ):
                    changes.append("bound_supported_type_changes")
                if (
                    left is None
                    or right is None
                    or left["cue_sha256"] != right["cue_sha256"]
                ):
                    changes.append("bound_cue_changes")
            marker_before = (
                (left["marker"], left["cue_sha256"])
                if left and left["kind"] == "marker"
                else None
            )
            marker_after = (
                (right["marker"], right["cue_sha256"])
                if right and right["kind"] == "marker"
                else None
            )
            if marker_before != marker_after:
                changes.append("marker_topology_changes")
            counts.update(changes)
            rows.append(
                {
                    "index": index,
                    "bound_signal_handle": handle,
                    "bound_signal_type": signal.sig_type if signal else None,
                    "before": left,
                    "after": right,
                    "changes": changes,
                }
            )
        collections[direction] = rows
    parameters = []
    size = max(
        len(before["parameters"]),
        len(after["parameters"]),
        max(instance.params, default=0),
    )
    for index in range(1, size + 1):
        left = (
            before["parameters"][index - 1]
            if index <= len(before["parameters"])
            else None
        )
        right = (
            after["parameters"][index - 1]
            if index <= len(after["parameters"])
            else None
        )
        value = instance.params.get(index)
        changed = value is not None and (
            left is None or right is None or left["cue_sha256"] != right["cue_sha256"]
        )
        contract_equal = (
            left["contract_sha256"] == right["contract_sha256"]
            if left and right and left["contract_sha256"] and right["contract_sha256"]
            else None
        )
        counts["parameter_cue_changes"] += changed
        counts["parameter_contract_changes"] += contract_equal is False
        counts["parameter_contract_unavailable"] += contract_equal is None
        parameters.append(
            {
                "index": index,
                "bound_value_sha256": _digest_text(value)
                if value is not None
                else None,
                "before": left,
                "after": right,
                "cue_changed": changed,
                "contract_equal": contract_equal,
            }
        )
    collections["parameters"] = parameters
    affected = next(
        dict(row)
        for row in prepared.affected_instances
        if row["symbol_handle"] == symbol_handle
    )
    summary = {
        "request_sha256": request.sha256,
        "source_sha256": request.expected_source_sha256,
        "before_lock_sha256": request.before_lock_sha256,
        "after_lock_sha256": request.after_lock_sha256,
        "before_module_sha256": request.before_module.sha256,
        "after_module_sha256": request.after_module.sha256,
        "comparison_sha256": request.expected_comparison_sha256,
        "classification": prepared.module_change["classification"],
        "candidate_refusal": prepared.eligibility_reason,
        "instance": affected,
        "positions": {key: len(rows) for key, rows in collections.items()},
        "counts": dict(counts),
        "native_build": "not-run",
        "parameter_contract_comparison": "raw-declarations-only",
        "claims": {
            key: False
            for key in (
                "candidate_ready",
                "backward_compatibility_proven",
                "behavioral_equivalence_proven",
                "runtime_equivalence_proven",
                "parameter_value_validity_proven",
                "source_rewritten",
                "automatic_promotion_allowed",
            )
        },
    }
    snapshot = sha256(
        canonical_json(
            {
                "schema_version": IMPACT_SCHEMA,
                "summary": summary,
                "positions": collections,
            }
        )
    ).hexdigest()
    return {
        "schema_version": IMPACT_SCHEMA,
        "snapshot_sha256": snapshot,
        "section": section,
        "summary": summary,
        "rows": [] if section == "summary" else collections[section],
    }
