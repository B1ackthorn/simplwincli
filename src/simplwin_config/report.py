from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from smw_parser import parse_smw
from smw_parser.device_endpoints import _unquote as _strip_quote_noise
from smw_parser.pin_names import PinNameResolver
from smw_parser.render_smw import ProgramTree, classify_module

from .schema import RelationshipSchema
from .cci import REDACTED, inspect_cci

CONFIG_REPORT_SCHEMA = "simplwin.config-report/v1"

MAX_INSTANCES = 20_000


class ConfigReportError(ValueError):
    """The program or its bounds cannot produce a config report."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


@dataclass(frozen=True)
class ParamRow:
    index: int
    name: str | None
    resolved: bool
    raw_value: str
    role: str | None
    scope_key: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "resolved": self.resolved,
            "raw_value": self.raw_value,
            "role": self.role,
            "scope_key": self.scope_key,
        }


@dataclass(frozen=True)
class Claim:
    scope_key: str
    raw_value: str
    parameter: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope_key": self.scope_key,
            "raw_value": self.raw_value,
            "parameter": self.parameter,
        }


@dataclass
class Reference:
    scope_key: str
    raw_value: str
    parameter: str
    status: str = "unresolved"
    producers: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope_key": self.scope_key,
            "raw_value": self.raw_value,
            "parameter": self.parameter,
            "status": self.status,
            "producers": list(self.producers),
        }


@dataclass
class InstanceRow:
    handle: int
    module: str
    module_version: str | None
    carriage: str
    label: str
    scope_path: tuple[str, ...]
    parameters: list[ParamRow]
    claims: list[Claim]
    references: list[Reference]

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "module": self.module,
            "module_version": self.module_version,
            "carriage": self.carriage,
            "label": self.label,
            "scope_path": list(self.scope_path),
            "parameters": [p.to_dict() for p in self.parameters],
            "claimed_ids": [c.to_dict() for c in self.claims],
            "references": [r.to_dict() for r in self.references],
        }


def _scope_path(tree: ProgramTree, prog: parse_smw.Program, handle: int) -> tuple[str, ...]:
    chain: list[str] = []
    current = prog.symbols[handle].parent
    seen: set[int] = set()
    while current is not None and current in prog.symbols and current not in seen:
        seen.add(current)
        chain.append(tree.display_name(prog.symbols[current]))
        current = prog.symbols[current].parent
    return tuple(reversed(chain))


def _instance_label(tree: ProgramTree, sym: "parse_smw.Symbol") -> str:
    return tree.display_name(sym)


def _build_instance_rows(
    prog: parse_smw.Program,
    tree: ProgramTree,
    resolver: PinNameResolver,
    schema: RelationshipSchema,
    *,
    max_instances: int,
    redactions: set[tuple[int, int]],
) -> list[InstanceRow]:
    rows: list[InstanceRow] = []
    for handle in sorted(prog.symbols):
        sym = prog.symbols[handle]
        if tree.is_folder(sym):
            continue
        if len(rows) >= max_instances:
            raise ConfigReportError(
                f"program exceeds {max_instances} leaf instances; narrow the input"
            )
        module_id = classify_module(sym, False)
        pin_names = resolver(sym) if sym.params else None
        param_names = dict(getattr(pin_names, "params", {}) or {}) if pin_names else {}
        parameters: list[ParamRow] = []
        claims: list[Claim] = []
        references: list[Reference] = []
        for idx in sorted(sym.params):
            redacted = (handle, idx) in redactions
            # SIMPL literal quotes are display noise; the underlying encoding may be unknown.
            raw_value = REDACTED if redacted else _strip_quote_noise(sym.params.get(idx, ""))
            name = param_names.get(idx)
            rule = (
                schema.find_rule(
                    module_id.carriage, module_id.clean_name, module_id.version, name
                )
                if name is not None and not redacted
                else None
            )
            role = rule.role if rule else None
            scope_key = rule.scope_key if rule else None
            parameters.append(
                ParamRow(
                    index=idx,
                    name=name,
                    resolved=name is not None,
                    raw_value=raw_value,
                    role=role,
                    scope_key=scope_key,
                )
            )
            if rule is None:
                continue
            if rule.role == "id_producer":
                claims.append(
                    Claim(scope_key=rule.scope_key, raw_value=raw_value, parameter=name)
                )
            else:
                references.append(
                    Reference(scope_key=rule.scope_key, raw_value=raw_value, parameter=name)
                )
        rows.append(
            InstanceRow(
                handle=handle,
                module=module_id.clean_name
                + (f" v{module_id.version}" if module_id.version else ""),
                module_version=module_id.version,
                carriage=module_id.carriage,
                label=_instance_label(tree, sym),
                scope_path=_scope_path(tree, prog, handle),
                parameters=parameters,
                claims=claims,
                references=references,
            )
        )
    return rows


def _resolve_references(rows: list[InstanceRow], schema: RelationshipSchema) -> dict[str, Any]:
    by_handle = {row.handle: row for row in rows}
    producer_index: dict[tuple[str, str], list[int]] = {}
    for row in rows:
        for claim in row.claims:
            producer_index.setdefault((claim.scope_key, claim.raw_value), []).append(row.handle)

    duplicates = []
    for (scope_key, raw_value), handles in sorted(producer_index.items()):
        distinct = sorted(set(handles))
        if len(distinct) > 1:
            duplicates.append(
                {
                    "scope_key": scope_key,
                    "raw_value": raw_value,
                    "instances": [
                        {
                            "handle": h,
                            "label": by_handle[h].label,
                            "scope_path": list(by_handle[h].scope_path),
                        }
                        for h in distinct
                    ],
                }
            )

    dangling: list[dict[str, Any]] = []
    cross_scope: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []
    for row in rows:
        for ref in row.references:
            distinct = sorted(set(producer_index.get((ref.scope_key, ref.raw_value), [])))
            ref.producers = tuple(distinct)
            entry = {
                "scope_key": ref.scope_key,
                "raw_value": ref.raw_value,
                "parameter": ref.parameter,
                "consumer": {
                    "handle": row.handle,
                    "label": row.label,
                    "scope_path": list(row.scope_path),
                },
            }
            if not distinct:
                ref.status = "dangling"
                dangling.append(entry)
            elif len(distinct) > 1:
                ref.status = "ambiguous"
                ambiguous.append(
                    {
                        **entry,
                        "candidate_producers": [
                            {
                                "handle": h,
                                "label": by_handle[h].label,
                                "scope_path": list(by_handle[h].scope_path),
                            }
                            for h in distinct
                        ],
                    }
                )
            else:
                producer_handle = distinct[0]
                producer_row = by_handle[producer_handle]
                policy = schema.scope_policy(ref.scope_key)
                if policy == "scoped" and producer_row.scope_path != row.scope_path:
                    ref.status = "cross_scope"
                    cross_scope.append(
                        {
                            **entry,
                            "producer": {
                                "handle": producer_handle,
                                "label": producer_row.label,
                                "scope_path": list(producer_row.scope_path),
                            },
                        }
                    )
                else:
                    ref.status = "resolved"

    return {
        "duplicates": duplicates,
        "dangling": dangling,
        "cross_scope": cross_scope,
        "ambiguous": ambiguous,
    }


def _summary(rows: list[InstanceRow], findings: dict[str, Any]) -> str:
    total_refs = sum(len(row.references) for row in rows)
    resolved = sum(
        1 for row in rows for ref in row.references if ref.status == "resolved"
    )
    return (
        f"{len(rows)} instance(s), {total_refs} reference(s): "
        f"{resolved} resolved, {len(findings['dangling'])} dangling, "
        f"{len(findings['cross_scope'])} cross-scope, {len(findings['ambiguous'])} ambiguous; "
        f"{len(findings['duplicates'])} duplicate claim group(s)."
    )


def build_config_report(
    program: parse_smw.Program,
    program_dir: str | Path,
    *,
    schema: RelationshipSchema | None = None,
    max_instances: int = MAX_INSTANCES,
    cci_snapshot: dict[str, Any] | None = None,
    cci_processor_handle: int | None = None,
) -> dict[str, Any]:
    """With no schema, return a parameter inventory without inferred relationships."""

    if max_instances < 1 or max_instances > MAX_INSTANCES:
        raise ConfigReportError(f"max_instances must be from 1 to {MAX_INSTANCES}")
    schema = schema if schema is not None else RelationshipSchema.empty()
    tree = ProgramTree(program)
    resolver = PinNameResolver(Path(program_dir))
    cci = inspect_cci(
        program, program_dir, snapshot=cci_snapshot, processor_handle=cci_processor_handle,
    )
    redactions = {(item["handle"], item["default_parameter"])
                  for item in cci["items"] if item["value_redacted"]}
    rows = _build_instance_rows(
        program, tree, resolver, schema, max_instances=max_instances, redactions=redactions,
    )
    findings = _resolve_references(rows, schema)
    instances = [row.to_dict() for row in rows]
    by_handle = {row["handle"]: row for row in instances}
    for item in cci["items"]:
        row = by_handle.get(item["handle"])
        if row is None:
            continue
        for parameter in row["parameters"]:
            if parameter["index"] == item["default_parameter"]:
                parameter["value_authority"] = "source-default; CCI runtime value may override"
                parameter["value_redacted"] = item["value_redacted"]
        for output in item["outputs"]:
            for consumer in output["consumers"]:
                if consumer["handle"] in by_handle:
                    by_handle[consumer["handle"]].setdefault("cci_inputs", []).append({
                        "pin": consumer["pin"], "item_handle": item["handle"],
                        "item_id": item["id"], "signal_handle": output["signal_handle"],
                    })
    identity = {
        "schema_version": CONFIG_REPORT_SCHEMA,
        "relationship_schema_sha256": schema.content_sha256,
        "instances": instances,
        "cci_configuration": cci,
    }
    return {
        "schema_version": CONFIG_REPORT_SCHEMA,
        "relationship_schema_id": schema.schema_id,
        "relationship_schema_sha256": schema.content_sha256,
        "instance_count": len(rows),
        "instances": instances,
        "cci_configuration": cci,
        "findings": findings,
        "summary": _summary(rows, findings),
        "report_sha256": sha256(_canonical_json(identity)).hexdigest(),
    }
