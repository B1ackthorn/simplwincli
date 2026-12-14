from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
from typing import Any

from simplwin_assets import AssetStore, canonical_json
from simplwin_assets.models import AssetDescriptor
from simplwin_assets.module_paths import MODULE_DIRECTORY_POLICY
from simplwin_catalog import CatalogResolver, authoritative_source_name
from simplwin_catalog.catalog import (
    CatalogError, ModuleFilenameClassification, ModuleInterface,
    scan_module_bytes, structural_interface_issues,
)
from smw_parser.bounded_io import MAX_SOURCE_BYTES, BoundedReadError, read_verified
from smw_parser.lint_findings import Finding
from smw_parser.module_inline import MAX_MODULE_SOURCE_BYTES, plaintext_region
from smw_parser.parse_smw import RawBlock, RawDocument

from .locked import load_locked_project

MODULE_PREFLIGHT_SCHEMA = "simplwin.module-preflight/v1"
MAX_MODULE_INSTANCES = 4096
MAX_MODULE_DEPTH = 32
MAX_MODULE_DEFINITIONS = 512
MAX_MODULE_DEFINITION_BYTES = 32 * 1024 * 1024
_COUNT_FIELDS = ("n1I", "n1O", "mI", "mO", "tO", "mP")


class ModulePreflightError(ValueError):
    pass


@dataclass(frozen=True)
class _Definition:
    classification: ModuleFilenameClassification | None = None
    interface: ModuleInterface | None = None
    payload: bytes | None = None
    error: str | None = None
    excluded_sources: tuple[dict[str, str], ...] = ()
    official_simplplus: AssetDescriptor | None = None


class _Definitions:
    def __init__(self, resolver: CatalogResolver) -> None:
        self.resolver = resolver
        self.cache: dict[str, _Definition] = {}
        self.bytes_read = 0

    def _official_simplplus(self, name: str) -> _Definition | None:
        if not name.casefold().endswith(".csp"):
            return None
        filename = name.replace("\\", "/").rsplit("/", 1)[-1].casefold()
        matches = []
        for selected in self.resolver.lock.snapshots:
            if selected.role != "official":
                continue
            snapshot = self.resolver.store.get_snapshot(selected.snapshot_id, selected.version)
            for ref in snapshot.assets:
                descriptor = self.resolver.store.get_asset(ref.asset_id, ref.version)
                if descriptor.kind == "crestron-simplplus-source" and authoritative_source_name(descriptor).casefold() == filename:
                    if descriptor.sha256 != ref.sha256:
                        raise ValueError("official SIMPL+ identity disagrees")
                    matches.append(descriptor)
        if not matches:
            return None
        if len({d.sha256 for d in matches}) != 1:
            return _Definition(error="official SIMPL+ filename is ambiguous")
        descriptor = min(matches, key=lambda d: (d.asset_id, d.version))
        if self.bytes_read + descriptor.size > MAX_MODULE_DEFINITION_BYTES:
            raise ModulePreflightError("module definition bytes exceed the inspection limit")
        self.bytes_read += descriptor.size
        payload = read_verified(self.resolver.store.blob_path(descriptor.sha256), expected_bytes=descriptor.size,
                                expected_sha256=descriptor.sha256, maximum=MAX_MODULE_SOURCE_BYTES)
        return _Definition(payload=payload, official_simplplus=descriptor)

    def get(self, name: str) -> _Definition:
        if name in self.cache:
            return self.cache[name]
        if len(self.cache) >= MAX_MODULE_DEFINITIONS:
            raise ModulePreflightError("module definition count exceeds the inspection limit")
        try:
            official = self._official_simplplus(name)
            if official is not None:
                self.cache[name] = official
                return official
            classified = self.resolver.classify_module(name)
            resolution = classified.resolution
            payload = interface = None
            if resolution is not None:
                descriptor = resolution.descriptor
                if self.bytes_read + descriptor.size > MAX_MODULE_DEFINITION_BYTES:
                    raise ModulePreflightError("module definition bytes exceed the inspection limit")
                self.bytes_read += descriptor.size
                payload = read_verified(
                    self.resolver.store.blob_path(descriptor.sha256),
                    expected_bytes=descriptor.size, expected_sha256=descriptor.sha256,
                    maximum=MAX_MODULE_SOURCE_BYTES,
                )
                interface = scan_module_bytes(payload, source_name=authoritative_source_name(descriptor))
            result = _Definition(
                classified, interface, payload,
                excluded_sources=tuple(self.resolver.excluded_module_sources(name)) if resolution is None else (),
            )
        except ModulePreflightError:
            raise
        except BoundedReadError:
            result = _Definition(error="locked definition bytes disagree with their declared size or digest")
        except OSError:
            result = _Definition(error="locked definition bytes are unavailable")
        except (ValueError, CatalogError):
            result = _Definition(error="locked definition could not be classified")
        self.cache[name] = result
        return result


def _counts(block: RawBlock) -> tuple[dict[str, int | None], list[str]]:
    counts: dict[str, int | None] = {}
    malformed: list[str] = []
    for field in _COUNT_FIELDS:
        values = block.get_all(field)
        if not values:
            counts[field] = None
        elif len(values) != 1 or re.fullmatch(r"[0-9]{1,9}", values[0]) is None:
            counts[field] = None
            malformed.append(field)
        else:
            counts[field] = int(values[0])
    return counts, malformed


def _suppressed(block: RawBlock, symbols: dict[str, list[RawBlock]]) -> bool | None:
    seen: set[str] = set()
    while True:
        flags = block.get_all("OpF")
        if flags == ["0"]:
            return True
        if flags:
            return None
        parents = block.get_all("PrH")
        if not parents or parents == ["0"]:
            return False
        if len(parents) != 1 or parents[0] in seen or len(seen) >= 64:
            return None
        seen.add(parents[0])
        ancestors = symbols.get(parents[0], [])
        if len(ancestors) != 1:
            return None
        block = ancestors[0]


def _inspect_document_bindings(document: RawDocument, definitions: _Definitions) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    symbols: dict[str, list[RawBlock]] = {}
    for block in document.blocks:
        if block.obj_type == "Sm":
            symbols.setdefault(block.get("H") or "", []).append(block)
    for index, block in enumerate(document.blocks):
        if block.obj_type != "Sm" or block.get("SmC") not in {"155", "103"}:
            continue
        if len(rows) >= MAX_MODULE_INSTANCES:
            raise ModulePreflightError("module instance count exceeds the inspection limit")
        name = block.get("Nm") or ""
        if len(name.encode("utf-8")) > 1024 or any(c in name for c in "\x00\r\n"):
            raise ModulePreflightError("module name exceeds the inspection text bound")
        counts, malformed = _counts(block)
        row: dict[str, Any] = {
            "index": index,
            "symbol_handle": block.get("H"),
            "class_code": int(block.get("SmC")),
            "module_name": name,
            "state": "unverified",
            "reason": "",
            "instance_counts": counts,
            "definition_counts": None,
            "definition": None,
            "mismatches": [],
        }
        rows.append(row)
        suppressed = _suppressed(block, symbols)
        if suppressed is True:
            row.update(state="suppressed", reason="instance or an ancestor is explicitly suppressed")
            continue
        if suppressed is None:
            row["reason"] = "instance suppression or ancestry is not unambiguous"
            continue
        if not name or len(block.get_all("Nm")) != 1:
            row["reason"] = "module filename is absent or ambiguous; no definition was selected"
            continue
        if malformed:
            row.update(state="incompatible", reason="malformed instance counts: " + ", ".join(malformed))
            continue
        selected = definitions.get(name)
        if selected.error is not None:
            row.update(state="unresolved", reason=selected.error)
            continue
        if selected.official_simplplus is not None:
            descriptor = selected.official_simplplus
            row["definition"] = {
                "role": "official", "filename": authoritative_source_name(descriptor),
                "logical_path": descriptor.logical_path, "asset_id": descriptor.asset_id,
                "version": descriptor.version, "kind": descriptor.kind, "sha256": descriptor.sha256,
                "interface_sha256": None,
            }
            if row["class_code"] != 103:
                row.update(state="incompatible", reason="official SIMPL+ source requires a SIMPL+ instance")
            else:
                row["reason"] = "exact CSP source is locked; vendor publication must verify its installed database archive"
            continue
        classified, interface = selected.classification, selected.interface
        resolution = classified.resolution
        if resolution is None:
            row.update(
                state="unverified" if classified.status == "compiled_only" else "unresolved",
                reason=f"locked definition disposition: {classified.status}",
            )
            if selected.excluded_sources:
                row["excluded_sources"] = list(selected.excluded_sources)
                row["reason"] += "; same-name sources were excluded for incompatible library folders"
            continue
        descriptor = resolution.descriptor
        row["definition"] = {
            "role": resolution.role,
            "filename": authoritative_source_name(descriptor),
            "logical_path": descriptor.logical_path,
            "asset_id": descriptor.asset_id,
            "version": descriptor.version,
            "kind": descriptor.kind,
            "sha256": descriptor.sha256,
            "interface_sha256": interface.interface_sha256,
        }
        if row["class_code"] == 103:
            if interface.format != "usp":
                row.update(state="unresolved", reason="SIMPL+ instance does not name a USP source definition")
            elif descriptor.kind != "simplplus-module":
                row.update(
                    state="incompatible",
                    reason="USP definition must be locked as simplplus-module; its current asset kind prevents SIMPL+ staging",
                )
            else:
                row["reason"] = "SIMPL+ requires its exact compiled USH interface; use managed-interface lint"
            continue
        if interface.format != "umc" or not interface.fixed_shape or structural_interface_issues(interface):
            row["reason"] = "definition is outside the fixed plaintext UMC shape contract"
            continue
        if any(
            re.fullmatch(r"n[2-9][IO]", key) and value != "0" for key, value in block.pairs
        ):
            row["reason"] = "instance declares additional pin lists outside the fixed UMC shape contract"
            continue
        expected = {
            "n1I": len(interface.input_pins), "mI": len(interface.input_pins),
            "n1O": len(interface.output_pins), "mO": len(interface.output_pins),
            "tO": len(interface.output_pins), "mP": len(interface.parameters),
        }
        row["definition_counts"] = expected
        if counts["mP"] is None and expected["mP"] == 0:
            counts["mP"] = 0
        row["mismatches"] = [
            {"field": field, "instance": observed, "definition": expected[field]}
            for field, observed in counts.items()
            if observed is not None and observed != expected[field]
        ]
        if row["mismatches"]:
            row.update(
                state="incompatible",
                reason="instance shape differs from the selected definition; select the authored definition or re-sync deliberately",
            )
        elif any(counts[field] is None for field in ("mI", "tO", "mP")):
            row["reason"] = "instance omits counts needed to compare its public shape"
        else:
            row.update(state="matched", reason="fixed public counts match; semantics and compiler acceptance remain unproven")
    return rows


def inspect_module_bindings(document: RawDocument, resolver: CatalogResolver) -> dict[str, Any]:
    """Count matching pins only for inspectable interfaces. Equal counts alone cannot establish compatibility."""

    definitions = _Definitions(resolver)
    rows: list[dict[str, Any]] = []
    documents: dict[str, RawDocument] = {}

    def walk(doc: RawDocument, parent: dict[str, Any] | None, active: tuple[str, ...]) -> None:
        for row in _inspect_document_bindings(doc, definitions):
            if len(rows) >= MAX_MODULE_INSTANCES:
                raise ModulePreflightError("module instance count exceeds the inspection limit")
            row.update(
                block_index=row["index"], index=len(rows), depth=len(active),
                parent_index=parent["index"] if parent is not None else None,
                document=parent["definition"] if parent is not None else None,
            )
            rows.append(row)
            if row["definition"] is None or row["class_code"] != 155:
                continue
            selected = definitions.get(row["module_name"])
            if selected.interface.format not in {"umc", "cmc"}:
                continue
            digest = row["definition"]["sha256"]
            if digest in active:
                row.update(state="unresolved", reason="locked macro dependency cycle prevents complete inspection")
                continue
            if len(active) >= MAX_MODULE_DEPTH:
                raise ModulePreflightError("module nesting depth exceeds the inspection limit")
            if digest not in documents:
                try:
                    documents[digest] = RawDocument.parse_bytes(plaintext_region(selected.payload))
                except ValueError:
                    row.update(state="unresolved", reason="locked macro logic could not be parsed for nested inspection")
                    continue
            walk(documents[digest], row, (*active, digest))

    walk(document, None, ())
    totals = Counter(row["state"] for row in rows)
    return {
        "schema_version": MODULE_PREFLIGHT_SCHEMA,
        "success": not (totals["incompatible"] or totals["unresolved"]),
        "complete": not (totals["unverified"] or totals["unresolved"]),
        "summary": {"instances": len(rows), **{key: totals[key] for key in (
            "matched", "incompatible", "unresolved", "unverified", "suppressed",
        )}},
        "scope": "entrypoint and reachable locked plaintext macro definitions",
        "source_directory_policy": MODULE_DIRECTORY_POLICY,
        "coverage": {
            "definition_queries": len(definitions.cache),
            "definition_bytes": definitions.bytes_read,
            "macro_definitions_inspected": len(documents),
        },
        "claims": {
            "vendor_compile_success_proven": False,
            "required_pin_wiring_proven": False,
            "parameter_values_proven": False,
            "nested_module_instances_checked": True,
            "source_modified": False,
        },
        "instances": rows,
    }


def module_binding_findings(report: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for row in report["instances"]:
        if row["state"] not in {"incompatible", "unresolved"}:
            continue
        differences = ", ".join(
            f"{item['field']}={item['instance']} (definition {item['definition']})"
            for item in row["mismatches"]
        )
        message = f"Sm H={row['symbol_handle']} module {row['module_name']!r}: {row['reason']}"
        if row["document"] is not None:
            message = f"In {row['document']['filename']!r}, " + message
        if differences:
            message += "; " + differences
        findings.append(Finding(
            "ERROR", "sm.module_binding_" + row["state"], message,
            row["block_index"] if row["parent_index"] is None else None,
            "Sm", row["symbol_handle"],
        ))
    return findings


def preflight_project_modules(
    manifest_path: str | Path, lock_path: str | Path, asset_store: str | Path,
    *, entrypoint: str | None = None,
) -> dict[str, Any]:
    manifest_path = Path(manifest_path)
    store = AssetStore(asset_store, read_only=True)
    context = load_locked_project(
        manifest_path, lock_path, store, manifest_path.parent, source_suffixes=(".smw",),
    )
    if entrypoint is None:
        if len(context.sources) != 1:
            raise ModulePreflightError("select an entrypoint when the project contains more than one")
        entrypoint = next(iter(context.sources))
    if entrypoint not in context.sources:
        raise ModulePreflightError("entrypoint is not in the locked project")
    source_sha256 = context.lock.source_digests[entrypoint]
    source_path = context.sources[entrypoint]
    source = read_verified(
        source_path, expected_bytes=source_path.stat().st_size,
        expected_sha256=source_sha256, maximum=MAX_SOURCE_BYTES,
    )
    report = inspect_module_bindings(RawDocument.parse_bytes(source), CatalogResolver(store, context.lock))
    report["project"] = {
        "project_id": context.lock.project_id, "lock_sha256": context.lock.sha256,
        "entrypoint": entrypoint, "source_sha256": source_sha256,
    }
    report["snapshot_sha256"] = sha256(canonical_json(report)).hexdigest()
    return report
