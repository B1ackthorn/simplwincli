from __future__ import annotations

from collections import Counter
from functools import cached_property
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
from typing import Any

from simpl_compiler.confined_input import read_confined_regular_file
from simplwin_assets import AssetStore, canonical_json
from simplwin_assets.module_paths import asset_module_directory_error
from simplwin_catalog import CatalogResolver, authoritative_source_name
from smw_parser.bounded_io import MAX_SOURCE_BYTES, read_verified
from smw_parser.device_endpoints import _unquote
from smw_parser.module_inline import MAX_MODULE_SOURCE_BYTES, plaintext_region
from smw_parser.parse_smw import RawDocument

from .locked import LockedProjectContext, load_locked_project

MAX_REFERENCES = 8192
MAX_DEFINITIONS = 512
MAX_DEFINITION_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 32
MAX_PATH_TEXT = 2048
_KINDS = {
    ".umc": "macro", ".cmc": "macro", ".usp": "simplplus-source",
    ".ush": "simplplus-interface", ".usl": "simplplus-library", ".clz": "managed-library",
    ".sgd": "graphics-definition", ".sgd_": "graphics-definition",
    ".sgd2": "graphics-cache", ".ir": "ir-driver", ".pkg": "runtime-package",
    ".dll": "runtime-library",
}


class InputReferenceError(ValueError):
    pass


def _path(value: str) -> tuple[str, str]:
    value = _unquote(value)
    if not value or len(value) > MAX_PATH_TEXT or any(ord(c) < 32 for c in value):
        raise InputReferenceError("external reference exceeds the path-text contract")
    normalized = value.replace("\\", "/")
    name = PurePosixPath(normalized).name
    if not name or len(name) > 255:
        raise InputReferenceError("external reference lacks a bounded filename")
    return value, name


def _kind(value: str) -> str | None:
    return _KINDS.get(PurePosixPath(_unquote(value).replace("\\", "/")).suffix.casefold())


def _reference(block, block_index: int, key: str, value: str, *, usage: str) -> dict[str, Any]:
    declared, name = _path(value)
    return {
        "block_index": block_index, "object_type": block.obj_type,
        "handle": block.get("H"), "field": key, "declared_path": declared,
        "filename": name, "kind": _kind(value) or "unclassified-module",
        "usage": usage, "contains_parent_directory": ".." in declared.replace("\\", "/").split("/"),
        "declaration_unambiguous": all(
            len(block.get_all(field)) <= 1 for field in {"ObjTp", "H", "SmC", key}
        ),
        "resolution": {"status": "no-project-lock", "bytes_verified": False},
    }


def discover_references(document: RawDocument) -> list[dict[str, Any]]:
    from .module_preflight import _suppressed

    rows = []
    symbols: dict[str, list[Any]] = {}
    for block in document.blocks:
        if block.obj_type == "Sm":
            symbols.setdefault(block.get("H") or "", []).append(block)
    for index, block in enumerate(document.blocks):
        for key, value in block.pairs:
            usage = None
            if block.obj_type == "Sm" and key == "Nm" and block.get("SmC") in {"103", "155"}:
                usage = "module-instance"
            elif block.obj_type == "VTP" and key == "SGDFile":
                usage = "panel-definition"
            elif block.obj_type == "Db" and key in {"DrF", "LgF"} and value:
                usage = "device-database-reference"
            elif block.obj_type == "Sm" and re.fullmatch(r"P[1-9][0-9]*", key) and _kind(value):
                usage = "path-parameter; runtime meaning unverified"
            if usage is not None:
                rows.append(_reference(block, index, key, value, usage=usage))
                if len(rows) > MAX_REFERENCES:
                    raise InputReferenceError("external reference count exceeds the limit")
                if block.obj_type == "Db" and key == "DrF":
                    rows[-1]["declared_ir_origin"] = {"1": "stock", "2": "user-or-project", "4": "project"}.get(
                        block.get("Whc") if len(block.get_all("Whc")) == 1 else None, "unverified",
                    )
                if block.obj_type == "Sm":
                    state = _suppressed(block, symbols)
                    rows[-1]["source_suppression"] = (
                        "unverified" if state is None else "suppressed" if state else "active"
                    )
            if block.obj_type == "Symbol" and key == "Incl":
                for name in re.split(r"[,;]", value):
                    if name.strip():
                        rows.append(_reference(block, index, key, name.strip(), usage="module-include"))
                        if len(rows) > MAX_REFERENCES:
                            raise InputReferenceError("external reference count exceeds the limit")
    return rows


def _asset(descriptor, *, role: str) -> dict[str, Any]:
    return {
        "status": "locked-bytes", "bytes_verified": True, "role": role,
        "asset_id": descriptor.asset_id, "version": descriptor.version,
        "sha256": descriptor.sha256, "bytes": descriptor.size, "kind": descriptor.kind,
        "logical_path": descriptor.logical_path,
    }


class _Inventory:
    def __init__(self, context: LockedProjectContext | None, store: AssetStore | None, program: bytes = b""):
        self.context = context
        self.store = store
        self.program = program
        self.catalog = CatalogResolver(store, context.lock) if context is not None else None
        self.rows: list[dict[str, Any]] = []
        self.definitions: dict[str, bytes] = {}
        self.expanded: set[str] = set()
        self.active: list[str] = []
        self.definition_bytes = 0
        self.diagnostics: list[dict[str, Any]] = []
        self.role_indexes: dict[str, dict[str, list[Any]]] = {}
        self.graphics_index: dict[str, list[Any]] = {}
        self.overrides: list[tuple[str, Any]] = []
        if context is not None:
            for role, snapshot in context.snapshots.items():
                index = self.role_indexes.setdefault(role, {})
                for reference in snapshot.assets:
                    descriptor = context.descriptors[(reference.asset_id, reference.version)]
                    index.setdefault(authoritative_source_name(descriptor).casefold(), []).append(descriptor)
            for descriptor in context.descriptors.values():
                if descriptor.kind == "graphics-definition":
                    name = PurePosixPath(descriptor.logical_path).name.casefold().removesuffix("_")
                    self.graphics_index.setdefault(name, []).append(descriptor)
            self.overrides = [
                (PurePosixPath(alias.replace("\\", "/")).name.casefold(),
                 context.descriptors[(ref.asset_id, ref.version)])
                for alias, ref in context.lock.overrides.items()
            ]

    @cached_property
    def series(self) -> int | None:
        from .native_intake import TABLES_ROLE, program_series

        if self.context and self.store:
            for item in self.context.lock.snapshots:
                if item.role == TABLES_ROLE:
                    return program_series(self.program, self.store.root, (item.snapshot_id, item.version), expected=item.sha256)
        return None

    def select_asset(self, row: dict[str, Any]):
        name, kind = row["filename"].casefold(), row["kind"]
        expected = {
            "graphics-definition": "graphics-definition", "managed-library": "simplsharp-module",
            "simplplus-library": "simplplus-library",
        }.get(kind)
        if kind == "graphics-definition":
            name = name.removesuffix("_")
        overrides = [
            descriptor for alias, descriptor in self.overrides
            if (alias.removesuffix("_") if kind == "graphics-definition" else alias) == name
        ]
        role_assets = {role: index.get(name, []) for role, index in self.role_indexes.items()}
        if kind == "graphics-definition":
            role_assets = {"project": self.graphics_index.get(name, [])}
        roles = sorted(role_assets, key=lambda role: ({"user": 0, "official": 1}.get(role, 2), role))
        for role, candidates in [("override", overrides), *((role, role_assets[role]) for role in roles)]:
            if kind == "simplplus-library" and role not in {"user", "override"}:
                continue
            matched = []
            for descriptor in candidates:
                legacy = kind == "simplplus-library" and role == "user" and descriptor.kind == "module-support"
                if expected is not None and descriptor.kind != expected and not legacy:
                    if role == "override":
                        row["resolution"] = {"status": "invalid-override-kind", "bytes_verified": False}
                        return None
                    continue
                if kind in {"managed-library", "simplplus-library"} and asset_module_directory_error(descriptor):
                    continue
                matched.append(descriptor)
            if not matched:
                continue
            identities = {descriptor.sha256 for descriptor in matched}
            if len(identities) != 1 or ((kind == "graphics-definition" or role == "override") and len(matched) != 1):
                row["resolution"] = {"status": "ambiguous-locked-assets", "bytes_verified": False}
                return None
            descriptor = min(matched, key=lambda value: value.key)
            row["resolution"] = _asset(descriptor, role=role)
            return descriptor
        row["resolution"] = {"status": "not-in-project-lock", "bytes_verified": False}
        return None

    def module(self, row: dict[str, Any]):
        classification = self.catalog.classify_module(row["declared_path"])
        resolution = classification.resolution
        if resolution is None:
            row["resolution"] = {"status": classification.status, "bytes_verified": False}
            return None
        descriptor = resolution.descriptor
        row["resolution"] = _asset(descriptor, role=resolution.role)
        return descriptor

    def payload(self, descriptor) -> bytes:
        digest = descriptor.sha256
        if digest not in self.definitions:
            if len(self.definitions) >= MAX_DEFINITIONS:
                raise InputReferenceError("external definition count exceeds the inspection limit")
            if self.definition_bytes + descriptor.size > MAX_DEFINITION_BYTES:
                raise InputReferenceError("external definition bytes exceed the inspection limit")
            self.definitions[digest] = read_verified(
                self.context.blobs[descriptor.key], expected_bytes=descriptor.size,
                expected_sha256=digest, maximum=MAX_MODULE_SOURCE_BYTES,
            )
            self.definition_bytes += descriptor.size
        return self.definitions[digest]

    def append(self, row: dict[str, Any], document: dict[str, Any], *, depth: int) -> None:
        if len(self.rows) >= MAX_REFERENCES or depth > MAX_DEPTH:
            raise InputReferenceError("external reference closure exceeds its inspection limit")
        row.update(index=len(self.rows), document=document, depth=depth)
        self.rows.append(row)
        kind = row["kind"]
        if row["usage"] == "module-instance":
            row["next_step"] = "preflight_program_modules"
        if row.get("declaration_unambiguous") is False:
            row["resolution"] = {"status": "ambiguous-source-declaration", "bytes_verified": False}
            return
        if kind == "graphics-cache":
            row["resolution"] = {"status": "derived-cache; never an authoritative input", "bytes_verified": False}
            return
        if kind == "ir-driver" and row["usage"] == "device-database-reference" and row["field"] == "DrF":
            row["resolution"] = {"status": "requires-source-bound-ir-lock", "bytes_verified": False}
            row["next_step"] = "prepare_ir_inputs"
            return
        if kind in {"runtime-package", "runtime-library"}:
            row["runtime_presence_verified"] = False
            row["next_step"] = "verify the intended processor-side file separately"
        if self.context is None:
            return
        descriptor = (
            self.module(row) if kind in {"macro", "simplplus-source", "unclassified-module"}
            and row["usage"] in {"module-instance", "module-include"}
            else self.select_asset(row)
        )
        if descriptor is None:
            return
        if kind == "simplplus-interface" and row["usage"] == "compiled-interface":
            row["source_pairing_verified"] = False
            row["next_step"] = "prepare_managed_inputs"
        if kind not in {"macro", "simplplus-source", "simplplus-library", "unclassified-module"}:
            return
        if descriptor.sha256 in self.active:
            row["nested_inspection"] = "cycle-refused"
            self.diagnostics.append({"reference_index": row["index"], "code": "module-reference-cycle"})
            return
        if descriptor.sha256 in self.expanded:
            return
        self.expanded.add(descriptor.sha256)
        payload = self.payload(descriptor)
        nested = {"filename": authoritative_source_name(descriptor), "sha256": descriptor.sha256}
        self.active.append(descriptor.sha256)
        try:
            if nested["filename"].casefold().endswith((".usp", ".usl")):
                self.simplplus(payload, nested, depth=depth + 1)
            else:
                self.walk(RawDocument.parse_bytes(plaintext_region(payload)), nested, depth=depth + 1)
        except (OSError, ValueError) as exc:
            if isinstance(exc, InputReferenceError):
                raise
            row["nested_inspection"] = "unverified"
            self.diagnostics.append({"reference_index": row["index"], "code": "definition-inspection-refused"})
        finally:
            self.active.pop()

    def simplplus(self, payload: bytes, document: dict[str, Any], *, depth: int) -> None:
        from simpl_compiler.splus_translate import decode_module_source
        from .ide_archive import direct_libraries

        path = PurePosixPath(document["filename"])
        source_type = path.suffix[1:].upper()

        def record(field, name, kind, usage=None):
            declared, filename = _path(name)
            self.append({
                "block_index": None, "object_type": source_type, "handle": None, "field": field,
                "declared_path": declared, "filename": filename, "kind": kind, "usage": usage or kind,
                "contains_parent_directory": ".." in PurePosixPath(declared).parts,
                "declaration_unambiguous": declared == filename,
                "resolution": {"status": "no-project-lock", "bytes_verified": False},
            }, document, depth=depth)

        def lookup(name):
            descriptor = self.select_asset({"filename": name, "kind": "simplplus-library"})
            return self.payload(descriptor) if descriptor else None

        if source_type == "USP":
            record("compiled-interface", str(path.with_suffix(".ush")), "simplplus-interface", "compiled-interface")
        text = decode_module_source(payload).casefold()
        target = self.series if "#if_" in text and "_library" in text else None
        sources, managed = direct_libraries(payload, lookup, series=target, stock=False)
        for name in sources:
            record("USER_LIBRARY", name, "simplplus-library")
        for name in managed:
            record("USER_SIMPLSHARP_LIBRARY", name + ".clz", "managed-library")
        if "crestron_simplsharp_library" in text:
            _, stock = direct_libraries(payload, lookup, series=target, stock=True)
            for name in stock:
                record("CRESTRON_SIMPLSHARP_LIBRARY", name + ".clz", "managed-library")

    def walk(self, document: RawDocument, identity: dict[str, Any], *, depth: int = 0) -> None:
        for row in discover_references(document):
            self.append(row, identity, depth=depth)


def inspect_program_inputs(
    source_path: str | Path, *, manifest_path: str | Path | None = None,
    lock_path: str | Path | None = None, asset_store: str | Path | None = None,
    entrypoint: str | None = None,
) -> dict[str, Any]:
    paths = (manifest_path, lock_path, asset_store)
    if any(path is not None for path in paths) and not all(path is not None for path in paths):
        raise InputReferenceError("manifest, lock and asset store must be supplied together")
    path = Path(source_path).expanduser().absolute()
    if path.suffix.casefold() != ".smw":
        raise InputReferenceError("external reference inspection requires a .smw source")
    # The folder may be reached through an alias, as everything under macOS /tmp and /var is; the file may not be a link.
    try:
        folder = path.parent.resolve(strict=True)
    except (OSError, RuntimeError):
        folder = None
    opened = None if folder is None else read_confined_regular_file(folder, path.name, maximum=MAX_SOURCE_BYTES)
    if opened is None:
        raise InputReferenceError("source is not a confined regular file")
    source, context, store = opened.payload, None, None
    source_digest = sha256(source).hexdigest()
    if manifest_path is not None:
        store = AssetStore(asset_store, read_only=True)
        context = load_locked_project(
            manifest_path, lock_path, store, Path(manifest_path).parent, source_suffixes=(".smw",),
        )
        matches = [name for name, digest in context.lock.source_digests.items()
                   if digest == source_digest and (entrypoint is None or entrypoint == name)]
        if len(matches) != 1:
            raise InputReferenceError("source must match exactly one selected locked entrypoint")
        entrypoint = matches[0]
    elif entrypoint is not None:
        raise InputReferenceError("entrypoint selection requires a project lock")
    inventory = _Inventory(context, store, source)
    inventory.walk(RawDocument.parse_bytes(source), {"filename": path.name, "sha256": source_digest})
    graphics = {
        "status": "not-checked", "scope": "entrypoint only", "controls_checked": 0,
        "nested_references_unverified": sum(
            row["kind"] == "graphics-definition" and row["usage"] == "panel-definition" and row["depth"] > 0
            for row in inventory.rows
        ),
    }
    from simplwin_toolchain.graphics_inputs import contains_graphics_declaration

    if context is not None and contains_graphics_declaration(source):
        from .graphics import resolve_graphics_inputs
        from simplwin_toolchain.graphics_bindings import require_graphics_bindings

        try:
            inputs = resolve_graphics_inputs(
                source, entrypoint=entrypoint, lock=context.lock,
                descriptors=context.descriptors, blobs=context.blobs,
            )
            checked = require_graphics_bindings(source, inputs)
            graphics.update(status="guid-and-pin-counts-checked", controls_checked=checked["controls_checked"])
        except (OSError, ValueError):
            graphics["status"] = "refused"
            inventory.diagnostics.append({"code": "graphics-binding-refused", "next_step": "project_doctor"})
    counts = Counter(row["kind"] for row in inventory.rows)
    states = Counter(row["resolution"]["status"] for row in inventory.rows)
    report = {
        "schema_version": "simplwin.input-references/v1", "source_sha256": source_digest,
        "project": None if context is None else {
            "project_id": context.lock.project_id, "lock_sha256": context.lock.sha256, "entrypoint": entrypoint,
        },
        "summary": {"references": len(inventory.rows), "kinds": dict(sorted(counts.items())),
                    "resolution_states": dict(sorted(states.items()))},
        "coverage": {"scope": "source and reachable locked module definitions",
                     "definitions_inspected": len(inventory.definitions),
                     "definition_bytes": inventory.definition_bytes,
                     "unresolved_definitions_expanded": False, "parameter_values_evaluated": False},
        "claims": {"compile_ready_proven": False, "runtime_files_verified": False, "source_modified": False},
        "graphics": graphics, "references": inventory.rows,
        "diagnostics": [{"index": index, **item} for index, item in enumerate(inventory.diagnostics)],
    }
    report["snapshot_sha256"] = sha256(canonical_json(report)).hexdigest()
    return report
