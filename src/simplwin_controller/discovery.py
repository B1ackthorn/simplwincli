from __future__ import annotations

from hashlib import sha256
import importlib.resources
import json
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Mapping, Sequence

from simplwin_assets import AssetRef, AssetStore, canonical_json
from simplwin_catalog import (
    CatalogResolver,
    ModuleInterface,
    authoritative_source_name,
    scan_module_source,
)
from simplwin_project import ProjectLock
from smw_parser.bounded_io import MAX_SOURCE_BYTES, read_bounded, read_verified
from smw_parser.module_inline import (
    MAX_MODULE_SOURCE_BYTES,
    ModuleIdentityError,
    expects_plaintext_logic,
    module_identity_digest,
    module_lookup_key,
    plaintext_region,
)
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.semantic_ir import SemanticProgramIR


DEFAULT_LIMIT = 25
MAX_LIMIT = 100
MAX_CANONICAL_PAGE_BYTES = 8 * 1024
MAX_LOCK_BYTES = 4 * 1024 * 1024
MAX_LOCK_ASSETS = 16_384
MAX_QUERY_BYTES = 1_024
_PAGE_HEADROOM_BYTES = 256
_AFFECTED_SET_DOMAIN = b"simplwin.module-upgrade-affected-set/v1\x00"
_DESCRIPTOR_POLICY_DOMAIN = b"simplwin.module-descriptor-policy/v1\x00"
_PROJECTION_VERSION = "simplwin.mcp-bounded-discovery-projection/v1"


class DiscoveryError(ValueError):
    """A bounded discovery request cannot be answered safely."""


class DiscoveryItemTooLarge(DiscoveryError):
    """One indivisible projected scalar cannot fit in a response page."""


def canonical_size(value: Mapping[str, Any]) -> int:
    return len(
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    )


def validate_limit(limit: int | None) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise DiscoveryError("limit must be an integer")
    if not 1 <= limit <= MAX_LIMIT:
        raise DiscoveryError(f"limit must be between 1 and {MAX_LIMIT}")
    return limit


def bounded_text(value: Any, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise DiscoveryError(f"{label} must be bounded text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise DiscoveryError(f"{label} must be valid Unicode") from None
    if len(encoded) > MAX_QUERY_BYTES or any(char in value for char in "\x00\r\n"):
        raise DiscoveryError(f"{label} must be bounded single-line text")
    return value.strip()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DiscoveryError("document contains a duplicate JSON member")
        result[key] = value
    return result


def load_lock_snapshot(path: Path) -> tuple[ProjectLock, str]:
    try:
        raw = read_bounded(path, maximum=MAX_LOCK_BYTES)
        value = json.loads(raw, object_pairs_hook=_unique_object)
        if not isinstance(value, Mapping):
            raise DiscoveryError("project lock must be a JSON object")
        lock = ProjectLock.from_dict(value)
    except DiscoveryError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise DiscoveryError("project lock cannot be read safely") from exc
    if len(lock.assets) + len(lock.overrides) > MAX_LOCK_ASSETS:
        raise DiscoveryError("project lock exceeds the discovery asset limit")
    return lock, sha256(raw).hexdigest()


def _snapshot(label: str, value: Mapping[str, Any]) -> str:
    return sha256(
        label.encode("ascii") + b"\x00" + canonical_json(dict(value))
    ).hexdigest()


def _validated_catalog(store_root: Path, lock: ProjectLock) -> AssetStore:
    store = AssetStore(store_root, read_only=True)
    observed: dict[tuple[str, str], AssetRef] = {}
    for selected in lock.snapshots:
        snapshot = store.get_snapshot(selected.snapshot_id, selected.version)
        actual_sha256 = sha256(canonical_json(snapshot.to_dict())).hexdigest()
        if actual_sha256 != selected.sha256:
            raise DiscoveryError("catalog snapshot identity disagrees with project lock")
        for reference in snapshot.assets:
            key = (reference.asset_id, reference.version)
            prior = observed.get(key)
            if prior is not None and prior.sha256 != reference.sha256:
                raise DiscoveryError("catalog snapshot asset identities conflict")
            observed[key] = reference
    for reference in lock.overrides.values():
        key = (reference.asset_id, reference.version)
        prior = observed.get(key)
        if prior is not None and prior.sha256 != reference.sha256:
            raise DiscoveryError("catalog override identity conflicts with snapshot")
        observed[key] = reference
    expected = {(item.asset_id, item.version): item for item in lock.assets}
    if observed != expected:
        raise DiscoveryError("catalog asset closure disagrees with project lock")
    for reference in expected.values():
        descriptor = store.get_asset(reference.asset_id, reference.version)
        if descriptor.sha256 != reference.sha256:
            raise DiscoveryError("catalog descriptor identity disagrees with project lock")
    return store


def catalog_modules(
    store_root: Path, lock_path: Path, query: str
) -> tuple[list[dict[str, Any]], str, str]:
    normalized = bounded_text(query, "query", allow_empty=True).casefold()
    lock, lock_file_sha256 = load_lock_snapshot(lock_path)
    resolver = CatalogResolver(_validated_catalog(store_root, lock), lock)
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for role in ("override", "user", "official"):
        for key, references in resolver.role_filename_index(role).items():
            filename = key.filename()
            for reference in references:
                descriptor = resolver.store.get_asset(
                    reference.asset_id, reference.version
                )
                if descriptor.sha256 != reference.sha256:
                    raise DiscoveryError(
                        "catalog descriptor digest disagrees with its locked reference"
                    )
                identity = (filename, reference.version, reference.asset_id, role)
                if identity in seen:
                    continue
                seen.add(identity)
                haystack = "\x00".join(
                    (filename, reference.asset_id, reference.version)
                ).casefold()
                if normalized and normalized not in haystack:
                    continue
                rows.append(
                    {
                        "filename": filename,
                        "asset": reference.to_dict(),
                        "role": role,
                        "kind": descriptor.kind,
                        "size_bytes": descriptor.size,
                    }
                )
    rows.sort(
        key=lambda row: (
            row["filename"],
            row["asset"]["version"],
            row["asset"]["asset_id"],
            row["role"],
        )
    )
    snapshot = _snapshot(
        "simplwin.catalog-modules-snapshot/v1",
        {
            "projection": _PROJECTION_VERSION,
            "lock_file_sha256": lock_file_sha256,
            "rows": rows,
        },
    )
    return rows, snapshot, normalized


def _oversize_public_scalar(
    raw: bytes, requested_section: str
) -> tuple[str, int | str] | None:
    """Identify a public scalar the legacy scanner would silently omit."""

    numbered = (
        (re.compile(r"(?:InputCue|DigitalInputCue|InputList2Cue|AnalogInputCue|InputList3Cue|SerialInputCue)(\d+)"), "input_pins"),
        (re.compile(r"(?:OutputCue|DigitalOutputCue|OutputList2Cue|AnalogOutputCue|OutputList3Cue|SerialOutputCue)(\d+)"), "output_pins"),
        (re.compile(r"(?:ParameterCue|ParamCue)(\d+)"), "parameters"),
    )
    summary_fields = {
        "McNm",
        "Name",
        "ModuleName",
        "PrNm",
        "NumFixedInputs",
        "NumFixedOutputs",
        "NumFixedParams",
        "MinVariableInputs",
        "MinVariableInputsList2",
        "MinVariableInputsList3",
        "MinVariableOutputs",
        "MinVariableOutputsList2",
        "MinVariableOutputsList3",
        "MinVariableParams",
        "DbVr",
        "DvcDbVr",
    }
    text = raw.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    findings: list[tuple[str, int | str]] = []
    for line in text.split("\n"):
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if len(value) <= 4_096:
            continue
        if key in summary_fields:
            findings.append(("summary", key))
            continue
        for pattern, section in numbered:
            match = pattern.fullmatch(key)
            if match:
                findings.append((section, int(match.group(1))))
                break
        if key == "Incl":
            findings.append(("dependencies", 1))
    return next(
        (finding for finding in findings if finding[0] == requested_section),
        findings[0] if findings else None,
    )


def _scan_verified_interface(
    store: AssetStore, descriptor: Any, requested_section: str
) -> ModuleInterface:
    try:
        raw = read_verified(
            store.blob_path(descriptor.sha256),
            expected_bytes=descriptor.size,
            expected_sha256=descriptor.sha256,
            maximum=MAX_MODULE_SOURCE_BYTES,
        )
        source_name = authoritative_source_name(descriptor)
        suffix = Path(source_name).suffix
        public = plaintext_region(raw) if expects_plaintext_logic(suffix) else raw
        oversized = _oversize_public_scalar(public, requested_section)
        if oversized is not None:
            section, index = oversized
            raise DiscoveryItemTooLarge(
                f"item-too-large: section={section} index={index}"
            )
        with tempfile.TemporaryDirectory(prefix="simplwin-discovery-") as directory:
            source = Path(directory) / f"module{suffix}"
            source.write_bytes(raw)
            return scan_module_source(source, format_hint=source_name)
    except DiscoveryItemTooLarge:
        raise
    except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
        raise DiscoveryError("module interface cannot be read safely") from exc


def catalog_module(
    store_root: Path,
    lock_path: Path,
    module_name: str,
    version: str | None,
    section: str,
) -> tuple[list[dict[str, Any]], dict[str, Any], str, str]:
    name = bounded_text(module_name, "module_name")
    if version is not None:
        version = bounded_text(version, "version")
    allowed = {
        "summary",
        "input_pins",
        "output_pins",
        "parameters",
        "issues",
        "dependencies",
        "descriptor_policy",
    }
    if section not in allowed:
        raise DiscoveryError("unsupported catalog module section")
    lock, lock_file_sha256 = load_lock_snapshot(lock_path)
    store = _validated_catalog(store_root, lock)
    resolution = CatalogResolver(store, lock).resolve_module(name, version=version)
    descriptor = resolution.descriptor
    interface = _scan_verified_interface(store, descriptor, section)
    if (
        resolution.interface is None
        or resolution.interface.interface_sha256 != interface.interface_sha256
    ):
        raise DiscoveryError("module interface changed while it was resolved")
    reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    descriptor_document = descriptor.to_dict()
    descriptor_sha256 = sha256(canonical_json(descriptor_document)).hexdigest()
    metadata_sha256 = sha256(
        canonical_json({"metadata": dict(sorted(descriptor.metadata.items()))})
    ).hexdigest()
    policy_identity = {
        "kind": descriptor.kind,
        "source_format": Path(authoritative_source_name(descriptor)).suffix.casefold(),
        "license_class": descriptor.license_class,
        "distribution": descriptor.distribution,
        "media_type": descriptor.media_type,
        "compatibility": dict(sorted(descriptor.compatibility.items())),
        "metadata_sha256": metadata_sha256,
        "metadata": dict(sorted(descriptor.metadata.items())),
    }
    policy_sha256 = sha256(
        _DESCRIPTOR_POLICY_DOMAIN + canonical_json(policy_identity)
    ).hexdigest()
    policy = {
        key: policy_identity[key]
        for key in (
            "kind",
            "source_format",
            "license_class",
            "distribution",
        )
    }
    policy["media_type_sha256"] = sha256(
        canonical_json({"media_type": descriptor.media_type})
    ).hexdigest()
    policy["compatibility_entries"] = len(descriptor.compatibility)
    policy["compatibility_sha256"] = sha256(
        canonical_json(
            {"compatibility": dict(sorted(descriptor.compatibility.items()))}
        )
    ).hexdigest()
    policy["metadata_sha256"] = metadata_sha256
    summary = {
        "resolved": {
            "filename": module_lookup_key(
                authoritative_source_name(descriptor)
            ).filename(),
            "asset": reference.to_dict(),
            "role": resolution.role,
            "searched_roles": list(resolution.searched_roles),
        },
        "descriptor_sha256": descriptor_sha256,
        "descriptor_policy_sha256": policy_sha256,
        "interface_sha256": interface.interface_sha256,
        "module_identity_sha256": interface.module_identity_sha256,
        "interface": {
            "name": interface.name,
            "format": interface.format,
            "input_pin_count": len(interface.input_pins),
            "output_pin_count": len(interface.output_pins),
            "parameter_count": len(interface.parameters),
            "issue_count": len(interface.issues),
            "dependency_count": len(interface.dependencies),
            "complete": interface.complete,
            "fixed_shape": interface.fixed_shape,
            "shape": {
                "fixed_inputs": interface.fixed_inputs,
                "fixed_outputs": interface.fixed_outputs,
                "fixed_parameters": interface.fixed_parameters,
                "minimum_variable_inputs": list(interface.minimum_variable_inputs),
                "minimum_variable_outputs": list(interface.minimum_variable_outputs),
                "minimum_variable_parameters": interface.minimum_variable_parameters,
            },
        },
    }
    collections: dict[str, list[dict[str, Any]]] = {
        "summary": [],
        "input_pins": [pin.to_dict() for pin in interface.input_pins],
        "output_pins": [pin.to_dict() for pin in interface.output_pins],
        "parameters": [
            {"index": index, "cue": cue}
            for index, cue in enumerate(interface.parameters, start=1)
        ],
        "issues": [
            {"index": index, "issue": issue}
            for index, issue in enumerate(interface.issues, start=1)
        ],
        "dependencies": [
            {"index": index, "name": dependency}
            for index, dependency in enumerate(interface.dependencies, start=1)
        ],
        "descriptor_policy": [{"index": 1, **policy}],
    }
    snapshot = _snapshot(
        "simplwin.catalog-module-snapshot/v1",
        {
            "projection": _PROJECTION_VERSION,
            "lock_file_sha256": lock_file_sha256,
            "descriptor": descriptor_document,
            "interface_sha256": interface.interface_sha256,
        },
    )
    return collections[section], summary, snapshot, name


def _program_snapshot(path: Path) -> tuple[Program, bytes, str]:
    try:
        raw = read_bounded(path, maximum=MAX_SOURCE_BYTES)
        document = RawDocument.parse_bytes(raw, label="<authorized-program>")
        program = Program.from_raw(document, path="")
    except (OSError, UnicodeError, ValueError) as exc:
        raise DiscoveryError("program cannot be read safely") from exc
    digest = sha256(raw).hexdigest()
    snapshot = _snapshot(
        "simplwin.program-inspection-snapshot/v1",
        {"projection": _PROJECTION_VERSION, "source_sha256": digest},
    )
    return program, raw, snapshot


def _module_stem(value: str) -> str | None:
    try:
        key = module_lookup_key(value)
    except ModuleIdentityError:
        return None
    return key.stem if key.source_format in {"", "umc"} else None


def _binding_core(program: Program, symbol: Any) -> dict[str, Any]:
    return {
        "schema_version": "simplwin.module-upgrade-binding/v1",
        "handle": symbol.handle,
        "parent_handle": symbol.parent,
        "inputs": [
            {
                "pin": pin,
                "signal_handle": handle,
                "signal_type": program.signals[handle].sig_type,
            }
            for pin, handle in sorted(symbol.inputs.items())
            if handle in program.signals
        ],
        "outputs": [
            {
                "pin": pin,
                "signal_handle": handle,
                "signal_type": program.signals[handle].sig_type,
            }
            for pin, handle in sorted(symbol.outputs.items())
            if handle in program.signals
        ],
        "parameters": [
            {"index": index, "value": value}
            for index, value in sorted(symbol.params.items())
        ],
    }


def _affected_row(program: Program, symbol: Any, ir_symbol: Any) -> dict[str, Any]:
    core = _binding_core(program, symbol)
    return {
        "symbol_handle": symbol.handle,
        "parent_handle": symbol.parent,
        "module_identity_sha256": module_identity_digest(symbol.name),
        "input_count": len(ir_symbol.inputs),
        "output_count": len(ir_symbol.outputs),
        "parameter_count": len(ir_symbol.parameters),
        "binding_sha256": sha256(canonical_json(core)).hexdigest(),
    }


INSPECTION_SECTIONS = ("summary", "symbols", "module_instances", "inputs", "outputs", "parameters")
INSPECTION_SECTION_REFUSAL = "unknown program inspection section; use one of " + ", ".join(INSPECTION_SECTIONS)


def program_inspection(
    path: Path,
    section: str,
    module_filename: str | None,
    symbol_handle: int | None,
) -> tuple[list[dict[str, Any]], dict[str, Any], str, str]:
    if section not in INSPECTION_SECTIONS:
        raise DiscoveryError(INSPECTION_SECTION_REFUSAL)
    program, raw, snapshot = _program_snapshot(path)
    source_sha256 = sha256(raw).hexdigest()
    header_keys = ("PrNm", "SystemName", "Version", "DbVr", "DvcDbVr", "PrVer")
    header = {key: program.header[key] for key in header_keys if key in program.header}
    summary: dict[str, Any] = {
        "source_sha256": source_sha256,
        "header": header,
        "counts": {
            "signals": len(program.signals),
            "symbols": len(program.symbols),
            "devices": len(program.devices),
            "ced_controls": len(program.ced_controls),
            "raw_blocks": len(program.raw.blocks),
        },
    }
    rows: list[dict[str, Any]]
    binding_query = ""
    if section == "summary":
        rows = []
    elif section == "symbols":
        rows = [
            {
                "symbol_handle": symbol.handle,
                "parent_handle": symbol.parent,
                "input_count": len(symbol.inputs),
                "output_count": len(symbol.outputs),
                "parameter_count": len(symbol.params),
            }
            for symbol in sorted(program.symbols.values(), key=lambda item: item.handle)
        ]
    elif section == "module_instances":
        if module_filename is None:
            raise DiscoveryError("module_filename is required for module_instances")
        module_filename = bounded_text(module_filename, "module_filename")
        target = _module_stem(module_filename)
        if target is None:
            raise DiscoveryError("module_filename must name a UMC carrier")
        matches = [
            symbol
            for symbol in program.symbols.values()
            if symbol.smc == 155 and _module_stem(symbol.name) == target
        ]
        matches.sort(key=lambda item: item.handle)
        semantic = SemanticProgramIR.from_program(program)
        ir_symbols = {symbol.handle: symbol for symbol in semantic.symbols}
        rows = [
            _affected_row(program, symbol, ir_symbols[symbol.handle])
            for symbol in matches
        ]
        handles = [row["symbol_handle"] for row in rows]
        summary["module_instances"] = {
            "module_identity_sha256": module_identity_digest(module_filename),
            "affected_set_sha256": sha256(
                _AFFECTED_SET_DOMAIN
                + canonical_json({"source_sha256": source_sha256, "handles": handles})
            ).hexdigest(),
            "affected_handle_count": len(handles),
            "affected_handles_must_be_assembled_from_complete_collection": True,
        }
        binding_query = module_filename.casefold()
    else:
        if isinstance(symbol_handle, bool) or not isinstance(symbol_handle, int):
            raise DiscoveryError("symbol_handle is required for binding sections")
        symbol = program.symbols.get(symbol_handle)
        if symbol is None:
            raise DiscoveryError("unknown symbol_handle")
        core = _binding_core(program, symbol)
        rows = list(core[section])
        summary["selected_symbol"] = {
            "symbol_handle": symbol.handle,
            "parent_handle": symbol.parent,
            "module_identity_sha256": module_identity_digest(symbol.name),
            "binding_sha256": sha256(canonical_json(core)).hexdigest(),
        }
        binding_query = str(symbol_handle)
    return rows, summary, snapshot, binding_query


def row_order_key(section: str, row: Mapping[str, Any]) -> int | str:
    if section == "catalog_modules":
        asset = row["asset"]
        return sha256(
            b"simplwin.catalog-module-order/v1\x00"
            + canonical_json(
                {
                    "filename": row["filename"],
                    "version": asset["version"],
                    "asset_id": asset["asset_id"],
                    "role": row["role"],
                }
            )
        ).hexdigest()
    for field in ("symbol_handle", "pin", "index"):
        value = row.get(field)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    raise DiscoveryError("collection row has no stable ordering key")


def page_collection(
    *,
    schema_version: str,
    projection: str,
    section: str,
    query: str,
    snapshot_sha256: str,
    rows: Sequence[Mapping[str, Any]],
    limit: int | None,
    after: int | str | None,
    mint_cursor: Callable[[int | str], str],
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    effective_limit = validate_limit(limit)
    keyed = [(row_order_key(projection, row), dict(row)) for row in rows]
    start = 0
    if after is not None:
        positions = [index for index, (key, _row) in enumerate(keyed) if key == after]
        if len(positions) != 1:
            raise DiscoveryError("cursor ordering key is absent from this snapshot")
        start = positions[0] + 1
    selected: list[dict[str, Any]] = []

    def envelope(next_cursor: str | None, complete: bool) -> dict[str, Any]:
        return {
            "schema_version": schema_version,
            "projection": projection,
            "section": section,
            "query": query,
            "snapshot_sha256": snapshot_sha256,
            "items": selected,
            "returned": len(selected),
            "total_matching": len(keyed),
            "collection_complete": complete,
            "next_cursor": next_cursor,
            **(dict(extra) if extra else {}),
        }

    while start + len(selected) < len(keyed) and len(selected) < effective_limit:
        key, row = keyed[start + len(selected)]
        selected.append(row)
        has_more = start + len(selected) < len(keyed)
        cursor = mint_cursor(key) if has_more else None
        candidate = envelope(cursor, not has_more)
        if canonical_size(candidate) + _PAGE_HEADROOM_BYTES > MAX_CANONICAL_PAGE_BYTES:
            selected.pop()
            if not selected:
                identity = row.get(
                    "symbol_handle", row.get("pin", row.get("index", key))
                )
                raise DiscoveryItemTooLarge(
                    f"item-too-large: section={section} index={identity}"
                )
            break

    has_more = start + len(selected) < len(keyed)
    next_cursor = mint_cursor(keyed[start + len(selected) - 1][0]) if has_more else None
    result = envelope(next_cursor, not has_more)
    if canonical_size(result) > MAX_CANONICAL_PAGE_BYTES:
        raise DiscoveryItemTooLarge(f"item-too-large: section={section} index=envelope")
    if has_more and not selected:
        raise DiscoveryError("bounded page cannot advance")
    return result


def module_upgrade_schema() -> dict[str, Any]:
    resource = importlib.resources.files("simplwin_authoring").joinpath(
        "schemas/module-upgrade-request-v1.schema.json"
    )
    raw = resource.read_bytes()
    schema = json.loads(raw, object_pairs_hook=_unique_object)
    return {
        "schema_version": "simplwin.module-upgrade-request-schema/v1",
        "request_schema_sha256": sha256(raw).hexdigest(),
        "request_schema": schema,
        "semantic_constraints": [
            "expected_affected_handles must be the complete unique ascending handle set from a complete module_instances walk",
            "source, lock, asset, comparison, and classification identities are immutable agreement checks at execution time",
            "schema publication performs no classification, build, upgrade, or eligibility decision",
            "the runtime request parser requires positive handles but the published schema additionally caps each handle at 2147483647",
        ],
        "field_provenance": {
            "project_id": "supplied project context",
            "entrypoint": "supplied project context",
            "expected_source_sha256": "program_inspection_page summary",
            "before_lock_sha256": "supplied immutable before-project context",
            "after_lock_sha256": "supplied immutable after-project context",
            "before_module": "catalog_module_page resolved asset",
            "after_module": "catalog_module_page resolved asset",
            "expected_comparison_sha256": "classify_module_change observation",
            "expected_classification": "classify_module_change observation",
            "expected_affected_handles": "complete program_inspection_page module_instances collection",
        },
    }
