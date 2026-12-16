from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Mapping

from smw_parser.bounded_io import BoundedReadError, MAX_SOURCE_BYTES, read_verified

from .errors import AdapterDependencyError, AdapterInputError


@dataclass(frozen=True)
class AdapterResult:
    success: bool
    result_kind: str
    data: Mapping[str, Any]
    reason: str = ""
    source_freshness: Mapping[str, Any] | None = None


PortableAdapter = Callable[[Mapping[str, Any]], AdapterResult]

_MAX_INSPECTION_BYTES = MAX_SOURCE_BYTES


def _required_path(payload: Mapping[str, Any], key: str) -> Path:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise AdapterInputError(f"{key} must be a non-empty path")
    return Path(value).expanduser().absolute()


def _bounded_number(
    payload: Mapping[str, Any], key: str, default: float, *, maximum: float
) -> float:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AdapterInputError(f"{key} must be a number")
    value = float(value)
    if not 0 < value <= maximum:
        raise AdapterInputError(
            f"{key} must be greater than zero and at most {maximum:g}"
        )
    return value


def _bounded_integer(
    payload: Mapping[str, Any],
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = payload.get(key, default)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise AdapterInputError(f"{key} must be an integer from {minimum} to {maximum}")
    return value


def _inspection_path(
    payload: Mapping[str, Any],
    *,
    suffixes: set[str],
    key: str = "path",
) -> Path:
    path = _required_path(payload, key)
    if path.is_symlink() or not path.is_file():
        raise AdapterInputError(f"{key} must be a regular non-symlink file")
    if path.suffix.casefold() not in suffixes:
        expected = ", ".join(sorted(suffixes))
        raise AdapterInputError(f"{key} must end in one of: {expected}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise AdapterInputError(f"cannot stat {key}") from exc
    if size > _MAX_INSPECTION_BYTES:
        raise AdapterInputError(f"{key} exceeds the 64 MiB inspection limit")
    return path.resolve()


def _bounded_text(
    payload: Mapping[str, Any],
    key: str,
    *,
    maximum: int,
    allow_empty: bool = False,
) -> str:
    value = payload.get(key)
    if (
        not isinstance(value, str)
        or (not allow_empty and not value)
        or len(value) > maximum
        or any(character in value for character in "\x00\r\n")
    ):
        raise AdapterInputError(f"{key} must be a bounded single-line string")
    return value


def _load_program(path: Path):
    try:
        from smw_parser.parse_smw import Program

        return Program.load(path)
    except ImportError as exc:
        raise AdapterDependencyError("smw_parser is unavailable") from exc
    except (OSError, UnicodeError, ValueError) as exc:
        raise AdapterInputError(f"cannot parse {path.name}: {str(exc)[:300]}") from exc


def parse_program(payload: Mapping[str, Any]) -> AdapterResult:
    if payload.get("action") == "resume-context":
        from .resume import ResumeContextError, resume_context

        try:
            value = resume_context(payload.get("path"), payload.get("receipt"))
        except ResumeContextError as exc:
            raise AdapterInputError(str(exc)) from None
        return AdapterResult(True, "success", value)

    path = _inspection_path(payload, suffixes={".smw", ".umc"})
    action = payload.get("action", "summary")
    if action not in {
        "summary",
        "find-modules",
        "module-surface",
        "semantic-ir",
        "semantic-identities",
        "inspection-collection",
    }:
        raise AdapterInputError(
            "program.parse action must be summary, find-modules, module-surface, "
            "semantic-ir, semantic-identities, inspection-collection, or resume-context"
        )

    if action == "inspection-collection":
        try:
            from .discovery import program_inspection

            rows, summary, snapshot, query_binding = program_inspection(
                path,
                payload.get("section", "summary"),
                payload.get("module_filename"),
                payload.get("symbol_handle"),
            )
        except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
            raise AdapterInputError(str(exc)) from exc
        return AdapterResult(
            True,
            "success",
            {
                "schema_version": "simplwin.program-inspection-collection/v1",
                "rows": rows,
                "summary": summary,
                "snapshot_sha256": snapshot,
                "query_binding": query_binding,
            },
        )

    program = _load_program(path)

    if action in {"semantic-ir", "semantic-identities"}:
        detail = payload.get("detail", "summary")
        if detail not in {"summary", "full"}:
            raise AdapterInputError("semantic IR detail must be summary or full")
        try:
            from smw_parser.semantic_ir import SemanticIRError, SemanticProgramIR

            semantic = SemanticProgramIR.from_program(program)
        except ImportError as exc:
            raise AdapterDependencyError("semantic program IR is unavailable") from exc
        except SemanticIRError as exc:
            raise AdapterInputError(str(exc)) from exc

        if action == "semantic-identities":
            try:
                from simplwin_authoring.semantic import semantic_entity_sha256
            except ImportError as exc:
                raise AdapterDependencyError(
                    "semantic entity identity is unavailable"
                ) from exc
            identities = {
                "schema_version": "simplwin.semantic-entity-identities/v1",
                "path": str(path),
                "semantic_program": {
                    "schema_version": "simplwin.semantic-program/v1",
                    "source_sha256": semantic.source_sha256,
                    "model_sha256": semantic.model_sha256,
                },
                "digest_domain": "simplwin.semantic-entity/v1",
                "digest_algorithm": "sha256",
                "symbol_count": len(semantic.symbols),
                "symbols": [
                    {
                        "handle": symbol.handle,
                        "name": symbol.name,
                        "symbol_class": symbol.symbol_class,
                        "parent_handle": symbol.parent_handle,
                        "carriage": symbol.carriage,
                        "expected_symbol_semantic_sha256": semantic_entity_sha256(
                            "symbol", symbol.to_dict()
                        ),
                    }
                    for symbol in semantic.symbols
                ],
            }
            if len(json.dumps(identities, ensure_ascii=False)) > 32 * 1024 * 1024:
                raise AdapterInputError("semantic entity identities exceed 32 MiB")
            return AdapterResult(True, "success", identities)

        model = semantic.to_dict() if detail == "full" else semantic.summary()
        if len(json.dumps(model, ensure_ascii=False)) > 32 * 1024 * 1024:
            raise AdapterInputError(
                "full semantic IR exceeds 32 MiB; request summary detail"
            )
        return AdapterResult(
            True,
            "success",
            {
                "schema_version": "simplwin.semantic-program-result/v1",
                "path": str(path),
                "detail": detail,
                "model": model,
            },
        )

    if action == "find-modules":
        pattern = _bounded_text(payload, "pattern", maximum=256)
        try:
            matcher = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise AdapterInputError(f"module pattern is invalid: {exc}") from exc
        limit = _bounded_integer(payload, "limit", 4096, minimum=1, maximum=4096)
        matches = [
            program.symbol_summary(symbol.handle)
            for symbol in sorted(program.symbols.values(), key=lambda item: item.handle)
            if matcher.search(symbol.name) or matcher.search(symbol.comment)
        ]
        return AdapterResult(
            True,
            "success",
            {
                "schema_version": "simplwin.program-module-search/v1",
                "path": str(path),
                "pattern": pattern,
                "total": len(matches),
                "truncated": len(matches) > limit,
                "modules": matches[:limit],
            },
        )

    if action == "module-surface":
        limit = _bounded_integer(payload, "limit", 4096, minimum=1, maximum=4096)
        handles = sorted(program.symbols)
        return AdapterResult(
            True,
            "success",
            {
                "schema_version": "simplwin.program-module-surface/v1",
                "path": str(path),
                "total": len(handles),
                "truncated": len(handles) > limit,
                "modules": [
                    program.symbol_summary(handle) for handle in handles[:limit]
                ],
            },
        )

    include_modules = payload.get("include_modules", True) is not False
    include_devices = payload.get("include_devices", True) is not False
    result_limit = _bounded_integer(payload, "limit", 4096, minimum=1, maximum=16384)
    data: dict[str, Any] = {
        "schema_version": "simplwin.program-parse/v1",
        "path": str(path),
        "header": program.header,
        "counts": {
            "signals": len(program.signals),
            "symbols": len(program.symbols),
            "devices": len(program.devices),
            "ced_controls": len(program.ced_controls),
            "raw_blocks": len(program.raw.blocks),
        },
    }
    if include_devices:
        devices = [
            {
                "handle": device.handle,
                "name": device.name,
                "dvc": device.dvc,
                "address": device.address,
            }
            for device in sorted(
                program.devices.values(), key=lambda value: value.handle
            )
        ]
        data["devices"] = devices[:result_limit]
    if include_modules:
        modules = [
            {
                "handle": symbol.handle,
                "name": symbol.name,
                "smc": symbol.smc,
                "comment": symbol.comment,
                "pins_in": len(symbol.inputs),
                "pins_out": len(symbol.outputs),
                "params": len(symbol.params),
            }
            for symbol in sorted(
                program.symbols.values(), key=lambda value: value.handle
            )
        ]
        data["modules"] = modules[:result_limit]
    data["result_limit"] = result_limit
    data["truncated"] = {
        "devices": include_devices and len(program.devices) > result_limit,
        "modules": include_modules and len(program.symbols) > result_limit,
    }
    from simplwin_config.cci import CciConfigError, cci_source_summary

    try:
        data["cci_configuration"] = cci_source_summary(program, path.parent)
    except CciConfigError as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def validate_program_corpus_adapter(payload: Mapping[str, Any]) -> AdapterResult:
    manifest = _inspection_path(payload, suffixes={".json"}, key="manifest")
    source_root = _required_path(payload, "source_root")
    if source_root.is_symlink() or not source_root.is_dir():
        raise AdapterInputError("source_root must be a regular non-symlink directory")
    try:
        from .corpus import (
            ProgramCorpusContract,
            ProgramCorpusError,
            validate_program_corpus,
        )

        report = validate_program_corpus(
            ProgramCorpusContract.load(manifest), source_root
        )
    except ImportError as exc:
        raise AdapterDependencyError("program corpus validator is unavailable") from exc
    except ProgramCorpusError as exc:
        raise AdapterInputError(str(exc)) from exc
    data = report.to_dict()
    return AdapterResult(
        report.success,
        "success" if report.success else "corpus_validation_failed",
        data,
        "" if report.success else "one or more digest-addressed corpus gates failed",
    )


_CORPUS_QUERY_ACTIONS = frozenset(
    {"index", "occurrence", "compare-parameters", "compare-wiring", "cues", "report"}
)


def _bounded_string_list(
    payload: Mapping[str, Any], key: str, *, maximum_items: int, maximum_length: int
) -> list[str]:
    value = payload.get(key)
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or isinstance(value, (str, bytes)):
        raise AdapterInputError(f"{key} must be an array of strings")
    if len(value) > maximum_items:
        raise AdapterInputError(f"{key} must contain at most {maximum_items} items")
    items: list[str] = []
    for item in value:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > maximum_length
            or any(character in item for character in "\x00\r\n")
        ):
            raise AdapterInputError(f"{key} entries must be bounded non-empty strings")
        items.append(item)
    return items


def run_program_corpus_query(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action")
    if action not in _CORPUS_QUERY_ACTIONS:
        raise AdapterInputError(
            "action must be one of: " + ", ".join(sorted(_CORPUS_QUERY_ACTIONS))
        )

    try:
        from simplwin_corpus.index import CorpusIndexError
        from simplwin_corpus.query import CorpusQueryError
        from simplwin_corpus import service as corpus_service
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_corpus is unavailable") from exc

    try:
        if action == "index":
            roots = _bounded_string_list(
                payload, "roots", maximum_items=64, maximum_length=4096
            )
            if not roots:
                raise AdapterInputError("roots must be a non-empty array")
            index_id = _bounded_text(payload, "index_id", maximum=128)
            output = str(_required_path(payload, "output"))
            merge_index = (
                str(_required_path(payload, "merge_index"))
                if payload.get("merge_index") is not None
                else None
            )
            data = corpus_service.build_corpus_index(
                roots, index_id=index_id, merge_index=merge_index, output=output
            )
            return AdapterResult(True, "success", data)

        index_path = str(_required_path(payload, "index"))
        # Pass reveal_paths through for validation. Coercing the string "false" would disclose paths.
        reveal_paths = payload.get("reveal_paths", False)

        if action == "occurrence":
            kind = payload.get("kind")
            if kind not in {"smc", "module", "device"}:
                raise AdapterInputError("kind must be smc, module, or device")
            identifier = payload.get("identifier")
            if identifier is not None:
                identifier = _bounded_text(payload, "identifier", maximum=512)
            data = corpus_service.query_corpus(
                index_path,
                "occurrence",
                kind=kind,
                identifier=identifier,
                reveal_paths=reveal_paths,
            )
            return AdapterResult(True, "success", data)

        if action == "report":
            smc = payload.get("smc")
            if isinstance(smc, bool) or not isinstance(smc, int):
                raise AdapterInputError("smc must be an integer")
            pin = payload.get("pin")
            if pin is not None:
                pin = _bounded_text(payload, "pin", maximum=16)
            report_source_roots = (
                _bounded_string_list(
                    payload, "source_roots", maximum_items=64, maximum_length=4096
                )
                or None
            )
            report_digests = (
                _bounded_string_list(
                    payload, "digests", maximum_items=50, maximum_length=64
                )
                or None
            )
            data = corpus_service.report_corpus(
                index_path,
                smc=smc,
                pin=pin,
                source_roots=report_source_roots,
                digests=report_digests,
                reveal_paths=reveal_paths,
            )
            return AdapterResult(True, "success", data)

        source_roots = _bounded_string_list(
            payload, "source_roots", maximum_items=64, maximum_length=4096
        )
        if not source_roots:
            raise AdapterInputError(f"{action} requires a non-empty source_roots array")
        smc = payload.get("smc")
        if isinstance(smc, bool) or not isinstance(smc, int):
            raise AdapterInputError("smc must be an integer")
        digests = (
            _bounded_string_list(
                payload, "digests", maximum_items=50, maximum_length=64
            )
            or None
        )

        if action == "compare-parameters":
            data = corpus_service.query_corpus(
                index_path,
                "compare-parameters",
                source_roots=source_roots,
                smc=smc,
                digests=digests,
                reveal_paths=reveal_paths,
            )
        elif action == "compare-wiring":
            data = corpus_service.query_corpus(
                index_path,
                "compare-wiring",
                source_roots=source_roots,
                smc=smc,
                digests=digests,
                reveal_paths=reveal_paths,
            )
        else:
            pin = _bounded_text(payload, "pin", maximum=16)
            data = corpus_service.query_corpus(
                index_path,
                "cues",
                source_roots=source_roots,
                smc=smc,
                pin=pin,
                digests=digests,
                reveal_paths=reveal_paths,
            )
        return AdapterResult(True, "success", data)
    except (CorpusIndexError, CorpusQueryError) as exc:
        raise AdapterInputError(str(exc)) from exc


def render_program(payload: Mapping[str, Any]) -> AdapterResult:
    path = _inspection_path(payload, suffixes={".smw", ".umc"})
    program = _load_program(path)
    serialized_source = program.raw.to_bytes()
    try:
        source = read_verified(
            path,
            expected_bytes=len(serialized_source),
            expected_sha256=sha256(serialized_source).hexdigest(),
        )
    except (OSError, BoundedReadError) as exc:
        raise AdapterInputError("source changed during bounded inspection") from exc
    if source != serialized_source:
        raise AdapterInputError("source does not pass byte-faithful round trip")
    source_digest = sha256(source).hexdigest()
    try:
        from smw_parser.pin_names import PinNameResolver
        from smw_parser.render_smw import Renderer
    except ImportError as exc:
        raise AdapterDependencyError("SMW renderer is unavailable") from exc

    max_pins = _bounded_integer(payload, "max_pins", 24, minimum=1, maximum=256)
    expand = _bounded_integer(payload, "expand", 0, minimum=0, maximum=4)
    max_output_chars = _bounded_integer(
        payload,
        "max_output_chars",
        8 * 1024 * 1024,
        minimum=1024,
        maximum=64 * 1024 * 1024,
    )
    renderer = Renderer(
        program,
        ascii=payload.get("ascii", False) is True,
        pin_resolver=PinNameResolver(path.parent),
        max_pins=max_pins,
        expand=expand,
    )
    raw_handle = payload.get("symbol_handle")
    if raw_handle is not None:
        if isinstance(raw_handle, bool) or not isinstance(raw_handle, int):
            raise AdapterInputError("symbol_handle must be an integer")
        if raw_handle not in program.symbols:
            raise AdapterInputError(f"no symbol with handle {raw_handle}")
        text = "\n".join(renderer.block_detail(raw_handle))
        mode = "symbol"
        subtree = None
    else:
        mode = payload.get("mode", "outline")
        if mode not in {"outline", "full", "logic", "source"}:
            raise AdapterInputError(
                "render mode must be outline, full, logic, or source"
            )
        raw_subtree = payload.get("subtree")
        if raw_subtree is not None:
            if not isinstance(raw_subtree, str):
                raise AdapterInputError("subtree must be a string when supplied")
            subtree = _bounded_text(payload, "subtree", maximum=512)
        else:
            subtree = None
        if mode == "source":
            if subtree is not None:
                raise AdapterInputError("source mode does not accept subtree")
            text = source.decode("latin-1")
        else:
            root = renderer.find_subtree(subtree) if subtree else None
            if subtree and root is None:
                raise AdapterInputError(f"no subsystem matching {subtree!r}")
            body = (
                renderer.outline(root)
                if mode == "outline"
                else renderer.logic(root)
                if mode == "logic"
                else renderer.full(root)
            )
            head = renderer.header() + ([""] if mode in {"outline", "logic"} else [])
            text = "\n".join(head + body)
    if len(text) > max_output_chars:
        raise AdapterInputError(
            "rendered text exceeds max_output_chars; select a subtree or symbol"
        )
    return AdapterResult(
        True,
        "success",
        {
            "schema_version": "simplwin.program-render/v1",
            "path": str(path),
            "mode": mode,
            "subtree": subtree,
            "symbol_handle": raw_handle,
            "max_output_chars": max_output_chars,
            "source_sha256": source_digest,
            "text": text,
        },
    )


def build_program_config_report(payload: Mapping[str, Any]) -> AdapterResult:
    path = _inspection_path(payload, suffixes={".smw"})
    program = _load_program(path)
    try:
        from simplwin_config.report import ConfigReportError, build_config_report
        from simplwin_config.schema import RelationshipSchema, RelationshipSchemaError
        from simplwin_config.cci import CciConfigError, load_snapshot
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_config is unavailable") from exc

    schema_value = payload.get("schema")
    example_schema = payload.get("example_schema", False)
    if not isinstance(example_schema, bool):
        raise AdapterInputError("example_schema must be a boolean")
    if schema_value is not None and example_schema:
        raise AdapterInputError("schema and example_schema are mutually exclusive")
    if schema_value is not None:
        if not isinstance(schema_value, str) or not schema_value.strip():
            raise AdapterInputError("schema must be a non-empty path when supplied")
        schema_path = Path(schema_value).expanduser().absolute()
        if schema_path.is_symlink() or not schema_path.is_file():
            raise AdapterInputError("schema must be a regular non-symlink file")
        try:
            schema = RelationshipSchema.load(schema_path)
        except RelationshipSchemaError as exc:
            raise AdapterInputError(f"invalid relationship schema: {exc}") from exc
    elif example_schema:
        schema = RelationshipSchema.default()
    else:
        schema = RelationshipSchema.empty()

    limit = _bounded_integer(payload, "limit", 20_000, minimum=1, maximum=20_000)
    try:
        snapshot_path = payload.get("cci_config")
        if snapshot_path is not None and (not isinstance(snapshot_path, str) or not snapshot_path):
            raise CciConfigError("cci_config must be a non-empty path")
        report = build_config_report(
            program, path.parent, schema=schema, max_instances=limit,
            cci_snapshot=load_snapshot(snapshot_path) if snapshot_path is not None else None,
            cci_processor_handle=payload.get("cci_processor_handle"),
        )
    except (ConfigReportError, CciConfigError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", report)


# Mirror smw_parser.splus_interface_lint.INTERFACE_AUTHORITY_VALUES without importing the parser.
_SPLUS_INTERFACE_AUTHORITY_VALUES = frozenset(
    {"pairing-only", "operator-attested-authored"}
)


def lint_program(payload: Mapping[str, Any]) -> AdapterResult:
    path = _inspection_path(payload, suffixes={".smw", ".umc"})
    rule_set = payload.get("rule_set", "structural")
    if rule_set not in ("structural", "integrity", "organization"):
        raise AdapterInputError("rule_set must be structural, integrity or organization")
    module_fields = ("module_manifest", "module_lock", "module_store")
    if any(payload.get(key) is not None for key in module_fields) and not all(
        payload.get(key) is not None for key in module_fields
    ):
        raise AdapterInputError("module_manifest, module_lock and module_store must be supplied together")
    symbol_library = payload.get("symbol_library")
    symbol_library_search_roots = _bounded_string_list(
        payload, "symbol_library_search_roots", maximum_items=16, maximum_length=4096
    )
    if (symbol_library is not None) != bool(symbol_library_search_roots):
        raise AdapterInputError(
            "symbol_library and symbol_library_search_roots must be supplied together"
        )
    splus_managed_lock = payload.get("splus_managed_lock")
    if splus_managed_lock is not None:
        splus_managed_lock = _bounded_text(payload, "splus_managed_lock", maximum=4096)
    splus_interface_search_roots = _bounded_string_list(
        payload,
        "splus_interface_search_roots",
        maximum_items=16,
        maximum_length=4096,
    )
    if bool(splus_managed_lock) != bool(splus_interface_search_roots):
        raise AdapterInputError(
            "splus_managed_lock and splus_interface_search_roots must be "
            "supplied together"
        )
    splus_interface_authority = payload.get("splus_interface_authority")
    if splus_interface_authority is not None:
        splus_interface_authority = _bounded_text(
            payload, "splus_interface_authority", maximum=64
        )
        if splus_interface_authority not in _SPLUS_INTERFACE_AUTHORITY_VALUES:
            raise AdapterInputError(
                "splus_interface_authority must be 'pairing-only' or "
                "'operator-attested-authored'"
            )
        if splus_managed_lock is None:
            raise AdapterInputError(
                "splus_interface_authority requires splus_managed_lock and "
                "splus_interface_search_roots"
            )
    try:
        from smw_parser.dead_logic_lint import (
            DEAD_LOGIC_SCHEMA,
            PIN_READ_NEVER_WRITTEN_RULE,
            PIN_WRITTEN_NEVER_READ_RULE,
            dead_logic_findings,
        )
        from smw_parser.lint_smw import (
            LOSSLESS_FIDELITY_FALLBACK_RULES,
            LOSSLESS_FIDELITY_FALLBACK_SCHEMA,
            RAW_FORMAT_RULES,
            RAW_FORMAT_SUPPLEMENT_SCHEMA,
            lint,
        )
        from smw_parser.parse_smw import Program, RawDocument
        from smw_parser.semantic_ir import SEMANTIC_IR_SCHEMA, SemanticProgramIR
        from smw_parser.splus_interface_lint import (
            INTERFACE_AUTHORITY_PAIRING_ONLY,
            SPLUS_EXTENT_FIELD_MALFORMED_RULE,
            SPLUS_EXTENT_FIELD_UNMODELED_RULE,
            SPLUS_EXTENT_NOT_CLOSED_RULE,
            SPLUS_INTERFACE_LINT_SCHEMA,
            SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE,
            SPLUS_PIN_TYPE_MISMATCH_RULE,
            splus_extent_findings,
            splus_interface_findings,
        )

        raw = RawDocument.parse(path)
        if rule_set in ("integrity", "organization"):
            if rule_set == "organization" and (symbol_library is not None or splus_managed_lock is not None):
                raise AdapterInputError("organization lint does not use library or interface inputs")
            from smw_parser.integrity import lint_integrity

            library = None
            if payload.get("module_manifest") is not None:
                from simpl_compiler.project_build import _locked_context, locked_integrity_library
                from simplwin_assets import AssetStore

                manifest = _required_path(payload, "module_manifest").absolute()
                store = AssetStore(_required_path(payload, "module_store"), read_only=True)
                context = _locked_context(manifest, _required_path(payload, "module_lock"), store, manifest.parent, offline=False)
                if path.resolve() != context.source.resolve() or sha256(raw.to_bytes()).hexdigest() != context.lock.source_digests[context.entrypoint]:
                    raise AdapterInputError(f"{rule_set} lint source must match the locked entrypoint")
                if rule_set == "integrity":
                    library = locked_integrity_library(context, store)
            if rule_set == "organization":
                return _lint_result(path, payload, lint(raw, rule_set=rule_set), {"organization": {"advisory": True}})
            findings = lint_integrity(raw, library)
            return _lint_result(path, payload, findings, {"integrity": {"library_codes_checked": library is not None}})
        program = Program.from_raw(raw, str(path))
        semantic = SemanticProgramIR.from_program(program)
        findings = lint(raw, ir=semantic, program=program) + dead_logic_findings(raw)

        module_provenance: dict[str, Any] | None = None
        if payload.get("module_manifest") is not None:
            from simplwin_project.module_preflight import module_binding_findings, preflight_project_modules

            manifest = _required_path(payload, "module_manifest").absolute()
            try:
                entrypoint = path.resolve().relative_to(manifest.parent.resolve()).as_posix()
            except ValueError as exc:
                raise AdapterInputError("lint source must be inside the selected module project") from exc
            module_report = preflight_project_modules(
                manifest, _required_path(payload, "module_lock"), _required_path(payload, "module_store"),
                entrypoint=entrypoint,
            )
            if sha256(raw.to_bytes()).hexdigest() != module_report["project"]["source_sha256"]:
                raise AdapterInputError("lint source changed during module inspection")
            findings += module_binding_findings(module_report)
            module_provenance = {
                key: module_report[key] for key in ("schema_version", "snapshot_sha256", "summary", "complete", "scope", "claims", "project")
            }
            module_provenance["rules"] = ["sm.module_binding_incompatible", "sm.module_binding_unresolved"]

        symbol_pin_wiring_provenance: dict[str, Any] | None = None
        if symbol_library is not None:
            from simpl_compiler.device_symbol_lock import (
                DeviceSymbolLibraryError,
                DeviceSymbolLibrarySelector,
                resolve_device_symbol_library,
            )
            from smw_parser.pin_wiring_lint import (
                PIN_DECLARED_UNWIRED_RULE,
                SYMBOL_PIN_WIRING_SCHEMA,
                pin_declared_unwired_findings,
            )

            try:
                library = resolve_device_symbol_library(
                    DeviceSymbolLibrarySelector.from_dict(symbol_library),
                    search_roots=symbol_library_search_roots,
                )
            except DeviceSymbolLibraryError as exc:
                raise AdapterInputError(f"symbol_library: {exc}") from exc
            findings = findings + pin_declared_unwired_findings(raw, library)
            symbol_pin_wiring_provenance = {
                "schema_version": SYMBOL_PIN_WIRING_SCHEMA,
                "rules": [PIN_DECLARED_UNWIRED_RULE],
                "library_release": library.declared_release,
                "library": library.to_evidence(),
            }

        # Extent checks always run. Only the list-extent check needs a managed lock.
        entrypoint_sha256 = sha256(path.read_bytes()).hexdigest()
        resolved_authority = (
            splus_interface_authority or INTERFACE_AUTHORITY_PAIRING_ONLY
        )
        managed_lock_sha256: str | None = None
        if splus_managed_lock is not None:
            findings = findings + splus_interface_findings(
                raw,
                managed_lock_path=splus_managed_lock,
                interface_search_roots=splus_interface_search_roots,
                entrypoint_sha256=entrypoint_sha256,
                interface_authority=resolved_authority,
            )
            try:
                managed_lock_sha256 = sha256(
                    Path(splus_managed_lock).read_bytes()
                ).hexdigest()
            except OSError:
                managed_lock_sha256 = None
        else:
            findings = findings + splus_extent_findings(raw)
        findings = findings + _line_ending_findings(raw, path)

        splus_interface_provenance = {
            "schema_version": SPLUS_INTERFACE_LINT_SCHEMA,
            "rules": [
                SPLUS_EXTENT_FIELD_UNMODELED_RULE,
                SPLUS_EXTENT_NOT_CLOSED_RULE,
                SPLUS_EXTENT_FIELD_MALFORMED_RULE,
                SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE,
                SPLUS_PIN_TYPE_MISMATCH_RULE,
            ],
            "interface_authority": resolved_authority,
            "managed_lock": splus_managed_lock,
            "managed_lock_sha256": managed_lock_sha256,
            "entrypoint_sha256": entrypoint_sha256,
        }
    except ImportError as exc:
        raise AdapterDependencyError("SMW linter is unavailable") from exc
    except (OSError, UnicodeError, ValueError) as exc:
        raise AdapterInputError(f"cannot lint {path.name}: {str(exc)[:300]}") from exc
    provenance = {
        "semantic_ir": {
            "schema_version": SEMANTIC_IR_SCHEMA,
            "model_sha256": semantic.model_sha256,
        },
        "raw_format_supplement": {
            "schema_version": RAW_FORMAT_SUPPLEMENT_SCHEMA,
            "rules": sorted(RAW_FORMAT_RULES),
        },
        "lossless_fidelity_fallback": {
            "schema_version": LOSSLESS_FIDELITY_FALLBACK_SCHEMA,
            "rules": sorted(LOSSLESS_FIDELITY_FALLBACK_RULES),
        },
        "splus_interface": splus_interface_provenance,
        "dead_logic": {
            "schema_version": DEAD_LOGIC_SCHEMA,
            "rules": [PIN_READ_NEVER_WRITTEN_RULE, PIN_WRITTEN_NEVER_READ_RULE],
        },
    }
    if symbol_pin_wiring_provenance is not None:
        provenance["symbol_pin_wiring"] = symbol_pin_wiring_provenance
    if module_provenance is not None:
        provenance["module_bindings"] = module_provenance
    return _lint_result(path, payload, findings, provenance)


def _line_ending_findings(raw, path: Path) -> list:
    """Name the program's SIMPL+ sources, as adoption would select them beside it, whose line endings are not CRLF."""
    from simplwin_project.adopt import _module_files
    from simplwin_project.module_selection import select_modules
    from smw_parser.bounded_io import read_bounded
    from smw_parser.splus_line_endings import is_source_name, line_ending_findings

    try:
        modules, _ = select_modules(path, _module_files(path.parent))
        sources = [(module.name, read_bounded(module)) for module in modules if is_source_name(module.name)]
    except (OSError, ValueError):
        return []
    return line_ending_findings(raw, sources)


def _lint_result(path, payload, findings, provenance) -> AdapterResult:
    from collections import Counter
    from dataclasses import asdict

    counts = Counter(item.severity for item in findings)
    success = counts.get("ERROR", 0) == 0
    finding_limit = _bounded_integer(payload, "limit", 10000, minimum=1, maximum=10000)
    data = {
        "schema_version": "simplwin.program-lint/v1",
        "success": success,
        "path": str(path),
        "summary": {
            "errors": counts.get("ERROR", 0),
            "warnings": counts.get("WARN", 0),
            "info": counts.get("INFO", 0),
        },
        "findings_total": len(findings),
        "findings_truncated": len(findings) > finding_limit,
        "findings": [asdict(item) for item in findings[:finding_limit]],
        "provenance": provenance,
    }
    return AdapterResult(
        success,
        "success" if success else "structural_lint_failed",
        data,
        "" if success else "program contains structural lint errors",
    )


def trace_program(payload: Mapping[str, Any]) -> AdapterResult:
    path = _inspection_path(payload, suffixes={".smw"})
    signal_query = _bounded_text(payload, "signal", maximum=512)
    direction = payload.get("direction", "forward")
    if direction not in {"forward", "backward", "both"}:
        raise AdapterInputError("direction must be forward, backward, or both")
    depth = _bounded_integer(payload, "depth", 2, minimum=0, maximum=8)
    max_branch = _bounded_integer(payload, "max_branch", 12, minimum=1, maximum=64)
    program = _load_program(path)
    try:
        from smw_parser.pin_names import PinNameResolver
        from smw_parser.render_smw import Renderer
        from smw_parser.semantic_ir import SemanticIRError, SemanticProgramIR
        from smw_parser.trace_semantic import (
            TraceQueryError,
            select_seed,
            trace_semantic_program,
        )

        # Select the seed against the semantic IR so renderer heuristics cannot change the graph.
        ir = SemanticProgramIR.from_program(program)
        selection = select_seed(ir, signal_query)
        if selection is None:
            raise AdapterInputError(f"no signal matching {signal_query!r}")
        _match_kind, handles = selection
        seed = handles[0]
        graph = trace_semantic_program(
            ir,
            query=signal_query,
            direction=direction,
            depth=depth,
            max_branch=max_branch,
        )
        semantic_summary = ir.summary()

        renderer = Renderer(
            program,
            pin_resolver=PinNameResolver(path.parent),
            max_pins=24,
        )
        lines = renderer.trace(
            seed,
            direction=direction,
            depth=depth,
            max_branch=max_branch,
        )
    except AdapterInputError:
        raise
    except ImportError as exc:
        # An import failure can leave TraceQueryError unbound during exception matching.
        raise AdapterDependencyError("SMW tracer is unavailable") from exc
    except SemanticIRError as exc:
        raise AdapterInputError(str(exc)) from exc
    except TraceQueryError as exc:
        raise AdapterInputError(str(exc)) from exc
    selected = program.signals[seed]
    display_lines: list[str] = []
    if len(handles) > 1:
        display_lines.append(
            f"# {len(handles)} signals match {signal_query!r}; tracing the first. Others:"
        )
        display_lines.extend(
            f"#   {program.signals[handle].name}  (h{handle})"
            for handle in handles[1:11]
        )
        display_lines.append("")
    display_lines.extend(lines)
    trace_text = "\n".join(display_lines)
    graph_bytes = json.dumps(
        graph, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    text_bytes = trace_text.encode("utf-8")
    if len(graph_bytes) + len(text_bytes) > 2 * 1024 * 1024:
        raise AdapterInputError("trace output exceeds 2 MiB; lower depth or max_branch")
    return AdapterResult(
        True,
        "success",
        {
            "schema_version": "simplwin.program-trace/v1",
            "path": str(path),
            "query": signal_query,
            "direction": direction,
            "depth": depth,
            "max_branch": max_branch,
            "semantics": "may-affect-across-opaque-modules",
            "semantic_ir": {
                "schema_version": semantic_summary["schema_version"],
                "model_sha256": semantic_summary["model_sha256"],
                "boundary_policy": semantic_summary["boundary_policy"],
                "record_digest_algorithm": semantic_summary["record_digest_algorithm"],
                "boundary_counts": semantic_summary["boundary_counts"],
                "dangling_bindings": semantic_summary["dangling_bindings"],
            },
            "selected": {
                "handle": selected.handle,
                "name": selected.name,
                "signal_type": selected.sig_type,
            },
            "alternatives": [
                {
                    "handle": handle,
                    "name": program.signals[handle].name,
                    "signal_type": program.signals[handle].sig_type,
                }
                for handle in handles[1:11]
            ],
            "provenance": {
                "graph": (
                    "canonical simplwin.semantic-trace/v1 subgraph derived "
                    "purely from SemanticProgramIR"
                ),
                "text": (
                    "legacy presentation/compatibility view (render_smw) "
                    "including room/crosspoint heuristics; not part of the "
                    "canonical graph"
                ),
                "selection": (
                    "seed resolved against SemanticProgramIR "
                    "(exact > substring > handle)"
                ),
            },
            "graph": graph,
            "text": trace_text,
        },
    )


def inspect_device_endpoints(payload: Mapping[str, Any]) -> AdapterResult:
    path = _inspection_path(payload, suffixes={".smw"})
    program = _load_program(path)
    try:
        from collections import Counter

        from smw_parser.device_endpoints import audit_endpoints

        rows = audit_endpoints(program, path.parent)
    except ImportError as exc:
        raise AdapterDependencyError("device endpoint auditor is unavailable") from exc
    counts = Counter(row["status"] for row in rows)
    endpoint_limit = _bounded_integer(payload, "limit", 4096, minimum=1, maximum=4096)
    return AdapterResult(
        True,
        "success",
        {
            "schema_version": "simplwin.device-endpoint-audit/v1",
            "path": str(path),
            "summary": {
                "total": len(rows),
                "invalid": counts.get("invalid", 0),
                "hostname_fragility": counts.get("warn", 0),
                "unresolved": counts.get("unresolved", 0),
                "device_db_deferred": counts.get("db_backed", 0),
                "ok": counts.get("ok", 0),
                "deploy_blockers": counts.get("invalid", 0),
            },
            "truncated": len(rows) > endpoint_limit,
            "endpoints": rows[:endpoint_limit],
        },
    )


def resolve_runtime_signal(payload: Mapping[str, Any]) -> AdapterResult:
    path = _inspection_path(payload, suffixes={".sig"})
    action = payload.get("action", "resolve")
    if action not in {"resolve", "map", "search"}:
        raise AdapterInputError("signal.resolve action must be resolve, map, or search")
    try:
        from smw_parser.sig_parser import parse_sig, to_json_dict

        document = parse_sig(path)
    except ImportError as exc:
        raise AdapterDependencyError("SIG parser is unavailable") from exc
    except (OSError, UnicodeError, ValueError) as exc:
        raise AdapterInputError(f"cannot parse {path.name}: {str(exc)[:300]}") from exc
    if len(document.entries) > 250000:
        raise AdapterInputError("SIG contains more than 250000 bounded entries")

    if action == "map":
        map_limit = _bounded_integer(payload, "limit", 10000, minimum=1, maximum=250000)
        from smw_parser.sig_parser import SigDocument

        bounded = SigDocument(
            path=document.path,
            entries=document.entries[:map_limit],
        )
        return AdapterResult(
            True,
            "success",
            {
                "schema_version": "simplwin.signal-map/v1",
                "path": str(path),
                "count": len(document.entries),
                "shown": min(len(document.entries), map_limit),
                "truncated": len(document.entries) > map_limit,
                "signals": to_json_dict(bounded),
            },
        )

    query = _bounded_text(payload, "query", maximum=512)
    try:
        matcher = re.compile(query, re.IGNORECASE)
    except re.error:
        matcher = re.compile(re.escape(query), re.IGNORECASE)
    matches = [
        entry
        for entry in document.entries
        if matcher.search(entry.name)
        or (
            action == "resolve"
            and entry.inner_name
            and matcher.search(entry.inner_name)
        )
    ]
    if action == "search":
        matches.sort(key=lambda entry: (entry.name.casefold(), entry.signum))
    limit = _bounded_integer(payload, "limit", 50, minimum=1, maximum=4096)
    records = [
        {
            "name": entry.name,
            "signum": entry.signum,
            "signum_hex": entry.signum_hex,
            "type": entry.type,
            "source": entry.source,
            "stimable": entry.source == "top" and not entry.name.startswith("//"),
            "typepath": entry.typepath,
            "inner_name": entry.inner_name,
        }
        for entry in matches[:limit]
    ]
    return AdapterResult(
        True,
        "success",
        {
            "schema_version": "simplwin.signal-resolution/v1",
            "path": str(path),
            "action": action,
            "query": query,
            "total": len(matches),
            "shown": len(records),
            "truncated": len(matches) > len(records),
            "signals": records,
        },
    )


_DEPLOY_ACTIONS = (
    "run",
    "build-and-deploy",
    "restore-rollback",
)

# Accepting artifact paths on build-and-deploy would let a caller substitute an older build.
_CALLER_SUPPLIED_ARTIFACT_KEYS = (
    "attestation",
    "attestation_path",
    "build_result",
    "lpz_path",
    "package_path",
)

_FRESHNESS_ACKNOWLEDGEMENT_KEY = "acknowledge_source_freshness_unproven"


def deploy_program(payload: Mapping[str, Any]) -> AdapterResult:
    if "password" in payload:
        raise AdapterInputError(
            "plaintext password input is forbidden; use password_env"
        )
    if "action" not in payload:
        raise AdapterInputError(
            "program.deploy requires an explicit action -- run, "
            "build-and-deploy or restore-rollback -- there is no default; an "
            "agent that wants a fresh content-bound build should name "
            "build-and-deploy"
        )
    action = payload["action"]
    if action not in _DEPLOY_ACTIONS:
        raise AdapterInputError(
            "program.deploy action must be run, build-and-deploy or "
            "restore-rollback"
        )
    if action == "build-and-deploy":
        return _build_and_deploy_program(payload)
    if action == "restore-rollback":
        return _restore_rollback_program(payload)
    return _deploy_existing_artifact_program(payload)


def _restore_rollback_program(payload: Mapping[str, Any]) -> AdapterResult:
    supplied = [key for key in _CALLER_SUPPLIED_ARTIFACT_KEYS if key in payload]
    if supplied:
        raise AdapterInputError(
            "program.deploy restore-rollback writes only the lock-pinned "
            "rollback artifact and accepts no artifact input: " + ", ".join(supplied)
        )
    required = {
        "lock",
        "rollback_lpz_path",
        "target_policy",
        "actor_id",
        "host",
        "known_hosts",
    }
    allowed = required | {
        "action",
        "current_lpz_path",
        "user",
        "password_env",
        "slot",
        "verify",
        "connect_timeout_sec",
        "op_timeout_sec",
    }
    missing = sorted(
        key
        for key in required
        if not isinstance(payload.get(key), str) or not payload.get(key)
    )
    if missing:
        raise AdapterInputError(
            "program.deploy restore-rollback missing: " + ", ".join(missing)
        )
    unexpected = sorted(set(payload) - allowed)
    if unexpected:
        raise AdapterInputError(
            "program.deploy restore-rollback has unexpected fields: "
            + ", ".join(unexpected)
        )
    password = _deploy_password(payload)
    slot = _deploy_slot(payload)

    try:
        from simpl_uploader.transaction import restore_locked_rollback
    except ImportError as exc:
        raise AdapterDependencyError("simpl_uploader is unavailable") from exc

    _require_policy_host(payload)

    try:
        result = restore_locked_rollback(
            expected_host=payload["host"],
            current_lpz_path=payload.get("current_lpz_path"),
            lock_path=str(payload["lock"]),
            rollback_lpz_path=str(payload["rollback_lpz_path"]),
            target_policy_path=str(payload["target_policy"]),
            actor_id=str(payload["actor_id"]),
            user=str(payload.get("user", "admin")),
            password=password,
            known_hosts=str(payload["known_hosts"]),
            slot=slot,
            connect_timeout_sec=_bounded_number(
                payload, "connect_timeout_sec", 10.0, maximum=120.0
            ),
            op_timeout_sec=_bounded_number(
                payload, "op_timeout_sec", 120.0, maximum=900.0
            ),
        )
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    value = result.to_dict()
    return AdapterResult(
        bool(result.success),
        "success"
        if result.success
        else {"aborted": "restore_aborted", "restore_failed": "rollback_failed"}.get(
            result.state, str(value.get("fail_stage") or "operation_failure")
        ),
        value,
        "" if result.success else str(value.get("fail_reason") or "restore failed"),
    )


def _deploy_existing_artifact_program(payload: Mapping[str, Any]) -> AdapterResult:
    if payload.get(_FRESHNESS_ACKNOWLEDGEMENT_KEY) is not True:
        raise AdapterInputError(
            "program.deploy run deploys a pre-existing artifact that this "
            "invocation cannot prove reflects current source; set "
            f"{_FRESHNESS_ACKNOWLEDGEMENT_KEY} to true (exactly, not merely "
            "truthy) to proceed, or use build-and-deploy for a same-invocation "
            "build"
        )
    required = {
        "lpz_path",
        "build_result",
        "lock",
        "rollback_lpz_path",
        "target_policy",
        "actor_id",
        "host",
        "known_hosts",
    }
    missing = sorted(
        key
        for key in required
        if not isinstance(payload.get(key), str) or not payload.get(key)
    )
    if missing:
        raise AdapterInputError("program.deploy missing: " + ", ".join(missing))
    password = _deploy_password(payload)
    slot = _deploy_slot(payload)
    truth_table_path = _deploy_truth_table(payload)

    try:
        from simpl_uploader import deploy_transactional
    except ImportError as exc:
        raise AdapterDependencyError("simpl_uploader is unavailable") from exc

    _require_policy_host(payload)

    try:
        result = deploy_transactional(
            expected_host=payload["host"],
            lpz_path=str(payload["lpz_path"]),
            build_result_path=str(payload["build_result"]),
            lock_path=str(payload["lock"]),
            rollback_lpz_path=str(payload["rollback_lpz_path"]),
            target_policy_path=str(payload["target_policy"]),
            actor_id=str(payload["actor_id"]),
            user=str(payload.get("user", "admin")),
            password=password,
            known_hosts=str(payload["known_hosts"]),
            slot=slot,
            connect_timeout_sec=_bounded_number(
                payload, "connect_timeout_sec", 10.0, maximum=120.0
            ),
            op_timeout_sec=_bounded_number(
                payload, "op_timeout_sec", 120.0, maximum=900.0
            ),
            truth_table_path=truth_table_path,
        )
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return _deploy_adapter_result(
        result,
        source_freshness={
            "established": False,
            "basis": "caller_supplied_artifact",
            "note": (
                "this invocation deployed an artifact it did not build; "
                "same-invocation source freshness is not established. "
                "digest binding, lock membership, target identity, "
                "prestate verification, and rollback are unaffected."
            ),
        },
    )


def _build_and_deploy_program(payload: Mapping[str, Any]) -> AdapterResult:
    supplied = [key for key in _CALLER_SUPPLIED_ARTIFACT_KEYS if key in payload]
    if supplied:
        raise AdapterInputError(
            "program.deploy build-and-deploy deploys only the build it just "
            "produced and accepts no artifact input: " + ", ".join(supplied)
        )
    required = {
        "manifest",
        "lock",
        "store",
        "build_output",
        "rollback_lpz_path",
        "target_policy",
        "actor_id",
        "host",
        "known_hosts",
    }
    allowed = required | {
        "allow_integrity_errors",
        "action",
        "project_root",
        "work_root",
        "offline",
        "compiled_on",
        "event_sched_bit_mask",
        "truth_table_path",
        "user",
        "password_env",
        "slot",
        "verify",
        "connect_timeout_sec",
        "op_timeout_sec",
    }
    missing = sorted(
        key
        for key in required
        if not isinstance(payload.get(key), str) or not payload.get(key)
    )
    if missing:
        raise AdapterInputError(
            "program.deploy build-and-deploy missing: " + ", ".join(missing)
        )
    unexpected = sorted(set(payload) - allowed)
    if unexpected:
        raise AdapterInputError(
            "program.deploy build-and-deploy has unexpected fields: "
            + ", ".join(unexpected)
        )
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    raw_work_root = payload.get("work_root")
    if raw_work_root is not None and not isinstance(raw_work_root, str):
        raise AdapterInputError("work_root must be a path when supplied")
    event_mask = payload.get("event_sched_bit_mask")
    if event_mask is not None and (
        isinstance(event_mask, bool) or not isinstance(event_mask, int)
    ):
        raise AdapterInputError("event_sched_bit_mask must be an integer when supplied")
    password = _deploy_password(payload)
    slot = _deploy_slot(payload)
    truth_table_path = _deploy_truth_table(payload)

    try:
        from simpl_uploader import build_and_deploy_transactional
        from simpl_uploader.build_deploy import DEFAULT_COMPILED_ON
    except ImportError as exc:
        raise AdapterDependencyError("simpl_uploader is unavailable") from exc

    compiled_on = payload.get("compiled_on", DEFAULT_COMPILED_ON)
    if "compiled_on" in payload and (not isinstance(compiled_on, str) or not compiled_on or len(compiled_on) > 128):
        raise AdapterInputError("compiled_on must be a bounded string")

    _require_policy_host(payload)

    try:
        result = build_and_deploy_transactional(
            expected_host=payload["host"],
            manifest_path=str(payload["manifest"]),
            lock_path=str(payload["lock"]),
            store_path=str(payload["store"]),
            build_output_dir=str(payload["build_output"]),
            rollback_lpz_path=str(payload["rollback_lpz_path"]),
            target_policy_path=str(payload["target_policy"]),
            actor_id=str(payload["actor_id"]),
            user=str(payload.get("user", "admin")),
            password=password,
            known_hosts=str(payload["known_hosts"]),
            slot=slot,
            project_root=raw_project_root,
            work_root=raw_work_root,
            offline=payload.get("offline", False) is True,
            allow_integrity_errors=payload.get("allow_integrity_errors", False),
            compiled_on=compiled_on,
            event_sched_bit_mask=event_mask,
            truth_table_path=truth_table_path,
            connect_timeout_sec=_bounded_number(
                payload, "connect_timeout_sec", 10.0, maximum=120.0
            ),
            op_timeout_sec=_bounded_number(
                payload, "op_timeout_sec", 120.0, maximum=900.0
            ),
        )
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return _deploy_adapter_result(
        result,
        source_freshness=_fresh_build_source_freshness(
            basis="same_invocation_native_build",
            note=(
                "this invocation compiled the artifact from locked source "
                "in the same call; whether it was actually committed onto "
                "the target is reported separately by state/success."
            ),
        ),
    )


def _deploy_search_roots(payload: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = payload.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > 32:
        raise AdapterInputError(f"{key} must be a list of at most 32 paths")
    if any(not isinstance(item, str) or not item for item in value):
        raise AdapterInputError(f"{key} entries must be non-empty paths")
    return tuple(value)


_SourceFreshness = Mapping[str, Any] | Callable[[Mapping[str, Any]], Mapping[str, Any]]


def _fresh_build_source_freshness(
    *, basis: str, note: str
) -> Callable[[Mapping[str, Any]], Mapping[str, Any]]:
    def compute(value: Mapping[str, Any]) -> Mapping[str, Any]:
        build_section = value.get("build")
        produced = (
            isinstance(build_section, Mapping) and build_section.get("success") is True
        )
        if produced:
            return {"established": True, "basis": basis, "note": note}
        return {
            "established": False,
            "basis": "no_artifact_produced",
            "note": (
                "the build failed before producing any artifact; nothing "
                "was deployed and no freshness claim applies. This is a "
                "build failure, distinct from a deploy failure, which "
                "would still have produced and claimed a fresh artifact."
            ),
        }

    return compute


def _deploy_adapter_result(
    result: Any, *, source_freshness: _SourceFreshness
) -> AdapterResult:
    value = result.to_dict()
    freshness = (
        source_freshness(value) if callable(source_freshness) else source_freshness
    )
    return AdapterResult(
        bool(result.success),
        "success"
        if result.success
        else {
            "build_failed": "build_failed",
            "deploy_refused": "deploy_refused",
            "rolled_back": "deployment_failed_rolled_back",
            "rollback_failed": "rollback_failed",
        }.get(result.state, str(value.get("fail_stage") or "operation_failure")),
        value,
        "" if result.success else str(value.get("fail_reason") or "deployment failed"),
        freshness,
    )


def _deploy_password(payload: Mapping[str, Any]) -> str:
    password_env = payload.get("password_env", "CRESTRON_PASS")
    if not isinstance(password_env, str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*", password_env
    ):
        raise AdapterInputError(
            "password_env must be a non-empty environment variable name"
        )
    password = os.environ.get(password_env, "")
    if not password:
        raise AdapterDependencyError(
            f"credential environment variable is unset: {password_env}"
        )
    return password


def _deploy_slot(payload: Mapping[str, Any]) -> int:
    slot = payload.get("slot", 1)
    if isinstance(slot, bool) or not isinstance(slot, int):
        raise AdapterInputError("slot must be an integer")
    if payload.get("verify", True) is not True:
        raise AdapterInputError("program.deploy requires running-program verification")
    return slot


def _deploy_truth_table(payload: Mapping[str, Any]) -> str | None:
    truth_table_path = payload.get("truth_table_path")
    if truth_table_path is not None and (
        not isinstance(truth_table_path, str) or not truth_table_path
    ):
        raise AdapterInputError("truth_table_path must be a non-empty path string")
    return truth_table_path


def _require_policy_host(payload: Mapping[str, Any]) -> None:
    try:
        from simpl_uploader.transaction import TargetPolicy
    except ImportError as exc:
        raise AdapterDependencyError("simpl_uploader is unavailable") from exc
    try:
        policy = TargetPolicy.load(str(payload["target_policy"]))
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    if policy.host != payload["host"]:
        raise AdapterInputError("payload host and target policy host disagree")


_SCENARIO_ACTIONS = {
    "contract": False,
    "resolve": False,
    "validate": False,
    "replay": False,
    "rebind": False,
    "run": True,
    "probe": True,
    "watch": True,
    "watch-replay": False,
}

_MAX_RESOLVE_NAMES = 64

_SCENARIO_COMMON_KEYS = frozenset({"action", "host"})
_SCENARIO_ACTION_KEYS: dict[str, frozenset[str]] = {
    "contract": frozenset({"source", "vendor_sig"}),
    # Accept this key here so offline actions can give a specific credential refusal.
    "resolve": frozenset(
        {"source", "vendor_sig", "names", "for_stimulus", "credential_ref"}
    ),
    "validate": frozenset(
        {"source", "scenario", "vendor_sig", "project", "lock", "credential_ref"}
    ),
    "replay": frozenset({"result", "scenario", "source", "vendor_sig", "transcript"}),
    "rebind": frozenset(
        {
            "scenario",
            "source",
            "output",
            "from_source",
            "vendor_sig",
            "from_vendor_sig",
            "revision",
        }
    ),
    "run": frozenset(
        {
            "source",
            "scenario",
            "vendor_sig",
            "project",
            "lock",
            "port",
            "username",
            "credential_ref",
            "identity_file",
            "known_hosts",
            "lease_dir",
            "timeout",
            "result",
            "transcript",
        }
    ),
    "watch": frozenset(
        {
            "source",
            "vendor_sig",
            "target_policy",
            "deploy_record",
            "lock",
            "build_result",
            "unverified_slot",
            "slot",
            "names",
            "duration_s",
            "record",
            "transcript",
            "probe_interval",
            "recovery_window",
            "port",
            "username",
            "credential_ref",
            "identity_file",
            "known_hosts",
            "lease_dir",
            "timeout",
            "plan_only",
        }
    ),
    "watch-replay": frozenset({"record", "vendor_sig", "source"}),
    "probe": frozenset(
        {
            "source",
            "deploy_record",
            "lock",
            "target_policy",
            "build_result",
            "vendor_sig",
            "project",
            "read",
            "stimulus",
            "identity_fields",
            "identity_command",
            "slot",
            "settle_ms",
            "step_timeout_ms",
            "budget_ms",
            "max_observations",
            "port",
            "username",
            "credential_ref",
            "identity_file",
            "known_hosts",
            "lease_dir",
            "timeout",
            "result",
            "transcript",
            "plan_only",
        }
    ),
}


def _closed_scenario_payload(payload: Mapping[str, Any], action: str) -> None:
    allowed = _SCENARIO_COMMON_KEYS | _SCENARIO_ACTION_KEYS[action]
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise AdapterInputError(
            f"a {action!r} scenario payload may not carry {unknown}; every input "
            "this action honours is named in its own closed key set, so a key it "
            "would ignore is a refusal instead"
        )


def _signal_names(payload: Mapping[str, Any], key: str, *, maximum: int) -> list[str]:
    value = payload.get(key) or []
    if not isinstance(value, list) or len(value) > maximum:
        raise AdapterInputError(
            f"{key} must be a list of at most {maximum} signal names"
        )
    names: list[str] = []
    for item in value:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > 128
            or any(character in item for character in "\x00\r\n")
        ):
            raise AdapterInputError(f"{key} must contain bounded signal name strings")
        names.append(item)
    return names


def _probe_stimulus(
    payload: Mapping[str, Any], *, maximum: int
) -> list[dict[str, Any]]:
    """The adapter validates payload shape. The signal contract determines type and value semantics."""

    value = payload.get("stimulus") or []
    if not isinstance(value, list) or len(value) > maximum:
        raise AdapterInputError(
            f"stimulus must be a list of at most {maximum} typed writes"
        )
    steps: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, Mapping) or not {"name", "value"} <= set(item):
            raise AdapterInputError(
                "each stimulus must be an object with name and value, and may "
                "declare type"
            )
        unknown = set(item) - {"name", "value", "type"}
        if unknown:
            raise AdapterInputError(
                f"a stimulus may not carry {sorted(unknown)}; a probe drives a named "
                "typed signal and never a console command"
            )
        name = item["name"]
        if not isinstance(name, str) or not name or len(name) > 128:
            raise AdapterInputError("each stimulus name must be a bounded string")
        raw = item["value"]
        if isinstance(raw, bool):
            raw = int(raw)
        if not isinstance(raw, (int, str)) or (isinstance(raw, str) and len(raw) > 255):
            raise AdapterInputError(
                "each stimulus value must be an integer or a bounded string"
            )
        step: dict[str, Any] = {"name": name, "value": raw}
        declared = item.get("type")
        if declared is not None:
            if declared not in ("digital", "analog", "serial"):
                raise AdapterInputError(
                    "a declared stimulus type must be digital, analog or serial"
                )
            step["type"] = declared
        steps.append(step)
    return steps


def _identity_fields(payload: Mapping[str, Any]) -> list[dict[str, str]]:
    value = payload.get("identity_fields") or []
    if isinstance(value, Mapping):
        value = [{"field": key, "value": item} for key, item in value.items()]
    if not isinstance(value, list) or len(value) > 16:
        raise AdapterInputError(
            "identity_fields must be a mapping or a list of at most 16 field bindings"
        )
    fields: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, Mapping) or set(item) != {"field", "value"}:
            raise AdapterInputError(
                "each identity field must declare exactly field and value"
            )
        field_name, field_value = item["field"], item["value"]
        if not isinstance(field_name, str) or not isinstance(field_value, str):
            raise AdapterInputError("identity field names and values must be strings")
        fields.append({"field": field_name, "value": field_value})
    return fields


def _run_watch(
    payload: Mapping[str, Any],
    scenario_service: Any,
    source: str,
    host: str,
    vendor_sig_path: str | None,
    lock_path: str | None,
) -> AdapterResult:
    plan_only = bool(payload.get("plan_only", False))
    if vendor_sig_path is None:
        raise AdapterInputError("a watch resolves names from the vendor_sig it is given")
    credential_ref = payload.get("credential_ref")
    identity_file = payload.get("identity_file")
    if plan_only:
        if credential_ref is not None or identity_file is not None:
            raise AdapterInputError("plan_only contacts nothing and takes no credential")
    elif (credential_ref is None) == (identity_file is None):
        raise AdapterInputError("watch requires exactly one of credential_ref or identity_file")
    unverified = payload.get("unverified_slot") is not None
    if unverified and payload.get("deploy_record") is not None:
        raise AdapterInputError("a watch is bound by a deploy record or by unverified_slot, not both")

    def optional(key: str) -> str | None:
        return str(_required_path(payload, key)) if payload.get(key) is not None else None

    report = scenario_service.watch_signals(
        source,
        vendor_sig=vendor_sig_path,
        names=_signal_names(payload, "names", maximum=scenario_service.watch_module.MAX_WATCH_SIGNALS),
        duration_s=_bounded_number(
            payload, "duration_s", 60.0, maximum=scenario_service.watch_module.MAX_WATCH_SECONDS
        ),
        record=str(_required_path(payload, "record")) if not plan_only else "",
        target_policy=str(_required_path(payload, "target_policy")),
        deploy_record=optional("deploy_record"),
        lock=lock_path,
        build_result=optional("build_result"),
        unverified_host=host if unverified else None,
        unverified_slot=_bounded_integer(payload, "unverified_slot", 1, minimum=1, maximum=10)
        if unverified
        else None,
        host=host,
        slot=_bounded_integer(payload, "slot", 1, minimum=1, maximum=10)
        if payload.get("slot") is not None
        else None,
        port=_bounded_integer(payload, "port", 22, minimum=1, maximum=65535)
        if payload.get("port") is not None
        else None,
        username=_bounded_text(payload, "username", maximum=64)
        if payload.get("username") is not None
        else scenario_service.DEFAULT_USERNAME,
        credential_ref=_bounded_text(payload, "credential_ref", maximum=255)
        if credential_ref is not None
        else None,
        identity_file=optional("identity_file"),
        known_hosts=optional("known_hosts"),
        lease_dir=optional("lease_dir"),
        timeout=_bounded_number(payload, "timeout", scenario_service.DEFAULT_COMMAND_TIMEOUT, maximum=120.0),
        transcript_path=optional("transcript"),
        probe_interval=_bounded_number(payload, "probe_interval", 15.0, maximum=600.0),
        recovery_window=_bounded_number(payload, "recovery_window", 900.0, maximum=7200.0),
        plan_only=plan_only,
    )
    if report.get("opened") is False:
        return AdapterResult(True, "success", report)
    return AdapterResult(
        bool(report["passed"]),
        "success" if report["passed"] else f"watch_{report['status']}",
        report,
        "" if report["passed"] else str(report.get("reason") or report["status"]),
    )


def run_processor_scenario(payload: Mapping[str, Any]) -> AdapterResult:
    """Even offline actions require an allowlisted host because authorization is per capability."""

    action = payload.get("action")
    if action not in _SCENARIO_ACTIONS:
        raise AdapterInputError(
            "action must be one of: " + ", ".join(sorted(_SCENARIO_ACTIONS))
        )
    if "password" in payload or "credential" in payload:
        raise AdapterInputError(
            "a scenario run never accepts a password value; name one with "
            "credential_ref=env-dev:NAME"
        )
    if "signum" in payload or "command" in payload:
        raise AdapterInputError(
            "a scenario or probe names signals; it never carries a signum or a "
            "console command. Use send_console_command for a bench console"
        )
    _closed_scenario_payload(payload, action)
    host = _bounded_text(payload, "host", maximum=255)

    try:
        from simplwin_scenario import service as scenario_service
        from simplwin_scenario.contract import ScenarioError
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_scenario is unavailable") from exc

    vendor_sig_path = (
        str(_required_path(payload, "vendor_sig"))
        if payload.get("vendor_sig") is not None
        else None
    )
    project_path = (
        str(_required_path(payload, "project"))
        if payload.get("project") is not None
        else None
    )
    lock_path = (
        str(_required_path(payload, "lock"))
        if payload.get("lock") is not None
        else None
    )

    try:
        if action == "contract":
            source = str(_required_path(payload, "source"))
            report = scenario_service.contract_report(
                source, vendor_sig=vendor_sig_path
            )
            return AdapterResult(True, "success", report)

        if action == "resolve":
            source = str(_required_path(payload, "source"))
            if payload.get("credential_ref") is not None:
                raise AdapterInputError(
                    "resolve opens no connection and takes no credential"
                )
            report = scenario_service.resolve_signals(
                source,
                _signal_names(payload, "names", maximum=_MAX_RESOLVE_NAMES),
                vendor_sig=vendor_sig_path,
                for_stimulus=bool(payload.get("for_stimulus", False)),
            )
            return AdapterResult(True, "success", report)

        if action == "replay":
            result_path = str(_required_path(payload, "result"))
            scenario_path = str(_required_path(payload, "scenario"))
            source_path = (
                str(_required_path(payload, "source"))
                if payload.get("source") is not None
                else None
            )
            transcript_path = (
                str(_required_path(payload, "transcript"))
                if payload.get("transcript") is not None
                else None
            )
            report = scenario_service.replay_scenario(
                result_path,
                scenario_path,
                source=source_path,
                vendor_sig=vendor_sig_path,
                transcript=transcript_path,
            )
            target = report.get("target")
            target_host = target.get("host") if isinstance(target, Mapping) else None
            if target_host is not None and target_host != host:
                raise AdapterInputError(
                    "the result is bound to a different target than the payload names"
                )
            return AdapterResult(
                bool(report["passed"]),
                "success" if report["passed"] else "replay_disagreed",
                report,
                "" if report["passed"] else "the result did not replay to its verdict",
            )

        if action == "watch-replay":
            report = scenario_service.replay_watch(
                str(_required_path(payload, "record")),
                vendor_sig=vendor_sig_path,
                source=str(_required_path(payload, "source"))
                if payload.get("source") is not None
                else None,
            )
            return AdapterResult(
                bool(report["passed"]),
                "success" if report["passed"] else "replay_disagreed",
                report,
                "" if report["passed"] else "; ".join(report["failures"][:5]),
            )

        source = str(_required_path(payload, "source"))

        if action == "watch":
            return _run_watch(payload, scenario_service, source, host, vendor_sig_path, lock_path)

        if action == "probe":
            plan_only = bool(payload.get("plan_only", False))
            credential_ref = payload.get("credential_ref")
            identity_file = payload.get("identity_file")
            if plan_only:
                if credential_ref is not None or identity_file is not None:
                    raise AdapterInputError(
                        "plan_only contacts nothing and takes no credential"
                    )
            else:
                if (credential_ref is None) == (identity_file is None):
                    raise AdapterInputError(
                        "probe requires exactly one of credential_ref or identity_file"
                    )
                if credential_ref is not None:
                    credential_ref = _bounded_text(
                        payload, "credential_ref", maximum=255
                    )
                if identity_file is not None:
                    identity_file = str(_required_path(payload, "identity_file"))
            report = scenario_service.probe_signals(
                source,
                deploy_record=str(_required_path(payload, "deploy_record")),
                lock=str(_required_path(payload, "lock")),
                target_policy=str(_required_path(payload, "target_policy")),
                build_result=str(_required_path(payload, "build_result")),
                # The allowlisted host and the host bound in the deploy record must identify the same target.
                host=host,
                read=_signal_names(
                    payload, "read", maximum=scenario_service.MAX_PROBE_READS
                ),
                stimulus=_probe_stimulus(
                    payload, maximum=scenario_service.MAX_PROBE_STIMULI
                ),
                identity_fields=_identity_fields(payload),
                slot=_bounded_integer(payload, "slot", 1, minimum=1, maximum=10)
                if payload.get("slot") is not None
                else None,
                settle_ms=_bounded_integer(
                    payload,
                    "settle_ms",
                    scenario_service.DEFAULT_SETTLE_MS,
                    minimum=0,
                    maximum=scenario_service.MAX_SETTLE_MS,
                ),
                step_timeout_ms=_bounded_integer(
                    payload,
                    "step_timeout_ms",
                    scenario_service.DEFAULT_STEP_TIMEOUT_MS,
                    minimum=1,
                    maximum=scenario_service.CAP_STEP_TIMEOUT_MS,
                ),
                budget_ms=_bounded_integer(
                    payload,
                    "budget_ms",
                    scenario_service.DEFAULT_BUDGET_MS,
                    minimum=1,
                    maximum=scenario_service.CAP_AGGREGATE_TIMEOUT_MS,
                ),
                max_observations=_bounded_integer(
                    payload,
                    "max_observations",
                    scenario_service.DEFAULT_MAX_OBSERVATIONS,
                    minimum=1,
                    maximum=scenario_service.CAP_OBSERVATIONS,
                ),
                identity_command=payload.get("identity_command", "progcomments"),
                vendor_sig=vendor_sig_path,
                project=project_path,
                port=_bounded_integer(
                    payload,
                    "port",
                    scenario_service.DEFAULT_PORT,
                    minimum=1,
                    maximum=65535,
                )
                if payload.get("port") is not None
                else None,
                username=_bounded_text(payload, "username", maximum=64)
                if payload.get("username") is not None
                else scenario_service.DEFAULT_USERNAME,
                credential_ref=credential_ref,
                identity_file=identity_file,
                known_hosts=str(_required_path(payload, "known_hosts"))
                if not plan_only
                else None,
                lease_dir=str(_required_path(payload, "lease_dir"))
                if payload.get("lease_dir") is not None
                else None,
                timeout=_bounded_number(
                    payload,
                    "timeout",
                    scenario_service.DEFAULT_COMMAND_TIMEOUT,
                    maximum=120.0,
                ),
                result_path=str(_required_path(payload, "result"))
                if payload.get("result") is not None
                else None,
                transcript_path=str(_required_path(payload, "transcript"))
                if payload.get("transcript") is not None
                else None,
                plan_only=plan_only,
            )
            if report.get("opened") is not True:
                return AdapterResult(True, "success", report)
            verdict = report.get("verdict")
            return AdapterResult(
                verdict == "passed",
                {
                    "passed": "success",
                    "refused": "refused_before_mutation",
                    "aborted": "probe_aborted",
                }.get(str(verdict), "probe_failed"),
                report,
                ""
                if verdict == "passed"
                else str(report.get("reason") or f"verdict {verdict!r}"),
            )

        scenario_path = str(_required_path(payload, "scenario"))

        if action == "rebind":
            report = scenario_service.rebind_scenario(
                scenario_path,
                source,
                output=str(_required_path(payload, "output")),
                vendor_sig=vendor_sig_path,
                from_source=(
                    str(_required_path(payload, "from_source"))
                    if payload.get("from_source") is not None
                    else None
                ),
                from_vendor_sig=(
                    str(_required_path(payload, "from_vendor_sig"))
                    if payload.get("from_vendor_sig") is not None
                    else None
                ),
                revision=(
                    _bounded_integer(
                        payload,
                        "revision",
                        1,
                        minimum=2,
                        maximum=scenario_service.MAX_SCENARIO_REVISION,
                    )
                    if payload.get("revision") is not None
                    else None
                ),
            )
            return AdapterResult(True, "success", report)

        if action == "validate":
            if payload.get("credential_ref") is not None:
                raise AdapterInputError(
                    "validate opens no connection and takes no credential"
                )
            report = scenario_service.validate_scenario(
                scenario_path,
                source,
                vendor_sig=vendor_sig_path,
                project=project_path,
                lock=lock_path,
            )
            if report["target"]["host"] != host:
                raise AdapterInputError(
                    "the scenario is bound to a different target than the payload names"
                )
            return AdapterResult(True, "success", report)

        credential_ref = payload.get("credential_ref")
        identity_file = payload.get("identity_file")
        if (credential_ref is None) == (identity_file is None):
            raise AdapterInputError(
                "run requires exactly one of credential_ref or identity_file"
            )
        if credential_ref is not None:
            credential_ref = _bounded_text(payload, "credential_ref", maximum=255)
        if identity_file is not None:
            identity_file = str(_required_path(payload, "identity_file"))

        validated = scenario_service.validate_scenario(
            scenario_path,
            source,
            vendor_sig=vendor_sig_path,
            project=project_path,
            lock=lock_path,
        )
        if validated["target"]["host"] != host:
            raise AdapterInputError(
                "the scenario is bound to a different target than the payload names"
            )

        report = scenario_service.execute_scenario(
            scenario_path,
            source,
            vendor_sig=vendor_sig_path,
            project=project_path,
            lock=lock_path,
            port=_bounded_integer(
                payload, "port", scenario_service.DEFAULT_PORT, minimum=1, maximum=65535
            ),
            username=_bounded_text(payload, "username", maximum=64)
            if payload.get("username") is not None
            else scenario_service.DEFAULT_USERNAME,
            credential_ref=credential_ref,
            identity_file=identity_file,
            known_hosts=str(_required_path(payload, "known_hosts")),
            lease_dir=str(_required_path(payload, "lease_dir"))
            if payload.get("lease_dir") is not None
            else None,
            timeout=_bounded_number(
                payload,
                "timeout",
                scenario_service.DEFAULT_COMMAND_TIMEOUT,
                maximum=120.0,
            ),
            result_path=str(_required_path(payload, "result"))
            if payload.get("result") is not None
            else None,
            transcript_path=str(_required_path(payload, "transcript"))
            if payload.get("transcript") is not None
            else None,
        )
    except ScenarioError as exc:
        raise AdapterInputError(str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc

    verdict = report.get("verdict")
    return AdapterResult(
        verdict == "passed",
        {
            "passed": "success",
            "refused": "refused_before_mutation",
            "aborted": "scenario_aborted",
        }.get(str(verdict), "scenario_failed"),
        report,
        ""
        if verdict == "passed"
        else str(report.get("reason") or f"verdict {verdict!r}"),
    )


_TRANSACTION_ACTIONS = {"validate": False, "replay": False, "run": True}

_TRANSACTION_BINDING_KEYS = (
    "transaction",
    "package",
    "build_result",
    "source",
    "scenario",
    "target_policy",
    "known_hosts",
    "preserve_to",
)


def run_processor_transaction(payload: Mapping[str, Any]) -> AdapterResult:
    """The capability allowlist requires a host even for offline validation and replay."""

    action = payload.get("action")
    if action not in _TRANSACTION_ACTIONS:
        raise AdapterInputError(
            "action must be one of: " + ", ".join(sorted(_TRANSACTION_ACTIONS))
        )
    if "password" in payload or "credential" in payload:
        raise AdapterInputError(
            "a transaction never accepts a password value; name one with "
            "credential_ref=env-dev:NAME"
        )
    host = _bounded_text(payload, "host", maximum=255)

    try:
        from simplwin_transaction import TransactionError, TransactionInputs
        from simplwin_transaction import service as transaction_service
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_transaction is unavailable") from exc

    def _paths(keys, *, optional=()) -> dict[str, str]:
        values: dict[str, str] = {}
        for key in keys:
            values[key] = str(_required_path(payload, key))
        for key in optional:
            raw = payload.get(key)
            if raw is not None:
                values[key] = str(_required_path(payload, key))
        return values

    try:
        if action == "replay":
            bound = _paths(("attestation",), optional=("scenario", "source", "result"))
            report = transaction_service.replay_transaction(
                bound["attestation"],
                scenario=bound.get("scenario"),
                source=bound.get("source"),
                result=bound.get("result"),
            )
            attested = report.get("target")
            attested_host = (
                attested.get("host") if isinstance(attested, Mapping) else None
            )
            if attested_host is not None and attested_host != host:
                raise AdapterInputError(
                    "the attestation is bound to a different target than the payload names"
                )
            return AdapterResult(
                bool(report["passed"]),
                "success" if report["passed"] else "replay_disagreed",
                report,
                ""
                if report["passed"]
                else "the attestation did not replay to its verdict",
            )

        bound = _paths(_TRANSACTION_BINDING_KEYS, optional=("project", "lock"))
        inputs = TransactionInputs(
            transaction=bound["transaction"],
            package=bound["package"],
            build_result=bound["build_result"],
            source=bound["source"],
            scenario=bound["scenario"],
            target_policy=bound["target_policy"],
            known_hosts=bound["known_hosts"],
            preserve_to=bound["preserve_to"],
            project=bound.get("project"),
            lock=bound.get("lock"),
        )
        if action == "validate":
            if payload.get("credential_ref") is not None:
                raise AdapterInputError(
                    "validate opens no connection and takes no credential"
                )
            report = transaction_service.validate_transaction(inputs, allow_empty=False)
            if report["target"]["host"] != host:
                raise AdapterInputError(
                    "the transaction is bound to a different target than the payload names"
                )
            return AdapterResult(True, "success", report)

        credential_ref = payload.get("credential_ref")
        identity_file = payload.get("identity_file")
        if (credential_ref is None) == (identity_file is None):
            raise AdapterInputError(
                "run requires exactly one of credential_ref or identity_file"
            )
        if credential_ref is not None:
            credential_ref = _bounded_text(payload, "credential_ref", maximum=255)
        if identity_file is not None:
            identity_file = str(_required_path(payload, "identity_file"))
        # Bind offline before opening a session so the document cannot redirect the allowlisted host.
        planned = transaction_service.execute_transaction(inputs, plan_only=True, allow_empty=False)
        if planned["target"]["host"] != host:
            raise AdapterInputError(
                "the transaction is bound to a different target than the payload names"
            )
        report = transaction_service.execute_transaction(
            inputs,
            allow_empty=False,
            authorize_live=True,
            expected_host=host,
            username=_bounded_text(payload, "username", maximum=64)
            if payload.get("username") is not None
            else transaction_service.DEFAULT_USERNAME,
            credential_ref=credential_ref,
            identity_file=identity_file,
            lease_dir=str(_required_path(payload, "lease_dir"))
            if payload.get("lease_dir") is not None
            else None,
            attestation_path=str(_required_path(payload, "attestation"))
            if payload.get("attestation") is not None
            else None,
            result_path=str(_required_path(payload, "result"))
            if payload.get("result") is not None
            else None,
            transcript_path=str(_required_path(payload, "transcript"))
            if payload.get("transcript") is not None
            else None,
        )
    except TransactionError as exc:
        if exc.code == "TXN-EMPTY-CLI-ONLY":
            return AdapterResult(False, "refused_before_mutation", {"reason_code": exc.code}, str(exc))
        raise AdapterInputError(str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc

    verdict = report.get("verdict")
    return AdapterResult(
        verdict == "passed",
        {
            "passed": "success",
            "refused": "refused_before_mutation",
            "failed": "transaction_failed",
        }.get(str(verdict), "operation_failure"),
        report,
        ""
        if verdict == "passed"
        else str(report.get("error") or f"verdict {verdict!r}"),
    )


def verify_asset_registry(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_assets import AssetStore

        report = AssetStore(_required_path(payload, "store"), read_only=True).verify(
            full=payload.get("full", False) is True
        )
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(
        bool(report["success"]),
        "success" if report["success"] else "registry_invalid",
        report,
        "" if report["success"] else "asset registry verification failed",
    )


def discover_asset_updates(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_assets.updates import UpdateCoordinator, load_source_config

        plan = UpdateCoordinator().discover(
            load_source_config(_required_path(payload, "config"))
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", plan.to_dict())


def apply_asset_candidate(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_assets import AssetStore
        from simplwin_assets.sources import FileSecretResolver
        from simplwin_assets.updates import (
            UpdateCoordinator,
            load_source_config,
            load_update_plan,
        )

        coordinator = UpdateCoordinator()
        source_config = load_source_config(_required_path(payload, "config"))
        has_plan = isinstance(payload.get("plan"), str) and bool(payload.get("plan"))
        if has_plan:
            plan = load_update_plan(_required_path(payload, "plan"))
            coordinator.assert_plan_policy(plan, source_config)
        else:
            plan = coordinator.discover(source_config)
        raw_secret_root = payload.get("secret_root")
        if raw_secret_root is not None and not isinstance(raw_secret_root, str):
            raise AdapterInputError("secret_root must be a path when supplied")
        secrets = FileSecretResolver(raw_secret_root) if raw_secret_root else None
        snapshots = coordinator.apply(
            plan,
            AssetStore(_required_path(payload, "store")),
            _required_path(payload, "staging"),
            secrets=secrets,
        )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(
        True,
        "candidate_created",
        {
            "schema_version": "simplwin.asset-update-result/v1",
            "snapshots": [item.to_dict() for item in snapshots],
            "promoted": False,
            "executed_downloaded_payloads": False,
            "plan_sha256": plan.sha256,
        },
    )


def monitor_asset_updates(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "run")
    if action not in {"run", "runs", "notifications", "ack"}:
        raise AdapterInputError("asset update monitor action is invalid")
    try:
        from simplwin_assets import AssetStore
        from simplwin_assets.scheduler import UpdateScheduler, load_update_schedule
        from simplwin_assets.updates import load_source_config

        store = AssetStore(_required_path(payload, "store"))
        if action == "run":
            data = UpdateScheduler().run(
                load_update_schedule(_required_path(payload, "schedule")),
                load_source_config(_required_path(payload, "config")),
                store,
                force=payload.get("force", False) is True,
            )
            return AdapterResult(
                data.get("status") != "failed",
                "update_observed"
                if data.get("status") != "failed"
                else "upstream_failure",
                data,
                "" if data.get("status") != "failed" else str(data["error"]["message"]),
            )
        limit = payload.get("limit", 100)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise AdapterInputError("limit must be an integer")
        if action == "runs":
            schedule_id = payload.get("schedule_id")
            if schedule_id is not None and not isinstance(schedule_id, str):
                raise AdapterInputError("schedule_id must be a string")
            data = {
                "schema_version": "simplwin.asset-update-run-list/v1",
                "runs": list(store.update_runs(schedule_id=schedule_id, limit=limit)),
            }
        elif action == "notifications":
            data = {
                "schema_version": "simplwin.asset-update-notification-list/v1",
                "notifications": list(
                    store.update_notifications(
                        pending_only=payload.get("pending", False) is True,
                        limit=limit,
                    )
                ),
            }
        else:
            notification_id = payload.get("notification_id")
            actor_id = payload.get("actor_id")
            if not isinstance(notification_id, str) or not notification_id:
                raise AdapterInputError("notification_id must be a digest")
            if not isinstance(actor_id, str) or not actor_id:
                raise AdapterInputError("actor_id must be supplied")
            data = store.acknowledge_update_notification(
                notification_id, actor_id=actor_id
            )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def manage_asset_retention(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "report")
    if action not in {"report", "hold", "release"}:
        raise AdapterInputError("asset retention action is invalid")
    try:
        from simplwin_assets import AssetStore
        from simplwin_assets.scheduler import load_update_schedule, retention_report

        store = AssetStore(_required_path(payload, "store"))
        if action == "report":
            data = retention_report(
                store, load_update_schedule(_required_path(payload, "schedule"))
            )
        elif action == "hold":
            required = ("snapshot_id", "version", "hold_id", "actor_id", "reason")
            missing = [
                key
                for key in required
                if not isinstance(payload.get(key), str) or not payload.get(key)
            ]
            if missing:
                raise AdapterInputError("snapshot hold missing: " + ", ".join(missing))
            data = store.hold_snapshot(
                str(payload["snapshot_id"]),
                str(payload["version"]),
                hold_id=str(payload["hold_id"]),
                actor_id=str(payload["actor_id"]),
                reason=str(payload["reason"]),
            )
        else:
            hold_id = payload.get("hold_id")
            actor_id = payload.get("actor_id")
            if not isinstance(hold_id, str) or not hold_id:
                raise AdapterInputError("hold_id must be supplied")
            if not isinstance(actor_id, str) or not actor_id:
                raise AdapterInputError("actor_id must be supplied")
            data = store.release_snapshot_hold(hold_id, actor_id=actor_id)
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def _publish_new_json(destination: Path, payload: bytes) -> None:
    """Keep publication local because simplwin_project source bytes contribute to the build identity."""

    if destination.exists() or destination.is_symlink():
        raise AdapterInputError(f"refusing to overwrite: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    temp = Path(raw_temp)
    try:
        try:
            # After fdopen succeeds the stream owns the descriptor, which another thread may reuse after close.
            stream = os.fdopen(fd, "wb")
        except OSError:
            os.close(fd)
            raise
        with stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            # A hard link enforces no-overwrite even if a competing writer passed the same existence check.
            os.link(temp, destination)
        except FileExistsError as exc:
            raise AdapterInputError(f"refusing to overwrite: {destination}") from exc
    finally:
        temp.unlink(missing_ok=True)


def resolve_project(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_assets import AssetStore, canonical_json
        from simplwin_project import ProjectManifest, ProjectResolver

        manifest_path = _required_path(payload, "manifest")
        output_path = _required_path(payload, "output")
        resolved = ProjectResolver(
            AssetStore(_required_path(payload, "store"), read_only=True)
        ).resolve_project(
            ProjectManifest.load(manifest_path), project_root=manifest_path.parent
        )
        lock = resolved.lock
        lock_bytes = canonical_json(lock.to_dict())
        _publish_new_json(output_path, lock_bytes)
        try:
            manifest_identity: dict[str, Any] = {
                "manifest_file_sha256": sha256(manifest_path.read_bytes()).hexdigest(),
                "manifest_path": str(manifest_path),
            }
        except OSError:
            manifest_identity = {"manifest_file_sha256": None}
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    data = {
        "schema_version": "simplwin.project-resolve/v1",
        "lock_path": str(output_path),
        "lock_sha256": lock.sha256,
        "lock_file_sha256": sha256(lock_bytes).hexdigest(),
        "project_sha256": lock.project_sha256,
        **manifest_identity,
        "assets": len(lock.assets),
        "zero_asset_closure": (
            None if resolved.carriage is None else resolved.carriage.to_dict()
        ),
    }
    return AdapterResult(True, "success", data)


def prepare_managed_inputs(payload: Mapping[str, Any]) -> AdapterResult:
    required = {"manifest", "lock", "store", "output", "authorize_write"}
    optional = {"project_root", "interface_search_roots", "include_project_inputs"}
    if not required <= set(payload) or set(payload) - required - optional:
        raise AdapterInputError("managed preparation has missing or unexpected fields")
    if payload["authorize_write"] is not True:
        raise AdapterInputError("managed preparation requires authorize_write=true")
    roots = _bounded_string_list(payload, "interface_search_roots", maximum_items=32, maximum_length=4096)
    include_project = payload.get("include_project_inputs", True)
    if type(include_project) is not bool:
        raise AdapterInputError("include_project_inputs must be a boolean")
    from simplwin_toolchain.managed_inputs import ManagedInputError, prepare_managed_inputs as prepare

    try:
        report = prepare(
            _required_path(payload, "manifest"), _required_path(payload, "lock"),
            _required_path(payload, "store"), _required_path(payload, "output"),
            project_root=_required_path(payload, "project_root") if payload.get("project_root") is not None else None,
            interface_search_roots=roots, include_project_inputs=include_project,
        )
    except ManagedInputError as exc:
        return AdapterResult(False, "managed_inputs_unresolved", {
            "success": False, "reason_code": exc.code, "detail": str(exc)[:2048],
        }, str(exc))
    return AdapterResult(True, "success", report, "")


def prepare_ir_inputs(payload: Mapping[str, Any]) -> AdapterResult:
    required = {"smw", "output", "authorize_write"}
    roots = {"ir_stock_search_roots", "ir_user_search_roots", "ir_project_search_roots"}
    if not required <= set(payload) or set(payload) - required - roots - {"ir_stock_archive"}:
        raise AdapterInputError("IR preparation has missing or unexpected fields")
    if payload["authorize_write"] is not True:
        raise AdapterInputError("IR preparation requires authorize_write=true")
    options = {}
    for key in roots:
        values = payload.get(key, [])
        if not isinstance(values, list) or len(values) > 32 or any(
            not isinstance(value, str) or not value or len(value) > 4096 for value in values
        ):
            raise AdapterInputError("IR roots must be bounded lists of paths")
        options[key.removeprefix("ir_")] = values
    if payload.get("ir_stock_archive") is not None:
        options["stock_archive_path"] = _required_path(payload, "ir_stock_archive")
    from simplwin_toolchain.ir_discovery import prepare_ir_lock
    from simplwin_toolchain.ir_inputs import IrInputError

    try:
        report = prepare_ir_lock(
            _required_path(payload, "smw"), _required_path(payload, "output"), **options
        )
    except IrInputError as exc:
        return AdapterResult(False, "ir_inputs_unresolved", {
            "success": False, "reason_code": exc.code, "detail": str(exc)[:2048],
        }, str(exc))
    except OSError as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", report, "")


def inspect_program_inputs(payload: Mapping[str, Any]) -> AdapterResult:
    if set(payload) - {"path", "manifest", "lock", "store", "entrypoint"}:
        raise AdapterInputError("input reference inspection has unexpected fields")
    entrypoint = payload.get("entrypoint")
    if entrypoint is not None:
        entrypoint = _bounded_text(payload, "entrypoint", maximum=1024)
    try:
        from simplwin_project.input_references import inspect_program_inputs as inspect

        paths = {key: _required_path(payload, key) if payload.get(key) is not None else None
                 for key in ("manifest", "lock", "store")}
        report = inspect(
            _inspection_path(payload, suffixes={".smw"}), manifest_path=paths["manifest"],
            lock_path=paths["lock"], asset_store=paths["store"], entrypoint=entrypoint,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", report)


def preflight_program_modules(payload: Mapping[str, Any]) -> AdapterResult:
    if set(payload) - {"manifest", "lock", "store", "entrypoint"}:
        raise AdapterInputError("module preflight has unexpected fields")
    entrypoint = payload.get("entrypoint")
    if entrypoint is not None:
        entrypoint = _bounded_text(payload, "entrypoint", maximum=1024)
    try:
        from simplwin_project.module_preflight import preflight_project_modules

        report = preflight_project_modules(
            _required_path(payload, "manifest"), _required_path(payload, "lock"),
            _required_path(payload, "store"), entrypoint=entrypoint,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(
        bool(report["success"]), "success" if report["success"] else "module_binding_failed",
        report, "" if report["success"] else "module definitions do not match this program",
    )


def doctor_project(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_assets import AssetStore
        from simplwin_project import ProjectManifest, ProjectResolver

        manifest_path = _required_path(payload, "manifest")
        report = ProjectResolver(
            AssetStore(_required_path(payload, "store"), read_only=True)
        ).doctor(
            ProjectManifest.load(manifest_path),
            project_root=manifest_path.parent,
            offline=payload.get("offline", False) is True,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(
        bool(report["success"]),
        "success" if report["success"] else "project_not_ready",
        report,
        "" if report["success"] else "project doctor found blocking errors",
    )


def bootstrap_project(payload: Mapping[str, Any]) -> AdapterResult:
    if "token" in payload:
        raise AdapterInputError(
            "plaintext mirror token input is forbidden; use token_env"
        )
    mirror = payload.get("mirror")
    token_env = payload.get("token_env")
    if not isinstance(mirror, str) or not mirror:
        raise AdapterInputError("project.bootstrap requires a mirror URL")
    if not isinstance(token_env, str) or not re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*", token_env
    ):
        raise AdapterInputError("token_env must be an environment variable name")
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    try:
        from simplwin_project import bootstrap_locked_project

        result = bootstrap_locked_project(
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            mirror_url=mirror,
            token_env=token_env,
            project_root=raw_project_root,
            timeout_seconds=_bounded_number(
                payload, "timeout_seconds", 120.0, maximum=3600.0
            ),
            allow_http_loopback=payload.get("allow_http_loopback", False) is True,
        )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", result.to_dict())


def adopt_project(payload: Mapping[str, Any]) -> AdapterResult:
    allowed = {
        "program", "output", "store", "gates", "catalogs", "project_id",
        "entrypoint_source", "target_profile", "original_source_path", "smpwin_ini",
        "library_store", "library_entries", "libraries",
        "tables", "runtime", "user_module_root", "splus_user_root", "ir_user_roots", "ir_stock_archive", "ir_stock_roots",
        "target_policy", "rollback", "truth_table",
    }
    unexpected = sorted(set(payload) - allowed)
    if unexpected:
        raise AdapterInputError("project.adopt has unexpected fields: " + ", ".join(unexpected))
    gates = payload.get("gates")
    if not isinstance(gates, Mapping):
        raise AdapterInputError("gates must be an object")
    catalogs = payload.get("catalogs", [])
    if not isinstance(catalogs, list) or not all(isinstance(item, str) for item in catalogs):
        raise AdapterInputError("catalogs must be a list of paths")
    optional = {}
    for key in ("project_id", "target_profile", "original_source_path"):
        if payload.get(key) is not None:
            if not isinstance(payload[key], str):
                raise AdapterInputError(f"{key} must be a string")
            optional[key] = payload[key]
    if payload.get("entrypoint_source") is not None:
        optional["entrypoint_source"] = _required_path(payload, "entrypoint_source")
    if payload.get("library_entries") is not None:
        optional["library_entries"] = payload["library_entries"]
        optional["library_store"] = _required_path(payload, "library_store")
        optional["libraries"] = payload.get("libraries")
    elif payload.get("libraries") is not None or (
        payload.get("library_store") is not None and payload.get("tables") is None
    ):
        raise AdapterInputError("library options require exact library_entries")
    elif payload.get("library_store") is not None:
        optional["library_store"] = _required_path(payload, "library_store")
    for key in ("tables", "runtime"):
        if payload.get(key) is not None and not isinstance(payload[key], str):
            raise AdapterInputError(f"{key} must be SNAPSHOT_ID@VERSION")
    for key in ("ir_user_roots", "ir_stock_roots"):
        roots = [] if payload.get(key) is None else payload[key]
        if not isinstance(roots, list) or not all(isinstance(item, str) and item.strip() for item in roots):
            raise AdapterInputError(f"{key} must be a list of paths")
        optional[key] = [Path(item).expanduser().absolute() for item in roots]
    if payload.get("ir_stock_archive") is not None:
        optional["ir_stock_archive"] = _required_path(payload, "ir_stock_archive")
    for key in ("target_policy", "rollback", "truth_table", "splus_user_root", "user_module_root", "smpwin_ini"):
        if payload.get(key) is not None:
            optional[key] = _required_path(payload, key)
    try:
        from simplwin_project.adopt import adopt_program_project
        from simplwin_project.native_intake import parse_selector

        for key in ("tables", "runtime"):
            if payload.get(key) is not None:
                optional[key] = parse_selector(payload[key], key)
        data = adopt_program_project(
            _required_path(payload, "program"),
            _required_path(payload, "output"),
            _required_path(payload, "store"),
            gates=gates,
            catalogs=catalogs,
            **optional,
        )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def import_component_library(payload: Mapping[str, Any]) -> AdapterResult:
    if "source" in payload:
        from simplwin_catalog.library_sources import import_user_source

        if set(payload) - {"store", "source", "library_id", "plan_only"} or type(payload.get("plan_only", True)) is not bool:
            raise AdapterInputError("invalid user library import request")
        try:
            report = import_user_source(_required_path(payload, "store"), _bounded_text(payload, "source", maximum=1024),
                                        library_id=payload.get("library_id"), plan_only=payload.get("plan_only", True))
        except (OSError, ValueError, RuntimeError) as exc:
            raise AdapterInputError(str(exc)) from exc
        return AdapterResult(True, "success", report)
    allowed = {"store", "tree", "library_id", "version", "origin", "source_uri", "generation", "device_database"}
    if set(payload) - allowed:
        raise AdapterInputError("library import has unexpected fields")
    try:
        from simplwin_assets import AssetStore
        from simplwin_catalog.library_ingest import import_library

        options = {key: _bounded_text(payload, key, maximum=2048) for key in ["library_id", "version", "origin", "source_uri"]}
        for key in ["generation", "device_database"]:
            if payload.get(key) is not None:
                options[key] = _bounded_text(payload, key, maximum=128)
        report = import_library(AssetStore(_required_path(payload, "store"), create=True), _required_path(payload, "tree"), **options)
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "candidate_created", report)


def query_component_library(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_assets import AssetStore
        from simplwin_catalog.library import query_library

        store = AssetStore(_required_path(payload, "store"), read_only=True)
        report = query_library(store, {key: value for key, value in payload.items() if key != "store"})
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", report)


def query_module_catalog(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "resolve")
    if action not in {
        "resolve",
        "search",
        "discovery-modules",
        "discovery-module",
        "upgrade-request-schema",
    }:
        raise AdapterInputError(
            "action must be resolve, search, discovery-modules, "
            "discovery-module, or upgrade-request-schema"
        )
    query = payload.get("query")
    if action not in {"discovery-modules", "upgrade-request-schema"} and (
        not isinstance(query, str) or not query.strip()
    ):
        raise AdapterInputError("query must be a non-empty string")
    try:
        if action == "upgrade-request-schema":
            from .discovery import module_upgrade_schema

            return AdapterResult(True, "success", module_upgrade_schema())
        if action in {"discovery-modules", "discovery-module"}:
            from .discovery import catalog_module, catalog_modules

            if action == "discovery-modules":
                rows, snapshot, normalized_query = catalog_modules(
                    _required_path(payload, "store"),
                    _required_path(payload, "lock"),
                    "" if query is None else query,
                )
                data = {
                    "schema_version": "simplwin.catalog-modules-collection/v1",
                    "rows": rows,
                    "snapshot_sha256": snapshot,
                    "query_binding": normalized_query,
                }
            else:
                version = payload.get("version")
                if version is not None and not isinstance(version, str):
                    raise AdapterInputError("version must be a string when supplied")
                rows, summary, snapshot, normalized_name = catalog_module(
                    _required_path(payload, "store"),
                    _required_path(payload, "lock"),
                    query,
                    version,
                    payload.get("section", "summary"),
                )
                data = {
                    "schema_version": "simplwin.catalog-module-collection/v1",
                    "rows": rows,
                    "summary": summary,
                    "snapshot_sha256": snapshot,
                    "query_binding": normalized_name,
                }
            return AdapterResult(True, "success", data)
        from simplwin_assets import AssetStore
        from simplwin_catalog import CatalogResolver
        from simplwin_project import ProjectLock

        resolver = CatalogResolver(
            AssetStore(_required_path(payload, "store"), read_only=True),
            ProjectLock.load(_required_path(payload, "lock")),
        )
        if action == "search":
            data: Mapping[str, Any] = {
                "schema_version": "simplwin.catalog-search/v1",
                "query": query,
                "results": [item.to_dict() for item in resolver.search_modules(query)],
                "donor_program_consulted": False,
            }
        else:
            version = payload.get("version")
            if version is not None and not isinstance(version, str):
                raise AdapterInputError("version must be a string when supplied")
            data = resolver.resolve_module(query, version=version).to_dict()
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def classify_module_asset_change(payload: Mapping[str, Any]) -> AdapterResult:
    expected = {
        "store",
        "before_asset_id",
        "before_version",
        "after_asset_id",
        "after_version",
    }
    if set(payload) != expected:
        raise AdapterInputError(
            "module change payload must contain exactly store, before_asset_id, "
            "before_version, after_asset_id, and after_version"
        )
    before_asset_id = _bounded_text(payload, "before_asset_id", maximum=192)
    before_version = _bounded_text(payload, "before_version", maximum=128)
    after_asset_id = _bounded_text(payload, "after_asset_id", maximum=192)
    after_version = _bounded_text(payload, "after_version", maximum=128)
    try:
        from simplwin_assets import AssetStore
        from simplwin_catalog import classify_module_change

        report = classify_module_change(
            AssetStore(_required_path(payload, "store"), read_only=True),
            before_asset_id=before_asset_id,
            before_version=before_version,
            after_asset_id=after_asset_id,
            after_version=after_version,
        ).to_dict()
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, str(report["classification"]), report)


def query_stock_symbol_catalog(payload: Mapping[str, Any]) -> AdapterResult:
    """Catalog resolution establishes availability. Insertion also requires native encoder support."""

    query = payload.get("query", "")
    if not isinstance(query, str):
        raise AdapterInputError("query must be a string")
    action = payload.get("action", "resolve")
    if action not in {"resolve", "search"}:
        raise AdapterInputError("action must be resolve or search")
    if action == "resolve" and not query.strip():
        raise AdapterInputError("query must be a non-empty string")
    try:
        from simplwin_assets import AssetStore
        from simplwin_catalog import StockSymbolCatalogResolver
        from simplwin_project import ProjectLock

        resolver = StockSymbolCatalogResolver(
            AssetStore(_required_path(payload, "store"), read_only=True),
            ProjectLock.load(_required_path(payload, "lock")),
        )
        if action == "search":
            data: Mapping[str, Any] = {
                "schema_version": "simplwin.stock-symbol-search/v1",
                "query": query,
                "results": [item.to_dict() for item in resolver.search(query)],
                "donor_program_consulted": False,
            }
        else:
            data = resolver.resolve(query).to_dict()
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def lookup_device_catalog(payload: Mapping[str, Any]) -> AdapterResult:
    """A missing model establishes absence only from the named database generation."""

    models = payload.get("models")
    if (
        not isinstance(models, list)
        or not 1 <= len(models) <= 64
        or any(not isinstance(item, str) or not item.strip() or len(item) > 128 for item in models)
    ):
        raise AdapterInputError("models must be 1-64 non-empty strings of at most 128 characters")
    generation = payload.get("generation")
    if generation is not None and (
        not isinstance(generation, str) or not 1 <= len(generation) <= 32
    ):
        raise AdapterInputError("generation must be a short string when supplied")
    try:
        from simplwin_assets import AssetStore
        from simplwin_catalog.device_generation import DeviceGenerationError, lookup_in_store

        try:
            data = lookup_in_store(
                AssetStore(_required_path(payload, "store"), read_only=True),
                models,
                generation=generation,
            )
        except DeviceGenerationError as exc:
            raise AdapterInputError(str(exc)) from exc
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", data)


def refresh_device_catalog(payload: Mapping[str, Any]) -> AdapterResult:
    """Extract one Crestron Database generation and stage it as an unpromoted candidate."""

    allowed = {"store", "out", "pinned_cues", "tree", "installer", "generation", "device_database"}
    if not set(payload) <= allowed:
        raise AdapterInputError("device refresh payload has unknown keys")
    if ("tree" in payload) == ("installer" in payload):
        raise AdapterInputError("give exactly one of tree or installer")
    try:
        from simplwin_assets import AssetStore
        from simplwin_catalog.device_generation import DeviceGenerationError, refresh_generation

        generation = payload.get("generation")
        device_database = payload.get("device_database")
        for value in (generation, device_database):
            if value is not None and not isinstance(value, str):
                raise AdapterInputError("generation and device_database must be strings")
        try:
            receipt = refresh_generation(
                out_dir=_required_path(payload, "out"),
                pinned_cues=_required_path(payload, "pinned_cues") if "pinned_cues" in payload else None,
                tree=_required_path(payload, "tree") if "tree" in payload else None,
                installer=_required_path(payload, "installer") if "installer" in payload else None,
                generation=generation,
                device_database=device_database,
                store=AssetStore(_required_path(payload, "store")),
            )
        except DeviceGenerationError as exc:
            raise AdapterInputError(str(exc)) from exc
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "candidate_created", receipt)


def edit_program_structured(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "plan")
    if action not in {"plan", "apply", "bundle"}:
        raise AdapterInputError(
            "program.edit.structured action must be plan, apply, or bundle"
        )
    if action in {"apply", "bundle"} and payload.get("authorize_write") is not True:
        raise AdapterInputError(
            f"program.edit.structured {action} requires authorize_write=true"
        )
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    try:
        from simplwin_authoring import (
            apply_edit,
            bundle_edit,
            edit_plan_from_dict,
            plan_edit,
        )

        raw_edit_document = payload.get("edit_plan")
        raw_edit_path = payload.get("edit")
        if raw_edit_document is not None and raw_edit_path is not None:
            raise AdapterInputError("supply edit or edit_plan, not both")
        if raw_edit_document is not None:
            if not isinstance(raw_edit_document, Mapping):
                raise AdapterInputError("edit_plan must be an object")
            edit_input: object = edit_plan_from_dict(raw_edit_document)
        else:
            edit_input = _required_path(payload, "edit")

        arguments = (
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            edit_input,
        )
        if action == "plan":
            outcome = plan_edit(*arguments, project_root=raw_project_root)
        elif action == "apply":
            outcome = apply_edit(
                *arguments,
                _required_path(payload, "output"),
                project_root=raw_project_root,
            )
        else:
            outcome = bundle_edit(
                *arguments,
                _required_path(payload, "output"),
                project_root=raw_project_root,
            )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", outcome.report)


def edit_program_device_tree(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "plan")
    if action not in {"draft", "plan", "apply"}:
        raise AdapterInputError("program.edit.device_tree action must be draft, plan, or apply")
    if action == "apply" and payload.get("authorize_write") is not True:
        raise AdapterInputError("program.edit.device_tree apply requires authorize_write=true")
    allowed = {"action", "manifest", "lock", "store", "project_root", "donor_programs"}
    allowed |= {"operations"} if action == "draft" else {"edit_plan", "provider"}
    if action == "apply":
        allowed |= {"output", "authorize_write"}
    unexpected = sorted(set(payload) - allowed)
    if unexpected:
        raise AdapterInputError(
            f"program.edit.device_tree {action} has unexpected fields: " + ", ".join(unexpected)
        )
    provider = payload.get("provider")
    if provider not in {None, "native", "ide"}:
        raise AdapterInputError("program.edit.device_tree provider must be native or ide")
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    donors = _deploy_search_roots(payload, "donor_programs")
    try:
        from simplwin_authoring.device_tree import (
            apply_device_tree_edit,
            draft_device_tree_plan,
            plan_device_tree_edit,
        )
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_authoring is unavailable") from exc
    try:
        arguments = (
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
        )
        if action == "draft":
            operations = payload.get("operations")
            if not isinstance(operations, list):
                raise AdapterInputError("operations must be an array")
            plan = draft_device_tree_plan(
                *arguments, operations, donor_programs=donors, project_root=raw_project_root
            )
            return AdapterResult(True, "success", plan)
        edit_plan = payload.get("edit_plan")
        if not isinstance(edit_plan, Mapping):
            raise AdapterInputError("edit_plan must be an object")
        if action == "plan":
            outcome = plan_device_tree_edit(
                *arguments, edit_plan, donor_programs=donors, project_root=raw_project_root, provider=provider
            )
        else:
            outcome = apply_device_tree_edit(
                *arguments,
                edit_plan,
                _required_path(payload, "output"),
                donor_programs=donors,
                project_root=raw_project_root,
                provider=provider,
            )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", outcome.report)


def edit_program_room_template(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "plan")
    if action not in {"plan", "apply"}:
        raise AdapterInputError("program.edit.room_template action must be plan or apply")
    if action == "apply" and payload.get("authorize_write") is not True:
        raise AdapterInputError("program.edit.room_template apply requires authorize_write=true")
    allowed = {"action", "manifest", "lock", "store", "project_root", "donor_programs", "room_map"}
    if action == "apply":
        allowed |= {"output", "authorize_write"}
    unexpected = sorted(set(payload) - allowed)
    if unexpected:
        raise AdapterInputError(
            f"program.edit.room_template {action} has unexpected fields: " + ", ".join(unexpected)
        )
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    room_map = payload.get("room_map")
    if not isinstance(room_map, Mapping):
        raise AdapterInputError("room_map must be an object")
    donors = _deploy_search_roots(payload, "donor_programs")
    try:
        from simplwin_authoring.room_template import apply_room_template, plan_room_template
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_authoring is unavailable") from exc
    try:
        arguments = (
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            room_map,
        )
        if action == "plan":
            outcome = plan_room_template(
                *arguments, donor_programs=donors, project_root=raw_project_root
            )
        else:
            outcome = apply_room_template(
                *arguments,
                _required_path(payload, "output"),
                donor_programs=donors,
                project_root=raw_project_root,
            )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", outcome.report)


def edit_program_timer_profile(payload: Mapping[str, Any]) -> AdapterResult:
    """Publish a separate project for the selected timer mode, preserving the production inputs."""

    action = payload.get("action", "plan")
    if action not in {"plan", "apply"}:
        raise AdapterInputError("program.edit.timer_profile action must be plan or apply")
    if action == "apply" and payload.get("authorize_write") is not True:
        raise AdapterInputError("program.edit.timer_profile apply requires authorize_write=true")
    allowed = {"action", "manifest", "lock", "store", "project_root", "profile", "mode"}
    if action == "apply":
        allowed |= {"output", "authorize_write"}
    unexpected = sorted(set(payload) - allowed)
    if unexpected:
        raise AdapterInputError(
            f"program.edit.timer_profile {action} has unexpected fields: " + ", ".join(unexpected)
        )
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    profile = payload.get("profile")
    if not isinstance(profile, Mapping):
        raise AdapterInputError("profile must be an object")
    mode = payload.get("mode")
    if mode not in {"test", "off"}:
        raise AdapterInputError("mode must be test or off")
    try:
        from simplwin_authoring.timer_profile import apply_timer_profile, plan_timer_profile
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_authoring is unavailable") from exc
    try:
        arguments = (
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            profile,
        )
        if action == "plan":
            outcome = plan_timer_profile(
                *arguments, mode=mode, project_root=raw_project_root
            )
        else:
            outcome = apply_timer_profile(
                *arguments,
                _required_path(payload, "output"),
                mode=mode,
                project_root=raw_project_root,
                authorize_write=True,
            )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", outcome.report)


def execute_program_edit_intent(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "plan")
    if action not in {"draft", "plan", "apply", "bundle"}:
        raise AdapterInputError(
            "program.edit.intent action must be draft, plan, apply, or bundle"
        )
    if action == "draft":
        if not {"manifest", "lock", "store", "operations"} <= set(payload) or not set(payload) <= {
            "action", "manifest", "lock", "store", "project_root", "operations"
        }:
            raise AdapterInputError("program.edit.intent draft payload has missing or unexpected fields")
        raw_project_root = payload.get("project_root")
        if raw_project_root is not None and not isinstance(raw_project_root, str):
            raise AdapterInputError("project_root must be a path when supplied")
        try:
            from simplwin_authoring import draft_program_edit_intent

            document = draft_program_edit_intent(
                _required_path(payload, "manifest"),
                _required_path(payload, "lock"),
                _required_path(payload, "store"),
                payload["operations"],
                project_root=raw_project_root,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            raise AdapterInputError(str(exc)) from exc
        return AdapterResult(True, "success", document)
    required = {"manifest", "lock", "store"}
    allowed = required | {"action", "project_root", "intent", "intent_path", "provider"}
    provider = payload.get("provider", "native")
    if provider not in {"native", "ide"}:
        raise AdapterInputError("program.edit.intent provider must be native or ide")
    if action != "plan":
        required |= {"output", "authorize_write"}
        allowed |= {"output", "authorize_write"}
        if payload.get("authorize_write") is not True:
            raise AdapterInputError(
                f"program.edit.intent {action} requires authorize_write=true"
            )
    if not required.issubset(payload) or not set(payload).issubset(allowed):
        raise AdapterInputError(
            "program.edit.intent payload has missing or unexpected fields"
        )
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    try:
        from simplwin_authoring import dispatch_program_edit_intent

        raw_intent_document = payload.get("intent")
        raw_intent_path = payload.get("intent_path")
        if raw_intent_document is not None and raw_intent_path is not None:
            raise AdapterInputError("supply intent or intent_path, not both")
        if raw_intent_document is not None:
            if not isinstance(raw_intent_document, Mapping):
                raise AdapterInputError("intent must be an object")
            intent_input: object = raw_intent_document
        elif raw_intent_path is not None:
            intent_input = _required_path(payload, "intent_path")
        else:
            raise AdapterInputError("supply exactly one of intent or intent_path")

        outcome = dispatch_program_edit_intent(
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            intent_input,
            project_root=raw_project_root,
            action=action,
            output=None if action == "plan" else _required_path(payload, "output"),
            provider=provider,
        )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", outcome.report)


def inspect_module_upgrade_impact(payload: Mapping[str, Any]) -> AdapterResult:
    required = {
        "before_manifest",
        "before_lock",
        "after_manifest",
        "after_lock",
        "store",
        "request",
        "symbol_handle",
    }
    if not required <= set(payload) or not set(payload) <= required | {
        "project_root",
        "section",
    }:
        raise AdapterInputError(
            "module impact payload has missing or unexpected fields"
        )
    try:
        from simplwin_authoring import inspect_module_upgrade

        report = inspect_module_upgrade(
            _required_path(payload, "before_manifest"),
            _required_path(payload, "before_lock"),
            _required_path(payload, "after_manifest"),
            _required_path(payload, "after_lock"),
            _required_path(payload, "store"),
            payload["request"],
            project_root=payload.get("project_root"),
            symbol_handle=payload["symbol_handle"],
            section=payload.get("section", "summary"),
        )
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        raise AdapterInputError("module upgrade impact inputs are invalid") from exc
    return AdapterResult(True, "success", report)


def attribute_build_packages(payload: Mapping[str, Any]) -> AdapterResult:
    from simplwin_artifact.attribution_view import compare_build_packages

    required = {"baseline_lpz", "control_lpz", "edited_lpz"}
    optional = {"baseline_source_unchanged", "section", "offset", "limit", "expected_report_sha256"}
    if not required <= set(payload) or not set(payload) <= required | optional:
        raise AdapterInputError("build-attribution-fields-invalid")
    try:
        report = compare_build_packages(
            *(_required_path(payload, key) for key in ("baseline_lpz", "control_lpz", "edited_lpz")),
            **{key: payload[key] for key in optional if key in payload},
        )
    except (OSError, ValueError, TypeError) as exc:
        reason = str(exc)
        for stage in ("baseline", "control", "edited"):
            if reason.startswith(f"{stage} LPZ refused:"):
                raise AdapterInputError(f"build-attribution-{stage}-lpz-invalid") from exc
        if reason in {"build-attribution-report-drift", "build-attribution-offset-invalid"}:
            raise AdapterInputError(reason) from exc
        raise AdapterInputError("build-attribution-inputs-invalid") from exc
    return AdapterResult(True, "success", report)


def upgrade_module_candidate(payload: Mapping[str, Any]) -> AdapterResult:
    action = payload.get("action", "plan")
    if action not in {"plan", "bundle"}:
        raise AdapterInputError(
            "module.upgrade.candidate action must be plan or bundle"
        )
    required = {
        "action",
        "before_manifest",
        "before_lock",
        "after_manifest",
        "after_lock",
        "store",
        "request",
    }
    allowed = set(required) | {"project_root"}
    if action == "bundle":
        required |= {"output", "authorize_write"}
        allowed |= {"output", "authorize_write"}
        if payload.get("authorize_write") is not True:
            raise AdapterInputError(
                "module.upgrade.candidate bundle requires authorize_write=true"
            )
    if not required.issubset(payload) or not set(payload).issubset(allowed):
        raise AdapterInputError(
            "module upgrade payload has missing or unexpected fields"
        )
    request = payload.get("request")
    if not isinstance(request, Mapping):
        raise AdapterInputError("module upgrade request must be an object")
    project_root = payload.get("project_root")
    if project_root is not None and not isinstance(project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    try:
        from simplwin_authoring import bundle_module_upgrade, plan_module_upgrade

        arguments = (
            _required_path(payload, "before_manifest"),
            _required_path(payload, "before_lock"),
            _required_path(payload, "after_manifest"),
            _required_path(payload, "after_lock"),
            _required_path(payload, "store"),
            request,
        )
        if action == "plan":
            outcome = plan_module_upgrade(
                *arguments,
                project_root=project_root,
            )
        else:
            outcome = bundle_module_upgrade(
                *arguments,
                _required_path(payload, "output"),
                project_root=project_root,
            )
    except AdapterInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    reason = "" if outcome.success else str(outcome.report["result_kind"])
    return AdapterResult(
        outcome.success,
        str(outcome.report["result_kind"]),
        outcome.report,
        reason,
    )


def validate_home_driver_corpus(payload: Mapping[str, Any]) -> AdapterResult:
    try:
        from simplwin_home import HomeCorpusContract, validate_home_corpus

        document = _required_path(payload, "contract")
        report = validate_home_corpus(
            HomeCorpusContract.load(document),
            _required_path(payload, "checkout"),
            lock_root=document.parent,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(report.success, "success", report.to_dict())


def build_home_package(payload: Mapping[str, Any]) -> AdapterResult:
    allowed = {"provider", "manifest", "lock", "store", "output", "project_root", "dotnet", "timeout_seconds"}
    if set(payload) - allowed:
        raise AdapterInputError("Home build has unsupported inputs")
    if payload.get("provider") != "ide":
        raise AdapterInputError("Home build requires explicit provider ide")
    dotnet = _required_path(payload, "dotnet")
    project_root = payload.get("project_root")
    if project_root is not None and (not isinstance(project_root, str) or not project_root.strip()):
        raise AdapterInputError("project_root must be a path when supplied")
    timeout = _bounded_integer(payload, "timeout_seconds", 600, minimum=30, maximum=3600)
    try:
        from simplwin_home import build_locked_home_project

        result = build_locked_home_project(
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            _required_path(payload, "output"),
            project_root=project_root,
            dotnet_exe=dotnet,
            timeout_seconds=timeout,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    data = dict(result.report)
    data["output_dir"] = str(result.output_directory)
    return AdapterResult(True, "success", data)


_HOME_IMPORT_PLAN_INPUTS = {"action", "package", "build_receipt", "host", "port", "known_hosts"}
_HOME_IMPORT_HANDOFF_INPUTS = _HOME_IMPORT_PLAN_INPUTS | {
    "expected_plan_sha256", "authorize_write", "username", "credential_ref",
    "timeout_seconds", "deadline_seconds", "lease_dir",
}


def home_driver_import(payload: Mapping[str, Any]) -> AdapterResult:
    """The host allowlist applies to planning as well as to the Home package handoff."""

    action = payload.get("action")
    allowed = {"plan": _HOME_IMPORT_PLAN_INPUTS, "handoff": _HOME_IMPORT_HANDOFF_INPUTS}.get(action)
    if allowed is None:
        raise AdapterInputError("action must be one of: handoff, plan")
    if set(payload) - allowed or "password" in payload:
        raise AdapterInputError("Home import has unsupported inputs")
    host = _bounded_text(payload, "host", maximum=255)
    port = _bounded_integer(payload, "port", 22, minimum=1, maximum=65535)
    try:
        from simplwin_home.importer import HomeImportError, handoff_home_import, plan_home_import

        common = dict(host=host, port=port, known_hosts=_required_path(payload, "known_hosts"))
        package = _required_path(payload, "package")
        receipt = _required_path(payload, "build_receipt")
        if action == "plan":
            return AdapterResult(True, "success", plan_home_import(package, receipt, **common))
        credential_ref = _bounded_text(payload, "credential_ref", maximum=255)
        if not credential_ref.startswith("env-dev:"):
            raise AdapterInputError("credential_ref must be env-dev:NAME")
        result = handoff_home_import(
            package, receipt, **common,
            expected_plan_sha256=_bounded_text(payload, "expected_plan_sha256", maximum=64),
            authorize_write=payload.get("authorize_write") is True,
            username=_bounded_text(payload, "username", maximum=128),
            credential_ref=credential_ref,
            timeout=_bounded_integer(payload, "timeout_seconds", 20, minimum=1, maximum=60),
            deadline_seconds=_bounded_integer(payload, "deadline_seconds", 300, minimum=10, maximum=900),
            lease_dir=payload.get("lease_dir"),
        )
    except HomeImportError as exc:
        raise AdapterInputError(f"{exc.code}: {exc}") from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    status = result["status"]
    kind = {"handed-off": "success", "uncertain": "handoff_uncertain"}.get(status, "handoff_" + status)
    return AdapterResult(status == "handed-off", kind, result)


def inspect_target_route(payload: Mapping[str, Any]) -> AdapterResult:
    if set(payload) - {"host", "port", "expected_node"}:
        raise AdapterInputError("route inspection accepts only host, port and expected_node")
    from simplwin_session.route import inspect_route

    try:
        report = inspect_route(
            _bounded_text(payload, "host", maximum=255),
            _bounded_integer(payload, "port", 22, minimum=1, maximum=65535),
            expected_node=payload.get("expected_node"),
        )
    except ValueError as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", report)


def diagnose_processor_snapshot(payload: Mapping[str, Any]) -> AdapterResult:
    allowed = {"host", "port", "slot", "username", "credential_ref", "known_hosts", "timeout_seconds", "lease_dir",
               "error_log", "log_offset", "log_limit", "contains", "console_seconds"}
    if set(payload) - allowed or "password" in payload:
        raise AdapterInputError("processor diagnostics accepts only fixed read inputs")
    host = _bounded_text(payload, "host", maximum=255)
    username = _bounded_text(payload, "username", maximum=128)
    credential_ref = _bounded_text(payload, "credential_ref", maximum=255)
    if "slot" not in payload:
        raise AdapterInputError("processor diagnostics requires an explicit slot")
    if not credential_ref.startswith("env-dev:"):
        raise AdapterInputError("credential_ref must be env-dev:NAME")
    try:
        from simplwin_session.diagnostics import diagnose_processor

        report = diagnose_processor(
            host,
            port=_bounded_integer(payload, "port", 22, minimum=1, maximum=65535),
            slot=_bounded_integer(payload, "slot", 1, minimum=1, maximum=10),
            username=username,
            credential_ref=credential_ref,
            known_hosts=_required_path(payload, "known_hosts"),
            timeout=_bounded_integer(payload, "timeout_seconds", 8, minimum=1, maximum=12),
            lease_dir=payload.get("lease_dir"),
            error_log=payload.get("error_log", False) is True,
            log_offset=_bounded_integer(payload, "log_offset", 0, minimum=0, maximum=100_000),
            log_limit=_bounded_integer(payload, "log_limit", 50, minimum=1, maximum=100),
            contains=payload.get("contains") or None,
            console_seconds=_bounded_integer(payload, "console_seconds", 0, minimum=0, maximum=30),
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    complete = report["status"] == "complete"
    return AdapterResult(complete, "success" if complete else "diagnostics_incomplete", report)


def compile_native_project(payload: Mapping[str, Any]) -> AdapterResult:
    raw_project_root = payload.get("project_root")
    if raw_project_root is not None and not isinstance(raw_project_root, str):
        raise AdapterInputError("project_root must be a path when supplied")
    raw_work_root = payload.get("work_root")
    if raw_work_root is not None and not isinstance(raw_work_root, str):
        raise AdapterInputError("work_root must be a path when supplied")
    event_mask = payload.get("event_sched_bit_mask")
    if event_mask is not None and (
        isinstance(event_mask, bool) or not isinstance(event_mask, int)
    ):
        raise AdapterInputError("event_sched_bit_mask must be an integer when supplied")
    compiled_on = payload.get("compiled_on")
    if "compiled_on" in payload and (not isinstance(compiled_on, str) or not compiled_on or len(compiled_on) > 128):
        raise AdapterInputError("compiled_on must be a bounded string")
    try:
        from simpl_compiler.native import write_result
        from simpl_compiler.project_build import compile_locked_project

        result = compile_locked_project(
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            project_root=raw_project_root,
            work_root=raw_work_root,
            offline=payload.get("offline", False) is True,
            allow_integrity_errors=payload.get("allow_integrity_errors", False),
            compiled_on=compiled_on,
            event_sched_bit_mask=event_mask,
        )
        destination = write_result(result, _required_path(payload, "output"))
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    data = dict(result.report)
    data["output_dir"] = str(destination)
    return AdapterResult(True, "success", data)


def _lpz_payload_path(payload: Mapping[str, Any], key: str) -> Path:
    """Leave byte and size validation to the LPZ reader, which supports larger files than the inspection adapter."""

    path = _required_path(payload, key)
    if path.suffix.casefold() != ".lpz":
        raise AdapterInputError(f"{key} must end in .lpz")
    return path


def compare_lpz_artifacts(payload: Mapping[str, Any]) -> AdapterResult:
    expected = {"before_path", "after_path"}
    if set(payload) != expected:
        raise AdapterInputError(
            "artifact comparison payload must contain exactly before_path and after_path"
        )
    before_path = _lpz_payload_path(payload, "before_path")
    after_path = _lpz_payload_path(payload, "after_path")
    try:
        from simplwin_artifact import ArtifactDiffError, compare_lpz
    except ImportError as exc:
        raise AdapterDependencyError("simplwin_artifact is unavailable") from exc
    try:
        report = compare_lpz(before_path, after_path)
    except ArtifactDiffError as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, report["status"], report)


def compile_native_simplsharp_project(payload: Mapping[str, Any]) -> AdapterResult:
    optional_paths: dict[str, str | None] = {}
    for key in (
        "project_root",
        "work_root",
        "dotnet",
        "csc",
        "net472_reference_directory",
    ):
        value = payload.get(key)
        if value is not None and not isinstance(value, str):
            raise AdapterInputError(f"{key} must be a path when supplied")
        optional_paths[key] = value
    deadline = payload.get("deadline_seconds", 60)
    if (
        isinstance(deadline, bool)
        or not isinstance(deadline, int)
        or not 1 <= deadline <= 300
    ):
        raise AdapterInputError("deadline_seconds must be an integer from 1 to 300")
    try:
        from simplwin_clz.project_build import compile_locked_simplsharp_project

        result = compile_locked_simplsharp_project(
            _required_path(payload, "manifest"),
            _required_path(payload, "lock"),
            _required_path(payload, "store"),
            _required_path(payload, "output"),
            project_root=optional_paths["project_root"],
            work_root=optional_paths["work_root"],
            offline=payload.get("offline", False) is True,
            deadline_seconds=deadline,
            dotnet_exe=optional_paths["dotnet"],
            csc_dll=optional_paths["csc"],
            reference_assemblies_dir=optional_paths["net472_reference_directory"],
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AdapterInputError(str(exc)) from exc
    data = dict(result.report)
    if result.output_directory is not None:
        data["output_dir"] = str(result.output_directory)
    return AdapterResult(
        result.success,
        "success"
        if result.success
        else str(result.report.get("result_kind", "compile_failure")),
        data,
        ""
        if result.success
        else str(
            result.report.get("compiler", {}).get("reason", "SIMPL# compile failed")
        ),
    )


def max_preview_assembly_count() -> int:
    from simplwin_clz.header_preview import MAX_ASSEMBLIES

    return MAX_ASSEMBLIES


def _assembly_set(payload: Mapping[str, Any], key: str) -> list[str]:
    MAX_ASSEMBLIES = max_preview_assembly_count()

    value = payload.get(key)
    if not isinstance(value, (list, tuple)) or not value:
        raise AdapterInputError(f"{key} must be a non-empty list of assembly paths")
    if len(value) > MAX_ASSEMBLIES:
        raise AdapterInputError(
            f"{key} may name at most {MAX_ASSEMBLIES} assemblies"
        )
    paths: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise AdapterInputError(f"{key} entries must be non-empty paths")
        paths.append(str(Path(item).expanduser().absolute()))
    return paths


def preview_simplplus_headers(payload: Mapping[str, Any]) -> AdapterResult:
    from simplwin_clz.header_preview import preview_assembly_paths

    try:
        result = preview_assembly_paths(_assembly_set(payload, "assemblies"))
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    data = result.to_dict()
    if not result.success:
        return AdapterResult(
            False,
            str(result.refusal_code),
            data,
            "SIMPL+ header preview refused the supplied assembly set",
        )
    return AdapterResult(True, "success", data)


def diff_simplplus_headers(payload: Mapping[str, Any]) -> AdapterResult:
    from simplwin_clz.header_preview import diff_assembly_paths

    try:
        result = diff_assembly_paths(
            _assembly_set(payload, "baseline"), _assembly_set(payload, "upgrade")
        )
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    data = result.to_dict()
    if not result.success:
        return AdapterResult(
            False,
            str(result.refusal_code),
            data,
            "SIMPL+ header diff needs a complete preview of both assembly sets",
        )
    return AdapterResult(True, "success", data)


def package_simplsharp_clz(payload: Mapping[str, Any]) -> AdapterResult:
    def member_map(key: str) -> dict[str, str]:
        value = payload.get(key, {})
        if not isinstance(value, Mapping):
            raise AdapterInputError(f"{key} must be a member-to-path mapping")
        result: dict[str, str] = {}
        for member, source in value.items():
            if not isinstance(member, str) or not isinstance(source, str):
                raise AdapterInputError(f"{key} must map strings to paths")
            result[member] = source
        return result

    documentation = payload.get("documentation")
    if documentation is not None and not isinstance(documentation, str):
        raise AdapterInputError("documentation must be a path when supplied")
    replace_sha256 = payload.get("replace_sha256")
    if replace_sha256 is not None and not isinstance(replace_sha256, str):
        raise AdapterInputError("replace_sha256 must be a digest when supplied")
    try:
        from simplwin_clz.clz_package import (
            ClzError,
            ClzFileRequest,
            package_clz_files,
        )

        report = package_clz_files(
            ClzFileRequest(
                name=_bounded_text(payload, "name", maximum=96),
                series=payload.get("series"),
                input_root=_required_path(payload, "input_root"),
                assembly=_bounded_text(payload, "assembly", maximum=1024),
                documentation=documentation,
                dependencies=member_map("dependencies"),
                resources=member_map("resources"),
                minimum_firmware=_bounded_text(
                    payload, "minimum_firmware", maximum=128
                ),
                version=_bounded_text(
                    payload, "version", maximum=128, allow_empty=False
                )
                if "version" in payload
                else "0.0.0.0",
                compiler_rev=_bounded_text(
                    payload, "compiler_rev", maximum=256, allow_empty=True
                )
                if "compiler_rev" in payload
                else "",
                output=_required_path(payload, "output"),
                replace_sha256=replace_sha256,
            )
        )
    except ClzError as exc:
        return AdapterResult(False, exc.code, exc.to_dict(), str(exc))
    except (OSError, ValueError) as exc:
        raise AdapterInputError(str(exc)) from exc
    return AdapterResult(True, "success", report)


def processor_swap_refusal(reason: object) -> str:
    from simplwin_transaction.swap import REFUSAL_CODES

    return reason if isinstance(reason, str) and reason in REFUSAL_CODES else "SWAP-PACKET-INVALID"


def processor_swap_plan(payload: Mapping[str, Any]) -> AdapterResult:
    from simplwin_transaction.swap import SwapPlanError, plan_processor_swap, schema_report

    action = payload.get("action", "plan")
    if not isinstance(action, str) or action not in {"schema", "plan"}:
        raise AdapterInputError("SWAP-UNSUPPORTED-ACTION")
    allowed = {"action"} if action == "schema" else {"action", "source", "packet"}
    if not set(payload) <= allowed or (action == "plan" and not {"source", "packet"} <= set(payload)):
        raise AdapterInputError("SWAP-PACKET-INVALID")
    try:
        report = schema_report() if action == "schema" else plan_processor_swap(payload["source"], payload["packet"])
    except SwapPlanError as exc:
        raise AdapterInputError(str(exc)) from None
    except Exception:
        raise AdapterInputError("SWAP-PACKET-INVALID") from None
    return AdapterResult(True, "schema" if action == "schema" else "offline-plan", report)


DEFAULT_ADAPTERS: dict[str, PortableAdapter] = {
    "processor.diagnostics.snapshot": diagnose_processor_snapshot,
    "processor.route.inspect": inspect_target_route,
    "artifact.lpz.compare": compare_lpz_artifacts,
    "artifact.build.attribute": attribute_build_packages,
    "assets.registry.verify": verify_asset_registry,
    "assets.update.discover": discover_asset_updates,
    "assets.update.candidate": apply_asset_candidate,
    "assets.update.monitor": monitor_asset_updates,
    "assets.retention.manage": manage_asset_retention,
    "catalog.module.query": query_module_catalog,
    "catalog.library.query": query_component_library,
    "catalog.library.import": import_component_library,
    "catalog.stock_symbol.query": query_stock_symbol_catalog,
    "catalog.device.lookup": lookup_device_catalog,
    "catalog.device.refresh": refresh_device_catalog,
    "home.corpus.validate": validate_home_driver_corpus,
    "home.driver.build.package": build_home_package,
    "home.driver.import": home_driver_import,
    "model.device_endpoints": inspect_device_endpoints,
    "module.change.classify": classify_module_asset_change,
    "module.compile.simplsharp.native": compile_native_simplsharp_project,
    "module.diff.simplplus.headers": diff_simplplus_headers,
    "module.preview.simplplus.headers": preview_simplplus_headers,
    "module.package.simplsharp.clz": package_simplsharp_clz,
    "module.upgrade.candidate": upgrade_module_candidate,
    "module.upgrade.impact": inspect_module_upgrade_impact,
    "program.compile.native": compile_native_project,
    "program.config.report": build_program_config_report,
    "program.inputs.inspect": inspect_program_inputs,
    "program.corpus.validate": validate_program_corpus_adapter,
    "program.corpus.query": run_program_corpus_query,
    "program.deploy": deploy_program,
    "program.edit.intent": execute_program_edit_intent,
    "program.edit.device_tree": edit_program_device_tree,
    "program.edit.room_template": edit_program_room_template,
    "program.edit.structured": edit_program_structured,
    "program.edit.timer_profile": edit_program_timer_profile,
    "program.lint": lint_program,
    "program.parse": parse_program,
    "program.render": render_program,
    "program.trace": trace_program,
    "processor.scenario": run_processor_scenario,
    "processor.swap.plan": processor_swap_plan,
    "processor.transaction": run_processor_transaction,
    "project.adopt": adopt_project,
    "project.bootstrap": bootstrap_project,
    "project.resolve": resolve_project,
    "project.doctor": doctor_project,
    "program.modules.preflight": preflight_program_modules,
    "toolchain.ir.prepare": prepare_ir_inputs,
    "toolchain.managed.prepare": prepare_managed_inputs,
    "signal.resolve": resolve_runtime_signal,
}
