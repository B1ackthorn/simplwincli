from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import shutil
import tempfile
from typing import Any, Mapping

from simplwin_assets import AssetRef, AssetStore, canonical_json
from simplwin_assets.models import (
    require_digest,
    require_identifier,
    require_logical_path,
)
from simplwin_catalog import (
    ModuleInterface,
    authoritative_source_name,
    classify_module_change,
    scan_module_source,
)
from simplwin_project import LockedProjectContext, load_locked_project
from smw_parser.bounded_io import MAX_SOURCE_BYTES, read_verified
from smw_parser.module_inline import (
    ModuleIdentityError,
    module_carriage_reasons,
    module_identity_digest,
    module_lookup_key,
)
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.semantic_ir import SemanticProgramIR

from .engine import (
    AuthoringError,
    _new_output_path,
    _finalize_publish,
    _fsync_directory,
    _fsync_staged_tree,
    _safe_artifact_name,
    _write_staged,
)


MODULE_UPGRADE_REQUEST_SCHEMA = "simplwin.module-upgrade-request/v1"
MODULE_UPGRADE_RESULT_SCHEMA = "simplwin.module-upgrade-result/v1"
MODULE_UPGRADE_EVIDENCE_SCHEMA = "simplwin.module-upgrade-evidence/v1"
_ELIGIBLE_CLASSIFICATIONS = frozenset(
    {"content-identical", "implementation-only", "positional-pin-cue-change"}
)
_MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
_MAX_LOCK_ASSETS = 16_384
_MAX_AFFECTED_INSTANCES = 4_096


class ModuleUpgradeError(ValueError):
    """An upgrade request or its immutable input closure is invalid."""


@dataclass(frozen=True)
class ModuleUpgradeRequest:
    project_id: str
    entrypoint: str
    expected_source_sha256: str
    before_lock_sha256: str
    after_lock_sha256: str
    before_module: AssetRef
    after_module: AssetRef
    expected_comparison_sha256: str
    expected_classification: str
    expected_affected_handles: tuple[int, ...]

    def __post_init__(self) -> None:
        require_identifier(self.project_id, "project_id")
        require_logical_path(self.entrypoint)
        require_digest(self.expected_source_sha256, "expected_source_sha256")
        require_digest(self.before_lock_sha256, "before_lock_sha256")
        require_digest(self.after_lock_sha256, "after_lock_sha256")
        require_digest(
            self.expected_comparison_sha256,
            "expected_comparison_sha256",
        )
        if self.expected_classification not in {
            "content-identical",
            "implementation-only",
            "positional-pin-cue-change",
            "migration-required",
            "unverifiable",
        }:
            raise ModuleUpgradeError("expected_classification is unsupported")
        handles = self.expected_affected_handles
        if len(handles) > _MAX_AFFECTED_INSTANCES:
            raise ModuleUpgradeError("expected affected handles exceed the limit")
        if any(
            isinstance(handle, bool) or not isinstance(handle, int) or handle <= 0
            for handle in handles
        ):
            raise ModuleUpgradeError("expected affected handles must be positive integers")
        if tuple(sorted(set(handles))) != handles:
            raise ModuleUpgradeError(
                "expected affected handles must be unique and ascending"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ModuleUpgradeRequest":
        expected = {
            "schema_version",
            "project_id",
            "entrypoint",
            "expected_source_sha256",
            "before_lock_sha256",
            "after_lock_sha256",
            "before_module",
            "after_module",
            "expected_comparison_sha256",
            "expected_classification",
            "expected_affected_handles",
        }
        _exact_keys(value, expected, "module upgrade request")
        if value.get("schema_version") != MODULE_UPGRADE_REQUEST_SCHEMA:
            raise ModuleUpgradeError(
                f"schema_version must be {MODULE_UPGRADE_REQUEST_SCHEMA}"
            )
        handles = value.get("expected_affected_handles")
        if not isinstance(handles, list):
            raise ModuleUpgradeError("expected_affected_handles must be an array")
        return cls(
            project_id=_string(value.get("project_id"), "project_id"),
            entrypoint=_string(value.get("entrypoint"), "entrypoint"),
            expected_source_sha256=_string(
                value.get("expected_source_sha256"),
                "expected_source_sha256",
            ),
            before_lock_sha256=_string(
                value.get("before_lock_sha256"),
                "before_lock_sha256",
            ),
            after_lock_sha256=_string(
                value.get("after_lock_sha256"),
                "after_lock_sha256",
            ),
            before_module=AssetRef.from_dict(
                _mapping(value.get("before_module"), "before_module")
            ),
            after_module=AssetRef.from_dict(
                _mapping(value.get("after_module"), "after_module")
            ),
            expected_comparison_sha256=_string(
                value.get("expected_comparison_sha256"),
                "expected_comparison_sha256",
            ),
            expected_classification=_string(
                value.get("expected_classification"),
                "expected_classification",
            ),
            expected_affected_handles=tuple(handles),
        )

    @classmethod
    def load(cls, path: str | Path) -> "ModuleUpgradeRequest":
        return cls.from_dict(_load_json_document(path, "module upgrade request"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MODULE_UPGRADE_REQUEST_SCHEMA,
            "project_id": self.project_id,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "before_lock_sha256": self.before_lock_sha256,
            "after_lock_sha256": self.after_lock_sha256,
            "before_module": self.before_module.to_dict(),
            "after_module": self.after_module.to_dict(),
            "expected_comparison_sha256": self.expected_comparison_sha256,
            "expected_classification": self.expected_classification,
            "expected_affected_handles": list(self.expected_affected_handles),
        }

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()


@dataclass(frozen=True)
class ModuleUpgradeOutcome:
    success: bool
    source_bytes: bytes
    report: Mapping[str, Any]


@dataclass(frozen=True)
class _PreparedUpgrade:
    request: ModuleUpgradeRequest
    before: LockedProjectContext
    after: LockedProjectContext
    source_bytes: bytes
    source_ir_sha256: str
    module_change: Mapping[str, Any]
    affected_instances: tuple[Mapping[str, Any], ...]
    eligibility_reason: str | None
    compile_result: Any | None
    transaction_id: str | None


def plan_module_upgrade(
    before_manifest: str | Path,
    before_lock: str | Path,
    after_manifest: str | Path,
    after_lock: str | Path,
    asset_store: str | Path,
    request: ModuleUpgradeRequest | str | Path | Mapping[str, Any],
    *,
    project_root: str | Path | None = None,
) -> ModuleUpgradeOutcome:
    """Analyze and build one bounded no-source-change module candidate."""

    prepared = _prepare_module_upgrade(
        before_manifest,
        before_lock,
        after_manifest,
        after_lock,
        asset_store,
        _load_request(request),
        project_root=project_root,
    )
    report = _result_report(prepared, mode="planned")
    return ModuleUpgradeOutcome(
        prepared.eligibility_reason is None,
        prepared.source_bytes,
        report,
    )


def bundle_module_upgrade(
    before_manifest: str | Path,
    before_lock: str | Path,
    after_manifest: str | Path,
    after_lock: str | Path,
    asset_store: str | Path,
    request: ModuleUpgradeRequest | str | Path | Mapping[str, Any],
    output: str | Path,
    *,
    project_root: str | Path | None = None,
) -> ModuleUpgradeOutcome:
    """Atomically publish a new candidate project when the upgrade is eligible."""

    prepared = _prepare_module_upgrade(
        before_manifest,
        before_lock,
        after_manifest,
        after_lock,
        asset_store,
        _load_request(request),
        project_root=project_root,
    )
    if prepared.eligibility_reason is not None:
        return ModuleUpgradeOutcome(
            False,
            prepared.source_bytes,
            _result_report(prepared, mode="planned"),
        )
    destination = Path(output).expanduser().absolute()
    evidence = _workflow_evidence(prepared)
    report = _result_report(
        prepared,
        mode="bundled",
        destination_name=destination.name,
        evidence_sha256=evidence["evidence_sha256"],
    )
    _publish_upgrade_bundle(destination, asset_store, prepared, evidence, report)
    return ModuleUpgradeOutcome(True, prepared.source_bytes, report)


def _load_request(
    value: ModuleUpgradeRequest | str | Path | Mapping[str, Any],
) -> ModuleUpgradeRequest:
    if isinstance(value, ModuleUpgradeRequest):
        return value
    try:
        if isinstance(value, Mapping):
            return ModuleUpgradeRequest.from_dict(value)
        return ModuleUpgradeRequest.load(value)
    except (OSError, ValueError, RuntimeError) as exc:
        raise ModuleUpgradeError(str(exc)) from exc


def _prepare_module_upgrade(
    before_manifest_path: str | Path,
    before_lock_path: str | Path,
    after_manifest_path: str | Path,
    after_lock_path: str | Path,
    asset_store: str | Path,
    request: ModuleUpgradeRequest,
    *,
    project_root: str | Path | None,
    compile_candidate: bool = True,
) -> _PreparedUpgrade:
    before_manifest_document = _bounded_document_path(
        before_manifest_path, "before manifest"
    )
    before_lock_document = _bounded_document_path(before_lock_path, "before lock")
    after_manifest_document = _bounded_document_path(
        after_manifest_path, "after manifest"
    )
    after_lock_document = _bounded_document_path(after_lock_path, "after lock")
    root = (
        Path(project_root).expanduser().absolute()
        if project_root is not None
        else before_manifest_document.parent
    )
    store = AssetStore(asset_store)
    try:
        before = load_locked_project(
            before_manifest_document,
            before_lock_document,
            store,
            root,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
            offline=True,
        )
        after = load_locked_project(
            after_manifest_document,
            after_lock_document,
            store,
            root,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
            offline=True,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise ModuleUpgradeError(str(exc)) from exc
    _validate_lock_transition(before, after, request)

    source_path = before.sources[request.entrypoint]
    try:
        source_size = source_path.stat().st_size
        source_bytes = read_verified(
            source_path,
            expected_bytes=source_size,
            expected_sha256=request.expected_source_sha256,
            maximum=MAX_SOURCE_BYTES,
        )
    except (OSError, ValueError) as exc:
        raise ModuleUpgradeError("locked source cannot be read safely") from exc
    program, semantic_ir = _parse_program_bytes(source_bytes, request.entrypoint)

    change = classify_module_change(
        store,
        before_asset_id=request.before_module.asset_id,
        before_version=request.before_module.version,
        after_asset_id=request.after_module.asset_id,
        after_version=request.after_module.version,
    ).to_dict()
    if change["comparison_sha256"] != request.expected_comparison_sha256:
        raise ModuleUpgradeError("module comparison identity disagrees")
    if change["classification"] != request.expected_classification:
        raise ModuleUpgradeError("module comparison classification disagrees")

    before_descriptor = before.descriptors[
        (request.before_module.asset_id, request.before_module.version)
    ]
    after_descriptor = after.descriptors[
        (request.after_module.asset_id, request.after_module.version)
    ]
    before_payload = _read_asset_payload(
        before.blobs[(before_descriptor.asset_id, before_descriptor.version)],
        before_descriptor.size,
        before_descriptor.sha256,
    )
    after_payload = _read_asset_payload(
        after.blobs[(after_descriptor.asset_id, after_descriptor.version)],
        after_descriptor.size,
        after_descriptor.sha256,
    )
    before_source_name = authoritative_source_name(before_descriptor)
    after_source_name = authoritative_source_name(after_descriptor)
    before_interface = _scan_payload(before_payload, before_source_name)
    after_interface = _scan_payload(after_payload, after_source_name)
    target_identity = _umc_lookup_stem(before_source_name)
    if target_identity is None:
        raise ModuleUpgradeError("before module has no addressable UMC filename")

    target_symbols = tuple(
        symbol
        for symbol in program.symbols.values()
        if symbol.smc == 155
        and _umc_lookup_stem(symbol.name) == target_identity
    )
    observed_handles = tuple(sorted(symbol.handle for symbol in target_symbols))
    if observed_handles != request.expected_affected_handles:
        raise ModuleUpgradeError("affected module handles disagree with the request")
    ir_symbols = {symbol.handle: symbol for symbol in semantic_ir.symbols}
    affected = tuple(
        _affected_instance(symbol, ir_symbols[symbol.handle], program)
        for symbol in sorted(target_symbols, key=lambda item: item.handle)
    )

    reason = _eligibility_reason(
        change,
        before_interface,
        after_interface,
        program,
        target_identity,
        target_symbols,
    )
    if reason is not None or not compile_candidate:
        return _PreparedUpgrade(
            request,
            before,
            after,
            source_bytes,
            semantic_ir.model_sha256,
            change,
            affected,
            reason,
            None,
            None,
        )

    try:
        from simpl_compiler.project_build import compile_locked_project

        compile_result = compile_locked_project(
            after_manifest_document,
            after_lock_document,
            store.root,
            project_root=root,
            offline=True,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise ModuleUpgradeError(
            "after-lock candidate failed mandatory native build"
        ) from exc
    _verify_compile_result(compile_result, after, request)
    transaction_core = {
        "schema_version": "simplwin.module-upgrade-transaction/v1",
        "request_sha256": request.sha256,
        "before_project_sha256": before.lock.project_sha256,
        "after_project_sha256": after.lock.project_sha256,
        "before_lock_sha256": before.lock.sha256,
        "after_lock_sha256": after.lock.sha256,
        "source_sha256": request.expected_source_sha256,
        "source_semantic_ir_sha256": semantic_ir.model_sha256,
        "module_comparison_sha256": change["comparison_sha256"],
        "affected_instances": [dict(item) for item in affected],
        "build_graph_key": compile_result.report["build_graph"]["key"],
        "artifacts": [dict(item) for item in compile_result.report["artifacts"]],
    }
    transaction_id = sha256(canonical_json(transaction_core)).hexdigest()
    return _PreparedUpgrade(
        request,
        before,
        after,
        source_bytes,
        semantic_ir.model_sha256,
        change,
        affected,
        None,
        compile_result,
        transaction_id,
    )


def _validate_lock_transition(
    before: LockedProjectContext,
    after: LockedProjectContext,
    request: ModuleUpgradeRequest,
) -> None:
    if len(before.lock.assets) > _MAX_LOCK_ASSETS or len(after.lock.assets) > _MAX_LOCK_ASSETS:
        raise ModuleUpgradeError("project lock asset count exceeds the upgrade limit")
    if len(before.manifest.entrypoints) != 1 or len(after.manifest.entrypoints) != 1:
        raise ModuleUpgradeError("module upgrade supports exactly one entrypoint")
    if any(selector.channel is not None for selector in (*before.manifest.snapshots, *after.manifest.snapshots)):
        raise ModuleUpgradeError("module upgrade requires version-pinned snapshots")
    if before.lock.project_id != request.project_id or after.lock.project_id != request.project_id:
        raise ModuleUpgradeError("project_id disagrees with the upgrade request")
    if before.lock.sha256 != request.before_lock_sha256:
        raise ModuleUpgradeError("before lock identity disagrees")
    if after.lock.sha256 != request.after_lock_sha256:
        raise ModuleUpgradeError("after lock identity disagrees")
    if before.lock.sha256 == after.lock.sha256:
        raise ModuleUpgradeError("before and after locks must be distinct")
    if before.manifest.entrypoints != after.manifest.entrypoints or before.manifest.entrypoints != (request.entrypoint,):
        raise ModuleUpgradeError("project entrypoints disagree")
    if before.lock.source_digests != after.lock.source_digests:
        raise ModuleUpgradeError("source closure changed across the module upgrade")
    if before.lock.source_digests.get(request.entrypoint) != request.expected_source_sha256:
        raise ModuleUpgradeError("source identity disagrees with the upgrade request")
    left_manifest = before.manifest.to_dict()
    right_manifest = after.manifest.to_dict()
    for key in ("asset_snapshots", "overrides"):
        left_manifest.pop(key)
        right_manifest.pop(key)
    if left_manifest != right_manifest:
        raise ModuleUpgradeError(
            "project manifests drift outside snapshots/overrides"
        )
    before_assets = set(before.lock.assets)
    after_assets = set(after.lock.assets)
    if before_assets - after_assets != {request.before_module}:
        raise ModuleUpgradeError("before lock has undeclared asset removals")
    if after_assets - before_assets != {request.after_module}:
        raise ModuleUpgradeError("after lock has undeclared asset additions")
    if request.before_module == request.after_module:
        raise ModuleUpgradeError("module transition must change the asset reference")


def _eligibility_reason(
    change: Mapping[str, Any],
    before_interface: ModuleInterface | None,
    after_interface: ModuleInterface | None,
    program: Program,
    target_identity: str,
    target_symbols: tuple[Any, ...],
) -> str | None:
    if change["classification"] not in _ELIGIBLE_CLASSIFICATIONS:
        return "classification-not-eligible"
    if before_interface is None or after_interface is None:
        return "interface-unverifiable"
    if not before_interface.complete or not after_interface.complete:
        return "interface-incomplete"
    if before_interface.format != "umc" or after_interface.format != "umc":
        return "format-not-eligible"
    if not before_interface.fixed_shape or not after_interface.fixed_shape:
        return "variable-shape-not-eligible"
    if not target_symbols:
        return "module-not-used"
    if any(
        symbol.smc == 155
        and _umc_lookup_stem(symbol.name) != target_identity
        for symbol in program.symbols.values()
    ):
        return "other-module-carrier-present"
    for symbol in target_symbols:
        if module_carriage_reasons(symbol, program):
            return "carrier-incompatible"
        if _declared_count(symbol, "n1I") != len(before_interface.input_pins):
            return "carrier-interface-count-mismatch"
        if _declared_count(symbol, "n1O") != len(before_interface.output_pins):
            return "carrier-interface-count-mismatch"
        if _declared_count(symbol, "mP") != len(before_interface.parameters):
            return "carrier-interface-count-mismatch"
        for pin in before_interface.input_pins:
            signal = program.signals.get(symbol.inputs.get(pin.index, -1))
            if signal is None or signal.sig_type != pin.signal_type:
                return "carrier-interface-type-mismatch"
        for pin in before_interface.output_pins:
            signal = program.signals.get(symbol.outputs.get(pin.index, -1))
            if signal is None or signal.sig_type != pin.signal_type:
                return "carrier-interface-type-mismatch"
    return None


def _affected_instance(symbol: Any, ir_symbol: Any, program: Program) -> dict[str, Any]:
    binding_core = {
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
    return {
        "symbol_handle": symbol.handle,
        "parent_handle": symbol.parent,
        "module_identity_sha256": module_identity_digest(symbol.name),
        "input_count": len(ir_symbol.inputs),
        "output_count": len(ir_symbol.outputs),
        "parameter_count": len(ir_symbol.parameters),
        "binding_sha256": sha256(canonical_json(binding_core)).hexdigest(),
    }


def _declared_count(symbol: Any, key: str) -> int | None:
    raw = symbol.extras.get(key)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def _result_report(
    prepared: _PreparedUpgrade,
    *,
    mode: str,
    destination_name: str | None = None,
    evidence_sha256: str | None = None,
) -> dict[str, Any]:
    success = prepared.eligibility_reason is None
    build = _build_summary(prepared.compile_result) if success else None
    publication = {
        "performed": mode == "bundled",
        "output_name": destination_name,
        "source_replaced": False,
        "channel_promoted": False,
    }
    report: dict[str, Any] = {
        "schema_version": MODULE_UPGRADE_RESULT_SCHEMA,
        "success": success,
        "mode": mode,
        "result_kind": (
            "candidate-ready" if success else str(prepared.eligibility_reason)
        ),
        "transaction_id": prepared.transaction_id,
        "request_sha256": prepared.request.sha256,
        "project": {
            "project_id": prepared.request.project_id,
            "entrypoint": prepared.request.entrypoint,
            "before_project_sha256": prepared.before.lock.project_sha256,
            "after_project_sha256": prepared.after.lock.project_sha256,
            "before_lock_sha256": prepared.before.lock.sha256,
            "after_lock_sha256": prepared.after.lock.sha256,
            "source_sha256": prepared.request.expected_source_sha256,
            "source_semantic_ir_sha256": prepared.source_ir_sha256,
        },
        "module_change": dict(prepared.module_change),
        "affected_instances": [dict(item) for item in prepared.affected_instances],
        "build": build,
        "validation": {
            "before_lock": "passed",
            "after_lock": "passed",
            "single_declared_asset_transition": "passed",
            "source_unchanged": "passed",
            "affected_instance_precondition": "passed",
            "native_build": "passed" if success else "not-run",
        },
        "claims": {
            "source_rewritten": False,
            "donor_program_consulted": False,
            "behavioral_equivalence_proven": False,
            "runtime_equivalence_proven": False,
            "automatic_promotion_allowed": False,
        },
        "publication": publication,
        "remaining_gates": ["runtime-behavior-not-checked"],
    }
    if mode == "bundled":
        report["bundle"] = {
            "root_name": destination_name,
            "manifest_path": "simplwin.project.json",
            "lock_path": "simplwin.lock.json",
            "source_path": prepared.request.entrypoint,
            "artifacts_directory": "artifacts",
            "compile_result_path": "artifacts/compile-result.json",
            "request_path": "upgrade-input/upgrade-request.json",
            "before_manifest_path": "upgrade-input/before-project.json",
            "before_lock_path": "upgrade-input/before-lock.json",
            "evidence_path": "workflow-evidence.json",
            "evidence_sha256": evidence_sha256,
            "artifact_filenames": sorted(prepared.compile_result.artifacts),
        }
    return report


def _build_summary(compile_result: Any) -> dict[str, Any]:
    report = compile_result.report
    compiler = report["compiler"]
    return {
        "provider": report["provider"],
        "lock_sha256": report["project"]["lock_sha256"],
        "source_sha256": report["project"]["source_sha256"],
        "semantic_ir_sha256": compiler["semantic_ir"]["model_sha256"],
        "closure_ledger_sha256": compiler["whole_document_closure"][
            "ledger_sha256"
        ],
        "build_graph_key": report["build_graph"]["key"],
        "artifacts": [dict(item) for item in report["artifacts"]],
    }


def _workflow_evidence(prepared: _PreparedUpgrade) -> dict[str, Any]:
    build = _build_summary(prepared.compile_result)
    core = {
        "schema_version": MODULE_UPGRADE_EVIDENCE_SCHEMA,
        "request_sha256": prepared.request.sha256,
        "transaction_id": prepared.transaction_id,
        "before": {
            "project_sha256": prepared.before.lock.project_sha256,
            "lock_sha256": prepared.before.lock.sha256,
            "module": prepared.request.before_module.to_dict(),
        },
        "after": {
            "project_sha256": prepared.after.lock.project_sha256,
            "lock_sha256": prepared.after.lock.sha256,
            "module": prepared.request.after_module.to_dict(),
        },
        "source": {
            "entrypoint": prepared.request.entrypoint,
            "sha256": prepared.request.expected_source_sha256,
            "semantic_ir_sha256": prepared.source_ir_sha256,
            "rewritten": False,
        },
        "module_comparison_sha256": prepared.module_change["comparison_sha256"],
        "classification": prepared.module_change["classification"],
        "affected_instances": [dict(item) for item in prepared.affected_instances],
        "build": build,
        "claims": {
            "donor_program_consulted": False,
            "behavioral_equivalence_proven": False,
            "runtime_equivalence_proven": False,
            "automatic_promotion_allowed": False,
        },
    }
    return {
        **core,
        "evidence_sha256": sha256(canonical_json(core)).hexdigest(),
    }


def _verify_compile_result(
    compile_result: Any,
    after: LockedProjectContext,
    request: ModuleUpgradeRequest,
) -> None:
    report = compile_result.report
    if report.get("success") is not True or report.get("provider") != "cleanroom-native":
        raise ModuleUpgradeError("candidate native build did not report success")
    project = report.get("project", {})
    if (
        project.get("lock_sha256") != after.lock.sha256
        or project.get("source_sha256") != request.expected_source_sha256
    ):
        raise ModuleUpgradeError("candidate build identity disagrees")
    expected = {item["name"]: item for item in report.get("artifacts", [])}
    if set(expected) != set(compile_result.artifacts) or not expected:
        raise ModuleUpgradeError("candidate artifact set disagrees")
    for name, payload in compile_result.artifacts.items():
        item = expected[name]
        if item["bytes"] != len(payload) or item["sha256"] != sha256(payload).hexdigest():
            raise ModuleUpgradeError("candidate artifact digest disagrees")


def _publish_upgrade_bundle(
    destination: Path,
    asset_store: str | Path,
    prepared: _PreparedUpgrade,
    evidence: Mapping[str, Any],
    result: Mapping[str, Any],
) -> None:
    try:
        destination = _new_output_path(destination, "bundle output must be a new directory in an existing non-symlink directory")
    except AuthoringError as exc:
        raise ModuleUpgradeError(str(exc)) from exc
    parent = destination.parent
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=parent))
    try:
        _stage_upgrade_bundle(staging, asset_store, prepared, evidence, result)
        _fsync_staged_tree(staging)
        _finalize_publish(staging, destination)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    _fsync_directory(parent)


def _stage_upgrade_bundle(
    staging: Path,
    asset_store: str | Path,
    prepared: _PreparedUpgrade,
    evidence: Mapping[str, Any],
    result: Mapping[str, Any],
) -> None:
    compile_result = prepared.compile_result
    entrypoint_parts = PurePosixPath(prepared.request.entrypoint).parts
    _write_staged(
        staging,
        ("simplwin.project.json",),
        canonical_json(prepared.after.manifest.to_dict()),
    )
    _write_staged(
        staging,
        ("simplwin.lock.json",),
        canonical_json(prepared.after.lock.to_dict()),
    )
    _write_staged(staging, entrypoint_parts, prepared.source_bytes)
    compile_result.restore_file_time(staging.joinpath(*entrypoint_parts[:-1]), entrypoint_parts[-1])
    _write_staged(
        staging,
        ("upgrade-input", "before-project.json"),
        canonical_json(prepared.before.manifest.to_dict()),
    )
    _write_staged(
        staging,
        ("upgrade-input", "before-lock.json"),
        canonical_json(prepared.before.lock.to_dict()),
    )
    _write_staged(
        staging,
        ("upgrade-input", "upgrade-request.json"),
        canonical_json(prepared.request.to_dict()),
    )
    for name, payload in compile_result.artifacts.items():
        _write_staged(staging, ("artifacts", _safe_artifact_name(name)), payload)
        compile_result.restore_file_time(staging / "artifacts", name)
    _write_staged(
        staging,
        ("artifacts", "compile-result.json"),
        canonical_json(_deterministic_compile_report(compile_result)),
    )
    _write_staged(
        staging,
        ("workflow-evidence.json",),
        canonical_json(dict(evidence)),
    )
    _write_staged(
        staging,
        ("module-upgrade-result.json",),
        canonical_json(dict(result)),
    )
    try:
        reloaded = load_locked_project(
            staging / "simplwin.project.json",
            staging / "simplwin.lock.json",
            AssetStore(asset_store),
            staging,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
            offline=True,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise ModuleUpgradeError("staged upgrade bundle failed lock validation") from exc
    source = reloaded.sources.get(prepared.request.entrypoint)
    if source is None or source.read_bytes() != prepared.source_bytes:
        raise ModuleUpgradeError("staged upgrade source disagrees")
    for item in compile_result.report["artifacts"]:
        payload = (staging / "artifacts" / item["name"]).read_bytes()
        if len(payload) != item["bytes"] or sha256(payload).hexdigest() != item["sha256"]:
            raise ModuleUpgradeError("staged upgrade artifact disagrees")


def _deterministic_compile_report(compile_result: Any) -> dict[str, Any]:
    """Remove process-observation timing from the persisted build attestation."""

    report = deepcopy(dict(compile_result.report))
    compiler = report.get("compiler")
    if isinstance(compiler, dict):
        compiler.pop("timing", None)
    return report


def _parse_program_bytes(payload: bytes, logical_name: str) -> tuple[Program, SemanticProgramIR]:
    with tempfile.TemporaryDirectory(prefix="simplwin-upgrade-source-") as raw:
        path = Path(raw) / PurePosixPath(logical_name).name
        path.write_bytes(payload)
        try:
            document = RawDocument.parse(path)
            if document.to_bytes() != payload:
                raise ModuleUpgradeError("source does not round-trip exactly")
            program = Program.from_raw(document, path=logical_name)
            semantic_ir = SemanticProgramIR.from_program(program)
        except (OSError, ValueError, RuntimeError) as exc:
            raise ModuleUpgradeError("source is not a strict semantic SMW") from exc
    return program, semantic_ir


def _scan_payload(payload: bytes, logical_path: str) -> ModuleInterface | None:
    suffix = PurePosixPath(logical_path).suffix
    with tempfile.TemporaryDirectory(prefix="simplwin-upgrade-module-") as raw:
        path = Path(raw) / f"module{suffix}"
        path.write_bytes(payload)
        try:
            return scan_module_source(path, format_hint=logical_path)
        except (OSError, UnicodeError, ValueError, RuntimeError):
            return None


def _umc_lookup_stem(value: str) -> str | None:
    """Exact filename stem for a UMC carrier; internal display names never enter."""

    try:
        key = module_lookup_key(value)
    except ModuleIdentityError:
        return None
    return key.stem if key.source_format in {"", "umc"} else None


def _read_asset_payload(path: Path, size: int, digest: str) -> bytes:
    try:
        return read_verified(
            path,
            expected_bytes=size,
            expected_sha256=digest,
            maximum=_MAX_DOCUMENT_BYTES,
        )
    except (OSError, ValueError) as exc:
        raise ModuleUpgradeError("module asset cannot be read safely") from exc


def _bounded_document_path(path: str | Path, label: str) -> Path:
    candidate = Path(path).expanduser().absolute()
    try:
        if (
            candidate.is_symlink()
            or not candidate.is_file()
            or candidate.stat().st_size > _MAX_DOCUMENT_BYTES
        ):
            raise ModuleUpgradeError(
                f"{label} must be a bounded regular non-symlink file"
            )
    except OSError as exc:
        raise ModuleUpgradeError(f"{label} is unavailable") from exc
    return candidate


def _load_json_document(path: str | Path, label: str) -> Mapping[str, Any]:
    candidate = _bounded_document_path(path, label)

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ModuleUpgradeError(f"{label} contains duplicate key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ModuleUpgradeError(f"{label} contains invalid JSON constant {value}")

    try:
        value = json.loads(
            candidate.read_bytes(),
            object_pairs_hook=unique,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ModuleUpgradeError(f"{label} is invalid JSON") from exc
    return _mapping(value, label)


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ModuleUpgradeError(f"{label} must be an object with string keys")
    return value


def _string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ModuleUpgradeError(f"{label} must be a string")
    return value


def _exact_keys(value: Mapping[str, Any], expected: set[str], label: str) -> None:
    if set(value) != expected:
        raise ModuleUpgradeError(
            f"{label} keys disagree; missing={sorted(expected - set(value))}, "
            f"extra={sorted(set(value) - expected)}"
        )
