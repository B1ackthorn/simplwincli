from __future__ import annotations

from dataclasses import dataclass, replace
import errno
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
from typing import Any, Callable, Mapping, Sequence

from simpl_compiler.device_symbol_lock import (
    DeviceSymbolLibraryError,
    DeviceSymbolLibrarySelector,
    resolve_device_symbol_library,
)
from simpl_compiler.encoder_support import (
    stock_symbol_encoder_support,
    stock_symbol_policy_encoder_support,
    validate_duration_literal,
)
from simpl_compiler.splus_expectation import RESERVED_ROOT_HANDLES
from simpl_compiler.splus_interface import (
    SPlusInterfaceError,
    load_locked_interfaces,
    resolve_locked_interface,
)
from simpl_compiler.splus_library import (
    SPlusLibraryError,
    SimplSharpLock,
    resolve_locked_container,
)
from simpl_compiler.splus_translate import decode_module_source, scan_simplsharp_libraries
from simpl_compiler.splus_ush import UshError, parse_ush
from simplwin_assets import AssetStore, canonical_json
from simplwin_catalog import (
    CatalogResolver,
    ModuleInterface,
    authoritative_source_name,
)
from simplwin_catalog.catalog import is_library_simplplus
from simplwin_catalog.stock_symbols import (
    StockSymbolCatalogResolver,
    StockSymbolEntry,
    StockSymbolEntryV2,
)
from simplwin_fsio import canonical_directory, sync_dir
from simplwin_fsio import publish_new as _rename_noreplace
from simplwin_project import LockedProjectContext, ProjectResolver, load_locked_project
from smw_parser.bounded_io import read_verified
from smw_parser.module_inline import (
    MAX_MODULE_SOURCE_BYTES,
    RESERVED_SIGNAL_NAMES,
    module_editor_hierarchy_issues,
    reserved_node_handles,
    reserved_signal_role,
)
from smw_parser.parse_smw import Program, RawBlock, RawDocument
from smw_parser.roundtrip_lint import RoundtripError, require_roundtrip, require_splus_filenames
from smw_parser.pin_safety import PinShapeError, require_pin_within_shape
from smw_parser.semantic_ir import SemanticIRError, SemanticProgramIR
from smw_parser.splus_interface_lint import (
    SPlusFixedInterface,
    SPlusFixedInterfaceError,
    fixed_splus_interface,
)

from .contracts import (
    EDIT_RESULT_SCHEMA,
    EDIT_RESULT_SCHEMA_V2,
    EDIT_RESULT_SCHEMA_V3,
    EDIT_RESULT_SCHEMA_V4,
    EDIT_RESULT_SCHEMA_V5,
    EDIT_RESULT_SCHEMA_V6,
    EDIT_RESULT_SCHEMA_V7,
    EDIT_RESULT_SCHEMA_V10,
    EDIT_RESULT_SCHEMA_V11,
    WORKFLOW_EVIDENCE_SCHEMA,
    WORKFLOW_EVIDENCE_SCHEMA_V2,
    WORKFLOW_EVIDENCE_SCHEMA_V4,
    WORKFLOW_EVIDENCE_SCHEMA_V5,
    WORKFLOW_EVIDENCE_SCHEMA_V6,
    WORKFLOW_EVIDENCE_SCHEMA_V7,
    WORKFLOW_EVIDENCE_SCHEMA_V10,
    WORKFLOW_EVIDENCE_SCHEMA_V11,
    AuthoringContractError,
    EditPlan,
    EditPlanV2,
    EditPlanV3,
    EditPlanV4,
    EditPlanV5,
    EditPlanV6,
    EditPlanV7,
    EditPlanV8,
    EditPlanV9,
    EditPlanV10,
    EditPlanV11,
    EditPlanV12,
    EditPlanV13,
    EditPlanV14,
    InsertModuleOperation,
    InsertStockSymbolOperation,
    InsertStockSymbolOperationV3,
    edit_plan_from_dict,
    load_edit_plan,
)
from .device_pin import (
    DevicePinContractError,
    device_instance_type_agreement,
    device_pin_contract,
)
from .expandable_device_pin import (
    ExpandableDevicePinContractError,
    expandable_device_pin_contract,
    expandable_instance_type_agreement,
)
from .module_pin import (
    ModulePinContractError,
    module_instance_type_agreement,
    module_pin_contract,
    module_query_identity,
    resolve_locked_module_interface,
    validate_module_instance_carriage,
)
from .module_insertion import (
    ModuleInsertionShape, library_simplplus_insertion, module_insertion_shape, official_macro_insertion,
)
from .parameter_domains import (
    RESERVED_MODULE_PARAMETER_REFERENCE_CUE,
    ParameterDomainError,
    decode_domain_literal,
    encode_byte_sequence,
    parse_new_byte_sequence,
)
from .stock_retype import (
    StockRetypeError,
    validate_retype_contract,
)
from .semantic import (
    SEMANTIC_SCHEMA,
    SemanticDeltaError,
    compute_semantic_delta,
    semantic_entity_sha256,
    semantic_facts,
    validate_delta_against_operations,
    validate_removal_delta,
    validate_rebind_delta,
    validate_composite_chain,
)


class AuthoringError(ValueError):
    pass


_CHILD_FIELD = re.compile(r"C[1-9][0-9]*")


@dataclass(frozen=True)
class EditOutcome:
    source_bytes: bytes
    report: Mapping[str, Any]


@dataclass(frozen=True)
class _BoundSignal:
    signal_id: str
    handle: int
    name: str
    signal_type: str
    created: bool
    constant: bool = False


@dataclass(frozen=True)
class _ResolvedOperation:
    operation_id: str
    handle: int
    parent_handle: int
    filename: str
    comment: str
    interface: ModuleInterface
    role: str
    asset_id: str
    asset_version: str
    asset_sha256: str
    input_handles: Mapping[int, int]
    output_handles: Mapping[int, int]
    parameter_values: Mapping[int, str]
    insertion_shape: ModuleInsertionShape


@dataclass(frozen=True)
class _ResolvedStockOperation:
    operation_id: str
    handle: int
    parent_handle: int
    comment: str
    entry: StockSymbolEntry | StockSymbolEntryV2
    role: str
    asset_id: str
    asset_version: str
    asset_sha256: str
    input_handles: Mapping[int, int]
    output_handles: Mapping[int, int]


@dataclass(frozen=True)
class _ResolvedSimplPlusOperation:
    operation_id: str
    handle: int
    parent_handle: int
    filename: str
    comment: str
    interface: SPlusFixedInterface
    role: str
    asset_id: str
    asset_version: str
    usp_sha256: str
    ush_sha256: str
    library_name: str
    container_filename: str
    container_sha256: str
    input_handles: Mapping[int, int]
    output_handles: Mapping[int, int]
    parameter_values: Mapping[int, str]
    untouched_raw_block_ledger_sha256: str


@dataclass(frozen=True)
class _ResolvedStockOperationV3(_ResolvedStockOperation):
    """Keep dummy outputs in the materialized pin map and track them separately for exclusivity checks."""

    dummy_output_handles: Mapping[int, int]
    parameter_values: Mapping[int, str]


@dataclass(frozen=True)
class _ResolvedRemovalV4:
    operation_id: str
    handle: int
    parent_handle: int
    entry: StockSymbolEntry | StockSymbolEntryV2
    role: str
    asset_id: str
    asset_version: str
    asset_sha256: str
    symbol_semantic_sha256: str
    input_handles: Mapping[int, int]
    output_handles: Mapping[int, int]
    deleted_signals: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class _ResolvedPinRebind:
    operation_id: str
    handle: int
    parent_handle: int
    symbol_code: int
    symbol_semantic_sha256: str
    direction: str
    pin: int
    cue: str
    before_signal_handle: int
    after_signal_handle: int
    current_signal: dict[str, Any]
    replacement_signal: dict[str, Any]
    created_signal: dict[str, Any] | None
    deleted_signal: dict[str, Any] | None


@dataclass(frozen=True)
class _ResolvedParameterEdit:
    operation_id: str
    handle: int
    parent_handle: int
    symbol_code: int
    symbol_semantic_sha256: str
    parameter: int
    cue: str
    current: dict[str, Any]
    replacement: dict[str, Any]


_ResolvedOperationV2 = (
    _ResolvedOperation | _ResolvedStockOperation | _ResolvedSimplPlusOperation
)


@dataclass(frozen=True)
class _PreparedCandidate:
    """Plan, apply and bundle share the same candidate build. A deferred composition also carries its terminal lock."""

    context: LockedProjectContext
    plan: (
        EditPlan
        | EditPlanV2
        | EditPlanV3
        | EditPlanV4
        | EditPlanV5
        | EditPlanV6
        | EditPlanV7
        | EditPlanV8
        | EditPlanV9
        | EditPlanV10
        | EditPlanV11
        | EditPlanV12
        | EditPlanV13
    )
    candidate_source: bytes
    proposed_sha256: str
    build: "_CandidateBuild | None"
    created_signals: tuple[dict[str, Any], ...]
    deleted_signals: tuple[dict[str, Any], ...]
    operation_evidence: tuple[dict[str, Any], ...]
    semantic_report: Mapping[str, Any]
    transaction_id: str
    chain_lock: Any | None = None


def _load_edit_plan(
    edit_plan: EditPlan
    | EditPlanV2
    | EditPlanV3
    | EditPlanV4
    | EditPlanV5
    | EditPlanV6
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
    | EditPlanV13
    | str
    | Path
    | Mapping[str, Any],
) -> (
    EditPlan
    | EditPlanV2
    | EditPlanV3
    | EditPlanV4
    | EditPlanV5
    | EditPlanV6
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
    | EditPlanV13
):
    if isinstance(
        edit_plan,
        (
            EditPlan,
            EditPlanV2,
            EditPlanV3,
            EditPlanV4,
            EditPlanV5,
            EditPlanV6,
            EditPlanV7,
            EditPlanV8,
            EditPlanV9,
            EditPlanV10,
            EditPlanV11,
            EditPlanV12,
            EditPlanV13,
            EditPlanV14,
        ),
    ):
        return edit_plan
    try:
        if isinstance(edit_plan, Mapping):
            return edit_plan_from_dict(edit_plan)
        return load_edit_plan(edit_plan)
    except (OSError, AuthoringContractError) as exc:
        raise AuthoringError(str(exc)) from exc


def plan_edit(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlan
    | EditPlanV2
    | EditPlanV3
    | EditPlanV4
    | EditPlanV5
    | EditPlanV6
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
    | EditPlanV13
    | str
    | Path
    | Mapping[str, Any],
    *,
    project_root: str | Path | None = None,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> EditOutcome:
    loaded = _load_edit_plan(edit_plan)
    prepared = _prepare_candidate(
        manifest_path,
        lock_path,
        asset_store,
        loaded,
        project_root=project_root,
        device_symbol_search_roots=device_symbol_search_roots,
    )
    if isinstance(loaded, EditPlanV11):
        report = _planned_report_v11(prepared)
    elif isinstance(loaded, EditPlanV10):
        report = _planned_report_v10(prepared)
    elif isinstance(loaded, EditPlanV7):
        report = _planned_report_v7(prepared)
    elif isinstance(loaded, EditPlanV6):
        report = _planned_report_v6(prepared)
    elif isinstance(loaded, EditPlanV5):
        report = _planned_report_v5(prepared)
    elif isinstance(loaded, EditPlanV4):
        report = _planned_report_v4(prepared)
    elif isinstance(loaded, EditPlanV3):
        report = _planned_report_v3(prepared)
    elif isinstance(loaded, EditPlanV2):
        report = _planned_report_v2(prepared)
    else:
        report = _planned_report(prepared)
    return EditOutcome(prepared.candidate_source, report)


@dataclass(frozen=True)
class _LoadedSource:
    context: LockedProjectContext
    store: AssetStore
    document: RawDocument
    program: Program
    source_bytes: bytes
    before_ir: SemanticProgramIR
    header_smvr: str | None


def _load_locked_source(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    *,
    project_id: str,
    entrypoint: str,
    expected_lock_sha256: str,
    expected_source_sha256: str,
    expected_semantic_ir_sha256: str | None,
    project_root: str | Path | None = None,
) -> _LoadedSource:
    manifest_document = Path(manifest_path).expanduser().absolute()
    root = (
        Path(project_root).expanduser().absolute()
        if project_root is not None
        else manifest_document.parent
    )
    store = AssetStore(asset_store)
    try:
        context = load_locked_project(
            manifest_document,
            Path(lock_path).expanduser().absolute(),
            store,
            root,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
        )
    except ValueError as exc:
        raise AuthoringError(str(exc)) from exc
    if len(context.manifest.entrypoints) != 1:
        raise AuthoringError(
            "bounded authoring profile supports exactly one SMW entrypoint"
        )
    if context.lock.project_id != project_id:
        raise AuthoringError("edit plan project_id disagrees with locked project")
    if context.lock.sha256 != expected_lock_sha256:
        raise AuthoringError("edit plan expected_lock_sha256 disagrees")
    if entrypoint not in context.sources:
        raise AuthoringError("edit plan entrypoint is absent from the project lock")
    if context.lock.source_digests.get(entrypoint) != expected_source_sha256:
        raise AuthoringError("edit plan expected_source_sha256 disagrees")

    source = context.sources[entrypoint]
    source_bytes = source.read_bytes()
    if sha256(source_bytes).hexdigest() != expected_source_sha256:
        raise AuthoringError("entrypoint changed after locked-project validation")
    try:
        document = RawDocument.parse(source)
    except (OSError, ValueError) as exc:
        raise AuthoringError(f"entrypoint is not a strict editable SMW: {exc}") from exc
    if document.to_bytes() != source_bytes:
        raise AuthoringError("entrypoint does not pass byte-faithful round trip")
    before = Program.from_raw(document, path=entrypoint)
    _validate_editable_document(document, before)

    try:
        before_ir = SemanticProgramIR.from_program(before)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"source is not expressible as semantic-program/v1: {exc}"
        ) from exc
    if before_ir.source_sha256 != expected_source_sha256:
        raise AuthoringError(
            "source semantic IR digest disagrees with the pinned source"
        )
    if (
        expected_semantic_ir_sha256 is not None
        and expected_semantic_ir_sha256 != before_ir.model_sha256
    ):
        raise AuthoringError(
            "edit plan expected_semantic_ir_sha256 disagrees with the derived source IR"
        )

    header_smvr = before.header.get("SmVr")
    return _LoadedSource(
        context=context,
        store=store,
        document=document,
        program=before,
        source_bytes=source_bytes,
        before_ir=before_ir,
        header_smvr=header_smvr,
    )


def _prepare_candidate(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlan
    | EditPlanV2
    | EditPlanV3
    | EditPlanV4
    | EditPlanV5
    | EditPlanV6
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
    | EditPlanV13,
    *,
    project_root: str | Path | None = None,
    native_build: bool = True,
    allow_composite: bool = True,
    device_symbol_search_roots: Sequence[str | Path] = (),
    managed_lock_path: str | Path | None = None,
    interface_search_roots: Sequence[str | Path] = (),
    donor_programs: Sequence[str | Path] = (),
) -> _PreparedCandidate:
    plan = edit_plan
    loaded = _load_locked_source(
        manifest_path,
        lock_path,
        asset_store,
        project_id=plan.project_id,
        entrypoint=plan.entrypoint,
        expected_lock_sha256=plan.expected_lock_sha256,
        expected_source_sha256=plan.expected_source_sha256,
        expected_semantic_ir_sha256=plan.expected_semantic_ir_sha256,
        project_root=project_root,
    )
    context = loaded.context
    store = loaded.store
    document = loaded.document
    before = loaded.program
    source_bytes = loaded.source_bytes
    before_ir = loaded.before_ir
    header_smvr = loaded.header_smvr

    if isinstance(plan, EditPlanV6):
        if not allow_composite:
            raise AuthoringError("recursive edit v6 composition is prohibited")
        return _prepare_composite_v6(
            context,
            store,
            plan,
            source_bytes,
            before_ir,
            native_build=native_build,
            device_symbol_search_roots=device_symbol_search_roots,
        )

    if isinstance(plan, EditPlanV14):
        from .device_tree import prepare_device_tree_v14

        return prepare_device_tree_v14(
            context,
            store,
            plan,
            source_bytes,
            document,
            before_ir,
            native_build=native_build,
            donor_programs=donor_programs,
        )

    if isinstance(plan, EditPlanV13):
        return _prepare_simplplus_insertion_v13(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
            managed_lock_path=managed_lock_path,
            interface_search_roots=interface_search_roots,
        )

    if isinstance(plan, EditPlanV12):
        return _prepare_module_parameter_v12(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
        )

    if isinstance(plan, EditPlanV11):
        return _prepare_retype_v11(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
        )

    if isinstance(plan, EditPlanV10):
        return _prepare_rebind_v10(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
        )

    if isinstance(plan, EditPlanV9):
        return _prepare_rebind_v9(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
            device_symbol_search_roots=device_symbol_search_roots,
        )

    if isinstance(plan, EditPlanV8):
        return _prepare_rebind_v8(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
            device_symbol_search_roots=device_symbol_search_roots,
        )

    if isinstance(plan, EditPlanV7):
        return _prepare_rebind_v7(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
        )

    if isinstance(plan, EditPlanV5):
        return _prepare_rebind_v5(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
        )

    if isinstance(plan, EditPlanV4):
        return _prepare_removal_v4(
            context,
            store,
            plan,
            source_bytes,
            document,
            before,
            before_ir,
            native_build=native_build,
        )

    bindings, signal_blocks = _bind_signals(plan, before)
    used_signal_ids: set[str] = set()
    signal_usage_counts: dict[str, int] = {}
    dummy_signal_ids: set[str] = set()
    module_resolver = CatalogResolver(store, context.lock)
    stock_resolver = StockSymbolCatalogResolver(store, context.lock)
    next_symbol_handle = max({*before.symbols, *RESERVED_ROOT_HANDLES}, default=0) + 1
    new_blocks: list[RawBlock] = []
    resolved_operations: list[_ResolvedOperationV2] = []
    parent_blocks = _symbol_blocks(document)
    validated_parents: set[int] = set()

    for operation in plan.operations:
        parent = before.symbols.get(operation.parent_handle)
        parent_block = parent_blocks.get(operation.parent_handle)
        if parent is None or parent_block is None or parent.smc != 156:
            raise AuthoringError(
                f"operation {operation.operation_id}: parent must resolve to SmC=156"
            )
        if operation.parent_handle not in validated_parents:
            _validate_parent_children(parent_block, before)
            validated_parents.add(operation.parent_handle)

        if isinstance(operation, InsertModuleOperation):
            library_simplplus = is_library_simplplus(operation.module.query)
            try:
                if library_simplplus:
                    located = module_resolver.resolve_library_simplplus(
                        operation.module.query, version=operation.module.version
                    )
                    resolution = located.resolution
                else:
                    resolution = module_resolver.resolve_module(
                        operation.module.query,
                        version=operation.module.version,
                    )
            except RuntimeError as exc:
                raise AuthoringError(str(exc)) from exc
            descriptor = resolution.descriptor
            interface = resolution.interface
            if (
                descriptor.asset_id != operation.module.expected_asset_id
                or descriptor.sha256 != operation.module.expected_sha256
            ):
                raise AuthoringError(
                    f"operation {operation.operation_id}: resolved module asset identity disagrees"
                )
            if (
                interface is None
                or interface.interface_sha256
                != operation.module.expected_interface_sha256
            ):
                raise AuthoringError(
                    f"operation {operation.operation_id}: module interface identity disagrees"
                )
            filename = authoritative_source_name(descriptor)
            suffix = PurePosixPath(filename).suffix.casefold()
            # A job folder's own copy of an official macro resolves in the user role; its contract is still its source.
            official_macro = suffix == ".cmc"
            if suffix != ".umc" and not official_macro and not library_simplplus:
                raise AuthoringError(
                    f"operation {operation.operation_id}: catalog asset is not a UMC source"
                )
            macro_parameters = None
            list_counts = None
            try:
                module_source = read_verified(
                    store.blob_path(descriptor.sha256), expected_bytes=descriptor.size,
                    expected_sha256=descriptor.sha256, maximum=MAX_MODULE_SOURCE_BYTES,
                )
                if library_simplplus:
                    simplplus = library_simplplus_insertion(
                        filename, interface, located.header_bytes, inputs=operation.input_bindings,
                        outputs=operation.output_bindings, parameters=operation.parameters,
                    )
                    interface, insertion_shape, macro_parameters = simplplus.interface, simplplus.shape, simplplus.parameters
                    list_counts = simplplus.list_counts
                elif official_macro:
                    macro = official_macro_insertion(filename, interface, module_source)
                    interface, insertion_shape, macro_parameters = macro.interface, macro.shape, macro.parameters
                else:
                    insertion_shape = module_insertion_shape(interface, module_source)
            except (OSError, ValueError) as exc:
                raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc
            # A layout position of an official macro or a library SIMPL+ module stays unbound in its saved instances.
            if native_build and insertion_shape.requires_ide and not official_macro and not library_simplplus:
                raise AuthoringError(
                    f"operation {operation.operation_id}: reserved UMC positions require the explicit ide provider"
                )
            input_handles = _resolve_pin_bindings(
                operation.operation_id,
                insertion_shape.inputs,
                operation.input_bindings,
                bindings,
                used_signal_ids,
                "input",
                signal_usage_counts,
                partial=official_macro,
                constants=official_macro or library_simplplus,
                zero_node=library_simplplus,
            )
            output_handles = _resolve_pin_bindings(
                operation.operation_id,
                insertion_shape.outputs,
                operation.output_bindings,
                bindings,
                used_signal_ids,
                "output",
                signal_usage_counts,
                partial=official_macro,
                zero_node=library_simplplus,
            )
            # A position cued unused is not named; a saved instance carries it empty.
            named_parameters = (
                {parameter.index: parameter.cue for parameter in macro_parameters} if macro_parameters is not None
                else dict(enumerate(interface.parameters, start=1))
            )
            if set(operation.parameters) != set(named_parameters.values()):
                raise AuthoringError(
                    f"operation {operation.operation_id}: parameter cues disagree; "
                    f"expected={list(named_parameters.values())}, observed={sorted(operation.parameters)}"
                )
            parameter_values = {
                index: operation.parameters[named_parameters[index]] if index in named_parameters else ""
                for index in range(1, len(interface.parameters) + 1)
            }
            if macro_parameters is not None:
                from .library_insertion import source_parameter_literal

                try:
                    for parameter in macro_parameters:
                        source_parameter_literal(parameter, parameter_values[parameter.index])
                except ValueError as exc:
                    raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc
            handle = next_symbol_handle
            next_symbol_handle += 1
            new_blocks.append(
                _library_simplplus_block(
                    handle, filename, operation.parent_handle, operation.comment, list_counts,
                    input_handles, output_handles, parameter_values,
                )
                if list_counts is not None
                else _module_block(
                    handle,
                    filename,
                    operation.parent_handle,
                    operation.comment,
                    input_handles,
                    output_handles,
                    parameter_values,
                    input_count=len(interface.input_pins),
                    output_count=len(interface.output_pins),
                    group_fields=insertion_shape.group_fields,
                    declare_no_parameters=not official_macro,
                    comment_end=_comment_end(filename),
                )
            )
            _append_parent_child(parent_block, handle)
            resolved_operations.append(
                _ResolvedOperation(
                    operation.operation_id,
                    handle,
                    operation.parent_handle,
                    filename,
                    operation.comment,
                    interface,
                    resolution.role,
                    descriptor.asset_id,
                    descriptor.version,
                    descriptor.sha256,
                    input_handles,
                    output_handles,
                    parameter_values,
                    insertion_shape,
                )
            )
        elif isinstance(operation, InsertStockSymbolOperation):
            selector = operation.stock_symbol
            try:
                resolution = stock_resolver.resolve(selector.query)
            except RuntimeError as exc:
                raise AuthoringError(str(exc)) from exc
            descriptor = resolution.descriptor
            entry = resolution.entry
            if (
                descriptor.asset_id != selector.expected_asset_id
                or descriptor.version != selector.version
                or descriptor.sha256 != selector.expected_sha256
            ):
                raise AuthoringError(
                    f"operation {operation.operation_id}: resolved stock-symbol asset "
                    "identity disagrees"
                )
            if entry.entry_digest != selector.expected_entry_digest:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol entry digest disagrees"
                )
            if entry.shape_digest != selector.expected_shape_digest:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol shape digest disagrees"
                )
            if entry.code != selector.code:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol code disagrees"
                )
            if entry.encoder_profile != selector.encoder_profile:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol encoder profile disagrees"
                )
            if entry.parameters:
                raise AuthoringError(
                    f"operation {operation.operation_id}: edit v2 stock-symbol insertion "
                    "supports only parameterless entries"
                )
            if isinstance(entry, StockSymbolEntryV2):
                # This plan schema can only express contiguous required pins without parameters.
                for label, pins in (
                    ("input", entry.input_pins),
                    ("output", entry.output_pins),
                ):
                    if [pin.index for pin in pins] != list(range(1, len(pins) + 1)):
                        raise AuthoringError(
                            f"operation {operation.operation_id}: edit v2 stock-symbol "
                            f"insertion requires contiguous {label} pin indices"
                        )
                    if any(pin.binding_policy != "required" for pin in pins):
                        raise AuthoringError(
                            f"operation {operation.operation_id}: edit v2 stock-symbol "
                            f"insertion supports only required {label} pin bindings"
                        )
            if operation.comment:
                # The reference OR block has no Cmn1 field to establish its position in stock field order.
                raise AuthoringError(
                    f"operation {operation.operation_id}: edit v2 stock-symbol insertion "
                    "supports only an empty comment"
                )
            support = stock_symbol_encoder_support(
                entry.code,
                input_count=len(entry.input_pins),
                output_count=len(entry.output_pins),
                parameter_count=len(entry.parameters),
                input_types=tuple(pin.signal_type for pin in entry.input_pins),
                output_types=tuple(pin.signal_type for pin in entry.output_pins),
            )
            if not support["eligible"] or support["profile"] != entry.encoder_profile:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol code/shape/profile "
                    "is not natively encodable"
                )
            if not isinstance(header_smvr, str) or not header_smvr:
                raise AuthoringError(
                    "entrypoint header lacks the SmVr required to derive a stock-symbol SmVr"
                )
            input_handles = _resolve_pin_bindings(
                operation.operation_id,
                entry.input_pins,
                operation.input_bindings,
                bindings,
                used_signal_ids,
                "input",
                signal_usage_counts,
            )
            output_handles = _resolve_pin_bindings(
                operation.operation_id,
                entry.output_pins,
                operation.output_bindings,
                bindings,
                used_signal_ids,
                "output",
                signal_usage_counts,
            )
            handle = next_symbol_handle
            next_symbol_handle += 1
            new_blocks.append(
                _stock_symbol_block(
                    handle,
                    entry.code,
                    entry.display_name,
                    header_smvr,
                    operation.parent_handle,
                    operation.comment,
                    input_handles,
                    output_handles,
                )
            )
            _append_parent_child(parent_block, handle)
            resolved_operations.append(
                _ResolvedStockOperation(
                    operation.operation_id,
                    handle,
                    operation.parent_handle,
                    operation.comment,
                    entry,
                    resolution.role,
                    descriptor.asset_id,
                    descriptor.version,
                    descriptor.sha256,
                    input_handles,
                    output_handles,
                )
            )
        elif isinstance(operation, InsertStockSymbolOperationV3):
            selector = operation.stock_symbol
            try:
                resolution = stock_resolver.resolve(selector.query)
            except RuntimeError as exc:
                raise AuthoringError(str(exc)) from exc
            descriptor = resolution.descriptor
            entry = resolution.entry
            if (
                descriptor.asset_id != selector.expected_asset_id
                or descriptor.version != selector.version
                or descriptor.sha256 != selector.expected_sha256
            ):
                raise AuthoringError(
                    f"operation {operation.operation_id}: resolved stock-symbol asset "
                    "identity disagrees"
                )
            if entry.entry_digest != selector.expected_entry_digest:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol entry digest disagrees"
                )
            if entry.shape_digest != selector.expected_shape_digest:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol shape digest disagrees"
                )
            if entry.code != selector.code:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol code disagrees"
                )
            if entry.encoder_profile != selector.encoder_profile:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol encoder profile disagrees"
                )
            if not isinstance(entry, StockSymbolEntryV2):
                raise AuthoringError(
                    f"operation {operation.operation_id}: edit v3 stock-symbol insertion "
                    "requires a v2 catalog entry"
                )
            required_inputs = tuple(
                pin for pin in entry.input_pins if pin.binding_policy == "required"
            )
            absent_inputs = tuple(
                pin for pin in entry.input_pins if pin.binding_policy == "absent"
            )
            if len(required_inputs) + len(absent_inputs) != len(entry.input_pins):
                raise AuthoringError(
                    f"operation {operation.operation_id}: edit v3 stock-symbol insertion "
                    "supports only required or absent input pin bindings"
                )
            required_outputs = tuple(
                pin for pin in entry.output_pins if pin.binding_policy == "required"
            )
            absent_outputs = tuple(
                pin for pin in entry.output_pins if pin.binding_policy == "absent"
            )
            dummy_outputs = tuple(
                pin
                for pin in entry.output_pins
                if pin.binding_policy == "optional-dummy"
            )
            if len(required_outputs) + len(absent_outputs) + len(dummy_outputs) != len(
                entry.output_pins
            ):
                raise AuthoringError(
                    f"operation {operation.operation_id}: edit v3 stock-symbol insertion "
                    "supports only required, absent, or optional-dummy output pin bindings"
                )
            for parameter in entry.parameters:
                if (
                    parameter.domain != "duration-literal"
                    or parameter.cardinality != "fixed"
                    or parameter.policy != "required"
                ):
                    raise AuthoringError(
                        f"operation {operation.operation_id}: edit v3 stock-symbol insertion "
                        "supports only fixed required duration-literal parameters"
                    )
            if operation.comment:
                raise AuthoringError(
                    f"operation {operation.operation_id}: edit v3 stock-symbol insertion "
                    "supports only an empty comment"
                )
            support = stock_symbol_policy_encoder_support(
                entry.code,
                input_types=tuple(pin.signal_type for pin in entry.input_pins),
                output_types=tuple(pin.signal_type for pin in entry.output_pins),
                input_policies=tuple(pin.binding_policy for pin in entry.input_pins),
                output_policies=tuple(pin.binding_policy for pin in entry.output_pins),
                parameter_count=len(entry.parameters),
            )
            if not support["eligible"]:
                if any(
                    pin.signal_type != "digital"
                    for pin in (*entry.input_pins, *entry.output_pins)
                ):
                    raise AuthoringError(
                        f"operation {operation.operation_id}: stock-symbol "
                        "code/shape/profile is not natively encodable"
                    )
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol binding-policy "
                    "shape is not an exact natively evidenced v3 variant"
                )
            if support["profile"] != entry.encoder_profile:
                raise AuthoringError(
                    f"operation {operation.operation_id}: stock-symbol code/shape/profile "
                    "is not natively encodable"
                )
            if not isinstance(header_smvr, str) or not header_smvr:
                raise AuthoringError(
                    "entrypoint header lacks the SmVr required to derive a stock-symbol SmVr"
                )
            expected_parameter_cues = tuple(
                parameter.cue for parameter in entry.parameters
            )
            if set(operation.parameters) != set(expected_parameter_cues):
                raise AuthoringError(
                    f"operation {operation.operation_id}: parameter cues disagree; "
                    f"expected={list(expected_parameter_cues)}, "
                    f"observed={sorted(operation.parameters)}"
                )
            parameter_values: dict[int, str] = {}
            for parameter in entry.parameters:
                literal = operation.parameters[parameter.cue]
                try:
                    validate_duration_literal(literal)
                except ValueError as exc:
                    raise AuthoringError(
                        f"operation {operation.operation_id}: parameter {parameter.cue!r} "
                        f"literal is invalid: {exc}"
                    ) from exc
                parameter_values[parameter.index] = literal
            input_handles = _resolve_pin_bindings(
                operation.operation_id,
                required_inputs,
                operation.input_bindings,
                bindings,
                used_signal_ids,
                "input",
                signal_usage_counts,
            )
            output_handles = _resolve_pin_bindings(
                operation.operation_id,
                required_outputs,
                operation.output_bindings,
                bindings,
                used_signal_ids,
                "output",
                signal_usage_counts,
            )
            dummy_output_handles = _resolve_dummy_bindings(
                operation.operation_id,
                dummy_outputs,
                operation.dummy_bindings,
                bindings,
                used_signal_ids,
                signal_usage_counts,
                dummy_signal_ids,
            )
            combined_outputs = {**output_handles, **dummy_output_handles}
            handle = next_symbol_handle
            next_symbol_handle += 1
            new_blocks.append(
                _stock_symbol_block_v3(
                    handle,
                    entry.code,
                    entry.display_name,
                    header_smvr,
                    operation.parent_handle,
                    operation.comment,
                    len(entry.input_pins),
                    len(entry.output_pins),
                    input_handles,
                    combined_outputs,
                    parameter_values,
                )
            )
            _append_parent_child(parent_block, handle)
            resolved_operations.append(
                _ResolvedStockOperationV3(
                    operation.operation_id,
                    handle,
                    operation.parent_handle,
                    operation.comment,
                    entry,
                    resolution.role,
                    descriptor.asset_id,
                    descriptor.version,
                    descriptor.sha256,
                    input_handles,
                    combined_outputs,
                    dummy_output_handles,
                    parameter_values,
                )
            )
        else:  # pragma: no cover - EditPlanV2/V3 parsing is exhaustive over the union
            raise AuthoringError(
                f"operation {operation.operation_id}: unsupported operation kind"
            )

    for signal_id in dummy_signal_ids:
        if signal_usage_counts.get(signal_id, 0) != 1:
            raise AuthoringError(
                f"dummy signal_id {signal_id!r} must be used exactly once, only as a "
                "dummy binding"
            )
    unused_specs = sorted(set(bindings) - used_signal_ids)
    if unused_specs:
        raise AuthoringError(
            f"edit plan declares unused signal bindings: {unused_specs}"
        )
    _insert_after_type(document, "Sm", new_blocks)
    _insert_after_type(document, "Sg", signal_blocks)
    candidate = document.to_bytes()
    proposed_sha256 = sha256(candidate).hexdigest()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")

    with tempfile.TemporaryDirectory(prefix="simplwin-author-validate-") as raw:
        candidate_path = Path(raw) / PurePosixPath(plan.entrypoint).name
        candidate_path.write_bytes(candidate)
        reparsed = RawDocument.parse(candidate_path)
        if reparsed.to_bytes() != candidate:
            raise AuthoringError("edited source failed byte-faithful strict reparse")
        after = Program.from_raw(reparsed, path=plan.entrypoint)
    _validate_editable_document(reparsed, after)
    _validate_insertions(after, resolved_operations)

    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"candidate is not expressible as semantic-program/v1: {exc}"
        ) from exc
    semantic_delta = compute_semantic_delta(before_ir, after_ir)
    expected_footprint = _expected_footprint(resolved_operations, bindings)
    try:
        validate_delta_against_operations(semantic_delta, expected_footprint)
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic delta rejected: {exc}") from exc

    build = (
        _analyze_candidate(context, store, candidate, plan.entrypoint)
        if native_build
        else None
    )
    build_analysis: Mapping[str, Any] = (
        build.report
        if build is not None
        else {"status": "deferred", "provider": "cleanroom-native"}
    )
    if (
        build is not None
        and build.report["semantic_ir"]["model_sha256"] != after_ir.model_sha256
    ):
        raise AuthoringError(
            "candidate native build semantic_ir digest disagrees with the "
            "independently derived candidate IR digest"
        )

    operation_evidence = [_operation_evidence(item) for item in resolved_operations]
    created_signals = [
        {
            "signal_id": signal.signal_id,
            "handle": signal.handle,
            "name": signal.name,
            "signal_type": signal.signal_type,
        }
        for signal in bindings.values()
        if signal.created
    ]
    semantic_report = _semantic_report(
        plan,
        before_ir,
        after_ir,
        semantic_delta,
        candidate_ir_matches_native_build=True if build is not None else None,
    )
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed_sha256,
        "created_signals": created_signals,
        "operations": operation_evidence,
        "native_build_analysis": build_analysis,
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(semantic_delta)).hexdigest(),
        },
    }
    transaction_id = sha256(canonical_json(transaction_core)).hexdigest()
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed_sha256,
        build=build,
        created_signals=tuple(created_signals),
        deleted_signals=(),
        operation_evidence=tuple(operation_evidence),
        semantic_report=semantic_report,
        transaction_id=transaction_id,
    )


def _requested_simplsharp_libraries(usp_bytes: bytes) -> tuple[str, ...]:
    text = decode_module_source(usp_bytes)
    return tuple(name for name in scan_simplsharp_libraries(text) if name.strip())


def _prepare_simplplus_insertion_v13(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV13,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
    managed_lock_path: str | Path | None,
    interface_search_roots: Sequence[str | Path],
) -> _PreparedCandidate:
    if native_build:
        raise AuthoringError(
            "edit-plan/v13 has no native build provider: the native encoder "
            "covers no SmC=103 SIMPL+ insertion"
        )
    if managed_lock_path is None:
        raise AuthoringError(
            "edit-plan/v13 requires a managed lock for its USP, USH, and CLZ identities"
        )
    if not interface_search_roots:
        raise AuthoringError(
            "edit-plan/v13 requires interface search roots for its locked USH and CLZ"
        )

    operation = plan.operations[0]
    selector = operation.module
    parent = before.symbols.get(operation.parent_handle)
    parent_block = _symbol_blocks(document).get(operation.parent_handle)
    if parent is None or parent_block is None or parent.smc != 156:
        raise AuthoringError(
            f"operation {operation.operation_id}: parent must resolve to SmC=156"
        )
    _validate_parent_children(parent_block, before)
    untouched_blocks = tuple(
        block for block in document.blocks if block is not parent_block
    )
    untouched_before = [_raw_block_identity(block) for block in untouched_blocks]

    try:
        resolution = CatalogResolver(store, context.lock).resolve_module(
            selector.query, version=selector.version
        )
    except RuntimeError as exc:
        raise AuthoringError(str(exc)) from exc
    descriptor = resolution.descriptor
    filename = authoritative_source_name(descriptor)
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_usp_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: resolved USP asset identity disagrees"
        )
    if (
        filename != selector.query
        or PurePosixPath(filename).suffix.casefold() != ".usp"
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: catalog asset is not the exact queried USP"
        )
    usp_bytes = store.blob_path(descriptor.sha256).read_bytes()
    if sha256(usp_bytes).hexdigest() != selector.expected_usp_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: catalog USP bytes drifted"
        )

    roots = tuple(interface_search_roots)
    try:
        interfaces = load_locked_interfaces(managed_lock_path)
        resolved_interface = resolve_locked_interface(
            filename,
            usp_bytes,
            interfaces=interfaces,
            search_roots=roots,
        )
        ush = parse_ush(resolved_interface.payload)
        require_splus_filenames(filename, ush.source_filename, ush.header_filename)
        interface = fixed_splus_interface(ush)
    except (OSError, SPlusInterfaceError, UshError, SPlusFixedInterfaceError, RoundtripError) as exc:
        code = getattr(exc, "code", None)
        prefix = f"[{code}] " if code else ""
        raise AuthoringError(
            f"operation {operation.operation_id}: {prefix}{exc}"
        ) from exc
    if resolved_interface.ush_sha256 != selector.expected_ush_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: locked USH identity disagrees"
        )
    if interface.interface_sha256 != selector.expected_interface_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: derived SIMPL+ interface identity disagrees"
        )

    requested = _requested_simplsharp_libraries(usp_bytes)
    declared = tuple(ush.simplsharp_libraries)
    if (
        len(requested) != 1
        or len(declared) != 1
        or requested[0] != selector.library_name
        or declared[0] != selector.library_name
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: USP, USH, and plan must name "
            "the same single SIMPL# library"
        )
    try:
        library_lock = SimplSharpLock.from_path(Path(managed_lock_path))
        locked_library, _container_path, container_bytes = resolve_locked_container(
            selector.library_name,
            lock=library_lock,
            search_roots=roots,
        )
    except (OSError, KeyError, ValueError, SPlusLibraryError) as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: locked SIMPL# container unresolved: {exc}"
        ) from exc
    if (
        locked_library.name != selector.library_name
        or locked_library.container != selector.container_filename
        or locked_library.container_sha256 != selector.container_sha256
        or sha256(container_bytes).hexdigest() != selector.container_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: locked SIMPL# container identity disagrees"
        )

    bindings, signal_blocks = _bind_signals(plan, before)
    used_signal_ids: set[str] = set()
    input_handles = _resolve_pin_bindings(
        operation.operation_id,
        interface.inputs,
        operation.input_bindings,
        bindings,
        used_signal_ids,
        "input",
    )
    output_handles = _resolve_pin_bindings(
        operation.operation_id,
        interface.outputs,
        operation.output_bindings,
        bindings,
        used_signal_ids,
        "output",
    )
    if set(operation.parameters) != set(interface.parameters):
        raise AuthoringError(
            f"operation {operation.operation_id}: parameter cues disagree; "
            f"expected={list(interface.parameters)}, observed={sorted(operation.parameters)}"
        )
    parameter_values = {
        index: operation.parameters[cue]
        for index, cue in enumerate(interface.parameters, start=1)
    }
    unused_specs = sorted(set(bindings) - used_signal_ids)
    if unused_specs:
        raise AuthoringError(
            f"edit plan declares unused signal bindings: {unused_specs}"
        )

    handle = max({*before.symbols, *RESERVED_ROOT_HANDLES}, default=0) + 1
    new_block = _simplplus_module_block(
        handle,
        filename,
        operation.parent_handle,
        operation.comment,
        interface,
        input_handles,
        output_handles,
        parameter_values,
    )
    _append_parent_child(parent_block, handle)
    _insert_after_type(document, "Sm", [new_block])
    _insert_after_type(document, "Sg", signal_blocks)
    untouched_after = [_raw_block_identity(block) for block in untouched_blocks]
    if untouched_after != untouched_before:
        raise AuthoringError("SIMPL+ insertion changed an unrelated raw block")
    raw_ledger_sha256 = sha256(canonical_json(untouched_before)).hexdigest()
    candidate = document.to_bytes()
    proposed_sha256 = sha256(candidate).hexdigest()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")

    with tempfile.TemporaryDirectory(prefix="simplwin-author-validate-") as raw:
        candidate_path = Path(raw) / PurePosixPath(plan.entrypoint).name
        candidate_path.write_bytes(candidate)
        reparsed = RawDocument.parse(candidate_path)
        if reparsed.to_bytes() != candidate:
            raise AuthoringError("edited source failed byte-faithful strict reparse")
        after = Program.from_raw(reparsed, path=plan.entrypoint)
    reparsed_block = _symbol_blocks(reparsed).get(handle)
    if reparsed_block is None or reparsed_block.pairs != new_block.pairs:
        raise AuthoringError(
            "reparsed SIMPL+ carriage disagrees with the emitted block"
        )
    _validate_editable_document(reparsed, after)
    resolved = _ResolvedSimplPlusOperation(
        operation.operation_id,
        handle,
        operation.parent_handle,
        filename,
        operation.comment,
        interface,
        resolution.role,
        descriptor.asset_id,
        descriptor.version,
        descriptor.sha256,
        resolved_interface.ush_sha256,
        selector.library_name,
        locked_library.container,
        locked_library.container_sha256,
        input_handles,
        output_handles,
        parameter_values,
        raw_ledger_sha256,
    )
    _validate_insertions(after, [resolved])

    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"candidate is not expressible as semantic-program/v1: {exc}"
        ) from exc
    semantic_delta = compute_semantic_delta(before_ir, after_ir)
    try:
        validate_delta_against_operations(
            semantic_delta, _expected_footprint([resolved], bindings)
        )
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic delta rejected: {exc}") from exc

    operation_evidence = (_operation_evidence(resolved),)
    created_signals = tuple(
        {
            "signal_id": signal.signal_id,
            "handle": signal.handle,
            "name": signal.name,
            "signal_type": signal.signal_type,
        }
        for signal in bindings.values()
        if signal.created
    )
    semantic_report = _semantic_report(
        plan,
        before_ir,
        after_ir,
        semantic_delta,
        candidate_ir_matches_native_build=None,
    )
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed_sha256,
        "created_signals": list(created_signals),
        "operations": list(operation_evidence),
        "native_build_analysis": {
            "status": "not-performed",
            "provider": "vendor-local",  # Transaction ids pin the original spelling.
        },
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(semantic_delta)).hexdigest(),
        },
    }
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed_sha256,
        build=None,
        created_signals=created_signals,
        deleted_signals=(),
        operation_evidence=operation_evidence,
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
    )


def _prepare_removal_v4(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV4,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
) -> _PreparedCandidate:
    operation = plan.operations[0]
    selector = operation.stock_symbol
    try:
        resolution = StockSymbolCatalogResolver(store, context.lock).resolve(
            selector.query
        )
    except RuntimeError as exc:
        raise AuthoringError(str(exc)) from exc
    descriptor = resolution.descriptor
    entry = resolution.entry
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: resolved stock-symbol asset "
            "identity disagrees"
        )
    if entry.entry_digest != selector.expected_entry_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol entry digest disagrees"
        )
    if entry.shape_digest != selector.expected_shape_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol shape digest disagrees"
        )
    if entry.code != selector.code:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol code disagrees"
        )
    if entry.encoder_profile != selector.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol encoder profile disagrees"
        )
    for label, pins in (("input", entry.input_pins), ("output", entry.output_pins)):
        if [pin.index for pin in pins] != list(range(1, len(pins) + 1)):
            raise AuthoringError(
                f"operation {operation.operation_id}: edit v4 requires contiguous "
                f"{label} pin indices"
            )
        if isinstance(entry, StockSymbolEntryV2) and any(pin.binding_policy != "required" for pin in pins):
            raise AuthoringError(
                f"operation {operation.operation_id}: edit v4 supports only "
                f"all-required {label} pins"
            )
    if entry.parameters:
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v4 supports only "
            "parameterless stock symbols"
        )
    support = stock_symbol_encoder_support(
        entry.code,
        input_count=len(entry.input_pins),
        output_count=len(entry.output_pins),
        parameter_count=0,
        input_types=tuple(pin.signal_type for pin in entry.input_pins),
        output_types=tuple(pin.signal_type for pin in entry.output_pins),
    )
    if not support["eligible"] or support["profile"] != entry.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol code/shape/profile "
            "is not natively encodable"
        )

    target = before.symbols.get(operation.symbol_handle)
    if target is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol handle is absent"
        )
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol lacks semantic IR"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.smc == 155:
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v4 does not remove modules"
        )
    if target.smc != entry.code or target.name != entry.display_name:
        raise AuthoringError(
            f"operation {operation.operation_id}: target stock-symbol class/name disagrees"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    if target_ir.device_handle is not None:
        raise AuthoringError(
            f"operation {operation.operation_id}: device-carried symbols are unsupported"
        )
    if target_ir.actual_children or target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has children"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )
    expected_inputs = {pin.index: pin.signal_type for pin in entry.input_pins}
    expected_outputs = {pin.index: pin.signal_type for pin in entry.output_pins}
    if set(target.inputs) != set(expected_inputs) or set(target.outputs) != set(
        expected_outputs
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target pin shape disagrees"
        )
    if target.params:
        raise AuthoringError(
            f"operation {operation.operation_id}: target is parameterized"
        )
    for direction, handles, types in (
        ("input", target.inputs, expected_inputs),
        ("output", target.outputs, expected_outputs),
    ):
        for pin, signal_handle in handles.items():
            signal = before.signals.get(signal_handle)
            if signal is None or signal.sig_type != types[pin]:
                raise AuthoringError(
                    f"operation {operation.operation_id}: target {direction} pin "
                    "type disagrees"
                )

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent_block = blocks.get(operation.parent_handle)
    parent = before.symbols.get(operation.parent_handle)
    if (
        target_block is None
        or parent_block is None
        or parent is None
        or parent.smc != 156
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent raw carriage is invalid"
        )
    _validate_stock_removal_block(target_block, entry)
    _validate_parent_children_exact(parent_block, before)
    declared_children = _raw_declared_children(parent_block)
    if declared_children.count(target.handle) != 1:
        raise AuthoringError(
            f"operation {operation.operation_id}: parent does not declare target exactly once"
        )

    signals_by_handle = {item.handle: item for item in before_ir.signals}
    target_signal_handles = set(target.inputs.values()) | set(target.outputs.values())
    deleted_signal_records: list[dict[str, Any]] = []
    removed_signals: dict[int, dict[str, Any]] = {}
    delete_handles: set[int] = set()
    for requested in operation.delete_signals:
        signal_ir = signals_by_handle.get(requested.handle)
        if signal_ir is None:
            raise AuthoringError(
                f"operation {operation.operation_id}: delete-signal handle is absent: "
                f"{requested.handle}"
            )
        signal_dict = signal_ir.to_dict()
        signal_digest = semantic_entity_sha256("signal", signal_dict)
        if (
            signal_ir.name != requested.name
            or signal_ir.signal_type != requested.signal_type
            or signal_digest != requested.expected_semantic_sha256
        ):
            raise AuthoringError(
                f"operation {operation.operation_id}: delete-signal identity disagrees "
                f"for handle {requested.handle}"
            )
        if requested.handle not in target_signal_handles:
            raise AuthoringError(
                f"operation {operation.operation_id}: delete-signal is unrelated to target"
            )
        references = (*signal_ir.drivers, *signal_ir.consumers)
        if not references or any(
            item.symbol_handle != target.handle for item in references
        ):
            raise AuthoringError(
                f"operation {operation.operation_id}: delete-signal is shared or not "
                "target-exclusive"
            )
        delete_handles.add(requested.handle)
        removed_signals[requested.handle] = signal_dict
        deleted_signal_records.append(
            {
                "handle": requested.handle,
                "name": requested.name,
                "signal_type": requested.signal_type,
                "semantic_sha256": signal_digest,
            }
        )

    retained_ref_removals: dict[int, dict[str, list[tuple[int, int]]]] = {}
    for signal_handle in sorted(target_signal_handles - delete_handles):
        signal_ir = signals_by_handle[signal_handle]
        drivers = [
            (item.symbol_handle, item.pin)
            for item in signal_ir.drivers
            if item.symbol_handle == target.handle
        ]
        consumers = [
            (item.symbol_handle, item.pin)
            for item in signal_ir.consumers
            if item.symbol_handle == target.handle
        ]
        if not drivers and not consumers:
            raise AuthoringError(
                f"operation {operation.operation_id}: target binding lacks semantic reference"
            )
        retained_ref_removals[signal_handle] = {
            "drivers": drivers,
            "consumers": consumers,
        }

    excluded = {
        id(target_block),
        id(parent_block),
        *(
            id(block)
            for block in document.blocks
            if block.obj_type == "Sg" and block.get_int("H") in delete_handles
        ),
    }
    untouched_before = [
        _raw_block_identity(block)
        for block in document.blocks
        if id(block) not in excluded
    ]
    _remove_parent_child(parent_block, target.handle)
    document.blocks = [
        block
        for block in document.blocks
        if block is not target_block
        and not (block.obj_type == "Sg" and block.get_int("H") in delete_handles)
    ]
    untouched_after = [
        _raw_block_identity(block)
        for block in document.blocks
        if block is not parent_block
    ]
    if untouched_after != untouched_before:
        raise AuthoringError("removal changed unrelated raw blocks or their order")

    candidate = document.to_bytes()
    proposed_sha256 = sha256(candidate).hexdigest()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")
    with tempfile.TemporaryDirectory(prefix="simplwin-author-remove-validate-") as raw:
        candidate_path = Path(raw) / PurePosixPath(plan.entrypoint).name
        candidate_path.write_bytes(candidate)
        reparsed = RawDocument.parse(candidate_path)
        if reparsed.to_bytes() != candidate:
            raise AuthoringError("edited source failed byte-faithful strict reparse")
        after = Program.from_raw(reparsed, path=plan.entrypoint)
    _validate_editable_document(reparsed, after)
    if target.handle in after.symbols or any(
        handle in after.signals for handle in delete_handles
    ):
        raise AuthoringError("removed entities reappeared after strict reparse")
    if _raw_declared_children(_symbol_blocks(reparsed)[operation.parent_handle]) != [
        handle for handle in declared_children if handle != target.handle
    ]:
        raise AuthoringError("parent child carriage changed after strict reparse")

    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"candidate is not expressible as semantic-program/v1: {exc}"
        ) from exc
    semantic_delta = compute_semantic_delta(before_ir, after_ir)
    expected_footprint = {
        "removed_symbol": target_semantic,
        "removed_signals": removed_signals,
        "parent_handle": operation.parent_handle,
        "retained_signal_ref_removals": retained_ref_removals,
    }
    try:
        validate_removal_delta(semantic_delta, expected_footprint)
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic removal delta rejected: {exc}") from exc

    build = (
        _analyze_candidate(context, store, candidate, plan.entrypoint)
        if native_build
        else None
    )
    if (
        build is not None
        and build.report["semantic_ir"]["model_sha256"] != after_ir.model_sha256
    ):
        raise AuthoringError(
            "candidate native build semantic_ir digest disagrees with the "
            "independently derived candidate IR digest"
        )

    deleted_signal_records.sort(key=lambda item: item["handle"])
    raw_ledger_sha256 = sha256(canonical_json(untouched_before)).hexdigest()
    resolved = _ResolvedRemovalV4(
        operation.operation_id,
        target.handle,
        operation.parent_handle,
        entry,
        resolution.role,
        descriptor.asset_id,
        descriptor.version,
        descriptor.sha256,
        target_semantic_sha256,
        dict(sorted(target.inputs.items())),
        dict(sorted(target.outputs.items())),
        tuple(deleted_signal_records),
    )
    operation_evidence = (_removal_operation_evidence(resolved, raw_ledger_sha256),)
    semantic_report = _semantic_report(
        plan,
        before_ir,
        after_ir,
        semantic_delta,
        candidate_ir_matches_native_build=True if build is not None else None,
    )
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed_sha256,
        "deleted_signals": deleted_signal_records,
        "operations": list(operation_evidence),
        "native_build_analysis": (
            build.report
            if build is not None
            else {"status": "deferred", "provider": "cleanroom-native"}
        ),
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(semantic_delta)).hexdigest(),
        },
    }
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed_sha256,
        build=build,
        created_signals=(),
        deleted_signals=tuple(deleted_signal_records),
        operation_evidence=operation_evidence,
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
    )


def _prepare_rebind_v5(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV5,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
) -> _PreparedCandidate:
    operation = plan.operations[0]
    selector = operation.stock_symbol
    try:
        resolution = StockSymbolCatalogResolver(store, context.lock).resolve(
            selector.query
        )
    except RuntimeError as exc:
        raise AuthoringError(str(exc)) from exc
    descriptor = resolution.descriptor
    entry = resolution.entry
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: resolved stock-symbol asset "
            "identity disagrees"
        )
    if entry.entry_digest != selector.expected_entry_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol entry digest disagrees"
        )
    if entry.shape_digest != selector.expected_shape_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol shape digest disagrees"
        )
    if entry.code != selector.code:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol code disagrees"
        )
    if entry.encoder_profile != selector.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol encoder profile disagrees"
        )
    if not isinstance(entry, StockSymbolEntryV2):
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v5 requires a v2 stock-symbol entry"
        )
    for label, pins in (("input", entry.input_pins), ("output", entry.output_pins)):
        if [pin.index for pin in pins] != list(range(1, len(pins) + 1)):
            raise AuthoringError(
                f"operation {operation.operation_id}: edit v5 requires contiguous "
                f"{label} pin indices"
            )
        if any(pin.binding_policy != "required" for pin in pins):
            raise AuthoringError(
                f"operation {operation.operation_id}: edit v5 supports only "
                f"all-required {label} pins"
            )
    if entry.parameters:
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v5 supports only "
            "parameterless stock symbols"
        )
    support = stock_symbol_encoder_support(
        entry.code,
        input_count=len(entry.input_pins),
        output_count=len(entry.output_pins),
        parameter_count=0,
        input_types=tuple(pin.signal_type for pin in entry.input_pins),
        output_types=tuple(pin.signal_type for pin in entry.output_pins),
    )
    if not support["eligible"] or support["profile"] != entry.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol code/shape/profile "
            "is not natively encodable"
        )

    target = before.symbols.get(operation.symbol_handle)
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol is absent"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.smc == 155:
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v5 does not rebind modules"
        )
    if target.smc != entry.code or target.name != entry.display_name:
        raise AuthoringError(
            f"operation {operation.operation_id}: target stock-symbol class/name disagrees"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    if target_ir.device_handle is not None:
        raise AuthoringError(
            f"operation {operation.operation_id}: device-carried symbols are unsupported"
        )
    if target_ir.actual_children or target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has children"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )
    expected_inputs = {pin.index: pin.signal_type for pin in entry.input_pins}
    expected_outputs = {pin.index: pin.signal_type for pin in entry.output_pins}
    if set(target.inputs) != set(expected_inputs) or set(target.outputs) != set(
        expected_outputs
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target pin shape disagrees"
        )
    if target.params:
        raise AuthoringError(
            f"operation {operation.operation_id}: target is parameterized"
        )
    for direction, handles, types in (
        ("input", target.inputs, expected_inputs),
        ("output", target.outputs, expected_outputs),
    ):
        for pin, signal_handle in handles.items():
            signal = before.signals.get(signal_handle)
            if signal is None or signal.sig_type != types[pin]:
                raise AuthoringError(
                    f"operation {operation.operation_id}: target {direction} pin "
                    "type disagrees"
                )

    pin_catalog = (
        entry.input_pins if operation.direction == "input" else entry.output_pins
    )
    selected = [pin for pin in pin_catalog if pin.index == operation.pin]
    if len(selected) != 1 or selected[0].cue != operation.cue:
        raise AuthoringError(
            f"operation {operation.operation_id}: direction/pin/cue disagrees with catalog"
        )
    required_type = selected[0].signal_type
    target_handles = target.inputs if operation.direction == "input" else target.outputs
    if target_handles.get(operation.pin) != operation.current_signal.handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: current pin binding disagrees"
        )

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent_block = blocks.get(operation.parent_handle)
    parent = before.symbols.get(operation.parent_handle)
    if (
        target_block is None
        or parent_block is None
        or parent is None
        or parent.smc != 156
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent raw carriage is invalid"
        )
    _validate_stock_removal_block(target_block, entry)
    _validate_parent_children_exact(parent_block, before)
    if _raw_declared_children(parent_block).count(target.handle) != 1:
        raise AuthoringError(
            f"operation {operation.operation_id}: parent does not declare target exactly once"
        )

    return _apply_pin_rebind(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=target_block,
        target_semantic=target_semantic,
        target_semantic_sha256=target_semantic_sha256,
        required_type=required_type,
        symbol_code=entry.code,
        op="rebind-stock-pin",
        contract_evidence={
            "encoder_profile": entry.encoder_profile,
            "catalog": {
                "role": resolution.role,
                "asset_id": descriptor.asset_id,
                "version": descriptor.version,
                "sha256": descriptor.sha256,
                "entry_digest": entry.entry_digest,
                "shape_digest": entry.shape_digest,
            },
        },
        native_build=native_build,
    )


def _apply_pin_rebind(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV5 | EditPlanV7 | EditPlanV8,
    operation: Any,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    target: Any,
    target_block: RawBlock,
    target_semantic: Mapping[str, Any],
    target_semantic_sha256: str,
    required_type: str,
    symbol_code: int,
    op: str,
    contract_evidence: Mapping[str, Any],
    native_build: bool,
) -> _PreparedCandidate:
    signals_by_handle = {item.handle: item for item in before_ir.signals}
    current_ir = signals_by_handle.get(operation.current_signal.handle)
    if current_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: current signal is absent"
        )
    current_semantic = current_ir.to_dict()
    current_digest = semantic_entity_sha256("signal", current_semantic)
    if (
        current_ir.name != operation.current_signal.name
        or current_ir.signal_type != operation.current_signal.signal_type
        or current_digest != operation.current_signal.expected_semantic_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: current signal identity disagrees"
        )
    if current_ir.signal_type != required_type:
        raise AuthoringError(
            f"operation {operation.operation_id}: current signal type disagrees with pin"
        )
    ref_kind = "consumers" if operation.direction == "input" else "drivers"
    selected_ref = {"symbol_handle": target.handle, "pin": operation.pin}
    if current_semantic[ref_kind].count(selected_ref) != 1:
        raise AuthoringError(
            f"operation {operation.operation_id}: current semantic reference disagrees"
        )

    replacement = operation.replacement_signal
    created_semantic: dict[str, Any] | None = None
    replacement_before: dict[str, Any] | None = None
    if replacement.signal_type != required_type:
        raise AuthoringError(
            f"operation {operation.operation_id}: replacement signal type disagrees with pin"
        )
    if replacement.mode == "existing":
        assert replacement.handle is not None
        if replacement.handle == current_ir.handle:
            raise AuthoringError(
                f"operation {operation.operation_id}: replacement signal must differ "
                "from current signal"
            )
        replacement_ir = signals_by_handle.get(replacement.handle)
        if replacement_ir is None:
            raise AuthoringError(
                f"operation {operation.operation_id}: replacement signal is absent"
            )
        replacement_before = replacement_ir.to_dict()
        replacement_digest = semantic_entity_sha256("signal", replacement_before)
        if (
            replacement_ir.name != replacement.name
            or replacement_ir.signal_type != replacement.signal_type
            or replacement_digest != replacement.expected_semantic_sha256
        ):
            raise AuthoringError(
                f"operation {operation.operation_id}: replacement signal identity disagrees"
            )
        replacement_handle = replacement_ir.handle
    else:
        if reserved_signal_role(replacement.name) is not None:
            raise AuthoringError(
                f"operation {operation.operation_id}: {replacement.name!r} is a SIMPL reserved signal name"
            )
        if replacement.name.casefold() in {
            signal.name.casefold() for signal in before.signals.values()
        }:
            raise AuthoringError(
                f"operation {operation.operation_id}: created signal name already exists"
            )
        replacement_handle = max(before.signals, default=0) + 1
        created_semantic = {
            "handle": replacement_handle,
            "name": replacement.name,
            "signal_type": replacement.signal_type,
            "drivers": [selected_ref] if ref_kind == "drivers" else [],
            "consumers": [selected_ref] if ref_kind == "consumers" else [],
        }

    remaining_current = {
        "drivers": [dict(item) for item in current_semantic["drivers"]],
        "consumers": [dict(item) for item in current_semantic["consumers"]],
    }
    remaining_current[ref_kind].remove(selected_ref)
    if operation.delete_old_signal and (
        remaining_current["drivers"] or remaining_current["consumers"]
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: old signal remains shared after detachment"
        )

    signal_blocks = {
        int(block.get("H") or 0): block
        for block in document.blocks
        if block.obj_type == "Sg" and block.get_int("H") is not None
    }
    old_block = signal_blocks.get(current_ir.handle)
    if old_block is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: current signal raw block is absent"
        )

    target_pairs_before = list(target_block.pairs)
    excluded_before = {id(target_block)}
    if operation.delete_old_signal:
        excluded_before.add(id(old_block))
    untouched_before = [
        _raw_block_identity(block)
        for block in document.blocks
        if id(block) not in excluded_before
    ]

    pin_field = ("I" if operation.direction == "input" else "O") + str(operation.pin)
    try:
        require_pin_within_shape(target_block.pairs, pin_field)
    except PinShapeError as exc:
        raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc
    target_block.set(pin_field, str(replacement_handle))
    expected_target_pairs = [
        (key, str(replacement_handle) if key == pin_field else value)
        for key, value in target_pairs_before
    ]
    if target_block.pairs != expected_target_pairs:
        raise AuthoringError("rebind changed more than the selected raw pin field")
    if operation.delete_old_signal:
        document.blocks = [block for block in document.blocks if block is not old_block]
    created_block: RawBlock | None = None
    if created_semantic is not None:
        pairs = [
            ("ObjTp", "Sg"),
            ("H", str(replacement_handle)),
            ("Nm", replacement.name),
        ]
        signal_type_code = {"digital": None, "analog": "2", "serial": "4"}[
            replacement.signal_type
        ]
        if signal_type_code is not None:
            pairs.append(("SgTp", signal_type_code))
        created_block = RawBlock(pairs)
        _insert_after_type(document, "Sg", [created_block])

    excluded_after = {id(target_block)}
    if created_block is not None:
        excluded_after.add(id(created_block))
    untouched_after = [
        _raw_block_identity(block)
        for block in document.blocks
        if id(block) not in excluded_after
    ]
    if untouched_after != untouched_before:
        raise AuthoringError("rebind changed unrelated raw blocks or their order")

    candidate = document.to_bytes()
    proposed_sha256 = sha256(candidate).hexdigest()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")
    with tempfile.TemporaryDirectory(prefix="simplwin-author-rebind-validate-") as raw:
        candidate_path = Path(raw) / PurePosixPath(plan.entrypoint).name
        candidate_path.write_bytes(candidate)
        reparsed = RawDocument.parse(candidate_path)
        if reparsed.to_bytes() != candidate:
            raise AuthoringError("edited source failed byte-faithful strict reparse")
        after = Program.from_raw(reparsed, path=plan.entrypoint)
    _validate_editable_document(reparsed, after)
    reparsed_target = after.symbols.get(target.handle)
    if reparsed_target is None:
        raise AuthoringError("rebound target disappeared after strict reparse")
    reparsed_handles = (
        reparsed_target.inputs
        if operation.direction == "input"
        else reparsed_target.outputs
    )
    if reparsed_handles.get(operation.pin) != replacement_handle:
        raise AuthoringError("rebound pin changed after strict reparse")
    if operation.delete_old_signal and current_ir.handle in after.signals:
        raise AuthoringError("deleted old signal reappeared after strict reparse")
    if created_semantic is not None:
        created_typed = after.signals.get(replacement_handle)
        if (
            created_typed is None
            or created_typed.name != replacement.name
            or created_typed.sig_type != replacement.signal_type
        ):
            raise AuthoringError("created replacement changed after strict reparse")

    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"candidate is not expressible as semantic-program/v1: {exc}"
        ) from exc
    after_symbols = {item.handle: item.to_dict() for item in after_ir.symbols}
    after_signals = {item.handle: item.to_dict() for item in after_ir.signals}
    expected_after_symbol = dict(target_semantic)
    changed_symbol_field = "inputs" if operation.direction == "input" else "outputs"
    expected_after_symbol[changed_symbol_field] = [
        {
            **dict(binding),
            "signal_handle": (
                replacement_handle
                if binding["pin"] == operation.pin
                else binding["signal_handle"]
            ),
        }
        for binding in target_semantic[changed_symbol_field]
    ]
    if after_symbols.get(target.handle) != expected_after_symbol:
        raise AuthoringError("rebound target semantic identity disagrees")
    expected_changed_signals: dict[int, dict[str, Any]] = {}
    removed_semantic = current_semantic if operation.delete_old_signal else None
    if not operation.delete_old_signal:
        current_after = dict(current_semantic)
        current_after[ref_kind] = remaining_current[ref_kind]
        expected_changed_signals[current_ir.handle] = {
            "before": current_semantic,
            "after": current_after,
        }
    if replacement_before is not None:
        replacement_after = dict(replacement_before)
        replacement_after[ref_kind] = sorted(
            [*replacement_before[ref_kind], selected_ref],
            key=lambda item: (item["symbol_handle"], item["pin"]),
        )
        expected_changed_signals[replacement_handle] = {
            "before": replacement_before,
            "after": replacement_after,
        }
    expected_footprint = {
        "before_symbol": target_semantic,
        "after_symbol": expected_after_symbol,
        "added_signal": created_semantic,
        "removed_signal": removed_semantic,
        "changed_signals": expected_changed_signals,
    }
    if (
        created_semantic is not None
        and after_signals.get(replacement_handle) != created_semantic
    ):
        raise AuthoringError("created replacement semantic identity disagrees")
    semantic_delta = compute_semantic_delta(before_ir, after_ir)
    try:
        validate_rebind_delta(semantic_delta, expected_footprint)
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic rebind delta rejected: {exc}") from exc

    build = (
        _analyze_candidate(context, store, candidate, plan.entrypoint)
        if native_build
        else None
    )
    if (
        build is not None
        and build.report["semantic_ir"]["model_sha256"] != after_ir.model_sha256
    ):
        raise AuthoringError(
            "candidate native build semantic_ir digest disagrees with the "
            "independently derived candidate IR digest"
        )

    created_record = None
    if created_semantic is not None:
        created_record = {
            "handle": replacement_handle,
            "name": replacement.name,
            "signal_type": replacement.signal_type,
            "semantic_sha256": semantic_entity_sha256("signal", created_semantic),
        }
    deleted_record = None
    if removed_semantic is not None:
        deleted_record = {
            "handle": current_ir.handle,
            "name": current_ir.name,
            "signal_type": current_ir.signal_type,
            "semantic_sha256": current_digest,
        }
    replacement_after_semantic = after_signals[replacement_handle]
    current_record = {
        "handle": current_ir.handle,
        "name": current_ir.name,
        "signal_type": current_ir.signal_type,
        "semantic_sha256": current_digest,
    }
    replacement_record = {
        "mode": replacement.mode,
        "handle": replacement_handle,
        "name": replacement.name,
        "signal_type": replacement.signal_type,
        "before_semantic_sha256": (
            replacement.expected_semantic_sha256
            if replacement.mode == "existing"
            else None
        ),
        "after_semantic_sha256": semantic_entity_sha256(
            "signal", replacement_after_semantic
        ),
    }
    raw_ledger_sha256 = sha256(canonical_json(untouched_before)).hexdigest()
    resolved = _ResolvedPinRebind(
        operation.operation_id,
        target.handle,
        operation.parent_handle,
        symbol_code,
        target_semantic_sha256,
        operation.direction,
        operation.pin,
        operation.cue,
        current_ir.handle,
        replacement_handle,
        current_record,
        replacement_record,
        created_record,
        deleted_record,
    )
    operation_evidence = (
        _rebind_operation_evidence(
            resolved, raw_ledger_sha256, op=op, contract_evidence=contract_evidence
        ),
    )
    semantic_report = _semantic_report(
        plan,
        before_ir,
        after_ir,
        semantic_delta,
        candidate_ir_matches_native_build=True if build is not None else None,
    )
    created_records = () if created_record is None else (created_record,)
    deleted_records = () if deleted_record is None else (deleted_record,)
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed_sha256,
        "created_signal": created_record,
        "deleted_signal": deleted_record,
        "operations": list(operation_evidence),
        "native_build_analysis": (
            build.report
            if build is not None
            else {"status": "deferred", "provider": "cleanroom-native"}
        ),
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(semantic_delta)).hexdigest(),
        },
    }
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed_sha256,
        build=build,
        created_signals=created_records,
        deleted_signals=deleted_records,
        operation_evidence=operation_evidence,
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
    )


def _prepare_rebind_v10(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV10,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
) -> _PreparedCandidate:
    """A duration edit must decode the existing literal through the same encoder gate as its replacement."""

    operation = plan.operations[0]
    selector = operation.stock_symbol
    try:
        resolution = StockSymbolCatalogResolver(store, context.lock).resolve(
            selector.query
        )
    except RuntimeError as exc:
        raise AuthoringError(str(exc)) from exc
    descriptor = resolution.descriptor
    entry = resolution.entry
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: resolved stock-symbol asset "
            "identity disagrees"
        )
    if entry.entry_digest != selector.expected_entry_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol entry digest disagrees"
        )
    if entry.shape_digest != selector.expected_shape_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol shape digest disagrees"
        )
    if entry.code != selector.code:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol code disagrees"
        )
    if entry.encoder_profile != selector.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol encoder profile disagrees"
        )
    if not isinstance(entry, StockSymbolEntryV2):
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v10 requires a v2 stock-symbol entry"
        )
    if not entry.parameters or any(
        parameter.domain != "duration-literal"
        or parameter.cardinality != "fixed"
        or parameter.policy != "required"
        for parameter in entry.parameters
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v10 supports only stock symbols "
            "whose declared parameters are all fixed required duration-literal values"
        )
    support = stock_symbol_policy_encoder_support(
        entry.code,
        input_types=tuple(pin.signal_type for pin in entry.input_pins),
        output_types=tuple(pin.signal_type for pin in entry.output_pins),
        input_policies=tuple(pin.binding_policy for pin in entry.input_pins),
        output_policies=tuple(pin.binding_policy for pin in entry.output_pins),
        parameter_count=len(entry.parameters),
    )
    if not support["eligible"] or support["profile"] != entry.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: stock-symbol code/shape/profile "
            "is not natively encodable"
        )

    target = before.symbols.get(operation.symbol_handle)
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol is absent"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.smc != entry.code or target.name != entry.display_name:
        raise AuthoringError(
            f"operation {operation.operation_id}: target stock-symbol class/name disagrees"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    if target_ir.device_handle is not None:
        raise AuthoringError(
            f"operation {operation.operation_id}: device-carried symbols are unsupported"
        )
    if target_ir.actual_children or target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has children"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )
    if set(target.params) != {parameter.index for parameter in entry.parameters}:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parameter shape disagrees "
            "with catalog"
        )

    matches = [
        parameter
        for parameter in entry.parameters
        if parameter.index == operation.parameter
    ]
    if len(matches) != 1 or matches[0].cue != operation.cue:
        raise AuthoringError(
            f"operation {operation.operation_id}: parameter/cue disagrees with catalog"
        )

    if target.params.get(operation.parameter) != operation.current_literal:
        raise AuthoringError(
            f"operation {operation.operation_id}: current parameter value disagrees"
        )
    try:
        current_decoded = validate_duration_literal(operation.current_literal)
    except ValueError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: current parameter literal is invalid: {exc}"
        ) from exc
    try:
        new_decoded = validate_duration_literal(operation.new_literal)
    except ValueError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: new parameter literal is invalid: {exc}"
        ) from exc

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent = before.symbols.get(operation.parent_handle)
    if target_block is None or parent is None or parent.smc != 156:
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent raw carriage is invalid"
        )

    return _apply_parameter_edit(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=target_block,
        target_semantic=target_semantic,
        target_semantic_sha256=target_semantic_sha256,
        symbol_code=entry.code,
        new_literal=operation.new_literal,
        current_decoded=current_decoded,
        new_decoded=new_decoded,
        contract_evidence={
            "encoder_profile": entry.encoder_profile,
            "catalog": {
                "role": resolution.role,
                "asset_id": descriptor.asset_id,
                "version": descriptor.version,
                "sha256": descriptor.sha256,
                "entry_digest": entry.entry_digest,
                "shape_digest": entry.shape_digest,
            },
        },
        native_build=native_build,
    )


def _apply_parameter_edit(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV10 | EditPlanV12,
    operation: Any,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    target: Any,
    target_block: RawBlock,
    target_semantic: Mapping[str, Any],
    target_semantic_sha256: str,
    symbol_code: int,
    new_literal: str,
    current_decoded: Mapping[str, Any],
    new_decoded: Mapping[str, Any],
    contract_evidence: Mapping[str, Any],
    native_build: bool,
    op: str = "edit-parameter-value",
    post_edit_check: Callable[[RawDocument, Program], None] | None = None,
) -> _PreparedCandidate:
    pin_field = f"P{operation.parameter}"
    target_pairs_before = list(target_block.pairs)
    untouched_before = [
        _raw_block_identity(block)
        for block in document.blocks
        if block is not target_block
    ]

    target_block.set(pin_field, new_literal)
    expected_target_pairs = [
        (key, new_literal if key == pin_field else value)
        for key, value in target_pairs_before
    ]
    if target_block.pairs != expected_target_pairs:
        raise AuthoringError("parameter edit changed more than the selected raw field")

    untouched_after = [
        _raw_block_identity(block)
        for block in document.blocks
        if block is not target_block
    ]
    if untouched_after != untouched_before:
        raise AuthoringError(
            "parameter edit changed unrelated raw blocks or their order"
        )

    candidate = document.to_bytes()
    proposed_sha256 = sha256(candidate).hexdigest()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")
    with tempfile.TemporaryDirectory(prefix="simplwin-author-param-validate-") as raw:
        candidate_path = Path(raw) / PurePosixPath(plan.entrypoint).name
        candidate_path.write_bytes(candidate)
        reparsed = RawDocument.parse(candidate_path)
        if reparsed.to_bytes() != candidate:
            raise AuthoringError("edited source failed byte-faithful strict reparse")
        after = Program.from_raw(reparsed, path=plan.entrypoint)
    _validate_editable_document(reparsed, after)
    if post_edit_check is not None:
        post_edit_check(reparsed, after)
    reparsed_target = after.symbols.get(target.handle)
    if reparsed_target is None:
        raise AuthoringError("edited target disappeared after strict reparse")
    if reparsed_target.params.get(operation.parameter) != new_literal:
        raise AuthoringError("edited parameter changed after strict reparse")
    unrelated_before = {
        index: value
        for index, value in target.params.items()
        if index != operation.parameter
    }
    unrelated_after = {
        index: value
        for index, value in reparsed_target.params.items()
        if index != operation.parameter
    }
    if unrelated_after != unrelated_before:
        raise AuthoringError("parameter edit changed an unrelated parameter value")

    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"candidate is not expressible as semantic-program/v1: {exc}"
        ) from exc
    after_symbols = {item.handle: item.to_dict() for item in after_ir.symbols}
    expected_after_symbol = dict(target_semantic)
    expected_after_symbol["parameters"] = [
        {
            **dict(item),
            "value": (
                new_literal if item["index"] == operation.parameter else item["value"]
            ),
        }
        for item in target_semantic["parameters"]
    ]
    if after_symbols.get(target.handle) != expected_after_symbol:
        raise AuthoringError("edited target semantic identity disagrees")

    expected_footprint = {
        "before_symbol": target_semantic,
        "after_symbol": expected_after_symbol,
        "added_signal": None,
        "removed_signal": None,
        "changed_signals": {},
    }
    semantic_delta = compute_semantic_delta(before_ir, after_ir)
    try:
        validate_rebind_delta(semantic_delta, expected_footprint)
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic parameter-edit delta rejected: {exc}") from exc

    build = (
        _analyze_candidate(context, store, candidate, plan.entrypoint)
        if native_build
        else None
    )
    if (
        build is not None
        and build.report["semantic_ir"]["model_sha256"] != after_ir.model_sha256
    ):
        raise AuthoringError(
            "candidate native build semantic_ir digest disagrees with the "
            "independently derived candidate IR digest"
        )

    raw_ledger_sha256 = sha256(canonical_json(untouched_before)).hexdigest()
    resolved = _ResolvedParameterEdit(
        operation.operation_id,
        target.handle,
        operation.parent_handle,
        symbol_code,
        target_semantic_sha256,
        operation.parameter,
        operation.cue,
        dict(current_decoded),
        dict(new_decoded),
    )
    operation_evidence = (
        _parameter_edit_operation_evidence(
            resolved, raw_ledger_sha256, contract_evidence=contract_evidence, op=op
        ),
    )
    semantic_report = _semantic_report(
        plan,
        before_ir,
        after_ir,
        semantic_delta,
        candidate_ir_matches_native_build=True if build is not None else None,
    )
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed_sha256,
        "operations": list(operation_evidence),
        "native_build_analysis": (
            build.report
            if build is not None
            else {"status": "deferred", "provider": "cleanroom-native"}
        ),
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(semantic_delta)).hexdigest(),
        },
    }
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed_sha256,
        build=build,
        created_signals=(),
        deleted_signals=(),
        operation_evidence=operation_evidence,
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
    )


def _parameter_edit_operation_evidence(
    item: _ResolvedParameterEdit,
    raw_ledger_sha256: str,
    *,
    contract_evidence: Mapping[str, Any],
    op: str = "edit-parameter-value",
) -> dict[str, Any]:
    return {
        "operation_id": item.operation_id,
        "op": op,
        "symbol_handle": item.handle,
        "parent_handle": item.parent_handle,
        "symbol_code": item.symbol_code,
        "symbol_semantic_sha256": item.symbol_semantic_sha256,
        "parameter": item.parameter,
        "cue": item.cue,
        "current": dict(item.current),
        "replacement": dict(item.replacement),
        **{key: value for key, value in contract_evidence.items()},
        "untouched_raw_block_ledger_sha256": raw_ledger_sha256,
    }


def _prepare_module_parameter_v12(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV12,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
) -> _PreparedCandidate:
    """Sparse module instances still address parameters by their locked interface indices."""

    if native_build:
        raise AuthoringError(
            "edit-plan/v12 has no native build provider: the native encoder "
            "covers no user-module parameter"
        )

    operation = plan.operations[0]
    selector = operation.module
    target = before.symbols.get(operation.symbol_handle)
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol is absent"
        )
    if target.smc != 155:
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v12 edits only "
            f"SmC=155 module instances, observed SmC={target.smc}"
        )
    if selector.query != target.name:
        raise AuthoringError(
            f"operation {operation.operation_id}: module selector does not name "
            "the target instance's own module"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    if target_ir.device_handle is not None:
        raise AuthoringError(
            f"operation {operation.operation_id}: device-carried symbols are unsupported"
        )
    if target_ir.actual_children or target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has children"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent = before.symbols.get(operation.parent_handle)
    if target_block is None or parent is None or parent.smc != 156:
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent raw carriage is invalid"
        )

    subject = f"module {module_query_identity(selector.query)}"
    try:
        resolution, interface = resolve_locked_module_interface(
            CatalogResolver(store, context.lock),
            query=selector.query,
            version=selector.version,
            expected_asset_id=selector.expected_asset_id,
            expected_sha256=selector.expected_sha256,
            expected_interface_sha256=selector.expected_interface_sha256,
        )
        pre_edit_group_state = validate_module_instance_carriage(
            target_block, interface, subject=subject
        )
    except ModulePinContractError as exc:
        raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc

    parameters = interface.parameters
    if not 1 <= operation.parameter <= len(parameters):
        raise AuthoringError(
            f"operation {operation.operation_id}: parameter {operation.parameter} is "
            "not declared by the locked interface"
        )
    declared_cue = parameters[operation.parameter - 1]
    if declared_cue != operation.cue:
        raise AuthoringError(
            f"operation {operation.operation_id}: parameter cue disagrees with the "
            "locked interface"
        )
    if declared_cue == RESERVED_MODULE_PARAMETER_REFERENCE_CUE:
        raise AuthoringError(
            f"operation {operation.operation_id}: parameter is the module's reserved "
            "reference-name slot, not an editable value"
        )

    if target.params.get(operation.parameter) != operation.current_literal:
        raise AuthoringError(
            f"operation {operation.operation_id}: current parameter value disagrees"
        )
    try:
        current_decoded = decode_domain_literal(
            operation.domain, operation.current_literal
        )
    except ParameterDomainError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: current parameter literal does not "
            f"decode under domain {operation.domain!r}: {exc}"
        ) from exc

    if operation.new_value.mode == "bytes":
        try:
            new_bytes = parse_new_byte_sequence(operation.new_value.bytes_hex)
        except ParameterDomainError as exc:
            raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc
        new_literal = encode_byte_sequence(new_bytes)
    else:
        new_literal = operation.new_value.literal
    if new_literal == operation.current_literal:
        raise AuthoringError(
            f"operation {operation.operation_id}: new parameter value equals the "
            "current value"
        )
    try:
        new_decoded = decode_domain_literal(operation.domain, new_literal)
    except ParameterDomainError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: new parameter literal does not "
            f"decode under domain {operation.domain!r}: {exc}"
        ) from exc

    def _post_edit_check(reparsed: RawDocument, after: Program) -> None:
        after_block = _symbol_blocks(reparsed).get(target.handle)
        if after_block is None:
            raise AuthoringError(
                f"operation {operation.operation_id}: target raw block is absent "
                "after the edit"
            )
        post_edit_group_state = validate_module_instance_carriage(
            after_block, interface, subject=subject
        )
        if post_edit_group_state != pre_edit_group_state:
            raise AuthoringError(
                f"operation {operation.operation_id}: group-state derivation "
                "disagrees after the parameter edit"
            )

    return _apply_parameter_edit(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=target_block,
        target_semantic=target_semantic,
        target_semantic_sha256=target_semantic_sha256,
        symbol_code=155,
        new_literal=new_literal,
        current_decoded=current_decoded,
        new_decoded=new_decoded,
        contract_evidence={
            "domain": operation.domain,
            "module": {
                "role": resolution.role,
                "asset_id": resolution.descriptor.asset_id,
                "version": resolution.descriptor.version,
                "sha256": resolution.descriptor.sha256,
                "interface_sha256": interface.interface_sha256,
                "module_identity_sha256": interface.module_identity_sha256,
                "declared_parameters": len(interface.parameters),
            },
            "group_state_rederived_post_edit": True,
            "result_disclaimer": (
                "this result proves representation only -- the field carries "
                "exactly these bytes, in this notation -- and does not "
                "establish whether or how any consumer decodes them"
            ),
        },
        native_build=native_build,
        op="edit-module-parameter-value",
        post_edit_check=_post_edit_check,
    )


def _resolve_retype_side(
    resolver: StockSymbolCatalogResolver,
    operation: Any,
    selector: Any,
    *,
    label: str,
) -> tuple[Any, Any, dict[str, Any]]:
    try:
        resolution = resolver.resolve(selector.query)
    except RuntimeError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: {label} stock symbol: {exc}"
        ) from exc
    descriptor = resolution.descriptor
    entry = resolution.entry
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: resolved {label} stock-symbol "
            "asset identity disagrees"
        )
    if entry.entry_digest != selector.expected_entry_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: {label} stock-symbol entry "
            "digest disagrees"
        )
    if entry.shape_digest != selector.expected_shape_digest:
        raise AuthoringError(
            f"operation {operation.operation_id}: {label} stock-symbol shape "
            "digest disagrees"
        )
    if entry.code != selector.code:
        raise AuthoringError(
            f"operation {operation.operation_id}: {label} stock-symbol code disagrees"
        )
    if entry.encoder_profile != selector.encoder_profile:
        raise AuthoringError(
            f"operation {operation.operation_id}: {label} stock-symbol encoder "
            "profile disagrees"
        )
    catalog = {
        "role": resolution.role,
        "asset_id": descriptor.asset_id,
        "version": descriptor.version,
        "sha256": descriptor.sha256,
    }
    return entry, descriptor, catalog


def _prepare_retype_v11(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV11,
    source_bytes: bytes,
    document: RawDocument,
    document_program: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
) -> _PreparedCandidate:
    before = document_program
    operation = plan.operations[0]
    resolver = StockSymbolCatalogResolver(store, context.lock)
    current_entry, _current_descriptor, current_catalog = _resolve_retype_side(
        resolver, operation, operation.current_stock_symbol, label="current"
    )
    replacement_entry, _replacement_descriptor, replacement_catalog = (
        _resolve_retype_side(
            resolver, operation, operation.replacement_stock_symbol, label="replacement"
        )
    )
    try:
        contract = validate_retype_contract(
            current_entry,
            replacement_entry,
            current_catalog=current_catalog,
            replacement_catalog=replacement_catalog,
        )
    except StockRetypeError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: [{exc.code}] {exc}"
        ) from exc

    target = before.symbols.get(operation.symbol_handle)
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol is absent"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.smc != current_entry.code:
        raise AuthoringError(
            f"operation {operation.operation_id}: target stock-symbol class disagrees"
        )
    if target.name not in (current_entry.display_name, replacement_entry.display_name):
        raise AuthoringError(
            f"operation {operation.operation_id}: target stock-symbol display label "
            "is untrusted: it is neither the resolved current nor the resolved "
            "replacement catalog display name"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    if target_ir.device_handle is not None:
        raise AuthoringError(
            f"operation {operation.operation_id}: device-carried symbols are unsupported"
        )
    if target_ir.actual_children or target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has children"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )
    if target.params:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol carries parameter values"
        )
    declared_inputs = [pin.index for pin in current_entry.input_pins]
    declared_outputs = [pin.index for pin in current_entry.output_pins]
    if (
        sorted(target.inputs) != declared_inputs
        or sorted(target.outputs) != declared_outputs
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target pin shape disagrees with catalog"
        )

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent = before.symbols.get(operation.parent_handle)
    if target_block is None or parent is None or parent.smc != 156:
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent raw carriage is invalid"
        )
    smvr = target_block.get("SmVr")
    if not isinstance(smvr, str) or not smvr:
        raise AuthoringError(
            f"operation {operation.operation_id}: target block lacks its SmVr"
        )
    # Use the carried catalog label when reconstructing the original block, since either admissible label can appear.
    canonical_before = _stock_symbol_block_v3(
        target.handle,
        current_entry.code,
        target.name,
        smvr,
        operation.parent_handle,
        "",
        len(current_entry.input_pins),
        len(current_entry.output_pins),
        dict(target.inputs),
        dict(target.outputs),
        {},
    )
    if target_block.pairs != canonical_before.pairs:
        raise AuthoringError(
            f"operation {operation.operation_id}: target raw block is not the exact "
            "canonical stock-symbol carriage this retype can substitute"
        )
    canonical_after = _stock_symbol_block_v3(
        target.handle,
        replacement_entry.code,
        replacement_entry.display_name,
        smvr,
        operation.parent_handle,
        "",
        len(replacement_entry.input_pins),
        len(replacement_entry.output_pins),
        dict(target.inputs),
        dict(target.outputs),
        {},
    )

    return _apply_stock_retype(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=target_block,
        expected_pairs=list(canonical_after.pairs),
        target_semantic=target_semantic,
        target_semantic_sha256=target_semantic_sha256,
        current_entry=current_entry,
        replacement_entry=replacement_entry,
        contract=contract,
        catalog=current_catalog,
        native_build=native_build,
    )


def _apply_stock_retype(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV11,
    operation: Any,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    target: Any,
    target_block: RawBlock,
    expected_pairs: list[tuple[str, str]],
    target_semantic: Mapping[str, Any],
    target_semantic_sha256: str,
    current_entry: Any,
    replacement_entry: Any,
    contract: Mapping[str, Any],
    catalog: Mapping[str, Any],
    native_build: bool,
) -> _PreparedCandidate:
    """A retyped instance must match the block a fresh insertion of the destination class would emit."""

    target_pairs_before = list(target_block.pairs)
    untouched_before = [
        _raw_block_identity(block)
        for block in document.blocks
        if block is not target_block
    ]

    target_block.set("SmC", str(replacement_entry.code))
    target_block.set("Nm", replacement_entry.display_name)
    if target_block.pairs != expected_pairs:
        raise AuthoringError(
            "retype did not produce the canonical destination stock-symbol block"
        )
    changed = [
        key
        for (key, before_value), (_, after_value) in zip(
            target_pairs_before, target_block.pairs
        )
        if before_value != after_value
    ]
    expected_changed = (
        ["SmC"] if target.name == replacement_entry.display_name else ["SmC", "Nm"]
    )
    if changed != expected_changed:
        raise AuthoringError("retype changed more than the class fields")

    untouched_after = [
        _raw_block_identity(block)
        for block in document.blocks
        if block is not target_block
    ]
    if untouched_after != untouched_before:
        raise AuthoringError("retype changed unrelated raw blocks or their order")

    candidate = document.to_bytes()
    proposed_sha256 = sha256(candidate).hexdigest()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")
    with tempfile.TemporaryDirectory(prefix="simplwin-author-retype-validate-") as raw:
        candidate_path = Path(raw) / PurePosixPath(plan.entrypoint).name
        candidate_path.write_bytes(candidate)
        reparsed = RawDocument.parse(candidate_path)
        if reparsed.to_bytes() != candidate:
            raise AuthoringError("edited source failed byte-faithful strict reparse")
        after = Program.from_raw(reparsed, path=plan.entrypoint)
    _validate_editable_document(reparsed, after)
    reparsed_target = after.symbols.get(target.handle)
    if reparsed_target is None:
        raise AuthoringError("edited target disappeared after strict reparse")
    if (
        reparsed_target.smc != replacement_entry.code
        or reparsed_target.name != replacement_entry.display_name
    ):
        raise AuthoringError("edited stock-symbol class changed after strict reparse")
    if (
        reparsed_target.inputs != target.inputs
        or reparsed_target.outputs != target.outputs
        or reparsed_target.params != target.params
        or reparsed_target.parent != target.parent
    ):
        raise AuthoringError(
            "retype changed the instance's bindings, parent or parameters"
        )

    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(
            f"candidate is not expressible as semantic-program/v1: {exc}"
        ) from exc
    after_symbols = {item.handle: item.to_dict() for item in after_ir.symbols}
    expected_after_symbol = {
        **dict(target_semantic),
        "name": replacement_entry.display_name,
        "symbol_class": replacement_entry.code,
    }
    if after_symbols.get(target.handle) != expected_after_symbol:
        raise AuthoringError("edited target semantic identity disagrees")

    expected_footprint = {
        "before_symbol": target_semantic,
        "after_symbol": expected_after_symbol,
        "added_signal": None,
        "removed_signal": None,
        "changed_signals": {},
    }
    semantic_delta = compute_semantic_delta(before_ir, after_ir)
    try:
        validate_rebind_delta(semantic_delta, expected_footprint)
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic retype delta rejected: {exc}") from exc

    build = (
        _analyze_candidate(context, store, candidate, plan.entrypoint)
        if native_build
        else None
    )
    if (
        build is not None
        and build.report["semantic_ir"]["model_sha256"] != after_ir.model_sha256
    ):
        raise AuthoringError(
            "candidate native build semantic_ir digest disagrees with the "
            "independently derived candidate IR digest"
        )

    raw_ledger_sha256 = sha256(canonical_json(untouched_before)).hexdigest()
    operation_evidence = (
        _stock_retype_operation_evidence(
            operation,
            target.handle,
            target_semantic_sha256,
            current_entry,
            replacement_entry,
            contract,
            catalog,
            raw_ledger_sha256,
        ),
    )
    semantic_report = _semantic_report(
        plan,
        before_ir,
        after_ir,
        semantic_delta,
        candidate_ir_matches_native_build=True if build is not None else None,
    )
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed_sha256,
        "operations": list(operation_evidence),
        "native_build_analysis": (
            build.report
            if build is not None
            else {"status": "deferred", "provider": "cleanroom-native"}
        ),
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(semantic_delta)).hexdigest(),
        },
    }
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed_sha256,
        build=build,
        created_signals=(),
        deleted_signals=(),
        operation_evidence=operation_evidence,
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
    )


def _retype_side_evidence(entry: Any) -> dict[str, Any]:
    return {
        "code": entry.code,
        "canonical_name": entry.canonical_name,
        "display_name": entry.display_name,
        "entry_digest": entry.entry_digest,
        "shape_digest": entry.shape_digest,
    }


def _stock_retype_operation_evidence(
    operation: Any,
    handle: int,
    symbol_semantic_sha256: str,
    current_entry: Any,
    replacement_entry: Any,
    contract: Mapping[str, Any],
    catalog: Mapping[str, Any],
    raw_ledger_sha256: str,
) -> dict[str, Any]:
    return {
        "operation_id": operation.operation_id,
        "op": "retype-stock-symbol",
        "symbol_handle": handle,
        "parent_handle": operation.parent_handle,
        "symbol_semantic_sha256": symbol_semantic_sha256,
        "current": _retype_side_evidence(current_entry),
        "replacement": _retype_side_evidence(replacement_entry),
        "encoder_profile": replacement_entry.encoder_profile,
        "interface_contract_sha256": contract["contract_sha256"],
        "declared_input_count": contract["declared_input_count"],
        "declared_output_count": contract["declared_output_count"],
        "catalog": dict(catalog),
        "untouched_raw_block_ledger_sha256": raw_ledger_sha256,
    }


def _prepare_rebind_v7(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV7,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
) -> _PreparedCandidate:
    operation = plan.operations[0]
    selector = operation.module
    target = before.symbols.get(operation.symbol_handle)
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol is absent"
        )
    if target.smc != 155:
        raise AuthoringError(
            f"operation {operation.operation_id}: edit v7 rebinds only "
            f"SmC=155 module instances, observed SmC={target.smc}"
        )
    if selector.query != target.name:
        raise AuthoringError(
            f"operation {operation.operation_id}: module selector does not name "
            "the target instance's own module"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    if target_ir.device_handle is not None:
        raise AuthoringError(
            f"operation {operation.operation_id}: device-carried symbols are unsupported"
        )
    if target_ir.actual_children or target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has children"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent_block = blocks.get(operation.parent_handle)
    parent = before.symbols.get(operation.parent_handle)
    if (
        target_block is None
        or parent_block is None
        or parent is None
        or parent.smc != 156
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent raw carriage is invalid"
        )

    try:
        contract, interface = module_pin_contract(
            CatalogResolver(store, context.lock),
            target_block,
            query=selector.query,
            version=selector.version,
            expected_asset_id=selector.expected_asset_id,
            expected_sha256=selector.expected_sha256,
            expected_interface_sha256=selector.expected_interface_sha256,
            direction=operation.direction,
            pin=operation.pin,
            cue=operation.cue,
        )
    except ModulePinContractError as exc:
        raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc

    signal_types = {
        signal.handle: signal.sig_type for signal in before.signals.values()
    }
    try:
        module_instance_type_agreement(
            interface, target.inputs, target.outputs, signal_types
        )
    except ModulePinContractError as exc:
        raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc

    _validate_parent_children_exact(parent_block, before)
    if _raw_declared_children(parent_block).count(target.handle) != 1:
        raise AuthoringError(
            f"operation {operation.operation_id}: parent does not declare target exactly once"
        )
    target_handles = target.inputs if operation.direction == "input" else target.outputs
    if target_handles.get(operation.pin) != operation.current_signal.handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: current pin binding disagrees"
        )

    return _apply_pin_rebind(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=target_block,
        target_semantic=target_semantic,
        target_semantic_sha256=target_semantic_sha256,
        required_type=contract.signal_type,
        symbol_code=155,
        op="rebind-module-pin",
        contract_evidence={"module": contract.to_evidence()},
        native_build=native_build,
    )


def _device_blocks(document: RawDocument) -> dict[str, RawBlock]:
    blocks: dict[str, RawBlock] = {}
    for block in document.blocks:
        if block.obj_type != "Dv":
            continue
        handles = block.get_all("H")
        if len(handles) != 1:
            raise AuthoringError("a device block declares no single handle")
        if handles[0] in blocks:
            raise AuthoringError("two device blocks declare the same handle")
        blocks[handles[0]] = block
    return blocks


@dataclass(frozen=True)
class _ResolvedDeviceRebindTarget:
    operation: Any
    target: Any
    target_ir: Any
    target_semantic: dict[str, Any]
    target_semantic_sha256: str
    target_block: RawBlock
    parent_block: RawBlock
    device_block: RawBlock
    library: Any
    signal_types: dict[int, str]


def _resolve_device_rebind_target(
    plan: EditPlanV8 | EditPlanV9,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    schema: str,
    native_build: bool,
    device_symbol_search_roots: Sequence[str | Path],
) -> _ResolvedDeviceRebindTarget:
    if native_build:
        raise AuthoringError(
            f"{schema} has no native build provider: the native encoder "
            "covers no device symbol family"
        )
    operation = plan.operations[0]
    selector = operation.device_symbol
    target = before.symbols.get(operation.symbol_handle)
    target_ir = next(
        (item for item in before_ir.symbols if item.handle == operation.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol is absent"
        )
    if target_ir.device_handle is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: {schema} rebinds only "
            "device-carried symbols"
        )
    if target.smc != selector.symbol_code:
        raise AuthoringError(
            f"operation {operation.operation_id}: the plan's symbol code does not "
            "name the target instance's own symbol class"
        )
    if str(target_ir.device_handle) != operation.device_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target device handle disagrees"
        )
    target_semantic = target_ir.to_dict()
    target_semantic_sha256 = semantic_entity_sha256("symbol", target_semantic)
    if target_semantic_sha256 != operation.expected_symbol_semantic_sha256:
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol semantic identity disagrees"
        )
    if target.parent != operation.parent_handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: target parent disagrees"
        )
    device_ir = next(
        (item for item in before_ir.devices if item.handle == operation.device_handle),
        None,
    )
    if device_ir is None:
        raise AuthoringError(
            f"operation {operation.operation_id}: target device is absent"
        )
    if (
        semantic_entity_sha256("device", device_ir.to_dict())
        != operation.expected_device_semantic_sha256
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target device identity, address "
            "or parentage disagrees"
        )
    if any(control.symbol_handle == target.handle for control in before_ir.controls):
        raise AuthoringError(
            f"operation {operation.operation_id}: target symbol has attached controls"
        )

    blocks = _symbol_blocks(document)
    target_block = blocks.get(target.handle)
    parent_block = blocks.get(operation.parent_handle)
    parent = before.symbols.get(operation.parent_handle)
    device_block = _device_blocks(document).get(operation.device_handle)
    if (
        target_block is None
        or parent_block is None
        or parent is None
        or device_block is None
    ):
        raise AuthoringError(
            f"operation {operation.operation_id}: target/parent/device raw carriage "
            "is invalid"
        )

    try:
        library = resolve_device_symbol_library(
            DeviceSymbolLibrarySelector.from_dict(selector.library_selector()),
            search_roots=device_symbol_search_roots,
        )
    except DeviceSymbolLibraryError as exc:
        raise AuthoringError(f"operation {operation.operation_id}: {exc}") from exc
    return _ResolvedDeviceRebindTarget(
        operation=operation,
        target=target,
        target_ir=target_ir,
        target_semantic=target_semantic,
        target_semantic_sha256=target_semantic_sha256,
        target_block=target_block,
        parent_block=parent_block,
        device_block=device_block,
        library=library,
        signal_types={
            signal.handle: signal.sig_type for signal in before.signals.values()
        },
    )


def _validate_device_rebind_carriage(
    resolved: _ResolvedDeviceRebindTarget, before: Program
) -> None:
    """Device-tree parents need child membership agreement regardless of document order."""

    operation = resolved.operation
    target = resolved.target
    _validate_parent_children_exact(resolved.parent_block, before, ordered=False)
    if _raw_declared_children(resolved.parent_block).count(target.handle) != 1:
        raise AuthoringError(
            f"operation {operation.operation_id}: parent does not declare target exactly once"
        )
    if resolved.target_block.get("mC") is not None:
        _validate_parent_children_exact(resolved.target_block, before, ordered=False)
    elif resolved.target_ir.actual_children or resolved.target_ir.declared_children:
        raise AuthoringError(
            f"operation {operation.operation_id}: target declares no child list but "
            "has children"
        )
    target_handles = target.inputs if operation.direction == "input" else target.outputs
    if target_handles.get(operation.pin) != operation.current_signal.handle:
        raise AuthoringError(
            f"operation {operation.operation_id}: current pin binding disagrees"
        )


def _prepare_rebind_v8(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV8,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> _PreparedCandidate:
    resolved = _resolve_device_rebind_target(
        plan,
        document,
        before,
        before_ir,
        schema="edit-plan/v8",
        native_build=native_build,
        device_symbol_search_roots=device_symbol_search_roots,
    )
    operation = resolved.operation
    selector = operation.device_symbol
    target = resolved.target
    try:
        contract = device_pin_contract(
            resolved.library,
            resolved.target_block,
            resolved.device_block,
            symbol_code=selector.symbol_code,
            symbol_handle=target.handle,
            expected_device_model_code=selector.device_model_code,
            expected_contract_sha256=selector.expected_contract_sha256,
            direction=operation.direction,
            pin=operation.pin,
            cue=operation.cue,
            subject=f"device symbol code {selector.symbol_code}",
        )
        device_instance_type_agreement(
            contract.shape, target.inputs, target.outputs, resolved.signal_types
        )
    except DevicePinContractError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: [{exc.code}] {exc}"
        ) from exc

    _validate_device_rebind_carriage(resolved, before)

    return _apply_pin_rebind(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=resolved.target_block,
        target_semantic=resolved.target_semantic,
        target_semantic_sha256=resolved.target_semantic_sha256,
        required_type=contract.pin.signal_type,
        symbol_code=target.smc,
        op="rebind-device-pin",
        contract_evidence={"device": contract.to_evidence()},
        native_build=native_build,
    )


def _prepare_rebind_v9(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV9,
    source_bytes: bytes,
    document: RawDocument,
    before: Program,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> _PreparedCandidate:
    resolved = _resolve_device_rebind_target(
        plan,
        document,
        before,
        before_ir,
        schema="edit-plan/v9",
        native_build=native_build,
        device_symbol_search_roots=device_symbol_search_roots,
    )
    operation = resolved.operation
    selector = operation.device_symbol
    target = resolved.target
    try:
        contract = expandable_device_pin_contract(
            resolved.library,
            resolved.target_block,
            resolved.device_block,
            symbol_code=selector.symbol_code,
            symbol_handle=target.handle,
            expected_device_model_code=selector.device_model_code,
            expected_contract_sha256=selector.expected_contract_sha256,
            expected_input_extents=operation.expected_input_extents,
            expected_output_extents=operation.expected_output_extents,
            direction=operation.direction,
            pin=operation.pin,
            cue=operation.cue,
            subject=f"expandable device symbol code {selector.symbol_code}",
        )
        expandable_instance_type_agreement(
            contract.space, target.inputs, target.outputs, resolved.signal_types
        )
    except ExpandableDevicePinContractError as exc:
        raise AuthoringError(
            f"operation {operation.operation_id}: [{exc.code}] {exc}"
        ) from exc

    _validate_device_rebind_carriage(resolved, before)

    return _apply_pin_rebind(
        context,
        store,
        plan,
        operation,
        source_bytes,
        document,
        before,
        before_ir,
        target=target,
        target_block=resolved.target_block,
        target_semantic=resolved.target_semantic,
        target_semantic_sha256=resolved.target_semantic_sha256,
        required_type=contract.pin.signal_type,
        symbol_code=target.smc,
        op="rebind-expandable-device-pin",
        contract_evidence={"expandable_device": contract.to_evidence()},
        native_build=native_build,
    )


@dataclass(frozen=True)
class PrimitiveStepAdvance:
    prepared: "_PreparedCandidate"
    next_lock: Any
    after_source: bytes
    after_source_sha256: str
    after_semantic_ir_sha256: str
    raw_ledger_sha256: str


def advance_primitive_step(
    root: Path,
    manifest_path: Path,
    lock_path: Path,
    source_path: Path,
    store: AssetStore,
    context: LockedProjectContext,
    child: (
        EditPlan
        | EditPlanV2
        | EditPlanV3
        | EditPlanV4
        | EditPlanV5
        | EditPlanV7
        | EditPlanV8
        | EditPlanV9
        | EditPlanV10
        | EditPlanV11
        | EditPlanV12
    ),
    *,
    label: str,
    expected_after_source_sha256: str | None = None,
    expected_after_semantic_ir_sha256: str | None = None,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> PrimitiveStepAdvance:
    """Advance the disposable source and lock together so the next primitive observes the actual candidate."""

    if isinstance(child, EditPlanV6):
        raise AuthoringError(f"{label}: recursive edit v6 composition is prohibited")
    prepared = _prepare_candidate(
        manifest_path,
        lock_path,
        store.root,
        child,
        project_root=root,
        native_build=False,
        allow_composite=False,
        device_symbol_search_roots=device_symbol_search_roots,
    )
    if prepared.build is not None:
        raise AuthoringError(f"{label}: intermediate native build was not deferred")
    observed_after_source = prepared.proposed_sha256
    observed_after_semantic = prepared.semantic_report["after"]["model_sha256"]
    if (
        expected_after_source_sha256 is not None
        and observed_after_source != expected_after_source_sha256
    ):
        raise AuthoringError(f"{label}: expected after-source identity disagrees")
    if (
        expected_after_semantic_ir_sha256 is not None
        and observed_after_semantic != expected_after_semantic_ir_sha256
    ):
        raise AuthoringError(f"{label}: expected after-semantic identity disagrees")
    source_path.write_bytes(prepared.candidate_source)
    try:
        next_lock = replace(
            ProjectResolver(store).resolve(context.manifest, project_root=root),
            created_utc=context.lock.created_utc,
        )
    except ValueError as exc:
        raise AuthoringError(
            f"{label}: intermediate lock resolution failed: {exc}"
        ) from exc
    lock_path.write_bytes(canonical_json(next_lock.to_dict()))
    raw_ledger_sha256 = _raw_document_ledger_sha256(source_path)
    return PrimitiveStepAdvance(
        prepared=prepared,
        next_lock=next_lock,
        after_source=prepared.candidate_source,
        after_source_sha256=observed_after_source,
        after_semantic_ir_sha256=observed_after_semantic,
        raw_ledger_sha256=raw_ledger_sha256,
    )


def _prepare_composite_v6(
    context: LockedProjectContext,
    store: AssetStore,
    plan: EditPlanV6,
    source_bytes: bytes,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool = True,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> _PreparedCandidate:
    """Defer only the final build. Every intermediate source, lock and IR transition still needs validation."""

    step_evidence: list[dict[str, Any]] = []
    step_deltas: list[Mapping[str, Any]] = []
    source_chain = [plan.expected_source_sha256]
    raw_state_chain: list[str] = []
    final_ir: SemanticProgramIR | None = None
    final_lock = context.lock

    with tempfile.TemporaryDirectory(prefix="simplwin-author-compose-") as raw:
        root = Path(raw)
        manifest_path = root / "simplwin.project.json"
        lock_path = root / "simplwin.lock.json"
        source_path = root.joinpath(*PurePosixPath(plan.entrypoint).parts)
        source_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_bytes(canonical_json(context.manifest.to_dict()))
        source_path.write_bytes(source_bytes)
        lock_path.write_bytes(canonical_json(context.lock.to_dict()))

        current_source = source_bytes
        current_lock = context.lock
        current_semantic_sha256 = before_ir.model_sha256
        raw_state_chain.append(_raw_document_ledger_sha256(source_path))

        for index, step in enumerate(plan.steps):
            child = step.edit_plan
            if isinstance(child, EditPlanV6):  # pragma: no cover - contract excludes it
                raise AuthoringError("recursive edit v6 composition is prohibited")
            if (
                child.project_id != plan.project_id
                or child.entrypoint != plan.entrypoint
            ):
                raise AuthoringError(
                    f"step {step.step_id}: child project/entrypoint disagrees"
                )
            if child.expected_lock_sha256 != current_lock.sha256:
                raise AuthoringError(
                    f"step {step.step_id}: child lock precondition is not contiguous"
                )
            if child.expected_source_sha256 != sha256(current_source).hexdigest():
                raise AuthoringError(
                    f"step {step.step_id}: child source precondition is not contiguous"
                )
            if child.expected_semantic_ir_sha256 != current_semantic_sha256:
                raise AuthoringError(
                    f"step {step.step_id}: child semantic precondition is not contiguous"
                )

            advance = advance_primitive_step(
                root,
                manifest_path,
                lock_path,
                source_path,
                store,
                context,
                child,
                label=f"step {step.step_id}",
                expected_after_source_sha256=step.expected_after_source_sha256,
                expected_after_semantic_ir_sha256=step.expected_after_semantic_ir_sha256,
                device_symbol_search_roots=device_symbol_search_roots,
            )
            prepared = advance.prepared
            observed_after_source = advance.after_source_sha256
            observed_after_semantic = advance.after_semantic_ir_sha256

            next_lock = advance.next_lock
            next_raw_state = advance.raw_ledger_sha256
            delta = prepared.semantic_report["delta"]
            step_deltas.append(delta)
            step_evidence.append(
                {
                    "index": index + 1,
                    "step_id": step.step_id,
                    "depends_on": list(step.depends_on),
                    "child_schema_version": child.to_dict()["schema_version"],
                    "child_edit_plan_sha256": child.sha256,
                    "before_lock_sha256": current_lock.sha256,
                    "after_lock_sha256": next_lock.sha256,
                    "before_source_sha256": sha256(current_source).hexdigest(),
                    "after_source_sha256": observed_after_source,
                    "before_semantic_ir_sha256": current_semantic_sha256,
                    "after_semantic_ir_sha256": observed_after_semantic,
                    "semantic_delta_sha256": sha256(canonical_json(delta)).hexdigest(),
                    "raw_transition_sha256": sha256(
                        canonical_json(
                            {
                                "before": raw_state_chain[-1],
                                "after": next_raw_state,
                            }
                        )
                    ).hexdigest(),
                    "operations": [dict(item) for item in prepared.operation_evidence],
                    "native_build": "deferred",
                }
            )
            current_source = prepared.candidate_source
            current_lock = next_lock
            current_semantic_sha256 = observed_after_semantic
            source_chain.append(observed_after_source)
            raw_state_chain.append(next_raw_state)

        if current_source == source_bytes:
            raise AuthoringError("edit v6 final source must differ from its input")
        reparsed = RawDocument.parse(source_path)
        if reparsed.to_bytes() != current_source:
            raise AuthoringError("edit v6 final source failed byte-faithful reparse")
        final_program = Program.from_raw(reparsed, path=plan.entrypoint)
        _validate_editable_document(reparsed, final_program)
        try:
            final_ir = SemanticProgramIR.from_program(final_program)
        except SemanticIRError as exc:
            raise AuthoringError(
                f"edit v6 final candidate lacks semantic-program/v1: {exc}"
            ) from exc
        if final_ir.model_sha256 != current_semantic_sha256:
            raise AuthoringError("edit v6 final semantic chain identity disagrees")
        final_lock = current_lock

    assert final_ir is not None
    combined_delta = compute_semantic_delta(before_ir, final_ir)
    try:
        validate_composite_chain(step_deltas, combined_delta)
    except SemanticDeltaError as exc:
        raise AuthoringError(f"semantic composite chain rejected: {exc}") from exc

    build = (
        _analyze_candidate(context, store, current_source, plan.entrypoint)
        if native_build
        else None
    )
    if build is not None:
        if build.report["semantic_ir"]["model_sha256"] != final_ir.model_sha256:
            raise AuthoringError(
                "edit v6 final native build semantic_ir digest disagrees with the "
                "independently derived candidate IR digest"
            )
        if build.candidate_lock.sha256 != final_lock.sha256:
            raise AuthoringError(
                "edit v6 final candidate lock disagrees with its chain"
            )

    ordered_raw_ledger_sha256 = sha256(
        canonical_json(
            {
                "source_chain": source_chain,
                "raw_state_chain": raw_state_chain,
            }
        )
    ).hexdigest()
    operation_evidence = tuple(
        {
            **item,
            "ordered_raw_ledger_sha256": ordered_raw_ledger_sha256,
        }
        for item in step_evidence
    )
    semantic_report = _semantic_report(
        plan,
        before_ir,
        final_ir,
        combined_delta,
        candidate_ir_matches_native_build=True if build is not None else None,
    )
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_chain": source_chain,
        "raw_state_chain": raw_state_chain,
        "steps": list(operation_evidence),
        "final_lock_sha256": final_lock.sha256,
        "native_build_analysis": (
            build.report
            if build is not None
            else {"status": "deferred", "provider": "cleanroom-native"}
        ),
        "semantic": {
            "before": semantic_report["before"],
            "after": semantic_report["after"],
            "delta_sha256": sha256(canonical_json(combined_delta)).hexdigest(),
        },
    }
    return _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=current_source,
        proposed_sha256=sha256(current_source).hexdigest(),
        build=build,
        created_signals=(),
        deleted_signals=(),
        operation_evidence=operation_evidence,
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
        chain_lock=None if build is not None else final_lock,
    )


def _raw_document_ledger_sha256(path: Path) -> str:
    document = RawDocument.parse(path)
    return sha256(
        canonical_json([_raw_block_identity(block) for block in document.blocks])
    ).hexdigest()


def _rebind_operation_evidence(
    item: _ResolvedPinRebind,
    raw_ledger_sha256: str,
    *,
    op: str,
    contract_evidence: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "operation_id": item.operation_id,
        "op": op,
        "symbol_handle": item.handle,
        "parent_handle": item.parent_handle,
        "symbol_code": item.symbol_code,
        "symbol_semantic_sha256": item.symbol_semantic_sha256,
        "direction": item.direction,
        "pin": item.pin,
        "cue": item.cue,
        "before_signal_handle": item.before_signal_handle,
        "after_signal_handle": item.after_signal_handle,
        "current_signal": dict(item.current_signal),
        "replacement_signal": dict(item.replacement_signal),
        "created_signal": item.created_signal,
        "deleted_signal": item.deleted_signal,
        **{key: value for key, value in contract_evidence.items()},
        "untouched_raw_block_ledger_sha256": raw_ledger_sha256,
    }


def _removal_operation_evidence(
    item: _ResolvedRemovalV4, raw_ledger_sha256: str
) -> dict[str, Any]:
    return {
        "operation_id": item.operation_id,
        "op": "remove-stock-symbol",
        "symbol_handle": item.handle,
        "parent_handle": item.parent_handle,
        "symbol_code": item.entry.code,
        "encoder_profile": item.entry.encoder_profile,
        "symbol_semantic_sha256": item.symbol_semantic_sha256,
        "catalog": {
            "role": item.role,
            "asset_id": item.asset_id,
            "version": item.asset_version,
            "sha256": item.asset_sha256,
            "entry_digest": item.entry.entry_digest,
            "shape_digest": item.entry.shape_digest,
        },
        "input_handles": {
            str(key): value for key, value in sorted(item.input_handles.items())
        },
        "output_handles": {
            str(key): value for key, value in sorted(item.output_handles.items())
        },
        "deleted_signals": list(item.deleted_signals),
        "untouched_raw_block_ledger_sha256": raw_ledger_sha256,
    }


def _operation_evidence(item: "_ResolvedOperationV2") -> dict[str, Any]:
    if isinstance(item, _ResolvedSimplPlusOperation):
        interface = item.interface.to_dict()
        return {
            "operation_id": item.operation_id,
            "op": "insert-simplplus-module",
            "symbol_handle": item.handle,
            "parent_handle": item.parent_handle,
            "symbol_code": 103,
            "instance_filename": item.filename,
            "catalog": {
                "role": item.role,
                "asset_id": item.asset_id,
                "version": item.asset_version,
                "usp_sha256": item.usp_sha256,
            },
            "interface": {
                "ush_sha256": item.ush_sha256,
                "interface_sha256": item.interface.interface_sha256,
                "source_filename": item.filename,
                "inputs": interface["inputs"],
                "outputs": interface["outputs"],
                "parameters": interface["parameters"],
                "fields": interface["fields"],
            },
            "simplsharp_library": {
                "name": item.library_name,
                "container": item.container_filename,
                "sha256": item.container_sha256,
            },
            "input_handles": {
                str(key): value for key, value in sorted(item.input_handles.items())
            },
            "output_handles": {
                str(key): value for key, value in sorted(item.output_handles.items())
            },
            "parameter_count": len(item.parameter_values),
            "parameter_values": {
                str(key): value for key, value in sorted(item.parameter_values.items())
            },
            "untouched_raw_block_ledger_sha256": (
                item.untouched_raw_block_ledger_sha256
            ),
        }
    if isinstance(item, _ResolvedStockOperationV3):
        return {
            "operation_id": item.operation_id,
            "op": "insert-stock-symbol",
            "symbol_handle": item.handle,
            "parent_handle": item.parent_handle,
            "symbol_code": item.entry.code,
            "encoder_profile": item.entry.encoder_profile,
            "catalog": {
                "role": item.role,
                "asset_id": item.asset_id,
                "version": item.asset_version,
                "sha256": item.asset_sha256,
                "entry_digest": item.entry.entry_digest,
                "shape_digest": item.entry.shape_digest,
            },
            "input_handles": {
                str(key): value for key, value in sorted(item.input_handles.items())
            },
            "output_handles": {
                str(key): value for key, value in sorted(item.output_handles.items())
            },
            "dummy_output_handles": {
                str(key): value
                for key, value in sorted(item.dummy_output_handles.items())
            },
            "parameter_values": {
                str(key): value for key, value in sorted(item.parameter_values.items())
            },
        }
    if isinstance(item, _ResolvedStockOperation):
        return {
            "operation_id": item.operation_id,
            "op": "insert-stock-symbol",
            "symbol_handle": item.handle,
            "parent_handle": item.parent_handle,
            "symbol_code": item.entry.code,
            "encoder_profile": item.entry.encoder_profile,
            "catalog": {
                "role": item.role,
                "asset_id": item.asset_id,
                "version": item.asset_version,
                "sha256": item.asset_sha256,
                "entry_digest": item.entry.entry_digest,
                "shape_digest": item.entry.shape_digest,
            },
            "input_handles": {
                str(key): value for key, value in sorted(item.input_handles.items())
            },
            "output_handles": {
                str(key): value for key, value in sorted(item.output_handles.items())
            },
        }
    return {
        "operation_id": item.operation_id,
        "op": "insert-module",
        "symbol_handle": item.handle,
        "parent_handle": item.parent_handle,
        "instance_filename": item.filename,
        "catalog": {
            "role": item.role,
            "asset_id": item.asset_id,
            "version": item.asset_version,
            "sha256": item.asset_sha256,
            "interface_sha256": item.interface.interface_sha256,
        },
        "input_handles": {
            str(key): value for key, value in sorted(item.input_handles.items())
        },
        "output_handles": {
            str(key): value for key, value in sorted(item.output_handles.items())
        },
        "parameter_count": len(item.parameter_values),
    }


def _planned_report_v2(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": EDIT_RESULT_SCHEMA_V2,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "created_signals": list(prepared.created_signals),
        "operations": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "pin_type_and_shape": "passed",
            "operation_kind_validation": "passed",
            "native_build_analysis": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "module_precedence": ["override", "user", "official"],
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def _planned_report_v3(prepared: "_PreparedCandidate") -> dict[str, Any]:
    report = _planned_report_v2(prepared)
    report["schema_version"] = EDIT_RESULT_SCHEMA_V3
    return report


def _planned_report_v4(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": EDIT_RESULT_SCHEMA_V4,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "deleted_signals": list(prepared.deleted_signals),
        "operations": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "pin_type_and_shape": "passed",
            "operation_kind_validation": "passed",
            "orphan_preconditions": "passed",
            "untouched_raw_blocks": "passed",
            "native_build_analysis": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def _planned_report_v5(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": EDIT_RESULT_SCHEMA_V5,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "created_signal": (
            dict(prepared.created_signals[0]) if prepared.created_signals else None
        ),
        "deleted_signal": (
            dict(prepared.deleted_signals[0]) if prepared.deleted_signals else None
        ),
        "operations": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "pin_type_and_shape": "passed",
            "operation_kind_validation": "passed",
            "signal_identity": "passed",
            "orphan_preconditions": "passed",
            "untouched_raw_blocks": "passed",
            "native_build_analysis": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def _planned_report_v10(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": EDIT_RESULT_SCHEMA_V10,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "operations": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "parameter_domain_and_shape": "passed",
            "operation_kind_validation": "passed",
            "parameter_value_decoding": "passed",
            "untouched_raw_blocks": "passed",
            "native_build_analysis": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def _bundled_report_v10(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _planned_report_v10(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _workflow_evidence_v10(prepared: _PreparedCandidate) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    if prepared.build is None:
        raise AuthoringError("edit v10 evidence requires a completed build")
    operation = prepared.operation_evidence[0]
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    core = {
        "schema_version": WORKFLOW_EVIDENCE_SCHEMA_V10,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "parameter_edit": {
            "operation_id": operation["operation_id"],
            "symbol_handle": operation["symbol_handle"],
            "symbol_code": operation["symbol_code"],
            "parameter": operation["parameter"],
            "cue": operation["cue"],
            "current": operation["current"],
            "replacement": operation["replacement"],
        },
        "untouched_raw_block_ledger_sha256": operation[
            "untouched_raw_block_ledger_sha256"
        ],
        "catalog_entry": {
            "operation_id": operation["operation_id"],
            "action": "parameter-value-edited",
            "role": operation["catalog"]["role"],
            "asset_id": operation["catalog"]["asset_id"],
            "version": operation["catalog"]["version"],
            "content_sha256": operation["catalog"]["sha256"],
            "entry_digest": operation["catalog"]["entry_digest"],
            "shape_digest": operation["catalog"]["shape_digest"],
            "symbol_code": operation["symbol_code"],
            "encoder_profile": operation["encoder_profile"],
            "symbol_semantic_sha256": operation["symbol_semantic_sha256"],
        },
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }
    return {**core, "evidence_sha256": sha256(canonical_json(core)).hexdigest()}


def _planned_report_v11(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": EDIT_RESULT_SCHEMA_V11,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "operations": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "operation_kind_validation": "passed",
            "interface_contract_equality": "passed",
            "independent_native_encodability": "passed",
            "canonical_stock_symbol_carriage": "passed",
            "binding_preservation": "passed",
            "untouched_raw_blocks": "passed",
            "native_build_analysis": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def _bundled_report_v11(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _planned_report_v11(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _workflow_evidence_v11(prepared: _PreparedCandidate) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    if prepared.build is None:
        raise AuthoringError("edit v11 evidence requires a completed build")
    operation = prepared.operation_evidence[0]
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    core = {
        "schema_version": WORKFLOW_EVIDENCE_SCHEMA_V11,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "stock_symbol_retype": {
            "operation_id": operation["operation_id"],
            "symbol_handle": operation["symbol_handle"],
            "parent_handle": operation["parent_handle"],
            "symbol_semantic_sha256": operation["symbol_semantic_sha256"],
            "current": dict(operation["current"]),
            "replacement": dict(operation["replacement"]),
            "interface_contract_sha256": operation["interface_contract_sha256"],
            "declared_input_count": operation["declared_input_count"],
            "declared_output_count": operation["declared_output_count"],
        },
        "untouched_raw_block_ledger_sha256": operation[
            "untouched_raw_block_ledger_sha256"
        ],
        "catalog_entry": {
            "operation_id": operation["operation_id"],
            "action": "stock-symbol-retyped",
            "role": operation["catalog"]["role"],
            "asset_id": operation["catalog"]["asset_id"],
            "version": operation["catalog"]["version"],
            "content_sha256": operation["catalog"]["sha256"],
            "current_entry_digest": operation["current"]["entry_digest"],
            "current_shape_digest": operation["current"]["shape_digest"],
            "replacement_entry_digest": operation["replacement"]["entry_digest"],
            "replacement_shape_digest": operation["replacement"]["shape_digest"],
            "encoder_profile": operation["encoder_profile"],
        },
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }
    return {**core, "evidence_sha256": sha256(canonical_json(core)).hexdigest()}


def _planned_report_v7(prepared: "_PreparedCandidate") -> dict[str, Any]:
    report = _planned_report_v5(prepared)
    report["schema_version"] = EDIT_RESULT_SCHEMA_V7
    validation = dict(report["validation"])
    validation["module_interface_identity"] = "passed"
    validation["module_instance_pin_correspondence"] = "passed"
    report["validation"] = validation
    report["catalog_policy"] = {
        "module_precedence": ["override", "user", "official"],
        "stock_symbol_precedence": ["override", "user", "official"],
        "donor_program_consulted": False,
        "source_directory_module_fallback": False,
    }
    report["remaining_gates"] = ["runtime-behavior-not-checked"]
    return report


def _bundled_report_v7(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _bundled_report_v5(prepared, destination_name, evidence)
    report["schema_version"] = EDIT_RESULT_SCHEMA_V7
    planned = _planned_report_v7(prepared)
    report["validation"] = planned["validation"]
    report["catalog_policy"] = planned["catalog_policy"]
    report["remaining_gates"] = planned["remaining_gates"]
    return report


def _workflow_evidence_v7(prepared: _PreparedCandidate) -> dict[str, Any]:
    operation = prepared.operation_evidence[0]
    core = _rebind_workflow_evidence_core(prepared, WORKFLOW_EVIDENCE_SCHEMA_V7)
    core["module"] = {
        "operation_id": operation["operation_id"],
        "action": "module-pin-rebound",
        **dict(operation["module"]),
        "symbol_code": operation["symbol_code"],
        "symbol_semantic_sha256": operation["symbol_semantic_sha256"],
    }
    return {**core, "evidence_sha256": sha256(canonical_json(core)).hexdigest()}


def _planned_report_v6(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    if not isinstance(plan, EditPlanV6) or prepared.build is None:
        raise AuthoringError("edit v6 report requires a completed composite build")
    return {
        "schema_version": EDIT_RESULT_SCHEMA_V6,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "steps": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "linear_dependencies": "passed",
            "intermediate_lock_identity": "passed",
            "intermediate_source_identity": "passed",
            "intermediate_semantic_identity": "passed",
            "primitive_raw_validation": "passed",
            "primitive_semantic_delta": "passed",
            "composite_semantic_chain": "passed",
            "exactly_one_final_native_build": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "module_precedence": ["override", "user", "official"],
            "stock_symbol_precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def _bundled_report_v2(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _planned_report_v2(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _bundled_report_v3(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _bundled_report_v2(prepared, destination_name, evidence)
    report["schema_version"] = EDIT_RESULT_SCHEMA_V3
    return report


def _bundled_report_v4(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _planned_report_v4(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _bundled_report_v5(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _planned_report_v5(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _bundled_report_v6(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    if prepared.build is None:
        raise AuthoringError("edit v6 bundle requires a completed composite build")
    report = _planned_report_v6(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _workflow_evidence_v2(prepared: _PreparedCandidate) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    catalog_entries = []
    for item in prepared.operation_evidence:
        if item["op"] == "insert-stock-symbol":
            catalog_entries.append(
                {
                    "operation_id": item["operation_id"],
                    "kind": "stock-symbol",
                    "role": item["catalog"]["role"],
                    "asset_id": item["catalog"]["asset_id"],
                    "version": item["catalog"]["version"],
                    "content_sha256": item["catalog"]["sha256"],
                    "entry_digest": item["catalog"]["entry_digest"],
                    "shape_digest": item["catalog"]["shape_digest"],
                    "symbol_code": item["symbol_code"],
                    "encoder_profile": item["encoder_profile"],
                }
            )
        else:
            catalog_entries.append(
                {
                    "operation_id": item["operation_id"],
                    "kind": "module",
                    "role": item["catalog"]["role"],
                    "asset_id": item["catalog"]["asset_id"],
                    "version": item["catalog"]["version"],
                    "content_sha256": item["catalog"]["sha256"],
                    "interface_sha256": item["catalog"]["interface_sha256"],
                }
            )
    core = {
        "schema_version": WORKFLOW_EVIDENCE_SCHEMA_V2,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "catalog_entries": catalog_entries,
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }
    evidence_sha256 = sha256(canonical_json(core)).hexdigest()
    return {**core, "evidence_sha256": evidence_sha256}


def _workflow_evidence_v4(prepared: _PreparedCandidate) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    operation = prepared.operation_evidence[0]
    core = {
        "schema_version": WORKFLOW_EVIDENCE_SCHEMA_V4,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "catalog_entry": {
            "operation_id": operation["operation_id"],
            "action": "removed",
            "role": operation["catalog"]["role"],
            "asset_id": operation["catalog"]["asset_id"],
            "version": operation["catalog"]["version"],
            "content_sha256": operation["catalog"]["sha256"],
            "entry_digest": operation["catalog"]["entry_digest"],
            "shape_digest": operation["catalog"]["shape_digest"],
            "symbol_code": operation["symbol_code"],
            "encoder_profile": operation["encoder_profile"],
            "symbol_semantic_sha256": operation["symbol_semantic_sha256"],
        },
        "deleted_signals": list(prepared.deleted_signals),
        "untouched_raw_block_ledger_sha256": operation[
            "untouched_raw_block_ledger_sha256"
        ],
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }
    return {**core, "evidence_sha256": sha256(canonical_json(core)).hexdigest()}


def _rebind_workflow_evidence_core(
    prepared: _PreparedCandidate, schema_version: str
) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    operation = prepared.operation_evidence[0]
    return {
        "schema_version": schema_version,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "rebind": {
            "direction": operation["direction"],
            "pin": operation["pin"],
            "cue": operation["cue"],
            "before_signal_handle": operation["before_signal_handle"],
            "after_signal_handle": operation["after_signal_handle"],
            "current_signal": operation["current_signal"],
            "replacement_signal": operation["replacement_signal"],
            "created_signal": operation["created_signal"],
            "deleted_signal": operation["deleted_signal"],
        },
        "untouched_raw_block_ledger_sha256": operation[
            "untouched_raw_block_ledger_sha256"
        ],
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }


def _workflow_evidence_v5(prepared: _PreparedCandidate) -> dict[str, Any]:
    operation = prepared.operation_evidence[0]
    core = _rebind_workflow_evidence_core(prepared, WORKFLOW_EVIDENCE_SCHEMA_V5)
    core["catalog_entry"] = {
        "operation_id": operation["operation_id"],
        "action": "pin-rebound",
        "role": operation["catalog"]["role"],
        "asset_id": operation["catalog"]["asset_id"],
        "version": operation["catalog"]["version"],
        "content_sha256": operation["catalog"]["sha256"],
        "entry_digest": operation["catalog"]["entry_digest"],
        "shape_digest": operation["catalog"]["shape_digest"],
        "symbol_code": operation["symbol_code"],
        "encoder_profile": operation["encoder_profile"],
        "symbol_semantic_sha256": operation["symbol_semantic_sha256"],
    }
    return {**core, "evidence_sha256": sha256(canonical_json(core)).hexdigest()}


def _workflow_evidence_v6(prepared: _PreparedCandidate) -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    if not isinstance(plan, EditPlanV6) or prepared.build is None:
        raise AuthoringError("edit v6 evidence requires a completed composite build")
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    steps = [dict(item) for item in prepared.operation_evidence]
    ledgers = {item["ordered_raw_ledger_sha256"] for item in steps}
    if len(ledgers) != 1:
        raise AuthoringError("edit v6 ordered raw ledger is inconsistent")
    core = {
        "schema_version": WORKFLOW_EVIDENCE_SCHEMA_V6,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
            "semantic_ir_sha256": plan.expected_semantic_ir_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
            "step_count": len(plan.steps),
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "ordered_raw_ledger_sha256": next(iter(ledgers)),
        "combined_semantic_delta_sha256": sha256(
            canonical_json(prepared.semantic_report["delta"])
        ).hexdigest(),
        "steps": steps,
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }
    return {**core, "evidence_sha256": sha256(canonical_json(core)).hexdigest()}


def _planned_report(prepared: "_PreparedCandidate") -> dict[str, Any]:
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": EDIT_RESULT_SCHEMA,
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "created_signals": list(prepared.created_signals),
        "operations": list(prepared.operation_evidence),
        "build_analysis": prepared.build.report,
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "catalog_identity": "passed",
            "pin_type_and_shape": "passed",
            "module_carriage": "passed",
            "editor_hierarchy": "passed",
            "native_build_analysis": "passed",
            "semantic_precondition": "passed",
            "semantic_delta": "passed",
            "candidate_semantic_ir_identity": "passed",
        },
        "catalog_policy": {
            "precedence": ["override", "user", "official"],
            "donor_program_consulted": False,
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": ["runtime-behavior-not-checked"],
    }


def apply_edit(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlan
    | EditPlanV2
    | EditPlanV3
    | EditPlanV4
    | EditPlanV5
    | EditPlanV6
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
    | EditPlanV13
    | str
    | Path
    | Mapping[str, Any],
    output: str | Path,
    *,
    project_root: str | Path | None = None,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> EditOutcome:
    outcome = plan_edit(
        manifest_path,
        lock_path,
        asset_store,
        edit_plan,
        project_root=project_root,
        device_symbol_search_roots=device_symbol_search_roots,
    )
    from .ide_save import publish_save_as

    destination = publish_save_as(manifest_path, lock_path, asset_store, project_root, output, outcome.source_bytes)
    report = dict(outcome.report)
    report["mode"] = "applied"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination.name,
            "existing_source_modified": False,
        }
    )
    report["publication"] = publication
    return EditOutcome(outcome.source_bytes, report)


def bundle_edit(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlan
    | EditPlanV2
    | EditPlanV3
    | EditPlanV4
    | EditPlanV5
    | EditPlanV6
    | EditPlanV7
    | EditPlanV8
    | EditPlanV9
    | EditPlanV10
    | EditPlanV11
    | EditPlanV12
    | EditPlanV13
    | str
    | Path
    | Mapping[str, Any],
    output: str | Path,
    *,
    project_root: str | Path | None = None,
    device_symbol_search_roots: Sequence[str | Path] = (),
) -> EditOutcome:
    """Publish the immutable project using the compile result already bound to the prepared candidate."""

    loaded = _load_edit_plan(edit_plan)
    prepared = _prepare_candidate(
        manifest_path,
        lock_path,
        asset_store,
        loaded,
        project_root=project_root,
        device_symbol_search_roots=device_symbol_search_roots,
    )
    destination_name = Path(output).expanduser().absolute().name
    if isinstance(loaded, EditPlanV11):
        evidence = _workflow_evidence_v11(prepared)
        edit_result = _bundled_report_v11(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV10):
        evidence = _workflow_evidence_v10(prepared)
        edit_result = _bundled_report_v10(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV7):
        evidence = _workflow_evidence_v7(prepared)
        edit_result = _bundled_report_v7(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV6):
        evidence = _workflow_evidence_v6(prepared)
        edit_result = _bundled_report_v6(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV5):
        evidence = _workflow_evidence_v5(prepared)
        edit_result = _bundled_report_v5(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV4):
        evidence = _workflow_evidence_v4(prepared)
        edit_result = _bundled_report_v4(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV3):
        evidence = _workflow_evidence_v2(prepared)
        edit_result = _bundled_report_v3(prepared, destination_name, evidence)
    elif isinstance(loaded, EditPlanV2):
        evidence = _workflow_evidence_v2(prepared)
        edit_result = _bundled_report_v2(prepared, destination_name, evidence)
    else:
        evidence = _workflow_evidence(prepared)
        edit_result = _bundled_report(prepared, destination_name, evidence)
    _publish_bundle(output, asset_store, prepared, evidence, edit_result)
    return EditOutcome(prepared.candidate_source, edit_result)


def write_result(path: str | Path, report: Mapping[str, Any]) -> Path:
    return _publish_new_file(path, canonical_json(dict(report)))


@dataclass(frozen=True)
class _CandidateBuild:
    report: Mapping[str, Any]
    candidate_lock: Any
    compile_result: Any
    manifest_bytes: bytes


def _analyze_candidate(
    context: LockedProjectContext,
    store: AssetStore,
    candidate: bytes,
    entrypoint: str,
) -> _CandidateBuild:
    try:
        from simpl_compiler.project_build import compile_locked_project

        with tempfile.TemporaryDirectory(prefix="simplwin-author-build-") as raw:
            root = Path(raw)
            source = root.joinpath(*PurePosixPath(entrypoint).parts)
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(candidate)
            manifest_bytes = canonical_json(context.manifest.to_dict())
            manifest_path = root / "simplwin.project.json"
            lock_path = root / "simplwin.lock.json"
            manifest_path.write_bytes(manifest_bytes)
            candidate_lock = replace(
                ProjectResolver(store).resolve(context.manifest, project_root=root),
                created_utc=context.lock.created_utc,
            )
            lock_path.write_bytes(canonical_json(candidate_lock.to_dict()))
            result = compile_locked_project(
                manifest_path,
                lock_path,
                store.root,
                project_root=root,
                offline=context.manifest.default_execution == "local-offline",
                compiled_on="1/1/2000 12:00 AM",
            )
    except (OSError, ValueError, RuntimeError) as exc:
        raise AuthoringError(
            f"edited source failed mandatory native build analysis: {exc}"
        ) from exc
    compiler = result.report["compiler"]
    report = {
        "status": "passed",
        "provider": "cleanroom-native",
        "candidate_lock_sha256": candidate_lock.sha256,
        "source_sha256": compiler["source_sha256"],
        "semantic_ir": compiler["semantic_ir"],
        "whole_document_closure": compiler["whole_document_closure"],
        "expanded_umc_instances": compiler["expanded_umc_instances"],
        "record_smcs": compiler["record_smcs"],
        "artifacts": compiler["artifacts"],
    }
    return _CandidateBuild(report, candidate_lock, result, manifest_bytes)


def _module_symbol_fields() -> dict[str, Any]:
    return {
        "symbol_class": 155,
        "carriage": "user-macro",
        "boundary": "opaque-executable",
        "causal_semantics": "may-affect-all-outputs",
        "opaque_reason": "module body is outside the program source",
        "opaque_fields": ["CF", "ObjVer", "mI", "mO", "mP", "n1I", "n1O", "tO"],
    }


def _comment_end(filename: str) -> str:
    """The vendor editor terminates official macro comment lines with two backslashes and leaves library SIMPL+ lines open."""

    if is_library_simplplus(filename):
        return ""
    return "\\\\" if filename.casefold().endswith(".cmc") else "\\"


def _library_simplplus_symbol_fields(block: RawBlock) -> dict[str, Any]:
    """Expected symbol fields for a library SIMPL+ instance, which semantic-program/v1 carries as a builtin."""

    fields = _stock_symbol_symbol_fields_v3(103, 0)
    fields["opaque_fields"] = sorted(
        key for key, _ in block.pairs if key in {"CF", "ObjVer", "n1I", "n2I", "n1O", "mI", "mO", "tO", "mP"}
    )
    return fields


def _official_macro_symbol_fields(parameter_count: int, *, wired: bool) -> dict[str, Any]:
    """The semantic IR represents an unwired official macro as a container."""

    fields = _stock_symbol_symbol_fields_v3(155, parameter_count)
    fields["opaque_fields"].remove("SmVr")
    if not wired:
        fields.update(carriage="container", boundary="transparent-structure",
                      causal_semantics="structure-only", opaque_reason=None)
    return fields


def _simplplus_symbol_fields(interface: SPlusFixedInterface) -> dict[str, Any]:
    opaque = {"CF", "ObjVer", "mI", "mO", "mP", "n1I", "tO"}
    if interface.n2i:
        opaque.add("n2I")
    if interface.n1o:
        opaque.add("n1O")
    return {
        "symbol_class": 103,
        "carriage": "simpl-plus",
        "boundary": "opaque-executable",
        "causal_semantics": "may-affect-all-outputs",
        "opaque_reason": "module body is outside the program source",
        "opaque_fields": sorted(opaque),
    }


def _stock_symbol_symbol_fields(code: int) -> dict[str, Any]:
    return {
        "symbol_class": code,
        "carriage": "builtin",
        "boundary": "opaque-executable",
        "causal_semantics": "may-affect-all-outputs",
        "opaque_reason": "stock symbol behavior is not encoded in semantic-program/v1",
        "opaque_fields": ["CF", "ObjVer", "SmVr", "mI", "mO", "n1I", "n1O", "tO"],
    }


def _stock_symbol_symbol_fields_v3(code: int, parameter_count: int) -> dict[str, Any]:
    """Parameterless sparse instances omit mP even when their declared pin counts are nonzero."""

    opaque_fields = ["CF", "ObjVer", "SmVr", "mI", "mO", "n1I", "n1O", "tO"]
    if parameter_count:
        opaque_fields.insert(5, "mP")
    return {
        "symbol_class": code,
        "carriage": "builtin",
        "boundary": "opaque-executable",
        "causal_semantics": "may-affect-all-outputs",
        "opaque_reason": "stock symbol behavior is not encoded in semantic-program/v1",
        "opaque_fields": opaque_fields,
    }


def _expected_footprint(
    operations: list["_ResolvedOperationV2"],
    bindings: Mapping[str, _BoundSignal],
) -> dict[str, Any]:
    created_handles = {signal.handle for signal in bindings.values() if signal.created}
    constant_handles = {signal.handle for signal in bindings.values() if signal.constant}
    added_signals = {
        signal.handle: {
            "handle": signal.handle,
            "name": signal.name,
            "signal_type": signal.signal_type,
            "drivers": [],
            "consumers": [],
        }
        for signal in bindings.values()
        if signal.created
    }
    added_symbols: dict[int, dict[str, Any]] = {}
    child_additions: dict[int, list[int]] = {}
    signal_refs: dict[int, dict[str, list[tuple[int, int]]]] = {}
    for operation in operations:
        if isinstance(operation, _ResolvedSimplPlusOperation):
            kind_fields = _simplplus_symbol_fields(operation.interface)
            name = operation.filename
            parameters_list = [
                {"index": index, "value": value}
                for index, value in sorted(operation.parameter_values.items())
            ]
        elif isinstance(operation, _ResolvedStockOperationV3):
            kind_fields = _stock_symbol_symbol_fields_v3(
                operation.entry.code, len(operation.parameter_values)
            )
            name = operation.entry.display_name
            parameters_list: list[dict[str, Any]] = [
                {"index": index, "value": value}
                for index, value in sorted(operation.parameter_values.items())
            ]
        elif isinstance(operation, _ResolvedStockOperation):
            kind_fields = _stock_symbol_symbol_fields(operation.entry.code)
            name = operation.entry.display_name
            parameters_list = []
        else:
            kind_fields = (
                _library_simplplus_symbol_fields(
                    _library_simplplus_block(
                        operation.handle, operation.filename, operation.parent_handle, operation.comment,
                        operation.insertion_shape.list_counts, operation.input_handles, operation.output_handles,
                        operation.parameter_values,
                    )
                )
                if operation.insertion_shape.list_counts is not None
                else _official_macro_symbol_fields(
                    len(operation.parameter_values),
                    wired=bool(operation.input_handles or operation.output_handles),
                )
                if operation.filename.casefold().endswith(".cmc")
                else _module_symbol_fields()
            )
            kind_fields["opaque_fields"] = sorted([
                *kind_fields["opaque_fields"],
                *(key for key, _ in operation.insertion_shape.group_fields),
            ])
            name = operation.filename
            parameters_list = [
                {"index": index, "value": value}
                for index, value in sorted(operation.parameter_values.items())
            ]
        comment_end = _comment_end(name) if isinstance(operation, _ResolvedOperation) else "\\"
        added_symbols[operation.handle] = {
            "handle": operation.handle,
            "name": name,
            "comment": operation.comment + comment_end if operation.comment else "",
            "parent_handle": operation.parent_handle,
            "actual_children": [],
            "declared_children": [],
            "device_handle": None,
            "inputs": [
                {
                    "pin": pin,
                    "signal_handle": signal_handle,
                    "resolution": "sentinel" if signal_handle in constant_handles else "resolved",
                }
                for pin, signal_handle in sorted(operation.input_handles.items())
            ],
            "outputs": [
                {
                    "pin": pin,
                    "signal_handle": signal_handle,
                    "resolution": "sentinel" if signal_handle in constant_handles else "resolved",
                }
                for pin, signal_handle in sorted(operation.output_handles.items())
            ],
            "parameters": parameters_list,
            **kind_fields,
        }
        child_additions.setdefault(operation.parent_handle, []).append(operation.handle)
        for pin, signal_handle in sorted(operation.input_handles.items()):
            if signal_handle in constant_handles:
                continue
            if signal_handle in created_handles:
                added_signals[signal_handle]["consumers"].append(
                    {"symbol_handle": operation.handle, "pin": pin}
                )
            else:
                signal_refs.setdefault(signal_handle, {"drivers": [], "consumers": []})[
                    "consumers"
                ].append((operation.handle, pin))
        for pin, signal_handle in sorted(operation.output_handles.items()):
            if signal_handle in constant_handles:
                continue
            if signal_handle in created_handles:
                added_signals[signal_handle]["drivers"].append(
                    {"symbol_handle": operation.handle, "pin": pin}
                )
            else:
                signal_refs.setdefault(signal_handle, {"drivers": [], "consumers": []})[
                    "drivers"
                ].append((operation.handle, pin))
    for signal in added_signals.values():
        signal["drivers"].sort(key=lambda item: (item["symbol_handle"], item["pin"]))
        signal["consumers"].sort(key=lambda item: (item["symbol_handle"], item["pin"]))
    return {
        "added_symbols": added_symbols,
        "added_signals": added_signals,
        "child_additions": child_additions,
        "signal_ref_additions": signal_refs,
    }


def _semantic_report(
    plan: (
        EditPlan
        | EditPlanV2
        | EditPlanV3
        | EditPlanV4
        | EditPlanV5
        | EditPlanV6
        | EditPlanV7
        | EditPlanV8
        | EditPlanV9
        | EditPlanV10
        | EditPlanV11
        | EditPlanV12
        | EditPlanV13
    ),
    before_ir: SemanticProgramIR,
    after_ir: SemanticProgramIR,
    semantic_delta: Mapping[str, Any],
    *,
    candidate_ir_matches_native_build: bool | None = True,
) -> dict[str, Any]:
    supplied = plan.expected_semantic_ir_sha256 is not None
    return {
        "schema_version": SEMANTIC_SCHEMA,
        "before": semantic_facts(before_ir),
        "after": semantic_facts(after_ir),
        "delta": dict(semantic_delta),
        "candidate_ir_matches_native_build": candidate_ir_matches_native_build,
        "expected_semantic_ir": {
            "supplied": supplied,
            "value": plan.expected_semantic_ir_sha256,
            "matched": (
                plan.expected_semantic_ir_sha256 == before_ir.model_sha256
                if supplied
                else None
            ),
            "rationale": (
                "expected_source_sha256 already byte-pins the source, which is "
                "strictly stronger than this optional semantic precondition"
            ),
        },
        "provenance": {
            "canonical_ir": [
                "before/after signal, symbol, binding, hierarchy and boundary delta",
                "coverage, boundary-class and entity-count ledgers",
                "candidate IR identity versus the native build semantic_ir digest",
            ],
            "lossless_raw_document": [
                "byte-faithful strict round trip of the source and candidate",
                "exact record insertion order and comment carriage",
                "mC/mI/tO and other raw field emission",
            ],
            "not_derived_from_ir_v1": [
                "mC/mI/tO field values",
                "duplicate or interleaved record occurrence fidelity",
                "module internal behavior",
                "exact runtime behavior",
            ],
        },
    }


def constant_node_name(program: Program, handle: int) -> str | None:
    if handle in program.signals or handle >= min(program.signals, default=handle + 1):
        return None
    for field in ("S0Nd", "S1Nd"):
        raw = program.header.get(field)
        if isinstance(raw, str) and raw.isascii() and raw.isdecimal() and int(raw) == handle:
            return RESERVED_SIGNAL_NAMES[field]
    return None


def _bind_signals(
    plan: EditPlan, program: Program
) -> tuple[dict[str, _BoundSignal], list[RawBlock]]:
    next_handle = max(program.signals, default=0) + 1
    reserved = reserved_node_handles(program)
    existing_names = {signal.name.casefold() for signal in program.signals.values()}
    bindings: dict[str, _BoundSignal] = {}
    blocks: list[RawBlock] = []
    for spec in plan.signals:
        if spec.mode == "existing":
            signal = program.signals.get(int(spec.handle or 0))
            if signal is None and constant_node_name(program, int(spec.handle or 0)) is not None:
                if spec.name != constant_node_name(program, spec.handle) or spec.signal_type != "digital":
                    raise AuthoringError(
                        f"existing signal precondition disagrees for handle {spec.handle}"
                    )
                bindings[spec.signal_id] = _BoundSignal(
                    spec.signal_id, spec.handle, spec.name, "digital", False, constant=True
                )
                continue
            if signal is None:
                raise AuthoringError(f"existing signal handle is absent: {spec.handle}")
            if signal.name != spec.name or signal.sig_type != spec.signal_type:
                raise AuthoringError(
                    f"existing signal precondition disagrees for handle {spec.handle}"
                )
            bindings[spec.signal_id] = _BoundSignal(
                spec.signal_id,
                signal.handle,
                signal.name,
                signal.sig_type,
                False,
            )
            continue
        if reserved_signal_role(spec.name) is not None:
            raise AuthoringError(f"created signal name is a SIMPL reserved signal name: {spec.name}")
        if spec.name.casefold() in existing_names:
            raise AuthoringError(
                f"created signal name already exists; bind its handle explicitly: {spec.name}"
            )
        existing_names.add(spec.name.casefold())
        while next_handle in reserved:
            next_handle += 1
        pairs = [("ObjTp", "Sg"), ("H", str(next_handle)), ("Nm", spec.name)]
        signal_type_code = {"digital": None, "analog": "2", "serial": "4"}[
            spec.signal_type
        ]
        if signal_type_code is not None:
            pairs.append(("SgTp", signal_type_code))
        blocks.append(RawBlock(pairs))
        bindings[spec.signal_id] = _BoundSignal(
            spec.signal_id,
            next_handle,
            spec.name,
            spec.signal_type,
            True,
        )
        next_handle += 1
    return bindings, blocks


def _resolve_pin_bindings(
    operation_id: str,
    pins,
    requested: Mapping[str, str],
    bindings: Mapping[str, _BoundSignal],
    used: set[str],
    direction: str,
    usage_counts: dict[str, int] | None = None,
    *,
    partial: bool = False,
    constants: bool = False,
    zero_node: bool = False,
) -> dict[int, int]:
    """Saved library SIMPL+ instances may bind the zero node regardless of pin direction or type."""

    expected = {pin.cue for pin in pins}
    if set(requested) - expected if partial else set(requested) != expected:
        raise AuthoringError(
            f"operation {operation_id}: {direction} cues disagree; "
            f"expected={sorted(expected)}, observed={sorted(requested)}"
        )
    result: dict[int, int] = {}
    for pin in pins:
        if pin.cue not in requested:
            continue
        signal_id = requested[pin.cue]
        signal = bindings.get(signal_id)
        if signal is None:
            raise AuthoringError(
                f"operation {operation_id}: unknown signal_id {signal_id!r}"
            )
        on_zero_node = zero_node and signal.constant and signal.name == RESERVED_SIGNAL_NAMES["S0Nd"]
        if signal.constant and not constants and not on_zero_node:
            allowed = "a library SIMPL+ output takes only the 0 node" if zero_node else "only an official macro input can"
            raise AuthoringError(
                f"operation {operation_id}: {direction} cue {pin.cue!r} cannot take the constant "
                f"node {signal.name!r}; {allowed}"
            )
        if signal.signal_type != pin.signal_type and not on_zero_node:
            raise AuthoringError(
                f"operation {operation_id}: {direction} cue {pin.cue!r} requires "
                f"{pin.signal_type}, observed {signal.signal_type}"
            )
        used.add(signal_id)
        if usage_counts is not None:
            usage_counts[signal_id] = usage_counts.get(signal_id, 0) + 1
        result[pin.index] = signal.handle
    return result


def _resolve_dummy_bindings(
    operation_id: str,
    pins,
    requested: Mapping[str, str],
    bindings: Mapping[str, _BoundSignal],
    used: set[str],
    usage_counts: dict[str, int],
    dummy_signal_ids: set[str],
) -> dict[int, int]:
    """Dummy outputs must have an exclusive, newly created signal across all operations."""

    expected = {pin.cue for pin in pins}
    if set(requested) != expected:
        raise AuthoringError(
            f"operation {operation_id}: dummy cues disagree; "
            f"expected={sorted(expected)}, observed={sorted(requested)}"
        )
    result: dict[int, int] = {}
    for pin in pins:
        signal_id = requested[pin.cue]
        signal = bindings.get(signal_id)
        if signal is None:
            raise AuthoringError(
                f"operation {operation_id}: unknown signal_id {signal_id!r}"
            )
        if not signal.created:
            raise AuthoringError(
                f"operation {operation_id}: dummy cue {pin.cue!r} must bind a "
                "plan-created signal"
            )
        if signal.signal_type != pin.signal_type:
            raise AuthoringError(
                f"operation {operation_id}: dummy cue {pin.cue!r} requires "
                f"{pin.signal_type}, observed {signal.signal_type}"
            )
        used.add(signal_id)
        usage_counts[signal_id] = usage_counts.get(signal_id, 0) + 1
        dummy_signal_ids.add(signal_id)
        result[pin.index] = signal.handle
    return result


def _module_block(
    handle: int,
    filename: str,
    parent_handle: int,
    comment: str,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    parameters: Mapping[int, str],
    *,
    input_count: int,
    output_count: int,
    group_fields: tuple[tuple[str, str], ...] = (),
    declare_no_parameters: bool = True,
    comment_end: str = "\\",
) -> RawBlock:
    pairs = [
        ("ObjTp", "Sm"),
        ("H", str(handle)),
        ("SmC", "155"),
        ("Nm", filename),
        ("ObjVer", "1"),
        ("PrH", str(parent_handle)),
        ("CF", "2"),
        ("n1I", str(input_count)),
        ("n1O", str(output_count)),
    ]
    if comment:
        pairs.append(("Cmn1", comment + comment_end))
    pairs.append(("mI", str(input_count)))
    pairs.extend((f"I{pin}", str(inputs[pin])) for pin in sorted(inputs))
    pairs.extend((("mO", str(output_count)), ("tO", str(output_count))))
    pairs.extend((f"O{pin}", str(outputs[pin])) for pin in sorted(outputs))
    if parameters or declare_no_parameters:
        pairs.append(("mP", str(len(parameters))))
    pairs.extend((f"P{pin}", parameters[pin]) for pin in sorted(parameters))
    pairs.extend(group_fields)
    return RawBlock(pairs)


def _simplplus_module_block(
    handle: int,
    filename: str,
    parent_handle: int,
    comment: str,
    interface: SPlusFixedInterface,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    parameters: Mapping[int, str],
) -> RawBlock:
    pairs = [
        ("ObjTp", "Sm"),
        ("H", str(handle)),
        ("SmC", "103"),
        ("Nm", filename),
        ("ObjVer", "1"),
        ("PrH", str(parent_handle)),
        ("CF", "2"),
        ("n1I", str(interface.n1i)),
    ]
    if interface.n2i:
        pairs.append(("n2I", str(interface.n2i)))
    if interface.n1o:
        pairs.append(("n1O", str(interface.n1o)))
    if comment:
        pairs.append(("Cmn1", comment + "\\"))
    pairs.append(("mI", str(interface.n1i + interface.n2i)))
    pairs.extend((f"I{pin}", str(inputs[pin])) for pin in sorted(inputs))
    pairs.extend((("mO", str(interface.to)), ("tO", str(interface.to))))
    pairs.extend((f"O{pin}", str(outputs[pin])) for pin in sorted(outputs))
    pairs.append(("mP", str(interface.mp)))
    pairs.extend((f"P{pin}", parameters[pin]) for pin in sorted(parameters))
    return RawBlock(pairs)


def _library_simplplus_block(
    handle: int,
    filename: str,
    parent_handle: int,
    comment: str,
    list_counts: Mapping[str, int],
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    parameters: Mapping[int, str],
) -> RawBlock:
    """Saved library SIMPL+ instances omit zero list counts and totals for empty directions."""

    counts = {key: list_counts[key] for key in ("Input", "InputList2", "Output", "OutputList2")}
    pairs = [
        ("ObjTp", "Sm"),
        ("H", str(handle)),
        ("SmC", "103"),
        ("Nm", filename),
        ("ObjVer", "1"),
        ("PrH", str(parent_handle)),
        ("CF", "2"),
    ]
    pairs.extend((key, str(counts[name])) for key, name in (("n1I", "Input"), ("n2I", "InputList2"), ("n1O", "Output")) if counts[name])
    if comment:
        pairs.append(("Cmn1", comment + _comment_end(filename)))
    if counts["Input"] + counts["InputList2"]:
        pairs.append(("mI", str(counts["Input"] + counts["InputList2"])))
    pairs.extend((f"I{pin}", str(inputs[pin])) for pin in sorted(inputs))
    total = counts["Output"] + counts["OutputList2"]
    if total:
        pairs.extend((("mO", str(total)), ("tO", str(total))))
    pairs.extend((f"O{pin}", str(outputs[pin])) for pin in sorted(outputs))
    pairs.append(("mP", str(len(parameters))))
    pairs.extend((f"P{pin}", parameters[pin]) for pin in sorted(parameters))
    return RawBlock(pairs)


def _stock_symbol_block(
    handle: int,
    code: int,
    name: str,
    smvr: str,
    parent_handle: int,
    comment: str,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
) -> RawBlock:
    """Preserve the reference OR block's field order for parameterless stock symbols."""

    assert not comment, "callers must reject a non-empty stock-symbol comment"
    pairs = [
        ("ObjTp", "Sm"),
        ("H", str(handle)),
        ("SmC", str(code)),
        ("Nm", name),
        ("ObjVer", "1"),
        ("SmVr", smvr),
        ("PrH", str(parent_handle)),
        ("CF", "2"),
        ("n1I", str(len(inputs))),
        ("n1O", str(len(outputs))),
    ]
    pairs.append(("mI", str(len(inputs))))
    pairs.extend((f"I{pin}", str(inputs[pin])) for pin in sorted(inputs))
    pairs.extend((("mO", str(len(outputs))), ("tO", str(len(outputs)))))
    pairs.extend((f"O{pin}", str(outputs[pin])) for pin in sorted(outputs))
    return RawBlock(pairs)


def _stock_symbol_block_v3(
    handle: int,
    code: int,
    name: str,
    smvr: str,
    parent_handle: int,
    comment: str,
    declared_input_count: int,
    declared_output_count: int,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    parameters: Mapping[int, str],
) -> RawBlock:
    """Stored MOS-4 omits I1 and Pulse materializes dummy O2. Both use declared pin counts and place comments after n1O."""

    pairs = [
        ("ObjTp", "Sm"),
        ("H", str(handle)),
        ("SmC", str(code)),
        ("Nm", name),
        ("ObjVer", "1"),
        ("SmVr", smvr),
        ("PrH", str(parent_handle)),
        ("CF", "2"),
        ("n1I", str(declared_input_count)),
        ("n1O", str(declared_output_count)),
    ]
    if comment:
        pairs.append(("Cmn1", comment))
    pairs.append(("mI", str(declared_input_count)))
    pairs.extend((f"I{pin}", str(inputs[pin])) for pin in sorted(inputs))
    pairs.extend(
        (("mO", str(declared_output_count)), ("tO", str(declared_output_count)))
    )
    pairs.extend((f"O{pin}", str(outputs[pin])) for pin in sorted(outputs))
    if parameters:
        pairs.append(("mP", str(len(parameters))))
        pairs.extend((f"P{pin}", parameters[pin]) for pin in sorted(parameters))
    return RawBlock(pairs)


def _validate_editable_document(document: RawDocument, program: Program) -> None:
    """Real programs bind pins to header-reserved nodes that have no ordinary Sg record."""

    handles: dict[str, set[int]] = {"Sm": set(), "Sg": set()}
    for block in document.blocks:
        if block.obj_type not in handles:
            continue
        handle = block.get_int("H")
        if handle is None or handle <= 0:
            raise AuthoringError(f"{block.obj_type} block has an invalid handle")
        if handle in handles[block.obj_type]:
            raise AuthoringError(f"duplicate {block.obj_type} handle: {handle}")
        handles[block.obj_type].add(handle)
    if set(program.symbols) != handles["Sm"] or set(program.signals) != handles["Sg"]:
        raise AuthoringError("typed program view does not cover every Sm/Sg handle")
    reserved = reserved_node_handles(program)
    collisions = sorted(reserved & handles["Sg"])
    if collisions:
        raise AuthoringError(
            "header reserved node handle(s) also declare a signal: "
            + ", ".join(str(handle) for handle in collisions)
        )
    for symbol in program.symbols.values():
        for handle in (*symbol.inputs.values(), *symbol.outputs.values()):
            if handle in program.signals or handle in reserved:
                continue
            raise AuthoringError(
                f"symbol {symbol.handle} references unknown signal handle {handle}"
            )
    _require_roundtrip(document)


def _require_roundtrip(source: bytes | RawDocument) -> None:
    try:
        require_roundtrip(source)
    except RoundtripError as exc:
        raise AuthoringError(str(exc)) from exc


def _validate_insertions(
    program: Program, operations: list["_ResolvedOperationV2"]
) -> None:
    """Module carriage validators assume SmC=155 and cannot validate stock symbols."""

    for operation in operations:
        symbol = program.symbols.get(operation.handle)
        if symbol is None:
            raise AuthoringError(
                f"inserted symbol disappeared after strict reparse: {operation.operation_id}"
            )
        if isinstance(operation, _ResolvedSimplPlusOperation):
            if symbol.smc != 103 or symbol.name != operation.filename:
                raise AuthoringError(
                    f"operation {operation.operation_id}: reparsed SIMPL+ identity disagrees"
                )
            if symbol.parent != operation.parent_handle:
                raise AuthoringError(
                    f"operation {operation.operation_id}: reparsed SIMPL+ parent disagrees"
                )
            if symbol.params != dict(operation.parameter_values):
                raise AuthoringError(
                    f"operation {operation.operation_id}: reparsed SIMPL+ parameters disagree"
                )
            for pin in operation.interface.inputs:
                signal = program.signals[operation.input_handles[pin.index]]
                if signal.sig_type != pin.signal_type:
                    raise AuthoringError(
                        "inserted SIMPL+ input type changed after reparse"
                    )
            for pin in operation.interface.outputs:
                signal = program.signals[operation.output_handles[pin.index]]
                if signal.sig_type != pin.signal_type:
                    raise AuthoringError(
                        "inserted SIMPL+ output type changed after reparse"
                    )
            continue
        if isinstance(operation, _ResolvedStockOperation):
            if symbol.smc != operation.entry.code:
                raise AuthoringError(
                    f"operation {operation.operation_id}: reparsed symbol class disagrees"
                )
            for pin in operation.entry.input_pins:
                if pin.index not in operation.input_handles:
                    # The stored MOS-4 shape omits I1 entirely.
                    continue
                signal = program.signals[operation.input_handles[pin.index]]
                if signal.sig_type != pin.signal_type:
                    raise AuthoringError("inserted input type changed after reparse")
            for pin in operation.entry.output_pins:
                if pin.index not in operation.output_handles:
                    continue
                signal = program.signals[operation.output_handles[pin.index]]
                if signal.sig_type != pin.signal_type:
                    raise AuthoringError("inserted output type changed after reparse")
            continue
        block = next(b for b in program.raw.blocks if b.obj_type == "Sm" and b.get_int("H") == operation.handle)
        if operation.insertion_shape.list_counts is not None:
            _validate_library_simplplus_instance(program, symbol, block, operation)
            continue
        try:
            validate_module_instance_carriage(block, operation.interface, subject=f"operation {operation.operation_id}")
        except ModulePinContractError as exc:
            raise AuthoringError(str(exc)) from exc
        hierarchy = module_editor_hierarchy_issues(symbol, program)
        if hierarchy:
            raise AuthoringError(
                f"operation {operation.operation_id}: editor hierarchy invalid: {list(hierarchy)}"
            )
        if symbol.inputs != dict(operation.input_handles) or symbol.outputs != dict(operation.output_handles):
            raise AuthoringError(f"operation {operation.operation_id}: inserted module wiring disagrees after reparse")
        for pin in operation.insertion_shape.inputs:
            if pin.index not in operation.input_handles:
                continue
            if constant_node_name(program, operation.input_handles[pin.index]) is not None:
                continue
            signal = program.signals[operation.input_handles[pin.index]]
            if signal.sig_type != pin.signal_type:
                raise AuthoringError("inserted input type changed after reparse")
        for pin in operation.insertion_shape.outputs:
            if pin.index not in operation.output_handles:
                continue
            signal = program.signals[operation.output_handles[pin.index]]
            if signal.sig_type != pin.signal_type:
                raise AuthoringError("inserted output type changed after reparse")


def _validate_library_simplplus_instance(program: Program, symbol: Any, block: RawBlock, operation: _ResolvedOperation) -> None:
    subject = f"operation {operation.operation_id}"
    expected = _library_simplplus_block(
        operation.handle, operation.filename, operation.parent_handle, operation.comment,
        operation.insertion_shape.list_counts, operation.input_handles, operation.output_handles,
        operation.parameter_values,
    )
    if block.pairs != expected.pairs or symbol.smc != 103 or symbol.name != operation.filename:
        raise AuthoringError(f"{subject}: reparsed SIMPL+ instance disagrees with the emitted block")
    if (symbol.parent != operation.parent_handle or symbol.params != dict(operation.parameter_values)
            or symbol.inputs != dict(operation.input_handles) or symbol.outputs != dict(operation.output_handles)):
        raise AuthoringError(f"{subject}: inserted SIMPL+ wiring disagrees after reparse")
    for pins, handles in ((operation.insertion_shape.inputs, operation.input_handles),
                          (operation.insertion_shape.outputs, operation.output_handles)):
        for pin in pins:
            if constant_node_name(program, handles[pin.index]) is not None:
                continue
            if program.signals[handles[pin.index]].sig_type != pin.signal_type:
                raise AuthoringError(f"{subject}: inserted SIMPL+ pin type changed after reparse")


def _symbol_blocks(document: RawDocument) -> dict[int, RawBlock]:
    result: dict[int, RawBlock] = {}
    for block in document.blocks:
        if block.obj_type == "Sm" and block.get_int("H") is not None:
            result[int(block.get("H") or 0)] = block
    return result


def _validate_parent_children(parent: RawBlock, program: Program) -> None:
    raw_count = parent.get("mC", "0")
    try:
        count = int(raw_count or "0")
    except ValueError as exc:
        raise AuthoringError("parent mC must be an integer") from exc
    if count < 0:
        raise AuthoringError("parent mC must not be negative")
    observed: dict[int, int] = {}
    for key, value in parent.pairs:
        match = re.fullmatch(r"C(\d+)", key)
        if not match:
            continue
        try:
            observed[int(match.group(1))] = int(value)
        except ValueError as exc:
            raise AuthoringError(f"parent {key} must be an integer") from exc
    if set(observed) != set(range(1, count + 1)):
        raise AuthoringError("parent child indexes do not agree with mC")
    for handle in observed.values():
        child = program.symbols.get(handle)
        if child is None or child.parent != parent.get_int("H"):
            raise AuthoringError("parent child list does not agree with child PrH")


def _validate_stock_removal_block(block: RawBlock, entry: StockSymbolEntry | StockSymbolEntryV2) -> None:
    singleton_fields = (
        "ObjTp",
        "H",
        "SmC",
        "Nm",
        "ObjVer",
        "SmVr",
        "PrH",
        "CF",
        "n1I",
        "n1O",
        "mI",
        "mO",
        "tO",
    )
    if any(len(block.get_all(key)) != 1 for key in singleton_fields):
        raise AuthoringError("target stock-symbol singleton fields are malformed")
    integer_expectations = {
        "SmC": entry.code,
        "n1I": len(entry.input_pins),
        "n1O": len(entry.output_pins),
        "mI": len(entry.input_pins),
        "mO": len(entry.output_pins),
        "tO": len(entry.output_pins),
    }
    if any(block.get_int(key) != value for key, value in integer_expectations.items()):
        raise AuthoringError("target stock-symbol raw count/class fields disagree")
    input_fields = [
        key for key, _value in block.pairs if re.fullmatch(r"I[1-9][0-9]*", key)
    ]
    output_fields = [
        key for key, _value in block.pairs if re.fullmatch(r"O[1-9][0-9]*", key)
    ]
    if input_fields != [f"I{pin.index}" for pin in entry.input_pins]:
        raise AuthoringError("target stock-symbol raw input fields disagree")
    if output_fields != [f"O{pin.index}" for pin in entry.output_pins]:
        raise AuthoringError("target stock-symbol raw output fields disagree")
    if block.get_all("mP") or any(
        re.fullmatch(r"P[1-9][0-9]*", key) for key, _value in block.pairs
    ):
        raise AuthoringError("target stock-symbol raw block is parameterized")
    if any(_CHILD_FIELD.fullmatch(key) for key, _value in block.pairs):
        raise AuthoringError("target stock-symbol raw block declares children")


def _raw_declared_children(parent: RawBlock) -> list[int]:
    count = parent.get_int("mC")
    if count is None or count < 0:
        raise AuthoringError("parent mC must be a non-negative integer")
    children: list[int] = []
    for index in range(1, count + 1):
        values = parent.get_all(f"C{index}")
        if len(values) != 1:
            raise AuthoringError("parent child indexes must occur exactly once")
        try:
            children.append(int(values[0]))
        except ValueError as exc:
            raise AuthoringError(f"parent C{index} must be an integer") from exc
    return children


def _validate_parent_children_exact(
    parent: RawBlock, program: Program, *, ordered: bool = True
) -> None:
    """Logic child order controls compiler traversal. Device-tree containers require only matching membership."""

    if len(parent.get_all("mC")) != 1:
        raise AuthoringError("parent mC must occur exactly once")
    children = _raw_declared_children(parent)
    child_pairs = [
        (position, key, value)
        for position, (key, value) in enumerate(parent.pairs)
        if _CHILD_FIELD.fullmatch(key)
    ]
    if [key for _position, key, _value in child_pairs] != [
        f"C{index}" for index in range(1, len(children) + 1)
    ]:
        raise AuthoringError("parent child fields must be unique and ordered")
    m_c_position = next(
        position for position, (key, _value) in enumerate(parent.pairs) if key == "mC"
    )
    if child_pairs and [item[0] for item in child_pairs] != list(
        range(m_c_position + 1, m_c_position + 1 + len(child_pairs))
    ):
        raise AuthoringError("parent child fields must immediately follow mC")
    if any(
        re.match(r"^C[0-9]", key) and not _CHILD_FIELD.fullmatch(key)
        for key, _value in parent.pairs
    ):
        raise AuthoringError("parent contains an unrecognized child field")
    _validate_parent_children(parent, program)
    parent_handle = parent.get_int("H")
    actual_children = [
        symbol.handle
        for symbol in program.symbols.values()
        if symbol.parent == parent_handle
    ]
    if ordered:
        if actual_children != children:
            raise AuthoringError(
                "parent declared child order does not exactly match actual children"
            )
    elif sorted(actual_children) != sorted(children):
        raise AuthoringError(
            "parent declared children do not exactly match actual children"
        )


def _remove_parent_child(parent: RawBlock, handle: int) -> None:
    children = _raw_declared_children(parent)
    if children.count(handle) != 1:
        raise AuthoringError("parent must declare removal target exactly once")
    remaining = [child for child in children if child != handle]
    m_c_position = next(
        position for position, (key, _value) in enumerate(parent.pairs) if key == "mC"
    )
    child_positions = [
        position
        for position, (key, _value) in enumerate(parent.pairs)
        if _CHILD_FIELD.fullmatch(key)
    ]
    start = child_positions[0] if child_positions else m_c_position + 1
    stop = child_positions[-1] + 1 if child_positions else start
    parent.pairs[m_c_position] = ("mC", str(len(remaining)))
    parent.pairs[start:stop] = [
        (f"C{index}", str(child)) for index, child in enumerate(remaining, start=1)
    ]


def _raw_block_identity(block: RawBlock) -> str:
    return sha256(
        b"simplwin.raw-block/v1\0"
        + canonical_json(
            {"pairs": [{"key": key, "value": value} for key, value in block.pairs]}
        )
    ).hexdigest()


def _append_parent_child(parent: RawBlock, handle: int) -> None:
    count = int(parent.get("mC", "0") or "0")
    parent.set("mC", str(count + 1))
    parent.set(f"C{count + 1}", str(handle))


def _insert_after_type(
    document: RawDocument, obj_type: str, blocks: list[RawBlock]
) -> None:
    if not blocks:
        return
    positions = [
        index
        for index, block in enumerate(document.blocks)
        if block.obj_type == obj_type
    ]
    if positions:
        index = positions[-1] + 1
    elif obj_type == "Sm":
        index = next(
            (
                position
                for position, block in enumerate(document.blocks)
                if block.obj_type in {"CED", "Sg"}
            ),
            len(document.blocks),
        )
    else:
        index = len(document.blocks)
    document.blocks[index:index] = blocks


def _new_output_path(path: str | Path, message: str) -> Path:
    destination = Path(path).expanduser().absolute()
    try:
        parent = canonical_directory(destination.parent)
    except (OSError, RuntimeError) as exc:
        raise AuthoringError(message) from exc
    destination = parent / destination.name
    if os.path.lexists(destination):
        raise AuthoringError(message)
    return destination


def _publish_new_file(path: str | Path, payload: bytes, *, smw: bool = False) -> Path:
    if smw:
        _require_roundtrip(payload)
    destination = _new_output_path(path, "output must be a new file in an existing non-symlink directory")
    parent = destination.parent
    fd, raw_temp = tempfile.mkstemp(prefix=f".{destination.name}.", dir=parent)
    temporary = Path(raw_temp)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            _rename_noreplace(temporary, destination)
        except FileExistsError as exc:
            raise AuthoringError("output appeared during atomic publication") from exc
        except OSError as exc:
            raise AuthoringError(
                "filesystem cannot atomically publish a new output"
            ) from exc
        _fsync_directory(parent)
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def _bundled_report(
    prepared: _PreparedCandidate,
    destination_name: str,
    evidence: Mapping[str, Any],
) -> dict[str, Any]:
    report = _planned_report(prepared)
    report["mode"] = "bundled"
    publication = dict(report["publication"])
    publication.update(
        {
            "performed": True,
            "output_filename": destination_name,
            "existing_source_modified": False,
            "lock_status": "locked",
        }
    )
    report["publication"] = publication
    report["bundle"] = {
        "root_name": destination_name,
        "manifest_path": "simplwin.project.json",
        "lock_path": "simplwin.lock.json",
        "source_path": prepared.plan.entrypoint,
        "artifacts_directory": "artifacts",
        "compile_result_path": "artifacts/compile-result.json",
        "evidence_path": "workflow-evidence.json",
        "evidence_sha256": evidence["evidence_sha256"],
        "artifact_filenames": sorted(prepared.build.compile_result.artifacts),
    }
    return report


def _workflow_evidence(prepared: _PreparedCandidate) -> dict[str, Any]:
    """Exclude machine and clock data so evidence follows the candidate across hosts."""

    context = prepared.context
    plan = prepared.plan
    compile_report = prepared.build.compile_result.report
    compiler_report = compile_report["compiler"]
    closure = compiler_report["whole_document_closure"]
    build_graph = compile_report["build_graph"]
    modules = [
        {
            "operation_id": item["operation_id"],
            "role": item["catalog"]["role"],
            "asset_id": item["catalog"]["asset_id"],
            "version": item["catalog"]["version"],
            "content_sha256": item["catalog"]["sha256"],
            "interface_sha256": item["catalog"]["interface_sha256"],
        }
        for item in prepared.operation_evidence
    ]
    core = {
        "schema_version": WORKFLOW_EVIDENCE_SCHEMA,
        "original": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": plan.expected_source_sha256,
        },
        "edit": {
            "edit_plan_sha256": plan.sha256,
            "transaction_id": prepared.transaction_id,
        },
        "candidate": {
            "manifest_sha256": context.lock.project_sha256,
            "lock_sha256": prepared.build.candidate_lock.sha256,
            "entrypoint": plan.entrypoint,
            "source_sha256": prepared.proposed_sha256,
            "semantic_ir_sha256": prepared.semantic_report["after"]["model_sha256"],
        },
        "modules": modules,
        "compiler": {
            "provider": compiler_report["provider"],
            "profile": closure["profile"],
            "closure_ledger_sha256": closure["ledger_sha256"],
            "build_graph_key": build_graph["key"],
            "build_graph_component_digests": dict(build_graph["component_digests"]),
        },
        "artifacts": [dict(item) for item in compiler_report["artifacts"]],
    }
    evidence_sha256 = sha256(canonical_json(core)).hexdigest()
    return {**core, "evidence_sha256": evidence_sha256}


def _safe_artifact_name(name: str) -> str:
    if not name or "/" in name or "\\" in name or "\x00" in name or name in {".", ".."}:
        raise AuthoringError(f"native compiler artifact filename is unsafe: {name!r}")
    return name


def _write_staged(staging: Path, parts: tuple[str, ...], content: bytes) -> None:
    if parts and PurePosixPath(parts[-1]).suffix.casefold() == ".smw":
        _require_roundtrip(content)
    for part in parts:
        if (
            not part
            or part in {".", ".."}
            or "/" in part
            or "\\" in part
            or "\x00" in part
        ):
            raise AuthoringError(f"staged bundle path segment is unsafe: {part!r}")
    destination = staging.joinpath(*parts)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with open(destination, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _stage_bundle(
    staging: Path,
    asset_store: str | Path,
    prepared: _PreparedCandidate,
    evidence: Mapping[str, Any],
    edit_result: Mapping[str, Any],
) -> None:
    entrypoint_parts = PurePosixPath(prepared.plan.entrypoint).parts
    _write_staged(staging, ("simplwin.project.json",), prepared.build.manifest_bytes)
    _write_staged(
        staging,
        ("simplwin.lock.json",),
        canonical_json(prepared.build.candidate_lock.to_dict()),
    )
    _write_staged(staging, entrypoint_parts, prepared.candidate_source)
    prepared.build.compile_result.restore_file_time(staging.joinpath(*entrypoint_parts[:-1]), entrypoint_parts[-1])
    for name, content in prepared.build.compile_result.artifacts.items():
        _write_staged(staging, ("artifacts", _safe_artifact_name(name)), content)
        prepared.build.compile_result.restore_file_time(staging / "artifacts", name)
    _write_staged(
        staging,
        ("artifacts", "compile-result.json"),
        canonical_json(dict(prepared.build.compile_result.report)),
    )
    _write_staged(staging, ("workflow-evidence.json",), canonical_json(dict(evidence)))
    _write_staged(staging, ("edit-result.json",), canonical_json(dict(edit_result)))

    # Reload the staged project to verify its asset closure without compiling twice.
    try:
        reloaded = load_locked_project(
            staging / "simplwin.project.json",
            staging / "simplwin.lock.json",
            AssetStore(asset_store),
            staging,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
            offline=(prepared.context.manifest.default_execution == "local-offline"),
        )
    except ValueError as exc:
        raise AuthoringError(
            f"staged candidate bundle failed reload validation: {exc}"
        ) from exc
    staged_source = reloaded.sources.get(prepared.plan.entrypoint)
    if staged_source is None or staged_source.read_bytes() != prepared.candidate_source:
        raise AuthoringError("staged candidate source disagrees after reload")

    reported = {
        item["name"]: item for item in prepared.build.compile_result.report["artifacts"]
    }
    staged_directory = staging / "artifacts"
    staged_names = {
        path.name
        for path in staged_directory.iterdir()
        if path.name != "compile-result.json"
    }
    if staged_names != set(reported):
        raise AuthoringError("staged artifact set disagrees with the compiler report")
    for name, expected in reported.items():
        blob = (staged_directory / name).read_bytes()
        if (
            len(blob) != expected["bytes"]
            or sha256(blob).hexdigest() != expected["sha256"]
        ):
            raise AuthoringError(f"staged artifact failed digest verification: {name}")


def _finalize_publish(staging: Path, destination: Path) -> None:
    message = "bundle output appeared or changed before publication"
    canonical = _new_output_path(destination, message)
    if canonical != destination and any(p.is_symlink() or p.is_junction() for p in destination.parents):
        raise AuthoringError(message)
    try:
        _rename_noreplace(staging, canonical)
    except OSError as exc:
        if exc.errno in {errno.EEXIST, errno.ENOTEMPTY, errno.EISDIR, errno.ENOTDIR}:
            message = "bundle output appeared or changed before publication"
        else:
            message = (
                "filesystem cannot atomically publish a new bundle without replacement"
            )
        raise AuthoringError(message) from exc


def _fsync_directory(path: Path) -> None:
    try:
        sync_dir(path)
    except OSError:
        pass


def _fsync_staged_tree(root: Path) -> None:
    directories = sorted(
        {root, *(path for path in root.rglob("*") if path.is_dir())},
        key=lambda item: len(item.parts),
        reverse=True,
    )
    for directory in directories:
        _fsync_directory(directory)


def _publish_bundle(
    output: str | Path,
    asset_store: str | Path,
    prepared: _PreparedCandidate,
    evidence: Mapping[str, Any],
    edit_result: Mapping[str, Any],
) -> Path:
    destination = _new_output_path(output, "bundle output must be a new directory in an existing non-symlink directory")
    parent = destination.parent
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=parent))
    try:
        _stage_bundle(staging, asset_store, prepared, evidence, edit_result)
        _fsync_staged_tree(staging)
        _finalize_publish(staging, destination)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    _fsync_directory(parent)
    return destination
