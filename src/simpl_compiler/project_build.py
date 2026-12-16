from __future__ import annotations

import json
from datetime import datetime, timezone

from dataclasses import dataclass, field, replace
from hashlib import sha256
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import tempfile
from typing import Any, Iterable, Mapping
from zipfile import BadZipFile

from simplwin_assets import AssetDescriptor, AssetRef, AssetSnapshot, AssetStore
from simplwin_assets.module_paths import asset_module_directory_error
from simplwin_fsio import canonical_directory
from simplwin_project import (
    BuildPlan,
    ProjectLock,
    ProjectManifest,
    load_locked_project,
)
from simplwin_project import splus_outputs
from smw_parser.parse_smw import NestedBlockError, Program
from smw_parser.integrity import IntegrityGate
from smw_parser.semantic_ir import (
    BOUNDARY_POLICY,
    RECORD_DIGEST_ALGORITHM,
    SEMANTIC_IR_SCHEMA,
    SemanticProgramIR,
)
from smw_parser.bounded_io import MAX_SOURCE_BYTES, BoundedReadError, read_bounded
from smw_parser.splus_line_endings import is_source_name, source_warnings
from smw_parser.module_inline import (
    MAX_MODULE_SOURCE_BYTES,
    ModuleCandidate,
    ModuleDecodeLimitError,
    ModuleIdentityError,
    ModuleLookupKey,
    ModuleSourceFacts,
    classify_module_source,
    decode_shifted_module_body,
    module_lookup_key,
    reduce_module_candidates,
)

from .build_graph import (
    build_graph_for_locked_project,
    build_graph_for_table_route,
    compiler_toolchain_identity,
)
from .result import CompileResult, UnsupportedProgram
from .table_route.splus_assemblies import RuntimeFile
from .table_route import SPLUS_RUNTIME_ROLE, TABLE_SNAPSHOT_ROLE, splus_reuse


PROJECT_RESULT_SCHEMA = "simpl-compiler.project-result/v1"
# Project modules are .usp/.ush; stock ones are .csp/.csh from the installation's stock archive.
_SPLUS_INPUT_KINDS = frozenset(
    {"simplplus-module", "simplplus-interface", "crestron-simplplus-source", "crestron-simplplus-interface"}
)
_DRIVER_KIND = "ir-driver"
_PLACED_INPUT_KINDS = _SPLUS_INPUT_KINDS | {_DRIVER_KIND, "simplplus-library"}
_GRAPHICS_KIND = "graphics-definition"
_SIMPLSHARP_KIND = "simplsharp-module"
_ARCHIVE_POSITION_KEY = "archive_position"
_MODULE_KINDS = frozenset(
    {"stock-module", "user-module", "simplplus-module", "simplsharp-module"}
)


class LockedProjectBuildError(ValueError):
    """A project/lock/catalog input is incomplete, drifting, or unsafe."""


class SPlusHeaderRefusal(LockedProjectBuildError):
    """The IDE requires an exact SIMPL+ header beside each staged module."""

    code = "SPLUS-HEADER-UNWRITABLE"

    def __init__(self, modules: Mapping[str, str]) -> None:
        self.modules = dict(modules)
        super().__init__("the stock IDE needs a SIMPL+ header beside each module, and SimplWinCLI cannot write one "
                         "exactly for: " + "; ".join(f"{name} ({reason})" for name, reason in self.modules.items()))


@dataclass(frozen=True)
class LockedBuildContext:
    manifest: ProjectManifest
    lock: ProjectLock
    source: Path
    entrypoint: str
    descriptors: Mapping[tuple[str, str], AssetDescriptor]
    blobs: Mapping[tuple[str, str], Path]
    snapshot_assets: Mapping[str, tuple[AssetRef, ...]]
    snapshots: Mapping[str, AssetSnapshot] = field(default_factory=dict)
    # Bytes the lock verified, by SHA-256; the build reads these instead of the store's blobs.
    payloads: Mapping[str, bytes] = field(default_factory=dict)


@dataclass(frozen=True)
class _ResolvedModule:
    role: str
    lookup_key: ModuleLookupKey
    filename: str
    descriptor: AssetDescriptor
    disposition: str

    def build_identity(self) -> tuple[str, str, str, str, str]:
        """Distinguish module identities in build evidence without publishing their filenames."""

        return (
            self.role,
            self.lookup_key.identity_digest,
            self.descriptor.asset_id,
            self.descriptor.version,
            self.descriptor.sha256,
        )


def _work_root(value: str | Path | None) -> Path | None:
    if not value:
        return None
    try:
        return canonical_directory(Path(value).expanduser())
    except (OSError, RuntimeError) as exc:
        raise LockedProjectBuildError("work_root must be a regular existing directory") from exc


def compile_locked_project(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    *,
    project_root: str | Path | None = None,
    offline: bool = False,
    compiled_on: str | None = None,
    event_sched_bit_mask: int | None = None,
    work_root: str | Path | None = None,
    allow_integrity_errors: bool = False,
    converter_outputs: bool = False,
    allow_per_symbol: bool = False,
) -> CompileResult:
    """Compile exactly one locked SMW locally with no donor/source fallback."""

    with AssetStore(asset_store).reading() as store:
        return _compile_locked_project(
            manifest_path, lock_path, store, project_root=project_root, offline=offline, compiled_on=compiled_on,
            event_sched_bit_mask=event_sched_bit_mask, work_root=work_root, allow_integrity_errors=allow_integrity_errors,
            converter_outputs=converter_outputs, allow_per_symbol=allow_per_symbol,
        )


def _compile_locked_project(
    manifest_path: str | Path,
    lock_path: str | Path,
    store: AssetStore,
    *,
    project_root: str | Path | None,
    offline: bool,
    compiled_on: str | None,
    event_sched_bit_mask: int | None,
    work_root: str | Path | None,
    allow_integrity_errors: bool,
    converter_outputs: bool,
    allow_per_symbol: bool,
) -> CompileResult:
    manifest_document = Path(manifest_path).expanduser().absolute()
    root = (
        Path(project_root).expanduser().absolute()
        if project_root is not None
        else manifest_document.parent
    )
    context = _locked_context(
        manifest_document,
        Path(lock_path).expanduser().absolute(),
        store,
        root,
        offline=offline,
    )
    if TABLE_SNAPSHOT_ROLE in context.snapshots:
        return _compile_table_route(
            context,
            store,
            compiled_on=compiled_on,
            event_sched_bit_mask=event_sched_bit_mask,
            work_root=work_root,
            offline=offline,
            allow_integrity_errors=allow_integrity_errors,
            converter_outputs=converter_outputs,
        )
    if not allow_per_symbol:
        raise LockedProjectBuildError("BUILD-TABLES-MISSING: the project lock has no tables. Run simplwin setup, then adopt the program again.")
    from .native import compile_smw
    from .table_route.files import clock_text

    compiled_on = compiled_on or clock_text(datetime.now().astimezone())
    temporary_root = _work_root(work_root)
    # Pinned before emission: the build key describes the toolchain present when the attempt began.
    toolchain_identity = compiler_toolchain_identity()

    with tempfile.TemporaryDirectory(prefix="simplwin-native-", dir=temporary_root) as raw:
        module_root = Path(raw) / "locked-modules"
        module_root.mkdir()
        resolved_modules = _resolve_modules(context)
        materialized = _materialize_modules(context, module_root, resolved_modules)
        virtual_source = (
            "/_/project/"
            + PurePosixPath(context.entrypoint).with_suffix("").as_posix()
        )
        native = compile_smw(
            context.source,
            compiled_on=compiled_on,
            event_sched_bit_mask=event_sched_bit_mask,
            module_dirs=(module_root,),
            allow_source_modules=False,
            source_identity=virtual_source,
            allow_integrity_errors=allow_integrity_errors,
        )
        if native.report.get("source_sha256") != context.lock.source_digests.get(
            context.entrypoint
        ):
            raise LockedProjectBuildError("entrypoint changed while compiling")

    plan = _build_plan(context, offline)
    compiler_report = dict(native.report)
    compiler_report["source"] = context.entrypoint

    closure_report = compiler_report["whole_document_closure"]
    ir_selection_report = compiler_report["ir_selection"]
    build_graph = build_graph_for_locked_project(
        project_id=context.lock.project_id,
        project_sha256=context.lock.project_sha256,
        target_profile=context.lock.target_profile,
        entrypoint=context.entrypoint,
        source_sha256=context.lock.source_digests[context.entrypoint],
        assets=[
            (reference.asset_id, reference.version, reference.sha256)
            for reference in context.lock.assets
        ],
        materialized_modules=[
            module.build_identity() for module in resolved_modules
        ],
        snapshots=[
            (snapshot.role, snapshot.snapshot_id, snapshot.version, snapshot.sha256)
            for snapshot in context.lock.snapshots
        ],
        overrides=[
            (name, reference.asset_id, reference.version, reference.sha256)
            for name, reference in context.manifest.overrides.items()
        ],
        profile_id=closure_report["profile"],
        ir_selection_profile=ir_selection_report["profile"],
        semantic_ir_source_sha256=ir_selection_report["source_sha256"],
        semantic_ir_model_sha256=compiler_report["semantic_ir"]["model_sha256"],
        ir_selection_sha256=ir_selection_report["selection_sha256"],
        supported_families=ir_selection_report["supported_families"],
        closure_ledger_sha256=closure_report["ledger_sha256"],
        closure_profile=closure_report["profile"],
        compiled_on=compiled_on,
        event_sched_bit_mask=compiler_report["event_sched_bit_mask"],
        toolchain_identity=toolchain_identity,
    )
    report = _assemble_report(context, plan, compiler_report, build_graph, materialized)
    return CompileResult(context.source, native.artifacts, report)


def _build_plan(context: LockedBuildContext, offline: bool) -> BuildPlan:
    mode = "local-offline" if offline else "local"
    return BuildPlan(
        context.lock.project_id,
        context.lock.project_sha256,
        context.lock.sha256,
        "program/compile-native",
        mode,
        tuple(sorted({reference.sha256 for reference in context.lock.assets})),
        tuple(sorted(set(context.lock.source_digests.values()))),
        target_profile=context.lock.target_profile,
        risk_class="build",
    )


def program_splus_series(path: Path, source: bytes, tables) -> int | None:
    """The control-system series a program's SIMPL+ modules compile for, when its device library states it."""
    from .table_route import firmware
    from .table_route.flatten import document_from_bytes

    try:
        return firmware.splus_series(document_from_bytes(path, source), tables.tables.io)
    except (OSError, ValueError, AttributeError):
        return None


def locked_splus_series(context, store, source: bytes) -> int | None:
    from .data_errors import DatasetError
    from .dataset.snapshot import DatasetSnapshot
    from .table_route import tables as route_tables

    resolved = next(item for item in context.lock.snapshots if item.role == TABLE_SNAPSHOT_ROLE)
    try:
        dataset = DatasetSnapshot(store, context.snapshots[TABLE_SNAPSHOT_ROLE], expected_snapshot_sha256=resolved.sha256,
                                  verified=context.payloads)
        tables = route_tables.from_snapshot(dataset)
    except (route_tables.TableSetError, DatasetError):
        return None
    return program_splus_series(context.source, source, tables)


def locked_integrity_library(context: LockedBuildContext, store: AssetStore):
    from .dataset.snapshot import DatasetSnapshot
    from .table_route.tables import integrity_library_from_snapshot

    if TABLE_SNAPSHOT_ROLE not in context.snapshots:
        return None
    resolved = next(item for item in context.lock.snapshots if item.role == TABLE_SNAPSHOT_ROLE)
    snapshot = DatasetSnapshot(store, context.snapshots[TABLE_SNAPSHOT_ROLE], expected_snapshot_sha256=resolved.sha256,
                               verified=context.payloads)
    return integrity_library_from_snapshot(snapshot)


def _compile_table_route(
    context: LockedBuildContext,
    store: AssetStore,
    *,
    compiled_on: str | None,
    event_sched_bit_mask: int | None,
    work_root: str | Path | None,
    offline: bool,
    allow_integrity_errors: bool,
    converter_outputs: bool,
) -> CompileResult:
    from simpl_compiler.dataset.snapshot import DatasetSnapshot
    from simpl_compiler.data_errors import DatasetError

    from .table_route import build as route
    from .table_route import firmware
    from .table_route.blocks import blocks_from_document
    from .table_route import tables as route_tables
    from simplwin_project import ide_archive
    from .table_route.files import archive_stamp, clock_text

    temporary_root = _work_root(work_root)
    toolchain_identity = compiler_toolchain_identity()
    expected_source = context.lock.source_digests.get(context.entrypoint)
    source_bytes = read_bounded(context.source)
    if sha256(source_bytes).hexdigest() != expected_source:
        raise LockedProjectBuildError("entrypoint changed while compiling")
    resolved = next(item for item in context.lock.snapshots if item.role == TABLE_SNAPSHOT_ROLE)
    try:
        dataset = DatasetSnapshot(
            store,
            context.snapshots[TABLE_SNAPSHOT_ROLE],
            expected_snapshot_sha256=resolved.sha256,
            verified=context.payloads,
        )
        tables = route_tables.from_snapshot(dataset)
    except route_tables.TableSetError as exc:
        refusal = route.admission.refusal(route.TABLE_ROLE_MISSING, list(exc.roles))
        raise UnsupportedProgram(route.TableRouteRefused([refusal]).report) from exc
    except DatasetError as exc:
        raise LockedProjectBuildError(f"table snapshot is unusable: {exc}") from exc

    integrity = IntegrityGate(tables.integrity_library(), allow_integrity_errors=allow_integrity_errors)
    try:
        document = integrity.parse_checked(source_bytes)
    except NestedBlockError as exc:
        raise LockedProjectBuildError("source-nested-block-open: a new SMW block opens before the preceding block closes") from exc
    try:
        route_source = blocks_from_document(document, source_bytes)
    except ModuleDecodeLimitError:
        # The route combines an unreadable source with any pending admission refusals.
        route_source = source_bytes
        splus_series = None
    else:
        header = next((block for block in route_source if block.get("ObjTp") == "Hd"), None)
        try:
            splus_series = firmware.header_splus_series(header, tables.tables.io)
        except (AttributeError, ValueError):
            splus_series = None

    with tempfile.TemporaryDirectory(prefix="simplwin-native-", dir=temporary_root) as raw:
        module_root = Path(raw) / "locked-modules"
        module_root.mkdir()
        resolved_modules = _resolve_modules(context, table_route=True)
        staged: dict[str, bytes] = {}
        materialized = _materialize_modules(context, module_root, resolved_modules, staged)
        _materialize_simplplus_inputs(context, module_root, staged)
        line_warnings = source_warnings((name, _within_source_bound(staged[name])) for name in sorted(staged, key=str.casefold)
                                        if is_source_name(name))
        runtime = _locked_runtime(context)
        output_files = (
            _locked_bytes(context, ref) for ref in context.snapshot_assets.get("user", ())
            if context.descriptors[(ref.asset_id, ref.version)].kind == splus_outputs.KIND
        )
        stock_assets = (context.descriptors[(ref.asset_id, ref.version)] for ref in context.snapshot_assets.get("official", ()))
        try:
            work, original, directories, sources, stock = splus_outputs.materialize(output_files, Path(raw) / "compiled-output", stock_assets=stock_assets)
        except (ValueError, OSError, OverflowError) as exc:
            raise LockedProjectBuildError(f"cannot materialize locked SIMPL+ output: {exc}") from exc
        supply = route.SplusSupply(
            runtime,
            _locked_containers(context),
            work,
            splus_reuse.include_stamp((item.name, item.data) for item in runtime),
            original, directories, sources, stock,
        )
        source_identity = _table_source_identity(context, original)
        preferences = ide_archive.Preferences() if converter_outputs else _compile_preferences(context)
        inventory = None if converter_outputs else _archive_inputs(context)
        ir_expectation = _locked_ir_expectation(context, source_bytes, publication=not converter_outputs, inventory=inventory)
        if inventory is None and not converter_outputs:
            raise LockedProjectBuildError("IDE publication requires the original archive inputs; re-adopt the job with its installation profile")
        pinned = route.parse_clock(compiled_on) if compiled_on else None
        # A pin stands for every packaging time, taken as UTC like the compiler's own stamp, so no clock or zone is read.
        pinned = pinned and pinned.replace(tzinfo=timezone.utc)
        now = pinned or datetime.now().astimezone()
        compiled_on = compiled_on or clock_text(now)
        source_archive = None
        side_files = {}
        file_times = {}
        packaging_clock = None
        saved_state = "clean"
        archive_cache = ide_archive.ArchiveCache()
        if inventory:
            writer = _archive_writer(inventory, dataset.archive_writer_version)
            environment, include_version, _ = dataset.host_versions
            crestron, device = dataset.declared_databases
            missing = [name for name, present in (
                ("source-environment-version", environment or inventory.source_environment),
                ("include-dat-version", supply.include_stamp or include_version),
                ("crestron-database", crestron), ("device-database", device),
                ("snippet-lists", dataset.snippets is not None),
                ("archive-writer-version", writer or not (preferences.compiled_archive or preferences.embed_archive)),
            ) if not present]
            if missing:
                raise LockedProjectBuildError("IDE installation lacks locked stamp declarations: " + ", ".join(missing)
                                              + ". Run `simplwin project declare-installation` and re-adopt with its --tables selector.")
            declared = context.snapshots[TABLE_SNAPSHOT_ROLE].validation
            if (declared.get("include-version-file-sha256") and supply.include_stamp
                    and supply.include_stamp != include_version):
                raise LockedProjectBuildError("runtime include version differs from the declared installation")
            if (declared.get("ide-executable-sha256") and inventory.executable_sha256
                    and inventory.executable_sha256 != declared["ide-executable-sha256"]):
                raise LockedProjectBuildError("locked executable differs from the declared installation")
            if inventory.source_environment:
                # Older declarations used the same executable's FileVersion for both stamps.
                same_executable = inventory.executable_sha256 and inventory.executable_sha256 == declared.get("ide-executable-sha256")
                if environment and environment != inventory.source_environment and not (same_executable and environment == inventory.writer_version):
                    raise LockedProjectBuildError("source environment differs from the locked executable")
                tables = replace(tables, versions=replace(tables.versions, source_environment="SIMPL Windows v" + inventory.source_environment))
            if inventory.source.name != context.source.name:
                raise LockedProjectBuildError("archive inventory names a different entrypoint")
            if inventory.source.data != source_bytes:
                if preferences.compile_save not in {0, 1, 2}:
                    raise LockedProjectBuildError("unqualified CompileSave mode for an edited source")
                saved_state = "compiled-without-save"
                if preferences.compile_save != 1:
                    saved_state = "saved-before-compile"
                    inventory, saved_files = inventory.on_save(context.source.name, source_bytes, now, preferences, writer,
                                                               integrity=integrity, splus_series=splus_series,
                                                               cache=archive_cache)
                    for item in saved_files:
                        side_files[item.name] = item.data
                        file_times[item.name] = item.modified.timestamp()
                else:
                    edited = inventory.for_save(context.source.name, source_bytes, now)
                    inventory = replace(inventory, dependencies=edited.dependencies)
            if inventory.source.data.count(b"\n") != inventory.source.data.count(b"\r\n"):
                raise LockedProjectBuildError("stock IDE publication requires a CRLF program; save the source before building")
            if preferences.embed_archive:
                if inventory.existing:
                    try:
                        archive = ide_archive.with_crlf_sources(inventory.existing.data)
                    except (ValueError, BadZipFile, RuntimeError, NotImplementedError) as exc:
                        raise LockedProjectBuildError(f"locked project archive is unreadable: {exc}") from exc
                    from simplwin_project.archive_import import archived_program

                    integrity.check(archived_program(archive, context.source.name))
                    archived = inventory.existing.modified
                else:
                    archived = now
                    archive = ide_archive.project_archive(context.source.name, writer or "", inventory.items(
                        inventory.source.data, preferences, {}, now, splus_series=splus_series), now, compiled=False,
                        manifest_attributes=inventory.new_attributes, integrity=integrity, cache=archive_cache)
                side_files[context.source.stem + "_archive.zip"] = archive
                file_times[context.source.stem + "_archive.zip"] = archived.timestamp()
                source_archive = archive
        # The route reads files beside the program; it sees only a folder of locked inputs, never the project's.
        program_root = Path(raw) / "locked-program"
        program_root.mkdir()
        _materialize_panel_definitions(context, program_root)
        converter_started = pinned or datetime.now().astimezone()
        try:
            built = route.build(
                program_root / context.source.name,
                route_source,
                [module_root],
                tables,
                compiled_on=compiled_on,
                event_sched_bit_mask=event_sched_bit_mask,
                source_identity=source_identity,
                splus=supply,
                preferences=preferences,
                source_archive=source_archive,
                auto_update=bool(inventory and preferences.generate_hash),
                installed_database_stamps=inventory is not None,
                crosspoint_inputs=(inventory.crosspoint_formats, inventory.module_folders(source_identity)) if inventory else None,
            )
            if ir_expectation is not None and not converter_outputs:
                from simplwin_toolchain.ir_reference import verify_native_package

                try:
                    built.report["ir_bindings"] = verify_native_package(context.source.stem, built.artifacts, ir_expectation)
                except ValueError as exc:
                    raise LockedProjectBuildError(f"IR publication bindings: {exc}") from exc
        except route.TableRouteRefused as exc:
            raise UnsupportedProgram(exc.report) from exc

    artifacts = built.artifacts
    if inventory:
        stem = context.source.stem
        written = pinned or datetime.now().astimezone()
        companions = {name: artifacts[name] for ext in (".smft", ".sig", ".dip", ".lpz")
                      if (name := stem + ext) in artifacts}
        crosspoint = stem + "_CrosspointList.txt"
        if crosspoint in artifacts:
            companions[crosspoint] = artifacts[crosspoint]
        if preferences.generate_hash:
            companions[stem + ".lpz.hash"] = archive_stamp(written.astimezone(timezone.utc))
        file_times.update((name, written.timestamp()) for name in companions)
        if stem + ".smft" in companions:
            file_times[stem + ".smft"] = converter_started.timestamp()
        file_times[context.source.name] = (
            converter_started.timestamp() if saved_state == "compiled-without-save" else inventory.source.modified.timestamp()
        )
        if not pinned and file_times[context.source.name] > written.timestamp() + 5:
            raise LockedProjectBuildError("source time is more than five seconds ahead of the archive write clock")
        packaging_clock = {"prepared_local": now.isoformat(timespec="seconds"), "written_local": written.isoformat(timespec="seconds"),
                           "converter_started": converter_started.isoformat(timespec="seconds"),
                           "source_modified": inventory.source.modified.isoformat(timespec="seconds")}
        if preferences.compiled_archive:
            side_files[stem + "_compiled.zip"] = ide_archive.project_archive(
                context.source.name, writer or "", inventory.items(
                    inventory.source.data, preferences, companions, written, compiled=True,
                    # Item times re-read a timestamp in the local zone; under a pin every companion was written at the pin.
                    modified=None if pinned else file_times, splus_series=splus_series), written,
                compiled=True, manifest_attributes=inventory.new_attributes, integrity=integrity, cache=archive_cache)
        artifacts = {**side_files, **companions}
        if preferences.compiled_archive:
            name = stem + "_compiled.zip"
            artifacts[name] = artifacts.pop(name)
    compiler_report = dict(built.report)
    if line_warnings:
        compiler_report["warnings"] = line_warnings
    compiler_report["output_profile"] = "native-diagnostic" if converter_outputs else "ide-publication"
    if inventory:
        compiler_report["ide_save"] = {"compile_save": preferences.compile_save, "decision": saved_state}
    compiler_report["source"] = context.entrypoint
    compiler_report["source_sha256"] = expected_source
    try:
        semantic_ir = SemanticProgramIR.from_program(Program.from_raw(document, path=str(context.source)), require_source=True)
    except (OSError, ValueError) as exc:
        raise LockedProjectBuildError("source cannot be modelled for the build report") from exc
    if semantic_ir.source_sha256 != expected_source:
        raise LockedProjectBuildError("entrypoint changed while compiling")
    compiler_report["semantic_ir"] = {
        "schema_version": SEMANTIC_IR_SCHEMA,
        "model_sha256": semantic_ir.model_sha256,
        "boundary_policy": BOUNDARY_POLICY,
        "record_digest_algorithm": RECORD_DIGEST_ALGORITHM,
        "boundary_counts": semantic_ir.boundary_counts,
    }
    compiler_report["artifacts"] = route.artifact_report(artifacts)
    closure_report = compiler_report["whole_document_closure"]
    build_graph = build_graph_for_table_route(
        project_id=context.lock.project_id,
        project_sha256=context.lock.project_sha256,
        target_profile=context.lock.target_profile,
        entrypoint=context.entrypoint,
        source_sha256=expected_source,
        assets=[
            (reference.asset_id, reference.version, reference.sha256)
            for reference in context.lock.assets
        ],
        materialized_modules=[module.build_identity() for module in resolved_modules],
        snapshots=[
            (snapshot.role, snapshot.snapshot_id, snapshot.version, snapshot.sha256)
            for snapshot in context.lock.snapshots
        ],
        overrides=[
            (name, reference.asset_id, reference.version, reference.sha256)
            for name, reference in context.manifest.overrides.items()
        ],
        route_profile=closure_report["profile"],
        table_set_sha256=compiler_report["tables"]["table_set_sha256"],
        closure_ledger_sha256=closure_report["ledger_sha256"],
        packaging_clock=packaging_clock,
        compiled_on=compiled_on,
        event_sched_bit_mask=compiler_report["event_sched_bit_mask"],
        toolchain_identity=toolchain_identity,
    )
    report = _assemble_report(
        context, _build_plan(context, offline), compiler_report, build_graph, materialized
    )
    if converter_outputs:
        report["schema_version"] = "simpl-compiler.converter-comparison/v1"
        report["operation"] = "program.compile.converter-comparison"
    return CompileResult(context.source, artifacts, report, file_times)


def _locked_ir_expectation(context, source, *, publication, inventory=None):
    from simplwin_toolchain.ir_inputs import IrAssetLock, contains_ir_declaration, derive_ir_expectation

    selected = {}
    locks = []
    for ref in context.snapshot_assets.get("user", ()):
        descriptor = context.descriptors[(ref.asset_id, ref.version)]
        if descriptor.kind == "ir-input-lock":
            locks.append(IrAssetLock.from_dict(json.loads(_locked_bytes(context, ref)[1])))
        elif descriptor.kind == "ir-driver":
            name = Path(descriptor.logical_path).name
            if name in selected:
                raise LockedProjectBuildError(f"duplicate locked IR driver {name}")
            selected[name] = _locked_bytes(context, ref)[1]
    if not locks and (not publication or not contains_ir_declaration(source)):
        return None
    if len(locks) != 1:
        raise LockedProjectBuildError("IR publication requires one source-bound IR lock. Re-adopt the project.")
    lock = locks[0]
    if publication:
        unknown = [a.filename for a in lock.assets if not a.provenance or a.provenance["verification"]["tier"] == "unverified"]
        if unknown:
            raise LockedProjectBuildError(f"IR-IDENTITY-UNVERIFIED: {', '.join(unknown)}. Verify driver identity. If the official-module index was missing, import it and adopt the program again.")
    if (not lock.binding_sha256 and inventory and lock.profile_sha256 and sha256(source).hexdigest() != lock.source_sha256
            and sha256(inventory.source.data).hexdigest() == lock.source_sha256):
        original = derive_ir_expectation(inventory.source.data, lock, selected)
        bound = replace(lock, binding_sha256=original.binding_sha256)
        expectation = derive_ir_expectation(source, bound, selected, allow_logic_edit=True)
        return replace(expectation, lock_sha256=lock.digest)
    return derive_ir_expectation(source, lock, selected, allow_logic_edit=True)


def _archive_inputs(context: LockedBuildContext):
    from simplwin_project.ide_archive import INVENTORY_KIND, read_inventory

    refs = [ref for ref in context.snapshot_assets.get("user", ())
            if context.descriptors[(ref.asset_id, ref.version)].kind == INVENTORY_KIND]
    if len(refs) > 1:
        raise LockedProjectBuildError("ambiguous locked archive inputs")
    if not refs:
        return None
    blob = _locked_bytes(context, refs[0])[1]
    try:
        return read_inventory(blob)
    except (BadZipFile, ValueError, KeyError, TypeError) as exc:
        raise LockedProjectBuildError("invalid locked IDE archive inventory") from exc


def _archive_writer(inventory, declared: str | None) -> str | None:
    if declared and inventory.writer_version and declared != inventory.writer_version:
        raise LockedProjectBuildError("archive writer version differs from the locked executable")
    return declared or inventory.writer_version


def _compile_preferences(context: LockedBuildContext):
    from simplwin_project.ide_archive import Preferences, SETTINGS_KIND

    records = [ref for ref in context.snapshot_assets.get("user", ())
               if context.descriptors[(ref.asset_id, ref.version)].kind == SETTINGS_KIND]
    if not records:
        return Preferences()
    if len(records) != 1:
        raise LockedProjectBuildError("ambiguous locked SIMPL Windows preferences")
    try:
        return Preferences.from_dict(json.loads(_locked_bytes(context, records[0])[1]))
    except ValueError as exc:
        raise LockedProjectBuildError("invalid locked SIMPL Windows preferences") from exc


def _locked_bytes(context: LockedBuildContext, reference: AssetRef) -> tuple[AssetDescriptor, bytes]:
    descriptor = context.descriptors[(reference.asset_id, reference.version)]
    verified = context.payloads.get(descriptor.sha256)
    if verified is not None and len(verified) == descriptor.size:
        return descriptor, verified
    payload = context.blobs[(descriptor.asset_id, descriptor.version)].read_bytes()
    if len(payload) != descriptor.size or sha256(payload).hexdigest() != descriptor.sha256:
        raise LockedProjectBuildError("locked build input drift")
    return descriptor, payload


def _within_source_bound(data: bytes) -> bytes:
    if len(data) > MAX_SOURCE_BYTES:
        raise BoundedReadError(f"source exceeds the {MAX_SOURCE_BYTES}-byte limit")
    return data


def _table_source_identity(context: LockedBuildContext, original_directory: str) -> str:
    origins = [
        ref for ref in context.snapshot_assets.get("user", ())
        if context.descriptors[(ref.asset_id, ref.version)].kind == splus_outputs.SOURCE_ORIGIN_KIND
    ]
    if len(origins) > 1:
        raise LockedProjectBuildError("ambiguous locked source origin")
    if origins:
        _, data = _locked_bytes(context, origins[0])
        try:
            identity = splus_outputs.source_identity(data, context.entrypoint)
            if original_directory and PureWindowsPath(identity).parent != PureWindowsPath(original_directory):
                raise ValueError("source and compiled-output directories disagree")
            return identity
        except ValueError as exc:
            raise LockedProjectBuildError(f"invalid locked source origin: {exc}") from exc
    if original_directory:
        return str(PureWindowsPath(original_directory) / context.source.stem)
    return "/_/project/" + PurePosixPath(context.entrypoint).with_suffix("").as_posix()


def _materialize_simplplus_inputs(context: LockedBuildContext, root: Path, written: dict[str, bytes] | None = None) -> int:
    """Stage the remaining locked SIMPL+ inputs; `written` holds the bytes of every file already staged in `root`."""

    if written is None:
        written = {entry.name: entry.read_bytes() for entry in root.iterdir()}
    staged = {name.casefold(): data for name, data in written.items()}
    placed: dict[str, tuple[str, str]] = {}
    for role in ("user", "official"):
        for reference in context.snapshot_assets.get(role, ()):
            descriptor = context.descriptors[(reference.asset_id, reference.version)]
            # Catalogs written before source libraries had their own kind store them as support files.
            legacy_library = (role == "user" and descriptor.kind == "module-support"
                              and _module_filename(descriptor).casefold().endswith(".usl"))
            if (descriptor.kind not in _PLACED_INPUT_KINDS and not legacy_library) or asset_module_directory_error(descriptor):
                continue
            name = _module_filename(descriptor)
            existing = placed.get(name.casefold())
            if existing is not None:
                # A role listed first shadows the later one; two byte-different files in one role are ambiguous.
                if existing[0] == role and existing[1] != descriptor.sha256:
                    raise LockedProjectBuildError("compiled-module input filename collision")
                continue
            already = staged.get(name.casefold())
            if already is not None:
                # A staged module owns this name; another locked file may not replace or alias it.
                if sha256(already).hexdigest() != descriptor.sha256:
                    raise LockedProjectBuildError("compiled-module input filename collision")
                continue
            _, payload = _locked_bytes(context, reference)
            (root / name).write_bytes(payload)
            written[name] = payload
            placed[name.casefold()] = (role, descriptor.sha256)
    return len(placed)


def _materialize_panel_definitions(context: LockedBuildContext, root: Path) -> int:
    """Stage the SGD copy named by the panel alias, leaving unresolved definitions absent."""

    from simplwin_toolchain.graphics_inputs import GraphicsInputError, graphics_filename

    selected: dict[str, tuple[str, AssetRef]] = {}
    found: dict[str, dict[str, tuple[str, AssetRef]]] = {}
    try:
        for alias, reference in context.lock.overrides.items():
            descriptor = context.descriptors.get((reference.asset_id, reference.version))
            definition = descriptor is not None and descriptor.kind == _GRAPHICS_KIND
            if not definition and not alias.casefold().endswith((".sgd", ".sgd_")):
                continue
            if not definition or descriptor.sha256 != reference.sha256:
                raise LockedProjectBuildError("graphics override does not select a locked definition")
            name = graphics_filename(alias)
            if name.casefold() in selected:
                raise LockedProjectBuildError("graphics override aliases are ambiguous")
            selected[name.casefold()] = (name, reference)
        for reference in context.lock.assets:
            descriptor = context.descriptors[(reference.asset_id, reference.version)]
            if descriptor.kind != _GRAPHICS_KIND:
                continue
            name = graphics_filename(descriptor.logical_path)
            if name.casefold() not in selected:
                found.setdefault(name.casefold(), {})[descriptor.sha256] = (name, reference)
    except GraphicsInputError as error:
        raise LockedProjectBuildError("locked graphics definition is not a definition copy") from error
    for key, copies in found.items():
        # Byte-different definitions under one copy name are ambiguous; only an override chooses between them.
        if len(copies) > 1:
            raise LockedProjectBuildError("graphics definition copy filename collision")
        selected[key] = next(iter(copies.values()))
    for name, reference in selected.values():
        _, payload = _locked_bytes(context, reference)
        (root / name).write_bytes(payload)
    return len(selected)


def _locked_containers(context: LockedBuildContext) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for role in ("user", "official"):
        for reference in context.snapshot_assets.get(role, ()):
            descriptor = context.descriptors[(reference.asset_id, reference.version)]
            if descriptor.kind != _SIMPLSHARP_KIND or asset_module_directory_error(descriptor):
                continue
            key = PurePosixPath(_module_filename(descriptor)).stem.casefold()
            if key not in found:
                found[key] = _locked_bytes(context, reference)[1]
    return found


def _locked_runtime(context: LockedBuildContext) -> tuple[RuntimeFile, ...]:
    """The adopter's installed SIMPL+ runtime files from the lock's runtime role, in the order it lists them."""

    files = []
    for reference in context.snapshot_assets.get(SPLUS_RUNTIME_ROLE, ()):
        descriptor, payload = _locked_bytes(context, reference)
        position = descriptor.metadata.get(_ARCHIVE_POSITION_KEY)
        if position is not None and not position.isdigit():
            raise LockedProjectBuildError("runtime file archive position is not a number")
        files.append(
            RuntimeFile(PurePosixPath(descriptor.logical_path).name, payload, int(position) if position is not None else None)
        )
    return tuple(files)


def _assemble_report(
    context: LockedBuildContext,
    plan: BuildPlan,
    compiler_report: Mapping[str, Any],
    build_graph: Any,
    materialized: int,
) -> dict[str, Any]:
    return {
        "schema_version": PROJECT_RESULT_SCHEMA,
        "success": True,
        "provider": "cleanroom-native",
        "operation": "program.compile.native",
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "target_profile": context.lock.target_profile,
            "entrypoint": context.entrypoint,
            "source_sha256": context.lock.source_digests[context.entrypoint],
        },
        "execution": plan.to_dict(),
        "catalog": {
            "locked_assets": len(context.lock.assets),
            "materialized_plaintext_modules": materialized,
            "donor_project_consulted": False,
            "source_directory_module_fallback": False,
        },
        "compiler": compiler_report,
        "artifacts": compiler_report["artifacts"],
        "build_graph": {
            **build_graph.to_dict(),
            "reuse_enabled": False,
            "artifact_verification": {
                "algorithm": "sha256",
                "artifacts": {
                    artifact["name"]: artifact["sha256"]
                    for artifact in compiler_report["artifacts"]
                },
            },
            "note": (
                "content-addressed build identity and invalidation evidence; "
                "process-local cache reuse is not enabled in this build path"
            ),
        },
        "remaining_gates": ["not-loaded-on-processor", "runtime-behavior-not-checked"],
    }


def _locked_context(
    manifest_path: Path,
    lock_path: Path,
    store: AssetStore,
    project_root: Path,
    *,
    offline: bool,
) -> LockedBuildContext:
    try:
        common = load_locked_project(
            manifest_path,
            lock_path,
            store,
            project_root,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
            offline=offline,
            keep_payloads=True,
        )
    except ValueError as exc:
        raise LockedProjectBuildError(str(exc)) from exc
    if len(common.manifest.entrypoints) != 1:
        raise LockedProjectBuildError("bounded native profile requires exactly one entrypoint")
    entrypoint = common.manifest.entrypoints[0]
    return LockedBuildContext(
        common.manifest,
        common.lock,
        common.sources[entrypoint],
        entrypoint,
        common.descriptors,
        common.blobs,
        {role: snapshot.assets for role, snapshot in common.snapshots.items()},
        dict(common.snapshots),
        common.payloads,
    )


def _resolve_modules(
    context: LockedBuildContext, *, table_route: bool = False
) -> tuple[_ResolvedModule, ...]:
    role_refs: list[tuple[str, Iterable[tuple[str | None, AssetRef]]]] = [
        ("override", context.manifest.overrides.items()),
        (
            "user",
            ((None, reference) for reference in context.snapshot_assets.get("user", ())),
        ),
        (
            "official",
            (
                (None, reference)
                for reference in context.snapshot_assets.get("official", ())
            ),
        ),
    ]
    selected: dict[ModuleLookupKey, tuple[str, str, AssetDescriptor]] = {}
    dispositions: dict[ModuleLookupKey, str] = {}
    for role, references in role_refs:
        graded: dict[
            ModuleLookupKey, list[tuple[ModuleCandidate, AssetDescriptor]]
        ] = {}
        for declared_identity, reference in references:
            descriptor = context.descriptors[(reference.asset_id, reference.version)]
            if declared_identity is not None:
                if declared_identity.casefold().endswith((".sgd", ".sgd_")):
                    continue
                # A format-specific override for another module type cannot shadow a UMC with the same stem.
                declared_key = _declared_lookup_key(declared_identity)
                if declared_key.source_format not in {"", "umc"}:
                    continue
                key = declared_key.with_format("umc")
                if (
                    descriptor.kind not in _MODULE_KINDS
                    or _module_lookup_key(descriptor).source_format != "umc"
                ):
                    raise LockedProjectBuildError(
                        "manifest plaintext UMC override source format disagrees"
                    )
            else:
                if descriptor.kind not in _MODULE_KINDS:
                    continue
                if asset_module_directory_error(descriptor):
                    continue
                key = _module_lookup_key(descriptor)
                stock_macro = table_route and role == "official" and descriptor.kind == "stock-module" and key.source_format == "cmc"
                if key.source_format != "umc" and not stock_macro:
                    continue
            if key in selected:
                continue
            candidate = ModuleCandidate(
                (descriptor.asset_id, descriptor.version),
                descriptor.sha256,
                _module_source_facts(
                    context, descriptor, key.filename(), accept_shifted=table_route
                ),
            )
            graded.setdefault(key, []).append((candidate, descriptor))
        for key, entries in graded.items():
            status, chosen = reduce_module_candidates([item for item, _ in entries])
            if status == "ambiguous":
                raise LockedProjectBuildError(
                    f"ambiguous locked {role} module {key.identity_digest}: "
                    "byte-different assets share one filename"
                )
            if key.source_format == "cmc" and chosen is None:
                raise LockedProjectBuildError(f"locked stock macro {key.filename()} has no inspectable logic: {status}")
            if chosen is not None:
                keep = next(
                    descriptor
                    for candidate, descriptor in entries
                    if candidate.key == chosen.key
                )
            else:
                # Keep the reducer's typed refusal; picking an arbitrary unusable sibling recreates a cross-layer disagreement.
                blocked = sorted(
                    (item for item in entries if item[0].facts.status == status),
                    key=lambda item: item[0].key,
                )
                if not blocked:
                    raise LockedProjectBuildError(
                        f"locked {role} module {key.identity_digest} reported "
                        f"disposition {status!r} that no candidate carries"
                    )
                keep = blocked[0][1]
            if key not in selected:
                # The expander looks modules up by filename, so an override is materialized under its declared key.
                filename = (
                    key.filename()
                    if role == "override"
                    else _module_filename(keep)
                )
                selected[key] = (role, filename, keep)
                dispositions[key] = status

    return tuple(
        _ResolvedModule(role, key, filename, descriptor, dispositions[key])
        for key, (role, filename, descriptor) in sorted(selected.items())
    )


def _resolve_simplplus_modules(context: LockedBuildContext) -> tuple[_ResolvedModule, ...]:
    """Refuse manifest USP overrides until their precedence over locked module roots is established."""

    for declared_identity in context.manifest.overrides:
        if _declared_lookup_key(declared_identity).source_format == "usp":
            raise LockedProjectBuildError(
                "manifest overrides for locked .usp modules are not supported "
                "by the ide provider"
            )

    role_refs: list[tuple[str, Iterable[AssetRef]]] = [
        ("user", context.snapshot_assets.get("user", ())),
        ("official", context.snapshot_assets.get("official", ())),
    ]
    selected: dict[ModuleLookupKey, tuple[str, str, AssetDescriptor]] = {}
    dispositions: dict[ModuleLookupKey, str] = {}
    for role, references in role_refs:
        graded: dict[
            ModuleLookupKey, list[tuple[ModuleCandidate, AssetDescriptor]]
        ] = {}
        for reference in references:
            descriptor = context.descriptors[(reference.asset_id, reference.version)]
            if descriptor.kind != "simplplus-module":
                continue
            if asset_module_directory_error(descriptor):
                continue
            key = _module_lookup_key(descriptor)
            if key.source_format != "usp":
                continue
            if key in selected:
                continue
            candidate = ModuleCandidate(
                (descriptor.asset_id, descriptor.version),
                descriptor.sha256,
                _module_source_facts(context, descriptor, key.filename()),
            )
            graded.setdefault(key, []).append((candidate, descriptor))
        for key, entries in graded.items():
            status, chosen = reduce_module_candidates([item for item, _ in entries])
            if status == "ambiguous":
                raise LockedProjectBuildError(
                    f"ambiguous locked {role} module {key.identity_digest}: "
                    "byte-different assets share one filename"
                )
            if chosen is not None:
                keep = next(
                    descriptor
                    for candidate, descriptor in entries
                    if candidate.key == chosen.key
                )
            else:
                blocked = sorted(
                    (item for item in entries if item[0].facts.status == status),
                    key=lambda item: item[0].key,
                )
                if not blocked:
                    raise LockedProjectBuildError(
                        f"locked {role} module {key.identity_digest} reported "
                        f"disposition {status!r} that no candidate carries"
                    )
                keep = blocked[0][1]
            if key not in selected:
                selected[key] = (role, _module_filename(keep), keep)
                dispositions[key] = status

    return tuple(
        _ResolvedModule(role, key, filename, descriptor, dispositions[key])
        for key, (role, filename, descriptor) in sorted(selected.items())
    )


def _module_lookup_key(descriptor: AssetDescriptor) -> ModuleLookupKey:
    try:
        return module_lookup_key(_module_filename(descriptor))
    except ModuleIdentityError as exc:
        raise LockedProjectBuildError(
            f"locked module asset carries no addressable filename: {descriptor.sha256}"
        ) from exc


def _declared_lookup_key(declared_identity: str) -> ModuleLookupKey:
    try:
        return module_lookup_key(declared_identity)
    except ModuleIdentityError as exc:
        raise LockedProjectBuildError(
            "manifest override key is not an addressable module name"
        ) from exc


def _module_filename(descriptor: AssetDescriptor) -> str:
    source = descriptor.metadata.get("source_relative_path") or descriptor.logical_path
    return PurePosixPath(source.replace("\\", "/")).name


def _module_source_facts(
    context: LockedBuildContext,
    descriptor: AssetDescriptor,
    identity: str,
    *,
    accept_shifted: bool = False,
) -> ModuleSourceFacts:
    try:
        payload = context.payloads.get(descriptor.sha256)
        if payload is None or len(payload) != descriptor.size:
            payload = read_bounded(
                context.blobs[(descriptor.asset_id, descriptor.version)],
                maximum=MAX_MODULE_SOURCE_BYTES,
            )
        elif len(payload) > MAX_MODULE_SOURCE_BYTES:
            raise BoundedReadError("module source exceeds its bound")
        if accept_shifted:
            # Graded on the decoded text, in memory only; the locked bytes stay as stored.
            payload = decode_shifted_module_body(payload)
    except (OSError, BoundedReadError, ModuleDecodeLimitError):
        return ModuleSourceFacts("unreadable")
    return classify_module_source(
        payload, identity, source_name=_module_filename(descriptor)
    )


def _materialize_modules(
    context: LockedBuildContext,
    root: Path,
    selected: Iterable[_ResolvedModule],
    written: dict[str, bytes] | None = None,
) -> int:
    used_names: dict[str, str] = {}
    materialized_plaintext = 0
    for module in selected:
        descriptor = module.descriptor
        name = module.filename
        folded = name.casefold()
        subject = module.lookup_key.identity_digest
        existing_digest = used_names.get(folded)
        if existing_digest is not None and existing_digest != descriptor.sha256:
            raise LockedProjectBuildError(f"module filename collision: {subject}")
        if existing_digest is not None:
            continue
        destination = root / name
        verified = context.payloads.get(descriptor.sha256)
        if verified is not None and len(verified) == descriptor.size:
            destination.write_bytes(verified)
        else:
            shutil.copyfile(
                context.blobs[(descriptor.asset_id, descriptor.version)],
                destination,
            )
            digest, size = _hash_file(destination)
            if digest != descriptor.sha256 or size != descriptor.size:
                raise LockedProjectBuildError(f"materialized module drift: {subject}")
            verified = destination.read_bytes() if written is not None else None
        if written is not None:
            written[name] = verified
        used_names[folded] = descriptor.sha256
        if module.disposition == "resolved":
            materialized_plaintext += 1
    return materialized_plaintext


def _hash_file(path: Path, *, max_bytes: int | None = None) -> tuple[str, int]:
    digest = sha256()
    total = 0
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise LockedProjectBuildError("file exceeds build input size bound")
                digest.update(chunk)
    except OSError as exc:
        raise LockedProjectBuildError("cannot read a locked build input") from exc
    return digest.hexdigest(), total
