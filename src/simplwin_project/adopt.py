from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import tempfile
from hashlib import sha256
from pathlib import Path, PureWindowsPath
from typing import Any, Mapping, Sequence

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json

from .contracts import ProjectContractError, ProjectManifest
from .resolver import ProjectResolver

ADOPT_SCHEMA = "simplwin.project-adopt/v1"
#: Fixed so a snapshot's or lock's identity is its content, never the moment it was made.
SNAPSHOT_CREATED_UTC = "2000-01-01T00:00:00Z"
MODULE_SUFFIXES = frozenset({".umc", ".cmc", ".usp", ".ush", ".usl", ".clz"})
IMPORTED_SUFFIXES = {
    ".umc": ("user-module", "application/x-crestron-umc"),
    ".cmc": ("stock-module", "application/x-crestron-cmc"),
    ".usp": ("simplplus-module", "text/x-crestron-simplplus"),
    ".usl": ("simplplus-library", "text/x-crestron-simplplus"),
    ".clz": ("simplsharp-module", "application/x-crestron-clz"),
}
NATIVE_SUFFIXES = {
    ".ush": ("simplplus-interface", "text/x-crestron-simplplus"),
}
DRIVER_MEDIA_TYPE = "application/x-crestron-ir"
GRAPHICS_DEFINITION = ("graphics-definition", "application/x-crestron-sgd")
CATALOG_KINDS = {
    "simplwin.stock-symbol-catalog/v1": ("stock-symbol-catalog", "stock-symbols"),
    "simplwin.stock-symbol-catalog/v2": ("stock-symbol-catalog", "stock-symbols"),
    "simplwin.device-symbol-catalog/v1": ("device-symbol-catalog", "device-symbols"),
}
REQUIRED_GATES = ("integrity", "provenance", "license")
MAX_FILES = 512
MAX_CATALOGS = 16
MAX_FILE_BYTES = 64 * 1024 * 1024


class ProjectAdoptError(ValueError):
    """A program folder cannot be adopted as stated."""


def _source_target_profile(source: bytes, selected: str | None) -> str:
    from smw_parser.parse_smw import RawDocument

    document = RawDocument.parse_bytes(source)
    headers = list(document.of_type("Hd"))
    if len(headers) > 1:
        raise ProjectAdoptError("ADOPT-TARGET-AMBIGUOUS: multiple program headers")
    header = headers[0] if headers else None
    handles = header.get_all("CnH") if header else []
    codes = header.get_all("CnC") if header else []
    roots = [block for block in document.of_type("Dv")
             if set(block.get_all("H")).intersection(handles) or "1" in block.get_all("PrH")]
    if len(roots) != 1 or len(handles) > 1 or len(codes) > 1:
        raise ProjectAdoptError("ADOPT-TARGET-AMBIGUOUS: expected one control-system device")
    root = roots[0]
    if (root.get_all("PrH") != ["1"] or root.get_all("Ad") not in ([], ["00"]) or len(root.get_all("H")) != 1
            or len(root.get_all("DvC")) > 1
            or (handles and handles != root.get_all("H")) or (codes and codes != root.get_all("DvC"))
            or len(root.get_all("Nm")) != 1):
        raise ProjectAdoptError("ADOPT-TARGET-AMBIGUOUS: header and control-system device must identify one rack")
    model = root.get("Nm").removesuffix(".").lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", model):
        raise ProjectAdoptError("ADOPT-TARGET-AMBIGUOUS: control-system device lacks a normalized model name")
    prefix = f"crestron/{model}/"
    if selected and not selected.startswith(prefix):
        raise ProjectAdoptError(f"ADOPT-TARGET-MISMATCH: source declares {model}, selected profile is {selected}")
    return selected or prefix + "logic-micro-v1"


def _import_once(store: AssetStore, path: Path, *, asset_id: str, version: str, **descriptor: Any):
    from simplwin_assets.store import AssetNotFoundError

    try:
        existing = store.get_asset(asset_id, version)
    except AssetNotFoundError:
        return store.import_file(path, asset_id=asset_id, version=version, **descriptor)
    if existing.sha256 != sha256(path.read_bytes()).hexdigest():
        raise ProjectAdoptError(f"store already holds different content for {asset_id}@{version}")
    return existing


def default_project_id(program: str | Path) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", Path(program).stem.casefold()).strip("-._")
    return f"adopted/{slug or 'program'}"[:191]


def _regular_file(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ProjectAdoptError(f"{label} must be a regular non-symlink file: {path.name}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ProjectAdoptError(f"{label} exceeds {MAX_FILE_BYTES} bytes: {path.name}")
    return path


def _gates(value: Mapping[str, Any]) -> dict[str, str]:
    results = "each passed or not-applicable"
    if not isinstance(value, Mapping):
        raise ProjectAdoptError(f"gates must be an object declaring {', '.join(REQUIRED_GATES)}, {results}")
    missing = [name for name in REQUIRED_GATES if name not in value]
    if missing:
        raise ProjectAdoptError(f"gates must declare {', '.join(missing)}, {results}")
    gates = {str(name): str(result) for name, result in value.items()}
    if any(result not in {"passed", "not-applicable"} for result in gates.values()):
        raise ProjectAdoptError("each gate must be passed or not-applicable")
    return gates


def _module_files(folder: Path, *, stock_macros: bool = True) -> list[Path]:
    suffixes = MODULE_SUFFIXES if stock_macros else MODULE_SUFFIXES - {".cmc"}
    files = sorted(
        (
            path
            for path in folder.iterdir()
            if path.suffix.casefold() in suffixes and not path.is_symlink() and path.is_file()
        ),
        key=lambda path: path.name.casefold(),
    )
    if len(files) > MAX_FILES:
        raise ProjectAdoptError(f"program folder holds more than {MAX_FILES} module files")
    folded = [path.name.casefold() for path in files]
    if len(set(folded)) != len(folded):
        raise ProjectAdoptError("program folder holds case-colliding module names")
    return [_regular_file(path, "module source") for path in files]


def _tree_version(files: Sequence[Path], module_origins: Mapping[Path, str]) -> str:
    digest = sha256()
    for path in files:
        if path in module_origins:
            digest.update(module_origins[path].encode("ascii") + b"/")
        digest.update(path.name.encode("utf-8") + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    return f"sha256-{digest.hexdigest()[:32]}"


def _import_modules(
    store: AssetStore, files: Sequence[Path], project_id: str, source_uri: str,
    observed: dict[Path, str] | None = None,
    *,
    native: bool = False,
    drivers: Sequence[tuple[Path, str]] = (),
    ir_lock_file: Path | None = None,
    graphics: Sequence[Path] = (),
    source_origin: Path | None = None,
    compile_preferences: Path | None = None,
    archive_inputs: Path | None = None,
    archive_distribution: str = "server-only",
    module_origins: Mapping[Path, str] | None = None,
) -> AssetSnapshot | None:
    from simplwin_catalog.catalog import CatalogError, scan_module_source

    suffixes = {**IMPORTED_SUFFIXES, **(NATIVE_SUFFIXES if native else {})}
    imported = [path for path in files if path.suffix.casefold() in suffixes]
    origins = {path: origin for path, origin in drivers}
    inputs = [*imported, *origins, *graphics]
    if source_origin is not None:
        inputs.append(source_origin)
    if compile_preferences is not None:
        inputs.append(compile_preferences)
    if archive_inputs is not None:
        inputs.append(archive_inputs)
    if ir_lock_file is not None:
        inputs.append(ir_lock_file)
    if not inputs:
        return None
    module_origins = module_origins or {}
    version = _tree_version(inputs, {**module_origins, **origins})
    references: list[AssetRef] = []
    for path in inputs:
        metadata = {"source_relative_path": path.name, "authoritative_source": "true"}
        asset_id = f"{project_id}/modules/{sha256(path.name.casefold().encode()).hexdigest()[:24]}"
        logical_path = f"modules/{path.name}"
        distribution = "full-mirror"
        if path in origins:
            kind, media_type = "ir-driver", DRIVER_MEDIA_TYPE
            metadata["ir_origin"] = origins[path]
            if origins[path] == "stock":
                distribution = "server-only"
        elif path == ir_lock_file:
            kind, media_type = "ir-input-lock", "application/json"
            asset_id, logical_path = f"{project_id}/ir-input-lock", path.name
        elif path in graphics:
            kind, media_type = GRAPHICS_DEFINITION
        elif path == source_origin:
            from .splus_outputs import SOURCE_ORIGIN_KIND

            kind, media_type = SOURCE_ORIGIN_KIND, "application/json"
            asset_id, logical_path = f"{project_id}/source-origin", path.name
        elif path == compile_preferences:
            from .ide_archive import SETTINGS_KIND

            kind, media_type = SETTINGS_KIND, "application/json"
            asset_id, logical_path = f"{project_id}/compile-preferences", path.name
        elif path == archive_inputs:
            from .ide_archive import INVENTORY_KIND

            kind, media_type = INVENTORY_KIND, "application/zip"
            asset_id, logical_path = f"{project_id}/archive-inputs", path.name
            distribution = archive_distribution
        else:
            kind, media_type = suffixes[path.suffix.casefold()]
            if path in module_origins:
                metadata["module_origin"] = module_origins[path]
        interface = None
        if path in imported and path.suffix.casefold() not in {".ush", ".usl"}:
            try:
                interface = scan_module_source(path)
            except CatalogError:
                if path.suffix.casefold() != ".clz":
                    raise
        if interface is not None:
            metadata.update(
                {
                    "module_name": interface.name,
                    "module_format": interface.format,
                    "public_interface_sha256": interface.interface_sha256,
                    "module_identity_sha256": interface.module_identity_sha256,
                }
            )
        descriptor = _import_once(
            store,
            path,
            asset_id=asset_id,
            version=version,
            kind=kind,
            logical_path=logical_path,
            source_uri=source_uri,
            license_class="organization-licensed",
            distribution=distribution,
            media_type=media_type,
            metadata=metadata,
            max_bytes=260 * 1024 * 1024 if path == archive_inputs else MAX_FILE_BYTES,
        )
        if observed is not None and (path in imported or path in observed):
            if observed.setdefault(path, descriptor.sha256) != descriptor.sha256:
                raise ProjectAdoptError("referenced module changed during adoption; retry with stable inputs")
        references.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    snapshot = AssetSnapshot(
        f"{project_id}/user-assets",
        version,
        tuple(references),
        created_utc=SNAPSHOT_CREATED_UTC,
    )
    store.create_snapshot(snapshot)
    return snapshot


def _import_catalogs(
    store: AssetStore, catalogs: Sequence[Path], project_id: str
) -> tuple[AssetSnapshot | None, list[dict[str, Any]]]:
    if not catalogs:
        return None, []
    if len(catalogs) > MAX_CATALOGS:
        raise ProjectAdoptError(f"at most {MAX_CATALOGS} catalogs")
    references: list[AssetRef] = []
    described: list[dict[str, Any]] = []
    names: set[str] = set()
    for path in catalogs:
        _regular_file(path, "catalog")
        try:
            schema = json.loads(path.read_bytes()).get("schema_version")
        except (ValueError, AttributeError) as exc:
            raise ProjectAdoptError(f"catalog is not a JSON object: {path.parent.name}") from exc
        if schema not in CATALOG_KINDS:
            raise ProjectAdoptError(f"unsupported catalog schema {schema!r}: {path.parent.name}")
        name = path.parent.name.casefold()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", name) or name in names:
            raise ProjectAdoptError(f"catalog names must be distinct identifiers: {path.parent.name}")
        names.add(name)
        kind, stem = CATALOG_KINDS[schema]
        content = sha256(path.read_bytes()).hexdigest()
        descriptor = _import_once(
            store,
            path,
            asset_id=f"{project_id}/catalogs/{name}",
            version=f"sha256-{content[:32]}",
            kind=kind,
            logical_path=f"catalog/{name}.{stem}.json",
            source_uri="forgejo://crestron/simplwin-cli",
            license_class="organization-licensed",
            distribution="full-mirror",
            media_type="application/json",
        )
        references.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
        described.append({"name": name, "schema_version": schema, "sha256": content})
    references.sort(key=lambda ref: ref.asset_id)
    version = "sha256-" + sha256(
        canonical_json([[ref.asset_id, ref.version, ref.sha256] for ref in references])
    ).hexdigest()[:32]
    snapshot = AssetSnapshot(
        f"{project_id}/catalogs", version, tuple(references), created_utc=SNAPSHOT_CREATED_UTC
    )
    store.create_snapshot(snapshot)
    return snapshot, described


def _carry_native_snapshots(
    store: AssetStore, central: AssetStore, tables: tuple[str, str], runtime: tuple[str, str] | None,
    modules: Sequence[AssetSnapshot],
) -> dict[str, Any]:
    from . import native_intake as intake

    carried: dict[str, Any] = {}
    snapshot = intake.carry_snapshot(
        [central], store, tables,
        missing=(intake.TABLES_NOT_FOUND, "the central library store holds no such tables snapshot"),
        unvalidated=intake.TABLES_NOT_VALIDATED,
    )
    carried["tables"] = {"role": intake.TABLES_ROLE, "snapshot_id": snapshot.snapshot_id,
                         "version": snapshot.version, "assets": len(snapshot.assets)}
    from simplwin_catalog.device_cues import import_device_cues

    cues = import_device_cues(store, snapshot)
    if cues is not None:
        carried["device-cues"] = {"role": "device-cues", "snapshot_id": cues.snapshot_id,
                                  "version": cues.version, "assets": len(cues.assets)}
    if runtime is not None:
        snapshot = intake.carry_snapshot(
            [store, central], store, runtime,
            missing=(intake.RUNTIME_NOT_IMPORTED,
                     "no store holds this runtime set; import it with `simplwin project import-runtime`"),
            unvalidated=intake.RUNTIME_NOT_VALIDATED,
        )
        carried["include_stamp"] = intake.runtime_include_stamp(store, snapshot)
        intake.require_host_files(store, modules, snapshot)
        carried["splus-runtime"] = {"role": intake.RUNTIME_ROLE, "snapshot_id": snapshot.snapshot_id,
                                    "version": snapshot.version, "assets": len(snapshot.assets)}
    return carried


def adopt_program_project(program: str | Path, destination: str | Path, store_root: str | Path, *,
                          profile: str | Path | None = None, entrypoint: str | None = None, **options) -> dict[str, Any]:
    from .archive_import import import_archive
    from simplwin_toolchain.ir_report import profile as read_profile, profile_stock

    settings, digest = read_profile(profile)
    if settings.get("CrestronDBPath") or settings.get("stock_archive_sha256"):
        options["ir_stock_archive"], options["ir_stock_roots"] = profile_stock(
            settings, options.get("ir_stock_archive"), options.get("ir_stock_roots", ()))
    options["profile_stock_sha256"] = settings.get("stock_archive_sha256")
    user_roots = list(options.pop("ir_user_roots", ()))
    if settings.get("UserDB"):
        user_roots.append(settings["UserDB"])
    if Path(program).suffix.casefold() != ".zip":
        if entrypoint:
            raise ProjectAdoptError("--entrypoint selects a member of a legacy archive")
        return _adopt_program_project(program, destination, store_root, ir_user_roots=user_roots,
                                      profile_sha256=digest, **options)
    if options.get("entrypoint_source"):
        raise ProjectAdoptError("archive adoption uses its own top-level program")
    with import_archive(program, settings, entrypoint=entrypoint) as imported:
        return _adopt_program_project(imported.source, destination, store_root, archive=imported,
                                      ir_user_roots=imported.user_roots(user_roots), profile_sha256=digest, **options)


def _adopt_program_project(
    program: str | Path,
    destination: str | Path,
    store_root: str | Path,
    *,
    gates: Mapping[str, Any],
    profile_sha256: str | None = None,
    profile_stock_sha256: str | None = None,
    archive=None,
    catalogs: Sequence[str | Path] = (),
    project_id: str | None = None,
    entrypoint_source: str | Path | None = None,
    target_profile: str | None = None,
    library_store: str | Path | None = None,
    library_entries: Sequence[Mapping[str, str]] | None = None,
    libraries: Sequence[Mapping[str, str]] | None = None,
    tables: tuple[str, str] | None = None,
    runtime: tuple[str, str] | None = None,
    splus_user_root: str | Path | None = None,
    user_module_root: str | Path | None = None,
    original_source_path: str | None = None,
    smpwin_ini: str | Path | None = None,
    ir_user_roots: Sequence[str | Path] = (),
    ir_stock_archive: str | Path | None = None,
    ir_acceptance: str | Path | None = None,
    ir_reference: str | Path | None = None,
    ir_stock_roots: Sequence[str | Path] = (),
    target_policy: str | Path | None = None,
    rollback: str | Path | None = None,
    truth_table: str | Path | None = None,
    record_origin: bool = True,
) -> dict[str, Any]:
    """A candidate can supply the entrypoint bytes while dependencies still come from the original job folder.

    ``record_origin=False`` is for a generated program, whose staging folder is not where it lives.
    """

    program_path = _regular_file(Path(program).expanduser().absolute(), "program")
    if program_path.suffix.casefold() != ".smw":
        raise ProjectAdoptError("program must be a .smw")
    source = program_path
    if entrypoint_source is not None:
        source = _regular_file(Path(entrypoint_source).expanduser().absolute(), "entrypoint source")
        if source.suffix.casefold() != ".smw":
            raise ProjectAdoptError("entrypoint source must be a .smw")
    gate_results = _gates(gates)
    project_id = project_id or default_project_id(program_path)
    deploy = None
    if target_policy is not None or rollback is not None or truth_table is not None:
        from .deploy_inputs import PROFILE_MISMATCH, DeployInputError, verify_deploy_inputs

        deploy = verify_deploy_inputs(target_policy=target_policy, rollback=rollback, truth_table=truth_table)
        if target_profile is not None and target_profile != deploy.target_profile:
            raise DeployInputError(
                PROFILE_MISMATCH, f"target profile {target_profile} is not the target policy's {deploy.target_profile}"
            )
        target_profile = deploy.target_profile
    target = Path(destination).expanduser().absolute()
    if target.exists() or target.is_symlink():
        raise ProjectAdoptError("destination must be a new directory")
    from . import native_intake
    from .module_selection import UserModuleSearch, select_modules
    from .splus_outputs import configured_directory

    catalog_paths = [Path(item).expanduser().absolute() for item in catalogs]
    library_resolution = None
    if library_entries is not None:
        if library_store is None:
            raise ProjectAdoptError("library_entries require the central library_store")
        from .library_selection import prepare_library_selection

        library_source, library_resolution = prepare_library_selection(library_store, library_entries, libraries)
    elif (library_store is not None and tables is None) or libraries is not None:
        raise ProjectAdoptError("library options require exact library_entries")
    native = tables is not None
    search = None
    local_modules = _module_files(program_path.parent, stock_macros=not native)
    imported_roots = {}
    module_origins = {}
    if archive:
        for path in archive.locations:
            suffix = path.suffix.casefold()
            if path.parent != program_path.parent and suffix in MODULE_SUFFIXES:
                imported_roots[suffix] = path.parent
                local_modules.append(path)
                module_origins[path] = path.parent.name
    if native and (user_module_root is not None or splus_user_root is not None):
        library_files = {Path(asset["logical_path"]).name.casefold() for asset in (library_resolution or {}).get("assets", [])}
        search = UserModuleSearch(
            program_path.parent, configured_directory(user_module_root), configured_directory(splus_user_root), library_files,
            imported=imported_roots,
        )

    def target_series(program: bytes) -> int | None:
        if tables is None or library_store is None:
            return None
        return native_intake.program_series(program, library_store, tables)

    observed: dict[Path, str] = {}
    stock_names = set() if native else None
    modules, module_selection = select_modules(source, local_modules, observed=observed, search=search,
                                               stock_names=stock_names, series=target_series)
    source_bytes = source.read_bytes()
    digest = sha256(source_bytes).hexdigest()
    if source in observed and observed[source] != digest:
        raise ProjectAdoptError("input changed during adoption; retry with stable inputs")
    observed[source] = digest
    target_profile = _source_target_profile(source_bytes, target_profile)
    if search:
        module_origins.update(search.origins)
    if stock_names and library_store is not None:
        from simplwin_catalog.installed_library import installed_library
        from .library_selection import prepare_library_selection
        from .native_intake import MODULE_MISSING, NativeIntakeError
        from simplwin_assets.store import AssetNotFoundError

        existing = {PureWindowsPath(a["logical_path"]).name.casefold() for a in (library_resolution or {}).get("assets", [])
                    if a["kind"] == "stock-module" and a["compatibility"].get("origin") == "official"}
        needed = sorted(stock_names - existing)
        if needed:
            try:
                with installed_library(library_store, tables) as library:
                    if library is None:
                        raise ValueError("no official component library matches the locked tables")
                    selections = [library.macro_selection(name) for name in needed]
                    library_source, library_resolution = prepare_library_selection(
                        library_store, [*(library_entries or ()), *selections], libraries)
            except (AssetNotFoundError, ValueError) as exc:
                raise NativeIntakeError(MODULE_MISSING, f"stock module closure for {', '.join(needed)}: {exc}") from exc
    drivers: list[tuple[str, str, bytes]] = []
    panel_copies: list[Path] = []
    if native:
        if library_store is None:
            raise native_intake.NativeIntakeError(
                native_intake.TABLES_NEED_STORE, "tables are carried from the central library_store; name it"
            )
        if runtime is None and any(path.suffix.casefold() == ".usp" for path in modules):
            raise native_intake.NativeIntakeError(
                native_intake.RUNTIME_NOT_SUPPLIED,
                "the program compiles SIMPL+ modules; import the installation's runtime set with "
                "`simplwin project import-runtime` and name it as runtime",
            )
        ir_report = {}
        driver_options = dict(library_store=library_store, tables=tables, profile_sha256=profile_sha256,
                              archive_members=archive.locations if archive else None, stock_archive_sha256=profile_stock_sha256)
        drivers = native_intake.resolve_ir_drivers(
            source_bytes, program_path.parent, user_roots=ir_user_roots,
            stock_archive=ir_stock_archive, stock_roots=ir_stock_roots, report=ir_report, acceptance=ir_acceptance, reference=ir_reference, **driver_options,
        )
        panel_copies = native_intake.resolve_panel_definitions(source_bytes, program_path.parent)
        for path in panel_copies:
            observed[_regular_file(path, "panel definition copy")] = sha256(path.read_bytes()).hexdigest()
    elif original_source_path is not None or smpwin_ini is not None:
        raise ProjectAdoptError("original_source_path and smpwin_ini require a table-route adoption")
    elif runtime is not None or user_module_root is not None or splus_user_root is not None or ir_user_roots or ir_stock_archive is not None or ir_stock_roots or ir_acceptance or ir_reference:
        from .native_intake import NATIVE_NEEDS_TABLES, NativeIntakeError

        raise NativeIntakeError(NATIVE_NEEDS_TABLES, "runtime, user directories and IR inputs are for a table-route adoption; name tables")

    try:
        manifest_doc = {
            "asset_snapshots": [],
            "credential_refs": [],
            "entrypoints": [f"Program/{program_path.name}"],
            "overrides": {},
            "policy": {"default_execution": "local-offline", "risk_ceiling": "build"},
            "project_id": project_id,
            "project_type": "smw",
            "scenarios": [],
            "schema_version": "simplwin.project/v1",
            "target_profile": target_profile,
        }
        if (library_resolution is not None and any(
            asset["license"]["distribution"] == "server-only" for asset in library_resolution["assets"]
        )) or native:
            manifest_doc["policy"]["default_execution"] = "local"
        ProjectManifest.from_dict(manifest_doc)
    except ProjectContractError as exc:
        raise ProjectAdoptError(str(exc)) from exc

    store = AssetStore(store_root, create=True, read_only=False)
    snapshots: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="simplwin-adopt-drivers-") as staged_drivers:
        source_origin = None
        compile_preferences = None
        archive_inputs = None
        archive_distribution = "server-only"
        if native:
            from .ide_archive import adoption_installation, capture, filename, folder_index, inventory_bytes, stage_preferences
            from .splus_outputs import stage_source_origin

            if record_origin:
                source_origin = stage_source_origin(program_path, Path(staged_drivers), original_source_path=original_source_path)
            try:
                ini, installed = adoption_installation(program_path, smpwin_ini, library_store, tables)
                compile_preferences = stage_preferences(program_path, Path(staged_drivers), ini)
                require_formats = compile_preferences is None or json.loads(compile_preferences.read_bytes())["crosspoint_file"]
                archive_modules = list(modules)
                archive_panels = list(panel_copies)
                archive_drivers = list(drivers)
                if source != program_path:
                    prior_modules, _ = select_modules(program_path, local_modules, search=search, series=target_series)
                    archive_modules = list(dict.fromkeys([*modules, *prior_modules]))
                    old_source = program_path.read_bytes()
                    archive_panels.extend(native_intake.resolve_panel_definitions(old_source, program_path.parent))
                    archive_drivers.extend(native_intake.resolve_ir_drivers(
                        old_source, program_path.parent, user_roots=ir_user_roots,
                        stock_archive=ir_stock_archive, stock_roots=ir_stock_roots, **driver_options,
                    ))
                named_modules = {p.name.casefold() for p in archive_modules}
                staged = set()
                private = Path(staged_drivers) / "library"
                for asset in (library_resolution or {}).get("assets", []):
                    name = Path(asset["logical_path"]).name
                    if (asset["compatibility"]["origin"] != "user" or name.casefold() in named_modules
                            or Path(name).suffix.casefold() not in {".umc", ".usp", ".ush", ".usl", ".clz", ".pdf"}):
                        continue
                    private.mkdir(exist_ok=True)
                    dest = private / filename(name)
                    digest = asset["content"]["sha256"]
                    shutil.copy2(library_source.blob_path(digest), dest)
                    if sha256(dest.read_bytes()).hexdigest() != digest:
                        raise ProjectAdoptError("selected library bytes changed during archive capture")
                    archive_modules.append(dest)
                    named_modules.add(name.casefold())
                    staged.add(dest)
                driver_inputs = []
                for name, origin, data in dict.fromkeys(archive_drivers):
                    if origin == "stock":
                        continue
                    folders = [program_path.parent] if origin == "project" else [Path(p) for p in ir_user_roots]
                    matches = [p for folder in folders if (p := folder_index(folder).get(name.casefold())) is not None]
                    if archive:
                        imported = [path for path in matches if path in archive.locations]
                        if imported:
                            matches = imported
                    if len(matches) != 1 or matches[0].read_bytes() != data:
                        raise ProjectAdoptError("selected archive driver disagrees with the locked input")
                    driver_inputs.append((matches[0], 1 if origin == "project" else 2))
                archive_inputs = Path(staged_drivers) / "archive-inputs.zip"
                inventory = capture(program_path, archive_modules, archive_panels, driver_inputs, ini=ini, source=source,
                                    installed=installed, require_formats=require_formats, original_source_path=original_source_path,
                                    project_files=frozenset(staged), associated_help=archive.associated_help() if archive else ())
                if not inventory.existing and not inventory.previous and not staged and not inventory.crosspoint_formats and all(
                    Path(item.name).suffix.casefold() != ".clz" for item in [*inventory.dependencies, *inventory.available]
                ):
                    archive_distribution = "full-mirror"
                archive_inputs.write_bytes(inventory_bytes(inventory))
            except (ValueError, OSError) as exc:
                raise ProjectAdoptError(f"invalid SIMPL Windows project inputs: {exc}") from exc
        driver_files = []
        for name, origin, blob in drivers:
            driver_path = Path(staged_drivers) / Path(name).name
            driver_path.write_bytes(blob)
            driver_files.append((driver_path, origin))
        ir_lock_file = None
        if native and ir_report:
            ir_lock_file = Path(staged_drivers) / "ir-input-lock.json"
            ir_lock_file.write_bytes(canonical_json(ir_report["lock"]))
        user = _import_modules(
            store, modules, project_id, f"simplwin-adopt:{program_path.name}", observed,
            native=native, drivers=driver_files, graphics=panel_copies, ir_lock_file=ir_lock_file,
            source_origin=source_origin, compile_preferences=compile_preferences, archive_inputs=archive_inputs,
            archive_distribution=archive_distribution,
            module_origins=module_origins,
        )
    official, catalog_report = _import_catalogs(store, catalog_paths, project_id)
    library_copies = []
    if library_resolution is not None:
        from .library_selection import carry_library_selection

        user, official, library_copies = carry_library_selection(
            library_source, store, library_resolution, project_id=project_id,
            user=user, official=official, local_files=modules,
        )
    if native:
        from .splus_outputs import carry

        native_store = AssetStore(library_store, read_only=True)
        user = carry(
            store, user, project_id, program_path.parent, modules, library_copies, Path(splus_user_root) if splus_user_root else None,
            program_directory=str(PureWindowsPath(original_source_path).parent) if original_source_path else "",
            stock_store=native_store,
            stock_assets=(store.get_asset(ref.asset_id, ref.version) for ref in official.assets) if official else (),
        )
    for role, snapshot in (("user", user), ("official", official)):
        if snapshot is None:
            continue
        store.mark_validated(snapshot.snapshot_id, snapshot.version, gate_results)
        selector = {"role": role, "snapshot_id": snapshot.snapshot_id, "version": snapshot.version}
        manifest_doc["asset_snapshots"].append(selector)
        snapshots.append({**selector, "assets": len(snapshot.assets)})
    native_report: dict[str, Any] = {}
    if native:
        native_report = _carry_native_snapshots(
            store, native_store, tables, runtime,
            [snapshot for snapshot in (user, official) if snapshot is not None],
        )
        for role in ("tables", "device-cues", "splus-runtime"):
            carried = native_report.pop(role, None)
            if carried is not None:
                manifest_doc["asset_snapshots"].append({key: carried[key] for key in ("role", "snapshot_id", "version")})
                snapshots.append(carried)
        native_report["ir_drivers"] = [{"file": name, "origin": origin} for name, origin, _ in drivers]
        native_report["panel_definitions"] = [path.name for path in panel_copies]
    deploy_report = None
    if deploy is not None:
        from .deploy_inputs import lock_deploy_inputs

        deploy_report = lock_deploy_inputs(store, project_id, deploy, gate_results)
        manifest_doc["asset_snapshots"].append({key: deploy_report[key] for key in ("role", "snapshot_id", "version")})
        snapshots.append({key: deploy_report[key] for key in ("role", "snapshot_id", "version", "assets")})
    manifest = ProjectManifest.from_dict(manifest_doc)

    staging = target.with_name(f".{target.name}.adopting")
    if staging.exists():
        shutil.rmtree(staging)
    (staging / "Program").mkdir(parents=True)
    try:
        for path in [*modules, *panel_copies]:
            shutil.copy2(path, staging / "Program" / path.name)
        for path in panel_copies:
            if path.suffix.casefold() == ".sgd":
                definition = staging / "Program" / path.name
                shutil.copy2(definition, definition.with_name(definition.name + "_"))
        if native:
            from .native_intake import copy_outputs

            native_report["output_files"] = copy_outputs(program_path.parent, staging / "Program")
        for _, name, digest in library_copies:
            destination_file = staging / "Program" / name
            shutil.copy2(library_source.blob_path(digest), destination_file)
            if sha256(destination_file.read_bytes()).hexdigest() != digest:
                raise ProjectAdoptError("selected library bytes changed during adoption")
        if native:
            for item in [*inventory.dependencies, *inventory.available]:
                if item.scope != 1 or Path(item.name).suffix.casefold() not in {".ir", ".pdf"}:
                    continue
                destination_file = staging / "Program" / item.name
                if destination_file.exists() and destination_file.read_bytes() != item.data:
                    raise ProjectAdoptError("project file differs from its locked archive input")
                destination_file.write_bytes(item.data)
                modified = item.modified.timestamp()
                os.utime(destination_file, (modified, modified))
        shutil.copy2(source, staging / "Program" / program_path.name)
        if deploy is not None:
            # Only the policy identity belongs in the lock. The operator supplies the file again at deploy time.
            for name, (path, _kind, logical) in deploy.files().items():
                if name == "policy":
                    continue
                (staging / logical).parent.mkdir(exist_ok=True)
                shutil.copyfile(path, staging / logical)
                if sha256((staging / logical).read_bytes()).hexdigest() != deploy_report["files"][name]["sha256"]:
                    raise ProjectAdoptError("deploy input changed during adoption; retry with stable inputs")
        for path, digest in observed.items():
            copied = staging / "Program" / (program_path.name if path == source else path.name)
            if sha256(copied.read_bytes()).hexdigest() != digest:
                raise ProjectAdoptError("input changed during adoption; retry with stable inputs")
        if archive:
            reference = staging / "Reference"
            reference.mkdir()
            (reference / "imported.zip").write_bytes(archive.original)
        if native and ir_report:
            (staging / "ir-input-lock.json").write_bytes(canonical_json(ir_report["lock"]))
        manifest_bytes = canonical_json(manifest.to_dict())
        (staging / "simplwin.project.json").write_bytes(manifest_bytes)
        lock = dataclasses.replace(
            ProjectResolver(store).resolve(manifest, project_root=staging),
            created_utc=SNAPSHOT_CREATED_UTC,
        )
        lock_bytes = canonical_json(lock.to_dict())
        (staging / "simplwin.lock.json").write_bytes(lock_bytes)
        staging.rename(target)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    entry = target / "Program" / program_path.name
    from smw_parser.splus_line_endings import is_source_name, source_warnings

    line_warnings = source_warnings((name, (target / "Program" / name).read_bytes()) for name in
                                    [*(path.name for path in modules), *(name for _, name, _ in library_copies)]
                                    if is_source_name(name))
    if module_origins:
        module_selection["configured_files"] = [
            {"filename": path.name, "origin": module_origins[path], "sha256": sha256((target / "Program" / path.name).read_bytes()).hexdigest()}
            for path in modules if path in module_origins
        ]
    return {
        "schema_version": ADOPT_SCHEMA,
        "project_id": project_id,
        "project_root": str(target),
        "manifest": str(target / "simplwin.project.json"),
        "lock": str(target / "simplwin.lock.json"),
        "store": str(store.root),
        "entrypoint": f"Program/{program_path.name}",
        "program_sha256": sha256(program_path.read_bytes()).hexdigest(),
        "entrypoint_sha256": sha256(entry.read_bytes()).hexdigest(),
        "entrypoint_from_candidate": entrypoint_source is not None,
        "module_files": [path.name for path in modules],
        "module_selection": module_selection,
        "snapshots": snapshots,
        "catalogs": catalog_report,
        "gates": dict(sorted(gate_results.items())),
        "project_sha256": lock.project_sha256,
        "manifest_file_sha256": sha256(manifest_bytes).hexdigest(),
        "lock_sha256": lock.sha256,
        "lock_file_sha256": sha256(lock_bytes).hexdigest(),
        "assets": len(lock.assets),
        **({"native_inputs": native_report} if native else {}),
        **({"ir_resolution": ir_report["resolution"]} if native and ir_report else {}),
        **({"archive": archive.report} if archive else {}),
        **({"warnings": line_warnings} if line_warnings else {}),
        **({"deploy_inputs": {
            "snapshot": f"{deploy_report['snapshot_id']}@{deploy_report['version']}",
            "target_profile": deploy_report["target_profile"],
            "rollback_compiled_on": deploy_report["rollback_compiled_on"],
            "rollback": f"rollback/{deploy.rollback.name}",
            "truth_table": f"scenarios/{deploy.truth_table.name}" if deploy.truth_table is not None else None,
            "assets": deploy_report["files"],
        }} if deploy is not None else {}),
        **({"library_selection": {"sha256": library_resolution["sha256"],
                                  "entries": len(library_resolution["entries"]),
                                  "assets": len(library_resolution["assets"]),
                                  "copied_files": [name for _, name, _ in library_copies]}}
           if library_resolution is not None else {}),
    }
