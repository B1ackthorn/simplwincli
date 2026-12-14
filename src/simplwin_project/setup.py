"""Import a SIMPL Windows installation and select it for local projects."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

from simpl_compiler import splus_thread_pool
from simpl_compiler.dataset import snapshot as dataset
from simpl_compiler.splus_library import SPlusLibraryError
from simpl_compiler.table_route import splus_reuse
from simpl_compiler.table_route import tables as route
from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_assets.store import AssetStoreError
from simplwin_catalog.device_cues import import_device_cues
from simplwin_catalog.device_generation import GENERATION_SNAPSHOT, DeviceGenerationError, shared_tables
from simplwin_fsio import cli_help
from simplwin_toolchain.installed_generation import MAX_INSTALL_FILE_BYTES, tio_release
from smw_parser.bounded_io import read_bounded, read_verified

from .adopt import SNAPSHOT_CREATED_UTC, _gates
from .ide_archive import filename, folder_index, installed_ide
from .installation import _database_versions, declare_installation
from .native_intake import IMPORT_NO_VERSION_FILE, NativeIntakeError, _import_or_reuse, import_installed_runtime, parse_selector
from .setup_defaults import REGISTRY_KEY, REGISTRY_REMEDY, database_registry, program_boot, snippet_selection


RECEIPT = "installation.json"
SCHEMA = "simplwin.local-installation/v1"
TABLE_PATHS = {**dataset.REQUIRED_ROLES, **dataset.OPTIONAL_ROLES,
               **{role: dataset.CFG_ROLES[role] for role in route.REQUIRED_ROLES if role in dataset.CFG_ROLES}}


def default_store() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "simplwin/assets"


def _locate(root, *locations):
    found = []
    for relative in locations:
        path = root
        for part in Path(relative).parts:
            if not path.is_dir():
                break
            matches = sorted((p for p in path.iterdir() if p.name.casefold() == part.casefold()), key=lambda p: p.name)
            if not matches:
                break
            if any(p.is_symlink() for p in matches) or any(not p.samefile(matches[0]) for p in matches[1:]):
                raise ValueError(f"ambiguous or linked installation input: {path / part}")
            path = matches[0]
        else:
            if not any(path.samefile(previous) for previous in found):
                found.append(path)
    if len(found) > 1:
        raise ValueError("multiple installation inputs match: " + ", ".join(map(str, sorted(found))))
    return found[0] if found else None


@dataclass
class Inputs:
    programming: Path
    files: dict[str, Path]
    ide: Path
    registry: Path | None
    runtime: Path
    extractions: list[Path]


def discover(source, registry, extractions, snippets, ide_file, programs=()):
    source = source.expanduser().resolve(strict=True)
    if not source.is_dir():
        raise ValueError(f"expected a copied installation or mounted Windows drive: {source}")
    drive = source
    vendors = ("", "Crestron/", "Program Files (x86)/Crestron/", "Program Files/Crestron/", "ProgramData/Crestron/")
    programming = _locate(drive, "Programming", *(p + "Cresdb/Programming" for p in vendors))
    if not programming and _locate(drive, "symlib.tio"):
        programming = drive
    ide_hint = str(ide_file)
    if ide_file is None:
        ide_directory = _locate(drive, *(p + "Simpl" for p in vendors)) or drive
        application = installed_ide(folder_index(ide_directory))
        ide = application.path if application else None
        ide_hint = f"SIMPL Windows application in {ide_directory}. Supply --ide FILE"
    elif len(ide_file.parts) == 1:
        name = filename(ide_file.name)
        ide = _locate(drive, name, *(p + "Simpl/" + name for p in vendors))
    else:
        ide = ide_file.expanduser().absolute()
    registry = registry.expanduser().absolute() if registry else _locate(source, "databases.reg")
    missing = []
    files = {}
    for role, logical in TABLE_PATHS.items():
        name = Path(logical).name
        locations = [name, "cfg/" + name] if role in dataset.CFG_ROLES else [name]
        path = _locate(programming, *locations) if programming else None
        if path and path.is_file():
            files[role] = path
        elif role not in dataset.OPTIONAL_ROLES or path:
            folder = programming or drive / "Cresdb/Programming"
            if programming and role in dataset.CFG_ROLES:
                folder = _locate(programming, "cfg") or programming
            missing.append(str(folder / name))
    for name in dict.fromkeys(snippets):
        name = filename(name)
        path = _locate(programming, name) if programming else None
        if not path or not path.is_file():
            missing.append(str((programming or drive / "Cresdb/Programming") / name))
    if not ide or not ide.is_file() or ide.is_symlink():
        missing.append(ide_hint)
    if ((registry is None and sys.platform != "win32")
            or (registry is not None and (not registry.is_file() or registry.is_symlink()))):
        missing.append(f"{registry or source / 'databases.reg'}: {REGISTRY_REMEDY}")
    archive = _locate(programming, "include4.dat") if programming else None
    work = _locate(programming, "SPlsWork") if programming else None
    if archive and not archive.is_file():
        raise ValueError(f"expected a regular file: {archive}")
    if work and not work.is_dir():
        raise ValueError(f"expected an extracted include directory: {work}")
    if not (archive or work):
        missing.append(str((programming or drive / "Cresdb/Programming") / "include4.dat"))
    elif not archive and not _locate(work, "Version.ini"):
        missing.append(str(work / "Version.ini"))
    if missing:
        raise ValueError("missing installation files:\n" + "\n".join(missing))
    if extractions and not archive:
        raise ValueError("--extraction requires the installation's include4.dat")
    return Inputs(programming, files, ide, registry, archive or work,
                  ([work] if archive and work else []) + extractions + (list(programs) if archive else []))


def _import_tables(store, inputs, versions, gates):
    references = []
    symbol_releases = set()
    with store.transaction() as writer:
        for role, path in inputs.files.items():
            data = read_bounded(path, maximum=MAX_INSTALL_FILE_BYTES)
            if role in dataset.TIO_ROLES:
                try:
                    release = tio_release(data, "DVCTIO" if role == dataset.IODEV_ROLE else "SYMTIO")
                except ValueError as exc:
                    raise ValueError(f"{path}: {exc}") from exc
                if role != dataset.IODEV_ROLE:
                    symbol_releases.add(release)
            elif not route.stamp(data.decode("latin-1"), route.VERSION_PATTERN):
                raise ValueError(f"{path} has no table Version")
            digest = sha256(data).hexdigest()
            asset = _import_or_reuse(
                writer, path, asset_id=f"installed/table/{role}", version=digest, content=(digest, len(data)),
                kind="dataset-file", logical_path=TABLE_PATHS[role], source_uri="simplwin:setup",
                license_class="organization-licensed", distribution="server-only",
            )
            references.append(AssetRef(asset.asset_id, asset.version, asset.sha256))
        if len(symbol_releases) != 1:
            raise ValueError("symlib.tio and symlib2.tio declare different releases; copy a matched installation")
        identity = sha256(canonical_json([r.to_dict() for r in references])).hexdigest()
        version = "+".join(versions[k] for k in (dataset.CRESTRON_DATABASE_KEY, dataset.DEVICE_DATABASE_KEY))
        base = AssetSnapshot(f"installed/base-tables/{identity}", version, tuple(references), created_utc=SNAPSHOT_CREATED_UTC)
        writer.create_snapshot(base)
        writer.mark_validated(base.snapshot_id, base.version, gates)
    return base


def _runtime_version(assets, store, folder):
    for asset in assets:
        name = Path(asset.logical_path).name
        if splus_reuse.version_identity(name) == splus_reuse.PINNED_VERSION.file:
            break
    else:
        raise ValueError("the imported runtime lacks Version.ini")
    path = folder / name
    path.write_bytes(read_verified(store.blob_path(asset.sha256), expected_bytes=asset.size,
                                   expected_sha256=asset.sha256, maximum=1024 * 1024))
    return path


def _program_sdk(store, members, release, supply, gates):
    from simplwin_assets import SourceError
    from .simplsharp_sdk import SimplSharpSdkError, import_program_sdk

    if supply is None:
        return None, "no SDK package source was given"
    try:
        return import_program_sdk(store, {Path(a.logical_path).name: a.sha256 for a in members}, release, supply, gates), None
    except (SimplSharpSdkError, SourceError, OSError, zipfile.BadZipFile) as exc:
        return None, str(exc)


def compile_reference_status(version, names, assemblies):
    missing = splus_reuse.missing_compile_references(version, names)
    status = {"missing_compile_references": missing}
    pool = splus_thread_pool.FILE.casefold()
    if any(name.casefold() == pool for name in names):
        status["thread_pool_reference"] = "supplied"
    elif any(name.casefold() == pool for name in missing):
        try:
            splus_thread_pool.identify(assemblies)
        except SPlusLibraryError:
            status["thread_pool_reference"] = "unavailable"
        else:
            status["thread_pool_reference"] = "stand-in"
            status["missing_compile_references"] = [name for name in missing if name.casefold() != pool]
    return status


def install(store_root, inputs, gates, symbols, devices, password_file, reuse_runtime=None, sdk_supply=None,
            program_sdk=None, previous_sdk=None):
    if symbols is None or devices is None:
        raise ValueError("declare the installation's ordered --symbol-snippets and --device-snippets "
                         "(use the flag alone for an empty list)")
    registry = database_registry(inputs.registry, inputs.programming)
    versions = _database_versions(registry)
    store = AssetStore(store_root, create=True, read_only=False)
    base = _import_tables(store, inputs, versions, gates)
    try:
        runtime = reuse_runtime or import_installed_runtime(
            store.root, inputs.runtime, gates=gates, snapshot_id="installed/splus-runtime",
            extractions=inputs.extractions, archive_password_file=password_file, sdk_supply=sdk_supply)
    except NativeIntakeError as exc:
        detail = "missing Version.ini" if exc.code == IMPORT_NO_VERSION_FILE else str(exc)
        raise ValueError(f"{exc.code}: {inputs.runtime}: {detail}") from exc
    snapshot = store.get_snapshot(runtime["snapshot_id"], runtime["version"])
    members = [store.get_asset(r.asset_id, r.version) for r in snapshot.assets]
    with tempfile.TemporaryDirectory(dir=store.tmp_root) as raw:
        stage = Path(raw)
        version_file = _runtime_version(members, store, stage)
        runtime_members = sorted(Path(asset.logical_path).name for asset in members)
        assemblies = ((Path(a.logical_path).name, read_verified(store.blob_path(a.sha256), expected_bytes=a.size,
                                                               expected_sha256=a.sha256))
                      for a in members if a.logical_path.casefold().endswith((".dll", ".exe")))
        compile_status = compile_reference_status(version_file.read_bytes(), runtime_members, assemblies)
        registry_file = inputs.registry
        if registry_file is None:
            registry_file = stage / "databases.reg"
            registry_file.write_bytes(database_registry(None, inputs.programming))
        declared = declare_installation(
            store.root, (base.snapshot_id, base.version), ide=inputs.ide, registry=registry_file,
            include_version_file=version_file, programming=inputs.programming,
            symbol_snippets=symbols, device_snippets=devices, gates=gates,
        )
    if declared["provenance"]["database-registry-sha256"] != sha256(registry).hexdigest():
        raise ValueError(f"{inputs.registry or 'the Windows registry'} changed during setup. Retry with a stable installation copy.")
    tables = declared["tables"]
    selector = parse_selector(tables, "tables")
    import_device_cues(store, store.get_snapshot(*selector))
    bundle = route.from_snapshot(dataset.DatasetSnapshot.open(store.root, *selector))
    for role, records in ((dataset.INS_G6_ROLE, bundle.tables.inputs), (dataset.OUTS_G6_ROLE, bundle.tables.outputs),
                          (dataset.PARM_G6_ROLE, bundle.tables.parameters), (dataset.IODEV_ROLE, bundle.tables.io.devices),
                          (next(r for r in route.LIBRARY_ROLES if r in inputs.files), bundle.library.symbols)):
        if not records:
            raise ValueError(f"{inputs.files[role]} contains no records for {role}")
    release = declared["versions"]["include-dat-version"]
    if previous_sdk and previous_sdk.get("release") == release:
        sdk, refusal = dict(previous_sdk), None
    else:
        sdk, refusal = _program_sdk(store, members, release, program_sdk, gates)
    return {"schema_version": SCHEMA, "tables": tables, "runtime": runtime["selector"], "gates": gates,
            "simplsharp_sdk": sdk, "simplsharp_sdk_refusal": refusal,
            "versions": declared["versions"], "table_files": {r: str(p) for r, p in inputs.files.items()},
            "ide": str(inputs.ide), "registry": str(inputs.registry) if inputs.registry else "HKEY_LOCAL_MACHINE\\" + REGISTRY_KEY,
            "runtime_source": str(inputs.runtime),
            "extractions": list(map(str, inputs.extractions)), "runtime_files": runtime["files"],
            "runtime_members": runtime_members, **compile_status,
            "shipped_runtime_files": runtime["shipped_files"],
            "include_archive_sha256": runtime.get("include_archive_sha256"),
            "include_release": runtime.get("include_release"), "runtime_sdk_packages": runtime.get("sdk_packages"),
            "runtime_verification": "archive-directory" if runtime.get("include_archive_sha256") else "folder"}


def selected_installation(store_root):
    path = Path(store_root).expanduser() / RECEIPT
    if path.is_symlink():
        raise ValueError(f"invalid linked {path}; run simplwin setup again")
    if not path.is_file():
        raise ValueError(
            f"missing {path}. Set this store up with simplwin setup (downloads with your Master Installer "
            "credentials) or simplwin setup --from PATH (imports a copied installation)"
        )
    value = json.loads(read_bounded(path, maximum=128 * 1024))
    if not isinstance(value, dict) or value.get("schema_version") != SCHEMA:
        raise ValueError(f"invalid {path}; run simplwin setup again")
    for field in ("tables", "runtime"):
        if not isinstance(value.get(field), str):
            raise ValueError(f"missing {field} in {path}; run simplwin setup again")
        parse_selector(value[field], field)
    _gates(value.get("gates"))
    return value


def installation_path(store_root, receipt, value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError("missing installation path in installation.json; run simplwin setup again")
    path = Path(value)
    generation = receipt.get("generation")
    if isinstance(generation, dict) and not path.is_file():
        from .generation_folder import promoted_folder

        mounted = promoted_folder(store_root)
        folder = generation.get("folder")
        if (mounted.root and mounted.generation == generation.get("id")
                and isinstance(folder, str) and path.is_relative_to(folder)):
            return mounted.root / path.relative_to(folder)
    return path


def _from_master_installer(args):
    from . import crestron_update, crestron_sources

    ignored = [flag for flag, value in (("--registry", args.registry), ("--ide", args.ide),
                                        ("--symbol-snippets", args.symbol_snippets), ("--device-snippets", args.device_snippets)) if value]
    if ignored:
        print(f"setup refused: {', '.join(ignored)} describe a copied installation; add --from PATH", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="simplwin-setup-") as scratch:
        root = Path(scratch) / "assets" if args.dry_run else args.store.expanduser().resolve()
        home = Path(scratch) / "crestron" if args.dry_run else (args.crestron_home or crestron_update.default_home())
        result = crestron_update.run_update(
            root, home, resolver=crestron_sources.secret_resolver(args.secret_root), force=True,
            archive_password_file=args.archive_password_file, extractions=[*args.extraction, *args.program],
            refresh_runtime=bool(args.extraction or args.program), log=lambda line: print(line, file=sys.stderr, flush=True))
        print(json.dumps({**result, "dry_run": args.dry_run}, indent=2))
    if result["status"] == "failed":
        failed = result["failed"]
        print(f"setup refused: {failed['reason']}: {failed['detail']}", file=sys.stderr)
        return 2
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="simplwin setup", description=__doc__)
    parser.add_argument("--from", type=Path, dest="source", metavar="PATH",
                        help="import a copied Crestron installation instead of downloading one from the Master Installer")
    parser.add_argument("--store", type=Path, default=default_store(), help=cli_help.STORE + "; default %(default)s")
    parser.add_argument("--crestron-home", type=Path, help="where the downloaded plain installation folder is kept")
    parser.add_argument("--secret-root", type=Path,
                        help="directory holding crestron/master-installer-username and -password "
                             "(default $SIMPLWIN_SECRET_ROOT, then /run/secrets)")
    parser.add_argument("--dry-run", action="store_true", help="exercise the import in a disposable store")
    parser.add_argument("--registry", type=Path, help="database Version keys exported from this installation")
    parser.add_argument("--ide", type=Path, metavar="FILE", help="installed IDE executable name or path (default: identify its PE version resource)")
    parser.add_argument("--extraction", type=Path, action="append", default=[],
                        help="an installed extraction folder supplying include4.dat members that match the archive (repeatable)")
    parser.add_argument("--program", type=Path, action="append", default=[], metavar="LPZ",
                        help="an .lpz this SIMPL Windows release compiled: supplies runtime files and, with --from, "
                             "the snippet order (repeatable)")
    parser.add_argument("--archive-password-file", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--symbol-snippets", nargs="*", metavar="NAME", help="override the program's ordered symbol snippets")
    parser.add_argument("--device-snippets", nargs="*", metavar="NAME", help="override the program's ordered device snippets")
    authority = parser.add_mutually_exclusive_group()
    authority.add_argument("--licensed", action="store_true", help="declare these inputs are from your licensed installation")
    authority.add_argument("--gates", type=Path, help="your integrity/provenance/license declaration")
    args = parser.parse_args(argv)
    if args.source is None:
        return _from_master_installer(args)
    from .crestron_update import UpdateError

    try:
        source = args.source.expanduser().resolve(strict=True)
        if args.gates:
            gates = _gates(json.loads(read_bounded(args.gates, maximum=64 * 1024)))
        elif args.licensed:
            gates = {"license": "passed", "provenance": "passed", "integrity": "passed"}
        else:
            raise ValueError("confirm the source is your licensed installation with --licensed or supply --gates FILE")
        symbols, devices, expected, boots = snippet_selection(args.program, args.symbol_snippets, args.device_snippets)
        inputs = discover(source, args.registry, args.extraction, symbols + devices, args.ide, args.program)
        from .local_doctor import prerequisites

        prerequisites()
        log = lambda line: print(line, file=sys.stderr, flush=True)  # noqa: E731
        with tempfile.TemporaryDirectory(prefix="simplwin-setup-") as scratch, shared_tables():
            root = Path(scratch) / "assets" if args.dry_run else args.store.expanduser().resolve()
            if root.is_relative_to(source):
                raise ValueError("choose an asset store outside the installation using --store")
            from .crestron_update import (
                _now, index_devices, public_program_sdk, public_sdk_supply, record_import,
            )

            started = _now()
            log(f"importing the programming tables and SIMPL+ runtime from {source}")
            result = install(root, inputs, gates, symbols, devices, args.archive_password_file,
                             sdk_supply=public_sdk_supply(Path(scratch) / "sdk"),
                             program_sdk=public_program_sdk(Path(scratch) / "sdk"))
            from simplwin_catalog.installed_library import table_definitions
            from simplwin_catalog.library_ingest import ensure_official_library

            store = AssetStore(root)
            tree = inputs.programming
            if tree.name.casefold() == "programming" and tree != source:
                tree = tree.parent
            versions = result["versions"]
            installed_lists = json.loads(versions[dataset.SNIPPET_LISTS_KEY])
            for group, rows in expected.items():
                if installed_lists[group] != rows:
                    raise ValueError(f"program snippets {rows} differ from the installation's {installed_lists[group]}")
            tables = store.get_snapshot(*parse_selector(result["tables"], "tables"))
            registry_digest = tables.validation["database-registry-sha256"]
            crestron_database, device_database = versions[dataset.CRESTRON_DATABASE_KEY], versions[dataset.DEVICE_DATABASE_KEY]
            result["modules"] = ensure_official_library(
                store, tree, crestron_database, device_database,
                table_definitions(store, parse_selector(result["tables"], "tables")), log,
            )
            if index_devices(store, tree, crestron_database, device_database, log=log):
                store.mark_validated(GENERATION_SNAPSHOT, crestron_database, gates)
                store.promote(GENERATION_SNAPSHOT, crestron_database)
            registry = database_registry(inputs.registry, inputs.programming)
            if sha256(registry).hexdigest() != registry_digest:
                raise ValueError(f"{result['registry']} changed during setup. Retry with a stable installation.")
            if inputs.registry is None:
                from simplwin_toolchain.registry import parse_registry

                result["registry_keys"] = [section.key for section in parse_registry(registry.decode()).sections]
            for path, digest in boots.items():
                if sha256(program_boot(path)).hexdigest() != digest:
                    raise ValueError(f"{path}: boot.bt changed during setup")
            result["registry_sha256"] = registry_digest
            result["snippet_sources"] = {
                "symbol": {"source": "--symbol-snippets" if args.symbol_snippets is not None else "--program",
                           "sha256": sha256(canonical_json(symbols)).hexdigest()},
                "device": {"source": "--device-snippets" if args.device_snippets is not None else "--program",
                           "sha256": sha256(canonical_json(devices)).hexdigest()},
                "boot_bt_sha256": {str(path): digest for path, digest in boots.items()},
            }
            result["folder"] = str(source)
            if not args.dry_run:
                with tempfile.TemporaryDirectory(dir=root) as stage:
                    pending = Path(stage) / RECEIPT
                    pending.write_bytes(canonical_json(result))
                    pending.replace(root / RECEIPT)
                record_import(root, started)
            print(json.dumps({**result, "dry_run": args.dry_run, "store": None if args.dry_run else str(root)}, indent=2))
    except (OSError, ValueError, AssetStoreError, DeviceGenerationError, UpdateError, zipfile.BadZipFile) as exc:
        print(f"setup refused: {exc}", file=sys.stderr)
        return 2
    return 0
