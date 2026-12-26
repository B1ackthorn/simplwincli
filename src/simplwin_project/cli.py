from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Sequence

from simplwin_assets import AssetStore, canonical_json
from simplwin_assets.store import AssetStoreError
from simplwin_fsio import cli_help

from .bootstrap import bootstrap_locked_project
from .carriage import ZeroAssetClosureError
from .contracts import BuildPlan, ProjectContractError, ProjectLock, ProjectManifest
from .resolver import ProjectResolver


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin project", description="Create or adopt a program as a locked project, check it, save it and export it."
    )
    root.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    commands = root.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="start an empty, build-checked project from an installed processor model")
    create.add_argument("model", help="exact processor model in the installed database, such as CP4N")
    create.add_argument("destination", type=Path, help="new project folder whose name also names the program")
    resolve = commands.add_parser("resolve", help="write the lock for a project from the assets in --store")
    resolve.add_argument("manifest", type=Path, help=cli_help.MANIFEST)
    resolve.add_argument("--output", type=Path, required=True, help="the simplwin.lock.json to create; an existing file is refused")
    doctor = commands.add_parser("doctor", help="check that --store holds everything a project needs to build")
    doctor.add_argument("manifest", type=Path, help=cli_help.MANIFEST)
    doctor.add_argument("--offline", action="store_true", help=cli_help.OFFLINE)
    preflight = commands.add_parser("preflight", help="check each module in the program against its locked definition")
    preflight.add_argument("manifest", type=Path, help=cli_help.MANIFEST)
    preflight.add_argument("lock", type=Path, help=cli_help.LOCK)
    preflight.add_argument("--entrypoint", help="the program file to check; needed when the project has more than one")
    bootstrap = commands.add_parser(
        "bootstrap",
        help="download exactly the assets a lock needs from a mirror, for offline work",
    )
    bootstrap.add_argument("manifest", type=Path, help=cli_help.MANIFEST)
    bootstrap.add_argument("lock", type=Path, help=cli_help.LOCK)
    bootstrap.add_argument("--mirror", required=True, help="the asset mirror's HTTPS base URL")
    bootstrap.add_argument("--token-env", required=True, help="environment variable holding the mirror's access token")
    bootstrap.add_argument("--project-root", type=Path, help=cli_help.PROJECT_ROOT)
    bootstrap.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for each mirror request")
    bootstrap.add_argument("--allow-http-loopback", action="store_true", help="allow plain HTTP to a loopback address")
    adopt = commands.add_parser(
        "adopt",
        help="lock an existing program folder as a new project, its modules in --store",
    )
    adopt.add_argument("program", type=Path, nargs="?", help="a job folder, its entrypoint .smw, or an IDE archive")
    adopt.add_argument("--from-archive", type=Path, help="a SIMPL Windows archive with its top-level program")
    adopt.add_argument("--entrypoint", help="explicit .smw member for a legacy archive without a manifest")
    adopt.add_argument("--profile", type=Path, help=cli_help.IR_PROFILE)
    adopt.add_argument("destination", type=Path, help="a new project directory")
    adopt.add_argument("--gates", type=Path, help="override the setup receipt's integrity/provenance/license declaration")
    adopt.add_argument("--installed", action="store_true",
                       help="use this store's setup selection (the default)")
    adopt.add_argument("--catalog", type=Path, action="append", default=[], help="a catalog.json to lock (repeatable); setup defaults to the shipped stock-symbol catalogs")
    adopt.add_argument("--project-id", help="the new project's ID; defaults to one made from the program's name")
    adopt.add_argument("--original-source-path", help="original absolute Windows .smw path recorded for this job")
    adopt.add_argument("--smpwin-ini", type=Path, help="lock compile preferences from the user's SIMPL Windows installation")
    adopt.add_argument("--entrypoint-source", type=Path, help="a candidate .smw to use as the entrypoint")
    adopt.add_argument("--target-profile", help="profile for the program's control-system model (defaults to logic-micro-v1)")
    adopt.add_argument("--library-store", type=Path, help="asset store holding the installed programming tables; defaults to --store")
    adopt.add_argument("--library-entries", type=Path, metavar="FILE", help="file containing a JSON array of exact library_id/version/entry_id selections")
    adopt.add_argument("--libraries", type=Path, help="JSON array of library_id/version dependency scopes")
    adopt.add_argument("--tables", help=cli_help.TABLES + "; in --library-store")
    adopt.add_argument("--runtime", help="SNAPSHOT_ID@VERSION of the runtime set import-runtime made")
    cli_help.hide_spellings(adopt, adopt.add_argument(
        "--user-db", "--ir-user-root", dest="ir_user_root", type=Path, action="append", default=[], help=cli_help.USER_DB,
    ), "--ir-user-root")
    cli_help.hide_spellings(adopt, adopt.add_argument(
        "--stock-archive", "--ir-stock-archive", dest="ir_stock_archive", type=Path, help=cli_help.STOCK_ARCHIVE,
    ), "--ir-stock-archive")
    cli_help.hide_spellings(adopt, adopt.add_argument(
        "--reference", "--ir-reference", dest="ir_reference", type=Path, help=cli_help.IR_REFERENCE,
    ), "--ir-reference")
    cli_help.hide_spellings(adopt, adopt.add_argument(
        "--acceptance", "--ir-acceptance", dest="ir_acceptance", type=Path, help=cli_help.IR_ACCEPTANCE,
    ), "--ir-acceptance")
    cli_help.hide_spellings(adopt, adopt.add_argument(
        "--stock-root", "--ir-stock-root", dest="ir_stock_root", type=Path, action="append", default=[],
        help=cli_help.STOCK_ROOT,
    ), "--ir-stock-root")
    adopt.add_argument("--target-policy", type=Path, help=cli_help.TARGET_POLICY + "; adopt locks it for deployments")
    cli_help.hide_spellings(adopt, adopt.add_argument(
        "--rollback-lpz", "--rollback", dest="rollback", type=Path,
        help="the .lpz the target slot runs now: lock it as the deployment's rollback",
    ), "--rollback")
    adopt.add_argument("--truth-table", type=Path, help="the runtime truth table the target policy requires: lock it")
    save = commands.add_parser("save", help="save an edited program or user module, with the files SIMPL Windows keeps beside it, to a new folder")
    save.add_argument("--allow-integrity-errors", action="store_true", help="save even when SIMPL Windows' integrity check finds severity-3 problems")
    save.add_argument("manifest", type=Path, help=cli_help.MANIFEST)
    save.add_argument("lock", type=Path, help=cli_help.LOCK)
    save.add_argument("name", help="original locked .smw or .umc filename")
    save.add_argument("candidate", type=Path, help="the edited source to save")
    save.add_argument("output", type=Path, help="a new directory for the saved working copy")
    organize = commands.add_parser(
        "organize", help="preview Logic folders, labels and spare signals or save a locked copy",
        description="List a locked project's Logic children. Preview a layout before saving a copy. "
                    "Groups preserve symbol order. Use spare_signals to prefix selected single-pin signals with //.",
    )
    organize.add_argument("project", type=Path, help="adopted project folder or project manifest")
    organize.add_argument("--lock", type=Path, help=cli_help.LOCK + " (defaults to the file beside the manifest)")
    mode = organize.add_mutually_exclusive_group()
    mode.add_argument("--parent", type=int, help="list this subsystem's direct children by handle")
    mode.add_argument("--layout", type=Path, help="JSON file of folder paths, groups, labels and spare_signals")
    mode.add_argument("--standard", action="store_true",
                      help="create or reuse System, Components, Sources, Locations and Interfaces under Logic")
    organize.add_argument("--offset", type=int, default=0, help="first child to list, counting from zero")
    organize.add_argument("--output", type=Path, help="new project directory to write with --plan-sha256")
    organize.add_argument("--plan-sha256", help="plan_sha256 from the preview of this layout and project")
    archive = commands.add_parser(
        "archive", help="create a SIMPL Windows program ZIP and a separate .smw.ASV recovery copy",
        description="Package the saved program for File > Import Archived Program in SIMPL Windows. "
                    "The ZIP includes existing build files. To verify a fresh build, pass the adopted project "
                    "with --build-result. The separate .smw.ASV contains the same source as the ZIP.",
    )
    archive.add_argument("program", type=Path, help="a .smw file, job folder, adopted project folder or project manifest")
    archive.add_argument("output", type=Path, help="a new directory for the ZIP and recovery copy")
    archive.add_argument("--allow-integrity-errors", action="store_true",
                         help="archive the saved source after reviewing IDE severity-3 findings")
    archive.add_argument("--lock", type=Path, help=cli_help.LOCK + " (defaults to the file beside the manifest)")
    archive.add_argument("--build-result", type=Path, help="include outputs verified against this project's compile-result.json")
    export = commands.add_parser("export-archive", help="write a SIMPL Windows source archive from a locked project")
    export.add_argument("manifest", type=Path, help=cli_help.MANIFEST)
    export.add_argument("lock", type=Path, help=cli_help.LOCK)
    export.add_argument("output", type=Path, help="a new .zip file")
    installation = commands.add_parser("declare-installation", help="record a SIMPL Windows installation's version stamps in --store, for archives it opens")
    installation.add_argument("--tables", required=True, help="validated SNAPSHOT_ID@VERSION in --store")
    installation.add_argument("--ide", type=Path, required=True, help="installed SIMPL Windows executable")
    installation.add_argument("--registry", type=Path, required=True, help="Windows .reg export containing both database Version keys")
    installation.add_argument("--include-version-file", type=Path, required=True, help="version file from the installed include extraction")
    installation.add_argument("--programming", type=Path, required=True, help="installation directory containing the listed snippets")
    installation.add_argument("--symbol-snippets", required=True, nargs="*", metavar="NAME",
                              help="ordered symbol snippet filenames (flag alone for an empty list)")
    installation.add_argument("--device-snippets", required=True, nargs="*", metavar="NAME",
                              help="ordered device snippet filenames (flag alone for an empty list)")
    installation.add_argument("--gates", type=Path, required=True, help="your integrity/provenance/license declaration")
    runtime = commands.add_parser(
        "import-runtime",
        help="import the installation's SIMPL+ runtime set from its include folder into --store",
    )
    runtime.add_argument("include_dir", type=Path, help="the installation's include4.dat or an installed include directory")
    runtime.add_argument("--snapshot-id", default="installed/splus-runtime", help="ID of the runtime snapshot to create")
    runtime.add_argument("--gates", type=Path, required=True, help="your integrity/provenance/license declaration")
    runtime.add_argument("--host-file", type=Path, action="append", default=[], help="a compile-only file the installation keeps elsewhere (repeatable)")
    runtime.add_argument("--extraction", type=Path, action="append", default=[], help="verified installed copies for encrypted include members (repeatable)")
    runtime.add_argument("--host-manifest", type=Path, help="a pinned include build with its exact compile-reference files")
    runtime.add_argument("--archive-password-file", type=Path, help=argparse.SUPPRESS)
    runtime.add_argument("--include-archive", type=Path, help="the include archive the include folder was unpacked from: verify the folder against it")
    runtime.add_argument("--work-extraction", action="store_true", help="take only verified include-archive members from a vendor work folder")
    runtime.add_argument(
        "--sdk-package", type=Path, action="append", default=[],
        help="an installed SIMPL# SDK package of the include archive's release: take the archive's SDK files from it (repeatable)",
    )
    plan = commands.add_parser("plan", help="print a build plan for a project lock", description="Print a build plan document for a project lock. Nothing is executed.")
    plan.add_argument("lock", type=Path, help=cli_help.LOCK)
    plan.add_argument("--operation", required=True, help="the operation the plan records")
    plan.add_argument(
        "--execution", choices=("local", "local-offline", "remote", "hil"), default="local",
        help="the execution mode the plan records; remote and hil need --worker-id and are for plans another tool carries out",
    )
    plan.add_argument("--worker-id", help="the executor identity recorded for remote and hil plans")
    plan.add_argument("--risk-class", default="build", help="the risk class the plan records")
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return _run(args)
    except ZeroAssetClosureError as exc:
        return _refuse("project-closure-refusal", exc, code=exc.code)
    except (AssetStoreError, ProjectContractError) as exc:
        return _refuse("project-refusal", exc)


def _refuse(kind: str, exc: Exception, *, code: str | None = None) -> int:
    print(
        json.dumps(
            {
                "schema_version": "simplwin.project-command-refusal/v1",
                "success": False,
                "refusal": kind,
                "code": code,
                "error": type(exc).__name__,
                "detail": str(exc),
            },
            indent=2,
            sort_keys=True,
        ),
        file=sys.stderr,
    )
    return 2


def _job_source(path: Path) -> Path:
    if not path.is_dir():
        return path
    if path.is_symlink() or path.is_junction():
        raise ValueError("the job folder must be a regular directory")
    entries = [p for p in path.iterdir() if p.suffix.casefold() == ".smw"]
    if len(entries) != 1:
        raise ValueError(f"{path} contains {len(entries)} top-level .smw files; name the job's .smw file")
    return entries[0]


def _archive_program(args: argparse.Namespace) -> dict[str, Any]:
    from simplwin_authoring.ide_save import create_program_archive

    source = args.program.expanduser()
    if source.is_symlink() or source.is_junction():
        raise ValueError("archive requires a regular file or folder")
    if source.is_dir() and any(os.path.lexists(source / name) for name in ("simplwin.project.json", "simplwin.lock.json")):
        source = source / "simplwin.project.json"
    if source.is_file() and source.suffix.casefold() == ".json":
        lock = args.lock or source.with_name("simplwin.lock.json")
        return create_program_archive(source, lock, args.store, args.output, build_result=args.build_result,
                                      allow_integrity_errors=args.allow_integrity_errors)
    if args.lock or args.build_result:
        raise ValueError("--lock and --build-result require an adopted project directory or manifest")
    if source.name == "simplwin.project.json":
        raise ValueError("missing project manifest")
    program = _job_source(source)
    if program.suffix.casefold() != ".smw":
        raise ValueError("archive requires an adopted project, a job folder or a .smw file")

    from simplwin_catalog.shipped_catalogs import shipped_stock_symbol_catalogs
    from .adopt import adopt_program_project
    from .native_intake import parse_selector
    from .setup import selected_installation

    selected = selected_installation(args.store)
    with tempfile.TemporaryDirectory(prefix="simplwin-archive-") as raw:
        job = adopt_program_project(
            program, Path(raw) / "project", args.store, gates=selected["gates"],
            catalogs=list(shipped_stock_symbol_catalogs()), library_store=args.store,
            tables=parse_selector(selected["tables"], "--tables"),
            runtime=parse_selector(selected["runtime"], "--runtime"),
            splus_user_root=os.environ.get("CRESTRON_SPLUS_MODULES_DIR"),
            user_module_root=os.environ.get("CRESTRON_USER_MODULES_DIR"),
        )
        return create_program_archive(Path(job["manifest"]), Path(job["lock"]), args.store, args.output,
                                      allow_integrity_errors=args.allow_integrity_errors)


def _run(args: argparse.Namespace) -> int:
    if args.command == "create":
        from simplwin_authoring.new_project import create_program_project

        try:
            return _print(create_program_project(args.model, args.destination, args.store))
        except (OSError, ValueError, RuntimeError, AssetStoreError) as exc:
            return _refuse("project-create-refusal", exc, code=getattr(exc, "code", None))
    if args.command == "organize":
        from simplwin_authoring.organize import organize_program, read_layout

        try:
            manifest = args.project.expanduser()
            if manifest.is_dir():
                manifest = manifest / "simplwin.project.json"
            layout = {"template": "standard"} if args.standard else None
            if args.layout:
                layout = read_layout(args.layout)
            return _print(organize_program(
                manifest, args.lock or manifest.with_name("simplwin.lock.json"), args.store, layout,
                parent_handle=args.parent, offset=args.offset, output=args.output, plan_sha256=args.plan_sha256,
            ))
        except (OSError, ValueError, AssetStoreError) as exc:
            return _refuse("project-organize-refusal", exc, code=getattr(exc, "code", None))
    if args.command == "archive":
        try:
            return _print(_archive_program(args))
        except (OSError, ValueError, AssetStoreError) as exc:
            return _refuse("project-archive-refusal", exc, code=getattr(exc, "code", None))
    if args.command == "export-archive":
        from simplwin_authoring.ide_save import export_locked_archive

        try:
            return _print(export_locked_archive(args.manifest, args.lock, args.store, args.output))
        except (OSError, ValueError, AssetStoreError) as exc:
            return _refuse("project-archive-refusal", exc, code=getattr(exc, "code", None))
    if args.command == "declare-installation":
        from .installation import declare_installation
        from .native_intake import parse_selector
        from smw_parser.bounded_io import read_bounded

        try:
            result = declare_installation(
                args.store, parse_selector(args.tables, "--tables"), ide=args.ide, registry=args.registry,
                include_version_file=args.include_version_file, programming=args.programming,
                symbol_snippets=args.symbol_snippets, device_snippets=args.device_snippets,
                gates=json.loads(read_bounded(args.gates, maximum=64 * 1024)),
            )
        except (OSError, ValueError, AssetStoreError) as exc:
            return _refuse("installation-declaration-refusal", exc)
        return _print(result)
    if args.command == "save":
        from simplwin_authoring.ide_save import save_locked_document
        from smw_parser.bounded_io import read_bounded

        try:
            result = save_locked_document(args.manifest, args.lock, args.store, args.name,
                                         read_bounded(args.candidate), args.output, allow_integrity_errors=args.allow_integrity_errors)
            return _print(result)
        except (OSError, ValueError) as exc:
            return _refuse("project-save-refusal", exc, code=getattr(exc, "code", None))
    if args.command == "preflight":
        from .module_preflight import preflight_project_modules

        try:
            report = preflight_project_modules(
                args.manifest, args.lock, args.store, entrypoint=args.entrypoint,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            return _refuse("module-preflight-refusal", exc)
        _print(report)
        return 0 if report["success"] else 2
    if args.command == "bootstrap":
        try:
            result = bootstrap_locked_project(
                args.manifest,
                args.lock,
                args.store,
                mirror_url=args.mirror,
                token_env=args.token_env,
                project_root=args.project_root,
                timeout_seconds=args.timeout,
                allow_http_loopback=args.allow_http_loopback,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            print(
                json.dumps(
                    {
                        "schema_version": "simplwin.project-bootstrap-error/v1",
                        "success": False,
                        "offline_ready": False,
                        "error": type(exc).__name__,
                        "detail": str(exc),
                    },
                    indent=2,
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
            return 2
        return _print(result.to_dict())
    if args.command == "import-runtime":
        from .native_intake import import_installed_runtime

        try:
            gates = json.loads(args.gates.read_text(encoding="utf-8-sig"))
            result = import_installed_runtime(
                args.store, args.include_dir, snapshot_id=args.snapshot_id, gates=gates, host_files=args.host_file,
                include_archive=args.include_archive, sdk_packages=args.sdk_package, work_extraction=args.work_extraction,
                extractions=args.extraction, archive_password_file=args.archive_password_file, host_manifest=args.host_manifest,
            )
        except (OSError, ValueError) as exc:
            return _refuse("runtime-import-refusal", exc, code=getattr(exc, "code", None))
        return _print(result)
    if args.command == "adopt":
        from .adopt import adopt_program_project
        from .native_intake import parse_selector

        try:
            from smw_parser.bounded_io import read_bounded

            from .setup import RECEIPT, selected_installation

            if args.installed and (args.tables or args.runtime or args.library_store):
                raise ValueError("--installed already selects --tables, --runtime and --library-store")
            installation_store = args.library_store or args.store
            if not (args.tables or args.runtime) and (
                args.installed or not args.gates or (installation_store / RECEIPT).exists()
            ):
                selected = selected_installation(installation_store)
                args.tables, args.runtime, args.library_store = selected["tables"], selected["runtime"], installation_store
                gates = selected["gates"]
                if not args.catalog:
                    from simplwin_catalog.shipped_catalogs import shipped_stock_symbol_catalogs

                    args.catalog = list(shipped_stock_symbol_catalogs())
            elif not args.gates:
                raise ValueError("supply --gates FILE for explicit selectors or run simplwin setup and adopt again")
            if args.gates:
                gates = json.loads(args.gates.read_text(encoding="utf-8-sig"))
            native = {
                "tables": parse_selector(args.tables, "--tables") if args.tables else None,
                "runtime": parse_selector(args.runtime, "--runtime") if args.runtime else None,
                "splus_user_root": os.environ.get("CRESTRON_SPLUS_MODULES_DIR") if args.tables else None,
                "user_module_root": os.environ.get("CRESTRON_USER_MODULES_DIR") if args.tables else None,
                "ir_user_roots": args.ir_user_root,
                "ir_stock_archive": args.ir_stock_archive,
                "ir_stock_roots": args.ir_stock_root,
                "ir_acceptance": args.ir_acceptance, "ir_reference": args.ir_reference,
            }
            if bool(args.program) == bool(args.from_archive):
                raise ValueError("supply one program or --from-archive")
            result = adopt_program_project(
                _job_source(args.program) if args.program else args.from_archive,
                args.destination,
                args.store,
                gates=gates, profile=args.profile, entrypoint=args.entrypoint,
                catalogs=args.catalog,
                project_id=args.project_id,
                entrypoint_source=args.entrypoint_source,
                original_source_path=args.original_source_path,
                smpwin_ini=args.smpwin_ini,
                target_profile=args.target_profile,
                library_store=args.library_store,
                library_entries=json.loads(read_bounded(args.library_entries, maximum=64 * 1024)) if args.library_entries else None,
                libraries=json.loads(read_bounded(args.libraries, maximum=64 * 1024)) if args.libraries else None,
                target_policy=args.target_policy,
                rollback=args.rollback,
                truth_table=args.truth_table,
                **native,
            )
        except (OSError, ValueError) as exc:
            return _refuse("project-adopt-refusal", exc, code=getattr(exc, "code", None))
        return _print(result)
    store = AssetStore(args.store, read_only=True)
    resolver = ProjectResolver(store)
    if args.command == "resolve":
        manifest_path = args.manifest.expanduser().absolute()
        manifest = ProjectManifest.load(manifest_path)
        resolved = resolver.resolve_project(manifest, project_root=manifest_path.parent)
        lock = resolved.lock
        payload = canonical_json(lock.to_dict())
        _atomic_new(args.output, payload)
        return _print(
            {
                "schema_version": "simplwin.project-resolve/v1",
                "lock_path": str(args.output.absolute()),
                "lock_sha256": lock.sha256,
                "lock_file_sha256": sha256(payload).hexdigest(),
                **_identity(manifest_path, lock.project_sha256),
                "assets": len(lock.assets),
                "zero_asset_closure": (
                    None if resolved.carriage is None else resolved.carriage.to_dict()
                ),
            }
        )
    if args.command == "doctor":
        manifest_path = args.manifest.expanduser().absolute()
        report = dict(
            resolver.doctor(
                ProjectManifest.load(manifest_path),
                project_root=manifest_path.parent,
                offline=args.offline,
            )
        )
        report.update(_identity(manifest_path, report.get("project_sha256")))
        report["asset_store"] = store.open_report()
        _print(report)
        return 0 if report["success"] else 2
    if args.command == "plan":
        lock = ProjectLock.load(args.lock)
        plan = BuildPlan(
            lock.project_id,
            lock.project_sha256,
            lock.sha256,
            args.operation,
            args.execution,
            tuple(asset.sha256 for asset in lock.assets),
            tuple(sorted(set(lock.source_digests.values()))),
            worker_id=args.worker_id,
            target_profile=lock.target_profile,
            risk_class=args.risk_class,
        )
        return _print(plan.to_dict())
    raise AssertionError(args.command)


def _identity(manifest_path: Path, project_sha256: object) -> dict[str, Any]:
    """A hand-formatted manifest keeps its canonical project digest but changes its file digest."""

    try:
        raw = manifest_path.read_bytes()
    except OSError:
        return {"project_sha256": project_sha256, "manifest_file_sha256": None}
    return {
        "project_sha256": project_sha256,
        "manifest_file_sha256": sha256(raw).hexdigest(),
        "manifest_path": str(manifest_path),
    }


def _atomic_new(path: Path, payload: bytes) -> None:
    destination = path.expanduser().absolute()
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"refusing to overwrite: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    temp = Path(raw_temp)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, destination)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        temp.unlink(missing_ok=True)


def _print(value: Any) -> int:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
    return 0
