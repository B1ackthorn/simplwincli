from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from simplwin_assets import AssetStore
from simplwin_fsio import cli_help
from simplwin_project import ProjectLock

from .catalog import CatalogResolver, scan_module_source
from .change import classify_module_change
from .stock_symbols import StockSymbolCatalogResolver

SOURCES = "the saved library source list; defaults to $SIMPLWIN_LIBRARY_SOURCES, then library-sources.json in --store"
GENERATION = "Crestron Database version of the indexed generation; defaults to the promoted one, then the newest"

def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin catalog",
        description="Find modules, symbols and devices in the indexed libraries and in a project's lock.",
    )
    commands = root.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan-module", help="print the pins and parameters of one module file")
    scan.add_argument("path", type=Path, help="a .umc, .cmc, .usp or .clz module file")
    library = commands.add_parser("library", help="search, describe or resolve components before adopting a project")
    library.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    library.add_argument("query", nargs="?", default="", help="human name/model search")
    library.add_argument("--request", type=Path, help="bounded describe/resolve or advanced query JSON")
    library.add_argument("--list", action="store_true", help="list indexed library versions")
    library.add_argument(
        "--kind", choices=("symbol", "module", "device", "ir", "support"), action="append", default=[],
        help="only results of this kind (repeatable)",
    )
    library.add_argument("--library", action="append", default=[], help="exact library-id@version (repeatable)")
    library.add_argument("--limit", type=int, default=20, help="results per page, 1 to 50")
    library.add_argument("--offset", type=int, default=0, help="results to skip, for the next page; needs --expected-sha256")
    library.add_argument("--expected-sha256", help="the index digest the first page reported, so later pages match it")
    ingest = commands.add_parser("library-import", help="index a folder, archive or Git repository of modules, devices or IR drivers into --store")
    ingest.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    source = ingest.add_mutually_exclusive_group(required=True)
    source.add_argument("--tree", type=Path, help="folder to index")
    source.add_argument("--archive", type=Path, help="module library .zip, .tar.gz or .tgz to unpack privately and index")
    source.add_argument("--git", help="HTTPS or SSH repository on an allowed host")
    ingest.add_argument("--commit", help="full Git commit SHA")
    ingest.add_argument("--subdir", help="relative directory within the pinned checkout")
    ingest.add_argument("--credential", help="Git credential name in the secret resolver")
    ingest.add_argument("--sources", type=Path, help="owner source list containing the Git host allowlist")
    ingest.add_argument("--plan", action="store_true", help="report what would be indexed and skipped; write nothing")
    ingest.add_argument("--library-id", required=True, help="a name for the library in --store")
    ingest.add_argument("--version", help="exact version; default is derived from the indexed content")
    ingest.add_argument(
        "--origin", choices=("official", "user"), required=True, help="whether Crestron or you wrote the library"
    )
    ingest.add_argument("--ir-control-entries", type=Path, help="official Control Entries CSV from this database")
    ingest.add_argument("--ir-control-properties", type=Path, help="official control entry properties CSV from this database")
    ingest.add_argument("--source-uri", help="provenance; default is derived from the input's base name")
    ingest.add_argument("--generation", help="Crestron Database version of the files, when the library is a database")
    ingest.add_argument("--device-database", help="Device Database version of the files, when the library is a database")
    saved = commands.add_parser("library-source", help="manage and sync named module libraries")
    actions = saved.add_subparsers(dest="source_action", required=True)
    saved.add_argument(
        "--store", type=Path, default=os.environ.get("SIMPLWIN_ASSET_STORE"),
        help=cli_help.STORE + "; defaults to $SIMPLWIN_ASSET_STORE",
    )
    saved.add_argument("--sources", type=Path, help=SOURCES)
    summaries = {
        "add": "save a named library source",
        "list": "list the saved library sources",
        "show": "show one saved library source",
        "update": "change the commit a saved Git source is pinned to",
        "remove": "remove a saved library source",
        "sync": "index a saved library source, or all of them, into --store",
    }
    for action in ("add", "list", "show", "update", "remove", "sync"):
        command = actions.add_parser(action, help=summaries[action])
        command.add_argument(
            "--store", type=Path, default=argparse.SUPPRESS,
            help=cli_help.STORE + "; defaults to $SIMPLWIN_ASSET_STORE",
        )
        command.add_argument("--sources", type=Path, default=argparse.SUPPRESS, help=SOURCES)
        if action == "sync":
            target = command.add_mutually_exclusive_group(required=True)
            target.add_argument("name", nargs="?", help="the saved source to index")
            target.add_argument("--all", action="store_true", help="index every saved source")
            command.add_argument("--plan", action="store_true", help="report what would be indexed and skipped; write nothing")
        elif action != "list":
            command.add_argument("name", help="the saved source's name")
        if action == "add":
            command.add_argument("--kind", choices=("folder", "archive", "git"), required=True, help="what --location is")
            command.add_argument("--location", required=True, help="the folder, archive file or Git repository URL")
            command.add_argument(
                "--origin", choices=("user", "official"), default="user", help="whether Crestron or you wrote the library"
            )
            command.add_argument("--library-id", required=True, help="a name for the library in --store")
            command.add_argument("--subdir", help="relative folder within a Git checkout to index")
            command.add_argument("--credential", help="Git credential name in the secret resolver")
            command.add_argument("--allow-host", action="append", default=[], help="authorize an exact Git host")
        if action in {"add", "update"}:
            pin = command.add_mutually_exclusive_group(required=action == "update")
            pin.add_argument("--commit", help="full Git commit SHA to pin")
            pin.add_argument("--ref", help="resolve this reference once and save its commit")
    summaries = {
        "search": "search the modules a project lock holds",
        "resolve": "resolve one module name to its exact locked module",
        "search-stock-symbol": "search the stock symbols a project lock holds",
        "resolve-stock-symbol": "resolve one stock symbol name to its exact locked definition",
    }
    for name in ("search", "resolve"):
        command = commands.add_parser(name, help=summaries[name])
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("query", help="text in the module's name" if name == "search" else "the module's name")
        if name == "resolve":
            command.add_argument("--version", help="the module version to require")
    for name in ("search-stock-symbol", "resolve-stock-symbol"):
        command = commands.add_parser(name, help=summaries[name])
        command.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
        command.add_argument("--lock", type=Path, required=True, help=cli_help.LOCK)
        command.add_argument("query", help="text in the symbol's name" if name == "search-stock-symbol" else "the symbol's name")
    lookup = commands.add_parser(
        "lookup", help="check whether device models exist in an indexed Crestron Database release"
    )
    lookup.add_argument("models", nargs="+", help="device model names, such as DM-NVX-384")
    lookup_source = lookup.add_mutually_exclusive_group(required=True)
    lookup_source.add_argument("--store", type=Path, help=cli_help.STORE)
    lookup_source.add_argument("--index", type=Path, help="a device name index file from device-refresh, instead of --store")
    lookup.add_argument("--generation", help=GENERATION)
    refresh = commands.add_parser(
        "device-refresh",
        help="index a Crestron Database release's device names, and its pin names (cues) for review",
    )
    cli_help.hide_spellings(refresh, refresh.add_argument(
        "--output", "--out", dest="out", type=Path, required=True,
        help="folder to write the generation's index and cues candidate into",
    ), "--out")
    refresh.add_argument("--pinned-cues", type=Path, help="the pinned device cues JSON to regenerate; without it, discover cues anew")
    refresh_source = refresh.add_mutually_exclusive_group(required=True)
    refresh_source.add_argument("--tree", type=Path, help="an unpacked Crestron Database folder")
    refresh_source.add_argument("--installer", type=Path, help="a Crestron Database installer .exe, unpacked with innoextract")
    refresh_source.add_argument(
        "--from-store", action="store_true", help="use the newest database installers in --store, from simplwin update"
    )
    refresh.add_argument("--device-installer", type=Path, help="Device Database installer overlaid on --installer")
    refresh.add_argument("--installer-version", help="with --from-store, the installer version to use instead of the newest")
    refresh.add_argument("--generation", help="Crestron Database version; defaults to the one in the installer's name")
    refresh.add_argument("--device-database", help="Device Database version; defaults to the one in the installer's name")
    refresh.add_argument("--store", type=Path, help=cli_help.STORE + "; also stages the results there")
    refresh.add_argument(
        "--innoextract",
        help="innoextract executable (default: $SIMPLWIN_INNOEXTRACT, then innoextract on PATH)",
    )
    promote = commands.add_parser(
        "cues-promote",
        help="regenerate the pinned device pin names (cues) from an indexed Crestron Database release",
    )
    promote.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    source = promote.add_mutually_exclusive_group(required=True)
    source.add_argument("--tree", type=Path, help="the unpacked Crestron Database folder of an indexed generation")
    source.add_argument("--from-store", dest="tables", metavar="SNAPSHOT@VERSION", help="import device cues from locked programming tables")
    promote.add_argument("--generation", help=GENERATION)
    promote.add_argument("--pinned-cues", type=Path, help="the pinned device cues JSON to regenerate; without it, discover cues anew")
    promote.add_argument("--program", type=Path, action="append", default=[], help="also pin the SmCs this .smw uses")
    promote.add_argument("--output", type=Path, help="cue JSON export (required with --tree)")
    change = commands.add_parser("classify-change", help="classify how a module changed between two stored versions")
    change.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    change.add_argument("--before-asset", required=True, help="asset ID of the earlier module")
    change.add_argument("--before-version", required=True, help="asset version of the earlier module")
    change.add_argument("--after-asset", required=True, help="asset ID of the later module")
    change.add_argument("--after-version", required=True, help="asset version of the later module")
    return root


def _lookup(args: argparse.Namespace) -> dict[str, Any]:
    from .device_generation import lookup_in_index_file, lookup_in_store

    if args.index is not None:
        return lookup_in_index_file(args.index, args.models)
    return lookup_in_store(AssetStore(args.store, read_only=True), args.models, generation=args.generation)


def _device_refresh(args: argparse.Namespace) -> dict[str, Any]:
    from .device_generation import INSTALLER_ASSET, refresh_generation, select_store_installers

    store = AssetStore(args.store) if args.store is not None else None
    installer = args.installer
    device_installer = args.device_installer
    generation = args.generation
    device_database = args.device_database
    names: dict[str, str] = {}
    if args.from_store:
        if store is None:
            raise SystemExit("--from-store needs --store")
        if not any(a.asset_id == INSTALLER_ASSET for a in store.list_assets()):
            raise SystemExit(f"no {INSTALLER_ASSET} asset in the store; acquire one with `assets update-candidate`")
        control, device = select_store_installers(store, args.installer_version)
        installer = Path(store.blob_path(control.sha256))
        device_installer = Path(store.blob_path(device.sha256))
        generation = generation or control.version
        device_database = device_database or device.version
        names = {
            "installer_name": Path(control.logical_path).name,
            "device_installer_name": Path(device.logical_path).name,
        }
    return refresh_generation(
        out_dir=args.out,
        pinned_cues=args.pinned_cues,
        tree=args.tree,
        installer=installer,
        device_installer=device_installer,
        generation=generation,
        device_database=device_database,
        store=store,
        innoextract=args.innoextract,
        **names,
    )


def _cues_promote(args: argparse.Namespace) -> dict[str, Any]:
    from smw_parser.parse_smw import Program
    from smw_parser.pin_names import PinNameResolver

    from .device_generation import (
        DeviceGenerationError,
        _read_bounded,
        discover_cues,
        dump_cues,
        find_generation_files,
        load_name_index,
        promote_cues,
    )

    if args.tables:
        from simplwin_project.native_intake import parse_selector
        from .device_cues import import_device_cues

        if args.output or args.generation or args.program or args.pinned_cues:
            raise DeviceGenerationError("--from-store takes only the store and validated tables snapshot")
        store = AssetStore(args.store)
        snapshot = import_device_cues(store, store.get_snapshot(*parse_selector(args.tables, "--from-store")))
        if snapshot is None:
            raise DeviceGenerationError("programming tables snapshot lacks symlib.tio")
        return {"snapshot_id": snapshot.snapshot_id, "version": snapshot.version, "sha256": snapshot.assets[0].sha256}
    if args.output is None:
        raise DeviceGenerationError("--tree requires --output")
    index, provenance = load_name_index(AssetStore(args.store, read_only=True), args.generation)
    record = index["generation"]
    symlib_path = find_generation_files(args.tree)["symlib"]
    symlib = _read_bounded(symlib_path)  # type: ignore[arg-type]
    locked = (record.get("source_files") or {}).get("symlib.tio")
    if hashlib.sha256(symlib).hexdigest() != locked:
        raise DeviceGenerationError(
            f"tree symlib.tio is not the one indexed for generation {record['crestron_database']}"
        )
    programs = {str(path): PinNameResolver.needed_smcs(Program.load(path)) for path in args.program}
    requested = {smc for smcs in programs.values() for smc in smcs}
    if args.pinned_cues is None:
        document = discover_cues(symlib, record["crestron_database"], record.get("device_database"))
        for smc in requested:
            entry = document["symbols"].get(str(smc))
            if entry is None or "refusal" in entry:
                raise DeviceGenerationError(f"generation cannot regenerate SmC {smc}")
        report = {"schema_version": "simplwin.device-cues-promotion/v1", "symbols": len(document["symbols"])}
    else:
        pinned = json.loads(args.pinned_cues.read_text(encoding="utf-8-sig"))
        document, report = promote_cues(
            symlib, pinned, generation=record["crestron_database"], device_database=record.get("device_database"),
            add_smcs=requested,
        )
    payload = dump_cues(document)
    args.output.write_bytes(payload)
    return {
        **report,
        "name_index": provenance["asset"],
        "programs": {path: len(smcs) for path, smcs in programs.items()},
        "output": {"path": str(args.output), "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)},
    }


def _library_source(args):
    from .library_sources import edit_sources, inspect_import_store, read_sources, source_entry, sources_path, sync_source

    action = args.source_action
    if args.store is None and (action == "sync" or not (args.sources or os.environ.get("SIMPLWIN_LIBRARY_SOURCES"))):
        raise ValueError("--store is required")
    path = sources_path(args.store, args.sources)
    if action in {"add", "remove", "update"}:
        fields = {key: value for key, value in vars(args).items()
                  if key in {"kind", "location", "origin", "library_id", "subdir", "credential", "commit"} and value is not None}
        return _print(edit_sources(path, action, args.name, fields=fields, ref=getattr(args, "ref", None),
                                   allow_hosts=getattr(args, "allow_host", [])))
    doc = read_sources(path)
    if action == "list":
        return _print({**doc, "sources": {name: source_entry(doc, name) for name in sorted(doc["sources"])}})
    if action == "show":
        return _print({"name": args.name, **source_entry(doc, args.name)})

    def sync(name):
        store = inspect_import_store(args.store, args.plan)
        return sync_source(store, doc, name, plan=args.plan, publish_to=args.store)

    if not args.all:
        return _print(sync(args.name))
    results = {}
    failed = False
    for name in sorted(doc["sources"]):
        try:
            results[name] = sync(name)
        except (OSError, ValueError, RuntimeError) as exc:
            results[name] = {"action": "refused", "detail": str(exc)}
            failed = True
    _print({"success": not failed, "sources": results})
    return 2 if failed else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command in {"library", "library-import", "library-source"}:
        try:
            if args.command == "library-source":
                return _library_source(args)
            if args.command == "library":
                from smw_parser.bounded_io import read_bounded
                from .library import query_library

                if args.request:
                    if args.query or args.list or args.kind or args.library or args.offset or args.expected_sha256 or args.limit != 20:
                        raise ValueError("--request cannot be combined with search options")
                    request = json.loads(read_bounded(args.request, maximum=64 * 1024))
                elif args.list:
                    if args.query or args.kind or args.library or args.offset or args.expected_sha256:
                        raise ValueError("--list cannot be combined with search options")
                    request = {"action": "libraries"}
                else:
                    libraries = []
                    for name in args.library:
                        if "@" not in name:
                            raise ValueError("--library requires library-id@version")
                        library_id, version = name.rsplit("@", 1)
                        libraries.append({"library_id": library_id, "version": version})
                    request = {"action": "search", "query": args.query, "kinds": args.kind,
                               "libraries": libraries or None, "limit": args.limit, "offset": args.offset,
                               "expected_sha256": args.expected_sha256}
                if not isinstance(request, dict):
                    raise ValueError("library request must be an object")
                return _print(query_library(AssetStore(args.store, read_only=True), request))
            from .library_ingest import import_library, import_library_archive

            from .library_sources import inspect_import_store, read_sources, sources_path

            if not args.git and any((args.commit, args.subdir, args.credential)):
                raise ValueError("--commit, --subdir and --credential require --git")
            store = inspect_import_store(args.store, args.plan)
            options = dict(
                library_id=args.library_id, version=args.version, origin=args.origin, source_uri=args.source_uri,
                generation=args.generation, device_database=args.device_database, plan=args.plan, publish_to=args.store,
                ir_control_entries=args.ir_control_entries, ir_control_properties=args.ir_control_properties,
                workers=None,
            )
            if args.git:
                from .library_git import import_library_git

                hosts = read_sources(sources_path(args.store, args.sources))["allowed_hosts"]
                return _print(import_library_git(store, args.git, commit=args.commit, hosts=hosts,
                                                 credential=args.credential, subdir=args.subdir, **options))
            if args.archive:
                return _print(import_library_archive(store, args.archive, **options))
            return _print(import_library(store, args.tree, **options))
        except (OSError, ValueError, RuntimeError) as exc:
            print(json.dumps({"success": False, "refusal": "component-library", "detail": str(exc)}), file=sys.stderr)
            return 2
    if args.command == "scan-module":
        return _print(
            {
                "schema_version": "simplwin.module-interface/v1",
                **scan_module_source(args.path).to_dict(),
            }
        )
    if args.command in ("search", "resolve"):
        resolver = CatalogResolver(AssetStore(args.store), ProjectLock.load(args.lock))
        if args.command == "search":
            return _print(
                {
                    "schema_version": "simplwin.catalog-search/v1",
                    "query": args.query,
                    "results": [item.to_dict() for item in resolver.search_modules(args.query)],
                    "donor_program_consulted": False,
                }
            )
        return _print(resolver.resolve_module(args.query, version=args.version).to_dict())
    if args.command in ("lookup", "device-refresh", "cues-promote"):
        handler = {"lookup": _lookup, "device-refresh": _device_refresh, "cues-promote": _cues_promote}
        try:
            return _print(handler[args.command](args))
        except (ValueError, RuntimeError, OSError) as exc:
            print(json.dumps({"success": False, "refusal": "device-generation", "detail": str(exc)}), file=sys.stderr)
            return 2
    if args.command == "classify-change":
        return _print(
            classify_module_change(
                AssetStore(args.store),
                before_asset_id=args.before_asset,
                before_version=args.before_version,
                after_asset_id=args.after_asset,
                after_version=args.after_version,
            ).to_dict()
        )
    stock_resolver = StockSymbolCatalogResolver(AssetStore(args.store), ProjectLock.load(args.lock))
    if args.command == "search-stock-symbol":
        return _print(
            {
                "schema_version": "simplwin.stock-symbol-search/v1",
                "query": args.query,
                "results": [item.to_dict() for item in stock_resolver.search(args.query)],
                "donor_program_consulted": False,
            }
        )
    if args.command == "resolve-stock-symbol":
        return _print(stock_resolver.resolve(args.query).to_dict())
    raise AssertionError(args.command)


def _print(value: Any) -> int:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
    return 0
