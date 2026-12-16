import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

from simplwin_clz.open_compiler import OpenCompileError, discover_open_toolchain

# The first Roslyn start on a cold machine is slow.
_ROSLYN_SECONDS = 60


def prerequisites():
    if not (3, 12) <= sys.version_info[:2] < (3, 14):
        raise ValueError(f"Python {sys.version.split()[0]}: install Python 3.12 or 3.13 and reinstall the wheel in its venv")
    try:
        compiler = discover_open_toolchain()
    except OpenCompileError as exc:
        remedy = ("install the Microsoft.NETFramework.ReferenceAssemblies.net472 reference pack"
                  if exc.code == "SWOC203" else "install the .NET SDK with Roslyn (tested with .NET 8)")
        raise ValueError(f"{exc}. {remedy}") from exc
    try:
        check = subprocess.run([str(compiler.dotnet_exe), str(compiler.csc_dll), "-version"],
                               capture_output=True, text=True, timeout=_ROSLYN_SECONDS, check=True,
                               env={**os.environ, "DOTNET_CLI_TELEMETRY_OPTOUT": "1"})
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"Roslyn {compiler.csc_dll} gave no answer in {_ROSLYN_SECONDS} s; run the command again") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"cannot run Roslyn {compiler.csc_dll} with {compiler.dotnet_exe}; repair the .NET SDK") from exc
    return {"python": sys.version.split()[0], "dotnet": str(compiler.dotnet_exe), "roslyn": check.stdout.strip(),
            "net472_references": str(compiler.reference_dir)}


def check_local(store_root, *, as_json=False):
    from simpl_compiler.dataset.snapshot import DatasetSnapshot
    from simpl_compiler.splus_managed import CompactFrameworkError, compact_references
    from simplwin_assets import AssetStore
    from simplwin_assets.store import AssetStoreError
    from smw_parser.bounded_io import read_verified
    from .native_intake import parse_selector
    from simplwin_catalog.installed_library import installed_library
    from .ide_archive import folder_index, listing_formats
    from .setup import compile_reference_status, installation_path, selected_installation

    problems = []
    report = {"store": str(store_root), "problems": problems}
    try:
        report.update(prerequisites())
    except ValueError as exc:
        problems.append(str(exc))
    try:
        compact_references()
    except CompactFrameworkError as exc:
        compact_ready = False
        report["netcf35_references"] = str(exc)
    else:
        compact_ready = True
        report["netcf35_references"] = "ready for 3-Series SIMPL+ compilation"
    try:
        selected = selected_installation(store_root)
        store = AssetStore(store_root, read_only=True)
        tables = parse_selector(selected["tables"], "tables")
        DatasetSnapshot.open(store.root, *tables)
        try:
            ide = installation_path(store_root, selected, selected.get("ide"))
            listing_formats(folder_index(ide.parent) if ide.parent.is_dir() else {})
        except (OSError, ValueError) as exc:
            problems.append(f"{str(exc).rstrip('.')}. Check the SIMPL folder and rerun simplwin setup.")
        with installed_library(store.root, tables) as library:
            if library is None:
                files = selected.get("table_files")
                symlib = files.get("symlib") if isinstance(files, dict) else None
                tree = installation_path(store_root, selected, symlib).parent.parent if symlib else Path("/path/to/Cresdb")
                command = ["simplwin", "catalog", "library-import", "--store", str(store.root), "--tree", str(tree),
                           "--library-id", "crestron-official-modules", "--origin", "official", "--version", tables[1]]
                problems.append("No official-module index matches the installed tables. Run " + shlex.join(command))
        runtime = parse_selector(selected["runtime"], "runtime")
        if not store.validation_report(*runtime):
            raise ValueError(f"missing validation for {selected['runtime']}")
        assemblies = {}
        version = b""
        for ref in store.get_snapshot(*runtime).assets:
            asset = store.get_asset(ref.asset_id, ref.version)
            data = read_verified(store.blob_path(asset.sha256), expected_bytes=asset.size, expected_sha256=ref.sha256)
            name = Path(asset.logical_path).name
            if name.casefold() == "version.ini":
                version = data
            elif name.casefold().endswith((".dll", ".exe")):
                assemblies[name] = data
        report.update(compile_reference_status(version, assemblies.keys(), assemblies.items()))
        report.update(tables=selected["tables"], runtime=selected["runtime"])
        if isinstance(selected.get("generation"), dict):
            report["crestron_generation"] = selected["generation"].get("id")
    except (OSError, ValueError, AssetStoreError) as exc:
        problems.append(f"{exc}. Restore the store or rerun simplwin setup.")
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        for key, value in report.items():
            if key != "problems":
                print(f"{key}: {value}")
        for problem in problems:
            print(f"FAIL  {problem}", file=sys.stderr)
        if not problems and compact_ready:
            print("Ready for local adoption and native build.")
        elif not problems:
            print("Ready for local adoption and builds that do not compile SIMPL+ for 3-Series.")
    return 1 if problems else 0
