from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re

from simpl_compiler.dataset import snapshot as stamps
from simpl_compiler.table_route.splus_reuse import include_stamp
from simplwin_assets import AssetStore, canonical_json
from simplwin_toolchain.installed_generation import MAX_INSTALL_FILE_BYTES, MAX_REGISTRY_BYTES, tio_release
from simplwin_toolchain.registry import parse_registry
from smw_parser.bounded_io import read_bounded

from .adopt import _gates
from .ide_archive import filename, folder_index, installed_ide


def _read(path: Path, maximum: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"installation input must be a regular non-symlink file: {path.name}")
    return read_bounded(path, maximum=maximum)


def _database_versions(payload: bytes) -> dict[str, str]:
    encoding = "utf-16" if payload.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    registry = parse_registry(payload.decode(encoding).replace("\r\n", "\n"))
    if registry.preamble.splitlines()[:1] != ["Windows Registry Editor Version 5.00"]:
        raise ValueError("expected databases.reg (Registry Editor 5 export)")
    versions = {}
    databases = (("Crestron Database", stamps.CRESTRON_DATABASE_KEY), ("Device Database", stamps.DEVICE_DATABASE_KEY))
    for database, field in databases:
        observed = set()
        for view in ("", "WOW6432Node\\"):
            key = "HKEY_LOCAL_MACHINE\\SOFTWARE\\" + view + "Crestron Electronics Inc.\\" + database
            sections = registry.find_all(key)
            if not sections:
                continue
            values = [line.strip() for section in sections for line in section.body
                      if re.match(r'^\s*"Version"\s*=', line, re.IGNORECASE)]
            if len(sections) != 1 or len(values) != 1:
                raise ValueError(f"{database} registry key must have one string Version")
            match = re.fullmatch(r'"Version"\s*=\s*"([0-9.]+)"', values[0], re.IGNORECASE)
            if not match:
                raise ValueError(f"{database} Version must be a dotted numeric string")
            observed.add(stamps.installation_version(match[1], field))
        if len(observed) != 1:
            raise ValueError(f"{database} Version is missing or conflicts across registry views")
        versions[field] = observed.pop()
    return versions


def declare_installation(store_root, tables, *, ide: Path, registry: Path, include_version_file: Path,
                         programming: Path, symbol_snippets: list[str], device_snippets: list[str], gates: dict) -> dict:
    gates = _gates(gates)
    store = AssetStore(store_root, read_only=False)
    base = store.get_snapshot(*tables)
    dataset = stamps.DatasetSnapshot(store, base)
    executable = installed_ide({ide.name.casefold(): ide})
    if not executable:
        raise ValueError("--ide must name the installed SIMPL Windows application")
    registry_bytes = _read(registry, MAX_REGISTRY_BYTES)
    version_bytes = _read(include_version_file, 1024 * 1024)
    include = include_stamp([(include_version_file.name, version_bytes)])
    if not include:
        raise ValueError("--include-version-file must name the installed include version file with its stamp")
    versions = {
        **_database_versions(registry_bytes),
        stamps.ARCHIVE_WRITER_VERSION_KEY: stamps.installation_version(
            executable.writer_version, stamps.ARCHIVE_WRITER_VERSION_KEY),
        stamps.SOURCE_ENVIRONMENT_VERSION_KEY: stamps.installation_version(
            executable.source_environment, stamps.SOURCE_ENVIRONMENT_VERSION_KEY),
        stamps.INCLUDE_DAT_VERSION_KEY: stamps.installation_version(include, stamps.INCLUDE_DAT_VERSION_KEY),
    }
    provenance = {
        "base-tables-sha256": dataset.snapshot_sha256,
        "ide-executable-sha256": executable.sha256,
        "database-registry-sha256": sha256(registry_bytes).hexdigest(),
        "include-version-file-sha256": sha256(version_bytes).hexdigest(),
    }
    installed = folder_index(programming)
    tables_by_name = {Path(asset.logical_path).name.casefold(): asset.sha256
                      for asset in (dataset.asset(role) for role in dataset.roles())}
    snippets = []
    scanned = {}
    for group, names in (("symbol", symbol_snippets), ("device", device_snippets)):
        entries = []
        for index, name in enumerate(names, 1):
            key = filename(name).casefold()
            if key not in installed:
                raise ValueError(f"missing installed {group} snippet: {name}")
            if key not in scanned:
                data = _read(installed[key], MAX_INSTALL_FILE_BYTES)
                digest = sha256(data).hexdigest()
                if key in tables_by_name and tables_by_name[key] != digest:
                    raise ValueError(f"installed snippet differs from its locked table: {name}")
                scanned[key] = tio_release(data), digest
            release, digest = scanned[key]
            entries.append([name, release])
            provenance[f"{group}-snippet-{index}-sha256"] = digest
        snippets.append(entries)
    stamps.snippet_entries(snippets)
    versions[stamps.SNIPPET_LISTS_KEY] = json.dumps(snippets, separators=(",", ":"))
    identity = sha256(canonical_json([versions, provenance])).hexdigest()
    compatibility = dict(base.compatibility)
    compatibility.pop(stamps.BOOT_DEVICE_DATABASE_KEY, None)
    declared = replace(base, snapshot_id=f"installed/tables/{identity}", compatibility={**compatibility, **versions},
                       validation={**base.validation, **provenance})
    store.create_snapshot(declared)
    store.mark_validated(declared.snapshot_id, declared.version, gates)
    return {"tables": f"{declared.snapshot_id}@{declared.version}", "versions": versions, "provenance": provenance}
