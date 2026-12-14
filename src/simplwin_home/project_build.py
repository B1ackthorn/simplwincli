from __future__ import annotations

from dataclasses import dataclass
import ctypes
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping
import xml.etree.ElementTree as ET
import zipfile

from simplwin_assets import AssetStore, canonical_json
from simplwin_assets.models import require_logical_path
from simplwin_fsio import canonical_directory, publish_new, sync_dir
from simplwin_project import ProjectManifest, load_locked_project

from .generated_metadata import (
    HomeMetadataError,
    generate_home_dat,
    validate_home_source_metadata,
)
from simplwin_clz.assembly_safety import AssemblyInput, read_assembly_declarations, read_attribute_surface

from .extension import extension_packages
from .layout import EXTENSION_TARGET, HomeNames, home_names
from .package import HomePackageError, build_home_pkg, embedded_driver_resource


HOME_PROFILE_SCHEMA = "simplwin.home-package-profile/v1"
HOME_RESULT_SCHEMA = "simplwin.home-project-result/v1"
MAX_PROFILE_BYTES = 128 * 1024
MAX_SOURCE_FILES = 256
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_ASSET_BYTES = 128 * 1024 * 1024
COMPILE_TARGETS = "PrepareResources;Compile"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")


class LockedHomeBuildError(ValueError):
    pass


@dataclass(frozen=True)
class HomeProjectBuildResult:
    report: dict[str, Any]
    output_directory: Path


def _hash(path: Path, maximum: int = MAX_ASSET_BYTES) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
        raise LockedHomeBuildError(f"build input is unavailable or oversized: {path.name}")
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_path(value: object) -> str:
    if not isinstance(value, str) or "\\" in value or any(ord(ch) < 32 for ch in value):
        raise LockedHomeBuildError("profile path is unsafe")
    try:
        require_logical_path(value)
    except ValueError as exc:
        raise LockedHomeBuildError("profile path is unsafe") from exc
    if any(part in {"", ".", ".."} for part in value.split("/")):
        raise LockedHomeBuildError("profile path is unsafe")
    return value


def _exact(value: object, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise LockedHomeBuildError(f"{label} has unsupported fields")
    return value


def _ref(value: object) -> tuple[str, str, str]:
    item = _exact(value, {"asset_id", "version", "sha256"}, "asset reference")
    if not isinstance(item["asset_id"], str) or not isinstance(item["version"], str) or not isinstance(item["sha256"], str) or not _DIGEST.fullmatch(item["sha256"]):
        raise LockedHomeBuildError("asset reference identity is invalid")
    return item["asset_id"], item["version"], item["sha256"]


def discover_home_toolchain(dotnet_exe: str | Path) -> dict[str, str]:
    raw = str(dotnet_exe)
    located = shutil.which(raw) if "/" not in raw else raw
    if not located:
        raise LockedHomeBuildError("explicit dotnet executable is unavailable")
    dotnet = Path(located).expanduser().resolve(strict=True)
    if not dotnet.is_file() or not os.access(dotnet, os.X_OK):
        raise LockedHomeBuildError("dotnet executable is unavailable")
    result = _run([str(dotnet), "--version"], dotnet.parent, _base_environment(dotnet.parent), 30, "dotnet version")
    version = result.strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?", version):
        raise LockedHomeBuildError("dotnet version is invalid")
    csc = dotnet.parent / "sdk" / version / "Roslyn" / "bincore" / "csc.dll"
    sdk = dotnet.parent / "sdk" / version
    runtimes = sorted((dotnet.parent / "shared" / "Microsoft.NETCore.App").iterdir())
    fxrs = sorted((dotnet.parent / "host" / "fxr").iterdir())
    if len(runtimes) != 1 or len(fxrs) != 1 or runtimes[0].name != fxrs[0].name:
        raise LockedHomeBuildError("Home profile requires one matching installed .NET runtime and hostfxr")
    return {
        "version": version,
        "dotnet_sha256": _hash(dotnet),
        "csc_sha256": _hash(csc),
        "sdk_tree_sha256": _tree_hash(sdk),
        "runtime_version": runtimes[0].name,
        "runtime_tree_sha256": _tree_hash(runtimes[0]),
        "hostfxr_tree_sha256": _tree_hash(fxrs[0]),
    }


def _tree_hash(root: Path) -> str:
    if root.is_symlink() or not root.is_dir():
        raise LockedHomeBuildError("installed .NET tree is unavailable")
    files = sorted(path for path in root.rglob("*") if path.is_file())
    if not files or len(files) > 20_000:
        raise LockedHomeBuildError("installed .NET tree exceeds bounded file count")
    tree = sha256(b"simplwin.home-sdk-tree/v1\0")
    total = 0
    for path in files:
        if path.is_symlink():
            raise LockedHomeBuildError("installed .NET tree contains a symlink")
        total += path.stat().st_size
        if total > 1024 * 1024 * 1024:
            raise LockedHomeBuildError("installed .NET tree exceeds bounded size")
        tree.update(path.relative_to(root).as_posix().encode("utf-8"))
        tree.update(b"\0")
        tree.update(bytes.fromhex(_hash(path, maximum=1024 * 1024 * 1024)))
    return tree.hexdigest()


def _base_environment(dotnet_root: Path) -> dict[str, str]:
    return {
        "PATH": f"{dotnet_root}:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "DOTNET_ROOT": str(dotnet_root),
        "DOTNET_MULTILEVEL_LOOKUP": "0",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "1",
    }


def _read_asset(context, reference: tuple[str, str, str], expected_kind: str) -> bytes:
    asset_id, version, digest = reference
    key = (asset_id, version)
    descriptor = context.descriptors.get(key)
    blob = context.blobs.get(key)
    if descriptor is None or blob is None or descriptor.sha256 != digest or descriptor.kind != expected_kind:
        raise LockedHomeBuildError(f"locked {expected_kind} asset is absent or mismatched: {asset_id}")
    if descriptor.size <= 0 or descriptor.size > MAX_ASSET_BYTES or _hash(blob) != digest:
        raise LockedHomeBuildError(f"locked asset bytes drifted: {asset_id}")
    payload = blob.read_bytes()
    if len(payload) != descriptor.size or sha256(payload).hexdigest() != digest:
        raise LockedHomeBuildError(f"locked asset changed during read: {asset_id}")
    return payload


def _profile(context) -> tuple[dict[str, Any], dict[str, str]]:
    snapshot = context.snapshots.get("home-package")
    if snapshot is None:
        raise LockedHomeBuildError("home-package snapshot is required")
    profiles = [ref for ref in snapshot.assets if context.descriptors[(ref.asset_id, ref.version)].kind == "home-package-profile"]
    if len(profiles) != 1:
        raise LockedHomeBuildError("home-package snapshot requires exactly one profile")
    ref = profiles[0]
    raw = _read_asset(context, (ref.asset_id, ref.version, ref.sha256), "home-package-profile")
    if len(raw) > MAX_PROFILE_BYTES:
        raise LockedHomeBuildError("Home profile exceeds size limit")
    try:
        profile = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise LockedHomeBuildError("Home profile is invalid JSON") from exc
    _exact(profile, {"schema_version", "target_profile", "project_file", "metadata_file", "ui_file", "translations_file", "assembly_name", "toolchain", "nuget_packages", "materialized_assets", "members"}, "Home profile")
    if profile["schema_version"] != HOME_PROFILE_SCHEMA or profile["target_profile"] != context.lock.target_profile or profile["assembly_name"] != home_names().driver:
        raise LockedHomeBuildError("unsupported Home profile or target")
    for field in ("project_file", "metadata_file", "ui_file", "translations_file"):
        profile[field] = _safe_path(profile[field])
        if profile[field] not in context.sources:
            raise LockedHomeBuildError(f"profile {field} is outside locked sources")
    _exact(profile["toolchain"], {"version", "dotnet_sha256", "csc_sha256", "sdk_tree_sha256", "runtime_version", "runtime_tree_sha256", "hostfxr_tree_sha256"}, "toolchain")
    if not all(isinstance(profile["toolchain"][key], str) for key in profile["toolchain"]):
        raise LockedHomeBuildError("toolchain profile is malformed")
    if not isinstance(profile["nuget_packages"], list) or not isinstance(profile["materialized_assets"], list) or not isinstance(profile["members"], list):
        raise LockedHomeBuildError("Home profile lists are malformed")
    if not 1 <= len(profile["nuget_packages"]) <= 32 or len(profile["materialized_assets"]) > 8 or len(profile["members"]) != len(home_names().members):
        raise LockedHomeBuildError("Home profile exceeds bounded input counts")
    closure = {(ref.asset_id, ref.version, ref.sha256)}
    packages = set()
    for package in profile["nuget_packages"]:
        _exact(package, {"package_id", "package_version", "asset_id", "version", "sha256"}, "NuGet package")
        package_id = package["package_id"]
        package_version = package["package_version"]
        if not isinstance(package_id, str) or not _ID.fullmatch(package_id) or not isinstance(package_version, str) or not _ID.fullmatch(package_version):
            raise LockedHomeBuildError("NuGet package identity is invalid")
        pair = (package_id.casefold(), package_version.casefold())
        if pair in packages:
            raise LockedHomeBuildError("NuGet package identity repeats")
        packages.add(pair)
        asset = _ref({key: package[key] for key in ("asset_id", "version", "sha256")})
        _read_asset(context, asset, "nuget-package")
        closure.add(asset)
    for item in profile["materialized_assets"]:
        _exact(item, {"target_path", "asset_id", "version", "sha256"}, "materialized asset")
        item["target_path"] = _safe_path(item["target_path"])
        asset = _ref({key: item[key] for key in ("asset_id", "version", "sha256")})
        _read_asset(context, asset, "home-build-input")
        closure.add(asset)
    names = []
    generated = None
    for item in profile["members"]:
        if not isinstance(item, dict) or item.get("source") not in {"build", "source", "asset", "nuget", "generated"}:
            raise LockedHomeBuildError("Home member source is unsupported")
        kind = item["source"]
        keys = {"filename", "source", "path"} if kind in {"build", "source"} else {"filename", "source", "asset_id", "version", "sha256"} if kind == "asset" else {"filename", "source", "pins"} if kind == "generated" else {"filename", "source", "package_id", "package_version", "path"}
        _exact(item, keys, "Home member")
        name = _safe_path(item["filename"])
        names.append(name)
        if kind in {"build", "source", "nuget"}:
            item["path"] = _safe_path(item["path"])
        if kind == "source" and item["path"] not in context.sources:
            raise LockedHomeBuildError(f"package source is outside locked sources: {name}")
        if kind == "asset":
            asset = _ref({key: item[key] for key in ("asset_id", "version", "sha256")})
            _read_asset(context, asset, "home-package-carriage")
            closure.add(asset)
        if kind == "nuget" and (item["package_id"].casefold(), item["package_version"].casefold()) not in packages:
            raise LockedHomeBuildError("package member names an unlocked NuGet package")
        if kind == "generated":
            if name != home_names().driver_dat or generated is not None:
                raise LockedHomeBuildError("only the Home driver .dat is generated, and only once")
            generated = item
    if tuple(names) != home_names().members:
        raise LockedHomeBuildError("Home member list disagrees with bounded layout")
    all_snapshot = {(ref.asset_id, ref.version, ref.sha256) for ref in snapshot.assets}
    if closure != all_snapshot or len(all_snapshot) != len(snapshot.assets):
        raise LockedHomeBuildError("Home profile and snapshot asset closure disagree")
    return profile, {"asset_id": ref.asset_id, "version": ref.version, "sha256": ref.sha256}


def _extension_profile(context) -> tuple[dict[str, Any], dict[str, str], HomeNames]:
    filename = "home-package.json"
    path = context.sources.get(filename)
    if path is None or path.stat().st_size > MAX_PROFILE_BYTES:
        raise LockedHomeBuildError("standalone Home extension requires a locked home-package.json")
    raw = path.read_bytes()
    digest = sha256(raw).hexdigest()
    if digest != context.lock.source_digests[filename]:
        raise LockedHomeBuildError("Home package manifest changed during build")
    fields = {"schema_version", "assembly_name", "sdk_version", "project_file", "metadata_file",
              "ui_file", "translations_file", "pins"}
    profile = _exact(json.loads(raw, object_pairs_hook=_unique_pairs), fields, "extension package manifest")
    if profile["schema_version"] != "simplwin.home-extension/v1":
        raise LockedHomeBuildError("unsupported extension package manifest")
    layout = HomeNames.extension(profile["assembly_name"])
    for field in ("project_file", "metadata_file", "ui_file", "translations_file"):
        if _safe_path(profile[field]) not in context.sources:
            raise LockedHomeBuildError(f"extension {field} is outside locked sources")
    directory = PurePosixPath(profile["project_file"]).parent
    if PurePosixPath(profile["metadata_file"]) != directory / layout.metadata_source:
        raise LockedHomeBuildError("extension metadata must be the assembly's project resource")
    resources = {filename, str(directory / "packages.lock.json"), profile["project_file"],
                 profile["ui_file"], profile["translations_file"], profile["metadata_file"]}
    if any(path not in resources and not path.endswith(".cs") for path in context.sources):
        raise LockedHomeBuildError("standalone extension has an unsupported project input")
    profile["members"] = [
        {"filename": layout.driver_dll, "source": "build", "path": str(directory / "obj/Release/net472" / layout.driver_dll)},
        {"filename": layout.driver_dat, "source": "generated", "pins": profile["pins"]},
        {"filename": f"uidefinitions/{layout.driver}.xml", "source": "source", "path": profile["ui_file"]},
        {"filename": "translations/en-US.json", "source": "source", "path": profile["translations_file"]},
    ]
    profile["materialized_assets"] = []
    profile["nuget_packages"] = extension_packages(context.manifest)
    return profile, {"source": filename, "sha256": digest}, layout


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise LockedHomeBuildError(f"Home profile repeats key: {key}")
        result[key] = value
    return result


def _run(command: list[str], cwd: Path, env: Mapping[str, str], timeout: int, label: str) -> str:
    try:
        result = subprocess.run(command, cwd=cwd, env=dict(env), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LockedHomeBuildError(f"{label} did not complete: {exc}") from exc
    if result.returncode:
        raise LockedHomeBuildError(f"{label} failed with exit {result.returncode}: {result.stdout[-4000:]}")
    return result.stdout


# MSBuild uses the nearest of each file at or above the project, and the workspace's parent can be a shared directory.
_SEARCH_STOPS = {
    "Directory.Build.props": b"<Project />\n",
    "Directory.Build.targets": b"<Project />\n",
    "Directory.Packages.props": b"<Project />\n",
    "Directory.Build.rsp": b"",
    ".editorconfig": b"root = true\n",
}


def _stop_upward_search(workspace: Path) -> None:
    for name, content in _SEARCH_STOPS.items():
        with (workspace / name).open("xb") as stream:
            stream.write(content)


def _materialize_source(context, destination: Path) -> None:
    if len(context.sources) > MAX_SOURCE_FILES:
        raise LockedHomeBuildError("Home source closure exceeds file limit")
    total = 0
    for relative, source in context.sources.items():
        if PurePosixPath(relative).name == "global.json":
            raise LockedHomeBuildError("Home source cannot override the locked SDK selection")
        if relative.startswith("obj/") or "/obj/" in relative or relative.startswith("bin/") or "/bin/" in relative:
            raise LockedHomeBuildError("locked sources must not contain build output")
        total += source.stat().st_size
        if total > MAX_SOURCE_BYTES:
            raise LockedHomeBuildError("Home source closure exceeds byte limit")
        target = destination.joinpath(*PurePosixPath(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as input_stream, target.open("xb") as output_stream:
            shutil.copyfileobj(input_stream, output_stream)
        if _hash(target, maximum=MAX_SOURCE_BYTES) != context.lock.source_digests[relative]:
            raise LockedHomeBuildError(f"locked source changed during staging: {relative}")


def _check_project_sources(context, project_file: str, names: HomeNames) -> None:
    root = context.project_root
    pending = [project_file]
    seen = set()
    while pending:
        relative_project = pending.pop()
        if relative_project in seen:
            continue
        seen.add(relative_project)
        if len(seen) > 12 or relative_project not in context.sources:
            raise LockedHomeBuildError("Home project graph is incomplete or oversized")
        project = root.joinpath(*PurePosixPath(relative_project).parts)
        try:
            xml = ET.fromstring(project.read_bytes())
        except ET.ParseError as exc:
            raise LockedHomeBuildError("Home project XML is invalid") from exc
        _check_msbuild_xml(xml, names)
        _check_import_closure(xml, project, context, set(), names)
        if xml.attrib.get("Sdk") != "Microsoft.NET.Sdk":
            raise LockedHomeBuildError("Home project uses an unsupported SDK")
        project_dir = project.parent
        for reference in xml.findall("./ItemGroup/ProjectReference"):
            path = reference.attrib.get("Include", "").replace("\\", "/")
            target = (project_dir / path).resolve(strict=True)
            if root not in target.parents or target.suffix != ".csproj":
                raise LockedHomeBuildError("Home ProjectReference leaves locked source root")
            pending.append(target.relative_to(root).as_posix())
        lock = project_dir / "packages.lock.json"
        if not lock.is_file() or lock.relative_to(root).as_posix() not in context.sources:
            raise LockedHomeBuildError("Home project NuGet lock is not a locked source")
        for source in project_dir.rglob("*.cs"):
            if any(part in {"obj", "bin"} for part in source.relative_to(project_dir).parts):
                continue
            relative = source.relative_to(root).as_posix()
            if source.is_symlink() or relative not in context.sources:
                raise LockedHomeBuildError(f"unlocked Home C# source: {relative}")
        for extension in ("*.props", "*.targets", "*.resx", "*.json", "*.xml"):
            for source in project_dir.rglob(extension):
                if any(part in {"obj", "bin"} for part in source.relative_to(project_dir).parts):
                    continue
                relative = source.relative_to(root).as_posix()
                if source.is_symlink() or relative not in context.sources:
                    raise LockedHomeBuildError(f"unlocked Home resource or configuration: {relative}")


_EXTENSION_PROPERTIES = frozenset({
    "TargetFramework", "AssemblyName", "RootNamespace", "Deterministic", "RestorePackagesWithLockFile",
    "AssemblyVersion", "FileVersion", "InformationalVersion", "Version", "VersionPrefix", "VersionSuffix",
    "LangVersion", "Nullable", "ImplicitUsings", "WarningLevel", "TreatWarningsAsErrors", "WarningsAsErrors",
    "NoWarn", "AllowUnsafeBlocks", "CheckForOverflowUnderflow", "DefineConstants", "Optimize", "DebugType",
    "DebugSymbols", "OutputType", "PlatformTarget", "Prefer32Bit", "GenerateAssemblyInfo", "AssemblyTitle",
    "Company", "Product", "Authors", "Description", "Copyright", "NeutralLanguage",
})
_EXTENSION_ITEMS = {
    "PackageReference": frozenset({"Include", "Version", "PrivateAssets", "IncludeAssets", "ExcludeAssets"}),
    "EmbeddedResource": frozenset({"Include"}),
    "Reference": frozenset({"Include"}),
}
_EXTENSION_CONDITION = re.compile(r"\s*'\$\((?:OS|Configuration)\)'\s*[=!]=\s*'[A-Za-z0-9_]{0,32}'\s*\Z")
_FRAMEWORK_REFERENCE = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,119}\Z")
# These values become directory and file names under the build output.
_EXTENSION_NAMES = {
    "TargetFramework": re.compile(r"net[0-9]{1,3}(?:\.[0-9]{1,2})?\Z"),
    "AssemblyName": _FRAMEWORK_REFERENCE,
    "RootNamespace": _FRAMEWORK_REFERENCE,
}


def _check_extension_project(root: ET.Element) -> None:
    """Admit only inert properties and references: any other property can redirect an import or a tool path."""

    def refuse(what: str) -> LockedHomeBuildError:
        return LockedHomeBuildError(f"standalone Home extension project does not support {what}")

    def literal(value: str | None, what: str) -> None:
        if value and (any(marker in value for marker in '$%"') or "@(" in value or any(ord(c) < 32 for c in value)):
            raise refuse(f"an expression or quote in {what}")

    def conditioned(element: ET.Element, allowed: frozenset[str] = frozenset()) -> None:
        if not set(element.attrib) <= allowed | {"Condition"}:
            raise refuse(f"these attributes on {element.tag}")
        if "Condition" in element.attrib and not _EXTENSION_CONDITION.match(element.attrib["Condition"]):
            raise refuse(f"this Condition on {element.tag}")

    if root.tag != "Project" or set(root.attrib) != {"Sdk"}:
        raise refuse("a Project element with a namespace or with attributes other than Sdk")
    for group in root:
        conditioned(group)
        if group.tag == "PropertyGroup":
            for item in group:
                if item.tag not in _EXTENSION_PROPERTIES or len(item):
                    raise refuse(f"the property {item.tag}")
                conditioned(item)
                literal(item.text, item.tag)
                pattern = _EXTENSION_NAMES.get(item.tag)
                if pattern is not None and not pattern.match((item.text or "").strip()):
                    raise refuse(f"this value of {item.tag}")
        elif group.tag == "ItemGroup":
            for item in group:
                allowed = _EXTENSION_ITEMS.get(item.tag)
                if allowed is None:
                    raise refuse(f"the item {item.tag}")
                conditioned(item, allowed)
                for name in allowed & set(item.attrib):
                    literal(item.attrib[name], item.tag)
                for metadata in item:
                    if metadata.tag not in allowed - {"Include"} or metadata.attrib or len(metadata):
                        raise refuse(f"the metadata {metadata.tag} on {item.tag}")
                    literal(metadata.text, item.tag)
                if item.tag == "Reference" and not _FRAMEWORK_REFERENCE.match(item.attrib.get("Include", "")):
                    raise refuse("a Reference that is not a framework assembly name")
        else:
            raise refuse(f"the element {group.tag}")


def _check_msbuild_xml(root: ET.Element, names: HomeNames) -> None:
    if names.core is None:
        _check_extension_project(root)
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if names.core is None and tag in {"Import", "Target", "ProjectReference", "Compile"}:
            raise LockedHomeBuildError(f"standalone Home extension does not support {tag}")
        if tag in {"Exec", "UsingTask", "MSBuild"}:
            raise LockedHomeBuildError(f"Home source contains an unsupported MSBuild task: {tag}")
        if tag == "Import" and "$" in element.attrib.get("Project", ""):
            raise LockedHomeBuildError("Home source contains a dynamic import")
        if tag == "Compile" and element.attrib.get("Include") != "$(PackagedCoreGenerated)":
            raise LockedHomeBuildError("Home source contains unsupported explicit Compile items")
        if tag == "EmbeddedResource" and element.attrib.get("Include") != names.metadata_source:
            raise LockedHomeBuildError("Home source contains unsupported embedded resources")
        if tag in {"Resource", "Content"} or (tag == "None" and "Include" in element.attrib):
            raise LockedHomeBuildError("Home source contains unsupported resource items")
        if tag == "Target":
            allowed = {"Error", "GetFileHash", "RemoveDir", "Unzip", "Copy", "GetAssemblyIdentity", "WriteLinesToFile", "ItemGroup", "PropertyGroup"}
            if any(child.tag.rsplit("}", 1)[-1] not in allowed for child in element):
                raise LockedHomeBuildError("Home source contains an unsupported custom build task")


def _check_import_closure(xml: ET.Element, owner: Path, context, seen: set[Path], names: HomeNames) -> None:
    for imported in xml.iter("Import"):
        path = imported.attrib.get("Project", "").replace("\\", "/")
        if not path or "$" in path or any(character in path for character in "*?[]"):
            raise LockedHomeBuildError("Home project has an unsupported import")
        target = (owner.parent / path).resolve(strict=True)
        root = context.project_root
        if root not in target.parents or target.relative_to(root).as_posix() not in context.sources:
            raise LockedHomeBuildError("Home project import is not locked")
        if target in seen:
            continue
        seen.add(target)
        if len(seen) > 16:
            raise LockedHomeBuildError("Home import closure exceeds bound")
        try:
            child = ET.fromstring(target.read_bytes())
        except ET.ParseError as exc:
            raise LockedHomeBuildError("Home project import is invalid XML") from exc
        _check_msbuild_xml(child, names)
        if any(element.tag.rsplit("}", 1)[-1] == "ProjectReference" for element in child.iter()):
            raise LockedHomeBuildError("Home import adds unsupported project references")
        _check_import_closure(child, target, context, seen, names)


def _generate_dat(profile: dict[str, Any], sources: Path, members: Mapping[str, bytes], pins: object) -> tuple[bytes, dict[str, Any]]:
    driver = f"{profile['assembly_name']}.dll"
    if driver not in members:
        raise LockedHomeBuildError("generated metadata requires the freshly compiled driver first in the layout")
    parsed, errors = read_assembly_declarations((AssemblyInput(driver, members[driver]),))
    surfaces, surface_errors = read_attribute_surface((AssemblyInput(driver, members[driver]),))
    if errors or len(parsed) != 1 or surface_errors or len(surfaces) != 1:
        raise LockedHomeBuildError("freshly compiled driver assembly could not be read for generated metadata")
    try:
        return generate_home_dat(
            (sources / profile["metadata_file"]).read_bytes(),
            assembly_name=profile["assembly_name"],
            assembly=parsed[0].assembly,
            types=parsed[0].types,
            bases=surfaces[0].bases,
            attributes=surfaces[0].attributes,
            pins=pins,
        )
    except HomeMetadataError as exc:
        raise LockedHomeBuildError(str(exc)) from exc


def _check_metadata(profile: dict[str, Any], sources: Path, members: Mapping[str, bytes], names: HomeNames | None = None) -> None:
    names = names or home_names()
    raw = (sources / profile["metadata_file"]).read_bytes()
    try:
        general = dict(validate_home_source_metadata(raw).general)
        api_root = json.loads(raw.decode("utf-8-sig"))["CrestronSerialDeviceApi"]
        dat = json.loads(members[names.driver_dat].decode("utf-8-sig"))
    except HomeMetadataError as exc:
        raise LockedHomeBuildError(str(exc)) from exc
    except (KeyError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
        raise LockedHomeBuildError("Home source metadata or locked .dat is invalid") from exc
    for source_key, dat_key in (("Guid", "driverId"), ("Manufacturer", "manufacturer"), ("BaseModel", "baseModel"), ("DriverVersion", "driverVersion"), ("SdkVersion", "sdkVersion"), ("Description", "description"), ("DeviceType", "deviceType"), ("VersionDate", "driverVersionDate"), ("DependencyGroup", "dependencyGroup"), ("SupportedSeries", "supportedSeries"), ("SupportedModels", "supportedModels")):
        if general.get(source_key) != dat.get(dat_key):
            raise LockedHomeBuildError(f"locked .dat diverges from source metadata: {source_key}")
    extension = general["ExtensionDeviceData"]
    if not isinstance(extension, dict) or set(extension) != {"IsExtensionDevice", "IsMediaDevice", "IsMediaSource"} or {key[0].lower() + key[1:]: value for key, value in extension.items()} != dat.get("extensionDeviceData"):
        raise LockedHomeBuildError("locked .dat extension flags diverge from source")
    developer = general["Developer"]
    if not isinstance(developer, dict) or set(developer) != {"Name", "Contact", "Phone", "Email", "Address", "Website"} or developer["Name"] != general["Manufacturer"] or developer["Address"] != "":
        raise LockedHomeBuildError("Home developer metadata is unsupported")
    developer_contact = dat.get("developerContact")
    if not isinstance(developer_contact, dict) or set(developer_contact) != {"company", "contact", "phoneNumber", "email", "website"} or developer_contact["company"] is not None or dat.get("developer") is not None:
        raise LockedHomeBuildError("locked .dat lacks developer contact")
    for source_key, dat_key in (("Contact", "contact"), ("Phone", "phoneNumber"), ("Email", "email"), ("Website", "website")):
        actual = developer_contact.get(dat_key)
        expected = developer[source_key] or None
        if actual != expected:
            raise LockedHomeBuildError(f"locked .dat developer contact diverges: {source_key}")
    if set(api_root["Api"]) != {"Communication"}:
        raise LockedHomeBuildError("Home Api metadata has unsupported fields")
    communication = api_root["Api"]["Communication"]
    fixed = {"CommunicationType": 5, "Protocol": -1, "Baud": -1, "Parity": -1, "HwHandshake": -1, "SwHandshake": -1, "DataBits": 0, "StopBits": -1, "Port": 80, "EnableAutoPolling": True, "EnableAutoReconnect": False, "TimeBetweenCommands": 250, "ResponseTimeout": 3000, "WaitForResponse": False, "IpProtocol": 0, "IsUserAdjustable": False, "IsSecure": False, "UserAdjustableProperties": [], "DeviceId": 0, "Authentication": {"Type": "None", "Required": False}}
    if communication != fixed:
        raise LockedHomeBuildError("Home communication metadata is outside supported profile")
    carriage_communication = dat.get("communication")
    if not isinstance(carriage_communication, dict) or carriage_communication.get("type") != "Cloud" or carriage_communication.get("secure") is not False or carriage_communication.get("adjustable") is not False or carriage_communication.get("adjustableProperties") != [] or carriage_communication.get("authentication") != {"type": "None", "required": False}:
        raise LockedHomeBuildError("locked .dat communication diverges from source")
    if dat.get("userAttributes") != [] or dat.get("assemblyFileName") != names.driver_dll:
        raise LockedHomeBuildError("locked .dat has unsupported attributes or assembly identity")


def _check_embedded_metadata(profile: dict[str, Any], sources: Path, members: Mapping[str, bytes], names: HomeNames | None = None) -> dict[str, Any]:
    names = names or home_names()
    try:
        embedded = embedded_driver_resource(members[names.driver_dll], names)
    except HomePackageError as exc:
        raise LockedHomeBuildError(str(exc)) from exc
    if embedded != (sources / profile["metadata_file"]).read_bytes():
        raise LockedHomeBuildError("embedded driver metadata diverges from the locked metadata source")
    return {"resource": names.embedded_resource, "source": profile["metadata_file"], "sha256": sha256(embedded).hexdigest(), "bytes": len(embedded)}


def _read_nupkg(data: bytes, package_id: str, version: str) -> dict[str, bytes]:
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            if archive.testzip() is not None or len(archive.infolist()) > 4096:
                raise LockedHomeBuildError("locked NuGet package is corrupt or oversized")
            files = {}
            for info in archive.infolist():
                path = info.filename
                if info.is_dir():
                    continue
                _safe_path(path)
                if info.file_size > MAX_ASSET_BYTES:
                    raise LockedHomeBuildError("NuGet member exceeds size limit")
                if path in files or (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise LockedHomeBuildError("NuGet archive has duplicate or symbolic-link members")
                files[path] = archive.read(info)
    except (OSError, zipfile.BadZipFile) as exc:
        raise LockedHomeBuildError("locked NuGet package is invalid") from exc
    nuspecs = [name for name in files if name.endswith(".nuspec") and "/" not in name]
    if len(nuspecs) != 1:
        raise LockedHomeBuildError("NuGet package needs one root nuspec")
    try:
        root = ET.fromstring(files[nuspecs[0]])
        metadata = next(item for item in root if item.tag.rsplit("}", 1)[-1] == "metadata")
        fields = {item.tag.rsplit("}", 1)[-1]: (item.text or "") for item in metadata}
    except (ET.ParseError, StopIteration) as exc:
        raise LockedHomeBuildError("NuGet package nuspec is invalid") from exc
    if fields.get("id", "").casefold() != package_id.casefold() or fields.get("version", "").casefold() != version.casefold():
        raise LockedHomeBuildError("NuGet package identity disagrees with lock")
    return files


def _publish_exclusive(staging: Path, destination: Path) -> None:
    try:
        if sys.platform == "linux":
            _rename_linux_exclusive(staging, destination)
        else:
            publish_new(staging, destination)
    except FileExistsError as exc:
        raise LockedHomeBuildError("output directory appeared before publication") from exc
    except OSError as exc:
        raise LockedHomeBuildError(f"exclusive Home publication failed: {exc.strerror}") from exc
    sync_dir(destination.parent)


def _rename_linux_exclusive(staging: Path, destination: Path) -> None:
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise LockedHomeBuildError("exclusive Linux directory publication is unavailable")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(staging), -100, os.fsencode(destination), 1) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), staging, None, destination)


def _new_output_path(value: str | Path) -> Path:
    destination = Path(value).expanduser().absolute()
    message = "output must be a new directory under a real existing parent"
    if destination.exists() or destination.is_symlink() or destination.is_junction():
        raise LockedHomeBuildError(message)
    try:
        parent = canonical_directory(destination.parent)
    except (OSError, RuntimeError) as exc:
        raise LockedHomeBuildError(message) from exc
    return parent / destination.name


def _work_root(value: str | Path | None) -> Path | None:
    if value is None:
        return None
    try:
        return canonical_directory(Path(value).expanduser())
    except (OSError, RuntimeError) as exc:
        raise LockedHomeBuildError("work_root must be an existing real directory") from exc


def build_locked_home_project(manifest_path: str | Path, lock_path: str | Path, asset_store: str | Path, output_directory: str | Path, *, project_root: str | Path | None = None, dotnet_exe: str | Path, work_root: str | Path | None = None, timeout_seconds: int = 600) -> HomeProjectBuildResult:
    if not 30 <= timeout_seconds <= 3600:
        raise LockedHomeBuildError("timeout_seconds must be between 30 and 3600")
    manifest = Path(manifest_path).expanduser().absolute()
    root = Path(project_root).expanduser().absolute() if project_root is not None else manifest.parent
    try:
        target = ProjectManifest.load(manifest).target_profile
        standalone = target == EXTENSION_TARGET
        context = load_locked_project(manifest, Path(lock_path).expanduser().absolute(), AssetStore(asset_store, read_only=True), root, allowed_project_types={"home-driver"}, offline=not standalone)
        if context.lock.target_profile != target:
            raise LockedHomeBuildError("Home project target changed during validation")
    except ValueError as exc:
        raise LockedHomeBuildError(str(exc)) from exc
    if context.manifest.credential_refs or context.manifest.scenarios:
        raise LockedHomeBuildError("Home build does not support credentials or scenarios")
    toolchain = discover_home_toolchain(dotnet_exe)
    if standalone:
        profile, profile_ref, names = _extension_profile(context)
        if toolchain["version"] != profile["sdk_version"]:
            raise LockedHomeBuildError("installed .NET SDK disagrees with the extension SDK version")
    else:
        profile, profile_ref = _profile(context)
        names = home_names()
    if not standalone and toolchain != profile["toolchain"]:
        raise LockedHomeBuildError("installed .NET SDK disagrees with locked Home toolchain")
    _check_project_sources(context, profile["project_file"], names)
    destination = _new_output_path(output_directory)
    scratch = _work_root(work_root)
    located = shutil.which(str(dotnet_exe)) if "/" not in str(dotnet_exe) else str(dotnet_exe)
    if not located:
        raise LockedHomeBuildError("explicit dotnet executable is unavailable")
    dotnet = Path(located).expanduser().resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="simplwin-home-project-", dir=scratch) as raw:
        workspace = Path(raw)
        _stop_upward_search(workspace)
        sources = workspace / "src"
        sources.mkdir()
        _materialize_source(context, sources)
        (sources / "global.json").write_bytes(canonical_json({"sdk": {"version": toolchain["version"], "rollForward": "disable", "allowPrerelease": False}}))
        for item in profile["materialized_assets"]:
            target = sources.joinpath(*PurePosixPath(item["target_path"]).parts)
            if target.exists():
                raise LockedHomeBuildError("materialized asset collides with source")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(_read_asset(context, _ref({key: item[key] for key in ("asset_id", "version", "sha256")}), "home-build-input"))
        feed = workspace / "feed"
        feed.mkdir()
        packages: dict[tuple[str, str], dict[str, bytes]] = {}
        for item in profile["nuget_packages"]:
            payload = _read_asset(context, _ref({key: item[key] for key in ("asset_id", "version", "sha256")}), "nuget-package")
            package_id, version = item["package_id"], item["package_version"]
            packages[(package_id.casefold(), version.casefold())] = _read_nupkg(payload, package_id, version)
            (feed / f"{package_id}.{version}.nupkg").write_bytes(payload)
        config = workspace / "NuGet.Config"
        config.write_text('<?xml version="1.0"?><configuration><packageSources><clear/><add key="locked" value="' + str(feed) + '"/></packageSources></configuration>', encoding="utf-8")
        cache = workspace / "packages"
        environment = _base_environment(dotnet.parent)
        environment.update({"DOTNET_CLI_HOME": str(workspace / "dotnet-home"), "DOTNET_NOLOGO": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1", "NUGET_PACKAGES": str(cache), "NUGET_XMLDOC_MODE": "skip"})
        project = sources.joinpath(*PurePosixPath(profile["project_file"]).parts)
        _run([str(dotnet), "restore", str(project), "--configfile", str(config), "--packages", str(cache), "--locked-mode", "--nologo", "--verbosity", "quiet"], sources, environment, timeout_seconds, "locked restore")
        common = ["-p:Configuration=Release", "-p:RestoreLockedMode=true", "-p:ContinuousIntegrationBuild=true", "-p:Deterministic=true", f"-p:PathMap={sources}=/_/src", "-nologo", "-verbosity:quiet"]
        if not standalone:
            loader = project.parent.parent / names.loader / f"{names.loader}.csproj"
            if not loader.is_file() or loader.relative_to(sources).as_posix() not in context.sources:
                raise LockedHomeBuildError("locked Home loader project is absent")
            _run([str(dotnet), "msbuild", str(loader), "-t:Build", "-p:TargetFramework=net472", "-p:BuildProjectReferences=true", *common], sources, environment, timeout_seconds, "Home host dependencies")
        # Compile skips PrepareResources, so csc needs the resource preparation target to embed the RAD driver's JSON.
        _run([str(dotnet), "msbuild", str(project), f"-t:{COMPILE_TARGETS}", "-p:BuildProjectReferences=false", *common], sources, environment, timeout_seconds, "Home compile")
        members: dict[str, bytes] = {}
        metadata_receipt: dict[str, Any] | None = None
        for item in profile["members"]:
            name, kind = item["filename"], item["source"]
            if kind == "generated":
                payload, metadata_receipt = _generate_dat(profile, sources, members, item["pins"])
            elif kind == "asset":
                payload = _read_asset(context, _ref({key: item[key] for key in ("asset_id", "version", "sha256")}), "home-package-carriage")
            elif kind == "nuget":
                package = packages[(item["package_id"].casefold(), item["package_version"].casefold())]
                if item["path"] not in package:
                    raise LockedHomeBuildError(f"NuGet member is absent: {item['path']}")
                payload = package[item["path"]]
            else:
                path = sources.joinpath(*PurePosixPath(item["path"]).parts)
                if kind == "source" and item["path"] not in context.sources:
                    raise LockedHomeBuildError("package source was not locked")
                if kind == "build" and ("/obj/" not in f"/{item['path']}" and "/bin/" not in f"/{item['path']}"):
                    raise LockedHomeBuildError("build member is not from fresh compiler output")
                _hash(path)
                payload = path.read_bytes()
            members[name] = payload
        if not standalone:
            seed_paths = [item["target_path"] for item in profile["materialized_assets"] if item["target_path"].endswith(".zip")]
            if len(seed_paths) != 1:
                raise LockedHomeBuildError("Home profile requires exactly one locked core seed ZIP")
            with zipfile.ZipFile(sources / seed_paths[0]) as seed:
                expected_core = {PurePosixPath(member).name for member in names.core_members}
                if seed.testzip() is not None or set(seed.namelist()) != expected_core:
                    raise LockedHomeBuildError("locked core seed has an unsupported member set")
                for name in expected_core:
                    if seed.read(name) != members[f"core/{name}"]:
                        raise LockedHomeBuildError(f"packaged core member diverges from locked seed: {name}")
        _check_metadata(profile, sources, members, names)
        embedded_metadata = _check_embedded_metadata(profile, sources, members, names)
        dat_generation = "generated-from-locked-source" if metadata_receipt is not None else "locked-existing-carriage"
        source_text = "\n".join(sources.joinpath(*PurePosixPath(relative).parts).read_text(encoding="utf-8-sig") for relative in context.sources if relative.endswith(".cs"))
        try:
            pkg, package_report = build_home_pkg(members, source_text, dat_generation=dat_generation, layout=names)
        except HomePackageError as exc:
            raise LockedHomeBuildError(str(exc)) from exc
        if any(sources.rglob("*.pkg")) or any(sources.rglob("*.clz")):
            raise LockedHomeBuildError("a vendor package target ran unexpectedly")
        if discover_home_toolchain(dotnet) != toolchain:
            raise LockedHomeBuildError("installed SDK changed during Home build")
        report = {
            "schema_version": HOME_RESULT_SCHEMA,
            "success": True,
            "provider": "ide",
            "project": {"project_id": context.lock.project_id, "project_sha256": context.lock.project_sha256, "lock_sha256": context.lock.sha256, "target_profile": context.lock.target_profile, "source_digests": dict(sorted(context.lock.source_digests.items()))},
            "profile": profile_ref,
            "toolchain": toolchain,
            "compiler": {"engine": "dotnet-msbuild", "target": COMPILE_TARGETS, "host_dependencies_target": None if standalone else "Build/net472", "project_references": "disabled-for-root", "vendor_package_targets_executed": False},
            "dependencies": {"nuget_packages": [{key: item[key] for key in ("package_id", "package_version", "asset_id", "version", "sha256")} for item in profile["nuget_packages"]], "materialized_assets": profile["materialized_assets"]},
            "package": package_report,
            "generated_metadata": metadata_receipt,
            "embedded_metadata": embedded_metadata,
            "artifacts": [{"relative_path": names.driver_dll, "sha256": sha256(members[names.driver_dll]).hexdigest(), "bytes": len(members[names.driver_dll])}, {"relative_path": names.package, "sha256": sha256(pkg).hexdigest(), "bytes": len(pkg)}],
            "remaining_gates": ["not-loaded-on-processor", "runtime-behavior-not-checked"],
        }
        staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
        try:
            for name, payload in ((names.driver_dll, members[names.driver_dll]), (names.package, pkg), ("build-result.json", canonical_json(report))):
                with (staging / name).open("xb") as output:
                    output.write(payload)
                    output.flush()
                    os.fsync(output.fileno())
            for artifact in report["artifacts"]:
                if _hash(staging / artifact["relative_path"]) != artifact["sha256"]:
                    raise LockedHomeBuildError("published artifact changed")
            _publish_exclusive(staging, destination)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    return HomeProjectBuildResult(report, destination)
