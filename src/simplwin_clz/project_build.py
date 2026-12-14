from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
from typing import Any

from simplwin_assets import AssetStore
from simplwin_fsio import canonical_directory, publish_new, write_atomic
from simplwin_project import BuildPlan, LockedProjectContext, load_locked_project

from .cpz_package import (
    COMPILE_REFERENCE_NAMES,
    MAX_PACKAGE_PROFILE_BYTES,
    PACKAGE_PROFILE_REFERENCE_SCHEMA,
    CpzPackageProfile,
    CpzRequest,
    build_cpz,
    parse_package_profile,
)
from .open_compiler import (
    OpenCompileRequest,
    compile_open_assembly,
    discover_open_toolchain,
    open_toolchain_identity,
)


PROJECT_RESULT_SCHEMA = "simplwin.simplsharp-project-result/v1"
PACKAGED_PROJECT_RESULT_SCHEMA = "simplwin.simplsharp-project-result/v2"
TOOLCHAIN_PROFILE_SCHEMA = "simplwin.simplsharp-toolchain-profile/v1"
CPZ_SNAPSHOT_ROLE = "simplsharp-cpz"
CPZ_PROFILE_KIND = "simplsharp-cpz-profile"
CPZ_CARRIAGE_KIND = "simplsharp-cpz-carriage"
MAX_PROJECT_SOURCES = 32
MAX_TOOLCHAIN_PROFILE_BYTES = 64 * 1024
MAX_CPZ_CARRIAGE_BYTES = 128 * 1024 * 1024
MAX_CPZ_ARTIFACT_BYTES = 128 * 1024 * 1024


class LockedSimplSharpBuildError(ValueError):
    pass


@dataclass(frozen=True)
class SimplSharpProjectBuildResult:
    success: bool
    report: dict[str, Any]
    output_directory: Path | None


@dataclass(frozen=True)
class _LockedCpzPackage:
    profile_ref: dict[str, str]
    profile: CpzPackageProfile
    carriage: dict[str, bytes]
    carriage_refs: tuple[dict[str, str], ...]
    compile_references: dict[str, bytes]
    compile_reference_refs: tuple[dict[str, str], ...]


def create_simplsharp_toolchain_profile(
    target_profile: str,
    *,
    dotnet_exe: str | Path | None = None,
    csc_dll: str | Path | None = None,
    reference_assemblies_dir: str | Path | None = None,
) -> dict[str, object]:
    if (
        not isinstance(target_profile, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,191}", target_profile)
        or "//" in target_profile
        or target_profile.endswith("/")
    ):
        raise LockedSimplSharpBuildError(
            "target_profile is not a normalized identifier"
        )
    toolchain = discover_open_toolchain(
        dotnet_exe=Path(dotnet_exe) if dotnet_exe is not None else None,
        csc_dll=Path(csc_dll) if csc_dll is not None else None,
        reference_assemblies_dir=(
            Path(reference_assemblies_dir)
            if reference_assemblies_dir is not None
            else None
        ),
    )
    return {
        "schema_version": TOOLCHAIN_PROFILE_SCHEMA,
        "target_profile": target_profile,
        "toolchain": open_toolchain_identity(toolchain),
    }


def create_simplsharp_pro_inputs(
    asset_store: str | Path,
    target_profile: str,
    *,
    program_version: str,
    compiled_on: str,
    manifest_path: str | Path | None = None,
    dotnet_exe: str | Path | None = None,
    csc_dll: str | Path | None = None,
    reference_assemblies_dir: str | Path | None = None,
) -> dict[str, object]:
    from simplwin_assets import AssetDescriptor, AssetNotFoundError, AssetRef, AssetSnapshot, canonical_json
    from simplwin_project.adopt import SNAPSHOT_CREATED_UTC
    from simplwin_project.setup import selected_installation
    from simplwin_project.simplsharp_sdk import CARRIAGE_KIND

    store = AssetStore(asset_store, read_only=False)
    receipt = selected_installation(store.root)
    sdk = receipt.get("simplsharp_sdk")
    if not isinstance(sdk, dict):
        reason = receipt.get("simplsharp_sdk_refusal") or "this store was set up before SIMPL# Pro support"
        raise LockedSimplSharpBuildError(
            f"the store holds no SIMPL# Pro SDK files ({reason}); run simplwin setup again"
        )
    snapshot_id, _, version = str(sdk["selector"]).rpartition("@")
    carriage = [store.get_asset(item.asset_id, item.version) for item in store.get_snapshot(snapshot_id, version).assets]
    if any(item.kind != CARRIAGE_KIND for item in carriage):
        raise LockedSimplSharpBuildError("the SIMPL# Pro SDK snapshot holds a file of the wrong kind")
    members = [
        {
            "filename": PurePosixPath(item.logical_path).name,
            "asset_id": item.asset_id,
            "version": item.version,
            "sha256": item.sha256,
        }
        for item in carriage
    ]
    profile = {
        "schema_version": PACKAGE_PROFILE_REFERENCE_SCHEMA,
        "target_profile": target_profile,
        "program_version": program_version,
        "compiled_on": compiled_on,
        "sdk_version": str(sdk["release"]),
        "members": members,
        "compile_references": [item for item in members if item["filename"] in COMPILE_REFERENCE_NAMES],
    }
    toolchain = create_simplsharp_toolchain_profile(
        target_profile, dotnet_exe=dotnet_exe, csc_dll=csc_dll, reference_assemblies_dir=reference_assemblies_dir
    )
    try:
        parse_package_profile(canonical_json(profile))
    except ValueError as exc:
        raise LockedSimplSharpBuildError(str(exc)) from exc

    def snapshot(name: str, kind: str, document: dict[str, object], extra: tuple[AssetRef, ...] = ()) -> dict[str, str]:
        payload = canonical_json(document)
        digest = sha256(payload).hexdigest()
        asset_id = f"installed/{name}/profile"
        try:
            store.get_asset(asset_id, digest)
        except AssetNotFoundError:
            with tempfile.TemporaryDirectory(dir=store.tmp_root) as raw:
                staged = Path(raw) / "profile.json"
                staged.write_bytes(payload)
                store.import_verified_file(staged, AssetDescriptor(
                    asset_id=asset_id, version=digest, sha256=digest, size=len(payload), kind=kind,
                    logical_path=f"profiles/{name}.json", source_uri="simplwin:build",
                    license_class="organization-licensed", distribution="server-only",
                    created_utc=SNAPSHOT_CREATED_UTC,
                ))
        value = AssetSnapshot(
            f"installed/{name}", digest[:32], (AssetRef(asset_id, digest, digest), *extra),
            created_utc=SNAPSHOT_CREATED_UTC,
        )
        store.create_snapshot(value)
        if store.validation_report(value.snapshot_id, value.version) is None:
            store.mark_validated(value.snapshot_id, value.version, receipt["gates"])
        return {"snapshot_id": value.snapshot_id, "version": value.version}

    snapshots = [
        {"role": "sdk", **snapshot("simplsharp-toolchain", "compiler-profile", toolchain)},
        {"role": CPZ_SNAPSHOT_ROLE, **snapshot(
            "simplsharp-cpz", CPZ_PROFILE_KIND, profile,
            tuple(AssetRef(item.asset_id, item.version, item.sha256) for item in carriage),
        )},
    ]
    result: dict[str, object] = {
        "target_profile": target_profile,
        "sdk_release": sdk["release"],
        "sdk_files": len(members),
        "compiled_on": compiled_on,
        "asset_snapshots": snapshots,
    }
    if manifest_path is not None:
        path = Path(manifest_path).expanduser().absolute()
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or manifest.get("target_profile") != target_profile:
            raise LockedSimplSharpBuildError("the project manifest names a different target_profile")
        manifest["asset_snapshots"] = snapshots
        write_atomic(path, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), mode=0o644)
        result["manifest"] = str(path)
    return result


def compile_locked_simplsharp_project(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    output_directory: str | Path,
    *,
    project_root: str | Path | None = None,
    offline: bool = False,
    deadline_seconds: int = 60,
    work_root: str | Path | None = None,
    dotnet_exe: str | Path | None = None,
    csc_dll: str | Path | None = None,
    reference_assemblies_dir: str | Path | None = None,
) -> SimplSharpProjectBuildResult:
    manifest_document = Path(manifest_path).expanduser().absolute()
    root = (
        Path(project_root).expanduser().absolute()
        if project_root is not None
        else manifest_document.parent
    )
    try:
        context = load_locked_project(
            manifest_document,
            Path(lock_path).expanduser().absolute(),
            AssetStore(asset_store),
            root,
            allowed_project_types={"simplsharp", "mixed"},
            source_suffixes={".cs"},
            offline=offline,
        )
    except ValueError as exc:
        raise LockedSimplSharpBuildError(str(exc)) from exc
    if not 1 <= len(context.manifest.entrypoints) <= MAX_PROJECT_SOURCES:
        raise LockedSimplSharpBuildError(
            f"bounded SIMPL# profile requires 1..{MAX_PROJECT_SOURCES} C# entrypoints"
        )
    cpz_package = _locked_cpz_package(context)
    toolchain = discover_open_toolchain(
        dotnet_exe=Path(dotnet_exe) if dotnet_exe is not None else None,
        csc_dll=Path(csc_dll) if csc_dll is not None else None,
        reference_assemblies_dir=(
            Path(reference_assemblies_dir)
            if reference_assemblies_dir is not None
            else None
        ),
    )
    toolchain_identity = open_toolchain_identity(toolchain)
    toolchain_profile = _locked_toolchain_profile(context, toolchain_identity)
    temporary_root = _work_root(work_root)
    destination = _new_output_path(output_directory)
    assembly_name = PurePosixPath(context.manifest.entrypoints[0]).stem

    with tempfile.TemporaryDirectory(
        prefix="simplwin-simplsharp-project-", dir=temporary_root
    ) as raw_workspace:
        workspace = Path(raw_workspace)
        for relative, source in context.sources.items():
            target = workspace.joinpath(*PurePosixPath(relative).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open("rb") as input_stream, target.open("xb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream, 1024 * 1024)
            if _hash_file(target) != context.lock.source_digests[relative]:
                raise LockedSimplSharpBuildError(
                    f"entrypoint changed while staging: {relative}"
                )

        compiler = compile_open_assembly(
            OpenCompileRequest(
                workspace=workspace,
                primary_source=context.manifest.entrypoints[0],
                source_files=tuple(context.manifest.entrypoints[1:]),
                assembly_name=assembly_name,
                output_directory="artifacts",
                deadline_seconds=deadline_seconds,
                scratch_root=workspace / "scratch",
                dotnet_exe=toolchain.dotnet_exe,
                csc_dll=toolchain.csc_dll,
                reference_assemblies_dir=toolchain.reference_dir,
                compile_references=(
                    cpz_package.compile_references
                    if cpz_package is not None
                    and cpz_package.profile.compile_references
                    else None
                ),
            )
        )
        observed_toolchain = compiler.get("toolchain", {})
        toolchain_drift = not isinstance(observed_toolchain, dict)
        if isinstance(observed_toolchain, dict) and observed_toolchain:
            toolchain_drift = any(
                observed_toolchain.get(key) != value
                for key, value in toolchain_identity.items()
            )
        if compiler.get("success") is True and not observed_toolchain:
            toolchain_drift = True
        if toolchain_drift:
            raise LockedSimplSharpBuildError(
                "compiler toolchain changed after locked-profile validation"
            )
        plan = BuildPlan(
            context.lock.project_id,
            context.lock.project_sha256,
            context.lock.sha256,
            "module/compile-simplsharp-native",
            "local-offline" if offline else "local",
            tuple(sorted({item.sha256 for item in context.lock.assets})),
            tuple(sorted(set(context.lock.source_digests.values()))),
            target_profile=context.lock.target_profile,
            risk_class="build",
        )
        report: dict[str, Any] = {
            "schema_version": (
                PACKAGED_PROJECT_RESULT_SCHEMA
                if cpz_package is not None
                else PROJECT_RESULT_SCHEMA
            ),
            "success": bool(compiler.get("success")),
            "result_kind": str(compiler.get("result_kind", "operation_failure")),
            "provider": str(compiler.get("provider", "cleanroom-open-roslyn")),
            "operation": "module.compile.simplsharp.native",
            "project": {
                "project_id": context.lock.project_id,
                "project_sha256": context.lock.project_sha256,
                "lock_sha256": context.lock.sha256,
                "target_profile": context.lock.target_profile,
                "entrypoints": list(context.manifest.entrypoints),
                "source_digests": dict(sorted(context.lock.source_digests.items())),
                "compiler_profile": toolchain_profile,
            },
            "execution": plan.to_dict(),
            "compiler": compiler,
            "artifacts": [],
            "remaining_gates": (
                ["not-loaded-on-processor", "runtime-behavior-not-checked"]
                if compiler.get("success") is True
                else []
            ),
        }
        if cpz_package is not None:
            report["package"] = _package_attestation(cpz_package, artifact=None)
        if compiler.get("success") is not True:
            return SimplSharpProjectBuildResult(False, report, None)

        published_artifacts: list[dict[str, Any]] = []
        sources: list[tuple[Path, str, str, int]] = []
        for raw_artifact in compiler.get("artifacts", []):
            if not isinstance(raw_artifact, dict):
                raise LockedSimplSharpBuildError(
                    "compiler artifact contract is malformed"
                )
            relative = raw_artifact.get("relative_path")
            digest = raw_artifact.get("sha256")
            byte_count = raw_artifact.get("bytes")
            if (
                not isinstance(relative, str)
                or not relative.startswith("artifacts/")
                or not isinstance(digest, str)
                or not isinstance(byte_count, int)
            ):
                raise LockedSimplSharpBuildError(
                    "compiler artifact contract is malformed"
                )
            source = workspace.joinpath(*PurePosixPath(relative).parts)
            name = PurePosixPath(relative).name
            if name not in {f"{assembly_name}.dll", f"{assembly_name}.pdb"}:
                raise LockedSimplSharpBuildError(
                    "compiler emitted an unexpected artifact"
                )
            if _hash_file(source) != digest or source.stat().st_size != byte_count:
                raise LockedSimplSharpBuildError("compiler artifact bytes drifted")
            sources.append((source, name, digest, byte_count))
            published_artifacts.append(
                {"relative_path": name, "sha256": digest, "bytes": byte_count}
            )
        if {item[1] for item in sources} != {
            f"{assembly_name}.dll",
            f"{assembly_name}.pdb",
        }:
            raise LockedSimplSharpBuildError("compiler artifact set is incomplete")
        if cpz_package is not None:
            artifact_sources = {name: source for source, name, _, _ in sources}
            cpz_blob = build_cpz(
                CpzRequest(
                    name=assembly_name,
                    assembly=artifact_sources[f"{assembly_name}.dll"].read_bytes(),
                    pdb=artifact_sources[f"{assembly_name}.pdb"].read_bytes(),
                    version=cpz_package.profile.program_version,
                    compiled_on=cpz_package.profile.compiled_on,
                    sdk_version=cpz_package.profile.sdk_version,
                    carriage=cpz_package.carriage,
                )
            )
            if not cpz_blob or len(cpz_blob) > MAX_CPZ_ARTIFACT_BYTES:
                raise LockedSimplSharpBuildError(
                    "packaged CPZ is empty or exceeds the size limit"
                )
            cpz_name = f"{assembly_name}.cpz"
            cpz_path = workspace / "artifacts" / cpz_name
            with cpz_path.open("xb") as output:
                output.write(cpz_blob)
                output.flush()
                os.fsync(output.fileno())
            cpz_artifact = {
                "relative_path": cpz_name,
                "sha256": sha256(cpz_blob).hexdigest(),
                "bytes": len(cpz_blob),
            }
            sources.append(
                (
                    cpz_path,
                    cpz_name,
                    str(cpz_artifact["sha256"]),
                    int(cpz_artifact["bytes"]),
                )
            )
            published_artifacts.append(cpz_artifact)
            report["result_kind"] = "cpz_packaged"
            report["package"] = _package_attestation(cpz_package, artifact=cpz_artifact)
        report["artifacts"] = sorted(
            published_artifacts, key=lambda item: str(item["relative_path"])
        )
        _publish(destination, sources, report)
        return SimplSharpProjectBuildResult(True, report, destination)


def _locked_cpz_package(context: LockedProjectContext) -> _LockedCpzPackage | None:
    snapshot = context.snapshots.get(CPZ_SNAPSHOT_ROLE)
    if snapshot is None:
        return None
    profiles = []
    for reference in snapshot.assets:
        descriptor = context.descriptors[(reference.asset_id, reference.version)]
        if descriptor.kind == CPZ_PROFILE_KIND:
            profiles.append((reference, descriptor))
    if len(profiles) != 1:
        raise LockedSimplSharpBuildError(
            "simplsharp-cpz snapshot requires exactly one CPZ package profile"
        )
    profile_ref, profile_descriptor = profiles[0]
    profile_blob = _read_locked_blob(
        context.blobs[(profile_ref.asset_id, profile_ref.version)],
        profile_descriptor.sha256,
        profile_descriptor.size,
        maximum=MAX_PACKAGE_PROFILE_BYTES,
    )
    try:
        profile = parse_package_profile(profile_blob)
    except ValueError as exc:
        raise LockedSimplSharpBuildError(str(exc)) from exc
    if profile.target_profile != context.lock.target_profile:
        raise LockedSimplSharpBuildError(
            "CPZ package profile target disagrees with the project lock"
        )

    snapshot_identities = {
        (item.asset_id, item.version, item.sha256) for item in snapshot.assets
    }
    profile_identity = (
        profile_ref.asset_id,
        profile_ref.version,
        profile_ref.sha256,
    )
    member_identities = {
        (item.asset_id, item.version, item.sha256) for item in profile.members
    }
    if snapshot_identities != member_identities | {profile_identity}:
        raise LockedSimplSharpBuildError(
            "CPZ package profile and simplsharp-cpz snapshot asset closure disagree"
        )

    carriage: dict[str, bytes] = {}
    carriage_refs: list[dict[str, str]] = []
    total = 0
    for member in profile.members:
        key = (member.asset_id, member.version)
        descriptor = context.descriptors.get(key)
        blob = context.blobs.get(key)
        if descriptor is None or blob is None or descriptor.sha256 != member.sha256:
            raise LockedSimplSharpBuildError(
                f"CPZ carriage asset is absent or mismatched: {member.filename}"
            )
        if descriptor.kind != CPZ_CARRIAGE_KIND:
            raise LockedSimplSharpBuildError(
                f"CPZ carriage asset has the wrong kind: {member.filename}"
            )
        remaining = MAX_CPZ_CARRIAGE_BYTES - total
        payload = _read_locked_blob(
            blob,
            member.sha256,
            descriptor.size,
            maximum=remaining,
        )
        total += len(payload)
        carriage[member.filename] = payload
        carriage_refs.append(
            {
                "filename": member.filename,
                "asset_id": member.asset_id,
                "version": member.version,
                "sha256": member.sha256,
            }
        )
    compile_reference_names = {
        item.filename for item in profile.compile_references
    }
    compile_references = {
        name: payload
        for name, payload in carriage.items()
        if name in compile_reference_names
    }
    if len(compile_references) != len(profile.compile_references):
        raise LockedSimplSharpBuildError("CPZ compile reference set is incomplete")
    compile_reference_refs = tuple(
        item
        for item in sorted(carriage_refs, key=lambda item: item["filename"])
        if item["filename"] in compile_reference_names
    )
    return _LockedCpzPackage(
        profile_ref.to_dict(),
        profile,
        carriage,
        tuple(sorted(carriage_refs, key=lambda item: item["filename"])),
        compile_references,
        compile_reference_refs,
    )


def _package_attestation(
    package: _LockedCpzPackage,
    *,
    artifact: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "format": "simplsharp-pro-cpz",
        "profile": package.profile_ref,
        "program_version": package.profile.program_version,
        "compiled_on": package.profile.compiled_on,
        "sdk_version": package.profile.sdk_version,
        "carriage": [dict(item) for item in package.carriage_refs],
        "compile_references": [
            dict(item) for item in package.compile_reference_refs
        ],
        "artifact": artifact,
    }


def _read_locked_blob(
    path: Path,
    expected_digest: str,
    expected_size: int,
    *,
    maximum: int,
) -> bytes:
    if maximum <= 0 or expected_size <= 0 or expected_size > maximum:
        raise LockedSimplSharpBuildError("locked CPZ asset exceeds the size limit")
    if path.is_symlink() or not path.is_file():
        raise LockedSimplSharpBuildError("locked CPZ asset bytes are unavailable")
    try:
        before = path.stat()
        payload = path.read_bytes()
        after = path.stat()
    except OSError as exc:
        raise LockedSimplSharpBuildError("cannot read locked CPZ asset") from exc
    if (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise LockedSimplSharpBuildError("locked CPZ asset changed while reading")
    if len(payload) != expected_size or sha256(payload).hexdigest() != expected_digest:
        raise LockedSimplSharpBuildError("locked CPZ asset bytes failed their identity")
    return payload


def _work_root(value: str | Path | None) -> Path | None:
    if value is None:
        return None
    try:
        return canonical_directory(Path(value).expanduser())
    except (OSError, RuntimeError) as exc:
        raise LockedSimplSharpBuildError(
            "work_root must be an existing non-symlink directory"
        ) from exc


def _new_output_path(value: str | Path) -> Path:
    destination = Path(value).expanduser().absolute()
    if destination.exists() or destination.is_symlink() or destination.is_junction():
        raise LockedSimplSharpBuildError("output directory must not already exist")
    try:
        parent = canonical_directory(destination.parent)
    except (OSError, RuntimeError) as exc:
        raise LockedSimplSharpBuildError(
            "output parent must already be a regular non-symlink directory"
        ) from exc
    return parent / destination.name


def _locked_toolchain_profile(
    context: LockedProjectContext,
    toolchain_identity: dict[str, object],
) -> dict[str, str]:
    matches: list[tuple[Any, dict[str, object]]] = []
    for key, descriptor in context.descriptors.items():
        if descriptor.kind != "compiler-profile":
            continue
        if descriptor.size > MAX_TOOLCHAIN_PROFILE_BYTES:
            continue
        try:
            value = json.loads(context.blobs[key].read_bytes().decode("utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if not isinstance(value, dict) or (
            value.get("schema_version") != TOOLCHAIN_PROFILE_SCHEMA
            or value.get("target_profile") != context.lock.target_profile
        ):
            continue
        if set(value) != {"schema_version", "target_profile", "toolchain"}:
            raise LockedSimplSharpBuildError(
                "locked compiler profile contract is malformed"
            )
        matches.append((descriptor, value))
    if len(matches) != 1:
        raise LockedSimplSharpBuildError(
            "locked SIMPL# build requires exactly one matching open-Roslyn compiler profile"
        )
    descriptor, value = matches[0]
    if value.get("toolchain") != toolchain_identity:
        raise LockedSimplSharpBuildError(
            "installed compiler toolchain disagrees with the locked compiler profile"
        )
    return {
        "asset_id": descriptor.asset_id,
        "version": descriptor.version,
        "sha256": descriptor.sha256,
    }


def _publish(
    destination: Path,
    artifacts: list[tuple[Path, str, str, int]],
    report: dict[str, Any],
) -> None:
    staging = Path(
        tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent)
    )
    try:
        for source, name, digest, byte_count in artifacts:
            target = staging / name
            with source.open("rb") as input_stream, target.open("xb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream, 1024 * 1024)
                output_stream.flush()
                os.fsync(output_stream.fileno())
            if _hash_file(target) != digest or target.stat().st_size != byte_count:
                raise LockedSimplSharpBuildError(
                    "published artifact verification failed"
                )
        result_path = staging / "compile-result.json"
        with result_path.open("x", encoding="utf-8", newline="\n") as output:
            json.dump(report, output, indent=2, sort_keys=True, ensure_ascii=False)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        publish_new(staging, destination)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _hash_file(path: Path) -> str:
    digest = sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise LockedSimplSharpBuildError(
            f"cannot read build file: {path.name}"
        ) from exc
    return digest.hexdigest()
