from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from io import BytesIO
import zipfile

from jsonschema import Draft202012Validator
import pytest

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_clz.open_compiler import (
    OpenCompileError,
    discover_open_toolchain,
    open_toolchain_identity,
)
from simplwin_clz.project_build import (
    LockedSimplSharpBuildError,
    _new_output_path,
    _work_root,
    compile_locked_simplsharp_project,
    create_simplsharp_toolchain_profile,
)
from simplwin_project import ProjectManifest, ProjectResolver, SnapshotSelector


ROOT = Path(__file__).resolve().parents[3]
SCHEMA = json.loads(
    (ROOT / "src/simplwin_clz/schemas/project-result-v1.schema.json").read_text(
        encoding="utf-8"
    )
)
TOOLCHAIN_SCHEMA = json.loads(
    (ROOT / "src/simplwin_clz/schemas/toolchain-profile-v1.schema.json").read_text(
        encoding="utf-8"
    )
)
CPZ_PROFILE_SCHEMA = json.loads(
    (ROOT / "src/simplwin_clz/schemas/cpz-profile-v1.schema.json").read_text(
        encoding="utf-8"
    )
)
CPZ_REFERENCE_PROFILE_SCHEMA = json.loads(
    (ROOT / "src/simplwin_clz/schemas/cpz-profile-v2.schema.json").read_text(
        encoding="utf-8"
    )
)
PACKAGED_RESULT_SCHEMA = json.loads(
    (ROOT / "src/simplwin_clz/schemas/project-result-v2.schema.json").read_text(
        encoding="utf-8"
    )
)


@pytest.fixture(scope="module")
def toolchain():
    try:
        return discover_open_toolchain()
    except OpenCompileError as exc:
        pytest.skip(f"open Roslyn/net472 cache unavailable: {exc}")


def _project(
    tmp_path: Path,
    toolchain,
    *,
    broken: bool = False,
    toolchain_drift: bool = False,
    package: bool = False,
    package_extra_member: bool = False,
    package_extra_asset: bool = False,
    package_target_drift: bool = False,
):
    store = AssetStore(tmp_path / "assets", create=True)
    profile = tmp_path / "profile.json"
    identity = open_toolchain_identity(toolchain)
    if toolchain_drift:
        identity["csc_sha256"] = "0" * 64
    profile.write_bytes(
        canonical_json(
            {
                "schema_version": "simplwin.simplsharp-toolchain-profile/v1",
                "target_profile": "cleanroom/simplsharp/wave7-minimal-v1",
                "toolchain": identity,
            }
        )
    )
    descriptor = store.import_file(
        profile,
        asset_id="cleanroom/simplsharp/wave7-profile",
        version="1.0",
        kind="compiler-profile",
        logical_path="profiles/simplsharp-wave7.json",
        source_uri="forgejo://crestron/simplwin-cli/cleanroom-profile",
        license_class="public",
        distribution="full-mirror",
        metadata={"profile_kind": "simplsharp-open-roslyn"},
    )
    snapshot = AssetSnapshot(
        "cleanroom/simplsharp",
        "1.0",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="validated",
    )
    store.create_snapshot(snapshot)

    snapshots = [
        SnapshotSelector("sdk", snapshot.snapshot_id, version=snapshot.version)
    ]
    if package:
        carriage_file = tmp_path / "Runtime.dat"
        carriage_file.write_bytes(b"locked-external-runtime")
        carriage = store.import_file(
            carriage_file,
            asset_id="licensed/simplsharp/cpz/runtime",
            version="2.21.157",
            kind="simplsharp-cpz-carriage",
            logical_path="cpz/Runtime.dat",
            source_uri="owner://licensed-sdk-program/Runtime.dat",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        members = [
            {
                "filename": "Runtime.dat",
                "asset_id": carriage.asset_id,
                "version": carriage.version,
                "sha256": carriage.sha256,
            }
        ]
        if package_extra_member:
            members.append(
                {
                    "filename": "Undeclared.dat",
                    "asset_id": "licensed/simplsharp/cpz/undeclared",
                    "version": "2.21.157",
                    "sha256": "1" * 64,
                }
            )
        package_profile = tmp_path / "cpz-profile.json"
        package_profile.write_bytes(
            canonical_json(
                {
                    "schema_version": "simplwin.simplsharp-cpz-profile/v1",
                    "target_profile": (
                        "cleanroom/simplsharp/wrong/v1"
                        if package_target_drift
                        else "cleanroom/simplsharp/wave7-minimal-v1"
                    ),
                    "program_version": "1.0.0.0",
                    "compiled_on": "2026-08-11T12:00:00-06:00",
                    "sdk_version": "2.21.157",
                    "members": members,
                }
            )
        )
        profile_descriptor = store.import_file(
            package_profile,
            asset_id="licensed/simplsharp/cpz/profile",
            version="1.0",
            kind="simplsharp-cpz-profile",
            logical_path="profiles/simplsharp-cpz.json",
            source_uri="owner://licensed-sdk-program/profile",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
        cpz_assets = [
            AssetRef(carriage.asset_id, carriage.version, carriage.sha256),
            AssetRef(
                profile_descriptor.asset_id,
                profile_descriptor.version,
                profile_descriptor.sha256,
            ),
        ]
        if package_extra_asset:
            extra_file = tmp_path / "Extra.dat"
            extra_file.write_bytes(b"undeclared-extra")
            extra = store.import_file(
                extra_file,
                asset_id="licensed/simplsharp/cpz/extra",
                version="2.21.157",
                kind="simplsharp-cpz-carriage",
                logical_path="cpz/Extra.dat",
                source_uri="owner://licensed-sdk-program/Extra.dat",
                license_class="organization-licensed",
                distribution="full-mirror",
            )
            cpz_assets.append(AssetRef(extra.asset_id, extra.version, extra.sha256))
        cpz_snapshot = AssetSnapshot(
            "licensed/simplsharp/cpz",
            "2.21.157",
            tuple(cpz_assets),
            state="validated",
        )
        store.create_snapshot(cpz_snapshot)
        snapshots.append(
            SnapshotSelector(
                "simplsharp-cpz",
                cpz_snapshot.snapshot_id,
                version=cpz_snapshot.version,
            )
        )

    project = tmp_path / "project"
    source_root = project / "src"
    source_root.mkdir(parents=True)
    body = "MissingType.Value();" if broken else "Helper.Touch();"
    (source_root / "Program.cs").write_text(
        "using Crestron.SimplSharpPro;\n"
        "namespace LockedProbe {\n"
        "  public class ControlSystem : CrestronControlSystem {\n"
        "    public override void InitializeSystem() { " + body + " }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    (source_root / "Helper.cs").write_text(
        "namespace LockedProbe { internal static class Helper { "
        "public static void Touch() { } } }\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest = ProjectManifest(
        project_id="example/locked-simplsharp",
        project_type="simplsharp",
        entrypoints=("src/Program.cs", "src/Helper.cs"),
        target_profile="cleanroom/simplsharp/wave7-minimal-v1",
        snapshots=tuple(snapshots),
        default_execution="local-offline",
    )
    lock = ProjectResolver(store).resolve(manifest, project_root=project)
    manifest_path = project / "simplwin.project.json"
    lock_path = project / "simplwin.lock.json"
    manifest_path.write_bytes(canonical_json(manifest.to_dict()))
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    return store, project, manifest_path, lock_path, lock


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_build_paths_accept_aliased_ancestors_and_refuse_linked_children(tmp_path):
    real = tmp_path / "real"
    root = real / "builds"
    root.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    linked = root / "linked"
    linked.symlink_to(root, target_is_directory=True)

    assert _work_root(alias / "builds") == root.resolve()
    assert _new_output_path(alias / "builds" / "out") == root.resolve() / "out"
    with pytest.raises(LockedSimplSharpBuildError, match="work_root"):
        _work_root(alias / "builds" / "linked")
    with pytest.raises(LockedSimplSharpBuildError, match="output parent"):
        _new_output_path(alias / "builds" / "linked" / "out")
    with pytest.raises(LockedSimplSharpBuildError, match="already exist"):
        _new_output_path(alias / "builds" / "linked")


def test_publication_preserves_an_empty_directory_that_appears_after_preflight(tmp_path):
    from simplwin_clz.project_build import _publish

    destination = _new_output_path(tmp_path / "artifacts")
    destination.mkdir()
    with pytest.raises(FileExistsError):
        _publish(destination, [], {})
    assert list(destination.iterdir()) == []
    assert list(tmp_path.iterdir()) == [destination]


def test_toolchain_profile_document_is_content_exact(toolchain) -> None:
    profile = create_simplsharp_toolchain_profile(
        "cleanroom/simplsharp/wave7-minimal-v1",
        dotnet_exe=toolchain.dotnet_exe,
        csc_dll=toolchain.csc_dll,
        reference_assemblies_dir=toolchain.reference_dir,
    )
    assert profile == {
        "schema_version": "simplwin.simplsharp-toolchain-profile/v1",
        "target_profile": "cleanroom/simplsharp/wave7-minimal-v1",
        "toolchain": open_toolchain_identity(toolchain),
    }
    Draft202012Validator.check_schema(TOOLCHAIN_SCHEMA)
    Draft202012Validator(TOOLCHAIN_SCHEMA).validate(profile)


def test_locked_multi_source_project_builds_deterministically(
    tmp_path: Path, toolchain
) -> None:
    first = _project(tmp_path / "first", toolchain)
    second_project = tmp_path / "second" / "project"
    shutil.copytree(first[1], second_project)
    second_manifest = second_project / "simplwin.project.json"
    second_lock = second_project / "simplwin.lock.json"
    options = {
        "offline": True,
        "dotnet_exe": toolchain.dotnet_exe,
        "csc_dll": toolchain.csc_dll,
        "reference_assemblies_dir": toolchain.reference_dir,
    }

    result_a = compile_locked_simplsharp_project(
        first[2], first[3], first[0].root, tmp_path / "out-a", **options
    )
    result_b = compile_locked_simplsharp_project(
        second_manifest,
        second_lock,
        first[0].root,
        tmp_path / "out-b",
        project_root=second_project,
        **options,
    )

    assert result_a.success is True
    assert result_b.success is True
    Draft202012Validator.check_schema(SCHEMA)
    Draft202012Validator(SCHEMA).validate(result_a.report)
    assert result_a.report["remaining_gates"] == ["not-loaded-on-processor", "runtime-behavior-not-checked"]
    legacy = ["complete-simplsharp-api-contract", "native-clz-or-cpz-package", "authorized-processor-load"]
    Draft202012Validator(SCHEMA).validate({**result_a.report, "remaining_gates": legacy})
    Draft202012Validator(SCHEMA).validate({k: v for k, v in result_a.report.items() if k != "remaining_gates"})
    assert result_a.report["project"]["lock_sha256"] == first[4].sha256
    assert result_a.report["compiler"]["policy"]["vendor_binaries"] is False
    assert result_a.report["compiler"]["packaging"] == "not_performed"
    assert (tmp_path / "out-a/Program.dll").read_bytes() == (
        tmp_path / "out-b/Program.dll"
    ).read_bytes()
    assert (tmp_path / "out-a/Program.pdb").read_bytes() == (
        tmp_path / "out-b/Program.pdb"
    ).read_bytes()
    assert (
        json.loads((tmp_path / "out-a/compile-result.json").read_text())
        == result_a.report
    )


def test_locked_cpz_project_builds_and_attests_deterministically(
    tmp_path: Path, toolchain
) -> None:
    store, project, manifest, lock, locked = _project(tmp_path, toolchain, package=True)
    options = {
        "project_root": project,
        "offline": True,
        "dotnet_exe": toolchain.dotnet_exe,
        "csc_dll": toolchain.csc_dll,
        "reference_assemblies_dir": toolchain.reference_dir,
    }
    result_a = compile_locked_simplsharp_project(
        manifest, lock, store.root, tmp_path / "cpz-out-a", **options
    )
    result_b = compile_locked_simplsharp_project(
        manifest, lock, store.root, tmp_path / "cpz-out-b", **options
    )

    assert result_a.success is True
    assert result_b.success is True
    assert result_a.report["schema_version"] == "simplwin.simplsharp-project-result/v2"
    assert result_a.report["result_kind"] == "cpz_packaged"
    assert result_a.report["project"]["lock_sha256"] == locked.sha256
    Draft202012Validator.check_schema(CPZ_PROFILE_SCHEMA)
    Draft202012Validator.check_schema(CPZ_REFERENCE_PROFILE_SCHEMA)
    Draft202012Validator.check_schema(PACKAGED_RESULT_SCHEMA)
    Draft202012Validator(PACKAGED_RESULT_SCHEMA).validate(result_a.report)
    assert result_a.report["remaining_gates"] == ["not-loaded-on-processor", "runtime-behavior-not-checked"]
    legacy = ["clz-consumption", "locked-product-cpz-processor-load", "sdk-firmware-compatibility-matrix"]
    Draft202012Validator(PACKAGED_RESULT_SCHEMA).validate({**result_a.report, "remaining_gates": legacy})
    Draft202012Validator(PACKAGED_RESULT_SCHEMA).validate(
        {k: v for k, v in result_a.report.items() if k != "remaining_gates"}
    )
    artifact = result_a.report["package"]["artifact"]
    assert artifact["relative_path"] == "Program.cpz"
    assert result_a.report["package"]["carriage"] == [
        {
            "filename": "Runtime.dat",
            "asset_id": "licensed/simplsharp/cpz/runtime",
            "version": "2.21.157",
            "sha256": sha256(b"locked-external-runtime").hexdigest(),
        }
    ]
    assert artifact in result_a.report["artifacts"]
    assert (
        artifact["sha256"]
        == sha256((tmp_path / "cpz-out-a/Program.cpz").read_bytes()).hexdigest()
    )
    assert (tmp_path / "cpz-out-a/Program.cpz").read_bytes() == (
        tmp_path / "cpz-out-b/Program.cpz"
    ).read_bytes()
    with zipfile.ZipFile(
        BytesIO((tmp_path / "cpz-out-a/Program.cpz").read_bytes())
    ) as cpz:
        assert set(cpz.namelist()) == {
            "Program.dll",
            "Program.pdb",
            "ProgramInfo.config",
            "Runtime.dat",
        }
    assert (
        json.loads((tmp_path / "cpz-out-a/compile-result.json").read_text())
        == result_a.report
    )


@pytest.mark.parametrize(
    ("option", "message"),
    [
        ({"package_extra_member": True}, "snapshot asset closure disagree"),
        ({"package_extra_asset": True}, "snapshot asset closure disagree"),
        ({"package_target_drift": True}, "target disagrees"),
    ],
)
def test_locked_cpz_profile_mismatch_fails_before_output(
    tmp_path: Path, toolchain, option: dict[str, bool], message: str
) -> None:
    store, project, manifest, lock, _ = _project(
        tmp_path, toolchain, package=True, **option
    )

    with pytest.raises(LockedSimplSharpBuildError, match=message):
        compile_locked_simplsharp_project(
            manifest,
            lock,
            store.root,
            tmp_path / "out",
            project_root=project,
            offline=True,
            dotnet_exe=toolchain.dotnet_exe,
            csc_dll=toolchain.csc_dll,
            reference_assemblies_dir=toolchain.reference_dir,
        )
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("mutation", ["absent", "mismatched"])
def test_locked_cpz_carriage_bytes_fail_closed(
    tmp_path: Path, toolchain, mutation: str
) -> None:
    store, project, manifest, lock, _ = _project(tmp_path, toolchain, package=True)
    descriptor = store.get_asset("licensed/simplsharp/cpz/runtime", "2.21.157")
    blob = store.blob_path(descriptor.sha256)
    blob.chmod(0o600)
    if mutation == "absent":
        blob.unlink()
        message = "asset bytes unavailable"
    else:
        blob.write_bytes(b"drift")
        message = "asset bytes failed digest"

    with pytest.raises(LockedSimplSharpBuildError, match=message):
        compile_locked_simplsharp_project(
            manifest,
            lock,
            store.root,
            tmp_path / "out",
            project_root=project,
            offline=True,
            dotnet_exe=toolchain.dotnet_exe,
            csc_dll=toolchain.csc_dll,
            reference_assemblies_dir=toolchain.reference_dir,
        )
    assert not (tmp_path / "out").exists()


def test_locked_cpz_compile_failure_uses_bounded_v2_result(
    tmp_path: Path, toolchain
) -> None:
    store, project, manifest, lock, _ = _project(
        tmp_path, toolchain, package=True, broken=True
    )
    result = compile_locked_simplsharp_project(
        manifest,
        lock,
        store.root,
        tmp_path / "out",
        project_root=project,
        offline=True,
        dotnet_exe=toolchain.dotnet_exe,
        csc_dll=toolchain.csc_dll,
        reference_assemblies_dir=toolchain.reference_dir,
    )

    assert result.success is False
    assert result.report["schema_version"] == "simplwin.simplsharp-project-result/v2"
    assert result.report["package"]["artifact"] is None
    Draft202012Validator(PACKAGED_RESULT_SCHEMA).validate(result.report)
    assert not (tmp_path / "out").exists()


def test_product_cli_reports_locked_cpz_result(
    tmp_path: Path, toolchain, capsys
) -> None:
    from simpl_compiler.product_cli import main

    store, project, manifest, lock, _ = _project(tmp_path, toolchain, package=True)
    code = main(
        [
            "simplsharp",
            "--manifest",
            str(manifest),
            "--lock",
            str(lock),
            "--store",
            str(store.root),
            "--output",
            str(tmp_path / "cli-out"),
            "--project-root",
            str(project),
            "--offline",
            "--dotnet",
            str(toolchain.dotnet_exe),
            "--csc",
            str(toolchain.csc_dll),
            "--net472-reference-directory",
            str(toolchain.reference_dir),
        ]
    )

    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == "simplwin.simplsharp-project-result/v2"
    assert report["result_kind"] == "cpz_packaged"
    assert report["output_dir"] == str(tmp_path / "cli-out")
    assert (tmp_path / "cli-out/Program.cpz").is_file()


def test_locked_source_drift_fails_before_toolchain_or_output(
    tmp_path: Path, toolchain
) -> None:
    store, project, manifest, lock, _ = _project(tmp_path, toolchain)
    (project / "src/Helper.cs").write_text("changed", encoding="utf-8")

    with pytest.raises(LockedSimplSharpBuildError, match="entrypoint bytes"):
        compile_locked_simplsharp_project(
            manifest,
            lock,
            store.root,
            tmp_path / "out",
            offline=True,
            dotnet_exe=toolchain.dotnet_exe,
            csc_dll=toolchain.csc_dll,
            reference_assemblies_dir=toolchain.reference_dir,
        )
    assert not (tmp_path / "out").exists()


def test_compile_failure_publishes_no_partial_output(tmp_path: Path, toolchain) -> None:
    store, project, manifest, lock, _ = _project(tmp_path, toolchain, broken=True)
    result = compile_locked_simplsharp_project(
        manifest,
        lock,
        store.root,
        tmp_path / "out",
        project_root=project,
        offline=True,
        dotnet_exe=toolchain.dotnet_exe,
        csc_dll=toolchain.csc_dll,
        reference_assemblies_dir=toolchain.reference_dir,
    )

    assert result.success is False
    assert result.report["result_kind"] == "compile_failure"
    assert "CS0103" in result.report["compiler"]["diagnostic_codes"]
    assert result.report["artifacts"] == []
    assert not (tmp_path / "out").exists()


def test_invalid_deadline_returns_bounded_failure_without_output(
    tmp_path: Path, toolchain
) -> None:
    store, project, manifest, lock, _ = _project(tmp_path, toolchain)
    result = compile_locked_simplsharp_project(
        manifest,
        lock,
        store.root,
        tmp_path / "out",
        project_root=project,
        offline=True,
        deadline_seconds=0,
        dotnet_exe=toolchain.dotnet_exe,
        csc_dll=toolchain.csc_dll,
        reference_assemblies_dir=toolchain.reference_dir,
    )

    assert result.success is False
    assert result.report["result_kind"] == "invalid_input"
    assert not (tmp_path / "out").exists()


def test_result_binds_every_source_digest(tmp_path: Path, toolchain) -> None:
    store, project, manifest, lock_path, lock = _project(tmp_path, toolchain)
    result = compile_locked_simplsharp_project(
        manifest,
        lock_path,
        store.root,
        tmp_path / "out",
        project_root=project,
        offline=True,
        dotnet_exe=toolchain.dotnet_exe,
        csc_dll=toolchain.csc_dll,
        reference_assemblies_dir=toolchain.reference_dir,
    )

    assert result.report["project"]["source_digests"] == dict(lock.source_digests)
    for item in result.report["compiler"]["inputs"]:
        path = project / item["relative_path"]
        assert item["sha256"] == sha256(path.read_bytes()).hexdigest()


def test_locked_toolchain_profile_mismatch_fails_before_output(
    tmp_path: Path, toolchain
) -> None:
    store, project, manifest, lock, _ = _project(
        tmp_path, toolchain, toolchain_drift=True
    )

    with pytest.raises(
        LockedSimplSharpBuildError, match="installed compiler toolchain"
    ):
        compile_locked_simplsharp_project(
            manifest,
            lock,
            store.root,
            tmp_path / "out",
            project_root=project,
            offline=True,
            dotnet_exe=toolchain.dotnet_exe,
            csc_dll=toolchain.csc_dll,
            reference_assemblies_dir=toolchain.reference_dir,
        )
    assert not (tmp_path / "out").exists()


def _set_up_store(tmp_path: Path, *, sdk: bool = True) -> AssetStore:
    from simplwin_project.simplsharp_sdk import import_program_sdk

    store = AssetStore(tmp_path / "assets", create=True, read_only=False)
    gates = {"license": "passed", "provenance": "passed", "integrity": "passed"}
    files = {"SimplSharpPro.exe": b"host", "SimplSharpHelperInterface.dll": b"helper", "SimplSharpData.dat": b"data"}
    receipt = {"schema_version": "simplwin.local-installation/v1", "tables": "installed/tables@1",
               "runtime": "installed/splus-runtime@1", "gates": gates}
    if sdk:
        receipt["simplsharp_sdk"] = import_program_sdk(
            store, {"SimplSharpHelperInterface.dll": sha256(b"helper").hexdigest()}, "9.9.9", lambda release: files, gates)
    else:
        receipt.update(simplsharp_sdk=None, simplsharp_sdk_refusal="the SDK packages were unreachable")
    (store.root / "installation.json").write_bytes(canonical_json(receipt))
    return store


def test_pro_inputs_lock_the_set_up_sdk_files_and_this_hosts_compiler(tmp_path: Path, toolchain) -> None:
    from simplwin_clz.cpz_package import parse_package_profile
    from simplwin_clz.project_build import create_simplsharp_pro_inputs

    store = _set_up_store(tmp_path)
    manifest = tmp_path / "simplwin.project.json"
    manifest.write_text(json.dumps({"target_profile": "example/pro", "asset_snapshots": [{"role": "old"}]}))
    options = {"program_version": "1.2.3.4", "compiled_on": "2026-01-02T03:04:05+00:00", "dotnet_exe": toolchain.dotnet_exe,
               "csc_dll": toolchain.csc_dll, "reference_assemblies_dir": toolchain.reference_dir}

    result = create_simplsharp_pro_inputs(store.root, "example/pro", manifest_path=manifest, **options)

    assert create_simplsharp_pro_inputs(store.root, "example/pro", **options)["asset_snapshots"] == result["asset_snapshots"]
    assert json.loads(manifest.read_text())["asset_snapshots"] == result["asset_snapshots"]
    assert [item["role"] for item in result["asset_snapshots"]] == ["sdk", "simplsharp-cpz"]
    package = store.get_snapshot(result["asset_snapshots"][1]["snapshot_id"], result["asset_snapshots"][1]["version"])
    assets = [store.get_asset(item.asset_id, item.version) for item in package.assets]
    profile = next(item for item in assets if item.kind == "simplsharp-cpz-profile")
    parsed = parse_package_profile(store.blob_path(profile.sha256).read_bytes())
    assert parsed.sdk_version == "9.9.9" and parsed.program_version == "1.2.3.4"
    assert {item.filename for item in parsed.members} == {"SimplSharpPro.exe", "SimplSharpHelperInterface.dll", "SimplSharpData.dat"}
    assert {item.filename for item in parsed.compile_references} == {"SimplSharpPro.exe", "SimplSharpHelperInterface.dll"}
    with pytest.raises(LockedSimplSharpBuildError, match="different target_profile"):
        create_simplsharp_pro_inputs(store.root, "example/other", manifest_path=manifest, **options)


def test_pro_inputs_refuse_a_store_without_sdk_files(tmp_path: Path) -> None:
    from simplwin_clz.project_build import create_simplsharp_pro_inputs

    store = _set_up_store(tmp_path, sdk=False)
    with pytest.raises(LockedSimplSharpBuildError, match="the SDK packages were unreachable.*simplwin setup"):
        create_simplsharp_pro_inputs(store.root, "example/pro", program_version="1.0.0.0", compiled_on="2026-01-02T03:04:05+00:00")
