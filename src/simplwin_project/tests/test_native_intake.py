from __future__ import annotations

from hashlib import sha256
import json
import zipfile
from pathlib import Path

import pytest

from simplwin_fsio import write_atomic
from simpl_compiler.table_route import splus_reuse
from simplwin_assets import AssetRef, AssetSnapshot, AssetStore
from simplwin_project import native_intake as intake
from simplwin_project.adopt import ProjectAdoptError, adopt_program_project
from simplwin_project.cli import main
from simplwin_project.tests.test_module_selection import source as module_references

ROOT = Path(__file__).resolve().parents[3]
MODULES = ROOT / "corpus/workflows/simplplus-module-insertion-v13/modules"
GATES = {"integrity": "passed", "provenance": "passed", "license": "passed"}
TABLES = ("synthetic/tables", "1.0")
OLD = 1_600_000_000


@pytest.fixture(autouse=True)
def synthetic_version_file(monkeypatch):
    identity = splus_reuse.version_identity
    keys = splus_reuse.VersionKeys(file=identity("stamp.cfg"), section=identity("Stamp"), key=identity("Include"))
    monkeypatch.setattr(splus_reuse, "PINNED_VERSION", keys)
    monkeypatch.setattr(intake, "SHIPPED_SECTION", identity("Ship"))


def _include_dir(root: Path, *, stamp: str = "1.2.3", shipped: tuple[str, ...] = ("Run.exe", "Data.dat")) -> Path:
    folder = root / "installation/include"
    folder.mkdir(parents=True)
    listing = "".join(f"File{number}={name}\r\n" for number, name in enumerate(shipped, 1))
    (folder / "stamp.cfg").write_text(f"[Stamp]\r\nInclude={stamp}\r\n[Ship]\r\n{listing}[Other]\r\nFile1=Elsewhere.dll\r\n")
    for name in ("Run.exe", "Data.dat", "Host.dll", "readme.txt"):
        (folder / name).write_bytes(name.encode() * 8)
    return folder


def _assets(store: AssetStore, snapshot_id: str, version: str) -> dict[str, dict]:
    found = {}
    for reference in store.get_snapshot(snapshot_id, version).assets:
        descriptor = store.get_asset(reference.asset_id, reference.version)
        found[Path(descriptor.logical_path).name] = {"kind": descriptor.kind, **dict(descriptor.metadata)}
    return found


def _central(root: Path, *, compatibility=None, tables=None) -> Path:
    store = AssetStore(root / "central", create=True, read_only=False)
    refs = []
    tables = tables or {f"tables/{name}": name.encode() * 4 for name in ("first.tio", "second.cfg")}
    for logical_path, data in tables.items():
        name = Path(logical_path).name
        path = root / name
        path.write_bytes(data)
        descriptor = store.import_file(
            path, asset_id=f"{TABLES[0]}/{name}", version=TABLES[1], kind="dataset-file", logical_path=logical_path,
            source_uri="test://tables", license_class="organization-licensed", distribution="server-only",
        )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    store.create_snapshot(AssetSnapshot(*TABLES, tuple(refs), created_utc="2000-01-01T00:00:00Z", compatibility=compatibility or {}))
    store.mark_validated(*TABLES, GATES)
    return store.root


@pytest.mark.parametrize("case", ["case collision", "qualified", "missing", "symlink", "ambiguous declaration"])
def test_configured_macro_search_refuses_unproven_inputs(tmp_path, case):
    job = tmp_path / "job"
    macros = tmp_path / "macros"
    job.mkdir()
    macros.mkdir()
    program = job / "Room.smw"
    name = "Choice.umc"
    source = module_references("Other\\" + name if case == "qualified" else name)
    if case == "ambiguous declaration":
        source = source.replace(b"Nm=Choice.umc", b"Nm=Choice.umc\r\nNm=Other.umc")
    program.write_bytes(source)
    candidate = macros / name
    if case == "missing":
        (macros / "sibling").mkdir()
        candidate = macros / "sibling" / name
    candidate.write_bytes(module_references())
    if case == "case collision":
        if (macros / name.upper()).exists():
            pytest.skip("case-insensitive filesystem")
        (macros / name.upper()).write_bytes(candidate.read_bytes())
    if case == "symlink":
        (job / name).symlink_to(candidate)
    with pytest.raises(ProjectAdoptError, match="case-colliding|qualified|missing|non-symlink|ambiguous"):
        adopt_program_project(program, tmp_path / "adopted", tmp_path / "store", gates=GATES, tables=TABLES,
                              library_store=_central(tmp_path), user_module_root=macros)
    assert not (tmp_path / "adopted").exists()


def test_runtime_import_positions_the_listed_files_and_keeps_the_version_file(tmp_path) -> None:
    include = _include_dir(tmp_path)
    extra = tmp_path / "sdk/Extra.dll"
    extra.parent.mkdir()
    extra.write_bytes(b"extra")
    result = intake.import_installed_runtime(
        tmp_path / "store", include, snapshot_id="installed/runtime", gates=GATES, host_files=[extra]
    )
    assert result["include_stamp"] == "1.2.3" and result["shipped_files"] == 2 and result["files"] == 5
    store = AssetStore(tmp_path / "store", read_only=True)
    assets = _assets(store, "installed/runtime", result["version"])
    assert {name: meta.get("archive_position") for name, meta in assets.items()} == {
        "Run.exe": "0", "Data.dat": "1", "Host.dll": None, "stamp.cfg": None, "Extra.dll": None,
    }
    assert {meta["kind"] for meta in assets.values()} == {intake.RUNTIME_FILE_KIND}
    assert store.validation_report("installed/runtime", result["version"])["gates"] == GATES
    again = intake.import_installed_runtime(
        tmp_path / "store", include, snapshot_id="installed/runtime", gates=GATES, host_files=[extra]
    )
    assert again["version"] == result["version"]


@pytest.mark.parametrize(
    "case,code",
    [
        ("no-version-file", intake.IMPORT_NO_VERSION_FILE),
        ("no-stamp", intake.IMPORT_NO_STAMP),
        ("no-list", intake.IMPORT_NO_SHIPPED),
        ("listed-file-absent", intake.IMPORT_SHIPPED_MISSING),
        ("host-repeats-a-name", intake.IMPORT_HOST_CONFLICT),
    ],
)
def test_runtime_import_refuses_by_name(tmp_path, case, code) -> None:
    include = _include_dir(
        tmp_path,
        stamp="" if case == "no-stamp" else "1.2.3",
        shipped=() if case == "no-list" else ("Run.exe", "Absent.dll") if case == "listed-file-absent" else ("Run.exe",),
    )
    if case == "no-version-file":
        (include / "stamp.cfg").unlink()
    hosts = [include / "Host.dll"] if case == "host-repeats-a-name" else []
    with pytest.raises(intake.NativeIntakeError) as refused:
        intake.import_installed_runtime(tmp_path / "store", include, snapshot_id="installed/runtime", gates=GATES, host_files=hosts)
    assert refused.value.code == code
    assert not (tmp_path / "store").exists()


ARCHIVED_SDK = b"archive build"


def _include_archive(root: Path, include: Path, *, changed: str | None = None) -> Path:
    archive = root / "installation/include.zip"
    with zipfile.ZipFile(archive, "w") as writer:
        for path in sorted(include.iterdir()):
            writer.writestr(path.name, path.read_bytes() + (b"!" if path.name == changed else b""))
        writer.writestr("Sdk.dll", ARCHIVED_SDK)
        writer.writestr("Sdk.xml", b"documentation")
        writer.writestr("Unpackaged.dll", b"only in the archive")
    return archive


def _sdk_package(root: Path, copies: dict[str, bytes], release: str = "1.2.3") -> Path:
    package = root / f"packages/sdk/{release}"
    for relative, data in copies.items():
        (package / relative).parent.mkdir(parents=True, exist_ok=True)
        (package / relative).write_bytes(data)
    (package / "sdk.nuspec").write_text(f"<package><metadata><version>{release}</version></metadata></package>")
    return package


def test_work_extraction_locks_only_the_archived_runtime_and_sdk(tmp_path):
    work = _include_dir(tmp_path)
    archive = _include_archive(tmp_path, work)
    (work / "Sdk.dll").write_bytes(ARCHIVED_SDK)
    (work / "Project.dll").write_bytes(b"locally compiled module")
    options = dict(snapshot_id="installed/work", gates=GATES, work_extraction=True)
    with pytest.raises(intake.NativeIntakeError, match=intake.IMPORT_WORK_NEEDS_ARCHIVE):
        intake.import_installed_runtime(tmp_path / "store", work, **options)
    result = intake.import_installed_runtime(tmp_path / "store", work, include_archive=archive, **options)
    store = AssetStore(tmp_path / "store", read_only=True)
    assets = _assets(store, result["snapshot_id"], result["version"])
    assert set(assets) == {"Run.exe", "Data.dat", "Host.dll", "stamp.cfg", "Sdk.dll"}
    assert "archive_position" not in assets["Sdk.dll"]
    assert assets["Sdk.dll"]["include_archive_sha256"] == result["include_archive_sha256"]
    (work / "Sdk.dll").write_bytes(b"different SDK")
    with pytest.raises(intake.NativeIntakeError, match=intake.IMPORT_ARCHIVE_MISMATCH):
        intake.import_installed_runtime(tmp_path / "store", work, include_archive=archive, **options)


def _runtime_blob(store: AssetStore, snapshot_id: str, version: str, name: str) -> bytes:
    for reference in store.get_snapshot(snapshot_id, version).assets:
        descriptor = store.get_asset(reference.asset_id, reference.version)
        if Path(descriptor.logical_path).name == name:
            return store.blob_path(descriptor.sha256).read_bytes()
    raise AssertionError(name)


def test_runtime_import_takes_each_sdk_file_as_the_package_copy_the_include_archive_lists(tmp_path) -> None:
    include = _include_dir(tmp_path)
    archive = _include_archive(tmp_path, include)
    package = _sdk_package(
        tmp_path,
        {
            "lib/a/Sdk.dll": b"another build",
            "lib/a/Unpackaged.dll": b"another build of it",
            "lib/b/Sdk.dll": ARCHIVED_SDK,
            "lib/b/Sdk.xml": b"documentation",
        },
    )
    result = intake.import_installed_runtime(
        tmp_path / "store", include, snapshot_id="installed/runtime", gates=GATES,
        include_archive=archive, sdk_packages=[package],
    )
    assert result["sdk_host_files"] == ["Sdk.dll"] and result["files"] == 5
    store = AssetStore(tmp_path / "store", read_only=True)
    assets = _assets(store, "installed/runtime", result["version"])
    assert "archive_position" not in assets["Sdk.dll"] and "Sdk.xml" not in assets and "Unpackaged.dll" not in assets
    assert _runtime_blob(store, "installed/runtime", result["version"], "Sdk.dll") == ARCHIVED_SDK


@pytest.mark.parametrize(
    "case,code",
    [
        ("archive-unreadable", intake.IMPORT_ARCHIVE_UNREADABLE),
        ("folder-file-not-the-archive-copy", intake.IMPORT_ARCHIVE_MISMATCH),
        ("version-file-not-the-archive-copy", intake.IMPORT_ARCHIVE_MISMATCH),
        ("package-of-another-release", intake.IMPORT_SDK_RELEASE),
        ("package-supplies-nothing", intake.IMPORT_SDK_PACKAGE),
        ("package-without-archive", intake.IMPORT_SDK_NEEDS_ARCHIVE),
        ("host-file-not-the-archive-copy", intake.IMPORT_HOST_NOT_ARCHIVED),
    ],
)
def test_runtime_import_from_the_include_archive_refuses_by_name(tmp_path, case, code) -> None:
    include = _include_dir(tmp_path)
    changed = {"folder-file-not-the-archive-copy": "Host.dll", "version-file-not-the-archive-copy": "stamp.cfg"}.get(case)
    archive = _include_archive(tmp_path, include, changed=changed)
    if case == "archive-unreadable":
        archive.write_bytes(b"not an archive")
    copies = {
        "package-of-another-release": {"lib/a/Sdk.dll": b"another build"},
        "package-supplies-nothing": {"lib/a/Other.dll": ARCHIVED_SDK},
    }.get(case, {"lib/b/Sdk.dll": ARCHIVED_SDK})
    package = _sdk_package(tmp_path, copies, release="9.9.9")
    hosts = []
    if case == "host-file-not-the-archive-copy":
        hosts = [tmp_path / "Sdk.dll"]
        hosts[0].write_bytes(b"a library's own copy")
    with pytest.raises(intake.NativeIntakeError) as refused:
        intake.import_installed_runtime(
            tmp_path / "store", include, snapshot_id="installed/runtime", gates=GATES, host_files=hosts,
            include_archive=None if case == "package-without-archive" else archive, sdk_packages=[package],
        )
    assert refused.value.code == code
    if case == "package-of-another-release":
        assert "9.9.9" in str(refused.value)
    assert not (tmp_path / "store").exists()


def _locked_container(store: AssetStore, root: Path, monkeypatch, host: tuple[str, ...]) -> AssetSnapshot:
    from simpl_compiler.table_route import splus_layout

    class Layout:
        pass

    Layout.host = host
    monkeypatch.setattr(splus_layout, "read_members", lambda data: {})
    monkeypatch.setattr(splus_layout, "layout", lambda members, **_: Layout())
    container = root / "Vendor.clz"
    container.write_bytes(b"container")
    descriptor = store.import_file(
        container, asset_id="p/modules/vendor", version="1", kind="simplsharp-module", logical_path="modules/Vendor.clz",
        source_uri="test://", license_class="organization-licensed", distribution="full-mirror",
        metadata={"source_relative_path": "Vendor.clz"},
    )
    return AssetSnapshot("p/user", "1", (AssetRef(descriptor.asset_id, "1", descriptor.sha256),), created_utc="2000-01-01T00:00:00Z")


def test_a_library_host_file_missing_from_the_runtime_is_named(tmp_path, monkeypatch) -> None:
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    runtime = intake.import_installed_runtime(store.root, _include_dir(tmp_path), snapshot_id="installed/runtime", gates=GATES)
    modules = _locked_container(store, tmp_path, monkeypatch, ("Linked.dll", "Host.dll"))
    with pytest.raises(intake.NativeIntakeError) as refused:
        intake.require_host_files(store, [modules], store.get_snapshot("installed/runtime", runtime["version"]))
    assert refused.value.code == intake.RUNTIME_HOST_MISSING and "Linked.dll" in str(refused.value)
    assert "Host.dll" not in str(refused.value) and "--program" in str(refused.value)


def test_a_runtime_imported_against_the_include_archive_supplies_the_library_host_files(tmp_path, monkeypatch) -> None:
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    include = _include_dir(tmp_path)
    runtime = intake.import_installed_runtime(
        store.root, include, snapshot_id="installed/runtime", gates=GATES,
        include_archive=_include_archive(tmp_path, include), sdk_packages=[_sdk_package(tmp_path, {"lib/b/Sdk.dll": ARCHIVED_SDK})],
    )
    modules = _locked_container(store, tmp_path, monkeypatch, ("Sdk.dll",))
    intake.require_host_files(store, [modules], store.get_snapshot("installed/runtime", runtime["version"]))


def test_cli_imports_a_runtime_and_refuses_with_its_code(tmp_path, capsys) -> None:
    gates = tmp_path / "gates.json"
    gates.write_text(json.dumps(GATES))
    include = _include_dir(tmp_path)
    assert main(["--store", str(tmp_path / "store"), "import-runtime", str(include), "--gates", str(gates)]) == 0
    assert json.loads(capsys.readouterr().out)["include_stamp"] == "1.2.3"
    archive = _include_archive(tmp_path, include)
    package = _sdk_package(tmp_path, {"lib/b/Sdk.dll": ARCHIVED_SDK})
    assert main([
        "--store", str(tmp_path / "store"), "import-runtime", str(include), "--gates", str(gates),
        "--include-archive", str(archive), "--sdk-package", str(package),
    ]) == 0
    assert json.loads(capsys.readouterr().out)["sdk_host_files"] == ["Sdk.dll"]
    (include / "stamp.cfg").unlink()
    assert main(["--store", str(tmp_path / "store"), "import-runtime", str(include), "--gates", str(gates)]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == intake.IMPORT_NO_VERSION_FILE


def test_declare_installation_reads_and_locks_observed_stamps(tmp_path, capsys):
    from simpl_compiler.tests.test_dataset_snapshot import _complete
    from simpl_compiler.dataset.snapshot import DatasetSnapshot
    from simplwin_toolchain.tests.test_installed_generation import _pe, _tio

    store, base = _complete(tmp_path)
    include = _include_dir(tmp_path) / "stamp.cfg"
    ide = tmp_path / "installed.exe"
    ide.write_bytes(_pe("1.2300.00", identity={"ProductName": "SIMPL Windows", "CompanyName": "Crestron Electronics, Inc.",
                                       "FileDescription": "SIMPL Windows Application"}))
    keys = r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Crestron Electronics Inc."
    export = ("Windows Registry Editor Version 5.00\r\n"
              f'[{keys}\\Crestron Database]\r\n"Version"="1.02"\r\n'
              f'[{keys}\\Device Database]\r\n"Version"="3.4"\r\n')
    registry = tmp_path / "databases.reg"
    registry.write_text(export, encoding="utf-16")
    snippet = tmp_path / "one.tio"
    snippet.write_bytes(_tio("7"))
    (tmp_path / "two.tio").write_bytes(_tio("8"))
    gates = tmp_path / "gates.json"
    gates.write_text(json.dumps(GATES))
    args = ["--store", str(store.root), "declare-installation", "--tables", f"{base.snapshot_id}@{base.version}",
            "--registry", str(registry), "--ide", str(ide), "--include-version-file", str(include),
            "--programming", str(tmp_path), "--symbol-snippets", "One.tio", "Two.tio", "--device-snippets", "One.tio",
            "--gates", str(gates)]
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out) == result
    declared = store.get_snapshot(*result["tables"].split("@"))
    dataset = DatasetSnapshot(store, declared)
    assert set(declared.assets) == set(base.assets) and declared.version == base.version
    assert dataset.declared_databases == ("1.02", "3.4")
    assert dataset.host_versions[:2] == ("1.2300.00", "1.2.3")
    assert dataset.archive_writer_version == "9.99.99"
    assert dataset.snippets == ("One.tio 7", "Two.tio 8", "One.tio 7")
    assert declared.validation["symbol-snippet-1-sha256"] == sha256(snippet.read_bytes()).hexdigest()
    assert declared.validation["include-version-file-sha256"] == sha256(include.read_bytes()).hexdigest()
    assert declared.validation["ide-executable-sha256"] == sha256(ide.read_bytes()).hexdigest()
    assert declared.validation["database-registry-sha256"] == sha256(registry.read_bytes()).hexdigest()
    assert store.get_snapshot(base.snapshot_id, base.version).to_dict() == base.to_dict()
    empty = [arg for arg in args if arg not in {"One.tio", "Two.tio"}]
    assert main(empty) == 0
    assert json.loads(capsys.readouterr().out)["versions"]["snippet-lists"] == "[[],[]]"
    snippet.write_bytes(_tio("9"))
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["tables"] != result["tables"]
    snippet.unlink()
    assert main(args) == 2
    assert "missing installed symbol snippet" in capsys.readouterr().err
    (tmp_path / "symlib.tio").write_bytes(_tio("1"))
    assert main(["symlib.tio" if arg == "One.tio" else arg for arg in args]) == 2
    assert "differs from its locked table" in capsys.readouterr().err
    registry.write_text(export + f'[{keys}\\Device Database]\r\n"Version"="5"\r\n', encoding="utf-16")
    assert main(args) == 2
    assert "Device Database registry key" in capsys.readouterr().err


def _panel_source(header: str = "") -> bytes:
    return (
        f"[BEGIN]\r\nObjTp=Hd\r\n{header}[END]\r\n"
        "[BEGIN]\r\nObjTp=VTP\r\nH=1\r\nSGDFile=..\\Interfaces\\Panel.sgd\r\n[END]\r\n"
        "[BEGIN]\r\nObjTp=CED\r\nH=4\r\nGUID=AB-CD\r\n[END]\r\n"
    ).encode("latin-1")


def test_adoption_takes_the_panel_definition_copies_the_route_reads(tmp_path, monkeypatch) -> None:
    from simpl_compiler.table_route import flatten

    (tmp_path / "PANEL.SGD_").write_bytes(b"definition")
    (tmp_path / "Other.sgd_").write_bytes(b"definition")
    assert intake.resolve_panel_definitions(_panel_source(), tmp_path) == [tmp_path / "PANEL.SGD_"]
    with pytest.raises(intake.ProjectAdoptError, match="SgRefresh"):
        intake.resolve_panel_definitions(_panel_source("SgRefresh=1\r\n"), tmp_path)
    (tmp_path / "PANEL.SGD_").unlink()
    (tmp_path / "PANEL.SGD_").symlink_to(tmp_path / "Other.sgd_")
    with pytest.raises(intake.NativeIntakeError) as refused:
        intake.resolve_panel_definitions(_panel_source(), tmp_path)
    assert refused.value.code == intake.PANEL_DEFINITION_NOT_REGULAR
    monkeypatch.setattr(flatten, "panel_definition_references", lambda blocks, **kw: ([(None, "other.SGD_")], ""))
    assert intake.resolve_panel_definitions(_panel_source(), tmp_path) == [tmp_path / "Other.sgd_"]


def test_panel_definitions_read_a_hard_link_once_in_reference_order(tmp_path):
    from simpl_compiler.table_route.flatten import panel_definition_files

    original = tmp_path / "First.sgd_"
    alias = tmp_path / "Second.sgd_"
    original.touch()
    alias.hardlink_to(original)
    assert panel_definition_files(tmp_path, ("second.sgd_", "first.sgd_")) == [alias]


def test_installation_lookup_distinguishes_a_hard_link_from_a_copy(tmp_path):
    from simplwin_project.setup import _locate

    source = tmp_path / "Symbols.tio"
    source.touch()
    alternate = tmp_path / "cfg" / "Symbols.tio"
    alternate.parent.mkdir()
    alternate.hardlink_to(source)
    assert _locate(tmp_path, "symbols.tio", "cfg/symbols.tio").name == source.name
    alternate.unlink()
    alternate.touch()
    with pytest.raises(ValueError, match="multiple installation inputs"):
        _locate(tmp_path, "symbols.tio", "cfg/symbols.tio")


def test_archive_as_runtime_input_uses_embedded_hosts(tmp_path):
    folder = _include_dir(tmp_path)
    archive = _include_archive(tmp_path, folder)
    (folder / "Host.dll").write_bytes(b"stale installation copy")
    result = intake.import_installed_runtime(tmp_path / "store", archive, gates=GATES, snapshot_id="installed/runtime",
                                            extractions=[folder])
    store = AssetStore(tmp_path / "store", read_only=True)
    assets = _assets(store, result["snapshot_id"], result["version"])
    assert {"Unpackaged.dll", "Sdk.dll", "Host.dll", "Data.dat"} <= assets.keys()
    assert "Sdk.xml" not in assets
    assert _runtime_blob(store, result["snapshot_id"], result["version"], "Sdk.dll") == ARCHIVED_SDK
    assert assets["Host.dll"]["include_archive_sha256"] == result["include_archive_sha256"]


@pytest.mark.parametrize("fault", [None, "archive", "host", "version", "stale", "duplicate pin"])
def test_encrypted_include_compares_extractions_and_host_manifest(tmp_path, monkeypatch, fault):
    folder = _include_dir(tmp_path)
    archive = _include_archive(tmp_path, folder)
    reference = tmp_path / "Program.lpz"
    with zipfile.ZipFile(reference, "w") as writer:
        writer.writestr("Run.exe", (folder / "Run.exe").read_bytes())
        writer.writestr("Sdk.dll", b"stale" if fault == "stale" else ARCHIVED_SDK)
    (folder / "Run.exe").write_bytes(b"stale")
    original = zipfile.ZipFile.infolist

    def entries(bundle):
        rows = original(bundle)
        if bundle.filename and Path(bundle.filename).suffix.casefold() == ".dat":
            for row in rows:
                row.flag_bits |= 1
        return rows

    monkeypatch.setattr(zipfile.ZipFile, "infolist", entries)
    def digest(data):
        return sha256(data).hexdigest()
    manifest = tmp_path / "hosts.json"
    profile = {"include_sha256": digest(archive.read_bytes()), "version_sha256": digest((folder / "stamp.cfg").read_bytes()),
               "files": {"Sdk.dll": digest(ARCHIVED_SDK)}}
    if fault in ("archive", "version"):
        profile["include_sha256" if fault == "archive" else "version_sha256"] = "a" * 64
    elif fault == "host":
        profile["files"]["Sdk.dll"] = "a" * 64
    manifest.write_text(json.dumps(profile))
    if fault == "duplicate pin":
        manifest.write_text(manifest.read_text().replace('"Sdk.dll": ', '"Sdk.dll": null, "Sdk.dll": '))
    options = dict(gates=GATES, host_manifest=manifest, extractions=[folder, reference], snapshot_id="installed/runtime")
    if fault:
        with pytest.raises(intake.NativeIntakeError) as caught:
            intake.import_installed_runtime(tmp_path / "store", archive, **options)
        assert caught.value.code == intake.IMPORT_ARCHIVE_MISMATCH
    else:
        report = intake.import_installed_runtime(tmp_path / "store", archive, **options)
        assert report["files"] == 5
        store = AssetStore(tmp_path / "store", read_only=True)
        assert _runtime_blob(store, report["snapshot_id"], report["version"], "Sdk.dll") == ARCHIVED_SDK


def test_include_password_requires_a_private_bounded_file(tmp_path):
    import os

    archive = _include_archive(tmp_path, _include_dir(tmp_path))
    secret = tmp_path / "archive-key"
    def import_with_secret():
        intake.import_installed_runtime(
            tmp_path / "store", archive, gates=GATES, snapshot_id="installed/runtime", archive_password_file=secret,
        )
    write_atomic(secret, b"x" * 4097)
    with pytest.raises(intake.NativeIntakeError, match="size limit"):
        import_with_secret()
    if os.name != "nt":
        secret.write_bytes(b"fixture")
        secret.chmod(0o644)
        with pytest.raises(intake.NativeIntakeError, match="private and readable"):
            import_with_secret()
    assert not (tmp_path / "store").exists()
