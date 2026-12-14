from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import zipfile

import pytest

from simpl_compiler.tests.test_first_run import _installation, _listing_converter, _publishable_job
from simplwin_assets import (AssetStore, LayeredSecretResolver, SourceError, TransientSourceError,
                             UpdateCoordinator)
from simplwin_assets.sources import CrestronProduct
from simplwin_catalog.installed_library import OFFICIAL_MODULES
from simplwin_project import crestron_sources, crestron_update as cu
from simplwin_project.setup import selected_installation

ENVIRONMENT = {
    "SIMPLWIN_CRESTRON_MASTER_INSTALLER_USERNAME": "synthetic-user",
    "SIMPLWIN_CRESTRON_MASTER_INSTALLER_PASSWORD": "synthetic-password",
}
PRODUCTS = {"9": ("Crestron Database", "crestron_database", "228.70.002.00", b"control"),
            "10": ("Device Database", "device_database", "200.475.002.00", b"device"),
            "2": ("SIMPL Windows", "simpl_windows", "4.3200.02.01", b"ide")}


class Manifest:
    def __init__(self, manifest_url):
        pass

    def discover(self):
        return tuple(
            CrestronProduct(pid, name, version, "11/10/2026", f"/software/{stem}/{stem}_{version}.exe", len(body) + 8, ())
            for pid, (name, stem, version, body) in PRODUCTS.items())

    def download_url(self, product):
        raise AssertionError("sftp only")


def sftp(failures=0, log=None):
    state = {"left": failures}

    class Sftp:
        def __init__(self, host, *, host_key_sha256, credentials, secrets, port=22, **_):
            self.credentials, self.secrets = credentials, secrets

        def download(self, remote_path, destination):
            self.secrets.resolve(self.credentials.username_ref)
            self.secrets.resolve(self.credentials.password_ref)
            if log is not None:
                log.append(remote_path)
            if state["left"]:
                state["left"] -= 1
                raise TransientSourceError("SFTP transfer stalled: no data for 60 seconds")
            body = next(b for _, stem, _, b in PRODUCTS.values() if f"/{stem}_" in remote_path)
            Path(destination).write_bytes(body + b"\0" * 8)
            return len(body) + 8

    return Sftp


@pytest.fixture()
def fake_extractor(tmp_path, monkeypatch):
    source = tmp_path / "vendor-source"
    programming = _installation(source)
    ide = next(source.rglob("smpwin.exe"))

    def extract(installer, destination, *, executable=None):
        kind = Path(installer).read_bytes()[:-8]
        destination = Path(destination)
        (destination / "app").mkdir(parents=True)
        if kind == b"control":
            shutil.copytree(programming, destination / "app" / "Programming")
            shutil.copytree(programming.parent / "Modules", destination / "app" / "Modules")
            (destination / "app" / "Modules" / "Synthetic Relay.usp").write_text(
                "#CATEGORY \"0\" \n#DEFINE_CONSTANT SIZE 4\nDIGITAL_INPUT go;\nDIGITAL_OUTPUT done;\n"
                "PUSH go { done = 1; }\n")
        elif kind == b"ide":
            shutil.copy(ide, destination / "app" / "smpwin.exe")
        else:
            (destination / "app" / "Programming").mkdir()
            shutil.copy(programming / "iodev.tio", destination / "app" / "Programming" / "iodev.tio")
        return destination

    monkeypatch.setattr("simplwin_catalog.device_generation.extract_installer", extract)
    return extract


def run(tmp_path, *, store="assets", **kwargs):
    kwargs.setdefault("resolver", LayeredSecretResolver(None, ENVIRONMENT))
    kwargs.setdefault("coordinator", UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp()))
    kwargs.setdefault("force", True)
    kwargs.setdefault("sleep", lambda _: None)
    return cu.run_update(tmp_path / store, tmp_path / "crestron", **kwargs)


def test_secret_resolver_reads_files_then_environment_and_never_echoes_values(tmp_path):
    (tmp_path / "secrets/crestron").mkdir(parents=True)
    (tmp_path / "secrets/crestron/master-installer-username").write_text("file-user\n")
    (tmp_path / "secrets/crestron/master-installer-username").chmod(0o600)
    resolver = LayeredSecretResolver(tmp_path / "secrets", {"SIMPLWIN_CRESTRON_MASTER_INSTALLER_PASSWORD": "env-password"})
    assert resolver.resolve(crestron_sources.USERNAME_REF) == "file-user"
    assert resolver.resolve(crestron_sources.PASSWORD_REF) == "env-password"
    with pytest.raises(SourceError, match="SIMPLWIN_CRESTRON_MASTER_INSTALLER_USERNAME") as refused:
        LayeredSecretResolver(None, {}).resolve(crestron_sources.USERNAME_REF)
    assert "file-user" not in str(refused.value)


def test_promote_run_builds_the_plain_folder_and_the_surfaces_follow_the_receipt(tmp_path, fake_extractor):
    result = run(tmp_path)
    assert result["status"] == "promoted", result
    assert {a["asset_id"] for a in result["acquired"]} == {
        "crestron/control-database-installer", "crestron/device-database-installer", "crestron/simpl-windows-installer"}
    folder = tmp_path / "crestron/generations/228.70.002.00+200.475.002.00"
    assert (folder / "Simpl/smpwin.exe").is_file() and (folder / "databases.reg").is_file()
    assert any(p.name.casefold() == "symlib.tio" for p in (folder / "Cresdb/Programming").iterdir())
    assert (tmp_path / "crestron/current").resolve() == folder.resolve()
    receipt = selected_installation(tmp_path / "assets")
    assert receipt["generation"]["id"] == "228.70.002.00+200.475.002.00"
    assert json.loads(receipt["versions"]["snippet-lists"]) == [[["Symlib2.Tio", "9001"]]] * 2
    status = cu.read_status(tmp_path / "assets")
    assert status["current"]["crestron_database"] == "228.70.002.00"
    assert status["last_update"]["status"] == "promoted"
    from simplwin_catalog.device_generation import load_name_index

    document, provenance = load_name_index(AssetStore(tmp_path / "assets", read_only=True))
    assert document["generation"]["crestron_database"] == "228.70.002.00" and provenance["promoted"]
    assert "synthetic-password" not in json.dumps(result)


@pytest.mark.parametrize("legacy_declaration", [False, True])
def test_master_installer_adoption_stamps_the_executables_product_version(tmp_path, fake_extractor, monkeypatch, legacy_declaration):
    from simplwin_cli import main
    from simplwin_project import setup

    assert run(tmp_path)["status"] == "promoted"
    store = AssetStore(tmp_path / "assets")
    receipt = selected_installation(store.root)
    _listing_converter(Path(receipt["ide"]).parent, monkeypatch)
    if legacy_declaration:
        snapshot = store.get_snapshot(*receipt["tables"].split("@"))
        versions = {**snapshot.compatibility, "source-environment-version": "9.99.99"}
        snapshot = replace(snapshot, snapshot_id="test/legacy-tables", compatibility=versions)
        store.create_snapshot(snapshot)
        store.mark_validated(snapshot.snapshot_id, snapshot.version, receipt["gates"])
        receipt.update(tables=f"{snapshot.snapshot_id}@{snapshot.version}", versions=versions)
        (store.root / setup.RECEIPT).write_text(json.dumps(receipt))
    job = _publishable_job(tmp_path)
    project = tmp_path / "project"
    output = tmp_path / "output"
    assert main(["project", "--store", str(store.root), "adopt", str(job), str(project)]) == 0
    assert main(["build", "smw", "--store", str(store.root), "--manifest", str(project / "simplwin.project.json"),
                 "--lock", str(project / "simplwin.lock.json"), "--output", str(output)]) == 0
    with zipfile.ZipFile(output / "Job.lpz") as archive:
        boot = archive.read("boot.bt")
        assert b"SourceEnvironmentVersion=SIMPL Windows v1.2300\r\n" in boot
        assert b"SnippetInfo1=Symlib2.Tio 9001" in boot.splitlines()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_update_accepts_roots_reached_through_a_linked_parent(tmp_path, fake_extractor, capsys):
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)

    result = run(alias)
    assert result["status"] == "promoted", result
    folder = real.resolve() / "crestron" / "generations" / result["promoted"]["id"]
    assert Path(result["promoted"]["folder"]) == folder
    assert cu.main(["--store", str(alias / "assets"), "--status"]) == 0
    assert json.loads(capsys.readouterr().out)["current"]["folder"] == str(folder)

    status = real / "assets" / cu.STATUS_FILE
    outside = status.rename(tmp_path / "outside.json")
    status.symlink_to(outside)
    assert cu.main(["--store", str(alias / "assets"), "--status"]) == 0
    assert json.loads(capsys.readouterr().out)["last_update"] is None


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
@pytest.mark.parametrize("linked_path", ["generations", "generations/228.70.002.00+200.475.002.00"])
def test_update_refuses_linked_generation_paths(tmp_path, fake_extractor, linked_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "crestron" / linked_path
    link.parent.mkdir(parents=True)
    link.symlink_to(outside, target_is_directory=True)

    result = run(tmp_path)
    assert result["status"] == "failed" and result["failed"]["reason"] == "linked-path"
    assert list(outside.iterdir()) == []
    assert not (tmp_path / "assets/installation.json").exists()


def test_second_run_reports_current_and_downloads_nothing(tmp_path, fake_extractor):
    run(tmp_path)
    again = run(tmp_path, coordinator=UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp(log=(calls := []))))
    assert again["status"] == "current" and again["acquired"] == [] and calls == []


def test_a_stalled_download_is_retried_cleanly(tmp_path, fake_extractor):
    result = run(tmp_path, coordinator=UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp(failures=2)))
    assert result["status"] == "promoted"
    assert [e["event"] for e in result["events"]].count("retry") == 2
    assert not (tmp_path / "crestron/.staging").exists()


def test_exhausted_retries_fail_with_a_reason_and_leave_the_previous_generation_serving(tmp_path, fake_extractor):
    run(tmp_path)
    before = (tmp_path / "assets/installation.json").read_bytes()
    PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.71.001.00", b"control")
    try:
        failing = run(tmp_path, retries=1, coordinator=UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp(failures=9)))
    finally:
        PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.70.002.00", b"control")
    assert failing["status"] == "failed" and failing["failed"]["reason"] == "download-stalled"
    assert (tmp_path / "assets/installation.json").read_bytes() == before
    assert cu.read_status(tmp_path / "assets")["last_update"]["status"] == "failed"
    assert (tmp_path / "crestron/current").resolve().name == "228.70.002.00+200.475.002.00"


def test_missing_credentials_fail_by_name_and_change_nothing(tmp_path, fake_extractor):
    result = run(tmp_path, resolver=LayeredSecretResolver(None, {}))
    assert result["status"] == "failed" and result["failed"]["reason"] == "credentials-missing"
    assert not (tmp_path / "assets/installation.json").exists()
    assert "SIMPLWIN_CRESTRON_MASTER_INSTALLER_USERNAME" in result["failed"]["detail"]
    assert "crestron/master-installer-username" in result["failed"]["detail"]
    assert "SIMPLWIN_SECRET_ROOT" in result["failed"]["detail"]


def test_notify_only_reports_without_downloading(tmp_path, fake_extractor):
    result = run(tmp_path, mode="notify-only", coordinator=UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp(log=(calls := []))))
    assert result["status"] == "notify-only" and result["update_available"] is True and calls == []
    assert not (tmp_path / "assets/installation.json").exists()


def test_acquire_mode_indexes_a_candidate_without_promoting(tmp_path, fake_extractor):
    result = run(tmp_path, mode="acquire")
    assert result["status"] == "acquired" and result["candidate"] == "228.70.002.00+200.475.002.00"
    assert not (tmp_path / "assets/installation.json").exists()
    assert not (tmp_path / "crestron/current").exists()
    document, provenance = __import__("simplwin_catalog.device_generation", fromlist=["x"]).load_name_index(
        AssetStore(tmp_path / "assets", read_only=True))
    assert provenance["promoted"] is False


def test_a_failed_import_leaves_the_previous_receipt(tmp_path, fake_extractor, monkeypatch):
    run(tmp_path)
    before = (tmp_path / "assets/installation.json").read_bytes()
    PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.71.001.00", b"control")
    monkeypatch.setattr(cu, "import_folder", lambda *a, **k: (_ for _ in ()).throw(ValueError("tables refused")))
    try:
        failing = run(tmp_path)
    finally:
        PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.70.002.00", b"control")
    assert failing["status"] == "failed" and (tmp_path / "assets/installation.json").read_bytes() == before
    assert failing["serving"]["crestron_database"] == "228.70.002.00"


def test_a_second_generation_keeps_the_first_generations_tables_for_existing_locks(tmp_path, fake_extractor):
    run(tmp_path)
    first = selected_installation(tmp_path / "assets")
    PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.71.001.00", b"control")
    try:
        second = run(tmp_path)
    finally:
        PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.70.002.00", b"control")
    assert second["status"] == "promoted" and second["previous"]["crestron_database"] == "228.70.002.00"
    now = selected_installation(tmp_path / "assets")
    assert now["tables"] != first["tables"] and now["generation"]["crestron_database"] == "228.71.001.00"
    kept = json.loads((tmp_path / "assets/installation.json.previous").read_text())
    assert kept["tables"] == first["tables"]
    store = AssetStore(tmp_path / "assets", read_only=True)
    snapshot_id, _, version = first["tables"].rpartition("@")
    assert store.get_snapshot(snapshot_id, version) and store.validation_report(snapshot_id, version)
    from simplwin_catalog.device_generation import list_generations, load_name_index

    assert list_generations(store) == ["228.70.002.00", "228.71.001.00"]
    assert load_name_index(store)[0]["generation"]["crestron_database"] == "228.71.001.00"
    assert load_name_index(store, "228.70.002.00")[1]["promoted"] is False


def test_the_default_lookup_serves_the_promoted_generation_not_the_newest_candidate(tmp_path, fake_extractor):
    run(tmp_path)
    PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.71.001.00", b"control")
    try:
        run(tmp_path, mode="acquire")
    finally:
        PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.70.002.00", b"control")
    from simplwin_catalog.device_generation import list_generations, load_name_index

    store = AssetStore(tmp_path / "assets", read_only=True)
    assert list_generations(store)[-1] == "228.71.001.00"
    assert load_name_index(store)[0]["generation"]["crestron_database"] == "228.70.002.00"


def test_failure_reasons_are_named_not_guessed_from_substrings():
    key = ValueError("RUNTIME-IMPORT-INCLUDE-ARCHIVE-MISMATCH: encrypted include member Version.ini needs its verified "
                     "installed extraction or archive password file")
    assert cu.classify(key) == "include-archive-key-required"
    assert cu.classify(ValueError("RUNTIME-IMPORT-FILES-NOT-PUBLIC: no public source carries SplusLibrary.dll")) == "runtime-files-missing"
    assert cu.classify(ValueError("RUNTIME-IMPORT-SDK-RELEASE-MISMATCH: none of the 8 newest")) == "sdk-release-not-found"
    assert cu.classify(TransientSourceError("SFTP transfer stalled: no data for 60 seconds")) == "download-stalled"
    assert cu.classify(ValueError("installed extraction is missing")) == "update-failed"


def test_an_unchanged_include_archive_reuses_the_imported_runtime_without_a_key(tmp_path, fake_extractor):
    run(tmp_path)
    first = selected_installation(tmp_path / "assets")
    PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.71.001.00", b"control")
    try:
        run(tmp_path)
    finally:
        PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.70.002.00", b"control")
    second = selected_installation(tmp_path / "assets")
    assert second["runtime"] == first["runtime"] and second["include_archive_sha256"] == first["include_archive_sha256"]


def test_a_rerun_after_a_failed_import_reuses_the_staged_index(tmp_path, fake_extractor, monkeypatch):
    real = cu.import_folder
    monkeypatch.setattr(cu, "import_folder", lambda *a, **k: (_ for _ in ()).throw(ValueError("tables refused")))
    assert run(tmp_path)["status"] == "failed"
    shutil.rmtree(tmp_path / "crestron/generations")
    monkeypatch.setattr(cu, "import_folder", real)
    assert run(tmp_path)["status"] == "promoted"


def test_first_setup_retries_with_an_ordinary_program_after_a_runtime_refusal(tmp_path, fake_extractor, monkeypatch):
    from simplwin_project.tests.test_runtime_sources import (
        MEMBERS, Packages, PUBLIC, REFERENCES, encrypted_archive, program, supply, work_folder,
    )

    encrypted_archive(next((tmp_path / "vendor-source").rglob("Include4.dat")))
    lpz = program(tmp_path / "Program.lpz")
    work = work_folder(tmp_path / "SPlsWork", ("Version.ini",))
    options = dict(sdk_supply=supply(tmp_path, Packages({"9.9.9": PUBLIC})), refresh_runtime=True,
                   program_sdk=lambda _: {"SimplSharpHelperInterface.dll": MEMBERS["SimplSharpHelperInterface.dll"],
                                          "SimplSharpPro.exe": b"synthetic"})
    refused = run(tmp_path, extractions=[work], **options)
    assert refused["failed"]["reason"] == "runtime-files-missing" and "SplusLibrary.dll" in refused["failed"]["detail"]
    assert not (tmp_path / "assets/installation.json").exists()
    monkeypatch.setattr(cu, "assemble_folder", lambda *a, **kw: pytest.fail("generation already extracted"))
    monkeypatch.setattr("simplwin_catalog.device_generation.refresh_generation",
                        lambda **kw: pytest.fail("store already has the device snapshot"))
    retried = run(tmp_path, extractions=[work, lpz], **options)
    assert retried["status"] == "promoted" and retried["modules"]["reused"] and not retried["acquired"]
    first = selected_installation(tmp_path / "assets")
    assert first["missing_compile_references"] == list(REFERENCES)
    assert set(REFERENCES).isdisjoint(first["runtime_members"])
    (work / REFERENCES[-1]).write_bytes(MEMBERS[REFERENCES[-1]])
    assert run(tmp_path, extractions=[work, lpz], **options)["status"] == "promoted"
    supplemented = selected_installation(tmp_path / "assets")
    assert supplemented["missing_compile_references"] == list(REFERENCES[:-1])
    assert set(supplemented["runtime_members"]) == {*first["runtime_members"], REFERENCES[-1]}
    assert supplemented["shipped_runtime_files"] == first["shipped_runtime_files"]


def test_shared_generation_populates_a_fresh_store_without_extracting_again(tmp_path, fake_extractor, monkeypatch):
    from simplwin_catalog.device_generation import load_name_index

    assert run(tmp_path)["status"] == "promoted"
    monkeypatch.setattr(cu, "assemble_folder", lambda *a, **kw: pytest.fail("generation already extracted"))
    result = run(tmp_path, store="second-store")
    assert result["status"] == "promoted", result
    assert result["modules"]["reused"] is False
    for name in ("assets", "second-store"):
        index, provenance = load_name_index(AssetStore(tmp_path / name, read_only=True))
        assert provenance["promoted"]
        assert index["generation"]["crestron_database"] == result["promoted"]["crestron_database"]
    first, second = (selected_installation(tmp_path / name) for name in ("assets", "second-store"))
    assert (first["tables"], first["runtime"]) == (second["tables"], second["runtime"])


def library_ids(root):
    from simplwin_catalog.library import list_libraries

    return {(item["library_id"], item["version"]) for item in list_libraries(AssetStore(root, read_only=True))["libraries"]}


def test_setup_and_update_index_the_generations_official_modules(tmp_path, fake_extractor):
    from simplwin_catalog.installed_library import installed_library

    messages = []
    result = run(tmp_path, log=messages.append)
    assert result["status"] == "promoted" and result["modules"]["reused"] is False
    assert "Indexed 2 component files" in messages
    receipt = selected_installation(tmp_path / "assets")
    with installed_library(tmp_path / "assets", receipt["tables"].split("@")) as library:
        assert library.macro_selection("Fixture.cmc")["version"] == result["modules"]["version"]
    assert (OFFICIAL_MODULES, "228.70.002.00") in library_ids(tmp_path / "assets")
    from simplwin_catalog.library import search_library

    found = search_library(AssetStore(tmp_path / "assets", read_only=True), "Synthetic Relay")
    assert any("Synthetic Relay" in str(item) for item in found["results"])
    assert cu.import_modules(AssetStore(tmp_path / "assets"), tmp_path / "crestron/current", "228.70.002.00", "200.475.002.00")["reused"]


def test_current_download_upgrades_a_modules_only_index_without_replacing_its_pin(tmp_path, fake_extractor, monkeypatch):
    from simplwin_catalog import library_ingest
    from simplwin_catalog.installed_library import installed_library
    from simplwin_catalog.library import INDEX_PREFIX

    def modules_only(store, folder, version, device, **kwargs):
        return library_ingest.import_library(store, folder / "Cresdb/Modules", library_id=OFFICIAL_MODULES,
                                             version=version, origin="official", generation=version, device_database=device)

    with monkeypatch.context() as old:
        old.setattr(cu, "import_modules", modules_only)
        old.setattr(library_ingest, "OFFICIAL_MODULES", "unused")
        old.setattr(cu, "matching_index", lambda *_: True)
        result = run(tmp_path)
    assert result["status"] == "promoted", result
    store = AssetStore(tmp_path / "assets")
    tables = selected_installation(store.root)["tables"].split("@")
    with installed_library(store.root, tables) as library:
        assert library is None
    previous = store.get_asset(f"{INDEX_PREFIX}/{OFFICIAL_MODULES}", "228.70.002.00")
    repaired = run(tmp_path)
    assert repaired["status"] == "current" and not repaired["modules"]["reused"]
    assert store.get_asset(*previous.key) == previous
    with installed_library(store.root, tables) as library:
        assert library.macro_selection("Fixture.cmc")["version"] == tables[1]


def test_acquire_mode_indexes_the_modules_without_promoting(tmp_path, fake_extractor):
    result = run(tmp_path, mode="acquire")
    assert result["status"] == "acquired" and result["modules"]["library_id"] == OFFICIAL_MODULES
    assert not (tmp_path / "assets/installation.json").exists()


def test_the_receipt_is_written_last_after_the_channel_and_the_link(tmp_path, fake_extractor, monkeypatch):
    from simplwin_catalog.device_generation import GENERATION_SNAPSHOT

    seen = {}
    real = cu.write_receipt

    def watch(store_root, receipt):
        seen["channel"] = AssetStore(store_root, read_only=True).resolve_channel(GENERATION_SNAPSHOT).version
        seen["link"] = (tmp_path / "crestron/current").resolve().name
        real(store_root, receipt)

    monkeypatch.setattr(cu, "write_receipt", watch)
    assert run(tmp_path)["status"] == "promoted"
    assert seen == {"channel": "228.70.002.00", "link": "228.70.002.00+200.475.002.00"}


def test_a_failed_first_commit_withdraws_the_channel_and_the_link(tmp_path, fake_extractor, monkeypatch):
    from simplwin_assets import AssetNotFoundError
    from simplwin_catalog.device_generation import GENERATION_SNAPSHOT

    monkeypatch.setattr(cu, "write_receipt", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    failed = run(tmp_path)
    assert failed["status"] == "failed" and failed["promoted"] is None
    assert not (tmp_path / "assets/installation.json").exists()
    assert not (tmp_path / "crestron/current").is_symlink()
    with pytest.raises(AssetNotFoundError):
        AssetStore(tmp_path / "assets", read_only=True).resolve_channel(GENERATION_SNAPSHOT)


def test_a_failed_later_commit_restores_the_previous_channel_and_link(tmp_path, fake_extractor, monkeypatch):
    from simplwin_catalog.device_generation import GENERATION_SNAPSHOT

    run(tmp_path)
    before = (tmp_path / "assets/installation.json").read_bytes()
    monkeypatch.setattr(cu, "write_receipt", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.71.001.00", b"control")
    try:
        failed = run(tmp_path)
    finally:
        PRODUCTS["9"] = ("Crestron Database", "crestron_database", "228.70.002.00", b"control")
    assert failed["status"] == "failed"
    assert (tmp_path / "assets/installation.json").read_bytes() == before
    assert (tmp_path / "crestron/current").resolve().name == "228.70.002.00+200.475.002.00"
    assert AssetStore(tmp_path / "assets", read_only=True).resolve_channel(GENERATION_SNAPSHOT).version == "228.70.002.00"


@pytest.mark.parametrize("reason", ["credentials-missing", "credentials-rejected", "host-key-mismatch"])
def test_a_login_failure_waits_out_the_minimum_interval(tmp_path, fake_extractor, reason):
    failing = run(tmp_path, force=False, resolver=LayeredSecretResolver(None, {}))
    assert failing["failed"]["reason"] == "credentials-missing"
    if reason != "credentials-missing":
        status = json.loads((tmp_path / "assets/crestron-update.json").read_text())
        status["failed"]["reason"] = reason
        (tmp_path / "assets/crestron-update.json").write_text(json.dumps(status))
    stored = (tmp_path / "assets/crestron-update.json").read_bytes()
    again = run(tmp_path, force=False, coordinator=UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp(log=(calls := []))))
    assert again["status"] == "not-due" and calls == []
    assert (tmp_path / "assets/crestron-update.json").read_bytes() == stored


def test_a_transient_failure_recovers_before_the_minimum_interval(tmp_path, fake_extractor):
    failing = run(tmp_path, force=False, retries=1, coordinator=UpdateCoordinator(crestron_factory=Manifest, sftp_factory=sftp(failures=9)))
    assert failing["failed"]["reason"] == "download-stalled"
    assert run(tmp_path, force=False)["status"] == "promoted"


def test_a_pre_update_store_takes_the_runtime_from_its_installed_extraction_and_then_carries_it(tmp_path, fake_extractor):
    run(tmp_path)
    folder = tmp_path / "crestron/current"
    programming = next(p for p in (folder / "Cresdb").iterdir() if p.name.casefold() == "programming")
    include = next(p for p in programming.iterdir() if p.name.casefold() == "include4.dat")
    work = tmp_path / "SPlsWork"
    work.mkdir()
    (work / "Version.ini").write_text("[Version]\nInclude.dat (PRO3)=1.2.3\n[ExtractAdditionalLogos]\nFile1=Example.dat\n")
    (work / "Example.dat").write_bytes(b"synthetic runtime")
    receipt = json.loads((tmp_path / "assets/installation.json").read_text())
    receipt.pop("include_archive_sha256")
    (tmp_path / "assets/installation.json").write_text(json.dumps(receipt))
    assert cu.reusable_runtime(tmp_path / "assets", include) is None
    redone = cu.import_folder(tmp_path / "assets", folder, generation=receipt["generation"], extractions=[work])
    from hashlib import sha256

    assert redone["include_archive_sha256"] == sha256(include.read_bytes()).hexdigest()
    cu.write_receipt(tmp_path / "assets", redone)
    assert cu.reusable_runtime(tmp_path / "assets", include)["selector"] == redone["runtime"]


def test_a_changed_include_archive_asks_for_its_inputs_again_with_a_named_reason(tmp_path, fake_extractor):
    from simplwin_project.runtime_sources import SdkSupply
    from simplwin_project.tests.test_runtime_sources import MEMBERS, encrypted_archive

    run(tmp_path)
    folder = tmp_path / "crestron/current"
    programming = next(p for p in (folder / "Cresdb").iterdir() if p.name.casefold() == "programming")
    include = next(p for p in programming.iterdir() if p.name.casefold() == "include4.dat")
    include.write_bytes(encrypted_archive(tmp_path / "next.dat", {**MEMBERS, "SplusLibrary.dll": b"next release"}).read_bytes())
    with pytest.raises(cu.UpdateError, match="include4.dat changed") as refused:
        cu.import_folder(tmp_path / "assets", folder, generation={}, sdk_supply=lambda index: SdkSupply("9.9.10"))
    assert refused.value.reason == "runtime-files-missing" and "--program" in str(refused.value)


def test_the_attested_extraction_mode_is_gone(tmp_path):
    with pytest.raises(SystemExit):
        cu.main(["--store", str(tmp_path), "--attest-extraction"])


def test_the_promoted_generation_resolves_to_the_folder_the_update_wrote(tmp_path, fake_extractor):
    from simplwin_project import generation_folder

    assert run(tmp_path)["status"] == "promoted"
    folder = generation_folder.promoted_folder(tmp_path / "assets", environ={})
    assert folder.generation == "228.70.002.00+200.475.002.00"
    assert folder.root == (tmp_path / "crestron/generations" / folder.generation).resolve()


def test_update_reports_busy_while_another_holder_has_the_lock(tmp_path):
    from simplwin_fsio import FileLock

    home = tmp_path / "crestron"
    home.mkdir()
    with FileLock(home / ".update.lock"):
        result = run(tmp_path)
    assert result["status"] == "busy"
    assert not (tmp_path / "assets" / cu.STATUS_FILE).exists()
