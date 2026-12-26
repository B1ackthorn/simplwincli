"""A new project appears whole and buildable, or nothing appears. Every table here is synthetic."""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath

import pytest

from simpl_compiler import project_build
from simpl_compiler.dataset import snapshot as snap
from simpl_compiler.table_route import splus_reuse
from simpl_compiler.tests.table_route_fixtures import ROLE_PATHS, TABLE_BYTES
from simplwin_assets import AssetRef, AssetSnapshot, AssetStore
from simplwin_authoring import new_project
from simplwin_authoring.engine import AuthoringError
from simplwin_authoring.tests.test_program_creation import DEVICES, ENVIRONMENTS, GATES, SLOTS, SYMBOLS, TABLES, _changed
from simplwin_catalog.tests.test_device_construction import DEVICE, SYMBOL, _table
from simplwin_project import ProjectLock, native_intake, setup, splus_outputs
from simplwin_project.cli import main
from simplwin_project.tests.test_native_intake import _include_dir
from smw_parser.parse_smw import RawDocument

RACK = (*DEVICES, DEVICE)
#: The organizer finds the logic folder by this name and class code.
LOGIC = (*({key: {"Program": "Logic", "300": "156"}.get(value, value) for key, value in block.items()} for block in SYMBOLS),
         {**SYMBOL, "Smpl-C": "1", "CompilerCode6": "-12"})

#: The class code is the one the shipped catalog gives or-2.
OR = {"ObjTp": "Symbol", "Name": "OR", "Code": "3", "Smpl-C": "1", "CompilerCode": "70", "NumFixedInputs": "2", "NumFixedOutputs": "1"}


def installed_store(root: Path, monkeypatch, *, devices=RACK, symbols=LOGIC) -> Path:
    """The store `simplwin setup` leaves, with synthetic tables and an invented runtime."""

    identity = splus_reuse.version_identity
    monkeypatch.setattr(splus_reuse, "PINNED_VERSION", splus_reuse.VersionKeys(
        file=identity("stamp.cfg"), section=identity("Stamp"), key=identity("Include")))
    monkeypatch.setattr(native_intake, "SHIPPED_SECTION", identity("Ship"))
    central = AssetStore(root / "central", create=True)
    tables = {**TABLE_BYTES, "iodev": _table("77", *SLOTS, *devices, *ENVIRONMENTS), "symlib2": _table("78", *symbols)}
    refs = []
    for role, data in tables.items():
        source = root / role
        source.write_bytes(data)
        asset = central.import_file(source, asset_id=f"synthetic/{role}", version=TABLES[1], kind="database", logical_path=ROLE_PATHS[role],
                                    source_uri="test://tables", license_class="organization-licensed", distribution="server-only")
        refs.append(AssetRef(asset.asset_id, asset.version, asset.sha256))
    central.create_snapshot(AssetSnapshot(*TABLES, tuple(refs), created_utc="2000-01-01T00:00:00Z", compatibility={
        snap.ARCHIVE_WRITER_VERSION_KEY: "9.1234.56", snap.SOURCE_ENVIRONMENT_VERSION_KEY: "9.1234", snap.INCLUDE_DAT_VERSION_KEY: "1.2.3",
        snap.CRESTRON_DATABASE_KEY: "6.7", snap.DEVICE_DATABASE_KEY: "8.9", snap.SNIPPET_LISTS_KEY: json.dumps([[], []])}))
    central.mark_validated(*TABLES, GATES)
    store = central.root
    runtime = native_intake.import_installed_runtime(store, _include_dir(root), snapshot_id="installed/splus-runtime", gates=GATES)
    editor = root / "editor" / "app.exe"
    editor.parent.mkdir()
    editor.write_bytes(b"fixture")
    editor.with_name("smpwin.ini").write_text("[CompilerSettings]\nGenerateCrosspointRouteFile=False\n")
    (store / setup.RECEIPT).write_text(json.dumps({
        "schema_version": setup.SCHEMA, "tables": "@".join(TABLES), "runtime": runtime["selector"], "gates": GATES, "ide": str(editor)}))
    return store


@pytest.fixture
def store(tmp_path, monkeypatch):
    return installed_store(tmp_path, monkeypatch)


@pytest.fixture
def jobs(tmp_path):
    folder = tmp_path / "jobs"
    folder.mkdir()
    return folder


@pytest.fixture
def create(store, capsys):
    def run(model, destination):
        code = main(["--store", str(store), "create", model, str(destination)])
        printed = capsys.readouterr()
        return code, json.loads(printed.err if code else printed.out)

    return run


def tree(folder: Path) -> dict[str, bytes | str | None]:
    """Every entry below a folder, with file bytes and link targets."""

    return {path.relative_to(folder).as_posix(): os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
            for path in folder.rglob("*")}


def test_one_command_publishes_a_locked_project_that_builds(create, store, jobs):
    code, made = create("SP-9", jobs / "Hall")
    assert code == 0
    assert set(tree(jobs)) == {"Hall", "Hall/Program", "Hall/Program/Hall.smw", "Hall/simplwin.lock.json", "Hall/simplwin.project.json"}
    assert (made["manifest"], made["lock"], made["program"]) == tuple(
        str(jobs / "Hall" / name) for name in ("simplwin.project.json", "simplwin.lock.json", "Program/Hall.smw"))
    assert (made["control_system"]["model"], made["native_build_checked"], made["donor_program_consulted"]) == ("SP-9", True, False)
    assert made["source_sha256"] == sha256(Path(made["program"]).read_bytes()).hexdigest()
    assert made["lock_sha256"] == ProjectLock.load(made["lock"]).sha256
    assert made["unproven"]
    built = project_build.compile_locked_project(made["manifest"], made["lock"], store)
    assert {"Hall.lpz", "Hall.sig"} <= set(built.artifacts)
    recorded = [data for data in (*tree(jobs).values(), *tree(store).values()) if isinstance(data, bytes)]
    assert not any(b".simplwin-create-" in data for data in recorded)


def test_the_same_model_and_name_give_the_same_program(create, jobs):
    made = []
    for folder in ("north", "south"):
        (jobs / folder).mkdir()
        made.append(create("SP-9", jobs / folder / "Hall")[1])
    assert made[0]["source_sha256"] == made[1]["source_sha256"]
    assert made[0]["project_id"] == made[1]["project_id"]


@pytest.mark.parametrize(("model", "code", "detail"), [
    ("SP-1", "PROGRAM-MODEL-UNSUPPORTED", "SP-1"),
    ("sp9", "PROGRAM-MODEL-UNKNOWN", "near names: SP-9"),
    ("SP-9 Net", "PROGRAM-MODEL-UNKNOWN", "SP-9 Net"),
    ("", None, "supply one processor model"),
    (" ", None, "supply one processor model"),
    ("S" * 129, None, "supply one processor model"),
])
def test_a_model_it_cannot_create_is_refused_by_name(create, store, jobs, model, code, detail):
    before = tree(store)
    status, refusal = create(model, jobs / "Hall")
    assert (status, refusal["refusal"], refusal["code"]) == (2, "project-create-refusal", code)
    assert detail in refusal["detail"]
    assert tree(jobs) == {} and tree(store) == before


def test_the_folder_name_must_suit_the_program_it_names(create, jobs):
    for name in ("Hall\u00e9", "Hall#2", "H" * 61):
        status, refusal = create("SP-9", jobs / name)
        assert status == 2 and "project folder name" in refusal["detail"], name
    assert tree(jobs) == {}
    assert create("SP-9", jobs / ("H" * 60))[0] == 0


def test_a_processor_with_an_unproven_revision_is_refused(tmp_path, monkeypatch, jobs):
    store = installed_store(tmp_path, monkeypatch, devices=_changed(RACK, "SP-9", SbObjRev="2"))
    with pytest.raises(ValueError, match="DEVICE-TREE-UNPROVEN"):
        new_project.create_program_project("SP-9", jobs / "Hall", store)
    assert tree(jobs) == {}


def test_a_program_the_compiler_refuses_is_not_published(tmp_path, monkeypatch, jobs):
    store = installed_store(tmp_path, monkeypatch, symbols=_changed(LOGIC, "Port Card", "Smpl-C", "CompilerCode6"))
    with pytest.raises(ValueError, match="image-unbuilt"):
        new_project.create_program_project("SP-9", jobs / "Hall", store)
    assert tree(jobs) == {}


def test_the_first_logic_goes_into_an_empty_program(tmp_path, monkeypatch, jobs, capsys):
    from simplwin_authoring.cli import main as author

    store = installed_store(tmp_path, monkeypatch, symbols=(*LOGIC, OR))
    made = new_project.create_program_project("SP-9", jobs / "Hall", store)
    names = {"wall": "Wall_On", "table": "Table_On", "either": "Either_On"}
    pins = [{"ref": "local", "signal_id": key} for key in names]
    (tmp_path / "operations.json").write_text(json.dumps([{
        "op": "insert-stock-symbol", "step_id": "add-or", "operation_id": "insert-or-2", "query": "or-2", "comment": "",
        "parent": {"ref": "original", "handle": 4}, "input_cues": {"I1": pins[0], "I2": pins[1]}, "output_cues": {"O1": pins[2]},
        "signals": [{"signal_id": key, "mode": "create", "handle": None, "name": name, "signal_type": "digital"}
                    for key, name in names.items()]}]))
    project = ["--manifest", made["manifest"], "--lock", made["lock"], "--store", str(store)]
    assert author(["intent-draft", *project, "--operations", str(tmp_path / "operations.json")]) == 0
    (tmp_path / "intent.json").write_text(capsys.readouterr().out)
    assert author(["intent-bundle", *project, "--intent", str(tmp_path / "intent.json"), "--output", str(jobs / "Logic"),
                   "--authorize-write"]) == 0
    signals = {block.get("Nm"): block.get("H") for block in RawDocument.parse(jobs / "Logic/Program/Hall.smw").of_type("Sg")}
    # The header reserves handles 1 to 3 for the constant and local nodes.
    assert signals == {"Wall_On": "4", "Table_On": "5", "Either_On": "6"}
    built = project_build.compile_locked_project(jobs / "Logic/simplwin.project.json", jobs / "Logic/simplwin.lock.json", store)
    assert {"Hall.lpz", "Hall.sig"} <= set(built.artifacts)


def test_windows_locks_only_a_folder_that_lasts_as_the_origin(store, jobs, monkeypatch, capsys):
    def windows(folder: Path) -> str:
        return str(PureWindowsPath("C:/", *folder.resolve(strict=True).parts[1:]))

    def origins(lock: str) -> list[str]:
        assets = AssetStore(store, read_only=True)
        locked = [assets.get_asset(ref.asset_id, ref.version) for ref in ProjectLock.load(lock).assets]
        return [json.loads(assets.blob_path(item.sha256).read_bytes())["directory"]
                for item in locked if item.kind == splus_outputs.SOURCE_ORIGIN_KIND]

    monkeypatch.setattr(splus_outputs, "_windows_directory", windows)
    made = new_project.create_program_project("SP-9", jobs / "Hall", store)
    assert origins(made["lock"]) == []
    recorded = [data for data in (*tree(jobs).values(), *tree(store).values()) if isinstance(data, bytes)]
    assert not any(b".simplwin-create-" in data for data in recorded)

    assert main(["--store", str(store), "adopt", made["program"], str(jobs / "Peer"), "--installed"]) == 0
    assert origins(json.loads(capsys.readouterr().out)["lock"]) == [windows(jobs / "Hall/Program")]


@pytest.mark.parametrize("contents", [None, "mine"])
def test_a_folder_that_appears_during_the_build_is_kept(store, jobs, monkeypatch, contents):
    build = new_project.compile_locked_project

    def build_then_collide(*arguments):
        build(*arguments)
        (jobs / "Hall").mkdir()
        if contents is not None:
            (jobs / "Hall" / "notes.txt").write_text(contents)

    monkeypatch.setattr(new_project, "compile_locked_project", build_then_collide)
    with pytest.raises(AuthoringError, match="appeared"):
        new_project.create_program_project("SP-9", jobs / "Hall", store)
    assert tree(jobs) == {"Hall": None, **({} if contents is None else {"Hall/notes.txt": b"mine"})}


def test_an_existing_or_unreachable_destination_is_refused_unchanged(create, store, jobs):
    (jobs / "taken").mkdir()
    (jobs / "taken" / "notes.txt").write_text("mine")
    (jobs / "file").write_text("mine")
    links = {"linked": jobs / "taken", "dangling": jobs / "absent", "storelink": store}
    try:
        for name, target in links.items():
            (jobs / name).symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create symlinks")
    before = tree(jobs), tree(store)
    for destination in (
        jobs / "taken", jobs / "file", jobs / "linked", jobs / "dangling", jobs / "absent" / "Hall", jobs / "file" / "Hall",
        jobs / "linked" / "Hall", jobs / "storelink" / "Hall", store, store / "Hall", store / "objects" / "Hall",
    ):
        status, refusal = create("SP-9", destination)
        assert (status, refusal["refusal"]) == (2, "project-create-refusal"), destination
        assert "project folder" in refusal["detail"], destination
    assert (tree(jobs), tree(store)) == before


def test_a_caller_store_cannot_share_the_new_folder(store, jobs):
    for own in (jobs / "Hall", jobs / "Hall" / "assets"):
        with pytest.raises(AuthoringError, match="outside the asset store"):
            new_project.create_program_project("SP-9", jobs / "Hall", own, installation=store)
    assert tree(jobs) == {}


def test_a_caller_store_receives_the_locked_inputs_and_the_installation_is_only_read(store, jobs, tmp_path):
    before = tree(store)
    own = tmp_path / "own"
    made = new_project.create_program_project("SP-9", jobs / "Hall", own, installation=store)
    assert {"Hall.lpz", "Hall.sig"} <= set(project_build.compile_locked_project(made["manifest"], made["lock"], own).artifacts)
    assert tree(store) == before


@pytest.mark.parametrize("damage", ["missing", "linked", "other schema"])
def test_a_store_without_a_setup_receipt_names_the_remedy(create, store, jobs, tmp_path, damage):
    receipt = store / setup.RECEIPT
    text = receipt.read_text()
    receipt.unlink()
    if damage == "linked":
        (tmp_path / "receipt.json").write_text(text)
        try:
            receipt.symlink_to(tmp_path / "receipt.json")
        except (OSError, NotImplementedError):
            pytest.skip("this platform cannot create symlinks")
    elif damage == "other schema":
        receipt.write_text(text.replace(setup.SCHEMA, "other/v1"))
    status, refusal = create("SP-9", jobs / "Hall")
    assert status == 2 and "simplwin setup" in refusal["detail"]
    assert tree(jobs) == {}
