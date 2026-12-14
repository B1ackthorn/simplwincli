from hashlib import sha256
from dataclasses import replace
from pathlib import Path
import zipfile

import pytest

from simplwin_toolchain.ir_discovery import discover_ir_inputs, prepare_ir_lock
from simplwin_toolchain.ir_inputs import IrAssetLock, IrInputError, derive_ir_expectation

from .test_ir_inputs import driver, source


@pytest.mark.parametrize("whc,origin", [("1", "stock"), ("2", "user"), ("2", "project"), ("4", "project")])
def test_source_selects_one_case_insensitive_driver_and_records_its_blob(tmp_path, whc, origin):
    blob = driver("On", "Off")
    (tmp_path / "DEVICE.IR").write_bytes(blob)
    options = {f"{origin}_search_roots": [tmp_path]}
    found = discover_ir_inputs(source(origin=whc), **options)
    assert found.lock.assets[0].filename == "Device.ir"
    assert found.lock.assets[0].origin == origin
    assert found.lock.assets[0].sha256 == sha256(blob).hexdigest()
    assert [command.name for command in found.expectation.commands] == ["On", "Off"]


def test_stock_archive_selection_is_case_insensitive_and_archive_is_pinned(tmp_path):
    stock = tmp_path / "cresirdb.zip"
    blob = driver("On", "Off")
    with zipfile.ZipFile(stock, "w") as archive:
        archive.writestr("DEVICE.IR", blob)
        archive.writestr("Unused.ir", b"not selected")
    found = discover_ir_inputs(source(), stock_archive_path=stock)
    assert found.lock.stock_archive_sha256 == sha256(stock.read_bytes()).hexdigest()
    assert found.lock.stock_archive_bytes == stock.stat().st_size
    assert dict(found.assets) == {"Device.ir": blob}


def test_profile_accepts_an_alias_only_for_the_same_stock_archive(tmp_path):
    from simplwin_toolchain.ir_report import profile_stock

    installed = tmp_path / "CresIRDB.zip"
    installed.touch()
    selected = tmp_path / "selected.zip"
    selected.hardlink_to(installed)
    profile = {"CrestronDBPath": str(tmp_path)}
    archive, _ = profile_stock(profile, selected, [])
    assert archive.name == installed.name
    selected.unlink()
    selected.touch()
    with pytest.raises(IrInputError, match="conflicts with the profile"):
        profile_stock(profile, selected, [])


def test_native_logic_edit_preserves_ir_binding_and_requires_the_same_driver(tmp_path):
    blob = driver("On", "Off")
    (tmp_path / "Device.ir").write_bytes(blob)
    options = dict(stock_search_roots=[tmp_path])
    found = discover_ir_inputs(source(), **options).with_binding()
    original, = found.lock.assets
    provenance = dict(original.provenance, catalog={"filename": "Device.ir", "cids": []},
                      snapshot={"asset_id": "test", "version": "1", "sha256": "a" * 64},
                      verification={"tier": "V2", "basis": "catalog/Device.ir"})
    lock = replace(found.lock, assets=(replace(original, provenance=provenance),))
    edited = source().replace(b"C1=10", b"C1=10\nC2=90").replace(b"mC=1\nC1=10", b"mC=2\nC1=10")
    edited += b"[\nObjTp=Sm\nH=90\nSmC=4\nPrH=1\nmI=1\nI1=150\nmO=1\nO1=151\n]\n"
    edited += b"[\nObjTp=Sg\nH=150\nNm=Logic_In\n]\n[\nObjTp=Sg\nH=151\nNm=Logic_Out\n]\n"
    assets = dict(found.assets)
    expected = derive_ir_expectation(edited, lock, assets, allow_logic_edit=True)
    assert expected.commands == found.expectation.commands
    assert expected.source_sha256 == sha256(edited).hexdigest()
    for changed in (edited.replace(b"I2=100", b"I2=101"), edited.replace(b"P1=On", b"P1=Off"),
                    edited.replace(b"Ad=06", b"Ad=07"), edited.replace(b"Whc=1", b"Whc=1\nCID=7")):
        with pytest.raises(IrInputError, match="VL-IR-INPUT-DRIFT"):
            derive_ir_expectation(changed, lock, assets, allow_logic_edit=True)
    with pytest.raises(IrInputError, match="VL-IR-INPUT-DRIFT"):
        derive_ir_expectation(edited, lock, {"Device.ir": driver("On", "Other")}, allow_logic_edit=True)
    with pytest.raises(IrInputError, match="VL-IR-INPUT-DRIFT"):
        derive_ir_expectation(edited, lock, assets)


@pytest.mark.parametrize("whc", ["2", "4"])
def test_identical_user_and_project_copies_use_declared_origin(tmp_path, whc):
    for name in ("user", "project"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "Device.ir").write_bytes(driver("On", "Off"))
    options = {"user_search_roots": [tmp_path / "user"], "project_search_roots": [tmp_path / "project"]}
    found = discover_ir_inputs(source(origin=whc), **options)
    assert found.lock.assets[0].origin == ("user" if whc == "2" else "project")
    assert found.observations["assets"]["device.ir"]["findings"][0]["code"] == "IR-DRIVER-DUPLICATE"
    (tmp_path / "user" / "Device.ir").write_bytes(driver("On", "Other"))
    with pytest.raises(IrInputError, match="different copies"):
        discover_ir_inputs(source(origin=whc), **options)


@pytest.mark.parametrize("mode", ["missing", "nested", "case-collision", "duplicate-root", "empty"])
def test_loose_missing_and_ambiguous_inputs_are_distinct(tmp_path, mode, monkeypatch):
    roots = [tmp_path]
    blob = driver("On", "Off")
    if mode == "nested":
        (tmp_path / "nested").mkdir()
        (tmp_path / "nested/Device.ir").write_bytes(blob)
    elif mode != "missing":
        (tmp_path / "Device.ir").write_bytes(b"" if mode == "empty" else blob)
        if mode == "case-collision":
            monkeypatch.setattr(Path, "iterdir", lambda root: iter((root / "Device.ir", root / "DEVICE.IR")))
        elif mode == "duplicate-root":
            roots *= 2
    with pytest.raises(IrInputError) as error:
        discover_ir_inputs(source(), stock_search_roots=roots)
    expected = "EMPTY" if mode == "empty" else "NOT-FOUND" if mode in {"missing", "nested"} else "AMBIGUOUS"
    assert error.value.code == "VL-IR-INPUT-" + expected


@pytest.mark.parametrize("mode", ["missing", "duplicate", "oversized", "symlink"])
def test_archive_members_must_be_unique_regular_and_bounded(tmp_path, mode):
    stock = tmp_path / "stock.zip"
    with zipfile.ZipFile(stock, "w") as archive:
        if mode == "missing":
            archive.writestr("Other.ir", driver("On", "Off"))
        elif mode == "symlink":
            info = zipfile.ZipInfo("Device.ir")
            info.external_attr = 0o120777 << 16
            archive.writestr(info, b"target")
        else:
            archive.writestr("Device.ir", b"x" * (1024 * 1024 + 1) if mode == "oversized" else driver("On", "Off"))
            if mode == "duplicate":
                archive.writestr("DEVICE.IR", driver("On", "Off"))
    with pytest.raises(IrInputError):
        discover_ir_inputs(source(), stock_archive_path=stock)


def test_source_shape_and_command_names_still_require_complete_validation(tmp_path):
    (tmp_path / "Device.ir").write_bytes(driver("On", "Off"))
    for original, replacement in [(b"P1=On", b"P1=Unknown"), (b"n1I=3", b"n1I=99"), (b"Whc=1", b"Whc=3")]:
        with pytest.raises(IrInputError):
            discover_ir_inputs(source().replace(original, replacement), stock_search_roots=[tmp_path])


def test_explicit_selection_does_not_fall_back_to_another_origin(tmp_path):
    (tmp_path / "Device.ir").write_bytes(driver("On", "Off"))
    with pytest.raises(IrInputError, match="NOT-FOUND"):
        discover_ir_inputs(source(), user_search_roots=[tmp_path])


def test_symlinked_driver_refuses(tmp_path):
    actual = tmp_path / "actual.ir"
    actual.write_bytes(driver("On", "Off"))
    (tmp_path / "Device.ir").symlink_to(actual)
    with pytest.raises(IrInputError, match="non-symlink"):
        discover_ir_inputs(source(), stock_search_roots=[tmp_path])


def test_prepare_writes_one_reusable_source_bound_lock_and_never_overwrites(tmp_path):
    smw = tmp_path / "Program.smw"
    smw.write_bytes(source())
    (tmp_path / "Device.ir").write_bytes(driver("On", "Off"))
    output = tmp_path / "ir.lock.json"
    report = prepare_ir_lock(smw, output, stock_search_roots=[tmp_path])
    lock = IrAssetLock.from_path(output)
    assert report["lock_sha256"] == lock.digest
    assert report["file_sha256"] == sha256(output.read_bytes()).hexdigest()
    assert report["expected_commands"] == 2
    assert report["origins"] == {"stock": 1, "user": 0, "project": 0}
    original = output.read_bytes()
    with pytest.raises(IrInputError, match="new file"):
        prepare_ir_lock(smw, output, stock_search_roots=[tmp_path])
    assert output.read_bytes() == original


def test_failed_discovery_leaves_no_lock_or_temporary_file(tmp_path):
    smw = tmp_path / "Program.smw"
    smw.write_bytes(source())
    with pytest.raises(IrInputError):
        prepare_ir_lock(smw, tmp_path / "ir.lock.json", stock_search_roots=[tmp_path])
    assert sorted(path.name for path in tmp_path.iterdir()) == ["Program.smw"]


def test_publication_race_preserves_the_existing_file(tmp_path, monkeypatch):
    smw = tmp_path / "Program.smw"
    smw.write_bytes(source())
    (tmp_path / "Device.ir").write_bytes(driver("On", "Off"))
    output = tmp_path / "ir.lock.json"

    from simplwin_fsio import publish_new

    def appeared(temporary, destination):
        Path(destination).write_bytes(b"other writer")
        publish_new(temporary, destination)

    monkeypatch.setattr("simplwin_fsio.files.publish_new", appeared)
    with pytest.raises(IrInputError, match="publish"):
        prepare_ir_lock(smw, output, stock_search_roots=[tmp_path])
    assert output.read_bytes() == b"other writer"
    assert not list(tmp_path.glob(".*.tmp"))


def test_recorded_owner_acceptance_is_bound_to_source_and_driver(tmp_path):
    import json

    src = source(origin="4")
    name = tmp_path / "Device.ir"
    name.write_bytes(driver("On", "Off"))
    record = {"source_sha256": sha256(src).hexdigest(), "drivers": {sha256(name.read_bytes()).hexdigest(): {
        "accepted_by": "Owner", "accepted_utc": "2024-01-01T12:00:00Z", "note": "Bench observation"}}}
    acceptance = tmp_path / "acceptance.json"
    acceptance.write_text(json.dumps(record))
    options = dict(project_search_roots=[tmp_path], acceptance=acceptance)
    found = discover_ir_inputs(src, **options)
    assert found.lock.assets[0].provenance["verification"]["tier"] == "V3"
    with pytest.raises(IrInputError, match="source"):
        discover_ir_inputs(src.replace(b"H=40", b"H=45", 1), **options)


def editable_ir_program():
    from smw_parser.parse_smw import RawDocument

    header = (b"[\nVersion=1\n]\n[\nObjTp=FSgntr\nSgntr=SimplWindow\nRelVrs=1\nIntStrVrs=1\n"
              b"MinSMWVrs=1\nMinTIOVrs=1\nSavedBy=IDE\n]\n[\nObjTp=Hd\nPrNm=Room\nCnH=2\n]\n"
              b"[\nObjTp=Dv\nNm=CP4N\nH=2\nPrH=1\nAd=00\n]\n")
    blocks = source(origin="4").replace(b"P2=Off", b"P2=Off\nP3=Ignored")
    blocks = blocks.replace(b"H=30\nSmH=20", b"H=30\nDbH=40\nSmH=20")
    document = RawDocument.parse_bytes((header + blocks).replace(b"\n", b"\r\n"))
    order = ("", "FSgntr", "Hd", "Dv", "Db", "Sm", "Sg")
    document.blocks.sort(key=lambda block: order.index(block.obj_type))
    return document.to_bytes()


@pytest.mark.parametrize("verification", [
    {"tier": "V1", "basis": "stock/Device.ir"}, {"tier": "V2", "basis": "stock/Device.ir"},
    {"tier": "V3", "basis": "a" * 64}, {"tier": "V4", "basis": "unnamed reference"},
])
def test_replaying_a_lock_checks_the_evidence_required_by_its_tier(tmp_path, verification):
    from simplwin_toolchain.ir_inputs import IrAssetLock

    (tmp_path / "Device.ir").write_bytes(driver("On", "Off"))
    lock = discover_ir_inputs(source(origin="4"), project_search_roots=[tmp_path]).lock.to_dict()
    lock["assets"][0]["verification"] = verification
    with pytest.raises(IrInputError):
        IrAssetLock.from_dict(lock)


def test_normalize_rebind_moves_wires_by_name_without_replacing_original(tmp_path, capsys):
    from smw_parser.parse_smw import RawDocument
    from simplwin_toolchain.ir_cli import main

    before = editable_ir_program()
    job = tmp_path / "Room.smw"
    job.write_bytes(before)
    (tmp_path / "Device.ir").write_bytes(driver("On", "Off"))
    other = tmp_path / "New.ir"
    other.write_bytes(driver("Off", "On", "Mute"))
    out = tmp_path / "candidate.smw"
    assert main(["normalize", str(job), "--symbol", "20", "--rebind", str(other), "--output", str(out)]) == 0
    doc = RawDocument.parse(out)
    symbol = next(s for s in doc.of_type("Sm") if s.get("H") == "20")
    assert (symbol.get("mP"), symbol.get("I2"), symbol.get("I3")) == ("3", "101", "100")
    assert next(doc.of_type("Db")).get("DrF") == "New.ir"
    assert job.read_bytes() == before
    assert main(["normalize", str(job), "--symbol", "20", "--shape", "vendor", "--output", str(out)]) == 2

def test_lock_preparation_accepts_aliased_ancestors_and_rejects_linked_parent(tmp_path):
    directory = tmp_path / "real" / "job"
    directory.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(directory.parent, target_is_directory=True)
    job = alias / "job"
    (job / "source.smw").write_bytes(source())
    (job / "Device.ir").write_bytes(driver("On", "Off"))
    report = prepare_ir_lock(job / "source.smw", job / "lock.json", stock_search_roots=[job])
    assert report["file_sha256"] == sha256((directory / "lock.json").read_bytes()).hexdigest()
    linked = directory / "linked"
    linked.symlink_to(directory, target_is_directory=True)
    with pytest.raises(IrInputError, match="parent"):
        prepare_ir_lock(job / "source.smw", linked / "other.json", stock_search_roots=[job])
    assert not (directory / "other.json").exists()
