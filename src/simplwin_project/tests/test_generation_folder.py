import json

import pytest

from simplwin_project import crestron_update as cu
from simplwin_project import generation_folder as gf

OLD = "228.65.001.00+200.470.001.00"
NEW = "228.70.002.00+200.475.002.00"


def generation(home, name, *, identity=True):
    folder = home / "generations" / name
    folder.mkdir(parents=True)
    if identity:
        database, device = name.split("+")
        (folder / cu.FOLDER_FILE).write_text(json.dumps({"crestron_database": database, "device_database": device}))
    return folder


def promote(store, name, folder):
    store.mkdir(exist_ok=True)
    (store / "installation.json").write_text(json.dumps({
        "tables": "t@1", "runtime": "r@1", "generation": {"id": name, "folder": str(folder)}}))


def test_the_recorded_folder_serves_when_it_states_the_promoted_generation(tmp_path):
    folder = generation(tmp_path / "crestron", NEW)
    promote(tmp_path / "assets", NEW, folder)
    assert gf.promoted_folder(tmp_path / "assets", environ={}) == gf.Folder(folder.resolve(), NEW)


def test_a_promotion_moves_the_folder_with_the_receipt(tmp_path):
    home = tmp_path / "crestron"
    old, new = generation(home, OLD), generation(home, NEW)
    promote(tmp_path / "assets", OLD, old)
    assert gf.promoted_folder(tmp_path / "assets", environ={}).root == old.resolve()
    promote(tmp_path / "assets", NEW, new)
    assert gf.promoted_folder(tmp_path / "assets", environ={}).root == new.resolve()


def test_a_home_mounted_elsewhere_finds_the_folder_by_generation_id(tmp_path):
    folder = generation(tmp_path / "mounted", NEW)
    promote(tmp_path / "assets", NEW, tmp_path / "updater-path" / "generations" / NEW)
    assert gf.promoted_folder(tmp_path / "assets", environ={}).reason == gf.NOT_MOUNTED
    found = gf.promoted_folder(tmp_path / "assets", environ={"SIMPLWIN_CRESTRON_HOME": str(tmp_path / "mounted")})
    assert found.root == folder.resolve() and found.generation == NEW


def test_a_folder_of_another_generation_is_refused(tmp_path):
    folder = generation(tmp_path / "crestron", OLD)
    promote(tmp_path / "assets", NEW, folder)
    refused = gf.promoted_folder(tmp_path / "assets", environ={})
    assert refused == gf.Folder(None, NEW, gf.IDENTITY_DIFFERS)


def test_a_folder_that_states_nothing_is_refused(tmp_path):
    folder = generation(tmp_path / "crestron", NEW, identity=False)
    promote(tmp_path / "assets", NEW, folder)
    assert gf.promoted_folder(tmp_path / "assets", environ={}).reason == gf.UNIDENTIFIED


def test_a_linked_folder_is_refused(tmp_path):
    real = generation(tmp_path / "crestron", NEW)
    link = tmp_path / "link"
    link.symlink_to(real)
    promote(tmp_path / "assets", NEW, link)
    assert gf.promoted_folder(tmp_path / "assets", environ={}).root is None


@pytest.mark.parametrize("name", ["../escape", "a/b", "", ".hidden", "x" * 200])
def test_an_id_that_could_leave_the_home_is_never_joined_to_it(tmp_path, name):
    promote(tmp_path / "assets", name, tmp_path / "nowhere")
    found = gf.promoted_folder(tmp_path / "assets", environ={"SIMPLWIN_CRESTRON_HOME": str(tmp_path)})
    assert found.root is None and found.reason in {gf.ID_INVALID, gf.NO_GENERATION}


def test_a_store_without_a_promoted_generation_has_no_folder(tmp_path):
    assert gf.promoted_folder(tmp_path / "missing", environ={}) == gf.Folder(None, None, gf.NO_GENERATION)
    (tmp_path / "installation.json").write_text(json.dumps({"tables": "t@1", "runtime": "r@1"}))
    assert gf.promoted_folder(tmp_path, environ={}).reason == gf.NO_GENERATION
    (tmp_path / "installation.json").write_text("not json")
    assert gf.promoted_folder(tmp_path, environ={}).reason == gf.NO_GENERATION


def test_the_folder_written_by_an_update_states_its_generation(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / cu.FOLDER_FILE).write_bytes(cu.canonical_json({"crestron_database": "228.70.002.00", "device_database": "200.475.002.00"}))
    assert gf.folder_generation(folder) == NEW
    assert gf.folder_generation(tmp_path) is None
