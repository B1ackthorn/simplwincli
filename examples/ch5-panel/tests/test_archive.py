from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest


EXAMPLE = Path(__file__).resolve().parents[1]
ASSETS = {
    "cr-com-lib.js": "ch5-crcomlib/build_bundles/umd/cr-com-lib.js",
    "cr-com-lib.js.LICENSE.txt": "ch5-crcomlib/build_bundles/umd/cr-com-lib.js.LICENSE.txt",
    "ch5-theme.css": "ch5-theme/output/themes/css/ch5-theme.css",
    "ch5-crcomlib-LICENSE.txt": "ch5-crcomlib/LICENSE.txt",
    "ch5-theme-LICENSE.txt": "ch5-theme/LICENSE.txt",
}


@pytest.fixture()
def panel(tmp_path):
    shutil.copy(EXAMPLE / "build_panel.py", tmp_path)
    shutil.copytree(EXAMPLE / "src", tmp_path / "src")
    for source in ASSETS.values():
        asset = tmp_path / "node_modules" / "@crestron" / source
        asset.parent.mkdir(parents=True, exist_ok=True)
        asset.write_bytes(source.encode())
    return tmp_path


def run_build(panel):
    return subprocess.run([sys.executable, "-I", "build_panel.py"], cwd=panel, capture_output=True, text=True)


def test_archive_layout_hash_and_assets(panel):
    (panel / "src" / "unrelated.txt").write_text("not part of the project")
    result = run_build(panel)
    assert result.returncode == 0, result.stderr

    with ZipFile(panel / "dist/studio.ch5z") as bundle:
        assert sorted(bundle.namelist()) == ["studio.ch5", "studio_manifest.json"]
        manifest = json.loads(bundle.read("studio_manifest.json"))
        payload = bundle.read("studio.ch5")
    assert manifest["projectname"] == "studio.ch5"
    assert manifest["sha-256"] == sha256(payload).hexdigest()
    assert datetime.fromisoformat(manifest["modifiedtime"]).tzinfo == UTC

    expected = {name: (panel / "src" / name).read_bytes() for name in ("index.html", "room.css", "room.js")}
    expected.update({f"lib/{name}": source.encode() for name, source in ASSETS.items()})
    expected["appui/manifest"] = b"apptype:ch5"
    with ZipFile(BytesIO(payload)) as site:
        assert sorted(site.namelist()) == sorted(expected)
        for name, data in expected.items():
            assert site.read(name) == data


def test_missing_notice_does_not_replace_a_good_build(panel):
    assert run_build(panel).returncode == 0
    output = panel / "dist/studio.ch5z"
    previous = output.read_bytes()
    (panel / "node_modules/@crestron/ch5-theme/LICENSE.txt").unlink()
    result = run_build(panel)
    assert result.returncode != 0
    assert "LICENSE.txt" in result.stderr
    assert output.read_bytes() == previous


def test_refuses_linked_source(panel):
    source = panel / "src/room.js"
    source.unlink()
    try:
        source.symlink_to(panel / "build_panel.py")
    except OSError:
        pytest.skip("Creating symbolic links is unavailable")
    result = run_build(panel)
    assert result.returncode != 0
    assert "room.js" in result.stderr
    assert not (panel / "dist/studio.ch5z").exists()


def test_refuses_linked_destination(panel):
    elsewhere = panel / "elsewhere"
    elsewhere.mkdir()
    try:
        (panel / "dist").symlink_to(elsewhere, target_is_directory=True)
    except OSError:
        pytest.skip("Creating symbolic links is unavailable")
    result = run_build(panel)
    assert result.returncode != 0
    assert "dist" in result.stderr
    assert not list(elsewhere.iterdir())
