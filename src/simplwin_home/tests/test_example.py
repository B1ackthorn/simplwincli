from __future__ import annotations

import json
from hashlib import sha256
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from simplwin_assets import AssetRef, AssetStoreError, NuGetV3Source
from simplwin_project import ProjectLock, ProjectManifest, validate_project_lock_identity
from simplwin_home.corpus import HomeCorpusContract, validate_home_corpus
from simplwin_home.extension import fetch_extension_packages
from simplwin_home.layout import EXTENSION_TARGET
from simplwin_home.ui_definition import lint_ui_definition

ROOT = Path(__file__).resolve().parents[3]
EXAMPLE = ROOT / "examples" / "home-driver"
IDENTITY = {
    f"GIT_{role}_{field}": value
    for role in ("AUTHOR", "COMMITTER")
    for field, value in (("NAME", "Example"), ("EMAIL", "example@example.invalid"), ("DATE", "2000-01-01T00:00:00+0000"))
}


def _checkout(root: Path) -> Path:
    shutil.copytree(EXAMPLE / "ExampleHome", root / "ExampleHome")
    environment = {**os.environ, **IDENTITY, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    for arguments in (
        ("init", "-q"),
        ("-c", "core.autocrlf=false", "add", "-A"),
        ("-c", "commit.gpgsign=false", "commit", "-q", "-m", "Example Home driver"),
    ):
        subprocess.run(["git", "-C", str(root), *arguments], check=True, env=environment)
    return root


@pytest.mark.skipif(shutil.which("git") is None, reason="git is unavailable")
@pytest.mark.skipif(os.name == "nt", reason="the pinned commit assumes POSIX file modes")
def test_the_example_passes_every_corpus_gate(tmp_path: Path) -> None:
    contract = HomeCorpusContract.load(EXAMPLE / "home-corpus.json")

    report = validate_home_corpus(contract, _checkout(tmp_path), lock_root=EXAMPLE)

    assert report.success and report.commit == contract.commit
    assert report.ui_bindings == ("count", "status") and report.ui_commands == ("Refresh",)


def test_the_guide_pins_the_same_commit_identity() -> None:
    guide = (ROOT / "docs" / "FIRST-RUN.md").read_text(encoding="utf-8")

    for name, value in IDENTITY.items():
        assert f"{name}={value}" in guide
    assert 'commit -q -m "Example Home driver"' in guide


def test_the_example_ui_definition_lints_clean() -> None:
    project = EXAMPLE / "ExampleHome" / "IncludeInPkg"
    translations = json.loads((project / "Translations" / "en-US.json").read_text(encoding="utf-8"))

    report = lint_ui_definition((project / "UiDefinitions" / "ExampleHome.xml").read_bytes(), translations=translations)

    assert report["success"] and report["errors"] == 0


def test_shipped_build_lock_matches_the_example_and_its_dependency_lock():
    manifest = ProjectManifest.load(EXAMPLE / "simplwin.project.json")
    lock = ProjectLock.load(EXAMPLE / "simplwin.lock.json")
    validate_project_lock_identity(manifest, lock, EXAMPLE)
    deps = json.loads((EXAMPLE / "ExampleHome/packages.lock.json").read_bytes())["dependencies"]
    assert {name: ref.version for name, ref in manifest.overrides.items()} == {
        name: dep["resolved"] for name, dep in deps[".NETFramework,Version=v4.7.2"].items()
    }


def test_fetch_refuses_stale_bytes_then_reuses_the_verified_archive(tmp_path, monkeypatch, capsys):
    from simplwin_home.cli import main

    archive = b"fixture package"
    name = "Crestron.DeviceDrivers.ProgramInterface"
    ref = AssetRef(f"nuget/{name.lower()}", "1.0", sha256(archive).hexdigest())
    manifest = ProjectManifest("example/extension", "home-driver", ("driver.csproj",), EXTENSION_TARGET,
                               (), overrides={name: ref})
    path = tmp_path / "project.json"
    path.write_text(json.dumps(manifest.to_dict()))
    store = tmp_path / "assets"
    downloads = iter([b"changed package", archive])

    def download(self, name, version, destination):
        return destination.write_bytes(next(downloads))

    monkeypatch.setattr(NuGetV3Source, "download", download)
    with pytest.raises(AssetStoreError):
        fetch_extension_packages(path, store)
    assert fetch_extension_packages(path, store) == [name]
    monkeypatch.setattr("simplwin_home.extension.NuGetV3Source", lambda: pytest.fail("opened NuGet for a cached pin"))
    assert main(["fetch", "--manifest", str(path), "--store", str(store)]) == 0
    assert json.loads(capsys.readouterr().out)["packages"] == [name]
