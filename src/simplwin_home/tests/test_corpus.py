from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from simplwin_home.corpus import HomeCorpusContract, HomeCorpusError, validate_home_corpus


def _repo(tmp_path: Path, *, partial: str = "") -> tuple[Path, str, Path]:
    root = tmp_path / "repo"
    project = root / "Home"
    (project / "IncludeInPkg/UiDefinitions").mkdir(parents=True)
    (project / "IncludeInPkg/Translations").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "Home.csproj").write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
<PropertyGroup><TargetFramework>net472</TargetFramework><Deterministic>true</Deterministic></PropertyGroup>
<ItemGroup Condition="'$(OS)' == 'Windows_NT'">
<PackageReference Include="Crestron.DeviceDrivers.ManifestUtil" Version="27.0.24" />
</ItemGroup>
<ItemGroup>
<PackageReference Include="Crestron.DeviceDrivers.ProgramInterface" Version="27.0.24" />
<PackageReference Include="Crestron.SimplSharp.SDK.Library" Version="2.21.157" />
</ItemGroup></Project>""",
        encoding="utf-8",
    )
    metadata = {
        "CrestronSerialDeviceApi": {
            "GeneralInformation": {
                "Manufacturer": "Example",
                "BaseModel": "Driver",
                "DriverVersion": "1.0.0.0",
                "SdkVersion": "6.0.0",
                "Description": "Example extension",
                "Guid": "53bd9b56-d1d1-4935-b8c0-f80e7db50926",
                "ExtensionDeviceData": {"IsExtensionDevice": True},
            }
        }
    }
    (project / "Home.json").write_text(json.dumps(metadata), encoding="utf-8")
    (project / "IncludeInPkg/UiDefinitions/Home.xml").write_text(
        '<uidefinition><tile status="{status}"/><layouts><layout title="^Title">'
        '<controls><button action="command:Restart"/></controls></layout></layouts></uidefinition>',
        encoding="utf-8",
    )
    (project / "IncludeInPkg/Translations/en-US.json").write_text(
        '{"Title":"Driver"}', encoding="utf-8"
    )
    (project / "src/Driver.cs").write_text(
        'const string Status = "status"; void Do(string c) { if (c == "Restart") {} }' + partial,
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", root], check=True)
    subprocess.run(["git", "-C", root, "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", root, "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", root, "add", "."], check=True)
    subprocess.run(["git", "-C", root, "commit", "-qm", "fixture"], check=True)
    commit = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    document = tmp_path / "corpus.json"
    lock = tmp_path / "lock.json"
    lock.write_text('{"version":1,"dependencies":{}}\n', encoding="utf-8")
    from hashlib import sha256

    lock_sha256 = sha256(lock.read_bytes()).hexdigest()
    document.write_text(
        json.dumps(
            {
                "schema_version": "simplwin.home-corpus/v1",
                "corpus_id": "example/home",
                "source": {
                    "repository": "https://forgejo.invalid/example/home.git",
                    "commit": commit,
                    "subdirectory": "Home",
                },
                "project": {
                    "project_file": "Home.csproj",
                    "metadata_file": "Home.json",
                    "ui_file": "IncludeInPkg/UiDefinitions/Home.xml",
                    "translations_file": "IncludeInPkg/Translations/en-US.json",
                    "driver_sources": ["src/Driver.cs"],
                },
                "required_packages": {
                    "Crestron.DeviceDrivers.ManifestUtil": "27.0.24",
                    "Crestron.DeviceDrivers.ProgramInterface": "27.0.24",
                    "Crestron.SimplSharp.SDK.Library": "2.21.157",
                },
                "dependency_locks": [
                    {
                        "target_path": "Home/packages.lock.json",
                        "bundle_path": "lock.json",
                        "sha256": lock_sha256,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return root, commit, document


def test_validates_exact_committed_tree(tmp_path: Path) -> None:
    root, commit, document = _repo(tmp_path)
    report = validate_home_corpus(HomeCorpusContract.load(document), root, lock_root=tmp_path)
    assert report.success
    assert report.commit == commit
    assert report.ui_bindings == ("status",)
    assert report.ui_commands == ("Restart",)
    assert report.build_contract["home_pkg"] == "separate-locked-carriage-service-not-executed"


def test_dirty_worktree_cannot_change_pinned_validation(tmp_path: Path) -> None:
    root, _, document = _repo(tmp_path)
    (root / "Home/src/Driver.cs").write_text("broken", encoding="utf-8")
    assert validate_home_corpus(HomeCorpusContract.load(document), root, lock_root=tmp_path).success


def test_rejects_floating_package_version(tmp_path: Path) -> None:
    _, _, document = _repo(tmp_path)
    value = json.loads(document.read_text(encoding="utf-8"))
    value["required_packages"]["Crestron.SimplSharp.SDK.Library"] = "2.*"
    document.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(HomeCorpusError, match="exact"):
        HomeCorpusContract.load(document)


def test_rejects_missing_ui_implementation(tmp_path: Path) -> None:
    root, commit, document = _repo(tmp_path)
    source = root / "Home/src/Driver.cs"
    source.write_text('const string Status = "other";', encoding="utf-8")
    subprocess.run(["git", "-C", root, "add", "."], check=True)
    subprocess.run(["git", "-C", root, "commit", "-qm", "break contract"], check=True)
    new_commit = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    value = json.loads(document.read_text(encoding="utf-8"))
    assert value["source"]["commit"] == commit
    value["source"]["commit"] = new_commit
    document.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(HomeCorpusError, match="bindings"):
        validate_home_corpus(HomeCorpusContract.load(document), root, lock_root=tmp_path)
