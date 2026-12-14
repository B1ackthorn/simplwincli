from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import zipfile

import pytest

from simplwin_assets import AssetStore, SourceError
from simplwin_project import runtime_sources, setup
from simplwin_project.simplsharp_sdk import CARRIAGE_KIND, SimplSharpSdkError, import_program_sdk

GATES = {"license": "passed", "provenance": "passed", "integrity": "passed"}
LIBRARY, _, PROGRAM_LIBRARY, _ = runtime_sources.SDK_PACKAGES
PROGRAM = runtime_sources.SDK_PACKAGES[1]
RELEASE = {
    LIBRARY: {"lib/net47/SimplSharpHelperInterface.dll": b"helper", "lib/net47/SimplSharpHelperInterface.xml": b"doc",
              "lib/net6.0/SimplSharpHelperInterface.dll": b"other framework", "build/SimplSharpData.dat": b"data"},
    PROGRAM_LIBRARY: {"lib/net47/SimplSharpPro.exe": b"host", "build/SimplSharpData.dat": b"data"},
    PROGRAM: {"build/CrestronOnvif.dll": b"onvif", "build/SimplSharpData.dat": b"data",
              "build/Crestron.SimplSharp.SDK.Program.targets": b"<Project/>", "README.MD": b"read me"},
}
FILES = {"SimplSharpHelperInterface.dll": b"helper", "SimplSharpPro.exe": b"host", "CrestronOnvif.dll": b"onvif",
         "SimplSharpData.dat": b"data"}


class Packages:
    def __init__(self, contents=RELEASE):
        self.contents = contents

    def download(self, package_id, version, destination):
        if package_id not in self.contents:
            raise SourceError("upstream returned HTTP 404")
        with zipfile.ZipFile(destination, "w") as bundle:
            for name, data in self.contents[package_id].items():
                bundle.writestr(name, data)
        return 1


def supply(tmp_path, packages=None):
    return lambda release: runtime_sources.sdk_program_files(release, tmp_path / "sdk", packages or Packages())


def test_the_program_file_set_is_the_framework_assemblies_and_the_program_data_files(tmp_path):
    assert runtime_sources.sdk_program_files("9.9.9", tmp_path / "sdk", Packages()) == FILES


def test_packages_that_disagree_on_a_file_are_refused(tmp_path):
    contents = {**RELEASE, PROGRAM: {"build/SimplSharpData.dat": b"different"}}
    with pytest.raises(SourceError, match="disagree on SimplSharpData.dat"):
        runtime_sources.sdk_program_files("9.9.9", tmp_path / "sdk", Packages(contents))


def test_the_set_is_imported_as_one_validated_snapshot_of_program_files(tmp_path):
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    runtime = {"simplsharphelperinterface.dll": sha256(b"helper").hexdigest(), "SimplSharpPro.exe": sha256(b"host").hexdigest()}

    result = import_program_sdk(store, runtime, "9.9.9", supply(tmp_path), GATES)

    assert result["release"] == "9.9.9" and result["files"] == 4 and result["archive_members"] == 2
    snapshot_id, _, version = result["selector"].rpartition("@")
    assets = [store.get_asset(r.asset_id, r.version) for r in store.get_snapshot(snapshot_id, version).assets]
    assert {Path(a.logical_path).name: a.sha256 for a in assets} == {n: sha256(d).hexdigest() for n, d in FILES.items()}
    assert {a.kind for a in assets} == {CARRIAGE_KIND}
    assert store.validation_report(snapshot_id, version) is not None
    assert import_program_sdk(store, runtime, "9.9.9", supply(tmp_path), GATES) == result


def test_a_release_whose_helper_assembly_is_not_the_include_archives_is_refused(tmp_path):
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    with pytest.raises(SimplSharpSdkError, match="not the include archive's release"):
        import_program_sdk(store, {"SimplSharpHelperInterface.dll": "0" * 64}, "9.9.9", supply(tmp_path), GATES)
    with pytest.raises(SimplSharpSdkError, match="runtime lacks"):
        import_program_sdk(store, {}, "9.9.9", supply(tmp_path), GATES)


def test_setup_records_why_an_installation_has_no_program_files_instead_of_failing(tmp_path):
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    assert setup._program_sdk(store, [], "9.9.9", None, GATES) == (None, "no SDK package source was given")
    sdk, refusal = setup._program_sdk(store, [], "9.9.9", supply(tmp_path, Packages({})), GATES)
    assert sdk is None and "runtime lacks" in refusal
