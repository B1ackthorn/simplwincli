import io
import zipfile
from pathlib import Path

import pytest

from simpl_compiler.native import SPLUS_RUNTIME_BLOCK
from simplwin_assets import AssetStore, SourceError
from simplwin_project import crestron_update as cu
from simplwin_project import runtime_sources
from simplwin_project.native_intake import (IMPORT_RUNTIME_FILES_MISSING, IMPORT_SDK_RELEASE, NativeIntakeError,
                                            import_installed_runtime, include_archive_index)

GATES = {"license": "passed", "provenance": "passed", "integrity": "passed"}
PUBLIC = ("SimplSharpHelperInterface.dll", "SimplSharpCustomAttributesInterface.dll", "SimplSharpData.dat",
          "SimplSharpData.dat.der", "Crestron.Reference.dll")
PROGRAM_ONLY = ("SplusManagerApp.exe", "SplusLibrary.dll", "SplusObjects.dll", "Onvif.dll")
REFERENCES = ("ManagedUtilities.dll", "ManagedUtilitiesCE.dll", "SmartThreadPoolCE.dll")
UNUSED = "Utilities.dll"
VERSION_INI = ("[Version]\r\nInclude.dat (PRO3)=9.9.9\r\n\r\n[ExtractAdditionalLogos]\r\n"
               + "".join(f"File{n}={name}\r\n" for n, name in enumerate(SPLUS_RUNTIME_BLOCK, 1))
               + "[ExtractLogos]\r\n"
               + "".join(f"File{n}={name}\r\n" for n, name in enumerate(REFERENCES, 1))).encode()
MEMBERS = {**{name: f"synthetic {name}".encode() for name in (*PUBLIC, *PROGRAM_ONLY, *REFERENCES, UNUSED)},
           "Version.ini": VERSION_INI}
CARRIED = (*PROGRAM_ONLY, *REFERENCES)


def encrypted_archive(path: Path, members=MEMBERS) -> Path:
    """An include archive whose directory marks every member encrypted, as the vendor's is."""

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    raw = bytearray(buffer.getvalue())
    at = raw.find(b"PK\x01\x02")
    while at >= 0:
        raw[at + 8] |= 1
        at = raw.find(b"PK\x01\x02", at + 4)
    path.write_bytes(bytes(raw))
    return path


def nupkg(path: Path, names=PUBLIC, members=MEMBERS) -> Path:
    with zipfile.ZipFile(path, "w") as package:
        for name in names:
            package.writestr(f"lib/net472/{name}", members[name])
    return path


def work_folder(path: Path, names=(*REFERENCES, "Version.ini"), members=MEMBERS) -> Path:
    path.mkdir()
    for name in names:
        (path / name).write_bytes(members[name])
    return path


def program(path: Path, names=PROGRAM_ONLY, members=MEMBERS) -> Path:
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("Program.bin", b"unrelated")
        for name in names:
            bundle.writestr(name, members[name])
    return path


class Packages:
    """A NuGet flat container holding one release per tuple of package contents."""

    def __init__(self, releases, unreachable=False):
        self.releases = releases
        self.unreachable = unreachable
        self.downloads = []

    def versions(self, package_id):
        if self.unreachable:
            raise SourceError("upstream request failed: offline")
        return tuple(self.releases)

    def download(self, package_id, version, destination):
        if package_id != runtime_sources.SDK_PACKAGES[0]:
            raise SourceError("upstream returned HTTP 404")
        self.downloads.append((package_id, version))
        nupkg(Path(destination), self.releases[version])
        return 1


def supply(tmp_path, packages):
    return lambda index: runtime_sources.find_sdk_release(index, tmp_path / "sdk", packages)


def runtime(tmp_path, archive, *, programs=(), packages=None):
    return import_installed_runtime(
        tmp_path / "store", archive, snapshot_id="installed/splus-runtime", gates=GATES, extractions=list(programs),
        sdk_supply=supply(tmp_path, packages or Packages({"9.9.9": PUBLIC})))


def test_the_runtime_is_assembled_from_public_packages_a_compiled_program_and_its_work_folder(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    result = runtime(tmp_path, archive, programs=[program(tmp_path / "Program.lpz"), work_folder(tmp_path / "SPlsWork")])
    store = AssetStore(tmp_path / "store", read_only=True)
    snapshot = store.get_snapshot(result["snapshot_id"], result["version"])
    assets = {Path(a.logical_path).name: a for a in map(lambda r: store.get_asset(r.asset_id, r.version), snapshot.assets)}
    assert result["include_stamp"] == result["include_release"] == "9.9.9"
    assert set(assets) == {"Version.ini", *PUBLIC, *CARRIED}
    shipped = sorted((int(a.metadata["archive_position"]), n) for n, a in assets.items() if "archive_position" in a.metadata)
    assert [n for _, n in shipped] == list(SPLUS_RUNTIME_BLOCK)
    for name, data in MEMBERS.items():
        if name != UNUSED:
            assert store.blob_path(assets[name].sha256).read_bytes() == data
    assert not any("derived" in a.metadata for a in assets.values())


def test_no_version_file_is_built_when_no_source_holds_the_archives(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    work = work_folder(tmp_path / "SPlsWork", REFERENCES)
    with pytest.raises(NativeIntakeError) as refused:
        runtime(tmp_path, archive, programs=[program(tmp_path / "Program.lpz"), work])
    assert refused.value.code == IMPORT_RUNTIME_FILES_MISSING and "Version.ini" in str(refused.value)
    assert not (tmp_path / "store").exists() or not any(
        "derived" in a.metadata for a in AssetStore(tmp_path / "store", read_only=True).list_assets())


def test_a_version_file_that_differs_from_the_archives_is_never_imported(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    other = {**MEMBERS, "Version.ini": VERSION_INI.replace(b"9.9.9", b"9.9.8")}
    work = work_folder(tmp_path / "SPlsWork", members=other)
    with pytest.raises(NativeIntakeError) as refused:
        runtime(tmp_path, archive, programs=[program(tmp_path / "Program.lpz"), work])
    assert refused.value.code == IMPORT_RUNTIME_FILES_MISSING and "Version.ini" in str(refused.value)


def test_files_no_public_source_carries_are_named_with_how_to_supply_them(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    with pytest.raises(NativeIntakeError) as refused:
        runtime(tmp_path, archive)
    assert refused.value.code == IMPORT_RUNTIME_FILES_MISSING
    assert all(name in str(refused.value) for name in ("Version.ini", *PROGRAM_ONLY[:3]))
    assert all(name not in str(refused.value) for name in REFERENCES)
    assert "--program" in str(refused.value) and "--extraction" in str(refused.value)
    assert cu.classify(refused.value) == "runtime-files-missing"


def test_a_copy_that_differs_from_the_archives_member_is_never_imported(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    other = {**MEMBERS, "SplusLibrary.dll": b"an older build of the same file"}
    with pytest.raises(NativeIntakeError, match="SplusLibrary.dll"):
        runtime(tmp_path, archive, programs=[program(tmp_path / "Old.lpz", members=other)])


@pytest.mark.parametrize("wrong", [b"x", b"x" * len(MEMBERS[REFERENCES[0]])])
def test_optional_references_still_require_matching_size_and_crc(tmp_path, wrong):
    work = work_folder(tmp_path / "SPlsWork", members={**MEMBERS, REFERENCES[0]: wrong})
    result = runtime(tmp_path, encrypted_archive(tmp_path / "include4.dat"),
                     programs=[program(tmp_path / "Program.lpz"), work])
    store = AssetStore(tmp_path / "store", read_only=True)
    snapshot = store.get_snapshot(result["snapshot_id"], result["version"])
    names = {Path(store.get_asset(r.asset_id, r.version).logical_path).name for r in snapshot.assets}
    assert names == {"Version.ini", *PUBLIC, *PROGRAM_ONLY, *REFERENCES[1:]}


def test_a_program_that_carries_only_some_files_is_enough_when_the_rest_are_public(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    first = program(tmp_path / "A.lpz", ("SplusManagerApp.exe", "SplusLibrary.dll", *REFERENCES[:2]))
    second = program(tmp_path / "B.lpz", ("SplusObjects.dll", "Onvif.dll", REFERENCES[2]))
    assert runtime(tmp_path, archive, programs=[first, second, work_folder(tmp_path / "SPlsWork", ("Version.ini",))])["files"] == 13


def test_a_program_work_folder_supplies_the_references_and_the_version_file(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    work = work_folder(tmp_path / "SPlsWork", (*PROGRAM_ONLY[:3], *REFERENCES, "Version.ini"))
    result = runtime(tmp_path, archive, programs=[work])
    store = AssetStore(tmp_path / "store", read_only=True)
    snapshot = store.get_snapshot(result["snapshot_id"], result["version"])
    assets = [store.get_asset(r.asset_id, r.version) for r in snapshot.assets]
    version = next(a for a in assets if a.logical_path.endswith("Version.ini"))
    assert store.blob_path(version.sha256).read_bytes() == VERSION_INI


def test_a_release_whose_packages_are_not_the_archives_is_refused(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    wrong = {**MEMBERS, "SimplSharpHelperInterface.dll": b"another release"}
    nupkg_of_other = Packages({"1.0.0": PUBLIC})
    nupkg_of_other.download = lambda package, version, destination: nupkg(Path(destination), PUBLIC, wrong) and 1
    with pytest.raises(NativeIntakeError) as refused:
        runtime(tmp_path, archive, programs=[program(tmp_path / "P.lpz"), work_folder(tmp_path / "W")], packages=nupkg_of_other)
    assert refused.value.code == IMPORT_SDK_RELEASE and cu.classify(refused.value) == "sdk-release-not-found"


def test_the_newest_matching_release_is_chosen(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    packages = Packages({"9.9.9": PUBLIC, "9.9.10": ()})
    result = runtime(tmp_path, archive, programs=[program(tmp_path / "P.lpz"), work_folder(tmp_path / "W")], packages=packages)
    assert result["include_release"] == "9.9.9" and [v for _, v in packages.downloads][:2] == ["9.9.10", "9.9.9"]


def test_unreachable_packages_are_a_named_retryable_failure(tmp_path):
    archive = encrypted_archive(tmp_path / "include4.dat")
    index = include_archive_index(archive)
    unreachable = cu.public_sdk_supply(tmp_path / "sdk")
    import simplwin_project.runtime_sources as sources

    real = sources.NuGetV3Source
    sources.NuGetV3Source = lambda: Packages({}, unreachable=True)
    try:
        with pytest.raises(cu.UpdateError) as refused:
            unreachable(index)
    finally:
        sources.NuGetV3Source = real
    assert refused.value.reason == "sdk-packages-unreachable" and refused.value.reason in cu.TRANSIENT_REASONS


def test_an_unencrypted_archive_needs_no_public_source(tmp_path):
    plain = tmp_path / "include4.dat"
    with zipfile.ZipFile(plain, "w") as archive:
        for name, data in MEMBERS.items():
            archive.writestr(name, data)
    result = import_installed_runtime(tmp_path / "store", plain, snapshot_id="installed/splus-runtime", gates=GATES,
                                      sdk_supply=lambda index: pytest.fail("the archive is readable"))
    assert result["include_archive_sha256"] and "include_release" not in result
