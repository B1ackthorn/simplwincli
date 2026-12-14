"""Verify public SDK and compiled-program copies against the encrypted include archive's member sizes and CRCs."""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Callable, Mapping

from simplwin_assets import SourceError
from simplwin_assets.sources import NuGetV3Source

from .native_intake import IMPORT_SDK_RELEASE, NativeIntakeError

SDK_LIBRARY_PACKAGE = "Crestron.SimplSharp.SDK.Library"
SDK_PACKAGES = (
    SDK_LIBRARY_PACKAGE,
    "Crestron.SimplSharp.SDK.Program",
    "Crestron.SimplSharp.SDK.ProgramLibrary",
    "Crestron.SimplSharp.SDK.Compatibility",
)
#: A member every release's `.Library` package carries, so its copy identifies the release.
RELEASE_WITNESS = "simplsharphelperinterface.dll"
#: Crestron's packager ships the .NET Framework assemblies alongside the .Program package's build data.
PROGRAM_PACKAGES = (SDK_PACKAGES[0], SDK_PACKAGES[2], SDK_PACKAGES[1])
PROGRAM_ASSEMBLY_FOLDER = "lib/net47/"
PROGRAM_DATA_FOLDER = "build/"
MAX_PROGRAM_FILES = 64
MAX_RELEASES_TRIED = 8
MAX_PACKAGE_MEMBER_BYTES = 64 * 1024 * 1024

Copies = dict[str, list[tuple[int, Callable[[], bytes]]]]


@dataclass
class SdkSupply:
    release: str
    copies: Copies = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)


def _read_member(package: Path, name: str) -> bytes:
    with zipfile.ZipFile(package) as bundle:
        return bundle.read(name)


def package_copies(package: Path, index: Mapping[str, tuple[int, int]]) -> Copies:
    found: Copies = {}
    with zipfile.ZipFile(package) as bundle:
        for entry in bundle.infolist():
            key = Path(entry.filename).name.casefold()
            if (entry.is_dir() or entry.flag_bits & 1 or entry.file_size > MAX_PACKAGE_MEMBER_BYTES
                    or index.get(key) != (entry.file_size, entry.CRC)):
                continue
            found.setdefault(key, []).append((entry.file_size, partial(_read_member, package, entry.filename)))
    return found


def find_sdk_release(
    index: Mapping[str, tuple[int, int]], scratch: Path, source: NuGetV3Source | None = None
) -> SdkSupply:
    source = source or NuGetV3Source()
    scratch.mkdir(parents=True, exist_ok=True)
    versions = [v for v in reversed(source.versions(SDK_PACKAGES[0])) if "-" not in v][:MAX_RELEASES_TRIED]
    for release in versions:
        paths = {package: scratch / f"{package}.{release}.nupkg" for package in SDK_PACKAGES}
        if not paths[SDK_PACKAGES[0]].exists():
            source.download(SDK_PACKAGES[0], release, paths[SDK_PACKAGES[0]])
        if RELEASE_WITNESS not in package_copies(paths[SDK_PACKAGES[0]], index):
            continue
        supply = SdkSupply(release)
        for package, path in paths.items():
            if not path.exists():
                try:
                    source.download(package, release, path)
                except SourceError:
                    continue
            for key, found in package_copies(path, index).items():
                supply.copies.setdefault(key, []).extend(found)
            supply.sources.append(f"{package} {release}")
        return supply
    raise NativeIntakeError(
        IMPORT_SDK_RELEASE,
        f"none of the {len(versions)} newest {SDK_PACKAGES[0]} releases carries the include archive's {RELEASE_WITNESS}",
    )


def sdk_program_files(release: str, scratch: Path, source: NuGetV3Source | None = None) -> dict[str, bytes]:
    source = source or NuGetV3Source()
    scratch.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {}
    for package in PROGRAM_PACKAGES:
        path = scratch / f"{package}.{release}.nupkg"
        if not path.exists():
            source.download(package, release, path)
        with zipfile.ZipFile(path) as bundle:
            for entry in bundle.infolist():
                folder, _, name = entry.filename.rpartition("/")
                folder = folder.casefold() + "/"
                suffix = Path(name).suffix.casefold()
                wanted = (folder == PROGRAM_ASSEMBLY_FOLDER and suffix in (".dll", ".exe")) or (
                    folder == PROGRAM_DATA_FOLDER and suffix != ".targets")
                if (entry.is_dir() or not wanted or entry.flag_bits & 1 or not entry.file_size
                        or entry.file_size > MAX_PACKAGE_MEMBER_BYTES):
                    continue
                data = bundle.read(entry)
                if files.setdefault(name, data) != data:
                    raise SourceError(f"the SDK packages of {release} disagree on {name}")
    if not files or len(files) > MAX_PROGRAM_FILES:
        raise SourceError(f"the SDK packages of {release} hold no bounded program file set")
    return files
