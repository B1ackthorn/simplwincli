from __future__ import annotations

import os
import stat
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PureWindowsPath
from typing import BinaryIO

from smw_parser.bounded_io import BoundedReadError, read_bounded
from simpl_compiler.splus import SPLUS_COMPILER_STAMP
from simpl_compiler.splus_assembly_identity import AssemblyIdentity, read_identity, read_references
from simpl_compiler.splus_library import SPlusLibraryError, is_managed_assembly
from simpl_compiler.splus_managed import MAX_CHECKED_REFERENCES

from . import splus_map

WORK_DIRECTORY = "splswork"
MAP_SUFFIX = ".inf"
ASSEMBLY_SUFFIX = ".dll"
# A user module (.usp) or a Crestron module (.csp); both name their map after the source stem.
SOURCE_SUFFIXES = (".usp", ".csp")
FRAMEWORK_ASSEMBLY = "mscorlib"
VERSION_DOMAIN = b"simplwin.include-version-file/v1\x00"
STOCK_ARCHIVE = "crssplus.dat"

REUSED = "reused"
TRANSLATED = "translated"
RELINKED = "relinked"

CURRENT = "current-output"
LINK_TARGET_STALE = "library-link-target-stale"
LINK_TARGET_UNPROVEN = "library-link-target-unproven"
LIBRARY_TIME_RELINK = "library-time-relink"
NOT_REQUESTED = "no-project-output-folder"
FOLDER_UNREADABLE = "output-folder-unreadable"
SOURCE_ORIGIN_UNKNOWN = "source-origin-unproven"
STOCK_SOURCE_UNKNOWN = "stock-extraction-unproven"
MAP_PATH_DIFFERS = "map-path-differs"
LIBRARY_TIME_DIFFERS = "map-library-time-unproven"
GENERATED_MISSING = "generated-source-missing"
AMBIGUOUS = "output-name-ambiguous"
SOURCE_DIFFERS = "project-source-differs"
SOURCE_LIBRARIES = "source-library-recompile"
MAP_MISSING = "map-file-missing"
MAP_UNREADABLE = "map-file-unreadable"
COMPILER_STAMP_DIFFERS = "compiler-stamp-differs"
INCLUDE_STAMP_DIFFERS = "include-stamp-differs"
INCLUDE_STAMP_NOT_SUPPLIED = "include-stamp-not-supplied"
ASSEMBLY_MISSING = "assembly-missing"
ASSEMBLY_UNREADABLE = "assembly-unreadable"
ASSEMBLY_NAME = "assembly-name-differs"
SOURCE_NEWER = "source-newer-than-output"
FRAMEWORK_UNKNOWN = "reference-framework-unknown"
REFERENCE_UNSATISFIED = "reference-not-in-build"
LIBRARY_COPY_DIFFERS = "library-copy-differs"
LIBRARY_RESTORE_UNPROVEN = "library-copy-restore-unproven"
LINK_REFERENCE_UNPROVEN = "library-link-reference-unproven"


@dataclass(frozen=True)
class ReferenceCheck:
    name: str
    primary_sha256: str
    alternate: bytes = field(repr=False)


@dataclass(frozen=True)
class Decision:
    module: str
    outcome: str
    reason: str
    sha256: str = ""
    storage: str = ""
    reparsed: bool = False
    link_source: str | None = field(default=None, repr=False)
    csharp_sha256: str = ""
    reference_checks: tuple[ReferenceCheck, ...] = field(default=(), repr=False)
    thread_pool_reference: str = ""

    def to_dict(self) -> dict:
        found = {"module": self.module, "outcome": self.outcome, "reason": self.reason}
        if self.sha256:
            found["sha256"] = self.sha256
        if self.storage:
            found["storage"] = self.storage
        if self.csharp_sha256:
            found["csharp_sha256"] = self.csharp_sha256
        if self.thread_pool_reference:
            found["thread_pool_reference"] = self.thread_pool_reference
        if self.reference_checks:
            found["relink_reference_checks"] = [
                {"name": check.name, "selected_sha256": check.primary_sha256, "alternate_sha256": sha256(check.alternate).hexdigest()}
                for check in self.reference_checks
            ]
        return found


@dataclass(frozen=True)
class StockMember:
    sha256: str
    local_seconds: int
    archive_sha256: str = ""


def stock_members(archive: Path | BinaryIO, names: set[str]) -> dict[str, StockMember]:
    """Read the contents and DOS clock of unique unprotected source members of the selected stock archive."""

    found: dict[str, StockMember] = {}
    seen: set[str] = set()
    try:
        with zipfile.ZipFile(archive) as bundle:
            for item in bundle.infolist():
                name = item.filename.casefold()
                if name not in names:
                    continue
                if name in seen:
                    found.pop(name, None)
                    continue
                seen.add(name)
                if item.flag_bits & 1 or not 0 < item.file_size <= 64 * 1024 * 1024 or item.date_time is None:
                    continue
                clock = datetime(*item.date_time, tzinfo=timezone.utc)
                found[name] = StockMember(sha256(bundle.read(item)).hexdigest(), int(clock.timestamp()))
    except (OSError, ValueError, OverflowError, RuntimeError, zipfile.BadZipFile):
        return {}
    return found


@dataclass(frozen=True)
class ProjectOutputs:
    """An absent include stamp leaves no basis for reusing project output."""

    work: Path
    include_dat: str
    program_directory: str = ""
    source_directories: Mapping[Path, str] = field(default_factory=dict)
    source_copies: Mapping[str, Path] = field(default_factory=dict)
    stock: Mapping[str, StockMember] = field(default_factory=dict)


def find_work(directory: Path) -> Path | None:
    """The plain output folder of a project directory, by the case-insensitive name Windows gives it."""

    try:
        matches = [entry for entry in directory.iterdir() if entry.name.casefold() == WORK_DIRECTORY]
        if len(matches) == 1 and stat.S_ISDIR(matches[0].lstat().st_mode):
            return matches[0]
    except OSError:
        pass
    return None


def _entries(directory: Path, names: set[str]) -> dict[str, Path]:
    entries = {}
    for entry in directory.iterdir():
        key = entry.name.casefold()
        if key not in names:
            continue
        if key in entries:
            raise ValueError(AMBIGUOUS)
        entries[key] = entry
    return entries


def _regular(path: Path | None) -> os.stat_result | None:
    if path is None:
        return None
    try:
        status = path.lstat()
    except OSError:
        return None
    return status if stat.S_ISREG(status.st_mode) else None


def _seconds(status: os.stat_result) -> int:
    return status.st_mtime_ns // 1_000_000_000


def version_identity(text: str) -> str:
    return sha256(VERSION_DOMAIN + text.casefold().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VersionKeys:
    file: str
    section: str
    key: str


PINNED_VERSION = VersionKeys(
    file="7bb8b6d595eda7d81afdc3b6f4d902ffd5b9ad32fcf06200b5c2d0ac7512d34b",
    section="2b425c2f99ccfb702d139688a0a2a23671e8f5640195471c0f35461fad716677",
    key="37fc701ef4636fe38ee4e3e81fb5b9452373d8018f5a1f8cf7b74a5aa6caa041",
)


# The include version file lists the compiler's work files separately from the files shipped in the LPZ.
_COMPILE_SECTION = "4fdc84cbeaf333734e8e5ae6d36906df0a4970eb1574d96c0f6d7b480321365b"


def version_files(data: bytes, section_id: str) -> list[str]:
    numbered: dict[int, str] = {}
    section = None
    for line in data.decode("latin-1").splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            if section == section_id:
                break
            section = version_identity(line[1:-1].strip())
            continue
        key, equals, value = line.partition("=")
        key = key.strip().casefold()
        if section != section_id or not equals or not key.startswith("file"):
            continue
        number = key[4:]
        if number.isdigit() and value.strip():
            numbered.setdefault(int(number), value.strip())
    names: list[str] = []
    while len(names) + 1 in numbered:
        names.append(numbered[len(names) + 1])
    return names


def missing_compile_references(version: bytes, available: Iterable[str]) -> list[str]:
    supplied = {name.casefold() for name in available}
    return [name for name in version_files(version, _COMPILE_SECTION)
            if name.casefold().endswith(ASSEMBLY_SUFFIX) and name.casefold() not in supplied]


def include_stamp(files: Iterable[tuple[str, bytes]], keys: VersionKeys | None = None) -> str:
    """The vendor reads the first matching key in the first matching section, case-insensitively."""

    keys = keys or PINNED_VERSION
    for name, data in files:
        if version_identity(name) != keys.file:
            continue
        section = None
        for line in data.decode("latin-1").splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                if section == keys.section:
                    break
                section = version_identity(line[1:-1].strip())
                continue
            key, equals, value = line.partition("=")
            if section == keys.section and equals and version_identity(key.strip()) == keys.key:
                return value.strip()
        return ""
    return ""


def _path(name: str) -> PureWindowsPath | None:
    path = PureWindowsPath(name)
    if not path.is_absolute() or str(path) != name or ".." in path.parts or not name.isascii() or "\x00" in name:
        return None
    return path


@dataclass(frozen=True)
class _LibraryState:
    reason: str
    relink: bool = False
    reparsed: bool = False
    reference_checks: tuple[ReferenceCheck, ...] = ()


def _library_state(
    module_map: splus_map.ModuleMap, folders: Mapping[Path, str], work: Path, containers: Mapping[str, bytes], references: Mapping[str, bytes],
) -> _LibraryState:
    from .classes import compiled_module_library
    from .splus_layout import ContainerError, read_members

    if module_map.stock_libraries:
        return _LibraryState(LIBRARY_TIME_DIFFERS)
    if not module_map.library_files:
        return _LibraryState(CURRENT)
    names = {PureWindowsPath(name).name.casefold() for name, _ in module_map.library_files}
    indexes: dict[Path, dict[str, Path]] = {}
    files: list[tuple[Path, bool]] = []
    for name, seconds in module_map.library_files:
        original = _path(name)
        if original is None:
            return _LibraryState(LIBRARY_TIME_DIFFERS)
        matches = []
        for folder, identity in folders.items():
            if original.parent == _path(identity):
                if folder not in indexes:
                    indexes[folder] = _entries(folder, names)
                found = indexes[folder].get(original.name.casefold())
                if found is not None:
                    matches.append(found)
        if len(matches) != 1:
            return _LibraryState(LIBRARY_TIME_DIFFERS)
        status = _regular(matches[0])
        if status is None:
            return _LibraryState(LIBRARY_TIME_DIFFERS)
        files.append((matches[0], _seconds(status) == seconds))
    reparsed = any(not current for _, current in files)
    reason = LIBRARY_TIME_RELINK if reparsed else LINK_TARGET_STALE
    members: dict[Path, dict[str, bytes]] = {}
    targets: set[str] = set()
    checks: dict[str, ReferenceCheck] = {}
    for start in range(0, len(files), 4):
        (library, library_current), (header, _), (target, target_current), (container, _) = files[start:start + 4]
        if library != target or library.parent != work or tuple(p.suffix.lower() for p in (library, header, container)) != (".dll", ".h", ".clz"):
            return _LibraryState(LIBRARY_TIME_DIFFERS)
        targets.add(Path(compiled_module_library(library.name)).with_suffix(".cs").name.casefold())
        candidates = [(name, data) for name, data in references.items() if name.casefold() == library.name.casefold()]
        copy = library.read_bytes()
        if container not in members:
            locked = containers.get(container.stem.casefold())
            if locked is None or container.read_bytes() != locked:
                return _LibraryState(LIBRARY_COPY_DIFFERS)
            try:
                contents = read_members(locked)
            except ContainerError:
                return _LibraryState(LIBRARY_COPY_DIFFERS)
            members[container] = {name.casefold(): data for name, data in contents.items()}
        member = members[container].get(library.name.casefold())
        if member is None or len(candidates) != 1:
            return _LibraryState(LIBRARY_COPY_DIFFERS)
        ref_name, selected = candidates[0]
        possible = {member}
        if member != copy:
            try:
                if read_identity(copy) != read_identity(member):
                    return _LibraryState(LIBRARY_RESTORE_UNPROVEN)
            except SPlusLibraryError:
                return _LibraryState(LIBRARY_RESTORE_UNPROVEN)
            if library_current or target_current:
                possible.add(copy)
            reason = LIBRARY_COPY_DIFFERS
        possible.discard(selected)
        if possible:
            if len(possible) != 1:
                return _LibraryState(LINK_REFERENCE_UNPROVEN)
            alternate = possible.pop()
            try:
                if read_identity(selected) != read_identity(alternate):
                    return _LibraryState(LIBRARY_COPY_DIFFERS)
            except SPlusLibraryError:
                return _LibraryState(LIBRARY_COPY_DIFFERS)
            candidate = ReferenceCheck(ref_name, sha256(selected).hexdigest(), alternate)
            if checks.setdefault(ref_name, candidate) != candidate or len(checks) > MAX_CHECKED_REFERENCES:
                return _LibraryState(LINK_REFERENCE_UNPROVEN)
    if _entries(work, targets):
        return _LibraryState(LINK_TARGET_UNPROVEN)
    return _LibraryState(reason, relink=True, reparsed=reparsed, reference_checks=tuple(checks.values()))


def runtime_requirements(shipped: Mapping[str, bytes]) -> dict[str, set[AssemblyIdentity]]:
    """Assembly identities required by the shipped runtime, grouped by case-insensitive name."""
    found: dict[str, set[AssemblyIdentity]] = {}
    for data in shipped.values():
        try:
            references = read_references(data)
        except SPlusLibraryError:
            continue
        for item in references:
            found.setdefault(item.name.casefold(), set()).add(item)
    return found


def _identities(members: Mapping[str, bytes]) -> dict[str, AssemblyIdentity]:
    found: dict[str, AssemblyIdentity] = {}
    for data in members.values():
        try:
            identity = read_identity(data)
        except SPlusLibraryError:
            continue
        found.setdefault(identity.name.casefold(), identity)
    return found


def _references_fit(
    assembly: bytes, references: Mapping[str, bytes], shipped: Mapping[str, bytes], libraries: Mapping[str, bytes],
    load_hosts: Callable[[], Mapping[str, bytes]] | None = None,
) -> str | None:
    """Shipped references must match exactly; the validated include stamp covers host-only references."""

    required = runtime_requirements(shipped)
    frameworks = {(item.version, item.public_key_token) for item in required.get(FRAMEWORK_ASSEMBLY, ())}
    if len(frameworks) != 1:
        return FRAMEWORK_UNKNOWN
    framework = frameworks.pop()
    exact = _identities({**shipped, **libraries})
    host = _identities(references)
    try:
        wanted = read_references(assembly)
    except SPlusLibraryError:
        return ASSEMBLY_UNREADABLE
    for item in wanted:
        key = item.name.casefold()
        have = exact.get(key)
        if have is not None:
            if (item.version, item.public_key_token) != (have.version, have.public_key_token):
                return REFERENCE_UNSATISFIED
        elif key not in host and (item.version, item.public_key_token) != framework:
            if item.public_key_token and required.get(key) == {item}:
                continue
            if load_hosts is None or key not in _identities(load_hosts()):
                return REFERENCE_UNSATISFIED
    return None


def decide(
    *,
    name: str,
    source: Path,
    source_bytes: bytes,
    assembly: str,
    outputs: ProjectOutputs | None,
    references: Mapping[str, bytes],
    shipped: Mapping[str, bytes],
    libraries: Mapping[str, bytes],
    load_hosts: Callable[[], Mapping[str, bytes]] | None = None,
    containers: Mapping[str, bytes] | None = None,
    source_libraries: bool = False,
) -> tuple[bytes | None, Decision]:
    """Reuse a current project assembly only when its referenced libraries match this build."""

    def refuse(reason: str, *, reparsed: bool = False) -> tuple[None, Decision]:
        return None, Decision(name, TRANSLATED, reason, reparsed=reparsed)

    # The project map does not certify the bytes of transitive SIMPL+ source libraries.
    if source_libraries:
        return refuse(SOURCE_LIBRARIES)
    if outputs is None:
        return refuse(NOT_REQUESTED)
    if name.casefold().endswith(SOURCE_SUFFIXES) and name.casefold() != source.name.casefold():
        return refuse(SOURCE_ORIGIN_UNKNOWN)
    work = outputs.work
    project = work.parent
    original_project = _path(outputs.program_directory)
    if original_project is None:
        return refuse(SOURCE_ORIGIN_UNKNOWN)
    module_source = outputs.source_copies.get(source.name.casefold(), source)
    source_name = source.name.casefold()
    is_stock = source.suffix.casefold() == ".csp"
    source_time = None
    stem = name.rsplit(".", 1)[0] if name.casefold().endswith(SOURCE_SUFFIXES) else name
    map_name = (stem + MAP_SUFFIX).casefold()
    cs_name = (assembly[:-len(ASSEMBLY_SUFFIX)] + ".cs").casefold()
    try:
        index = _entries(work, {map_name, cs_name, assembly.casefold(), *(key.casefold() for key in libraries)})
        if not is_stock:
            local = _entries(project, {source_name}).get(source_name)
            if local is not None:
                module_source = local
            directory = outputs.program_directory if module_source.parent == project else outputs.source_directories.get(module_source.parent, "")
            if _path(directory) is None:
                return refuse(SOURCE_ORIGIN_UNKNOWN)
            if local is None:
                module_source = _entries(module_source.parent, {source_name}).get(source_name)
            source_status = _regular(module_source)
            if source_status is None:
                return refuse(SOURCE_ORIGIN_UNKNOWN)
            if module_source.read_bytes() != source_bytes:
                return refuse(SOURCE_DIFFERS)
            source_time = _seconds(source_status)
    except OSError:
        return refuse(FOLDER_UNREADABLE)
    except ValueError:
        return refuse(AMBIGUOUS)
    map_path = index.get(map_name)
    status = _regular(map_path)
    if status is None:
        return refuse(MAP_MISSING)
    stock = None
    if is_stock:
        stock = outputs.stock.get(source_name)
        if stock is None or stock.sha256 != sha256(source_bytes).hexdigest():
            return refuse(STOCK_SOURCE_UNKNOWN)
    try:
        if status.st_size > splus_map.MAX_BYTES:
            return refuse(MAP_UNREADABLE)
        with map_path.open("rb") as handle:
            module_map = splus_map.read(handle.read(splus_map.MAX_BYTES + 1))
    except (OSError, splus_map.MapError):
        return refuse(MAP_UNREADABLE)
    if module_map.compiler != SPLUS_COMPILER_STAMP:
        return refuse(COMPILER_STAMP_DIFFERS)
    if not outputs.include_dat:
        return refuse(INCLUDE_STAMP_NOT_SUPPLIED)
    if module_map.include != outputs.include_dat:
        return refuse(INCLUDE_STAMP_DIFFERS)
    original_work = original_project / work.name
    if _path(module_map.filename) != original_work / map_path.name:
        return refuse(MAP_PATH_DIFFERS)
    if _regular(index.get(cs_name)) is None:
        return refuse(GENERATED_MISSING)
    folders = {**outputs.source_directories, project: outputs.program_directory, work: str(original_work)}
    try:
        library_state = _library_state(module_map, folders, work, containers or {}, references)
        if library_state.reason != CURRENT and not library_state.relink:
            return refuse(library_state.reason)
    except OSError:
        return refuse(LIBRARY_TIME_DIFFERS)
    except ValueError:
        return refuse(AMBIGUOUS)
    output = index.get(assembly.casefold())
    output_status = _regular(output)
    if output_status is None:
        return refuse(ASSEMBLY_MISSING)
    try:
        data = output.read_bytes()
    except OSError:
        return refuse(ASSEMBLY_UNREADABLE)
    if not is_managed_assembly(data):
        return refuse(ASSEMBLY_UNREADABLE)
    try:
        identity = read_identity(data)
    except SPlusLibraryError:
        return refuse(ASSEMBLY_UNREADABLE)
    if identity.name.casefold() != assembly[: -len(ASSEMBLY_SUFFIX)].casefold():
        return refuse(ASSEMBLY_NAME)
    if source_time is not None and source_time > _seconds(output_status):
        return refuse(SOURCE_NEWER)
    if stock is not None and stock.local_seconds + 86400 > _seconds(output_status):
        return refuse(STOCK_SOURCE_UNKNOWN)
    cause = _references_fit(data, references, shipped, libraries, load_hosts)
    if cause is not None:
        return refuse(cause, reparsed=library_state.reparsed)
    for member, library in libraries.items():
        copy = index.get(member.casefold())
        if copy is None:
            continue
        try:
            if _regular(copy) is None:
                return refuse(LIBRARY_COPY_DIFFERS)
            if copy.read_bytes() != library:
                recorded = {PureWindowsPath(path).name.casefold() for path, _ in module_map.library_files[::4]}
                if not library_state.relink or member.casefold() not in recorded:
                    return refuse(LIBRARY_COPY_DIFFERS)
        except OSError:
            return refuse(LIBRARY_COPY_DIFFERS)
    if library_state.relink:
        try:
            generated = read_bounded(index[cs_name])
            text = generated.decode("utf-8-sig")
        except (OSError, BoundedReadError, UnicodeError):
            return refuse(GENERATED_MISSING)
        return None, Decision(name, RELINKED, library_state.reason, reparsed=library_state.reparsed,
                              link_source=text, csharp_sha256=sha256(generated).hexdigest(), reference_checks=library_state.reference_checks)
    return data, Decision(name, REUSED, CURRENT, sha256(data).hexdigest())
