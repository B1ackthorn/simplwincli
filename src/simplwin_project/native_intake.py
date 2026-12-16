"""Resolve the table route's runtime, drivers and compiled outputs from the selected installation and job."""

from __future__ import annotations

import os
import re
import shutil
import zipfile
import zlib
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

from simplwin_assets import AssetDescriptor, AssetRef, AssetSnapshot, AssetStore
from simplwin_assets.store import AssetNotFoundError

from .adopt import SNAPSHOT_CREATED_UTC, ProjectAdoptError, _gates, _regular_file

TABLES_ROLE = "tables"
RUNTIME_ROLE = "splus-runtime"
RUNTIME_FILE_KIND = "splus-runtime-file"
SIMPLSHARP_KIND = "simplsharp-module"
ARCHIVE_POSITION = "archive_position"
HOST_SUFFIXES = (".dll", ".exe")
#: The installation's version file section that lists, in archive order, the runtime files an archive ships.
SHIPPED_SECTION = "a449d5c65d041491e4802b0da1e978e7a826a8062a360cbd7a77b81c6359e629"
MAX_RUNTIME_FILES = 256
MAX_ARCHIVE_MEMBERS = 4096
MAX_PACKAGE_FILES = 4096
MAX_NUSPEC_BYTES = 1024 * 1024
MAX_OUTPUT_FILES = 4096
MAX_OUTPUT_BYTES = 1024 * 1024 * 1024

TABLES_NOT_FOUND = "ADOPT-TABLES-NOT-IN-STORE"
TABLES_NOT_VALIDATED = "ADOPT-TABLES-NOT-VALIDATED"
TABLES_NEED_STORE = "ADOPT-TABLES-NEED-LIBRARY-STORE"
RUNTIME_NOT_SUPPLIED = "ADOPT-RUNTIME-NOT-SUPPLIED"
RUNTIME_NOT_IMPORTED = "ADOPT-RUNTIME-NOT-IMPORTED"
RUNTIME_NOT_VALIDATED = "ADOPT-RUNTIME-NOT-VALIDATED"
RUNTIME_NO_STAMP = "ADOPT-RUNTIME-NO-INCLUDE-STAMP"
NATIVE_NEEDS_TABLES = "ADOPT-NATIVE-INPUTS-NEED-TABLES"
MODULE_MISSING = "ADOPT-USER-MODULE-MISSING"
MODULE_AMBIGUOUS = "ADOPT-USER-MODULE-AMBIGUOUS"
MODULE_LOCATION = "ADOPT-USER-MODULE-LOCATION"
IR_UNRESOLVED = "ADOPT-IR-DRIVER-UNRESOLVED"
PANEL_DEFINITION_NOT_REGULAR = "ADOPT-PANEL-DEFINITION-NOT-REGULAR"
OUTPUTS_TOO_LARGE = "ADOPT-OUTPUT-FOLDER-TOO-LARGE"
STORE_CONFLICT = "ADOPT-STORE-CONFLICT"
IMPORT_DIRECTORY = "RUNTIME-IMPORT-DIRECTORY-INVALID"
IMPORT_NO_VERSION_FILE = "RUNTIME-IMPORT-VERSION-FILE-MISSING"
IMPORT_NO_STAMP = "RUNTIME-IMPORT-INCLUDE-STAMP-MISSING"
IMPORT_NO_SHIPPED = "RUNTIME-IMPORT-SHIPPED-LIST-MISSING"
IMPORT_SHIPPED_MISSING = "RUNTIME-IMPORT-SHIPPED-FILE-MISSING"
IMPORT_HOST_CONFLICT = "RUNTIME-IMPORT-HOST-FILE-CONFLICT"
IMPORT_ARCHIVE_UNREADABLE = "RUNTIME-IMPORT-INCLUDE-ARCHIVE-UNREADABLE"
IMPORT_ARCHIVE_MISMATCH = "RUNTIME-IMPORT-INCLUDE-ARCHIVE-MISMATCH"
IMPORT_HOST_NOT_ARCHIVED = "RUNTIME-IMPORT-HOST-FILE-NOT-THE-ARCHIVE-COPY"
IMPORT_SDK_NEEDS_ARCHIVE = "RUNTIME-IMPORT-SDK-PACKAGE-NEEDS-INCLUDE-ARCHIVE"
IMPORT_WORK_NEEDS_ARCHIVE = "RUNTIME-IMPORT-WORK-NEEDS-INCLUDE-ARCHIVE"
IMPORT_SDK_PACKAGE = "RUNTIME-IMPORT-SDK-PACKAGE-INVALID"
IMPORT_SDK_RELEASE = "RUNTIME-IMPORT-SDK-RELEASE-MISMATCH"
IMPORT_RUNTIME_FILES_MISSING = "RUNTIME-IMPORT-FILES-NOT-PUBLIC"
RUNTIME_HOST_MISSING = "ADOPT-RUNTIME-HOST-FILE-MISSING"

_NUSPEC_VERSION = re.compile(rb"<version>\s*([^<\s]+)\s*</version>")


class NativeIntakeError(ProjectAdoptError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def parse_selector(value: str, label: str) -> tuple[str, str]:
    snapshot_id, separator, version = str(value).rpartition("@")
    if not separator or not snapshot_id or not version:
        raise ProjectAdoptError(f"{label} must be SNAPSHOT_ID@VERSION")
    return snapshot_id, version


def _version_file(entries: Mapping[str, Path]) -> Path | None:
    from simpl_compiler.table_route.splus_reuse import PINNED_VERSION, version_identity

    for name, path in entries.items():
        if version_identity(name) == PINNED_VERSION.file:
            return path
    return None


def shipped_names(data: bytes) -> list[str]:
    from simpl_compiler.table_route.splus_reuse import version_files

    return version_files(data, SHIPPED_SECTION)


def include_archive_index(path: Path | BytesIO) -> dict[str, tuple[int, int]]:
    """Read member sizes and CRCs from the encrypted include archive's directory without extracting its files."""

    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError) as error:
        raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, f"the include archive is not a readable ZIP ({type(error).__name__})") from error
    if len(infos) > MAX_ARCHIVE_MEMBERS:
        raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, f"the include archive lists more than {MAX_ARCHIVE_MEMBERS} members")
    index: dict[str, tuple[int, int]] = {}
    for info in infos:
        if info.is_dir() or any(char in info.filename for char in "/\\:"):
            continue
        key = info.filename.casefold()
        if key in index:
            raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, f"the include archive repeats a member: {info.filename}")
        index[key] = (info.file_size, info.CRC)
    return index


def _archive_copy(index: Mapping[str, tuple[int, int]], name: str, data: bytes) -> bool | None:
    entry = index.get(name.casefold())
    if entry is None:
        return None
    return entry == (len(data), zlib.crc32(data) & 0xFFFFFFFF)


def _archived_file(index: Mapping[str, tuple[int, int]], path: Path) -> bool:
    entry = index.get(path.name.casefold())
    return entry is not None and path.stat().st_size == entry[0] and _archive_copy(index, path.name, path.read_bytes()) is True


def _package_files(folder: Path) -> dict[str, list[Path]]:
    found: dict[str, list[Path]] = {}
    count = 0
    for directory, subdirectories, files in os.walk(folder, followlinks=False):
        subdirectories.sort()
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            count += 1
            if count > MAX_PACKAGE_FILES:
                raise NativeIntakeError(IMPORT_SDK_PACKAGE, f"the SDK package holds more than {MAX_PACKAGE_FILES} files")
            found.setdefault(name.casefold(), []).append(path)
    return found


def _package_release(folder: Path) -> str:
    for path in sorted(folder.glob("*.nuspec")):
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_NUSPEC_BYTES:
            match = _NUSPEC_VERSION.search(path.read_bytes())
            if match:
                return match.group(1).decode("ascii", "replace")
    return ""


def _sdk_host_files(
    packages: Sequence[str | Path], index: Mapping[str, tuple[int, int]], taken: set[str], stamp: str
) -> list[Path]:
    """Crestron takes SDK dependencies from the include archive. A package copy must match its directory entry."""

    chosen: list[Path] = []
    for package in packages:
        folder = Path(package).expanduser().absolute()
        if folder.is_symlink() or not folder.is_dir():
            raise NativeIntakeError(IMPORT_SDK_PACKAGE, "the SDK package must be a regular directory")
        copies = _package_files(folder)
        unmatched: list[str] = []
        supplied = 0
        for key in sorted(index):
            candidates = copies.get(key, [])
            if key in taken or not candidates or not key.endswith(HOST_SUFFIXES):
                continue
            match = next((path for path in candidates if _archived_file(index, path)), None)
            if match is None:
                unmatched.append(candidates[0].name)
                continue
            chosen.append(match)
            taken.add(key)
            supplied += 1
        if not supplied and unmatched:
            release = _package_release(folder) or "of an unstated release"
            raise NativeIntakeError(
                IMPORT_SDK_RELEASE,
                f"no copy in the SDK package {release} is the one the include archive {stamp} lists "
                f"({', '.join(unmatched[:3])}{', ...' if len(unmatched) > 3 else ''}); "
                "name the installed SDK package of the include archive's release",
            )
        if not supplied:
            raise NativeIntakeError(IMPORT_SDK_PACKAGE, "the SDK package holds no assembly the include archive lists and the runtime set lacks")
    return chosen


def import_installed_runtime(
    store_root: str | Path,
    include_dir: str | Path,
    *,
    snapshot_id: str,
    gates: Mapping[str, Any],
    host_files: Sequence[str | Path] = (),
    include_archive: str | Path | None = None,
    sdk_packages: Sequence[str | Path] = (),
    work_extraction: bool = False,
    extractions: Sequence[str | Path] = (),
    archive_password_file: str | Path | None = None,
    host_manifest: str | Path | None = None,
    sdk_supply=None,
) -> dict[str, Any]:
    """Import the runtime in the version file's shipping order and retain other assemblies as compile references."""

    from simpl_compiler.table_route.splus_reuse import include_stamp

    gate_results = _gates(gates)
    source = Path(include_dir).expanduser().absolute()
    if source.is_file():
        from tempfile import TemporaryDirectory
        from smw_parser.bounded_io import read_bounded
        from .runtime_archive import MAX_INCLUDE_BYTES, stage_runtime

        if include_archive or host_files or sdk_packages or work_extraction:
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, "archive input accepts only verified extraction directories")
        password = None
        if archive_password_file is not None:
            from simplwin_fsio.privacy import PrivateFileError, private_input

            try:
                with private_input(Path(archive_password_file), label="archive password file") as stream:
                    data = stream.read(4097)
            except (PrivateFileError, OSError):
                raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "archive password file must be private and readable") from None
            if len(data) > 4096:
                raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "archive password file exceeds the size limit")
            password = data.rstrip(b"\r\n")
        with TemporaryDirectory(prefix="simplwin-runtime-") as temporary:
            if source.is_symlink() or source.stat().st_size > MAX_INCLUDE_BYTES:
                raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "expected a bounded, regular include archive")
            archive = Path(temporary) / "input.dat"
            archive.write_bytes(read_bounded(source, maximum=MAX_INCLUDE_BYTES))
            members = Path(temporary) / "members"
            members.mkdir()
            staged = stage_runtime(archive, members, extractions, password, host_manifest, sdk_supply)
            imported = import_installed_runtime(store_root, members, snapshot_id=snapshot_id, gates=gate_results,
                                                include_archive=archive, work_extraction=True)
            if staged["release"]:
                imported["include_release"] = staged["release"]
                imported["sdk_packages"] = staged["sdk_packages"]
            return imported
    if extractions or archive_password_file is not None or host_manifest is not None:
        raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, "extraction directories and archive password require an include archive input")
    if work_extraction and include_archive is None:
        raise NativeIntakeError(IMPORT_WORK_NEEDS_ARCHIVE, "a vendor work extraction requires its installed include archive")
    if sdk_packages and include_archive is None:
        raise NativeIntakeError(IMPORT_SDK_NEEDS_ARCHIVE, "an SDK package supplies host files only against the include archive")
    folder = Path(include_dir).expanduser().absolute()
    if folder.is_symlink() or not folder.is_dir():
        raise NativeIntakeError(IMPORT_DIRECTORY, "the include folder must be a regular directory")
    entries = {
        path.name: path
        for path in sorted(folder.iterdir())
        if not path.is_symlink() and path.is_file()
    }
    version_file = _version_file(entries)
    if version_file is None:
        raise NativeIntakeError(IMPORT_NO_VERSION_FILE, "the include folder holds no include version file")
    version_bytes = _regular_file(version_file, "version file").read_bytes()
    stamp = include_stamp([(version_file.name, version_bytes)])
    if not stamp:
        raise NativeIntakeError(IMPORT_NO_STAMP, "the version file states no include stamp")
    shipped = shipped_names(version_bytes)
    if not shipped:
        raise NativeIntakeError(IMPORT_NO_SHIPPED, "the version file lists no shipped runtime files")
    index: dict[str, tuple[int, int]] | None = None
    archive_sha256 = None
    if include_archive is not None:
        archive_path = Path(include_archive).expanduser().absolute()
        if archive_path.is_symlink() or not archive_path.is_file():
            raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "the include archive must be a regular non-symlink file")
        archive_bytes = _regular_file(archive_path, "include archive").read_bytes()
        index = include_archive_index(BytesIO(archive_bytes))
        archive_sha256 = sha256(archive_bytes).hexdigest()
        if _archive_copy(index, version_file.name, version_bytes) is not True:
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, "the include folder's version file is not the include archive's")
        if work_extraction:
            required = {version_file.name.casefold(), *(name.casefold() for name in shipped)}
            entries = {name: path for name, path in entries.items() if name.casefold() in index
                       and (name.casefold() in required or path.suffix.casefold() in HOST_SUFFIXES)}
        for name, path in entries.items():
            if _archive_copy(index, name, _regular_file(path, "runtime file").read_bytes()) is False:
                raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, f"the include folder's {name} is not the include archive's copy")
    folded = {name.casefold(): path for name, path in entries.items()}
    if len(folded) != len(entries):
        raise NativeIntakeError(IMPORT_HOST_CONFLICT, "the runtime folder repeats a case-insensitive filename")
    chosen: list[tuple[Path, int | None]] = []
    for position, name in enumerate(shipped):
        path = folded.get(name.casefold())
        if path is None:
            raise NativeIntakeError(IMPORT_SHIPPED_MISSING, f"the include folder lacks a shipped runtime file: {name}")
        chosen.append((path, position))
    taken = {path.name.casefold() for path, _ in chosen}
    for name, path in entries.items():
        if name.casefold() not in taken and (path == version_file or path.suffix.casefold() in HOST_SUFFIXES):
            chosen.append((path, None))
            taken.add(name.casefold())
    for item in host_files:
        path = _regular_file(Path(item).expanduser().absolute(), "host file")
        if path.name.casefold() in taken:
            raise NativeIntakeError(IMPORT_HOST_CONFLICT, f"a host file repeats a runtime file name: {path.name}")
        if index is not None and _archive_copy(index, path.name, path.read_bytes()) is False:
            raise NativeIntakeError(IMPORT_HOST_NOT_ARCHIVED, f"the host file {path.name} is not the include archive's copy")
        chosen.append((path, None))
        taken.add(path.name.casefold())
    packaged = _sdk_host_files(sdk_packages, index, taken, stamp) if index is not None else []
    chosen.extend((_regular_file(path, "SDK package file"), None) for path in packaged)
    if len(chosen) > MAX_RUNTIME_FILES:
        raise NativeIntakeError(IMPORT_DIRECTORY, f"the include folder holds more than {MAX_RUNTIME_FILES} runtime files")
    digest = sha256()
    if work_extraction:
        digest.update(f"work-extraction\0{archive_sha256}\0".encode())
    contents = {}
    for path, position in chosen:
        data = _regular_file(path, "runtime file").read_bytes()
        if path == version_file and data != version_bytes:
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, f"the runtime file changed during import: {path.name}")
        if index is not None and _archive_copy(index, path.name, data) is False:
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, f"the runtime file changed during import: {path.name}")
        content = sha256(data)
        contents[path] = (content.hexdigest(), len(data))
        digest.update(f"{path.name}\0{position}\0".encode("utf-8"))
        digest.update(content.digest())
    version = f"sha256-{digest.hexdigest()[:32]}"
    store = AssetStore(store_root, create=True, read_only=False)
    references = []
    with store.transaction() as writer:
        for path, position in chosen:
            metadata = {ARCHIVE_POSITION: str(position)} if position is not None else {}
            if work_extraction and index is not None and path.name.casefold() in index:
                metadata["include_archive_sha256"] = archive_sha256
            descriptor = _import_or_reuse(
                writer,
                path,
                asset_id=f"{snapshot_id}/{sha256(path.name.casefold().encode()).hexdigest()[:24]}",
                version=version,
                content=contents[path],
                kind=RUNTIME_FILE_KIND,
                logical_path=f"runtime/{path.name}",
                source_uri="simplwin-import-runtime",
                license_class="organization-licensed",
                distribution="server-only",
                metadata=metadata,
            )
            references.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
        snapshot = AssetSnapshot(snapshot_id, version, tuple(references), created_utc=SNAPSHOT_CREATED_UTC)
        writer.create_snapshot(snapshot)
        if writer.validation_report(snapshot_id, version) is None:
            writer.mark_validated(snapshot_id, version, gate_results)
    result = {
        "schema_version": "simplwin.runtime-import/v1",
        "snapshot_id": snapshot_id,
        "version": version,
        "selector": f"{snapshot_id}@{version}",
        "store": str(store.root),
        "include_stamp": stamp,
        "shipped_files": len(shipped),
        "files": len(chosen),
    }
    if archive_sha256 is not None:
        result["include_archive_sha256"] = archive_sha256
        result["sdk_host_files"] = sorted(path.name for path in packaged)
    return result


def _import_or_reuse(store: AssetStore, path: Path, *, asset_id: str, version: str, content: tuple[str, int], **descriptor: Any):
    try:
        existing = store.get_asset(asset_id, version)
    except AssetNotFoundError:
        asset = AssetDescriptor(asset_id=asset_id, version=version, sha256=content[0], size=content[1],
                                created_utc=SNAPSHOT_CREATED_UTC, **descriptor)
        store.import_verified_file(path, asset)
        return asset
    if (existing.sha256, existing.size) != content:
        raise NativeIntakeError(STORE_CONFLICT, f"store already holds different content for {asset_id}@{version}")
    return existing


def carry_snapshot(
    sources: Sequence[AssetStore],
    target: AssetStore,
    selector: tuple[str, str],
    *,
    missing: tuple[str, str],
    unvalidated: str,
) -> AssetSnapshot:
    snapshot_id, version = selector
    for source in sources:
        try:
            snapshot = source.get_snapshot(snapshot_id, version)
        except AssetNotFoundError:
            continue
        break
    else:
        raise NativeIntakeError(missing[0], f"{snapshot_id}@{version}: {missing[1]}")
    report = source.validation_report(snapshot_id, version)
    if report is None:
        raise NativeIntakeError(unvalidated, f"{snapshot_id}@{version} has no validation report in its store")
    for reference in snapshot.assets:
        descriptor = source.get_asset(reference.asset_id, reference.version)
        try:
            existing = target.get_asset(reference.asset_id, reference.version)
        except AssetNotFoundError:
            target.import_verified_file(source.blob_path(descriptor.sha256), descriptor)
            continue
        if existing.to_dict() != descriptor.to_dict():
            raise NativeIntakeError(STORE_CONFLICT, f"project store holds a different {reference.asset_id}@{reference.version}")
    target.create_snapshot(snapshot)
    if target.validation_report(snapshot_id, version) is None:
        target.mark_validated(snapshot_id, version, report["gates"])
    return snapshot


def runtime_include_stamp(store: AssetStore, snapshot: AssetSnapshot) -> str:
    """The include stamp the runtime set's version file states, or a refusal: without one no output is reused."""

    from simpl_compiler.table_route.splus_reuse import include_stamp

    files = []
    for reference in snapshot.assets:
        descriptor = store.get_asset(reference.asset_id, reference.version)
        if descriptor.kind != RUNTIME_FILE_KIND:
            raise NativeIntakeError(STORE_CONFLICT, "the runtime snapshot holds a file that is not a runtime file")
        files.append((Path(descriptor.logical_path).name, store.blob_path(descriptor.sha256).read_bytes()))
    stamp = include_stamp(files)
    if not stamp:
        raise NativeIntakeError(
            RUNTIME_NO_STAMP,
            "the runtime set carries no include version file; re-import it with `simplwin project import-runtime`",
        )
    return stamp


def require_host_files(store: AssetStore, modules: Sequence[AssetSnapshot], runtime: AssetSnapshot) -> None:
    from simpl_compiler.table_route import splus_layout

    names: set[str] = set()
    shipped: list[tuple[int, str]] = []
    for reference in runtime.assets:
        descriptor = store.get_asset(reference.asset_id, reference.version)
        name = PurePosixPath(descriptor.logical_path).name
        names.add(name.casefold())
        position = descriptor.metadata.get(ARCHIVE_POSITION)
        if position is not None and position.isdigit():
            shipped.append((int(position), name))
    shipped_names = [name for _, name in sorted(shipped)]
    missing: set[str] = set()
    for snapshot in modules:
        for reference in snapshot.assets:
            descriptor = store.get_asset(reference.asset_id, reference.version)
            if descriptor.kind != SIMPLSHARP_KIND:
                continue
            source = descriptor.metadata.get("source_relative_path") or descriptor.logical_path
            key = PurePosixPath(source.replace("\\", "/")).stem
            try:
                members = splus_layout.read_members(store.blob_path(descriptor.sha256).read_bytes())
                found = splus_layout.layout(members, key=key, runtime=shipped_names, rules=splus_layout.PINNED)
            except (splus_layout.ContainerError, ValueError, OSError):
                continue
            missing.update(name for name in found.host if name.casefold() not in names)
    if missing:
        raise NativeIntakeError(
            RUNTIME_HOST_MISSING,
            f"the runtime set lacks {len(missing)} host file(s) a locked SIMPL# library links: "
            f"{', '.join(sorted(missing))}. Crestron's public SDK packages do not carry them; supply a compiled program "
            "(.lpz) that does, built by the current SIMPL Windows, with `simplwin setup --program PROGRAM.lpz` "
            "(repeatable), then adopt again with `--installed`",
        )


def resolve_ir_drivers(
    source: bytes,
    program_dir: Path,
    *,
    user_roots: Sequence[str | Path] = (),
    stock_archive: str | Path | None = None,
    stock_roots: Sequence[str | Path] = (),
    library_store=None, tables=None, profile_sha256=None, archive_members=None, report=None, acceptance=None, reference=None,
    stock_archive_sha256=None,
) -> list[tuple[str, str, bytes]]:
    from simplwin_toolchain.ir_discovery import discover_ir_inputs
    from simplwin_toolchain.ir_inputs import IrInputError, contains_ir_declaration

    if not contains_ir_declaration(source):
        return []
    try:
        from simplwin_catalog.installed_library import installed_library
        from simplwin_toolchain.ir_report import remedy, resolution

        with installed_library(library_store, tables) as library:
            resolved = discover_ir_inputs(
                source, stock_archive_path=stock_archive, stock_search_roots=list(stock_roots),
                user_search_roots=list(user_roots), project_search_roots=[program_dir], library=library,
                profile_sha256=profile_sha256, archive_members=archive_members, acceptance=acceptance, reference=reference,
                stock_archive_sha256=stock_archive_sha256,
            )
        if report is not None:
            resolved = resolved.with_binding()
            report.update(lock=resolved.lock.to_dict(), resolution=resolution(source, resolved))
    except AssetNotFoundError as exc:
        raise NativeIntakeError(TABLES_NOT_FOUND, str(exc)) from exc
    except IrInputError as exc:
        raise NativeIntakeError(IR_UNRESOLVED, f"{exc}. {remedy(exc.code)} Run simplwin ir doctor.") from exc
    origins = {asset.filename.casefold(): asset.origin for asset in resolved.lock.assets}
    return [(name, origins[name.casefold()], blob) for name, blob in resolved.assets]


def program_series(program: bytes, root: str | Path, tables: tuple[str, str], *, expected: str | None = None) -> int | None:
    """Only the device table is needed to select target-specific SIMPL+ dependencies."""
    from simpl_compiler.data_errors import DatasetError
    from simpl_compiler.dataset.snapshot import IODEV_ROLE, DatasetSnapshot
    from simpl_compiler.table_route.blocks import blocks_from_bytes
    from simpl_compiler.table_route.firmware import header_splus_series
    from simpl_compiler.table_route.io_library import parse_io_library

    try:
        snapshot = DatasetSnapshot.open(root, *tables, expected_snapshot_sha256=expected)
        header = next((block for block in blocks_from_bytes(program) if block.get("ObjTp") == "Hd"), None)
        return header_splus_series(header, parse_io_library(snapshot.read_bytes(IODEV_ROLE)))
    except (DatasetError, ValueError, OSError):
        return None


def resolve_panel_definitions(source: bytes, program_dir: Path) -> list[Path]:
    """Prefer the IDE's working copy, then its decoded source beside the program."""

    from simpl_compiler.table_route.blocks import blocks_from_bytes
    from simpl_compiler.table_route.flatten import panel_definition_references
    from simplwin_toolchain.graphics_inputs import MAX_GRAPHICS_BYTES, validate_definition
    from smw_parser.bounded_io import read_bounded
    from .ide_archive import filename, folder_index

    panels, refusal = panel_definition_references(blocks_from_bytes(source), for_archive=True)
    if refusal:
        raise ProjectAdoptError(f"unsupported panel definition: {refusal}")
    adjacent = folder_index(program_dir) if panels else {}
    copies = []
    for _, name in panels:
        key = filename(name).casefold()
        path = adjacent.get(key) or adjacent.get(key[:-1])
        if path is None:
            raise ProjectAdoptError(f"missing panel definition: supply {name} or {name[:-1]} beside the program")
        if path.is_symlink() or not path.is_file():
            raise NativeIntakeError(
                PANEL_DEFINITION_NOT_REGULAR, f"the panel definition copy {path.name} must be a regular non-symlink file"
            )
        if path not in copies:
            if path.suffix.casefold() == ".sgd":
                validate_definition(read_bounded(path, maximum=MAX_GRAPHICS_BYTES))
            copies.append(path)
    return copies


def output_files(work: Path) -> list[Path]:
    files = [path for path in sorted(work.iterdir()) if not path.is_symlink() and path.is_file()]
    if len(files) > MAX_OUTPUT_FILES or sum(path.stat().st_size for path in files) > MAX_OUTPUT_BYTES:
        raise NativeIntakeError(OUTPUTS_TOO_LARGE, "the program's compiled-output folder exceeds the copy bound")
    return files


def copy_outputs(program_dir: Path, destination: Path) -> int:
    """Copy the program's compiled-output folder beside the new entry point, keeping modification times."""

    from simpl_compiler.table_route.splus_reuse import find_work

    work = find_work(program_dir)
    if work is None:
        return 0
    files = output_files(work)
    target = destination / work.name
    target.mkdir()
    for path in files:
        shutil.copy2(path, target / path.name)
    return len(files)
