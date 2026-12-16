"""Carry a program's original SIMPL+ build paths and file times with its locked input bytes."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PureWindowsPath

from simplwin_assets import AssetNotFoundError, AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_assets.models import AssetDescriptor
from simplwin_fsio import windows_cannot_store
from simpl_compiler.table_route.splus_reuse import STOCK_ARCHIVE, StockMember, stock_members
from smw_parser.bounded_io import BoundedReadError, read_verified

from .adopt import SNAPSHOT_CREATED_UTC, ProjectAdoptError

KIND = "simplplus-output-input"
SOURCE_ORIGIN_KIND = "program-source-origin"
PROGRAM = "program"
WORK = "work"
USER = "user"


def configured_directory(value: str | Path | None) -> Path | None:
    if value is None:
        return None
    if not str(value).strip():
        raise ProjectAdoptError("configured module directory must name a directory")
    if os.name != "nt" and PureWindowsPath(value).drive:
        raise ProjectAdoptError("a Windows module directory is not a local directory on this host")
    return Path(value).expanduser().absolute()


def _windows_directory(path: Path) -> str:
    if os.name == "nt":
        return str(path.resolve(strict=True))
    return ""


def _version(name: str, metadata: Mapping[str, str], digest: str) -> str:
    return "sha256-" + sha256(canonical_json([name, metadata, digest])).hexdigest()


def stage_source_origin(program: Path, root: Path, *, original_source_path: str | None = None) -> Path | None:
    directory = _windows_directory(program.parent)
    if original_source_path is not None:
        if not isinstance(original_source_path, str) or any(ord(c) < 32 for c in original_source_path):
            raise ProjectAdoptError("invalid original Windows source path")
        original = PureWindowsPath(original_source_path)
        if not original.is_absolute() or ".." in original.parts or original.name != program.name:
            raise ProjectAdoptError("original source path must name this entrypoint at an absolute Windows path")
        if directory and original.parent != PureWindowsPath(directory):
            raise ProjectAdoptError("declared source path disagrees with the observed Windows directory")
        directory = str(original.parent)
    if not directory:
        return None
    origin = root / "source-origin.json"
    origin.write_bytes(canonical_json({"entrypoint": f"Program/{program.name}", "directory": directory}))
    return origin


def source_identity(data: bytes, entrypoint: str) -> str:
    record = json.loads(data)
    if not isinstance(record, dict) or record.keys() != {"entrypoint", "directory"} or record["entrypoint"] != entrypoint:
        raise ValueError("locked source origin names a different entrypoint")
    directory = record["directory"]
    if not isinstance(directory, str) or any(c in directory for c in "\r\n\x00"):
        raise ValueError("invalid locked source directory")
    path = PureWindowsPath(directory)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid locked source directory")
    return str(path / PureWindowsPath(entrypoint).stem)


def _stock_selection(store: AssetStore, assets: Iterable[AssetDescriptor], wanted: set[str]) -> dict[str, StockMember]:
    """Bind selected official source assets to the clocks in their original, digest-verified stock archives."""

    groups: dict[tuple[str, str, str], dict[str, str]] = defaultdict(dict)
    for desc in assets:
        name = desc.metadata.get("archive_member", "").casefold()
        if name not in wanted or desc.kind != "crestron-simplplus-source" or desc.compatibility.get("origin") != "official":
            continue
        key = (desc.metadata.get("archive_asset_id", ""), desc.version, desc.metadata.get("archive_sha256", ""))
        if all(key):
            groups[key][name] = desc.sha256
    candidates: dict[str, list[StockMember]] = defaultdict(list)
    for (asset, version, digest), names in groups.items():
        try:
            desc = store.get_asset(asset, version)
            if desc.sha256 != digest or desc.kind != "component-archive" or Path(desc.logical_path).name.casefold() != STOCK_ARCHIVE:
                continue
            data = read_verified(store.blob_path(digest), expected_bytes=desc.size, expected_sha256=digest, maximum=256 * 1024 * 1024)
        except (AssetNotFoundError, BoundedReadError, OSError):
            continue
        for name, member in stock_members(BytesIO(data), set(names)).items():
            if member.sha256 == names[name]:
                candidates[name].append(StockMember(member.sha256, member.local_seconds, digest))
    return {name: members[0] for name, members in candidates.items() if len(members) == 1}


def carry(
    store: AssetStore, snapshot: AssetSnapshot | None, project_id: str, program: Path, modules: Sequence[Path],
    selected: Sequence[tuple[Path, str, str]], user_root: Path | None,
    *, program_directory: str = "", stock_store: AssetStore | None = None, stock_assets: Iterable[AssetDescriptor] = (),
) -> AssetSnapshot | None:
    from simpl_compiler.table_route.splus_reuse import find_work
    from .native_intake import output_files

    work = find_work(program)
    if work is None:
        return snapshot
    directory = program_directory or _windows_directory(program)
    if not directory:
        return snapshot
    origins = {PROGRAM: directory, WORK: str(PureWindowsPath(directory) / work.name)}
    files = [(WORK, p, "") for p in output_files(work) if p.suffix.lower() in {".inf", ".dll", ".h", ".cs", ".clz"}]
    files.extend((PROGRAM, p, "") for p in modules if p.parent == program and p.suffix.lower() in {".usp", ".clz"})
    stock: dict[str, StockMember] = {}
    if stock_store is not None:
        wanted = {p.with_suffix(".csp").name.casefold() for role, p, _ in files if role == WORK and p.suffix.lower() == ".inf"}
        stock = _stock_selection(stock_store, stock_assets, wanted)
    user_root = configured_directory(user_root)
    if user_root and user_root.is_dir():
        origins[USER] = _windows_directory(user_root)
    if origins.get(USER):
        files.extend((USER, p, "") for p in modules
                     if p.parent == user_root and p.parent != program and p.suffix.lower() in {".usp", ".clz"})
        user_files: dict[str, list[Path]] = defaultdict(list)
        for path in user_root.iterdir():
            user_files[path.name.casefold()].append(path)
        for _, name, digest in selected:
            if Path(name).suffix.lower() in {".usp", ".clz"}:
                matches = user_files.get(name.casefold(), [])
                if len(matches) > 1:
                    raise ProjectAdoptError("case-colliding configured user SIMPL+ inputs")
                if matches and not matches[0].is_symlink() and matches[0].is_file():
                    files.append((USER, matches[0], digest))
    if len({(role, path.name.casefold()) for role, path, _ in files}) != len(files):
        raise ProjectAdoptError("case-colliding compiled-module inputs")
    references = list(snapshot.assets) if snapshot else []
    for role, path, expected in sorted(files):
        before = path.stat()
        with path.open("rb") as stream:
            digest = sha256()
            for part in iter(lambda: stream.read(1 << 20), b""):
                digest.update(part)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ProjectAdoptError("a compiled-module input changed during adoption")
        if expected and digest.hexdigest() != expected:
            continue
        metadata = {"role": role, "directory": origins[role], "seconds": str(before.st_mtime_ns // 10**9)}
        if role == WORK and path.suffix.lower() == ".inf":
            member = stock.get(path.with_suffix(".csp").name.casefold())
            if member:
                metadata.update(stock_member_sha256=member.sha256, stock_archive_sha256=member.archive_sha256,
                                stock_local_seconds=str(member.local_seconds))
        logical = f"{role}/{path.name}"
        descriptor = AssetDescriptor(
            asset_id=f"{project_id}/splus-output/{sha256(logical.casefold().encode()).hexdigest()[:24]}",
            version=_version(logical, metadata, digest.hexdigest()), kind=KIND, logical_path=logical,
            sha256=digest.hexdigest(), size=before.st_size, source_uri="simplwin:module-output",
            license_class="organization-licensed", distribution="server-only", created_utc=SNAPSHOT_CREATED_UTC, metadata=metadata,
        )
        store.import_verified_file(path, descriptor)
        references.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    if len(references) == len(snapshot.assets if snapshot else ()):
        return snapshot
    refs = tuple(sorted(references, key=lambda r: (r.asset_id, r.version)))
    version = "sha256-" + sha256(canonical_json([r.to_dict() for r in refs])).hexdigest()[:32]
    combined = AssetSnapshot(f"{project_id}/splus-outputs", version, refs, created_utc=SNAPSHOT_CREATED_UTC)
    store.create_snapshot(combined)
    return combined


def materialize(
    inputs: Iterable[tuple[AssetDescriptor, bytes]], root: Path, *, stock_assets: Iterable[AssetDescriptor] = (),
) -> tuple[Path | None, str, dict[Path, str], dict[str, Path], dict[str, StockMember]]:
    project = root / PROGRAM
    work = project / "SPlsWork"
    folders = {PROGRAM: project, WORK: work, USER: root / USER}
    origins: dict[Path, str] = {}
    sources: dict[str, Path] = {}
    stock: dict[str, StockMember] = {}
    selected: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for desc in stock_assets:
        if desc.kind == "crestron-simplplus-source" and desc.compatibility.get("origin") == "official":
            selected[desc.metadata.get("archive_member", "").casefold()].add((desc.sha256, desc.metadata.get("archive_sha256", "")))
    seen: set[tuple[str, str]] = set()
    for desc, data in inputs:
        meta = desc.metadata
        role, sep, name = desc.logical_path.partition("/")
        directory = meta.get("directory", "")
        original = PureWindowsPath(directory)
        if (
            not sep or role not in folders or role != meta.get("role") or not name or name != PureWindowsPath(name).name
            or windows_cannot_store(name)
            or not original.is_absolute() or ".." in original.parts
            or desc.version != _version(desc.logical_path, meta, desc.sha256)
            or (role, name.casefold()) in seen
        ):
            raise ValueError("invalid locked compiled-module input")
        seen.add((role, name.casefold()))
        folder = folders[role]
        if origins.setdefault(folder, directory) != directory:
            raise ValueError("ambiguous locked compiled-module directory")
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / name
        path.write_bytes(data)
        seconds = int(meta.get("seconds", ""))
        ns = seconds * 10**9
        os.utime(path, ns=(ns, ns))
        if path.stat().st_mtime_ns != ns:
            raise ValueError("cannot restore the locked compiled-module file time")
        if role != WORK and path.suffix.casefold() in {".usp", ".csp"}:
            if name.casefold() in sources:
                raise ValueError("ambiguous locked compiled-module source")
            sources[name.casefold()] = path
        if role == WORK and path.suffix.lower() == ".inf" and "stock_local_seconds" in meta:
            member_name = path.with_suffix(".csp").name.casefold()
            member = StockMember(meta.get("stock_member_sha256", ""), int(meta["stock_local_seconds"]), meta.get("stock_archive_sha256", ""))
            if member.archive_sha256 and selected.get(member_name) == {(member.sha256, member.archive_sha256)}:
                stock[member_name] = member
    if work not in origins:
        return None, "", {}, {}, {}
    original_work = PureWindowsPath(origins[work])
    if original_work.name.casefold() != "splswork" or (project in origins and original_work.parent != PureWindowsPath(origins[project])):
        raise ValueError("invalid locked compiled-output directory")
    return work, str(original_work.parent), origins, sources, stock
