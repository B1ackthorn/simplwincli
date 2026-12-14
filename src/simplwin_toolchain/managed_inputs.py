"""Prepare exact SIMPL+ interfaces and SIMPL# containers for a locked project."""

from __future__ import annotations

from dataclasses import dataclass
import gzip
from hashlib import md5, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from typing import Mapping, Sequence
import zipfile

from simpl_compiler.confined_input import read_confined_regular_file
from simpl_compiler.splus_interface import MAX_INTERFACE_BYTES, _candidate_names, load_locked_interfaces
from simpl_compiler.splus_library import (
    LOCK_SCHEMA_VERSION, MAX_MANAGED_LOCK_BYTES, SimplSharpLock, _flat_filename, _unique_json_fields,
)
from simpl_compiler.splus_ush import parse_ush
from simpl_compiler.splus_translate import requested_libraries
from simplwin_fsio import canonical_directory
from smw_parser.bounded_io import read_verified

MAX_MODULES = 512
MAX_ROOTS = 32
MAX_SEARCH_ENTRIES = 100_000
MAX_CONTAINER_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024


class ManagedInputError(ValueError):
    def __init__(self, message: str, *, code: str = "VLP-MANAGED-INPUT-INVALID") -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class PreparedManagedInputs:
    lock: dict
    files: Mapping[str, bytes]
    origins: Mapping[str, str]


class _LooseInputs:
    def __init__(self, roots: Sequence[str | Path]) -> None:
        if len(roots) > MAX_ROOTS:
            raise ManagedInputError("managed input search exceeds the root-count limit")
        self.paths: dict[str, list[tuple[Path, str]]] = {}
        self.total = 0
        count = 0
        seen = set()
        for raw in roots:
            root = Path(raw).expanduser().absolute()
            if root.is_symlink() or root.is_junction() or not root.is_dir():
                raise ManagedInputError("managed input roots must be existing non-symlink directories")
            info = root.stat()
            identity = info.st_dev, info.st_ino
            if identity in seen:
                continue
            seen.add(identity)
            with os.scandir(root) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_SEARCH_ENTRIES:
                        raise ManagedInputError("managed input search exceeds the entry-count limit")
                    if Path(entry.name).suffix.casefold() in {".ush", ".clz"}:
                        self.paths.setdefault(entry.name.casefold(), []).append((root, entry.name))

    def select(self, names: Sequence[str], maximum: int) -> bytes | None:
        selected = None
        identities = set()
        for name in dict.fromkeys(item.casefold() for item in names):
            for root, relative in self.paths.get(name, ()):
                item = read_confined_regular_file(root, relative, maximum=maximum)
                if item is None:
                    raise ManagedInputError(f"managed input is missing, changing or unsafe: {relative}")
                if item.identity in identities:
                    continue
                identities.add(item.identity)
                self.total += len(item.payload)
                if self.total > MAX_TOTAL_BYTES:
                    raise ManagedInputError("managed input candidates exceed the total-byte limit")
                if selected is not None and selected != item.payload:
                    raise ManagedInputError(
                        f"managed input has byte-different candidates: {names[0]}",
                        code="VLP-MANAGED-INPUT-AMBIGUOUS",
                    )
                selected = item.payload
        return selected


def _library_row(name: str, payload: bytes, *, catalog_pinned: bool = False) -> dict:
    from simplwin_clz.clz_package import verify_clz

    _flat_filename(name, "library name")
    if len(payload) > MAX_CONTAINER_BYTES:
        raise ManagedInputError(f"container exceeds the byte limit: {name}")
    members = {}
    total = 0
    with zipfile.ZipFile(BytesIO(payload)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ARCHIVE_MEMBERS:
            raise ManagedInputError(f"container exceeds the member-count limit: {name}")
        seen = set()
        for info in infos:
            filename = _flat_filename(info.filename, "container member")
            if filename.casefold() in seen:
                raise ManagedInputError(f"container repeats a case-insensitive member: {filename}")
            seen.add(filename.casefold())
            if info.is_dir() or info.flag_bits & 1 or stat.S_ISLNK(info.external_attr >> 16):
                raise ManagedInputError(f"container member is not a plain unencrypted file: {filename}")
            maximum = MAX_MANIFEST_BYTES if filename in {"manifest.ser", "manifest.info"} else MAX_MEMBER_BYTES
            total += info.file_size
            if info.file_size > maximum or total > MAX_EXPANDED_BYTES:
                raise ManagedInputError(f"container expansion exceeds the byte limit: {name}")
            with archive.open(info) as stream:
                body = stream.read(info.file_size + 1)
            if len(body) != info.file_size:
                raise ManagedInputError(f"container member has inconsistent size: {filename}")
            members[filename] = body
    if "manifest.ser" not in members:
        raise ManagedInputError(f"container has no manifest.ser: {name}")
    with gzip.GzipFile(fileobj=BytesIO(members["manifest.ser"])) as stream:
        expanded = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(expanded) > MAX_MANIFEST_BYTES:
        raise ManagedInputError(f"container manifest exceeds the expanded-byte limit: {name}")
    manifest = json.loads(expanded, object_pairs_hook=_unique_json_fields)
    problems = verify_clz(payload)
    digest_drift_only = all(re.fullmatch(
        r".+ hashes to [0-9a-f]{32}, manifest says [0-9a-fA-F]{32}"
        r"|manifest\.ser .+ hash is [0-9a-fA-F]{32}, actual is [0-9a-f]{32}", problem
    ) for problem in problems)
    if problems and not (catalog_pinned and digest_drift_only):
        raise ManagedInputError(f"container manifest disagrees with its members: {name}: {'; '.join(problems[:4])}")
    main = manifest["MainAssembly"]["Filename"]
    if main.casefold() != f"{name}.dll".casefold():
        raise ManagedInputError(f"container main assembly does not name the requested library: {name}")
    return {
        "name": name, "container": f"{name}.clz", "container_sha256": sha256(payload).hexdigest(),
        "main_assembly": main,
        "manifest_consistent": not problems,
        "manifest_diagnostics": [item[:2048] for item in problems[:8]],
        "container_authority": "project-lock" if catalog_pinned else "selected-owner-input",
        "members": [
            {"filename": filename, "sha256": sha256(body).hexdigest(), "md5": md5(body).hexdigest()}
            for filename, body in sorted(members.items())
            if filename not in {"manifest.info", "manifest.ser"}
        ],
    }


def discover_managed_inputs(
    sources: Mapping[str, bytes], *, project_root: str | Path | None = None,
    interface_search_roots: Sequence[str | Path] = (),
    locked_containers: Mapping[str, bytes] | None = None,
) -> PreparedManagedInputs:
    """Pair locked sources with exact, nonrecursive project/owner inputs."""
    if not sources or len(sources) > MAX_MODULES:
        raise ManagedInputError("managed preparation requires a bounded nonempty SIMPL+ source set")
    try:
        project = _LooseInputs([project_root] if project_root is not None else [])
        owner = _LooseInputs(interface_search_roots)
        files: dict[str, bytes] = {}
        origins: dict[str, str] = {}
        rows = []
        libraries: dict[str, str] = {}

        def put(name: str, payload: bytes, origin: str) -> None:
            if name.casefold() in {item.casefold() for item in files}:
                raise ManagedInputError(f"prepared filenames collide: {name}")
            files[name] = payload
            origins[name] = origin
            if sum(map(len, files.values())) > MAX_TOTAL_BYTES:
                raise ManagedInputError("prepared inputs exceed the total-byte limit")

        def select(names: Sequence[str], maximum: int) -> tuple[bytes, str]:
            for origin, inputs in (("project", project), ("owner", owner)):
                payload = inputs.select(names, maximum)
                if payload is not None:
                    return payload, origin
            raise ManagedInputError(f"managed input was not found: {names[0]}", code="VLP-MANAGED-INPUT-NOT-FOUND")

        for filename, source in sorted(sources.items()):
            _flat_filename(filename, "SIMPL+ source")
            if Path(filename).suffix.casefold() != ".usp" or not 0 < len(source) <= MAX_INTERFACE_BYTES:
                raise ManagedInputError(f"SIMPL+ source is empty, oversized or not a .usp: {filename}")
            interface, origin = select(_candidate_names(filename), MAX_INTERFACE_BYTES)
            parsed = parse_ush(interface)
            if parsed.source_filename.casefold() != filename.casefold():
                raise ManagedInputError(f"interface does not name its locked source: {filename}")
            stem = Path(filename).stem
            rows.append({"stem": stem, "usp_sha256": sha256(source).hexdigest(), "ush_sha256": sha256(interface).hexdigest()})
            put(filename, source, "project-lock")
            put(f"{stem}.ush", interface, origin)
            for library in requested_libraries(source):
                _flat_filename(library, "library name")
                libraries.setdefault(library.casefold(), library)
        library_rows = []
        for name in sorted(libraries.values()):
            filename = f"{name}.clz"
            pinned = (locked_containers or {}).get(filename.casefold())
            payload, origin = (pinned, "project-lock") if pinned is not None else select([filename], MAX_CONTAINER_BYTES)
            library_rows.append(_library_row(name, payload, catalog_pinned=pinned is not None))
            put(f"{name}.clz", payload, origin)
        document = {"schema_version": LOCK_SCHEMA_VERSION, "modules": rows, "simplsharp_libraries": library_rows}
        load_locked_interfaces(document)
        SimplSharpLock.from_document(document)
        return PreparedManagedInputs(document, files, origins)
    except ManagedInputError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, EOFError, zipfile.BadZipFile) as exc:
        raise ManagedInputError(f"cannot prepare managed inputs: {exc}") from exc


def prepare_managed_inputs(
    manifest_path: str | Path, lock_path: str | Path, asset_store: str | Path,
    output_dir: str | Path, *, project_root: str | Path | None = None,
    interface_search_roots: Sequence[str | Path] = (), include_project_inputs: bool = True,
) -> dict:
    from simpl_compiler.project_build import _locked_context, _module_filename, _resolve_simplplus_modules
    from simplwin_assets import AssetStore
    from simplwin_assets.module_paths import asset_module_directory_error
    from simplwin_authoring.engine import _finalize_publish

    destination = Path(output_dir).expanduser().absolute()
    try:
        parent = canonical_directory(destination.parent)
    except (OSError, RuntimeError) as exc:
        raise ManagedInputError("managed output needs an existing non-symlink parent") from exc
    destination = parent / destination.name
    if os.path.lexists(destination):
        raise ManagedInputError("managed output must be a new directory")
    if type(include_project_inputs) is not bool:
        raise ManagedInputError("include_project_inputs must be a boolean")
    staging = None
    try:
        manifest = Path(manifest_path).expanduser().absolute()
        context = _locked_context(
            manifest, Path(lock_path).expanduser().absolute(), AssetStore(asset_store, read_only=True),
            Path(project_root) if project_root is not None else manifest.parent, offline=True,
        )
        modules = _resolve_simplplus_modules(context)
        if len(modules) > MAX_MODULES:
            raise ManagedInputError("locked project exceeds the SIMPL+ module-count limit")
        sources = {}
        total = 0
        for module in modules:
            descriptor = module.descriptor
            payload = read_verified(context.blobs[(descriptor.asset_id, descriptor.version)],
                                    expected_bytes=descriptor.size, expected_sha256=descriptor.sha256,
                                    maximum=MAX_INTERFACE_BYTES)
            total += len(payload)
            if total > MAX_TOTAL_BYTES:
                raise ManagedInputError("locked SIMPL+ sources exceed the total-byte limit")
            sources[module.filename] = payload
        library_names = {f"{name}.clz".casefold() for payload in sources.values() for name in requested_libraries(payload)}
        locked_containers = {}
        for role in ("user", "official"):
            candidates = {}
            for reference in context.snapshot_assets.get(role, ()):
                descriptor = context.descriptors[(reference.asset_id, reference.version)]
                if descriptor.kind != "simplsharp-module" or asset_module_directory_error(descriptor):
                    continue
                filename = _module_filename(descriptor)
                key = filename.casefold()
                if key not in library_names or key in locked_containers:
                    continue
                if key in candidates and candidates[key].sha256 != descriptor.sha256:
                    raise ManagedInputError(f"catalog contains ambiguous locked containers: {filename}")
                candidates[key] = descriptor
            for key, descriptor in candidates.items():
                payload = read_verified(context.blobs[(descriptor.asset_id, descriptor.version)],
                                        expected_bytes=descriptor.size, expected_sha256=descriptor.sha256,
                                        maximum=MAX_CONTAINER_BYTES)
                total += len(payload)
                if total > MAX_TOTAL_BYTES:
                    raise ManagedInputError("locked managed inputs exceed the total-byte limit")
                locked_containers[key] = payload
        prepared = discover_managed_inputs(
            sources, project_root=context.source.parent if include_project_inputs else None,
            interface_search_roots=interface_search_roots, locked_containers=locked_containers,
        )
        lock_bytes = (json.dumps(prepared.lock, indent=2, sort_keys=True) + "\n").encode()
        if len(lock_bytes) > MAX_MANAGED_LOCK_BYTES:
            raise ManagedInputError("prepared managed lock exceeds the byte limit")
        receipt = {
            "schema_version": "simplwin.managed-input-preparation/v1", "success": True,
            "project_lock_sha256": context.lock.sha256,
            "source_sha256": context.lock.source_digests[context.entrypoint],
            "managed_lock_sha256": sha256(lock_bytes).hexdigest(),
            "modules": len(prepared.lock["modules"]), "libraries": len(prepared.lock["simplsharp_libraries"]),
            "manifest_drift_libraries": sum(not row["manifest_consistent"] for row in prepared.lock["simplsharp_libraries"]),
            "files": [{"filename": name, "bytes": len(blob), "sha256": sha256(blob).hexdigest(),
                       "origin": prepared.origins[name]} for name, blob in sorted(prepared.files.items())],
            "interface_authority": "pairing-only",
            "claims": {"compiled": False, "interfaces_compiled_from_locked_sources": False, "runtime_verified": False},
        }
        receipt_bytes = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
        if len(receipt_bytes) > MAX_MANIFEST_BYTES:
            raise ManagedInputError("managed preparation receipt exceeds the byte limit")
        staging = Path(tempfile.mkdtemp(prefix=".managed-inputs-", dir=parent))
        for name, blob in {**prepared.files, "managed.lock.json": lock_bytes,
                           "preparation.json": receipt_bytes}.items():
            with (staging / name).open("xb") as stream:
                stream.write(blob)
                stream.flush()
                os.fsync(stream.fileno())
        _finalize_publish(staging, destination)
        return {**{key: value for key, value in receipt.items() if key != "files"},
                "file_count": len(prepared.files), "managed_lock": str(destination / "managed.lock.json"),
                "interface_search_roots": [str(destination)], "receipt_path": str(destination / "preparation.json")}
    except ManagedInputError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise ManagedInputError(f"cannot prepare locked managed inputs: {exc}") from exc
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging)
