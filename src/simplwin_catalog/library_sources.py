from __future__ import annotations

import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from simplwin_assets import AssetStore
from simplwin_assets.store import READ_ONLY_AUTHORITY_WRITABLE, store_write_authority
from simplwin_assets.models import canonical_json, require_identifier
from simplwin_fsio import FileLock, sidecar_lock_path, write_atomic
from smw_parser.bounded_io import read_bounded

from .library import MAX_RESPONSE_BYTES, LibraryError
from .library_archive import library_archive_format
from .library_git import commit_id, import_library_git, resolve_ref, validate_git
from .library_ingest import import_library, import_library_archive

SCHEMA = "simplwin.library-sources/v1"
MAX_CONFIG = 1024 * 1024


def sources_path(store, override=None):
    return Path(override or os.environ.get("SIMPLWIN_LIBRARY_SOURCES") or Path(store) / "library-sources.json")


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise LibraryError("duplicate key in library source list")
        result[name] = value
    return result


def _name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        raise LibraryError("invalid library source name")
    return name


def _hosts(names):
    if not isinstance(names, list) or any(
        not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host)
        for host in names
    ):
        raise LibraryError("library allowed_hosts must contain exact lowercase host names")
    return sorted(set(names))


def read_sources(path):
    if path.is_symlink():
        raise LibraryError("library source list must be a regular file")
    if not path.exists():
        return {"schema_version": SCHEMA, "allowed_hosts": [], "sources": {}}
    if not path.is_file():
        raise LibraryError("library source list must be a regular file")
    doc = json.loads(read_bounded(path, maximum=MAX_CONFIG), object_pairs_hook=_unique)
    if (not isinstance(doc, dict) or set(doc) != {"schema_version", "allowed_hosts", "sources"}
            or doc["schema_version"] != SCHEMA or not isinstance(doc["sources"], dict)):
        raise LibraryError("invalid library source list")
    _hosts(doc["allowed_hosts"])
    for name in doc["sources"]:
        _name(name)
    return doc


def source_entry(doc, name):
    entries = doc["sources"]
    if _name(name) not in entries:
        raise LibraryError("unknown library source name")
    entry = entries[name]
    if not isinstance(entry, dict) or any(not isinstance(value, str) for value in entry.values()):
        raise LibraryError("invalid library source")
    common = {"kind", "origin", "library_id", "location"}
    if not common <= entry.keys() or entry["origin"] not in {"official", "user"}:
        raise LibraryError("library source requires kind, location, library_id and origin")
    require_identifier(entry["library_id"], "library_id")
    kind, location = entry["kind"], entry["location"]
    if not 0 < len(location) <= 2048 or any(ord(c) < 32 for c in location):
        raise LibraryError("invalid library source location")
    if kind == "git":
        if entry.keys() - common - {"commit", "subdir", "credential"}:
            raise LibraryError("unexpected Git source field")
        commit_id(entry.get("commit"))
        validate_git(location, doc["allowed_hosts"], entry.get("credential"), entry.get("subdir"))
    elif (kind not in {"folder", "archive"} or set(entry) != common or not Path(location).is_absolute()
          or "://" in location or (kind == "archive" and library_archive_format(Path(location)) is None)):
        raise LibraryError("local source requires an absolute folder, .zip, .tar.gz or .tgz path")
    return entry


def edit_sources(path, action, name, *, fields=None, ref=None, allow_hosts=()):
    name = _name(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(sidecar_lock_path(path), timeout=10):
        doc = read_sources(path)
        entries = doc["sources"]
        if action == "add" and name in entries:
            raise LibraryError("library source name already exists")
        if action != "add" and name not in entries:
            raise LibraryError("unknown library source name")
        if action == "remove":
            del entries[name]
            result = {"removed": name}
        else:
            entry = {**entries.get(name, {}), **(fields or {})}
            if entry["kind"] in {"folder", "archive"}:
                if not entry["location"] or "://" in entry["location"]:
                    raise LibraryError("local library sources require a filesystem path")
                entry["location"] = str(Path(entry["location"]).expanduser().absolute())
            doc["allowed_hosts"] = _hosts(doc["allowed_hosts"] + list(allow_hosts))
            if ref is not None:
                if entry["kind"] != "git":
                    raise LibraryError("--ref requires a Git source")
                entry["commit"] = resolve_ref(entry["location"], ref, hosts=doc["allowed_hosts"],
                                              credential=entry.get("credential"))
            entries[name] = entry
            result = {"name": name, **source_entry(doc, name)}
        for saved_name in entries:
            source_entry(doc, saved_name)
        data = canonical_json(doc)
        if len(data) > MAX_CONFIG:
            raise LibraryError("library source list exceeds its size limit")
        write_atomic(path, data)
        return result


def inspect_import_store(path, plan):
    if not (Path(path) / "registry.sqlite3").exists():
        return None
    store = AssetStore(path, read_only=True)
    if not plan and store_write_authority(store.root) != READ_ONLY_AUTHORITY_WRITABLE:
        AssetStore(path)._require_writable("import a library")
    return store


def sync_source(store, doc, name, *, plan=False, user_only=False, deadline=None, publish_to=None):
    entry = source_entry(doc, name)
    if user_only and entry["origin"] != "user":
        raise LibraryError("this tool imports only user libraries")
    options = {"library_id": entry["library_id"], "origin": entry["origin"], "plan": plan, "registered_source": name,
               "deadline": deadline, "publish_to": publish_to}
    location = entry["location"]
    if entry["kind"] == "git":
        return import_library_git(store, location, commit=entry["commit"], subdir=entry.get("subdir"),
                                  credential=entry.get("credential"), hosts=doc["allowed_hosts"], **options)
    importer = import_library if entry["kind"] == "folder" else import_library_archive
    return importer(store, location, **options)


def _local_import_path(source: str) -> Path:
    supplied_root = Path(os.environ.get("SIMPLWIN_LIBRARY_IMPORT_ROOT", "/libraries")).absolute()
    root = supplied_root.resolve()
    supplied = supplied_root / source
    error = "source must be a folder, .zip, .tar.gz or .tgz within the library import root"
    if "://" in source or ".." in supplied.parts:
        raise LibraryError(error)
    if supplied.is_relative_to(supplied_root):
        relative = supplied.relative_to(supplied_root)
    elif supplied.is_relative_to(root):
        relative = supplied.relative_to(root)
    else:
        raise LibraryError(error)
    path = root
    for part in relative.parts:
        if os.name == "nt" and (part.endswith((".", " ")) or ":" in part):
            raise LibraryError(error)
        path = path / part
        if path.is_symlink() or path.is_junction():
            raise LibraryError(error)
    path = path.resolve()
    if not path.is_relative_to(root):
        raise LibraryError(error)
    return path


def import_user_source(store_root, source, *, library_id=None, plan_only=True):
    if not isinstance(source, str) or not 0 < len(source) <= 1024 or any(ord(c) < 32 for c in source):
        raise LibraryError("source must be a library source name or path")
    deadline = time.monotonic() + 120
    store = inspect_import_store(store_root, plan_only)
    if store is None:
        raise LibraryError("library asset store is not initialized")
    authority = store_write_authority(store.root)
    # A directory flock also works on a read-only mount and leaves the store untouched.
    lock = store.tmp_root if os.name == "posix" and store.tmp_root.is_dir() else store.db_path
    with FileLock(lock, read_only=True, create=False, timeout=0):
        doc = read_sources(sources_path(store_root))
        if source in doc["sources"]:
            entry = source_entry(doc, source)
            if library_id is not None and library_id != entry["library_id"]:
                raise LibraryError("library_id disagrees with the configured source")
            report = sync_source(store, doc, source, plan=plan_only, user_only=True, deadline=deadline, publish_to=store.root)
            details = {"kind": entry["kind"], "ref": entry.get("commit"),
                       "host": urlsplit(entry["location"]).hostname if entry["kind"] == "git" else None}
        else:
            require_identifier(library_id, "library_id for a path source")
            path = _local_import_path(source)
            folder = path.is_dir()
            importer = import_library if folder else import_library_archive
            report = importer(store, path, library_id=library_id, origin="user", plan=plan_only, deadline=deadline,
                              publish_to=store.root)
            details = {"kind": "folder" if folder else "archive", "ref": None, "host": None}
    skipped = report["skipped"]
    listed = skipped["listed"][:20]
    result = {key: report[key] for key in ("action", "library_id", "version", "origin", "counts", "input_files", "issue_count")}
    result.update(source=details, store={"read_only": authority != READ_ONLY_AUTHORITY_WRITABLE, "authority": authority},
                  catalog_sha256=report["catalog"]["sha256"], snapshot_state=report.get("snapshot_state", "candidate"),
                  skipped={"count": skipped["count"], "listed": listed, "truncated": True})
    while listed and len(json.dumps(result).encode()) >= MAX_RESPONSE_BYTES:
        listed.pop()
    result["skipped"]["truncated"] = len(listed) < skipped["count"]
    return result
