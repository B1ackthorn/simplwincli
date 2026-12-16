from __future__ import annotations

from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack, nullcontext
from hashlib import sha256
import io
import multiprocessing
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import tempfile
from typing import Any, Callable, Mapping
import zipfile
import zlib

from simplwin_assets.models import AssetDescriptor, AssetRef, AssetSnapshot, canonical_json, require_identifier, require_version
from simplwin_assets.module_paths import module_directory_error
from simplwin_assets.store import AssetNotFoundError, AssetStore
from smw_parser.module_inline import MAX_MODULE_SOURCE_BYTES, decode_shifted_module_body, plaintext_region
from smw_parser.parse_smw import RawDocument

from .catalog import CatalogError, scan_module_bytes
from .controller_catalog import _stable_read
from .device_generation import parse_tio
from .installed_library import DEFINITIONS, OFFICIAL_MODULES, matching_index, table_definitions
from .library_archive import extract_library_archive
from .library import APPLICATION_ID, INDEX_KIND, INDEX_PREFIX, LIBRARY_SCHEMA, MAX_ENTRY_BYTES, LibraryError, _check_index, _index, _metadata, check_import_deadline

CREATED_UTC = "2000-01-01T00:00:00Z"
MAX_FILES = 30000
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TREE_BYTES = 2 * 1024 * 1024 * 1024
MAX_ARCHIVE_EXPANSION = 512 * 1024 * 1024
MAX_SKIPPED_LISTED = 50
MODULE_SUFFIXES = frozenset({".cmc", ".umc", ".usp", ".ush", ".csp", ".csh", ".clz", ".usl", ".csl"})
ARCHIVES = frozenset({"cresirdb.zip", "crssplus.dat", "crsprtct.dat", "crsnoimp.dat"})
EXCLUDED_DIRECTORIES = frozenset({".git", "bin", "obj", ".venv", "__pycache__"})
_COMMENT = re.compile(r'"(?:\\.|[^"\\])*"|/\*[\s\S]*?\*/|//[^\r\n]*')
_LIBRARY = re.compile(r'^\s*#\s*(USER|CRESTRON)_(?:SIMPL(SHARP|PLUS)_)?LIBRARY\s+"([^"\r\n]+)"', re.I | re.M)


def _ref(descriptor: AssetDescriptor) -> dict[str, str]:
    return AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256).to_dict()


def _support(*, insertable: bool = False, reason: str = "database-constructor-pending", available: bool = True) -> dict[str, Any]:
    # This key is part of the digest of an immutable library index.
    return {"available": available, "insertable": insertable, "insertion_reason": reason,
            "build_providers": {"native": "requires-project-analysis",
                                "vendor-local": "requires-compatible-toolchain-and-project-preflight"}}


def _issue(code: str, message: str, *, blocks: bool = False) -> dict[str, Any]:
    return {"code": code, "message": message[:512], "blocks_resolution": blocks}


def _dependency(name: str, origin: str, *, optional: bool = False) -> dict[str, Any]:
    normalized = name.strip().strip('"').replace("\\", "/")
    if not normalized or len(normalized) > 512 or any(ord(c) < 32 for c in normalized):
        raise LibraryError("dependency name is empty or exceeds its bound")
    if ".." in normalized.split("/"):
        raise LibraryError("dependency uses a parent directory")
    origins = ["official"] if PurePosixPath(normalized).suffix.casefold() in {".cmc", ".csp", ".csh", ".csl"} else [origin]
    if origin == "user" and origins != ["official"]:
        origins.append("official")
    return {"name": PurePosixPath(normalized).name, "origins": origins, "optional": optional}


def _module_entry(blob: bytes, name: str, origin: str) -> dict[str, Any]:
    suffix = PurePosixPath(name).suffix.casefold()
    result: dict[str, Any] = {"interface": None, "dependencies": [], "issues": [],
                              "definition": {"format": suffix[1:]}, "support": _support()}
    decoded = decode_shifted_module_body(blob)
    document = pin_document = None
    interface_name = str(PurePosixPath(name).with_suffix(".usp")) if suffix in {".csh", ".ush"} else name
    if suffix in {".cmc", ".umc", ".ush", ".csh"}:
        if suffix in {".cmc", ".umc"}:
            payload = plaintext_region(decoded)
            document = RawDocument.parse_bytes(payload)
            # Preserve the tolerant pin reader when the source has a binary tail.
            if payload is decoded:
                pin_document = document
            headers = [b for b in document.blocks if b.obj_type == "Symbol"]
            result["definition"]["header_fields"] = [list(b.pairs) for b in headers]
        else:
            result["definition"]["header_fields"] = [line.split("=", 1) for line in decoded.decode("latin-1").splitlines() if "=" in line]
        try:
            interface = scan_module_bytes(decoded, source_name=interface_name, document=pin_document)
            result["interface"] = interface.to_dict()
            result["definition"]["display_name"] = interface.name
            if suffix == ".umc":
                from simplwin_authoring.module_insertion import ModuleInsertionError, module_insertion_shape
                try:
                    module_insertion_shape(interface, document)
                except ModuleInsertionError as exc:
                    result["support"] = _support(reason=str(exc)[:256])
                else:
                    result["support"] = _support(insertable=True, reason="fixed-umc-source-shape")
        except (CatalogError, ValueError) as exc:
            result["issues"].append(_issue("LIBRARY-INTERFACE-UNAVAILABLE", str(exc)))
    if suffix in {".cmc", ".umc"}:
        from simplwin_project.input_references import discover_references

        try:
            if not any(b.obj_type == "Sm" for b in document.blocks):
                raise LibraryError("macro body has no inspectable source symbols")
            for row in discover_references(document):
                extension = PurePosixPath(row["filename"]).suffix.casefold()
                if row["usage"] not in {"module-instance", "module-include", "device-database-reference"} and extension not in MODULE_SUFFIXES:
                    continue
                if extension not in MODULE_SUFFIXES | {".ir"}:
                    if row["usage"] == "module-instance" or (row["usage"] == "module-include" and not row["filename"].isdecimal()):
                        raise LibraryError("module instance has an unsupported definition format")
                    continue
                if not row["declaration_unambiguous"] or row["contains_parent_directory"]:
                    raise LibraryError("module declaration is ambiguous or uses a parent directory")
                result["dependencies"].append(_dependency(row["filename"], origin))
        except ValueError as exc:
            result["issues"].append(_issue("LIBRARY-CLOSURE-UNINSPECTABLE", str(exc), blocks=True))
    elif suffix in {".usp", ".csp", ".usl", ".csl"}:
        text = decoded.decode("latin-1")
        text = _COMMENT.sub(lambda m: m[0] if m[0].startswith('"') else "\n" * m[0].count("\n"), text)
        for match in _LIBRARY.finditer(text):
            library = match[3].strip()
            if not library or library.startswith("[**"):
                continue
            kind = ".clz" if (match[2] or "").casefold() == "sharp" else (".csl" if match[1].casefold() == "crestron" else ".usl")
            dependency = _dependency(library if library.casefold().endswith(kind) else library + kind,
                                     "official" if match[1].casefold() == "crestron" else "user")
            result["dependencies"].append(dependency)
        if suffix in {".usp", ".csp"}:
            result["dependencies"].append(_dependency(str(PurePosixPath(name).with_suffix(".ush" if suffix == ".usp" else ".csh")), origin, optional=suffix == ".usp"))
    elif suffix in {".ush", ".csh"}:
        result["dependencies"].append(_dependency(str(PurePosixPath(name).with_suffix(".usp" if suffix == ".ush" else ".csp")), origin))
    result["dependencies"] = list({canonical_json(item): item for item in result["dependencies"]}.values())
    return result


def _ir_entry(blob: bytes) -> dict[str, Any]:
    from simplwin_toolchain.ir_inputs import IrInputError, parse_ir_driver, read_driver

    metadata, commands, issues = {}, [], []
    if blob.startswith(b"\x04\xf0IR"):
        offset = 0
        tags = {241: "driver_id", 242: "revision", 243: "manufacturer", 244: "model", 245: "remote", 247: "category"}
        while offset + 2 <= len(blob):
            size, tag = blob[offset:offset + 2]
            if size < 2 or offset + size > len(blob) or tag == 255:
                break
            if tag in tags:
                value = blob[offset + 2:offset + size].decode("latin-1")
                if all(ord(c) >= 32 for c in value):
                    metadata[tags[tag]] = value
            offset += size
    try:
        parsed = parse_ir_driver(blob)
        metadata["content_sha256"] = read_driver(blob).content_digest
        commands = [{"name": name, "sha256": sha256(payload).hexdigest(), "bytes": len(payload)} for name, payload in parsed.items()]
    except IrInputError as exc:
        issues.append(_issue("LIBRARY-IR-ENCODING-UNSUPPORTED", str(exc)))
    return {"definition": metadata, "interface": {"commands": commands}, "dependencies": [],
            "issues": issues, "support": _support(reason="ir-device-constructor-pending")}


def _module_record(blob, name, origin):
    try:
        return _module_entry(blob, name, origin)
    except (ValueError, RuntimeError) as exc:
        return {"issues": [_issue("LIBRARY-CLOSURE-UNINSPECTABLE", str(exc), blocks=True)]}


def _file_record(blob, name, suffix, origin):
    return _ir_entry(blob) if suffix == ".ir" else _module_record(blob, name, origin)


class _Importer:
    def __init__(self, store: AssetStore | None, temporary: Path, library_id: str, version: str, origin: str, source_uri: str,
                 *, pool=None, window: int = 16, progress=None, deadline: float | None = None, dry: bool = False,
                 extra_metadata: Mapping[str, str] | None = None):
        self.store, self.temporary, self.dry = store, temporary, dry
        self.pool, self.window, self.progress = pool, window, progress
        self.pending = deque()
        self.staged: list[tuple[Path, AssetDescriptor]] = []
        self.completed = 0
        self.deadline = deadline
        self.extra_metadata = dict(extra_metadata or {})
        self.library_id, self.version, self.origin, self.source_uri = library_id, version, origin, source_uri
        self.references: dict[tuple[str, str], AssetRef] = {}
        self.entries: dict[str, dict[str, Any]] = {}
        self.documents: dict[str, bytes] = {}
        self.aliases: list[tuple[str, str]] = []
        self.inputs: dict[str, str] = {}
        self.total_bytes = 0
        self.ir_cids: dict[str, list[str]] = {}
        self.protected = 0
        self.archives: set[str] = set()

    def input(self, blob: bytes, logical: str, kind: str, *, metadata: Mapping[str, str] | None = None) -> AssetDescriptor:
        check_import_deadline(self.deadline)
        digest = sha256(blob).hexdigest()
        self.total_bytes += len(blob)
        if self.total_bytes > MAX_TREE_BYTES:
            raise LibraryError("library exceeds the total input byte limit")
        if len(self.references) >= MAX_FILES:
            raise LibraryError("library exceeds the asset count limit")
        asset_id = f"library/{self.library_id}/{sha256(logical.casefold().encode()).hexdigest()[:32]}"
        descriptor = AssetDescriptor(
            asset_id=asset_id, version=self.version, kind=kind, logical_path=logical,
            sha256=digest, size=len(blob), source_uri=self.source_uri,
            license_class="organization-licensed", distribution="server-only",
            compatibility={"library": self.library_id, "origin": self.origin},
            metadata={"source_relative_path": logical, "authoritative_source": "true", **(metadata or {})},
            created_utc=CREATED_UTC,
        )
        staged = self.temporary / str(len(self.staged))
        if not self.dry:
            staged.write_bytes(blob)
        self.staged.append((staged, descriptor))
        self.references[descriptor.key] = AssetRef(asset_id, self.version, digest)
        self.inputs[logical] = digest
        return descriptor

    def add(self, kind: str, name: str, record: dict[str, Any], descriptors: list[AssetDescriptor], *, identifier: str, aliases: list[str] | None = None) -> None:
        entry_id = f"{kind}/{identifier}"
        if entry_id in self.entries:
            raise LibraryError(f"library definition identity repeats: {entry_id}")
        summary = {"entry_id": entry_id, "kind": kind, "name": name[:256], "origin": self.origin,
                   "source_path": descriptors[0].logical_path, **record.pop("support", _support())}
        definition = record.get("definition", {})
        identifiers = {key: definition[key] for key in ("smc", "device_code", "driver_id") if definition.get(key) is not None}
        if identifiers:
            summary["identifiers"] = identifiers
        record = {"summary": summary, "definition": {}, "interface": None, "dependencies": [], "issues": [], **record,
                  "assets": [_ref(d) for d in descriptors]}
        document = canonical_json(record)
        if len(document) > MAX_ENTRY_BYTES:
            raise LibraryError(f"entry exceeds its definition limit: {name}")
        self.entries[entry_id] = record
        self.documents[entry_id] = document
        for alias in set(aliases or []):
            self.aliases.append((alias.casefold(), entry_id))

    def file_entry(self, blob: bytes, logical: str, *, metadata: Mapping[str, str] | None = None) -> None:
        suffix = PurePosixPath(logical).suffix.casefold()
        name = PurePosixPath(logical).name
        kinds = {".umc": "user-module", ".cmc": "stock-module", ".usp": "simplplus-module", ".clz": "simplsharp-module",
                 ".usl": "simplplus-library",
                 ".ir": "ir-driver", ".ush": "simplplus-interface", ".csp": "crestron-simplplus-source", ".csh": "crestron-simplplus-interface"}
        descriptor = self.input(blob, logical, kinds.get(suffix, "module-support"), metadata=metadata)
        if self.pool and len(blob) <= MAX_MODULE_SOURCE_BYTES:
            self.pending.append((self.pool.submit(_file_record, blob, name, suffix, self.origin), descriptor))
            if len(self.pending) >= self.window:
                self.finish_pending()
        else:
            record = _file_record(blob, name, suffix, self.origin)
            self.finish_entry(descriptor, record)

    def finish_pending(self):
        future, descriptor = self.pending.popleft()
        self.finish_entry(descriptor, future.result())

    def finish_entry(self, descriptor, record):
        logical = descriptor.logical_path
        path = PurePosixPath(logical)
        name, suffix = path.name, path.suffix.casefold()
        if suffix == ".ir":
            display = " ".join(record["definition"].get(k, "") for k in ["manufacturer", "model", "category"]).strip() or name
            kind = "ir"
            if descriptor.metadata.get("archive_member") and "cresirdb.zip" in PurePosixPath(logical.casefold()).parts:
                record["definition"]["control_entry_ids"] = self.ir_cids.get(name.casefold(), [])
        else:
            display, kind = name, "support" if suffix in {".ush", ".csh", ".usl", ".csl", ".clz"} else "module"
        digest = record.get("definition", {}).get("content_sha256")
        content_alias = ["ir-content:" + digest] if digest else []
        self.add(kind, display, record, [descriptor], identifier=sha256(logical.casefold().encode()).hexdigest()[:24], aliases=[name, logical, *content_alias])
        self.completed += 1
        if self.progress and (self.completed == 1 or self.completed % 100 == 0):
            self.progress(self.completed)

    def archive(self, path: Path, logical: str, loose: Mapping[str, list[Path]], archived_macros: set[str]) -> None:
        payload = _stable_read(path, MAX_FILE_BYTES, LibraryError, logical)
        descriptor = self.input(payload, logical, "component-archive")
        if descriptor.sha256 in self.archives:
            return
        self.archives.add(descriptor.sha256)
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            items = archive.infolist()
            if len(items) > MAX_FILES or sum(i.file_size for i in items) > MAX_ARCHIVE_EXPANSION:
                raise LibraryError(f"archive exceeds its count or expanded byte limit: {logical}")
            names: set[str] = set()
            for item in sorted(items, key=lambda i: i.filename.casefold()):
                if item.is_dir():
                    continue
                member = PurePosixPath(item.filename)
                if member.is_absolute() or ".." in member.parts or "\\" in item.orig_filename.partition("\0")[0] or ":" in item.filename or not member.name or (item.external_attr >> 16) & 0o170000 == 0o120000:
                    raise LibraryError(f"archive has an unsafe member: {logical}")
                folded = item.filename.casefold()
                if folded in names:
                    raise LibraryError(f"archive has case-colliding members: {logical}")
                names.add(folded)
                if member.suffix.casefold() not in MODULE_SUFFIXES | {".ir"}:
                    continue
                if not 0 < item.file_size <= 64 * 1024 * 1024:
                    raise LibraryError(f"archive member exceeds its byte limit: {member.name}")
                if item.flag_bits & 1:
                    self.protected += 1
                    name = member.name.casefold()
                    if name not in loose:
                        self.add("module", member.name, {
                            "definition": {"archive_member": item.filename, "encrypted": True},
                            "support": _support(available=False, reason="protected-archive-definition"),
                            "issues": [_issue("LIBRARY-PROTECTED-DEFINITION", "archive member is encrypted and this tool does not decrypt it", blocks=True)],
                        }, [descriptor], identifier=sha256((logical + "/" + item.filename).casefold().encode()).hexdigest()[:24], aliases=[member.name])
                        continue
                    if self.origin != "official" or path.name.casefold() != "crsprtct.dat" or member.suffix.casefold() != ".cmc":
                        continue
                    copies = loose[name]
                    if len(copies) != 1:
                        raise LibraryError(f"encrypted archive member has more than one extracted copy: {member.name}")
                    blob = _stable_read(copies[0], 64 * 1024 * 1024, LibraryError, member.name)
                    if (len(blob), zlib.crc32(blob)) != (item.file_size, item.CRC):
                        raise LibraryError(f"extracted stock macro differs from the official archive member: {member.name}")
                    archived_macros.add(name)
                else:
                    with archive.open(item) as stream:
                        blob = stream.read(64 * 1024 * 1024 + 1)
                if len(blob) != item.file_size:
                    raise LibraryError("archive member size disagrees with its directory")
                self.file_entry(blob, f"archives/{logical}/{item.filename}",
                                metadata={"archive_asset_id": descriptor.asset_id, "archive_sha256": descriptor.sha256,
                                          "archive_member": item.filename})

    def definitions(self, files: Mapping[str, tuple[Path, str]]) -> dict[str, Any]:
        if not files:
            return {}
        if set(files) != DEFINITIONS:
            raise LibraryError("database ingestion requires paired symlib.tio, symlib2.tio and iodev.tio")
        descriptors, blocks, signatures = {}, {}, {}
        for name, (path, logical) in sorted(files.items()):
            payload = _stable_read(path, MAX_FILE_BYTES, LibraryError, logical)
            descriptor = self.input(payload, logical, "component-definitions")
            descriptors[name] = descriptor
            blocks[name] = parse_tio(payload)
            signature = [b for b in blocks[name] if b.get("ObjTp") == "FSgntr"]
            if len(signature) != 1:
                raise LibraryError(f"{name} has no unambiguous library signature")
            signatures[name] = signature[0]
        versions = {b.get("LibVersion") or b.get("LibVer") or b.get("RelVrs") for b in signatures.values()}
        if len(versions) != 1 or None in versions:
            raise LibraryError("the three database definitions do not share one library version")
        compact: dict[str, list[dict[str, str]]] = defaultdict(list)
        for fields in blocks["symlib2.tio"]:
            if fields.get("ObjTp") == "Symbol" and fields.get("Code"):
                compact[fields["Code"]].append(fields)
        for fields in blocks["symlib.tio"]:
            if fields.get("ObjTp") != "Symbol" or not fields.get("Code", "").isdigit():
                continue
            code = fields["Code"]
            variants = compact.get(code, [])
            record = {"definition": {"smc": int(code), "fields": fields,
                                     "compact_fields": variants[0] if len(variants) == 1 else None,
                                     "compact_variants": variants if len(variants) != 1 else []},
                      "interface": {"source": "selected-library-definition", "expansion": fields.get("Expand"),
                                    "help_id": fields.get("HelpID")}}
            if len(variants) != 1:
                record["issues"] = [_issue("LIBRARY-SYMBOL-VARIANTS", "symbol code has multiple or absent compact definitions; constructor matching remains required")]
            self.add("symbol", fields.get("Name") or f"SmC {code}", record,
                     [descriptors["symlib.tio"], descriptors["symlib2.tio"]],
                     identifier=code + "-" + sha256(canonical_json(fields)).hexdigest()[:16])
        for fields in blocks["iodev.tio"]:
            if fields.get("ObjTp") != "IoDevice" or not fields.get("Name"):
                continue
            code = fields.get("Code", "")
            identity = sha256(canonical_json(fields)).hexdigest()[:16]
            self.add("device", fields["Name"], {
                "definition": {"device_code": code, "smc": fields.get("SymbolCode"), "fields": fields},
                "interface": {"components": [v for k, v in fields.items() if re.fullmatch(r"Fixed\d+", k)]},
                "dependencies": [_dependency(value, self.origin) for value in fields.values()
                                 if PurePosixPath(value.strip('"').replace("\\", "/")).suffix.casefold() in MODULE_SUFFIXES | {".ir"}],
            }, list(descriptors.values()), identifier=f"{code or 'unnumbered'}-{identity}")
        return {"library_version": next(iter(versions)), "signatures": signatures,
                "definition_sha256": {name: d.sha256 for name, d in descriptors.items()}}

    def _check_published(self, descriptor: AssetDescriptor, snapshot: AssetSnapshot) -> bool:
        if self.store is None:
            return False
        exists = True
        try:
            if self.store.get_asset(descriptor.asset_id, descriptor.version).to_dict() != descriptor.to_dict():
                raise LibraryError(f"immutable library index changed: {descriptor.asset_id}@{descriptor.version}")
        except AssetNotFoundError:
            exists = False
        try:
            existing = self.store.get_snapshot(snapshot.snapshot_id, snapshot.version)
        except AssetNotFoundError:
            return False
        if existing.to_dict() != snapshot.to_dict():
            raise LibraryError(f"immutable library snapshot changed: {snapshot.snapshot_id}@{snapshot.version}")
        return exists

    def publish(self, generation: Mapping[str, Any], publish_to) -> dict[str, Any]:
        index_path = self.temporary / "library.sqlite3"
        counts = dict(sorted(Counter(e["summary"]["kind"] for e in self.entries.values()).items()))
        if self.library_id == OFFICIAL_MODULES and not counts.get("module"):
            raise LibraryError("no official modules found; copy the installation's Cresdb folder including Modules")
        metadata = {"schema_version": LIBRARY_SCHEMA, "library_id": self.library_id, "version": self.version,
                    "origin": self.origin, "source_uri": self.source_uri, "generation": dict(generation),
                    "counts": counts, "protected_archive_members": self.protected,
                    "input_manifest_sha256": sha256(canonical_json(self.inputs)).hexdigest(), "input_files": len(self.inputs),
                    **self.extra_metadata}
        issue_count = sum(len(entry["issues"]) for entry in self.entries.values())
        if self.extra_metadata.get("source_name"):
            metadata["issue_count"] = issue_count
        connection = sqlite3.connect(index_path)
        try:
            connection.executescript(f"""
                PRAGMA application_id={APPLICATION_ID};
                PRAGMA user_version=1;
                CREATE TABLE metadata (id INTEGER PRIMARY KEY, document TEXT NOT NULL);
                CREATE TABLE entries (id TEXT PRIMARY KEY, kind TEXT NOT NULL, sort_name TEXT NOT NULL,
                                      search_text TEXT NOT NULL, summary TEXT NOT NULL, document TEXT NOT NULL);
                CREATE TABLE aliases (alias TEXT NOT NULL, entry_id TEXT NOT NULL, PRIMARY KEY(alias, entry_id));
                CREATE INDEX entry_order ON entries(sort_name,id);
                CREATE INDEX entry_kind ON entries(kind,sort_name,id);
            """)
            connection.execute("INSERT INTO metadata VALUES (1,?)", (canonical_json(metadata).decode(),))
            for entry_id, entry in sorted(self.entries.items()):
                summary = entry["summary"]
                fields = entry["definition"].get("fields", {})
                terms = [summary["name"], summary["source_path"], fields.get("Hint", ""), fields.get("SmplCName", ""), fields.get("FirmwareName", ""), fields.get("Code", ""), fields.get("SymbolCode", "")]
                if summary["kind"] == "ir":
                    terms.extend(entry["definition"].values())
                connection.execute("INSERT INTO entries VALUES (?,?,?,?,?,?)", (entry_id, summary["kind"], summary["name"].casefold(),
                                   " ".join(str(t) for t in terms).casefold(), canonical_json(summary).decode(), self.documents[entry_id].decode()))
            connection.executemany("INSERT INTO aliases VALUES (?,?)", sorted(set(self.aliases)))
            connection.commit()
        finally:
            connection.close()
        blob = index_path.read_bytes()
        descriptor = AssetDescriptor(
            asset_id=f"{INDEX_PREFIX}/{self.library_id}", version=self.version, kind=INDEX_KIND,
            logical_path=f"catalog/{self.library_id}/library.sqlite3", sha256=sha256(blob).hexdigest(), size=len(blob),
            source_uri=self.source_uri, license_class="organization-licensed", distribution="server-only",
            media_type="application/vnd.sqlite3", metadata={"origin": self.origin, **{key: self.extra_metadata[key]
                for key in ("source_name", "source_content_sha256") if key in self.extra_metadata}}, created_utc=CREATED_UTC,
        )
        _check_index(descriptor)
        snapshot = AssetSnapshot(f"libraries/{self.library_id}", self.version,
                                 tuple([*self.references.values(), AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)]),
                                 compatibility={"origin": self.origin}, created_utc=CREATED_UTC)
        report = {**metadata, "catalog": _ref(descriptor), "snapshot_id": snapshot.snapshot_id,
                  "snapshot_version": snapshot.version, "assets": len(snapshot.assets), "promoted": False,
                  "issue_count": issue_count}
        if not self.dry and publish_to is not None:
            self.store = AssetStore(publish_to, create=not (publish_to / "registry.sqlite3").exists())
        transaction = nullcontext(self.store) if self.dry else self.store.transaction()
        with transaction as store:
            self.store = store
            missing = []
            if store is not None:
                for path, asset in self.staged:
                    try:
                        existing = store.get_asset(*asset.key)
                    except AssetNotFoundError:
                        missing.append((path, asset))
                    else:
                        if existing != asset:
                            raise LibraryError(f"immutable library input changed: {asset.logical_path}")
            if store is not None and self.library_id == OFFICIAL_MODULES:
                pair = f"{generation['crestron_database']}+{generation['device_database']}"
                match = matching_index(store, pair, generation["definition_sha256"])
                if match is not None and match.key != descriptor.key:
                    raise LibraryError(f"official module index already matches the installed tables: {match.asset_id}@{match.version}")
            if self._check_published(descriptor, snapshot):
                return {**report, "action": "unchanged"}
            if self.dry:
                return {**report, "action": "planned"}
            store.import_staged_blobs([*missing, (index_path, descriptor)])
            store.create_snapshot(snapshot)
            check_import_deadline(self.deadline)
        return {**report, "action": "imported"}


def _classify(source: Path, *, git: bool = False, deadline: float | None = None) -> tuple[list[tuple[Path, str]], dict[str, tuple[Path, str]], list[tuple[str, str]]]:
    files, definitions, folded, skipped = [], {}, set(), []
    paths = []
    for path in source.rglob("*"):
        if path.is_junction():
            raise LibraryError("library tree contains a junction")
        if deadline is not None:
            check_import_deadline(deadline)
            if len(paths) >= MAX_FILES:
                raise LibraryError("library import exceeds its tree entry limit")
        paths.append(path)
    for path in sorted(paths):
        check_import_deadline(deadline)
        relative = path.relative_to(source)
        excluded = next((part for part in relative.parts if part in EXCLUDED_DIRECTORIES), None)
        if excluded is not None:
            if path.is_file() and not path.is_symlink():
                skipped.append((relative.as_posix(), f"inside excluded directory {excluded}"))
            continue
        if path.is_symlink():
            raise LibraryError("library tree contains a symlink")
        if not path.is_file():
            continue
        name, suffix = path.name.casefold(), path.suffix.casefold()
        if name not in DEFINITIONS | ARCHIVES and suffix not in MODULE_SUFFIXES | {".ir"}:
            skipped.append((relative.as_posix(), "unsupported file type"))
            continue
        if module_directory_error(relative.as_posix()):
            skipped.append((relative.as_posix(), "inside a directory the importer does not index"))
            continue
        if git and path.stat().st_size <= 1024:
            with path.open("rb") as stream:
                if stream.readline(80).rstrip() == b"version https://git-lfs.github.com/spec/v1":
                    skipped.append((relative.as_posix(), "Git LFS pointer"))
                    continue
        if relative.as_posix().casefold() in folded:
            raise LibraryError("library tree contains case-colliding paths")
        folded.add(relative.as_posix().casefold())
        if len(folded) > MAX_FILES:
            raise LibraryError("library tree exceeds its file-count limit")
        if name in DEFINITIONS:
            if name in definitions:
                raise LibraryError("library tree contains competing database definition files")
            definitions[name] = (path, relative.as_posix())
        else:
            files.append((path, relative.as_posix()))
    if not files and not definitions:
        raise LibraryError("library tree contains no supported definitions or inputs")
    return files, definitions, skipped


def _source_stamp(path):
    stat = path.lstat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _input_manifest(files, definitions, deadline) -> dict[str, str]:
    manifest = {}
    size = 0
    for path, logical in [*files, *definitions.values()]:
        check_import_deadline(deadline)
        blob = _stable_read(path, MAX_FILE_BYTES, LibraryError, logical)
        size += len(blob)
        if size > MAX_TREE_BYTES:
            raise LibraryError("library exceeds the total input byte limit")
        manifest[logical] = sha256(blob).hexdigest()
    return manifest


def _skipped_report(skipped: list[tuple[str, str]]) -> dict[str, Any]:
    return {"count": len(skipped), "truncated": len(skipped) > MAX_SKIPPED_LISTED,
            "listed": [{"path": path[:256], "reason": reason} for path, reason in skipped[:MAX_SKIPPED_LISTED]]}


def _derived_source_uri(name: str, archive_sha256: str | None) -> str:
    if archive_sha256 is not None:
        return f"library-archive:{name[:64]}@sha256:{archive_sha256[:16]}"
    return f"library-tree:{name[:64]}"


def _existing_source(store, library_id, version, origin, source_uri, name, content):
    asset_id = f"{INDEX_PREFIX}/{library_id}"
    if name:
        candidates = store.list_assets(prefix=asset_id)
    else:
        try:
            candidates = [store.get_asset(asset_id, version)]
        except AssetNotFoundError:
            return None
    for descriptor in candidates:
        if descriptor.asset_id != asset_id or descriptor.kind != INDEX_KIND or descriptor.metadata.get("origin") != origin:
            continue
        if not name and not descriptor.metadata.get("source_name"):
            continue
        same_source = name and descriptor.metadata.get("source_name") == name
        same_pin = descriptor.version == version and descriptor.source_uri == source_uri
        if not (same_source or same_pin) or descriptor.metadata.get("source_content_sha256", content) != content:
            continue
        with _index(store, descriptor) as conn:
            metadata = _metadata(conn)
            digest = metadata.get("source_content_sha256", metadata["input_manifest_sha256"])
            if content != digest:
                continue
            issues = metadata.get("issue_count")
            if issues is None:
                issues = conn.execute("SELECT coalesce(sum(json_array_length(document,'$.issues')),0) FROM entries").fetchone()[0]
        try:
            snapshot = store.get_snapshot(f"libraries/{library_id}", descriptor.version)
        except AssetNotFoundError:
            continue
        return {**metadata, "catalog": _ref(descriptor), "issue_count": issues, "assets": len(snapshot.assets),
                "snapshot_id": snapshot.snapshot_id, "snapshot_version": descriptor.version,
                "snapshot_state": snapshot.state, "action": "unchanged", "promoted": False}
    return None


def ensure_official_library(store, tree, generation, device_database, definitions, log):
    pair = f"{generation}+{device_database}"
    existing = matching_index(store, pair, definitions)
    if existing:
        return {"library_id": existing.asset_id.removeprefix(INDEX_PREFIX + "/"), "version": existing.version, "reused": True}
    version = generation
    try:
        store.get_asset(f"{INDEX_PREFIX}/{OFFICIAL_MODULES}", version)
    except AssetNotFoundError:
        pass
    else:
        # A modules-only index can already own the immutable control-version pin.
        version = pair
    log(f"indexing the modules of {pair}")
    indexed: list[int] = []
    report = import_library(store, tree, library_id=OFFICIAL_MODULES, origin="official", version=version,
                            generation=generation, device_database=device_database, expected_definitions=definitions,
                            progress=indexed.append, workers=None)
    log(f"Indexed {indexed[-1] if indexed else 0} component files")
    return {"library_id": OFFICIAL_MODULES, "version": version, "reused": False,
            "counts": report["counts"], "assets": report["assets"]}


def import_library(
    store: AssetStore | None, root: str | Path, *, library_id: str, version: str | None = None, origin: str,
    source_uri: str | None = None, generation: str | None = None, device_database: str | None = None,
    ir_control_entries: Path | None = None, ir_control_properties: Path | None = None,
    plan: bool = False, archive_sha256: str | None = None, source_name: str | None = None,
    git_commit: str | None = None, registered_source: str | None = None, deadline: float | None = None,
    publish_to: Path | None = None, expected_definitions: Mapping[str, str] | None = None,
    progress: Callable[[int], None] | None = None, workers: int | None = 1,
) -> dict[str, Any]:
    """`plan` classifies and checks without writing; a write only follows a clean check.

    `workers=None` sizes a process pool to the host. A long-lived server keeps the default: each spawned
    worker would import the server's own main module.
    """

    check_import_deadline(deadline)
    require_identifier(library_id, "library_id")
    if version is not None:
        require_version(version)
    if origin not in {"official", "user"}:
        raise LibraryError("library origin must be official or user")
    if store is None and publish_to is None and not plan:
        raise LibraryError("an asset store is required unless planning")
    source = Path(root).expanduser().absolute()
    if source.is_symlink() or source.is_junction() or not source.is_dir():
        raise LibraryError("library tree must be a regular non-symlink directory")
    if library_id == OFFICIAL_MODULES and expected_definitions is None and store is not None:
        from simplwin_project.setup import RECEIPT, selected_installation
        from simplwin_project.native_intake import parse_selector

        if (store.root / RECEIPT).exists():
            receipt = selected_installation(store.root)
            tables = parse_selector(receipt["tables"], "tables")
            versions = store.get_snapshot(*tables).compatibility
            generation = generation or versions.get("crestron-database")
            device_database = device_database or versions.get("device-database")
            if tables[1] != f"{generation}+{device_database}":
                raise LibraryError("official module database versions differ from the installed programming tables")
            expected_definitions = table_definitions(store, tables)
    files, definitions, skipped = _classify(source, git=git_commit is not None, deadline=deadline)
    if library_id == OFFICIAL_MODULES and (origin != "official" or not generation or not device_database or set(definitions) != DEFINITIONS):
        raise LibraryError("the official module index needs both database versions and all three programming definitions")
    sources = [path for path, _ in [*files, *definitions.values()]]
    stamps = {path: _source_stamp(path) for path in sources}
    manifest = _input_manifest(files, definitions, deadline) if registered_source or version is None or git_commit else {}
    content = sha256(canonical_json(manifest)).hexdigest() if manifest else None
    version = version or "content-" + content[:24]
    require_version(version)
    if source_uri is None:
        source_uri = _derived_source_uri(source_name or source.name, archive_sha256)
    extra = {"archive_sha256": archive_sha256} if archive_sha256 else {}
    if git_commit:
        extra["git_commit"] = git_commit
    if registered_source:
        extra.update(source_name=registered_source, source_content_sha256=content,
                     source_kind="git" if git_commit else "archive" if archive_sha256 else "folder")
    if store is not None and content and (registered_source or origin == "user"):
        existing = _existing_source(store, library_id, version, origin, source_uri, registered_source, content)
        if existing is not None:
            return {**existing, "skipped": _skipped_report(skipped), **({"plan": True, "written": False} if plan else {})}
    directory = None
    if not plan:
        directory = Path(publish_to) if publish_to is not None else store.root
        while not directory.is_dir():
            directory = directory.parent
    with ExitStack() as stack:
        temp = stack.enter_context(tempfile.TemporaryDirectory(prefix=".simplwin-library-", dir=directory))
        pool = None
        if workers is None:
            workers = min(os.cpu_count() or 1, 12)
        if len(files) >= 32 and workers > 1:
            pool = stack.enter_context(ProcessPoolExecutor(max_workers=workers,
                                                           mp_context=multiprocessing.get_context("spawn")))
        # An in-order window several tasks deep per worker keeps the pool busy behind a slow entry.
        importer = _Importer(store, Path(temp), library_id, version, origin, source_uri, dry=plan, deadline=deadline,
                             pool=pool, window=8 * workers, progress=progress, extra_metadata=extra)
        database = importer.definitions(definitions)
        if library_id == OFFICIAL_MODULES:
            digests = database.get("definition_sha256")
            if expected_definitions is not None and digests != expected_definitions:
                raise LibraryError("official module definitions differ from the installed programming tables")
        if ir_control_entries is not None or ir_control_properties is not None:
            from .ir_catalog import control_filenames

            if origin != "official" or not (generation and ir_control_entries and ir_control_properties):
                raise LibraryError("IR control catalog requires an official database generation and both control exports")
            importer.ir_cids, database["ir_control_exports"] = control_filenames(ir_control_entries, ir_control_properties)
        database.update({"crestron_database": generation, "device_database": device_database})
        loose: dict[str, list[Path]] = defaultdict(list)
        for path, _ in files:
            if path.suffix.casefold() in MODULE_SUFFIXES:
                loose[path.name.casefold()].append(path)
        archived_macros: set[str] = set()
        for path, logical in files:
            if path.name.casefold() in ARCHIVES:
                importer.archive(path, logical, loose, archived_macros)
        for path, logical in files:
            if path.name.casefold() not in ARCHIVES | archived_macros:
                importer.file_entry(_stable_read(path, MAX_FILE_BYTES, LibraryError, logical), logical)
        check_import_deadline(deadline)
        if any(importer.inputs[key] != manifest[key] for key in manifest.keys() & importer.inputs.keys()):
            raise LibraryError("library input changed while importing")
        while importer.pending:
            importer.finish_pending()
        if progress and importer.completed != 1 and importer.completed % 100:
            progress(importer.completed)
        if any(_source_stamp(path) != stamp for path, stamp in stamps.items()):
            raise LibraryError("library input changed while importing")
        report = importer.publish(database, publish_to)
    if origin == "official" and not registered_source:
        for field in ("action", "issue_count"):
            report.pop(field)
        if plan:
            for field in ("catalog", "snapshot_id", "snapshot_version", "promoted"):
                report.pop(field)
    report["skipped"] = _skipped_report(skipped)
    if plan:
        report = {"plan": True, "written": False, **report}
    return report


def import_library_archive(store: AssetStore | None, archive: str | Path, **options: Any) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="simplwin-library-archive-") as temp:
        destination = Path(temp) / "tree"
        destination.mkdir()
        digest = extract_library_archive(archive, destination, max_members=MAX_FILES,
                                         max_expanded=MAX_ARCHIVE_EXPANSION, max_member=MAX_FILE_BYTES,
                                         deadline=options.get("deadline"))
        return import_library(store, destination, archive_sha256=digest, source_name=Path(archive).name, **options)
