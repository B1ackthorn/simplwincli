"""Derive device pin names from the installed symbol library and bind them to its digest."""

from __future__ import annotations

import json
import os
import re
import tempfile
import zipfile
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import Any, Iterator, Mapping, TYPE_CHECKING

from simplwin_assets import AssetDescriptor, AssetRef, AssetSnapshot, AssetStore
from simplwin_assets.models import canonical_json
from simplwin_assets.store import AssetNotFoundError, AssetStoreError
from smw_parser.bounded_io import read_verified

from .device_generation import MAX_TIO_BYTES, SymbolRecord, parse_tio, shared

if TYPE_CHECKING:
    from simplwin_project import ProjectLock

ASSET = "installed/device-cues"
IMPORT_STEP = "run `simplwin catalog cues-promote --store STORE --from-store SNAPSHOT@VERSION`"
MAX_PINS = 65535
MAX_TABLE_BYTES = 256 << 20
_TOKEN = re.compile(r"/#|#(?::(\d+))?")
_CUE_INDEX = re.compile(r"(?:Input|Output)(?:List[23])?Cue(\d+)")
_PARAM_CUE = re.compile(r"ParamCue\d+")


class DeviceCueError(ValueError):
    pass


def _series(cues: Mapping[int, str], count: int, default: str) -> Iterator[str]:
    start, template = 1, default
    for position in range(1, count + 1):
        if position in cues:
            start, template = position, cues[position]
        ordinal = position - start + 1
        if "/#" not in template and "#:" not in template:
            yield template.replace("#", str(ordinal))
            continue

        def substitute(token: re.Match[str]) -> str:
            if token[0] == "/#":
                return "#"
            return str(ordinal + int(token[1] or 0))

        yield _TOKEN.sub(substitute, template)


def _count(fields: Mapping[str, str], fixed: str, variable: str, cues: Mapping[int, str]) -> int:
    count = max(max(cues, default=0), int(fields.get(fixed, 0)) + int(fields.get(variable, 0)))
    if not 0 <= count <= MAX_PINS:
        raise DeviceCueError("unsupported cue list cardinality")
    return count


def _expanded_entry(record: SymbolRecord) -> dict[str, Any]:
    inputs = {k: [] for k in ("digital", "analog", "serial")}
    for n in (1, 2, 3):
        suffix = record._list_suffix(n)
        cues = record._cue_map("Input", n)
        count = _count(record.fields, "NumFixedInputs" + suffix, "MaxVariableInputs" + suffix, cues)
        kinds = ()
        for i, name in enumerate(_series(cues, count, "i#"), 1):
            kinds = record._sig_types("Input", n, i, kinds)
            for kind in kinds:
                inputs[kind].extend(name.split(","))
    params = {int(k[8:]): v for k, v in record.fields.items() if _PARAM_CUE.fullmatch(k)}
    count = _count(record.fields, "NumFixedParams", "MaxVariableParams", params)
    # The interface exposes at most 256 parameter names, including unused positions.
    names = _series(params, min(count, 256), "p#" if params else "p#:1")
    return {**{f"n{k.title()}": len(v) for k, v in inputs.items()}, **inputs,
            "params": {str(i): v.split(",", 1)[0] for i, v in enumerate(names, 1) if v and "UNUSED" not in v}}


def installed_rows(symlib: bytes) -> Iterator[tuple[str, dict[str, Any]]]:
    yield from shared("cue-rows", symlib, lambda data: list(_installed_rows(data)))


def _installed_rows(symlib: bytes) -> Iterator[tuple[str, dict[str, Any]]]:
    records: dict[str, dict[str, str] | None] = {}
    for fields in parse_tio(symlib):
        code = fields.get("Code", "")
        if fields.get("ObjTp") != "Symbol" or not code.isascii() or not code.isdigit():
            continue
        code = str(int(code))
        records[code] = fields if records.get(code, fields) == fields else None
    if not records:
        raise DeviceCueError("installed symlib.tio contains no symbol definitions")
    for code, fields in records.items():
        if fields is None:
            yield code, {"refusal": "ambiguous symbol definitions"}
            continue
        record = SymbolRecord(int(code), fields.get("Name", ""), fields)
        try:
            if any(int(v) > MAX_PINS for k, v in fields.items()
                   if k.startswith(("NumFixed", "MinVariable", "MaxVariable")) and v.isdecimal()
                   and any(word in k for word in ("Input", "Output", "Param"))):
                raise DeviceCueError("unsupported cue list cardinality")
            for key in fields:
                index = _CUE_INDEX.fullmatch(key)
                if index and int(index[1]) > MAX_PINS:
                    raise DeviceCueError("unsupported cue index")
            entry = record.literal_entry() if record.regenerable() else _expanded_entry(record)
        except (ValueError, OverflowError) as exc:
            entry = {"refusal": str(exc)}
        yield code, entry


def symbol_library(store: AssetStore, tables: AssetSnapshot) -> AssetDescriptor | None:
    sources = []
    for ref in tables.assets:
        asset = store.get_asset(ref.asset_id, ref.version)
        if Path(asset.logical_path).name.casefold() == "symlib.tio":
            if asset.sha256 != ref.sha256:
                raise DeviceCueError("symbol library differs from its tables snapshot")
            sources.append(asset)
    if not sources:
        return None
    if len(sources) != 1:
        raise DeviceCueError("tables snapshot names multiple symbol libraries")
    return sources[0]


def import_device_cues(store: AssetStore, tables: AssetSnapshot) -> AssetSnapshot | None:
    source = symbol_library(store, tables)
    if source is None:
        return None
    validation = store.validation_report(tables.snapshot_id, tables.version)
    if validation is None:
        raise DeviceCueError("device cues require a validated programming tables snapshot")
    version = "v1-" + source.sha256
    try:
        derived = store.get_asset(ASSET, version)
    except AssetNotFoundError:
        data = read_verified(store.blob_path(source.sha256), expected_bytes=source.size,
                             expected_sha256=source.sha256, maximum=MAX_TIO_BYTES)
        with tempfile.TemporaryDirectory(dir=store.tmp_root) as directory:
            path = Path(directory) / "device-cues.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for code, entry in installed_rows(data):
                    info = zipfile.ZipInfo(code)
                    info.create_system = 3
                    archive.writestr(info, json.dumps(entry, ensure_ascii=True, sort_keys=True,
                                                      separators=(",", ":")), compress_type=zipfile.ZIP_DEFLATED)
            derived = store.import_file(
                path, asset_id=ASSET, version=version, kind="device-cues", logical_path=path.name,
                source_uri="derived:symlib.tio/" + source.sha256, license_class=source.license_class,
                distribution=source.distribution, media_type="application/zip", max_bytes=MAX_TABLE_BYTES,
                metadata={"symlib_sha256": source.sha256},
            )
    if (derived.metadata.get("symlib_sha256"), derived.distribution, derived.license_class) != (
        source.sha256, source.distribution, source.license_class
    ):
        raise DeviceCueError("device cues disagree with the locked symbol library")
    snapshot = AssetSnapshot(ASSET, version, (AssetRef(ASSET, version, derived.sha256),),
                             created_utc="2000-01-01T00:00:00Z")
    store.create_snapshot(snapshot)
    if store.validation_report(ASSET, version) is None:
        store.mark_validated(ASSET, version, validation["gates"])
    return snapshot


@lru_cache(maxsize=2)
def _archive(path: Path, digest: str, size: int, identity: tuple[int, ...]) -> zipfile.ZipFile:
    payload = read_verified(path, expected_bytes=size, expected_sha256=digest, maximum=MAX_TABLE_BYTES)
    return zipfile.ZipFile(BytesIO(payload))


class DeviceCues:
    def __init__(self, *, store: AssetStore | None = None, lock: ProjectLock | None = None,
                 directory: Path | None = None):
        self.store = store
        self.lock = lock
        self.directory = Path(directory) if directory is not None else None
        self.archive = None

    def _open(self) -> zipfile.ZipFile:
        from simplwin_project import ProjectLock

        store = self.store
        if store is None:
            root = os.environ.get("SIMPLWIN_ASSET_STORE")
            if not root:
                raise DeviceCueError(f"device cues need SIMPLWIN_ASSET_STORE; {IMPORT_STEP}")
            store = AssetStore(root, read_only=True)
        lock = self.lock
        if lock is None and self.directory is not None:
            for directory in (self.directory, self.directory.parent):
                path = directory / "simplwin.lock.json"
                if path.is_file():
                    lock = ProjectLock.load(path)
                    break
        refs = [ref for ref in lock.assets if ref.asset_id == ASSET] if lock else []
        tables = [s for s in lock.snapshots if s.role == "tables"] if lock else []
        if refs:
            if len(refs) != 1:
                raise DeviceCueError("project locks multiple device-cue tables")
            ref, = refs
            asset = store.get_asset(ref.asset_id, ref.version)
            if asset.sha256 != ref.sha256:
                raise DeviceCueError("device cues differ from the project lock")
        else:
            version = os.environ.get("SIMPLWIN_DEVICE_CUES_VERSION")
            if tables:
                selected, = tables
                snapshot = store.get_snapshot(selected.snapshot_id, selected.version)
                if sha256(canonical_json(snapshot.to_dict())).hexdigest() != selected.sha256:
                    raise DeviceCueError("programming tables differ from the project lock")
                source = symbol_library(store, snapshot)
                if source is None:
                    raise DeviceCueError(f"locked tables lack symlib.tio; {IMPORT_STEP}")
                version = "v1-" + source.sha256
            if version:
                asset = store.get_asset(ASSET, version)
            else:
                matches = [a for a in store.list_assets(prefix=ASSET) if a.asset_id == ASSET]
                if len(matches) != 1:
                    raise DeviceCueError(f"device cues need one imported version; {IMPORT_STEP} and select "
                                         "SIMPLWIN_DEVICE_CUES_VERSION when the store holds several")
                asset, = matches
        path = store.blob_path(asset.sha256)
        stat = path.stat()
        return _archive(path, asset.sha256, asset.size, (stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns))

    def get(self, code: str | int | None) -> dict[str, Any] | None:
        try:
            if self.archive is None:
                self.archive = self._open()
            try:
                info = self.archive.getinfo(str(code))
            except KeyError:
                return None
            if info.file_size > 16 << 20:
                raise DeviceCueError(f"SmC {code} exceeds the device-cue entry limit")
            entry = json.loads(self.archive.read(info))
        except (OSError, AssetStoreError, zipfile.BadZipFile) as exc:
            raise DeviceCueError(f"device cues unavailable; {IMPORT_STEP}: {exc}") from exc
        if "refusal" in entry:
            raise DeviceCueError(f"SmC {code}: {entry['refusal']}")
        return entry
