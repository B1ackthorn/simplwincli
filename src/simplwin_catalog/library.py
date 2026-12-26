from __future__ import annotations

from contextlib import ExitStack, contextmanager
from functools import lru_cache
from hashlib import sha256
import heapq
from itertools import islice
import json
from pathlib import Path
import re
import sqlite3
from threading import RLock
import time
from typing import Any, Iterator, Mapping, Sequence

from simplwin_assets.models import AssetDescriptor, AssetRef, canonical_json, require_digest, require_identifier, require_version
from simplwin_assets.store import AssetStore

LIBRARY_SCHEMA = "simplwin.component-library/v1"
QUERY_SCHEMA = "simplwin.library-query/v1"
RESOLUTION_SCHEMA = "simplwin.library-resolution/v1"
INDEX_PREFIX = "catalog/libraries"
INDEX_KIND = "component-library-index"
APPLICATION_ID = 0x5357434C
MAX_RESPONSE_BYTES = 8192
MAX_INDEX_BYTES = 512 * 1024 * 1024
MAX_ENTRY_BYTES = 16 * 1024 * 1024
MAX_CLOSURE = 1024
KINDS = frozenset({"symbol", "device", "module", "ir", "support"})
_verified: dict[tuple[Any, ...], None] = {}
_verification_lock = RLock()


class LibraryError(ValueError):
    pass


def check_import_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise LibraryError("library import timed out")


def _text(value: Any, label: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise LibraryError(f"{label} must be bounded single-line text")
    return value


def _number(value: Any, label: str, maximum: int, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise LibraryError(f"{label} must be between {minimum} and {maximum}")
    return value


def _verify_blob(store: AssetStore, descriptor: AssetDescriptor) -> Path:
    path = store.blob_path(descriptor.sha256)
    before = path.stat()
    if path.is_symlink() or not path.is_file() or before.st_size != descriptor.size:
        raise LibraryError("library asset is absent or its size changed")
    stamp = (str(path), descriptor.sha256, before.st_dev, before.st_ino,
             before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    with _verification_lock:
        if stamp in _verified:
            return path
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    after = path.stat()
    unchanged = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) == (
        before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns,
    )
    if digest.hexdigest() != descriptor.sha256 or not unchanged:
        raise LibraryError("library asset changed or disagrees with its content identity")
    with _verification_lock:
        if len(_verified) >= 256:
            _verified.pop(next(iter(_verified)))
        _verified[stamp] = None
    return path


def _library_descriptors(store: AssetStore) -> Iterator[AssetDescriptor]:
    after = 0
    while True:
        rows, _ = store.asset_page(INDEX_PREFIX, after=after, limit=16)
        yield from (descriptor for _, descriptor in rows if descriptor.kind == INDEX_KIND)
        if len(rows) < 16:
            return
        after = rows[-1][0]


def _select_libraries(
    store: AssetStore, libraries: Sequence[Mapping[str, str]] | None,
) -> tuple[AssetDescriptor, ...]:
    if libraries is None:
        selected = tuple(islice(_library_descriptors(store), 17))
    else:
        if not isinstance(libraries, (list, tuple)) or not 1 <= len(libraries) <= 16:
            raise LibraryError("libraries must select between 1 and 16 exact libraries")
        selected = []
        for item in libraries:
            if not isinstance(item, Mapping) or set(item) != {"library_id", "version"}:
                raise LibraryError("each library selects library_id and exact version")
            require_identifier(item["library_id"], "library_id")
            require_version(item["version"])
            selected.append(store.get_asset(f"{INDEX_PREFIX}/{item['library_id']}", item["version"]))
        selected = tuple(selected)
    if libraries is None and len(selected) > 16:
        raise LibraryError("more than 16 library versions are available; select exact libraries")
    if len({d.key for d in selected}) != len(selected):
        raise LibraryError("library selections repeat")
    for descriptor in selected:
        _check_index(descriptor)
    return tuple(sorted(selected, key=lambda d: d.key))


def _check_index(descriptor: AssetDescriptor) -> None:
    if descriptor.kind != INDEX_KIND or descriptor.size > MAX_INDEX_BYTES:
        raise LibraryError("selected asset is not a bounded component library")


@contextmanager
def _index(store: AssetStore, descriptor: AssetDescriptor) -> Iterator[sqlite3.Connection]:
    path = _verify_blob(store, descriptor)
    connection = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        if connection.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID:
            raise LibraryError("library index application identity is invalid")
        if connection.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise LibraryError("library index schema is unsupported")
        yield connection
    except sqlite3.Error as exc:
        raise LibraryError(f"cannot read the selected library index: {exc}") from exc
    finally:
        connection.close()


def _metadata(connection: sqlite3.Connection) -> dict[str, Any]:
    row = connection.execute("SELECT document FROM metadata WHERE id=1").fetchone()
    if row is None or len(row[0]) > 64 * 1024:
        raise LibraryError("library metadata is absent or oversized")
    value = json.loads(row[0])
    if value.get("schema_version") != LIBRARY_SCHEMA:
        raise LibraryError("library metadata schema is unsupported")
    return value


def _identity(descriptor: AssetDescriptor) -> dict[str, str]:
    return {"library_id": descriptor.asset_id.removeprefix(INDEX_PREFIX + "/"),
            "version": descriptor.version, "catalog_sha256": descriptor.sha256}


def _catalog_digest(descriptors: Sequence[AssetDescriptor]) -> str:
    return sha256(canonical_json({"libraries": [_identity(d) for d in descriptors], "construction": 1})).hexdigest()


def _continuation(offset: int, observed: str, expected: str | None) -> None:
    if offset and expected is None:
        raise LibraryError("continuation requires expected_sha256 from the first page")
    if expected is not None:
        require_digest(expected, "expected_sha256")
        if expected != observed:
            raise LibraryError("library query inputs changed; restart from the first page")


def _json_page(document: Any, *, base: Mapping[str, Any], offset: int, expected: str | None) -> dict[str, Any]:
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = sha256(encoded.encode()).hexdigest()
    _number(offset, "offset", len(encoded))
    _continuation(offset, digest, expected)
    size = min(4096, len(encoded) - offset)
    while True:
        end = offset + size
        result = {**base, "sha256": digest, "offset": offset, "total_bytes": len(encoded),
                  "next_offset": end if end < len(encoded) else None, "content_json": encoded[offset:end]}
        if len(json.dumps(result, ensure_ascii=True).encode()) <= MAX_RESPONSE_BYTES:
            return result
        if size <= 1:
            raise LibraryError("library detail metadata exceeds its response bound")
        size //= 2


def list_libraries(store: AssetStore) -> dict[str, Any]:
    libraries = []
    result = {"schema_version": QUERY_SCHEMA, "action": "libraries", "libraries": libraries}
    for descriptor in _library_descriptors(store):
        _check_index(descriptor)
        with _index(store, descriptor) as connection:
            metadata = _metadata(connection)
        snapshot_id = f"libraries/{metadata['library_id']}"
        snapshot = store.get_snapshot(snapshot_id, descriptor.version)
        libraries.append({**_identity(descriptor), "origin": metadata["origin"],
                          "generation": metadata["generation"], "counts": metadata["counts"],
                          "snapshot_state": snapshot.state,
                          "validation_recorded": store.validation_report(snapshot_id, descriptor.version) is not None})
        if len(json.dumps(result).encode()) > MAX_RESPONSE_BYTES:
            raise LibraryError("library list exceeds its response bound")
    return result


def search_library(
    store: AssetStore, query: str = "", *, kinds: Sequence[str] = (),
    libraries: Sequence[Mapping[str, str]] | None = None, offset: int = 0,
    limit: int = 20, expected_sha256: str | None = None,
) -> dict[str, Any]:
    query = _text(query, "query", 128).strip().casefold()
    _number(limit, "limit", 50, 1)
    _number(offset, "offset", 2**63 - 1 if libraries is None else 100000)
    if not isinstance(kinds, (list, tuple)) or len(kinds) > len(KINDS) or any(not isinstance(kind, str) or kind not in KINDS for kind in kinds):
        raise LibraryError("kinds must select symbol, device, module, ir or support")
    # A continuation packs the preceding registry row and the result position within this window.
    stride = 1 << 28
    after, local_offset = divmod(offset, stride)
    next_window = None
    wide = False
    if libraries is None:
        rows, revision = store.asset_page(INDEX_PREFIX, after=after, limit=17)
        wide = bool(after or len(rows) > 16)
        descriptors = tuple(d for _, d in rows[:16] if d.kind == INDEX_KIND)
        for descriptor in descriptors:
            _check_index(descriptor)
        if len(rows) > 16:
            next_window = rows[15][0] * stride
    else:
        descriptors = _select_libraries(store, libraries)
    catalogs = revision if wide else _catalog_digest(descriptors)
    identity = sha256(canonical_json({"catalogs": catalogs, "query": query,
                                      "kinds": sorted(set(kinds))})).hexdigest()
    _continuation(offset, identity, expected_sha256)
    clauses, parameters = [], []
    for term in query.split():
        clauses.append("instr(search_text, ?) > 0")
        parameters.append(term)
    if kinds:
        clauses.append("kind IN (" + ",".join("?" for _ in kinds) + ")")
        parameters.extend(kinds)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    total = 0

    def records(cursor, descriptor):
        for sort_name, entry_id, summary in cursor:
            if len(summary) > 4096:
                raise LibraryError("library summary exceeds its entry limit")
            yield sort_name, descriptor.asset_id, descriptor.version, entry_id, summary, descriptor

    with ExitStack() as stack:
        streams = []
        for descriptor in descriptors:
            connection = stack.enter_context(_index(store, descriptor))
            total += connection.execute("SELECT count(*) FROM entries" + where, parameters).fetchone()[0]
            matches = connection.execute(
                "SELECT sort_name, id, summary FROM entries" + where + " ORDER BY sort_name, id LIMIT ?",
                [*parameters, local_offset + limit],
            )
            streams.append(records(matches, descriptor))
        selected = [{**_construction_summary(store, row[5], json.loads(row[4])), **_identity(row[5])}
                    for row in islice(heapq.merge(*streams), local_offset, local_offset + limit)]
    result = {"schema_version": QUERY_SCHEMA, "action": "search", "query": query,
              "sha256": identity, "offset": offset, "total": None if wide else total, "results": selected,
              "next_offset": None}
    while selected and len(json.dumps(result, ensure_ascii=True).encode()) > MAX_RESPONSE_BYTES - 64:
        selected.pop()
    if not selected and local_offset < total:
        raise LibraryError("one catalog result exceeds the response limit")
    result["next_offset"] = offset + len(selected) if local_offset + len(selected) < total else next_window
    return result


def _entry(store: AssetStore, descriptor: AssetDescriptor, entry_id: str) -> dict[str, Any]:
    _text(entry_id, "entry_id", 128)
    with _index(store, descriptor) as connection:
        row = connection.execute("SELECT document FROM entries WHERE id=?", (entry_id,)).fetchone()
    if row is None:
        raise LibraryError(f"entry is absent from the selected library: {entry_id}")
    if len(row[0]) > MAX_ENTRY_BYTES:
        raise LibraryError("entry definition exceeds its byte limit")
    return json.loads(row[0])


def read_library_definition(store: AssetStore, selection: Mapping[str, str]) -> dict[str, Any]:
    if not isinstance(selection, Mapping) or set(selection) != {"library_id", "version", "entry_id"}:
        raise LibraryError("a component selection requires library_id, version and entry_id")
    descriptor = _select_libraries(store, [{key: selection[key] for key in ("library_id", "version")}])[0]
    entry = _entry(store, descriptor, _text(selection["entry_id"], "entry_id", 128))
    return {"selection": dict(selection), "catalog_sha256": descriptor.sha256, "entry": entry}


@lru_cache(maxsize=16)
def _construct_cached(entry_json: bytes, source: bytes | None, shape_json: bytes) -> dict[str, Any]:
    from .construction import ConstructionError, construct_component

    try:
        return {"supported": True, **construct_component(json.loads(entry_json), json.loads(shape_json), source=source).to_dict()}
    except ConstructionError as exc:
        return {"supported": False, "code": exc.code, "reason": str(exc)}


def _construction(store: AssetStore, entry: Mapping[str, Any], shape: Mapping[str, int] | None = None) -> dict[str, Any]:
    from smw_parser.bounded_io import read_verified

    source = None
    if entry["summary"]["kind"] == "module" and entry["definition"].get("format") in {"umc", "cmc"}:
        if len(entry["assets"]) != 1:
            raise LibraryError("macro definition does not select one exact source asset")
        ref = entry["assets"][0]
        descriptor = store.get_asset(ref["asset_id"], ref["version"])
        if descriptor.sha256 != ref["sha256"]:
            raise LibraryError("macro source disagrees with its selected definition")
        source = read_verified(store.blob_path(descriptor.sha256), expected_bytes=descriptor.size,
                               expected_sha256=descriptor.sha256, maximum=4 * 1024 * 1024)
    return _construct_cached(canonical_json(entry), source, canonical_json(shape))


@lru_cache(maxsize=256)
def _simplplus_cached(name: str, header: bytes) -> tuple[bool, str]:
    from .construction import ConstructionError
    from .simplplus_header import read_simplplus_header, simplplus_instance_contract

    try:
        simplplus_instance_contract(read_simplplus_header(name, header))
    except ConstructionError as exc:
        return False, str(exc)
    return True, "selected-interface-header"


def _simplplus_insertion(store: AssetStore, descriptor: AssetDescriptor, entry: Mapping[str, Any]) -> tuple[bool, str]:
    from smw_parser.bounded_io import read_verified

    name = entry["summary"]["name"]
    with _index(store, descriptor) as connection:
        rows = connection.execute(
            "SELECT e.document FROM aliases a JOIN entries e ON e.id=a.entry_id WHERE a.alias=? AND e.kind='support'",
            (name[: -len(".csp")].casefold() + ".csh",)).fetchall()
    headers = {ref["sha256"]: ref for row in rows for ref in json.loads(row[0])["assets"]}
    if len(headers) != 1:
        return False, "library pairs no single interface header with the module"
    ref, = headers.values()
    header = store.get_asset(ref["asset_id"], ref["version"])
    if header.sha256 != ref["sha256"]:
        raise LibraryError("interface header disagrees with its selected definition")
    return _simplplus_cached(name, read_verified(store.blob_path(header.sha256), expected_bytes=header.size,
                                                 expected_sha256=header.sha256, maximum=4 * 1024 * 1024))


def _closure_refusal(store: AssetStore, descriptor: AssetDescriptor, entry_id: str) -> str | None:
    library = {"library_id": descriptor.asset_id.removeprefix(INDEX_PREFIX + "/"), "version": descriptor.version}
    resolved = resolve_library_entries(store, [{**library, "entry_id": entry_id}], libraries=[library])
    if resolved["status"] == "resolved":
        return None
    finding = resolved["findings"][0]
    return f"{finding['code']}: {finding.get('name', finding['entry_id'])}"


class _IndexedSymbols(dict):
    """The compact symbol table read from the index per code: parsing it whole would slow a first device search."""

    def __init__(self, store: AssetStore, descriptor: AssetDescriptor) -> None:
        super().__init__()
        self.store, self.descriptor = store, descriptor

    def __missing__(self, code: int) -> Mapping[str, str] | None:
        with _index(self.store, self.descriptor) as connection:
            row = connection.execute("SELECT document FROM entries WHERE id >= ? AND id < ?",
                                     (f"symbol/{code}-", f"symbol/{code}.")).fetchone()
        definition = json.loads(row[0])["definition"] if row else {}
        self[code] = definition.get("compact_fields") or next(iter(definition.get("compact_variants") or ()), None)
        return self[code]

    def get(self, code: int, default: Any = None) -> Any:
        return self[code] or default


_device_tables: dict[tuple[str, str], Any] = {}


def _device_choices(
    store: AssetStore, descriptor: AssetDescriptor, entry: Mapping[str, Any],
) -> tuple[list[str], Any, Mapping[str, str]]:
    """The Ethernet slots the route places the device in with the least choices of the first, or its refusal, and the
    symbol it inserts. The index names the unsuffixed one, whose code and pins may differ."""

    from dataclasses import replace

    from smw_parser.bounded_io import read_verified
    from smw_parser.device_tree import SLOT_FAMILIES

    from .device_construction import (PARAMETER_OBJECT, DeviceConstructionError, DeviceDefinitions, device_symbol,
                                      devices_named_by_symbols, least_device_choices)

    key = (str(store.root), descriptor.sha256)
    with _verification_lock:
        if key not in _device_tables:
            tables = {asset.logical_path.casefold().rsplit("/", 1)[-1]: asset
                      for asset in (store.get_asset(ref["asset_id"], ref["version"]) for ref in entry["assets"])}
            data = {name: read_verified(store.blob_path(tables[name].sha256), expected_bytes=tables[name].size,
                                        expected_sha256=tables[name].sha256, maximum=64 * 1024 * 1024)
                    for name in ("iodev.tio", "symlib2.tio" if "symlib2.tio" in tables else "symlib.tio")}
            devices, symbols = data.pop("iodev.tio"), data.popitem()[1]
            # Symbols come from the index per code; only the parameter definitions, from the first one on, are parsed.
            first = re.search(rb"^\s*ObjTp=" + PARAMETER_OBJECT.encode() + rb"\s*$", symbols, re.M)
            parameters = symbols[symbols.rfind(b"[BEGIN]", 0, first.start()):] if first else b""
            # The checks never read the symbol table's release.
            definitions = DeviceDefinitions.from_tables(devices, b"RelVrs=index\n" + parameters)
            if len(_device_tables) >= 4:
                _device_tables.pop(next(iter(_device_tables)))
            _device_tables[key] = replace(definitions, symbols=_IndexedSymbols(store, descriptor),
                                          symbol_devices=devices_named_by_symbols(symbols))
        definitions = _device_tables[key]
    code = str(entry["definition"]["device_code"])
    code = int(code) if code.isdigit() else 0
    name = entry["summary"]["name"]
    symbol = device_symbol(definitions, code) or {}
    model = symbol.get("Name", name)
    device = definitions.devices.get(code, {})
    placed, refusals, least = [], [], None
    for slot in sorted(slot for slot, (family, _) in SLOT_FAMILIES.items() if family == "ethernet"):
        try:
            found = least_device_choices(definitions, code, model, slot, device.get("InstanceName") or name)
        except DeviceConstructionError as exc:
            refusals.append((exc.code == "DEVICE-SLOT-INCOMPATIBLE", exc))
            continue
        placed.append(slot)
        least = least or found
    return placed, least or min(refusals, key=lambda item: (item[0], str(item[1])))[1], symbol


def _device_insertion(
    store: AssetStore, descriptor: AssetDescriptor, entry: Mapping[str, Any],
) -> tuple[bool, str, Mapping[str, str]]:
    placed, least, symbol = _device_choices(store, descriptor, entry)
    if not placed:
        return False, str(least), symbol
    model = least[0].model
    return True, f"insert-device at a {' or '.join(placed)} IP-ID" + (
        f" as model {model!r}" if model != entry["summary"]["name"] else ""), symbol


def _device_construction(store: AssetStore, descriptor: AssetDescriptor, entry: Mapping[str, Any]) -> dict[str, Any]:
    from simplwin_authoring.contracts import (_DEVICE_TREE_NOTES, DeviceNodeChoicesV20, InsertDeviceOperationV20,
                                              StockPinBindingV17)

    from .device_construction import parameter_cues, pin_cues

    placed, least, symbol = _device_choices(store, descriptor, entry)
    if not placed:
        return {"supported": False, "code": least.code, "reason": str(least)}
    root, children, slots, pin_types = least
    named = {"parameter_cues": parameter_cues(symbol, list(root.parameters)),
             "pin_cues": pin_cues(symbol, root.inputs, root.outputs)}
    pins = {side: {key: StockPinBindingV17("", kind) for key, kind in pin_types.items() if key[0] == side[0].upper()}
            for side in ("inputs", "outputs")}
    operation = InsertDeviceOperationV20(
        "add-device", root.code, root.model, root.name, "", None, root.inputs, root.outputs, pins["inputs"],
        pins["outputs"], root.parameters, tuple(root.records), None,
        {path: DeviceNodeChoicesV20(None, node.inputs, node.outputs, {}, {}, node.parameters)
         for path, node in children.items()}, slots)
    return {"supported": True, "smc": symbol["Code"], "operation": operation.to_dict(),
            **{key: cues for key, cues in named.items() if cues},
            "note": "Fill in ip_id, signal names and empty parameters. List sizes start at the minimum. "
                    "Set address for a remote host. Null uses the device default or 127.0.0.1. "
                    + _DEVICE_TREE_NOTES["insert-device"]}


def _construction_summary(store: AssetStore, descriptor: AssetDescriptor, summary: dict[str, Any]) -> dict[str, Any]:
    from .construction import SUPPORTED_STOCK_CODES

    if not summary["available"]:
        return summary
    if summary["kind"] == "symbol" and summary.get("identifiers", {}).get("smc") not in SUPPORTED_STOCK_CODES:
        return summary
    simplplus = summary["kind"] == "module" and summary["source_path"].lower().endswith(".csp")
    if summary["kind"] == "module" and not simplplus and not summary["source_path"].lower().endswith((".cmc", ".umc")):
        return summary
    if summary["kind"] not in {"module", "symbol", "device"}:
        return summary
    entry = _entry(store, descriptor, summary["entry_id"])
    if summary["kind"] == "device":
        insertable, reason, symbol = _device_insertion(store, descriptor, entry)
        if insertable:
            summary = {**summary, "identifiers": {**summary["identifiers"], "smc": symbol["Code"]}}
    elif simplplus:
        insertable, reason = _simplplus_insertion(store, descriptor, entry)
    else:
        preview = _construction(store, entry)
        insertable, reason = preview["supported"], "selected-definition-ide" if preview["supported"] else preview["reason"]
    if insertable and summary["kind"] == "module":
        refusal = _closure_refusal(store, descriptor, summary["entry_id"])
        if refusal is not None:
            insertable, reason = False, refusal
    return {**summary, "insertable": insertable, "insertion_reason": reason[:256]}


def describe_library_entry(
    store: AssetStore, library_id: str, version: str, entry_id: str, *,
    section: str = "summary", offset: int = 0, expected_sha256: str | None = None,
    shape: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    descriptor = _select_libraries(store, [{"library_id": library_id, "version": version}])[0]
    entry = _entry(store, descriptor, entry_id)
    base = {"schema_version": QUERY_SCHEMA, "action": "describe", **_identity(descriptor),
            "entry_id": entry_id, "section": section}
    if shape is not None and section != "construction":
        raise LibraryError("shape applies only to the construction section")
    if section == "summary":
        if offset or expected_sha256 is not None:
            raise LibraryError("summary has no continuation")
        return {**base, **_construction_summary(store, descriptor, entry["summary"]),
                "sections": ["definition", "interface", "dependencies", "assets", "issues", "construction"]}
    if section == "construction":
        if entry["summary"]["kind"] == "device":
            if shape is not None:
                raise LibraryError("a device's construction takes no shape")
            return _json_page(_device_construction(store, descriptor, entry), base=base, offset=offset,
                              expected=expected_sha256)
        return _json_page(_construction(store, entry, shape), base=base, offset=offset, expected=expected_sha256)
    if section not in {"definition", "interface", "dependencies", "assets", "issues"}:
        raise LibraryError("unknown library entry section")
    return _json_page(entry[section], base=base, offset=offset, expected=expected_sha256)


def resolve_library_entries(
    store: AssetStore, selections: Sequence[Mapping[str, str]], *,
    libraries: Sequence[Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    if not isinstance(selections, (list, tuple)) or not 1 <= len(selections) <= 32:
        raise LibraryError("select between 1 and 32 exact library entries")
    descriptors = _select_libraries(store, libraries)
    by_key = {(d.asset_id.removeprefix(INDEX_PREFIX + "/"), d.version): d for d in descriptors}
    pending, selected_keys = [], set()
    for item in selections:
        if not isinstance(item, Mapping) or set(item) != {"library_id", "version", "entry_id"}:
            raise LibraryError("each selection requires library_id, version and entry_id")
        require_identifier(item["library_id"], "library_id")
        require_version(item["version"])
        key = (item["library_id"], item["version"])
        if key not in by_key:
            raise LibraryError("selected entry's exact library is not in the resolution scope")
        pending.append((key, _text(item["entry_id"], "entry_id", 128)))
        selected_keys.add((key, item["entry_id"]))
    assets, entries, findings = {}, {}, []
    aliases: dict[tuple[str, str], list[tuple[tuple[str, str], str]]] = {}
    for key, descriptor in by_key.items():
        with _index(store, descriptor) as connection:
            origin = _metadata(connection)["origin"]
            for alias, entry_id in connection.execute("SELECT alias, entry_id FROM aliases"):
                aliases.setdefault((origin, alias), []).append((key, entry_id))
    edges = 0
    while pending:
        key, entry_id = pending.pop(0)
        identity = (key, entry_id)
        if identity in entries:
            continue
        if len(entries) >= MAX_CLOSURE:
            raise LibraryError("dependency closure exceeds 1024 entries")
        entry = _entry(store, by_key[key], entry_id)
        entries[identity] = {**_identity(by_key[key]), "entry_id": entry_id}
        for issue in entry["issues"]:
            if issue.get("blocks_resolution"):
                findings.append({"entry_id": entry_id, **issue})
        for raw in entry["assets"]:
            ref = AssetRef.from_dict(raw)
            descriptor = store.get_asset(ref.asset_id, ref.version)
            if descriptor.sha256 != ref.sha256:
                raise LibraryError("indexed asset disagrees with the registry")
            _verify_blob(store, descriptor)
            assets[(descriptor.asset_id, descriptor.version)] = descriptor
        for dependency in entry["dependencies"]:
            edges += 1
            if edges > 32768:
                raise LibraryError("dependency closure exceeds its edge limit")
            name = dependency["name"].casefold()
            origins = dependency["origins"]
            matches = []
            for origin in origins:
                matches = aliases.get((origin, name), [])
                if matches:
                    break
            exact_selected = [match for match in matches if match in selected_keys]
            if exact_selected:
                matches = exact_selected
            if len(matches) == 1:
                pending.append(matches[0])
            elif not matches and dependency.get("optional"):
                continue
            else:
                findings.append({"code": "LIBRARY-DEPENDENCY-AMBIGUOUS" if matches else "LIBRARY-DEPENDENCY-MISSING",
                                 "entry_id": entry_id, "name": dependency["name"],
                                 "candidates": [{"library_id": k[0], "version": k[1], "entry_id": i}
                                                for k, i in matches[:8]], "candidate_count": len(matches)})
    records = [d.to_dict() for _, d in sorted(assets.items())]
    document = {"schema_version": RESOLUTION_SCHEMA, "status": "unresolved" if findings else "resolved",
                "selections": list(selections), "libraries": [_identity(d) for d in descriptors],
                "entries": list(entries.values()), "assets": records, "findings": findings,
                "donor_program_consulted": False}
    document["sha256"] = sha256(canonical_json(document)).hexdigest()
    return document


def library_resolution_page(
    document: Mapping[str, Any], *, section: str = "summary", offset: int = 0,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    base = {"schema_version": RESOLUTION_SCHEMA, "status": document["status"],
            "resolution_sha256": document["sha256"], "section": section}
    if section == "summary":
        if offset or expected_sha256 is not None:
            raise LibraryError("summary has no continuation")
        result = {**base, "entries": len(document["entries"]), "assets": len(document["assets"]),
                  "finding_count": len(document["findings"]), "findings": document["findings"][:4],
                  "sections": ["entries", "assets", "findings"], "donor_program_consulted": False}
        while len(json.dumps(result, ensure_ascii=True).encode()) > MAX_RESPONSE_BYTES:
            if not result["findings"]:
                raise LibraryError("resolution summary exceeds its response bound")
            result["findings"].pop()
        return result
    if section not in {"entries", "assets", "findings"}:
        raise LibraryError("unknown library resolution section")
    return _json_page(document[section], base=base, offset=offset, expected=expected_sha256)


def query_library(store: AssetStore, request: Mapping[str, Any]) -> dict[str, Any]:
    action = request.get("action", "search")
    if action == "libraries":
        allowed = {"action"}
    elif action == "search":
        allowed = {"action", "query", "kinds", "libraries", "offset", "limit", "expected_sha256"}
    elif action == "describe":
        allowed = {"action", "library_id", "version", "entry_id", "section", "offset", "expected_sha256", "shape"}
    elif action == "resolve":
        allowed = {"action", "selections", "libraries", "section", "offset", "expected_sha256"}
    else:
        raise LibraryError("library action must be libraries, search, describe or resolve")
    if set(request) - allowed:
        raise LibraryError("library query has unexpected fields")
    options = {key: value for key, value in request.items() if key != "action"}
    if action == "libraries":
        return list_libraries(store)
    if action == "search":
        return search_library(store, **options)
    if action == "describe":
        if {"library_id", "version", "entry_id"} - set(options):
            raise LibraryError("describe requires library_id, version and entry_id")
        return describe_library_entry(store, **options)
    if "selections" not in options:
        raise LibraryError("resolve requires exact selections")
    selections = options.pop("selections")
    libraries = options.pop("libraries", None)
    return library_resolution_page(resolve_library_entries(store, selections, libraries=libraries), **options)
