from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import TYPE_CHECKING, Any, Mapping

from simplwin_assets.models import AssetDescriptor, canonical_json
from simplwin_assets.store import AssetStore

from .stock_symbols import candidate_list, describe_key_mismatch

if TYPE_CHECKING:
    from simplwin_project.contracts import ProjectLock


DEVICE_SYMBOL_CATALOG_KIND = "device-symbol-catalog"
DEVICE_SYMBOL_CATALOG_SCHEMA = "simplwin.device-symbol-catalog/v1"
DEVICE_SYMBOL_SEARCH_ROLES = ("override", "user", "official")
DEVICE_SYMBOL_PROFILES = frozenset({"fixed", "expandable"})
DEVICE_PARAMETER_DOMAINS = frozenset({"constant-literal"})
DEVICE_JOIN_DIRECTIONS = frozenset({"input", "output"})
DEVICE_JOIN_TYPES = frozenset({"digital", "analog", "serial"})
MAX_DEVICE_CATALOG_BYTES = 4 * 1024 * 1024
_DOMAIN_SIGNAL_TYPES = {"constant-literal": "Constant"}


class DeviceSymbolCatalogError(RuntimeError):
    pass


class DeviceSymbolNotFoundError(DeviceSymbolCatalogError):
    pass


class DeviceSymbolAmbiguityError(DeviceSymbolCatalogError):
    pass


@dataclass(frozen=True)
class DeviceSymbolParameter:
    index: int
    cue: str
    signal_type: str
    domain: str | None
    provenance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "cue": self.cue,
            "signal_type": self.signal_type,
            "domain": self.domain,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class DeviceJoinList:
    direction: str
    list: int
    signal_type: str
    maximum: int

    @property
    def count_key(self) -> str:
        return f"n{self.list}{'I' if self.direction == 'input' else 'O'}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "list": self.list,
            "signal_type": self.signal_type,
            "maximum": self.maximum,
        }


@dataclass(frozen=True)
class DeviceSymbolEntry:
    code: int
    model: str
    library_release: str
    profile: str
    parameters: tuple[DeviceSymbolParameter, ...]
    join_lists: tuple[DeviceJoinList, ...]
    entry_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": DEVICE_SYMBOL_CATALOG_SCHEMA,
            "code": self.code,
            "model": self.model,
            "library_release": self.library_release,
            "profile": self.profile,
            "parameters": [item.to_dict() for item in self.parameters],
            "join_lists": [item.to_dict() for item in self.join_lists],
            "entry_digest": self.entry_digest,
        }


@dataclass(frozen=True)
class DeviceSymbolResolution:
    query: str
    role: str
    descriptor: AssetDescriptor
    entry: DeviceSymbolEntry

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "simplwin.device-symbol-resolution/v1",
            "query": self.query,
            "role": self.role,
            "asset": self.descriptor.to_dict(),
            "entry": self.entry.to_dict(),
            "donor_program_consulted": False,
        }


def _line(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or any(ch in value for ch in "\x00\r\n"):
        raise DeviceSymbolCatalogError(f"{label} must be a non-empty single-line string")
    return value


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise DeviceSymbolCatalogError(f"{label} must be a positive integer")
    return value


def _parameters(value: object, profile: str) -> tuple[DeviceSymbolParameter, ...]:
    if not isinstance(value, list):
        raise DeviceSymbolCatalogError("parameters must be an array")
    out: list[DeviceSymbolParameter] = []
    cues: set[str] = set()
    for position, item in enumerate(value, start=1):
        label = f"parameters[{position}]"
        expected = {"index", "cue", "signal_type", "domain", "provenance"}
        if not isinstance(item, Mapping) or set(item) != expected:
            raise DeviceSymbolCatalogError(
                f"{label} has unknown/missing keys{describe_key_mismatch(item, expected)}"
            )
        index = _positive(item.get("index"), f"{label}.index")
        cue = _line(item.get("cue"), f"{label}.cue")
        signal_type = _line(item.get("signal_type"), f"{label}.signal_type")
        domain = item.get("domain")
        if domain is not None:
            if domain not in DEVICE_PARAMETER_DOMAINS:
                raise DeviceSymbolCatalogError(f"{label}.domain is invalid")
            if profile != "fixed":
                raise DeviceSymbolCatalogError(
                    f"{label}: an expandable profile declares no editable domain"
                )
            if _DOMAIN_SIGNAL_TYPES[domain] != signal_type:
                raise DeviceSymbolCatalogError(
                    f"{label}: domain {domain} does not model a {signal_type} parameter"
                )
        if cue.casefold() in cues:
            raise DeviceSymbolCatalogError("parameter cue names are ambiguous")
        cues.add(cue.casefold())
        out.append(
            DeviceSymbolParameter(
                index, cue, signal_type, domain, _line(item.get("provenance"), f"{label}.provenance")
            )
        )
    out.sort(key=lambda item: item.index)
    if [item.index for item in out] != list(range(1, len(out) + 1)):
        raise DeviceSymbolCatalogError("parameter indices must be exactly contiguous from 1")
    return tuple(out)


def _join_lists(value: object) -> tuple[DeviceJoinList, ...]:
    if not isinstance(value, list):
        raise DeviceSymbolCatalogError("join_lists must be an array")
    out: list[DeviceJoinList] = []
    for position, item in enumerate(value, start=1):
        label = f"join_lists[{position}]"
        expected = {"direction", "list", "signal_type", "maximum"}
        if not isinstance(item, Mapping) or set(item) != expected:
            raise DeviceSymbolCatalogError(
                f"{label} has unknown/missing keys{describe_key_mismatch(item, expected)}"
            )
        direction = item.get("direction")
        if direction not in DEVICE_JOIN_DIRECTIONS:
            raise DeviceSymbolCatalogError(f"{label}.direction is invalid")
        number = _positive(item.get("list"), f"{label}.list")
        if number > 3:
            raise DeviceSymbolCatalogError(f"{label}.list must be 1, 2 or 3")
        signal_type = item.get("signal_type")
        if signal_type not in DEVICE_JOIN_TYPES:
            raise DeviceSymbolCatalogError(f"{label}.signal_type is invalid")
        out.append(
            DeviceJoinList(direction, number, signal_type, _positive(item.get("maximum"), f"{label}.maximum"))
        )
    keys = [item.count_key for item in out]
    if len(keys) != len(set(keys)):
        raise DeviceSymbolCatalogError("join_lists names a list twice")
    return tuple(sorted(out, key=lambda item: (item.direction, item.list)))


def _parse_entry(raw: object) -> DeviceSymbolEntry:
    expected = {"code", "model", "library_release", "profile", "parameters", "join_lists"}
    if not isinstance(raw, Mapping) or set(raw) != expected:
        raise DeviceSymbolCatalogError(
            "device-symbol catalog entry has unknown/missing keys" + describe_key_mismatch(raw, expected)
        )
    code = raw.get("code")
    if isinstance(code, bool) or not isinstance(code, int) or code < 0:
        raise DeviceSymbolCatalogError("device-symbol code must be a non-negative integer")
    profile = raw.get("profile")
    if profile not in DEVICE_SYMBOL_PROFILES:
        raise DeviceSymbolCatalogError("device-symbol profile must be fixed or expandable")
    model = _line(raw.get("model"), "model")
    release = _line(raw.get("library_release"), "library_release")
    parameters = _parameters(raw.get("parameters"), profile)
    join_lists = _join_lists(raw.get("join_lists"))
    public = {
        "schema_version": DEVICE_SYMBOL_CATALOG_SCHEMA,
        "code": code,
        "model": model,
        "library_release": release,
        "profile": profile,
        "parameters": [item.to_dict() for item in parameters],
        "join_lists": [item.to_dict() for item in join_lists],
    }
    return DeviceSymbolEntry(
        code, model, release, profile, parameters, join_lists, sha256(canonical_json(public)).hexdigest()
    )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DeviceSymbolCatalogError(f"duplicate device-symbol catalog key: {key}")
        result[key] = value
    return result


def load_device_symbol_entries(
    store: AssetStore, descriptor: AssetDescriptor
) -> tuple[DeviceSymbolEntry, ...]:
    payload = store.blob_path(descriptor.sha256).read_bytes()
    if len(payload) > MAX_DEVICE_CATALOG_BYTES:
        raise DeviceSymbolCatalogError("device-symbol catalog exceeds the 4 MiB indexing limit")
    try:
        document = json.loads(payload, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DeviceSymbolCatalogError(f"device-symbol catalog is not valid JSON: {exc}") from exc
    if (
        not isinstance(document, Mapping)
        or document.get("schema_version") != DEVICE_SYMBOL_CATALOG_SCHEMA
        or set(document) != {"schema_version", "entries"}
    ):
        raise DeviceSymbolCatalogError(f"device-symbol catalog schema must be {DEVICE_SYMBOL_CATALOG_SCHEMA}")
    raw_entries = document.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise DeviceSymbolCatalogError("device-symbol catalog entries must be a non-empty array")
    entries = tuple(_parse_entry(item) for item in raw_entries)
    codes = [item.code for item in entries]
    models = [item.model.casefold() for item in entries]
    if len(codes) != len(set(codes)) or len(models) != len(set(models)):
        raise DeviceSymbolCatalogError("device-symbol catalog repeats a code or model")
    return entries


class DeviceSymbolCatalogResolver:
    def __init__(self, store: AssetStore, lock: "ProjectLock") -> None:
        self.store = store
        self.lock = lock

    def resolve(self, query: str) -> DeviceSymbolResolution:
        if not isinstance(query, str) or not query.strip():
            raise DeviceSymbolCatalogError("device-symbol query must be a non-empty string")
        if query.isdigit():
            if query != str(int(query)):
                raise DeviceSymbolCatalogError("device-symbol code query must be canonical decimal")
            code = int(query)

            def matches_entry(entry: DeviceSymbolEntry) -> bool:
                return entry.code == code
        else:
            wanted = " ".join(query.casefold().split())

            def matches_entry(entry: DeviceSymbolEntry) -> bool:
                return " ".join(entry.model.casefold().split()) == wanted

        for role in DEVICE_SYMBOL_SEARCH_ROLES:
            matches = [
                (descriptor, entry)
                for descriptor in self._descriptors(role)
                for entry in load_device_symbol_entries(self.store, descriptor)
                if matches_entry(entry)
            ]
            if not matches:
                continue
            identities = {(d.asset_id, d.version, e.entry_digest) for d, e in matches}
            if len(identities) != 1:
                candidates = candidate_list(f"{e.model} (code {e.code})" for _, e in matches)
                raise DeviceSymbolAmbiguityError(
                    f"device symbol {query!r} is ambiguous in {role} catalog; "
                    f"pass one code: {candidates}"
                )
            descriptor, entry = matches[0]
            return DeviceSymbolResolution(query, role, descriptor, entry)
        raise DeviceSymbolNotFoundError(
            f"device symbol {query!r} is absent from locked override/user/official catalogs"
        )

    def _descriptors(self, role: str) -> tuple[AssetDescriptor, ...]:
        if role == "override":
            references = tuple(reference for _, reference in sorted(self.lock.overrides.items()))
        else:
            resolved = next((item for item in self.lock.snapshots if item.role == role), None)
            if resolved is None:
                return ()
            references = self.store.get_snapshot(resolved.snapshot_id, resolved.version).assets
        descriptors = tuple(self.store.get_asset(ref.asset_id, ref.version) for ref in references)
        return tuple(item for item in descriptors if item.kind == DEVICE_SYMBOL_CATALOG_KIND)
