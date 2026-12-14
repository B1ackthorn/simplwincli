from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping

from simplwin_assets.models import AssetDescriptor, canonical_json
from simplwin_assets.store import AssetStore

if TYPE_CHECKING:
    from simplwin_project.contracts import ProjectLock


STOCK_SYMBOL_CATALOG_KIND = "stock-symbol-catalog"
STOCK_SYMBOL_CATALOG_SCHEMA = "simplwin.stock-symbol-catalog/v1"
STOCK_SYMBOL_CATALOG_SCHEMA_V2 = "simplwin.stock-symbol-catalog/v2"
STOCK_SYMBOL_ROLE = "stock-symbol"
STOCK_SYMBOL_SEARCH_ROLES = ("override", "user", "official")
SIGNAL_TYPES = frozenset({"digital", "analog", "serial"})
PIN_BINDING_POLICIES = frozenset({"required", "absent", "optional-dummy"})
PARAMETER_DOMAINS = frozenset({"duration-literal", "constant-literal"})
PARAMETER_CARDINALITIES = frozenset({"fixed", "per-input", "per-output"})
PARAMETER_POLICIES = frozenset({"required", "class-default"})
MAX_CATALOG_BYTES = 4 * 1024 * 1024

_CANONICAL_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)$")


class StockSymbolCatalogError(RuntimeError):
    pass


class StockSymbolNotFoundError(StockSymbolCatalogError):
    pass


class StockSymbolAmbiguityError(StockSymbolCatalogError):
    pass


@dataclass(frozen=True)
class StockSymbolPin:
    index: int
    cue: str
    signal_type: str

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "cue": self.cue, "signal_type": self.signal_type}


@dataclass(frozen=True)
class StockSymbolEntry:
    code: int
    canonical_name: str
    display_name: str
    database_version: str
    device_database_version: str | None
    encoder_profile: str
    input_pins: tuple[StockSymbolPin, ...]
    output_pins: tuple[StockSymbolPin, ...]
    parameters: tuple[str, ...]
    entry_digest: str
    shape_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": STOCK_SYMBOL_ROLE,
            "code": self.code,
            "canonical_name": self.canonical_name,
            "display_name": self.display_name,
            "database_version": self.database_version,
            "device_database_version": self.device_database_version,
            "encoder_profile": self.encoder_profile,
            "inputs": [pin.to_dict() for pin in self.input_pins],
            "outputs": [pin.to_dict() for pin in self.output_pins],
            "parameters": list(self.parameters),
            "entry_digest": self.entry_digest,
            "shape_digest": self.shape_digest,
        }


@dataclass(frozen=True)
class StockSymbolPinV2:
    """The catalog explicitly represents absent positions so array offsets cannot shift pin indices."""

    index: int
    cue: str
    signal_type: str
    binding_policy: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "cue": self.cue,
            "signal_type": self.signal_type,
            "binding_policy": self.binding_policy,
        }


@dataclass(frozen=True)
class StockSymbolParameterV2:
    index: int
    cue: str
    domain: str
    cardinality: str
    policy: str
    default_literal: str | None
    provenance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "cue": self.cue,
            "domain": self.domain,
            "cardinality": self.cardinality,
            "policy": self.policy,
            "default_literal": self.default_literal,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class StockSymbolEntryV2:
    code: int
    canonical_name: str
    display_name: str
    database_version: str
    device_database_version: str | None
    encoder_profile: str
    input_pins: tuple[StockSymbolPinV2, ...]
    output_pins: tuple[StockSymbolPinV2, ...]
    parameters: tuple[StockSymbolParameterV2, ...]
    entry_digest: str
    shape_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": STOCK_SYMBOL_CATALOG_SCHEMA_V2,
            "role": STOCK_SYMBOL_ROLE,
            "code": self.code,
            "canonical_name": self.canonical_name,
            "display_name": self.display_name,
            "database_version": self.database_version,
            "device_database_version": self.device_database_version,
            "encoder_profile": self.encoder_profile,
            "inputs": [pin.to_dict() for pin in self.input_pins],
            "outputs": [pin.to_dict() for pin in self.output_pins],
            "parameters": [parameter.to_dict() for parameter in self.parameters],
            "entry_digest": self.entry_digest,
            "shape_digest": self.shape_digest,
        }


@dataclass(frozen=True)
class StockSymbolResolution:
    query: str
    role: str
    descriptor: AssetDescriptor
    entry: StockSymbolEntry | StockSymbolEntryV2
    searched_roles: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "simplwin.stock-symbol-resolution/v1",
            "query": self.query,
            "role": self.role,
            "asset": self.descriptor.to_dict(),
            "entry": self.entry.to_dict(),
            "searched_roles": list(self.searched_roles),
            "donor_program_consulted": False,
        }


def _normalize_name(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or any(ch in value for ch in "\x00\r\n"):
        raise StockSymbolCatalogError("stock-symbol query must be a non-empty one-line string")
    return " ".join(value.casefold().split())


def _single_line(value: object, label: str, *, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or not value or any(ch in value for ch in "\x00\r\n"):
        raise StockSymbolCatalogError(f"{label} must be a non-empty single-line string")
    return value


def _pin_list(value: object, label: str) -> tuple[StockSymbolPin, ...]:
    if not isinstance(value, list) or not value:
        raise StockSymbolCatalogError(f"{label} must be a non-empty ordered pin list")
    pins: list[StockSymbolPin] = []
    seen: set[str] = set()
    for index, item in enumerate(value, start=1):
        if not isinstance(item, Mapping) or set(item) != {"cue", "signal_type"}:
            raise StockSymbolCatalogError(f"{label}[{index}] must have exactly cue/signal_type")
        cue = _single_line(item.get("cue"), f"{label}[{index}].cue")
        signal_type = item.get("signal_type")
        if signal_type not in SIGNAL_TYPES:
            raise StockSymbolCatalogError(f"{label}[{index}].signal_type is invalid")
        normalized_cue = cue.casefold()
        if normalized_cue in seen:
            raise StockSymbolCatalogError(f"{label} cue names are ambiguous")
        seen.add(normalized_cue)
        pins.append(StockSymbolPin(index, cue, signal_type))
    return tuple(pins)


def _parameter_list(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise StockSymbolCatalogError(f"{label} must be an array")
    parameters: list[str] = []
    seen: set[str] = set()
    for item in value:
        cue = _single_line(item, f"{label} entry")
        normalized = cue.casefold()
        if normalized in seen:
            raise StockSymbolCatalogError(f"{label} cue names are ambiguous")
        seen.add(normalized)
        parameters.append(cue)
    return tuple(parameters)


def _parse_entry(raw: object) -> StockSymbolEntry:
    expected_keys = {
        "role",
        "code",
        "canonical_name",
        "display_name",
        "database_version",
        "device_database_version",
        "encoder_profile",
        "shape",
        "inputs",
        "outputs",
        "parameters",
    }
    if not isinstance(raw, Mapping) or set(raw) != expected_keys:
        raise StockSymbolCatalogError(
            "stock-symbol catalog entry has unknown/missing keys"
            + describe_key_mismatch(raw, expected_keys)
        )
    if raw.get("role") != STOCK_SYMBOL_ROLE:
        raise StockSymbolCatalogError(
            f"stock-symbol catalog entry role must be {STOCK_SYMBOL_ROLE!r}"
        )
    code = raw.get("code")
    if isinstance(code, bool) or not isinstance(code, int) or code < 0:
        raise StockSymbolCatalogError("stock-symbol code must be a non-negative integer")
    canonical_name = _single_line(raw.get("canonical_name"), "canonical_name")
    display_name = _single_line(raw.get("display_name"), "display_name")
    database_version = _single_line(raw.get("database_version"), "database_version")
    device_database_version = _single_line(
        raw.get("device_database_version"), "device_database_version", allow_none=True
    )
    encoder_profile = _single_line(raw.get("encoder_profile"), "encoder_profile")
    inputs = _pin_list(raw.get("inputs"), "inputs")
    outputs = _pin_list(raw.get("outputs"), "outputs")
    parameters = _parameter_list(raw.get("parameters"), "parameters")
    shape = raw.get("shape")
    if (
        not isinstance(shape, Mapping)
        or set(shape) != {"fixed_inputs", "fixed_outputs", "fixed_parameters"}
    ):
        raise StockSymbolCatalogError(
            "stock-symbol shape must be an exact fixed_inputs/fixed_outputs/fixed_parameters summary"
        )
    if (
        shape.get("fixed_inputs") != len(inputs)
        or shape.get("fixed_outputs") != len(outputs)
        or shape.get("fixed_parameters") != len(parameters)
    ):
        raise StockSymbolCatalogError(
            "stock-symbol shape is incomplete, a lower bound, or disagrees with its pin lists"
        )
    public = {
        "role": STOCK_SYMBOL_ROLE,
        "code": code,
        "canonical_name": canonical_name,
        "display_name": display_name,
        "database_version": database_version,
        "device_database_version": device_database_version,
        "encoder_profile": encoder_profile,
        "shape": {
            "fixed_inputs": shape["fixed_inputs"],
            "fixed_outputs": shape["fixed_outputs"],
            "fixed_parameters": shape["fixed_parameters"],
        },
        "inputs": [pin.to_dict() for pin in inputs],
        "outputs": [pin.to_dict() for pin in outputs],
        "parameters": list(parameters),
    }
    entry_digest = sha256(canonical_json(public)).hexdigest()
    shape_only = {
        "shape": public["shape"],
        "inputs": public["inputs"],
        "outputs": public["outputs"],
        "parameters": public["parameters"],
    }
    shape_digest = sha256(canonical_json(shape_only)).hexdigest()
    return StockSymbolEntry(
        code=code,
        canonical_name=canonical_name,
        display_name=display_name,
        database_version=database_version,
        device_database_version=device_database_version,
        encoder_profile=encoder_profile,
        input_pins=inputs,
        output_pins=outputs,
        parameters=parameters,
        entry_digest=entry_digest,
        shape_digest=shape_digest,
    )


def _pin_list_v2(value: object, label: str) -> tuple[StockSymbolPinV2, ...]:
    if not isinstance(value, list) or not value:
        raise StockSymbolCatalogError(f"{label} must be a non-empty ordered pin list")
    pins: list[StockSymbolPinV2] = []
    seen_cues: set[str] = set()
    seen_indices: set[int] = set()
    for position, item in enumerate(value, start=1):
        if not isinstance(item, Mapping) or set(item) != {
            "index",
            "cue",
            "signal_type",
            "binding_policy",
        }:
            raise StockSymbolCatalogError(
                f"{label}[{position}] must have exactly index/cue/signal_type/binding_policy"
            )
        index = item.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index < 1:
            raise StockSymbolCatalogError(f"{label}[{position}].index must be a positive integer")
        cue = _single_line(item.get("cue"), f"{label}[{position}].cue")
        signal_type = item.get("signal_type")
        if signal_type not in SIGNAL_TYPES:
            raise StockSymbolCatalogError(f"{label}[{position}].signal_type is invalid")
        binding_policy = item.get("binding_policy")
        if binding_policy not in PIN_BINDING_POLICIES:
            raise StockSymbolCatalogError(f"{label}[{position}].binding_policy is invalid")
        if index in seen_indices:
            raise StockSymbolCatalogError(f"{label} pin indices are ambiguous")
        seen_indices.add(index)
        normalized_cue = cue.casefold()
        if normalized_cue in seen_cues:
            raise StockSymbolCatalogError(f"{label} cue names are ambiguous")
        seen_cues.add(normalized_cue)
        pins.append(StockSymbolPinV2(index, cue, signal_type, binding_policy))
    pins.sort(key=lambda pin: pin.index)
    if [pin.index for pin in pins] != list(range(1, len(pins) + 1)):
        raise StockSymbolCatalogError(
            f"{label} declared indices must be exactly contiguous from 1; a gap must be an "
            "explicit absent descriptor, never inferred"
        )
    return tuple(pins)


def _parameter_list_v2(value: object, label: str) -> tuple[StockSymbolParameterV2, ...]:
    if not isinstance(value, list):
        raise StockSymbolCatalogError(f"{label} must be an array")
    parameters: list[StockSymbolParameterV2] = []
    seen_cues: set[str] = set()
    seen_indices: set[int] = set()
    for position, item in enumerate(value, start=1):
        expected = {
            "index",
            "cue",
            "domain",
            "cardinality",
            "policy",
            "default_literal",
            "provenance",
        }
        if not isinstance(item, Mapping) or set(item) != expected:
            raise StockSymbolCatalogError(
                f"{label}[{position}] has unknown/missing keys{describe_key_mismatch(item, expected)}"
            )
        index = item.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index < 1:
            raise StockSymbolCatalogError(f"{label}[{position}].index must be a positive integer")
        cue = _single_line(item.get("cue"), f"{label}[{position}].cue")
        domain = item.get("domain")
        if domain not in PARAMETER_DOMAINS:
            raise StockSymbolCatalogError(f"{label}[{position}].domain is invalid")
        cardinality = item.get("cardinality")
        if cardinality not in PARAMETER_CARDINALITIES:
            raise StockSymbolCatalogError(f"{label}[{position}].cardinality is invalid")
        policy = item.get("policy")
        if policy not in PARAMETER_POLICIES:
            raise StockSymbolCatalogError(f"{label}[{position}].policy is invalid")
        raw_default = item.get("default_literal")
        if policy == "required":
            if raw_default is not None:
                raise StockSymbolCatalogError(
                    f"{label}[{position}].default_literal must be null for a required parameter"
                )
            default_literal = None
        else:
            default_literal = _single_line(raw_default, f"{label}[{position}].default_literal")
        provenance = _single_line(item.get("provenance"), f"{label}[{position}].provenance")
        if index in seen_indices:
            raise StockSymbolCatalogError(f"{label} parameter indices are ambiguous")
        seen_indices.add(index)
        normalized_cue = cue.casefold()
        if normalized_cue in seen_cues:
            raise StockSymbolCatalogError(f"{label} cue names are ambiguous")
        seen_cues.add(normalized_cue)
        parameters.append(
            StockSymbolParameterV2(
                index, cue, domain, cardinality, policy, default_literal, provenance
            )
        )
    parameters.sort(key=lambda parameter: parameter.index)
    if [parameter.index for parameter in parameters] != list(range(1, len(parameters) + 1)):
        raise StockSymbolCatalogError(
            f"{label} declared indices must be exactly contiguous from 1"
        )
    return tuple(parameters)


def _parse_entry_v2(raw: object) -> StockSymbolEntryV2:
    expected_keys = {
        "role",
        "code",
        "canonical_name",
        "display_name",
        "database_version",
        "device_database_version",
        "encoder_profile",
        "shape",
        "inputs",
        "outputs",
        "parameters",
    }
    if not isinstance(raw, Mapping) or set(raw) != expected_keys:
        raise StockSymbolCatalogError(
            "stock-symbol catalog entry has unknown/missing keys"
            + describe_key_mismatch(raw, expected_keys)
        )
    if raw.get("role") != STOCK_SYMBOL_ROLE:
        raise StockSymbolCatalogError(
            f"stock-symbol catalog entry role must be {STOCK_SYMBOL_ROLE!r}"
        )
    code = raw.get("code")
    if isinstance(code, bool) or not isinstance(code, int) or code < 0:
        raise StockSymbolCatalogError("stock-symbol code must be a non-negative integer")
    canonical_name = _single_line(raw.get("canonical_name"), "canonical_name")
    display_name = _single_line(raw.get("display_name"), "display_name")
    database_version = _single_line(raw.get("database_version"), "database_version")
    device_database_version = _single_line(
        raw.get("device_database_version"), "device_database_version", allow_none=True
    )
    encoder_profile = _single_line(raw.get("encoder_profile"), "encoder_profile")
    inputs = _pin_list_v2(raw.get("inputs"), "inputs")
    outputs = _pin_list_v2(raw.get("outputs"), "outputs")
    parameters = _parameter_list_v2(raw.get("parameters"), "parameters")
    shape = raw.get("shape")
    if (
        not isinstance(shape, Mapping)
        or set(shape) != {"fixed_inputs", "fixed_outputs", "fixed_parameters"}
    ):
        raise StockSymbolCatalogError(
            "stock-symbol shape must be an exact fixed_inputs/fixed_outputs/fixed_parameters summary"
        )
    for key, minimum in (
        ("fixed_inputs", 1),
        ("fixed_outputs", 1),
        ("fixed_parameters", 0),
    ):
        count = shape.get(key)
        if isinstance(count, bool) or not isinstance(count, int) or count < minimum:
            raise StockSymbolCatalogError(
                f"stock-symbol shape.{key} must be an integer >= {minimum}"
            )
    if (
        shape.get("fixed_inputs") != len(inputs)
        or shape.get("fixed_outputs") != len(outputs)
        or shape.get("fixed_parameters") != len(parameters)
    ):
        raise StockSymbolCatalogError(
            "stock-symbol shape is incomplete, a lower bound, or disagrees with its pin lists"
        )
    # Include the schema in both digests so identical fields in different schemas remain distinct.
    public = {
        "schema_version": STOCK_SYMBOL_CATALOG_SCHEMA_V2,
        "role": STOCK_SYMBOL_ROLE,
        "code": code,
        "canonical_name": canonical_name,
        "display_name": display_name,
        "database_version": database_version,
        "device_database_version": device_database_version,
        "encoder_profile": encoder_profile,
        "shape": {
            "fixed_inputs": shape["fixed_inputs"],
            "fixed_outputs": shape["fixed_outputs"],
            "fixed_parameters": shape["fixed_parameters"],
        },
        "inputs": [pin.to_dict() for pin in inputs],
        "outputs": [pin.to_dict() for pin in outputs],
        "parameters": [parameter.to_dict() for parameter in parameters],
    }
    entry_digest = sha256(canonical_json(public)).hexdigest()
    shape_only = {
        "schema_version": STOCK_SYMBOL_CATALOG_SCHEMA_V2,
        "shape": public["shape"],
        "inputs": public["inputs"],
        "outputs": public["outputs"],
        "parameters": public["parameters"],
    }
    shape_digest = sha256(canonical_json(shape_only)).hexdigest()
    return StockSymbolEntryV2(
        code=code,
        canonical_name=canonical_name,
        display_name=display_name,
        database_version=database_version,
        device_database_version=device_database_version,
        encoder_profile=encoder_profile,
        input_pins=inputs,
        output_pins=outputs,
        parameters=parameters,
        entry_digest=entry_digest,
        shape_digest=shape_digest,
    )


def _load_catalog_entries(
    store: AssetStore, descriptor: AssetDescriptor
) -> tuple[StockSymbolEntry | StockSymbolEntryV2, ...]:
    path = store.blob_path(descriptor.sha256)
    payload = path.read_bytes()
    if len(payload) > MAX_CATALOG_BYTES:
        raise StockSymbolCatalogError("stock-symbol catalog exceeds the 4 MiB indexing limit")
    try:
        document = json.loads(payload, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise StockSymbolCatalogError(f"stock-symbol catalog is not valid JSON: {exc}") from exc
    if not isinstance(document, Mapping):
        raise StockSymbolCatalogError(
            f"stock-symbol catalog schema must be {STOCK_SYMBOL_CATALOG_SCHEMA} or "
            f"{STOCK_SYMBOL_CATALOG_SCHEMA_V2}"
        )
    schema_version = document.get("schema_version")
    if schema_version not in (STOCK_SYMBOL_CATALOG_SCHEMA, STOCK_SYMBOL_CATALOG_SCHEMA_V2):
        raise StockSymbolCatalogError(
            f"stock-symbol catalog schema must be {STOCK_SYMBOL_CATALOG_SCHEMA} or "
            f"{STOCK_SYMBOL_CATALOG_SCHEMA_V2}"
        )
    document_keys = {"schema_version", "entries"}
    if schema_version == STOCK_SYMBOL_CATALOG_SCHEMA_V2 and set(document) != document_keys:
        raise StockSymbolCatalogError(
            "stock-symbol catalog v2 document has unknown/missing keys"
            + describe_key_mismatch(document, document_keys)
        )
    raw_entries = document.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise StockSymbolCatalogError("stock-symbol catalog entries must be a non-empty array")
    if schema_version == STOCK_SYMBOL_CATALOG_SCHEMA_V2:
        entries: tuple[StockSymbolEntry | StockSymbolEntryV2, ...] = tuple(
            _parse_entry_v2(item) for item in raw_entries
        )
        # Canonical names distinguish variants that share a code or display name within one catalog.
    else:
        entries = tuple(_parse_entry(item) for item in raw_entries)
        codes = [entry.code for entry in entries]
        if len(codes) != len(set(codes)):
            raise StockSymbolCatalogError("stock-symbol catalog has duplicate codes")
    names = [_normalize_name(entry.canonical_name) for entry in entries]
    if len(names) != len(set(names)):
        raise StockSymbolCatalogError("stock-symbol catalog has duplicate canonical names")
    return entries


class StockSymbolCatalogResolver:
    def __init__(self, store: AssetStore, lock: "ProjectLock") -> None:
        self.store = store
        self.lock = lock

    def search(self, text: str = "") -> tuple[StockSymbolResolution, ...]:
        needle = text.casefold().strip()
        results: list[StockSymbolResolution] = []
        seen: set[tuple[str, str, str]] = set()
        for role in STOCK_SYMBOL_SEARCH_ROLES:
            for descriptor in self._catalog_descriptors(role):
                for entry in _load_catalog_entries(self.store, descriptor):
                    identity = (descriptor.asset_id, descriptor.version, entry.entry_digest)
                    if identity in seen:
                        continue
                    haystack = f"{entry.canonical_name} {entry.display_name} {entry.code}".casefold()
                    if needle and needle not in haystack:
                        continue
                    seen.add(identity)
                    results.append(
                        StockSymbolResolution(text, role, descriptor, entry, (role,))
                    )
        return tuple(
            sorted(results, key=lambda item: (item.entry.canonical_name.casefold(), item.entry.code))
        )

    def resolve(self, query: str) -> StockSymbolResolution:
        if not isinstance(query, str) or not query:
            raise StockSymbolCatalogError("stock-symbol query must be a non-empty string")
        looks_numeric = query.isdigit() or (
            query[:1] in "+-" and query[1:].isdigit() and query[1:] != ""
        )
        if looks_numeric:
            return self.resolve_by_code(query)
        return self.resolve_by_name(query)

    def resolve_by_name(self, query: str) -> StockSymbolResolution:
        normalized = _normalize_name(query)
        return self._resolve(
            query,
            lambda entry: normalized
            in {
                _normalize_name(entry.canonical_name),
                _normalize_name(entry.display_name),
            },
        )

    def resolve_by_code(self, query: str | int) -> StockSymbolResolution:
        text = query if isinstance(query, str) else str(query)
        if not _CANONICAL_DECIMAL.fullmatch(text):
            raise StockSymbolCatalogError(
                "stock-symbol code query must be a canonical decimal integer"
                " (no leading zero, sign, or whitespace)"
            )
        code = int(text)
        return self._resolve(text, lambda entry: entry.code == code)

    def _resolve(
        self,
        query: str,
        predicate: Callable[[StockSymbolEntry | StockSymbolEntryV2], bool],
    ) -> StockSymbolResolution:
        searched: list[str] = []
        for role in STOCK_SYMBOL_SEARCH_ROLES:
            searched.append(role)
            matches: list[tuple[AssetDescriptor, StockSymbolEntry | StockSymbolEntryV2]] = []
            for descriptor in self._catalog_descriptors(role):
                for entry in _load_catalog_entries(self.store, descriptor):
                    if predicate(entry):
                        matches.append((descriptor, entry))
            if not matches:
                continue
            identities = {
                (descriptor.asset_id, descriptor.version, entry.entry_digest)
                for descriptor, entry in matches
            }
            if len(identities) != 1:
                candidates = candidate_list(entry.canonical_name for _, entry in matches)
                raise StockSymbolAmbiguityError(
                    f"stock-symbol query {query!r} is ambiguous in {role} catalog; "
                    f"pass one canonical name: {candidates}"
                )
            descriptor, entry = matches[0]
            return StockSymbolResolution(query, role, descriptor, entry, tuple(searched))
        raise StockSymbolNotFoundError(
            f"stock-symbol {query!r} is absent from locked override/user/official catalogs"
        )

    def _catalog_descriptors(self, role: str) -> tuple[AssetDescriptor, ...]:
        if role == "override":
            references = tuple(
                reference for _, reference in sorted(self.lock.overrides.items())
            )
        else:
            resolved = next(
                (item for item in self.lock.snapshots if item.role == role), None
            )
            if resolved is None:
                return ()
            references = self.store.get_snapshot(
                resolved.snapshot_id, resolved.version
            ).assets
        descriptors = tuple(
            self.store.get_asset(reference.asset_id, reference.version)
            for reference in references
        )
        return tuple(
            descriptor
            for descriptor in descriptors
            if descriptor.kind == STOCK_SYMBOL_CATALOG_KIND
        )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StockSymbolCatalogError(
                f"duplicate stock-symbol catalog key: {key}"
            )
        result[key] = value
    return result


_CANDIDATES_SHOWN = 12


def candidate_list(labels: Iterable[str]) -> str:
    unique = sorted(set(labels), key=lambda label: (len(label), label))
    shown = ", ".join(unique[:_CANDIDATES_SHOWN])
    more = len(unique) - _CANDIDATES_SHOWN
    return shown + (f" and {more} more" if more > 0 else "")


def describe_key_mismatch(raw: object, expected: set[str]) -> str:
    if not isinstance(raw, Mapping):
        return ": not an object"
    keys = {str(key)[:48] for key in raw}
    parts = []
    if expected - keys:
        parts.append("missing " + ", ".join(sorted(expected - keys)))
    if keys - expected:
        unknown = sorted(keys - expected)
        more = " and more" if len(unknown) > 12 else ""
        parts.append("unknown " + ", ".join(unknown[:12]) + more)
    return ": " + "; ".join(parts)
