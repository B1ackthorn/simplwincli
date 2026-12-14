"""Describe what the verified catalogs declare independently of native compiler eligibility."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from types import MappingProxyType
from typing import Mapping

from .records import (
    AMBIGUOUS_OBJECT_TYPE,
    MAX_OBJECT_TYPES,
    SEMANTIC_ENCODING,
    UNTYPED_OBJECT_TYPE,
    DatasetError,
    RawRecord,
    RecordAccessError,
    RecordDocument,
    RecordResourceLimitError,
    parse_int,
    semantic_text,
    valid_object_type,
)
from .snapshot import (
    DatasetSnapshot,
    IODEV_ROLE,
    SYMLIB2_ROLE,
    SYMLIB_ROLE,
    checked_report,
)


BASE_GENERATION = "base"
# Device catalogs reference generations up to 7; the evidenced compiler-code columns stop at 6.
GENERATIONS: tuple[str, ...] = (BASE_GENERATION, "5", "6", "7")

TIO_SYMBOLS_SCHEMA = "simplwin.dataset-tio-symbols/v1"
TIO_DEVICES_SCHEMA = "simplwin.dataset-tio-devices/v1"
TIO_DATASET_SCHEMA = "simplwin.dataset-tio/v1"

TIO_SYMBOLS_REPORT_FIELDS = frozenset(
    {
        "schema_version",
        "release",
        "identity",
        "object_types",
        "symbols",
        "compiler_code_families",
        "compiler_param_code_families",
    }
)
TIO_DEVICES_REPORT_FIELDS = frozenset(
    {
        "schema_version",
        "release",
        "identity",
        "object_types",
        "symbol_references",
    }
)
TIO_DATASET_REPORT_FIELDS = frozenset(
    {
        "schema_version",
        "snapshot",
        "release",
        "symbols",
        "extra_symbols",
        "devices",
        "resolution",
    }
)

_RELEASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FAMILY = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
MAX_SYMBOL_CODE = 1 << 24
MAX_CUES_PER_FAMILY = 4_096

# Compiler selectors are signed 32-bit; parameter selectors are non-negative with the same upper bound.
COMPILER_SELECTOR_MINIMUM = -(1 << 31)
COMPILER_SELECTOR_MAXIMUM = (1 << 31) - 1
COMPILER_PARAM_SELECTOR_MINIMUM = 0
COMPILER_PARAM_SELECTOR_MAXIMUM = (1 << 31) - 1


class TioSchemaError(DatasetError):
    """A requested view is not configured for this schema."""


class TioDataError(DatasetError):
    """The catalog contents violate a strict TIO expectation."""


class TioAmbiguityError(TioDataError):
    """A scalar lookup requires a unique answer even when the ordered census can represent ambiguity."""


def consensus_raw(record: RawRecord, key: str) -> bytes | None:
    """Permit a repeated field only when all raw values are identical."""

    values = record.raw_values(key)
    if not values:
        return None
    first = values[0]
    for other in values[1:]:
        if other != first:
            raise TioAmbiguityError(
                f"record {record.index} declares conflicting values for field "
                f"{key}"
            )
    return first


def consensus_text(record: RawRecord, key: str) -> str | None:
    raw = consensus_raw(record, key)
    if raw is None:
        return None
    return semantic_text(raw, label=f"{key} in record {record.index}")


def consensus_int(
    record: RawRecord,
    key: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    text = consensus_text(record, key)
    if text is None:
        return None
    return parse_int(
        text,
        label=f"record {record.index} field {key}",
        minimum=minimum,
        maximum=maximum,
    )


def object_type_census(
    document: RecordDocument,
    *,
    object_type_key: str = "ObjTp",
    limit: int = MAX_OBJECT_TYPES,
) -> Mapping[str, int]:
    """Count conflicting object-type declarations in the ambiguous bucket."""

    counts: dict[str, int] = {}
    untyped = 0
    ambiguous = 0
    for record in document.records:
        try:
            value = consensus_text(record, object_type_key)
        except TioAmbiguityError:
            ambiguous += 1
            continue
        if value is None:
            untyped += 1
            continue
        if not valid_object_type(value):
            raise RecordAccessError(
                f"record {record.index} declares a non-token object type"
            )
        if value not in counts and len(counts) >= limit:
            raise RecordResourceLimitError(
                f"source declares more than {limit} distinct object types"
            )
        counts[value] = counts.get(value, 0) + 1
    if untyped:
        counts[UNTYPED_OBJECT_TYPE] = untyped
    if ambiguous:
        counts[AMBIGUOUS_OBJECT_TYPE] = ambiguous
    return dict(sorted(counts.items()))


def _field_key(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise TioSchemaError(f"{label} must be a bounded non-empty string")
    if any(character in value for character in "=[]\r\n\x00"):
        raise TioSchemaError(f"{label} contains a framing character")
    return value


def _family_map(value: Mapping[str, object], label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise TioSchemaError(f"{label} must be a mapping")
    for name in value:
        if not isinstance(name, str) or not _FAMILY.fullmatch(name):
            raise TioSchemaError(f"{label} keys must be normalized family tokens")
    return MappingProxyType(dict(value))


def _generation_map(value: object, label: str) -> Mapping[str, str]:
    if not isinstance(value, Mapping):
        raise TioSchemaError(f"{label} must be a mapping")
    mapping = dict(value)
    for generation, key in mapping.items():
        if generation not in GENERATIONS:
            raise TioSchemaError(f"{label} names an unknown generation")
        _field_key(key, f"{label}[{generation}]")
    if len(set(mapping.values())) != len(mapping):
        raise TioSchemaError(f"{label} repeats a field key")
    return MappingProxyType(
        {
            generation: mapping[generation]
            for generation in GENERATIONS
            if generation in mapping
        }
    )


@dataclass(frozen=True, slots=True)
class CardinalityKeys:
    fixed: str | None = None
    minimum: str | None = None
    maximum: str | None = None

    def __post_init__(self) -> None:
        if self.fixed is None and self.minimum is None and self.maximum is None:
            raise TioSchemaError("a cardinality family must name at least one key")
        for label in ("fixed", "minimum", "maximum"):
            value = getattr(self, label)
            if value is not None:
                _field_key(value, f"cardinality {label} key")


@dataclass(frozen=True, slots=True)
class Cardinality:
    family: str
    fixed: int | None
    minimum: int | None
    maximum: int | None


@dataclass(frozen=True, slots=True)
class SymbolAvailability:
    """Library membership alone establishes neither encoder support nor runtime semantics."""

    code: int
    vendor_declared: bool
    ambiguous: bool = False
    native_encodable: None = None
    authoring_supported: None = None
    runtime_semantics: None = None


@dataclass(frozen=True)
class TioSchema:
    object_type_key: str = "ObjTp"
    symbol_object_type: str = "Symbol"
    code_key: str = "Code"
    name_key: str = "Name"
    smplc_name_key: str = "SmplCName"
    compiler_code_keys: Mapping[str, str] = field(
        default_factory=lambda: {
            BASE_GENERATION: "CompilerCode",
            "5": "CompilerCode5",
            "6": "CompilerCode6",
        }
    )
    compiler_param_code_keys: Mapping[str, str] = field(
        default_factory=lambda: {
            BASE_GENERATION: "CompilerParamCode",
            "5": "CompilerParamCode5",
            "6": "CompilerParamCode6",
        }
    )
    cardinality_keys: Mapping[str, CardinalityKeys] = field(
        default_factory=lambda: {
            "variable-input": CardinalityKeys(maximum="MaxVariableInputs"),
        }
    )
    cue_keys: Mapping[str, str] = field(default_factory=dict)
    signal_type_keys: Mapping[str, str] = field(default_factory=dict)
    symbol_reference_keys: Mapping[str, str] = field(
        default_factory=lambda: {
            BASE_GENERATION: "SymbolCode",
            "5": "SymbolCode5",
            "6": "SymbolCode6",
            "7": "SymbolCode7",
        }
    )
    release_keys: tuple[str, ...] = ("RelVrs",)

    def __post_init__(self) -> None:
        _field_key(self.object_type_key, "object_type_key")
        _field_key(self.symbol_object_type, "symbol_object_type")
        for label in ("code_key", "name_key", "smplc_name_key"):
            _field_key(getattr(self, label), label)
        for label in (
            "compiler_code_keys",
            "compiler_param_code_keys",
            "symbol_reference_keys",
        ):
            object.__setattr__(
                self, label, _generation_map(getattr(self, label), label)
            )
        cardinalities = _family_map(self.cardinality_keys, "cardinality_keys")
        for value in cardinalities.values():
            if not isinstance(value, CardinalityKeys):
                raise TioSchemaError("cardinality_keys values must be CardinalityKeys")
        object.__setattr__(self, "cardinality_keys", cardinalities)
        for label in ("cue_keys", "signal_type_keys"):
            mapping = _family_map(getattr(self, label), label)
            for key in mapping.values():
                _field_key(key, label)
            object.__setattr__(self, label, mapping)
        releases = tuple(self.release_keys)
        for key in releases:
            _field_key(key, "release_keys")
        if len(set(releases)) != len(releases):
            raise TioSchemaError("release_keys repeats a field key")
        if not releases:
            raise TioSchemaError("release_keys must name at least one field")
        object.__setattr__(self, "release_keys", releases)


DEFAULT_TIO_SCHEMA = TioSchema()


@dataclass(frozen=True, slots=True)
class TioSignature:
    """The record that declares the catalog release."""

    record_index: int
    release: str
    release_key: str
    object_type: str | None


def find_signature(document: RecordDocument, schema: TioSchema) -> TioSignature:
    found: TioSignature | None = None
    for record in document.records:
        matched = [key for key in schema.release_keys if record.has(key)]
        if not matched:
            continue
        if len(matched) > 1:
            raise TioDataError(
                f"record {record.index} declares more than one release field"
            )
        key = matched[0]
        if record.count(key) != 1:
            raise TioDataError(f"record {record.index} repeats the release field")
        release = record.required(key)
        if not _RELEASE.fullmatch(release):
            raise TioDataError(f"record {record.index} declares a malformed release")
        if found is not None:
            raise TioDataError("catalog declares more than one signature record")
        found = TioSignature(
            record_index=record.index,
            release=release,
            release_key=key,
            object_type=consensus_text(record, schema.object_type_key),
        )
    if found is None:
        raise TioDataError("catalog declares no signature record")
    return found


@dataclass(frozen=True, slots=True)
class SymbolEntry:
    code: int
    record: RawRecord
    schema: TioSchema

    @property
    def name(self) -> str | None:
        return consensus_text(self.record, self.schema.name_key)

    def _generation_key(self, mapping: Mapping[str, str], generation: str) -> str:
        if generation not in GENERATIONS:
            raise TioSchemaError(f"unknown generation {generation!r}")
        key = mapping.get(generation)
        if key is None:
            raise TioSchemaError(
                f"this schema declares no field for generation {generation!r}"
            )
        return key

    def compiler_code(self, generation: str = BASE_GENERATION) -> int | None:
        key = self._generation_key(self.schema.compiler_code_keys, generation)
        return consensus_int(
            self.record,
            key,
            minimum=COMPILER_SELECTOR_MINIMUM,
            maximum=COMPILER_SELECTOR_MAXIMUM,
        )

    def cardinality(self, family: str) -> Cardinality:
        keys = self.schema.cardinality_keys.get(family)
        if keys is None:
            raise TioSchemaError(f"this schema declares no cardinality family {family!r}")
        fixed = (
            None
            if keys.fixed is None
            else consensus_int(self.record, keys.fixed, minimum=0)
        )
        minimum = (
            None
            if keys.minimum is None
            else consensus_int(self.record, keys.minimum, minimum=0)
        )
        maximum = (
            None
            if keys.maximum is None
            else consensus_int(self.record, keys.maximum, minimum=0)
        )
        if minimum is not None and maximum is not None and minimum > maximum:
            raise TioDataError(
                f"symbol {self.code} declares {family} minimum above maximum"
            )
        if fixed is not None:
            if minimum is not None and fixed < minimum:
                raise TioDataError(
                    f"symbol {self.code} declares {family} fixed below minimum"
                )
            if maximum is not None and fixed > maximum:
                raise TioDataError(
                    f"symbol {self.code} declares {family} fixed above maximum"
                )
        return Cardinality(
            family=family, fixed=fixed, minimum=minimum, maximum=maximum
        )

    def cues(self, family: str) -> tuple[str, ...]:
        key = self.schema.cue_keys.get(family)
        if key is None:
            raise TioSchemaError(f"this schema declares no cue family {family!r}")
        values = self.record.values(key)
        if len(values) > MAX_CUES_PER_FAMILY:
            raise TioDataError(
                f"symbol {self.code} declares more than {MAX_CUES_PER_FAMILY} "
                f"{family} cues"
            )
        return values

    def signal_type(self, family: str) -> str | None:
        key = self.schema.signal_type_keys.get(family)
        if key is None:
            raise TioSchemaError(f"this schema declares no signal-type family {family!r}")
        return consensus_text(self.record, key)

    def text(self, key: str) -> str | None:
        return self.record.optional(key)

    def integer(self, key: str) -> int | None:
        return self.record.optional_int(key)


@dataclass(frozen=True, slots=True)
class SelectorCensus:
    generation: str
    key: str
    mapping: Mapping[int, tuple[int, ...]]
    ambiguous_codes: tuple[int, ...]
    conflicting_codes: tuple[int, ...]
    declared_codes: int

    @property
    def complete(self) -> bool:
        return not self.ambiguous_codes and not self.conflicting_codes

    def report(self) -> dict[str, int]:
        return {
            "codes_with_selector": self.declared_codes,
            "distinct_selectors": len(self.mapping),
            "ambiguous_codes": len(self.ambiguous_codes),
            "conflicting_codes": len(self.conflicting_codes),
        }


class SymbolLibrary:
    """Preserve all entries for a code because the vendor catalog reuses codes."""

    def __init__(
        self,
        document: RecordDocument,
        *,
        schema: TioSchema = DEFAULT_TIO_SCHEMA,
    ) -> None:
        self._document = document
        self._schema = schema
        self._signature = find_signature(document, schema)
        self._entries: list[SymbolEntry] = []
        self._index: dict[int, list[SymbolEntry]] = {}
        self._ambiguous_type_records: list[int] = []
        for record in document.records:
            try:
                object_type = consensus_text(record, schema.object_type_key)
            except TioAmbiguityError:
                # Count unclassifiable records so omitting them from the symbol index cannot silently shrink the census.
                self._ambiguous_type_records.append(record.index)
                continue
            if object_type != schema.symbol_object_type:
                continue
            code = self._symbol_code(record)
            entry = SymbolEntry(code=code, record=record, schema=schema)
            self._entries.append(entry)
            self._index.setdefault(code, []).append(entry)

    def _symbol_code(self, record: RawRecord) -> int:
        try:
            code = consensus_int(
                record, self._schema.code_key, minimum=0, maximum=MAX_SYMBOL_CODE
            )
        except RecordAccessError as exc:
            raise TioDataError(
                f"record {record.index} declares an unusable symbol code: {exc}"
            ) from exc
        if code is None:
            raise TioDataError(
                f"record {record.index} declares an unusable symbol code: missing"
            )
        return code

    @property
    def document(self) -> RecordDocument:
        return self._document

    @property
    def schema(self) -> TioSchema:
        return self._schema

    @property
    def signature(self) -> TioSignature:
        return self._signature

    @property
    def release(self) -> str:
        return self._signature.release

    def __len__(self) -> int:
        """Total symbol records, not distinct codes."""

        return len(self._entries)

    def __contains__(self, code: object) -> bool:
        return code in self._index

    @property
    def record_count(self) -> int:
        return len(self._entries)

    @property
    def distinct_code_count(self) -> int:
        return len(self._index)

    @property
    def ambiguous_code_count(self) -> int:
        return sum(1 for entries in self._index.values() if len(entries) > 1)

    @property
    def ambiguous_object_type_records(self) -> tuple[int, ...]:
        return tuple(self._ambiguous_type_records)

    def codes(self) -> tuple[int, ...]:
        """Distinct declared codes in first-appearance catalog order."""

        return tuple(self._index)

    def ambiguous_codes(self) -> tuple[int, ...]:
        return tuple(
            sorted(code for code, entries in self._index.items() if len(entries) > 1)
        )

    def symbols(self) -> tuple[SymbolEntry, ...]:
        return tuple(self._entries)

    def entries(self, code: int) -> tuple[SymbolEntry, ...]:
        return tuple(self._index.get(code, ()))

    def is_ambiguous(self, code: int) -> bool:
        return len(self._index.get(code, ())) > 1

    def get(self, code: int) -> SymbolEntry | None:
        entries = self._index.get(code)
        if entries is None:
            return None
        if len(entries) > 1:
            raise TioAmbiguityError(
                f"catalog declares symbol code {code} {len(entries)} times"
            )
        return entries[0]

    def symbol(self, code: int) -> SymbolEntry:
        entry = self.get(code)
        if entry is None:
            raise TioDataError(f"catalog declares no symbol code {code}")
        return entry

    def availability(self, code: int) -> SymbolAvailability:
        return SymbolAvailability(
            code=code,
            vendor_declared=code in self._index,
            ambiguous=self.is_ambiguous(code),
        )

    def selector_census(
        self, generation: str = BASE_GENERATION, *, parameter: bool = False
    ) -> SelectorCensus:
        mapping_keys = (
            self._schema.compiler_param_code_keys
            if parameter
            else self._schema.compiler_code_keys
        )
        if generation not in GENERATIONS:
            raise TioSchemaError(f"unknown generation {generation!r}")
        key = mapping_keys.get(generation)
        if key is None:
            raise TioSchemaError(
                f"this schema declares no field for generation {generation!r}"
            )
        grouped: dict[int, list[int]] = {}
        ambiguous: list[int] = []
        conflicting: list[int] = []
        declared = 0
        for code, entries in self._index.items():
            if len(entries) > 1:
                ambiguous.append(code)
                continue
            minimum = (
                COMPILER_PARAM_SELECTOR_MINIMUM
                if parameter
                else COMPILER_SELECTOR_MINIMUM
            )
            maximum = (
                COMPILER_PARAM_SELECTOR_MAXIMUM
                if parameter
                else COMPILER_SELECTOR_MAXIMUM
            )
            try:
                selector = consensus_int(
                    entries[0].record, key, minimum=minimum, maximum=maximum
                )
            except TioAmbiguityError:
                conflicting.append(code)
                continue
            if selector is None:
                continue
            declared += 1
            grouped.setdefault(selector, []).append(code)
        return SelectorCensus(
            generation=generation,
            key=key,
            mapping=MappingProxyType(
                {
                    selector: tuple(codes)
                    for selector, codes in sorted(grouped.items())
                }
            ),
            ambiguous_codes=tuple(sorted(ambiguous)),
            conflicting_codes=tuple(sorted(conflicting)),
            declared_codes=declared,
        )

    def report(self) -> dict[str, object]:
        """Counts and identities only: never a name, cue, or record value."""

        families: dict[str, dict[str, int]] = {}
        param_families: dict[str, dict[str, int]] = {}
        for generation in GENERATIONS:
            if generation in self._schema.compiler_code_keys:
                families[generation] = self.selector_census(generation).report()
            if generation in self._schema.compiler_param_code_keys:
                param_families[generation] = self.selector_census(
                    generation, parameter=True
                ).report()
        return checked_report(
            {
                "schema_version": TIO_SYMBOLS_SCHEMA,
                "release": self.release,
                "identity": self._document.identity(),
                "object_types": dict(
                    object_type_census(
                        self._document, object_type_key=self._schema.object_type_key
                    )
                ),
                "symbols": {
                    "records": self.record_count,
                    "distinct_codes": self.distinct_code_count,
                    "ambiguous_codes": self.ambiguous_code_count,
                    "ambiguous_object_type_records": len(
                        self._ambiguous_type_records
                    ),
                },
                "compiler_code_families": families,
                "compiler_param_code_families": param_families,
            },
            TIO_SYMBOLS_REPORT_FIELDS,
            "tio symbols",
        )


@dataclass(frozen=True, slots=True)
class ReferenceResolution:
    resolved: tuple[int, ...]
    ambiguous: tuple[int, ...]
    unresolved: tuple[int, ...]

    def report(self) -> dict[str, int]:
        return {
            "resolved": len(self.resolved),
            "ambiguous": len(self.ambiguous),
            "unresolved": len(self.unresolved),
        }


class DeviceInventory:
    """``iodev.tio`` object-type inventory and symbol-code references."""

    def __init__(
        self,
        document: RecordDocument,
        *,
        schema: TioSchema = DEFAULT_TIO_SCHEMA,
    ) -> None:
        self._document = document
        self._schema = schema
        self._signature = find_signature(document, schema)

    @property
    def document(self) -> RecordDocument:
        return self._document

    @property
    def signature(self) -> TioSignature:
        return self._signature

    @property
    def release(self) -> str:
        return self._signature.release

    def object_types(self) -> Mapping[str, int]:
        return object_type_census(
            self._document, object_type_key=self._schema.object_type_key
        )

    def reference_generations(self) -> tuple[str, ...]:
        return tuple(self._schema.symbol_reference_keys)

    def _reference_keys(self, generation: str | None) -> tuple[str, ...]:
        configured = self._schema.symbol_reference_keys
        if not configured:
            raise TioSchemaError(
                "this schema declares no symbol-reference field for the device catalog"
            )
        if generation is None:
            return tuple(configured.values())
        if generation not in GENERATIONS:
            raise TioSchemaError(f"unknown generation {generation!r}")
        key = configured.get(generation)
        if key is None:
            raise TioSchemaError(
                f"this schema declares no symbol reference for generation "
                f"{generation!r}"
            )
        return (key,)

    def symbol_reference_occurrences(
        self, generation: str | None = None
    ) -> tuple[int, ...]:
        """Walk fields in physical order because generation-specific references can be interleaved."""

        wanted = frozenset(
            key.encode(SEMANTIC_ENCODING) for key in self._reference_keys(generation)
        )
        found: list[int] = []
        for record in self._document.records:
            for raw_field in record.fields:
                if raw_field.key not in wanted:
                    continue
                try:
                    found.append(_parse_code(raw_field.value_text))
                except RecordAccessError as exc:
                    raise TioDataError(
                        f"record {record.index} references an unusable symbol "
                        f"code: {exc}"
                    ) from exc
        return tuple(found)

    def symbol_references(self, generation: str | None = None) -> tuple[int, ...]:
        return tuple(sorted(set(self.symbol_reference_occurrences(generation))))

    def resolve_against(
        self, library: SymbolLibrary, generation: str | None = None
    ) -> ReferenceResolution:
        resolved: list[int] = []
        ambiguous: list[int] = []
        unresolved: list[int] = []
        for code in self.symbol_references(generation):
            if code not in library:
                unresolved.append(code)
            elif library.is_ambiguous(code):
                ambiguous.append(code)
            else:
                resolved.append(code)
        return ReferenceResolution(
            tuple(resolved), tuple(ambiguous), tuple(unresolved)
        )

    def report(
        self, *, resolution: ReferenceResolution | None = None
    ) -> dict[str, object]:
        configured = bool(self._schema.symbol_reference_keys)
        references: dict[str, object] = {
            "declared": len(self.symbol_references()) if configured else None,
            "by_generation": (
                {
                    generation: len(self.symbol_references(generation))
                    for generation in self.reference_generations()
                }
                if configured
                else None
            ),
        }
        if resolution is not None:
            references.update(resolution.report())
        return checked_report(
            {
                "schema_version": TIO_DEVICES_SCHEMA,
                "release": self.release,
                "identity": self._document.identity(),
                "object_types": dict(self.object_types()),
                "symbol_references": references,
            },
            TIO_DEVICES_REPORT_FIELDS,
            "tio devices",
        )


_UNSIGNED_INTEGER = re.compile(r"^[0-9]+$")


def _parse_code(value: str) -> int:
    # A device reference is unsigned by declaration.
    if not _UNSIGNED_INTEGER.fullmatch(value):
        raise RecordAccessError("symbol reference is not a non-negative integer")
    return parse_int(
        value, label="symbol reference", minimum=0, maximum=MAX_SYMBOL_CODE
    )


class TioDataset:
    def __init__(
        self,
        snapshot: DatasetSnapshot,
        *,
        schema: TioSchema = DEFAULT_TIO_SCHEMA,
        device_schema: TioSchema | None = None,
    ) -> None:
        self._snapshot = snapshot
        self._schema = schema
        self._device_schema = device_schema or schema
        self._symbols: SymbolLibrary | None = None
        self._devices: DeviceInventory | None = None
        self._extra_symbols: SymbolLibrary | None = None

    @property
    def snapshot(self) -> DatasetSnapshot:
        return self._snapshot

    @property
    def symbols(self) -> SymbolLibrary:
        if self._symbols is None:
            symbols = SymbolLibrary(
                self._snapshot.load(SYMLIB_ROLE), schema=self._schema
            )
            # Validate before caching so a release mismatch fails on every access.
            self._check_release(symbols.release)
            self._symbols = symbols
        return self._symbols

    @property
    def devices(self) -> DeviceInventory:
        if self._devices is None:
            devices = DeviceInventory(
                self._snapshot.load(IODEV_ROLE), schema=self._device_schema
            )
            self._check_release(devices.release)
            self._devices = devices
        return self._devices

    @property
    def extra_symbols(self) -> SymbolLibrary | None:
        """The optional ``symlib2`` role, when the snapshot supplies it."""

        if not self._snapshot.has_role(SYMLIB2_ROLE):
            return None
        if self._extra_symbols is None:
            extra_symbols = SymbolLibrary(
                self._snapshot.load(SYMLIB2_ROLE), schema=self._schema
            )
            self._check_release(extra_symbols.release)
            self._extra_symbols = extra_symbols
        return self._extra_symbols

    def _check_release(self, release: str) -> None:
        declared = self._snapshot.declared_release
        if declared is not None and declared != release:
            raise TioDataError(
                "catalog release disagrees with the snapshot declared release"
            )

    @property
    def release(self) -> str:
        release = self.symbols.release
        if self.devices.release != release:
            raise TioDataError("symbol and device catalogs declare different releases")
        extra = self.extra_symbols
        if extra is not None and extra.release != release:
            raise TioDataError(
                "the optional symbol catalog declares a different release"
            )
        return release

    def report(self) -> dict[str, object]:
        release = self.release
        resolution = (
            self.devices.resolve_against(self.symbols)
            if self._device_schema.symbol_reference_keys
            else None
        )
        extra = self.extra_symbols
        return checked_report(
            {
                "schema_version": TIO_DATASET_SCHEMA,
                "snapshot": self._snapshot.report(),
                "release": release,
                "symbols": self.symbols.report(),
                "extra_symbols": None if extra is None else extra.report(),
                "devices": self.devices.report(resolution=resolution),
                "resolution": None if resolution is None else resolution.report(),
            },
            TIO_DATASET_REPORT_FIELDS,
            "tio dataset",
        )
