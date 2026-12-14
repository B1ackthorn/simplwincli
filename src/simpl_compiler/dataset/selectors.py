"""Give every compiler-facing TIO selector an explicit outcome, including unresolved bindings."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from types import MappingProxyType
from typing import Mapping, Sequence

from .records import DatasetError, RawRecord
from .snapshot import (
    INS_BASE_ROLE,
    INS_G5_ROLE,
    INS_G6_ROLE,
    OUTS_BASE_ROLE,
    OUTS_G5_ROLE,
    OUTS_G6_ROLE,
    PARM_BASE_ROLE,
    PARM_G5_ROLE,
    PARM_G6_ROLE,
)
from .tio import (
    BASE_GENERATION,
    GENERATIONS,
    SymbolLibrary,
    TioAmbiguityError,
    consensus_text,
)


OPCODE_KIND = "opcode"
INPUT_KIND = "input"
OUTPUT_KIND = "output"
PARAMETER_KIND = "parameter"
STUB_OPCODE_KIND = "stub-opcode"
STUB_PARAMETER_KIND = "stub-parameter"
RELOCATED_PARAMETER_KIND = "relocated-parameter"
STANDARD_COMMAND_KIND = "standard-command"
SELECTOR_KINDS: tuple[str, ...] = (
    OPCODE_KIND,
    INPUT_KIND,
    OUTPUT_KIND,
    PARAMETER_KIND,
    STUB_OPCODE_KIND,
    STUB_PARAMETER_KIND,
    RELOCATED_PARAMETER_KIND,
    STANDARD_COMMAND_KIND,
)

RESOLVED = "resolved"
ZERO_SENTINEL = "zero-sentinel"
OUT_OF_RANGE_SPECIAL = "out-of-range-special"
ABSENT = "absent"
AMBIGUOUS = "ambiguous"
OPCODE_DECLARATION = "opcode-declaration"
UNBOUND_TABLE = "unbound-table"
DISPOSITIONS: tuple[str, ...] = (
    RESOLVED,
    ZERO_SENTINEL,
    OUT_OF_RANGE_SPECIAL,
    ABSENT,
    AMBIGUOUS,
    OPCODE_DECLARATION,
    UNBOUND_TABLE,
)

SIGNED_DOMAIN = "signed32"
NONNEGATIVE_DOMAIN = "nonnegative32"
SELECTOR_DOMAINS: tuple[str, ...] = (SIGNED_DOMAIN, NONNEGATIVE_DOMAIN)
_DOMAIN_BOUNDS: Mapping[str, tuple[int, int]] = {
    SIGNED_DOMAIN: (-(1 << 31), (1 << 31) - 1),
    NONNEGATIVE_DOMAIN: (0, (1 << 31) - 1),
}

# Device records reference generation 7, but the pinned catalog declares no matching method generation.
UNAVAILABLE_GENERATIONS: tuple[str, ...] = ("7",)

_SELECTOR_DIGEST_DOMAIN = b"simplwin.tio-selector-special/v1"
_PRESENCE_DIGEST_DOMAIN = b"simplwin.tio-selector-presence/v1"
_ENUM_DIGEST_DOMAIN = b"simplwin.tio-compiler-enum/v1"
_DECLARATION_DOMAIN_DIGEST_DOMAIN = b"simplwin.tio-declaration-domain/v1"
_COMPILER_KEY_DIGEST_DOMAIN = b"simplwin.tio-compiler-key-census/v1"
_INTEGER = re.compile(r"^-?[0-9]{1,10}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_SELECTOR_FIELDS = 64

_COMPILER_LIKE_KEY = re.compile(r"^(Stub|Relocated)?Compiler", re.IGNORECASE)


def is_compiler_like_key(key: str) -> bool:
    return _COMPILER_LIKE_KEY.match(key) is not None


class SelectorSchemaError(DatasetError):
    """A selector schema is not usable for this release."""


class SelectorDataError(DatasetError):
    """The catalog violated a strict selector expectation."""


class SelectorDispositionError(SelectorDataError):
    """A selector fits no disposition, or more than one."""


@dataclass(frozen=True, slots=True)
class SelectorField:
    name: str
    key: str
    kind: str
    generation: str
    domain: str
    table_role: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in SELECTOR_KINDS:
            raise SelectorSchemaError(f"unknown selector kind {self.kind!r}")
        if self.generation not in GENERATIONS:
            raise SelectorSchemaError(f"unknown generation {self.generation!r}")
        if self.domain not in SELECTOR_DOMAINS:
            raise SelectorSchemaError(f"unknown selector domain {self.domain!r}")
        if self.kind in (OPCODE_KIND, STUB_OPCODE_KIND) and self.table_role is not None:
            raise SelectorSchemaError(
                "an opcode declaration has no CFG method table"
            )
        for label in ("name", "key"):
            value = getattr(self, label)
            if not isinstance(value, str) or not value or len(value) > 128:
                raise SelectorSchemaError(f"{label} must be a bounded non-empty string")
        if any(character in self.key for character in "=[]\r\n\x00"):
            raise SelectorSchemaError("key contains a framing character")

    @property
    def bounds(self) -> tuple[int, int]:
        return _DOMAIN_BOUNDS[self.domain]


@dataclass(frozen=True, slots=True)
class CompilerDeclarationField:
    name: str
    key: str


DEFAULT_SELECTOR_FIELDS: tuple[SelectorField, ...] = (
    SelectorField("opcode-base", "CompilerCode", OPCODE_KIND, BASE_GENERATION, SIGNED_DOMAIN),
    SelectorField("opcode-g5", "CompilerCode5", OPCODE_KIND, "5", SIGNED_DOMAIN),
    SelectorField("opcode-g6", "CompilerCode6", OPCODE_KIND, "6", SIGNED_DOMAIN),
    SelectorField(
        "parameter-base",
        "CompilerParamCode",
        PARAMETER_KIND,
        BASE_GENERATION,
        NONNEGATIVE_DOMAIN,
        PARM_BASE_ROLE,
    ),
    SelectorField(
        "parameter-g5",
        "CompilerParamCode5",
        PARAMETER_KIND,
        "5",
        NONNEGATIVE_DOMAIN,
        PARM_G5_ROLE,
    ),
    SelectorField(
        "parameter-g6",
        "CompilerParamCode6",
        PARAMETER_KIND,
        "6",
        NONNEGATIVE_DOMAIN,
        PARM_G6_ROLE,
    ),
    SelectorField(
        "input-base",
        "CompilerInput",
        INPUT_KIND,
        BASE_GENERATION,
        NONNEGATIVE_DOMAIN,
        INS_BASE_ROLE,
    ),
    SelectorField(
        "input-g5", "CompilerInput5", INPUT_KIND, "5", NONNEGATIVE_DOMAIN, INS_G5_ROLE
    ),
    SelectorField(
        "input-g6", "CompilerInput6", INPUT_KIND, "6", NONNEGATIVE_DOMAIN, INS_G6_ROLE
    ),
    SelectorField(
        "output-base",
        "CompilerOutput",
        OUTPUT_KIND,
        BASE_GENERATION,
        NONNEGATIVE_DOMAIN,
        OUTS_BASE_ROLE,
    ),
    SelectorField(
        "output-g5", "CompilerOutput5", OUTPUT_KIND, "5", NONNEGATIVE_DOMAIN, OUTS_G5_ROLE
    ),
    SelectorField(
        "output-g6", "CompilerOutput6", OUTPUT_KIND, "6", NONNEGATIVE_DOMAIN, OUTS_G6_ROLE
    ),
    SelectorField(
        "stub-opcode-g5", "StubCompilerCode5", STUB_OPCODE_KIND, "5", SIGNED_DOMAIN
    ),
    SelectorField(
        "stub-opcode-g6", "StubCompilerCode6", STUB_OPCODE_KIND, "6", SIGNED_DOMAIN
    ),
    SelectorField(
        "stub-parameter-g5",
        "StubCompilerParamCode5",
        STUB_PARAMETER_KIND,
        "5",
        NONNEGATIVE_DOMAIN,
        PARM_G5_ROLE,
    ),
    SelectorField(
        "stub-parameter-g6",
        "StubCompilerParamCode6",
        STUB_PARAMETER_KIND,
        "6",
        NONNEGATIVE_DOMAIN,
        PARM_G6_ROLE,
    ),
    SelectorField(
        "relocated-parameter-g6",
        "RelocatedCompilerParamCode6",
        RELOCATED_PARAMETER_KIND,
        "6",
        NONNEGATIVE_DOMAIN,
        PARM_G6_ROLE,
    ),
    # The standard-command table is absent from the pinned CFG roles, so its selector stays unbound.
    SelectorField(
        "standard-command",
        "CompilerStdCmd",
        STANDARD_COMMAND_KIND,
        BASE_GENERATION,
        NONNEGATIVE_DOMAIN,
        None,
    ),
)

DEFAULT_DECLARATION_FIELDS: tuple[CompilerDeclarationField, ...] = (
    CompilerDeclarationField("time-precision", "CompilerTimePrecision"),
    CompilerDeclarationField("mult-nvram3", "CompilerMultNVRAM3"),
)


@dataclass(frozen=True)
class SelectorSchema:
    fields: tuple[SelectorField, ...] = DEFAULT_SELECTOR_FIELDS
    declarations: tuple[CompilerDeclarationField, ...] = DEFAULT_DECLARATION_FIELDS

    def __post_init__(self) -> None:
        if not self.fields:
            raise SelectorSchemaError("a selector schema must name at least one field")
        if len(self.fields) > MAX_SELECTOR_FIELDS:
            raise SelectorSchemaError("selector schema exceeds the field ceiling")
        names = [entry.name for entry in self.fields]
        keys = [entry.key for entry in self.fields]
        if len(set(names)) != len(names) or len(set(keys)) != len(keys):
            raise SelectorSchemaError("selector schema repeats a name or key")
        declaration_keys = [entry.key for entry in self.declarations]
        if len(set(declaration_keys)) != len(declaration_keys):
            raise SelectorSchemaError("declaration schema repeats a key")
        if set(declaration_keys) & set(keys):
            raise SelectorSchemaError(
                "a field cannot be both a selector and a non-selector declaration"
            )

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(entry.name for entry in self.fields)

    def field(self, name: str) -> SelectorField:
        for entry in self.fields:
            if entry.name == name:
                return entry
        raise SelectorSchemaError(f"schema declares no selector field {name!r}")

    def available_generation(self, generation: str) -> bool:
        if generation not in GENERATIONS:
            raise SelectorSchemaError(f"unknown generation {generation!r}")
        return generation not in UNAVAILABLE_GENERATIONS


DEFAULT_SELECTOR_SCHEMA = SelectorSchema()


@dataclass(frozen=True, slots=True)
class SelectorValue:
    field: str
    value: int | None
    disposition: str

    def __post_init__(self) -> None:
        if self.disposition not in DISPOSITIONS:
            raise SelectorDispositionError(
                f"unknown disposition {self.disposition!r}"
            )
        if self.disposition in (ABSENT, AMBIGUOUS) and self.value is not None:
            raise SelectorDispositionError(
                f"{self.disposition} selector must carry no value"
            )
        if self.disposition not in (ABSENT, AMBIGUOUS) and self.value is None:
            raise SelectorDispositionError(
                f"{self.disposition} selector must carry a value"
            )

    @property
    def present(self) -> bool:
        return self.disposition != ABSENT


@dataclass(frozen=True, slots=True)
class SelectorProjection:
    record_index: int
    code: int
    code_ambiguous: bool
    values: Mapping[str, SelectorValue]

    def presence(self) -> tuple[str, ...]:
        return tuple(
            name for name in sorted(self.values) if self.values[name].present
        )

    def declares_selector(self) -> bool:
        return bool(self.presence())

    def signature(self) -> str:
        return "|".join(
            f"{name}={self.values[name].disposition}:"
            f"{'' if self.values[name].value is None else self.values[name].value}"
            for name in sorted(self.values)
        )


@dataclass(frozen=True, slots=True)
class SpecialValue:
    field: str
    value: int
    occurrences: int
    disposition: str

    def __post_init__(self) -> None:
        if self.disposition not in (ZERO_SENTINEL, OUT_OF_RANGE_SPECIAL):
            raise SelectorDispositionError(
                "a special value is a zero sentinel or an out-of-range special"
            )
        if (self.value == 0) != (self.disposition == ZERO_SENTINEL):
            raise SelectorDispositionError(
                "zero is the zero sentinel and nothing else is"
            )


@dataclass(frozen=True)
class SpecialValueProfile:
    entries: tuple[SpecialValue, ...] = ()

    def __post_init__(self) -> None:
        seen = {(entry.field, entry.value) for entry in self.entries}
        if len(seen) != len(self.entries):
            raise SelectorDispositionError("special profile repeats a field value")

    def lookup(self, field: str, value: int) -> SpecialValue | None:
        for entry in self.entries:
            if entry.field == field and entry.value == value:
                return entry
        return None

    @property
    def zero_sentinel_occurrences(self) -> int:
        return sum(
            entry.occurrences
            for entry in self.entries
            if entry.disposition == ZERO_SENTINEL
        )

    @property
    def out_of_range_occurrences(self) -> int:
        return sum(
            entry.occurrences
            for entry in self.entries
            if entry.disposition == OUT_OF_RANGE_SPECIAL
        )

    @property
    def distinct_out_of_range_values(self) -> int:
        return len(
            {
                entry.value
                for entry in self.entries
                if entry.disposition == OUT_OF_RANGE_SPECIAL
            }
        )

    def sha256(self) -> str:
        digest = sha256(_SELECTOR_DIGEST_DOMAIN)
        for entry in sorted(
            (entry.field, entry.value, entry.occurrences, entry.disposition)
            for entry in self.entries
        ):
            digest.update(b"\x1e")
            digest.update(
                f"{entry[0]}\x1f{entry[1]}\x1f{entry[2]}\x1f{entry[3]}".encode("utf-8")
            )
        return digest.hexdigest()

    def report(self) -> dict[str, object]:
        return {
            "entries": len(self.entries),
            "zero_sentinel_occurrences": self.zero_sentinel_occurrences,
            "out_of_range_occurrences": self.out_of_range_occurrences,
            "distinct_out_of_range_values": self.distinct_out_of_range_values,
            "sha256": self.sha256(),
        }


def enum_domain_digest(name: str, values: Sequence[str]) -> str:
    digest = sha256(_ENUM_DIGEST_DOMAIN + b"\x00" + name.encode("utf-8"))
    for value in sorted(set(values)):
        digest.update(b"\x1f")
        digest.update(value.encode("utf-8"))
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class DeclarationDomain:
    name: str
    distinct: int
    occurrences: int
    sha256: str

    def __post_init__(self) -> None:
        if not _SHA256.fullmatch(self.sha256):
            raise SelectorSchemaError("declaration digest is not a sha256 hex digest")

    def report(self) -> dict[str, object]:
        return {
            "distinct": self.distinct,
            "occurrences": self.occurrences,
            "sha256": self.sha256,
        }


def declaration_domains_digest(domains: Mapping[str, DeclarationDomain]) -> str:
    digest = sha256(_DECLARATION_DOMAIN_DIGEST_DOMAIN)
    for name in sorted(domains):
        domain = domains[name]
        digest.update(b"\x1e")
        digest.update(
            f"{name}\x1f{domain.distinct}\x1f{domain.occurrences}\x1f{domain.sha256}".encode(
                "utf-8"
            )
        )
    return digest.hexdigest()


def _compiler_key_digest(keys: Sequence[str]) -> str:
    digest = sha256(_COMPILER_KEY_DIGEST_DOMAIN)
    for key in sorted(set(keys)):
        digest.update(b"\x1f")
        digest.update(key.encode("utf-8"))
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class CompilerKeyCensus:
    modeled_distinct: int
    modeled_occurrences: int
    modeled_sha256: str
    residual_distinct: int
    residual_occurrences: int
    residual_sha256: str

    def __post_init__(self) -> None:
        for label in (
            "modeled_distinct",
            "modeled_occurrences",
            "residual_distinct",
            "residual_occurrences",
        ):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise SelectorSchemaError(f"{label} must be a non-negative integer")
        for label in ("modeled_sha256", "residual_sha256"):
            if not _SHA256.fullmatch(getattr(self, label)):
                raise SelectorSchemaError(f"{label} is not a sha256 hex digest")

    def report(self) -> dict[str, object]:
        return {
            "modeled_distinct": self.modeled_distinct,
            "modeled_occurrences": self.modeled_occurrences,
            "modeled_sha256": self.modeled_sha256,
            "residual_distinct": self.residual_distinct,
            "residual_occurrences": self.residual_occurrences,
            "residual_sha256": self.residual_sha256,
        }


def census_compiler_keys(
    records: Sequence[RawRecord],
    *,
    schema: SelectorSchema = DEFAULT_SELECTOR_SCHEMA,
) -> CompilerKeyCensus:
    """Require every modeled key to appear in the physical symbol records."""

    modeled_keys = {entry.key for entry in schema.fields} | {
        entry.key for entry in schema.declarations
    }
    modeled_found: list[str] = []
    residual_found: list[str] = []
    for record in records:
        for field in record.fields:
            key = field.key_text
            if not is_compiler_like_key(key):
                continue
            if key in modeled_keys:
                modeled_found.append(key)
            else:
                residual_found.append(key)
    missing = modeled_keys - set(modeled_found)
    if missing:
        raise SelectorDataError(
            f"catalog is missing {len(missing)} of {len(modeled_keys)} schema "
            "compiler-facing keys"
        )
    return CompilerKeyCensus(
        modeled_distinct=len(set(modeled_found)),
        modeled_occurrences=len(modeled_found),
        modeled_sha256=_compiler_key_digest(modeled_found),
        residual_distinct=len(set(residual_found)),
        residual_occurrences=len(residual_found),
        residual_sha256=_compiler_key_digest(residual_found),
    )


def verify_compiler_keys(observed: CompilerKeyCensus, expected: CompilerKeyCensus) -> None:
    if observed.modeled_distinct != expected.modeled_distinct:
        raise SelectorDataError("compiler-key modeled distinct count drift")
    if observed.modeled_occurrences != expected.modeled_occurrences:
        raise SelectorDataError("compiler-key modeled occurrence count drift")
    if observed.modeled_sha256 != expected.modeled_sha256:
        raise SelectorDataError("compiler-key modeled digest drift")
    if observed.residual_distinct != expected.residual_distinct:
        raise SelectorDataError("compiler-key residual distinct count drift")
    if observed.residual_occurrences != expected.residual_occurrences:
        raise SelectorDataError("compiler-key residual occurrence count drift")
    if observed.residual_sha256 != expected.residual_sha256:
        raise SelectorDataError("compiler-key residual digest drift")


class SelectorLibrary:
    def __init__(
        self,
        library: SymbolLibrary,
        *,
        schema: SelectorSchema = DEFAULT_SELECTOR_SCHEMA,
        method_ranges: Mapping[str, tuple[int, int]],
        specials: SpecialValueProfile,
    ) -> None:
        self._library = library
        self._schema = schema
        self._specials = specials
        needed = {
            entry.table_role for entry in schema.fields if entry.table_role is not None
        }
        missing = sorted(needed - set(method_ranges))
        if missing:
            raise SelectorSchemaError(
                "selector projection needs method ranges for: " + ", ".join(missing)
            )
        self._ranges = MappingProxyType(dict(method_ranges))
        self._projections = tuple(
            self._project(entry.record, entry.code)
            for entry in library.symbols()
        )
        self._declarations = self._census_declarations()

    def _project(self, record: RawRecord, code: int) -> SelectorProjection:
        values: dict[str, SelectorValue] = {}
        for entry in self._schema.fields:
            values[entry.name] = self._value(record, entry)
        return SelectorProjection(
            record_index=record.index,
            code=code,
            code_ambiguous=self._library.is_ambiguous(code),
            values=MappingProxyType(values),
        )

    def _value(self, record: RawRecord, entry: SelectorField) -> SelectorValue:
        try:
            text = consensus_text(record, entry.key)
        except TioAmbiguityError:
            # Two different values for one selector name no single method: ambiguous, never a tiebreak.
            return SelectorValue(field=entry.name, value=None, disposition=AMBIGUOUS)
        if text is None:
            return SelectorValue(field=entry.name, value=None, disposition=ABSENT)
        if not _INTEGER.fullmatch(text):
            raise SelectorDataError(
                f"record {record.index} declares a non-integer {entry.name}"
            )
        value = int(text)
        low, high = entry.bounds
        if not low <= value <= high:
            raise SelectorDataError(
                f"record {record.index} declares {entry.name} outside its domain"
            )
        return SelectorValue(
            field=entry.name,
            value=value,
            disposition=self._disposition(entry, value, record.index),
        )

    def _disposition(self, entry: SelectorField, value: int, index: int) -> str:
        if entry.kind in (OPCODE_KIND, STUB_OPCODE_KIND):
            # An opcode is a record kind, not an index into a CFG method table.
            return OPCODE_DECLARATION
        if entry.table_role is None:
            return UNBOUND_TABLE
        low, high = self._ranges[entry.table_role]
        if low <= value <= high:
            return RESOLVED
        special = self._specials.lookup(entry.name, value)
        if special is None:
            raise SelectorDispositionError(
                f"record {index} declares {entry.name} outside the "
                f"{entry.table_role} method range and outside the pinned "
                "special set"
            )
        return special.disposition

    def _census_declarations(self) -> Mapping[str, DeclarationDomain]:
        observed: dict[str, list[str]] = {
            entry.name: [] for entry in self._schema.declarations
        }
        for symbol in self._library.symbols():
            for entry in self._schema.declarations:
                for value in symbol.record.values(entry.key):
                    observed[entry.name].append(value)
        return MappingProxyType(
            {
                name: DeclarationDomain(
                    name=name,
                    distinct=len(set(values)),
                    occurrences=len(values),
                    sha256=enum_domain_digest(name, values),
                )
                for name, values in observed.items()
            }
        )

    @property
    def schema(self) -> SelectorSchema:
        return self._schema

    def projections(self) -> tuple[SelectorProjection, ...]:
        return self._projections

    def declarations(self) -> Mapping[str, DeclarationDomain]:
        return self._declarations

    def declarations_sha256(self) -> str:
        return declaration_domains_digest(self._declarations)

    def compiler_key_census(self) -> CompilerKeyCensus:
        return census_compiler_keys(
            [symbol.record for symbol in self._library.symbols()],
            schema=self._schema,
        )

    def disposition_counts(self) -> Mapping[str, int]:
        counts = {name: 0 for name in DISPOSITIONS}
        for projection in self._projections:
            for value in projection.values.values():
                counts[value.disposition] += 1
        return MappingProxyType(counts)

    def field_counts(self) -> Mapping[str, Mapping[str, int]]:
        counts: dict[str, dict[str, int]] = {}
        for entry in self._schema.fields:
            per_field = {name: 0 for name in DISPOSITIONS}
            for projection in self._projections:
                per_field[projection.values[entry.name].disposition] += 1
            counts[entry.name] = dict(per_field)
        return MappingProxyType(counts)

    def observed_specials(self) -> SpecialValueProfile:
        tally: dict[tuple[str, int, str], int] = {}
        for projection in self._projections:
            for name, value in projection.values.items():
                if value.disposition in (ZERO_SENTINEL, OUT_OF_RANGE_SPECIAL):
                    key = (name, int(value.value or 0), value.disposition)
                    tally[key] = tally.get(key, 0) + 1
        return SpecialValueProfile(
            entries=tuple(
                SpecialValue(
                    field=key[0],
                    value=key[1],
                    occurrences=count,
                    disposition=key[2],
                )
                for key, count in sorted(tally.items())
            )
        )

    def verify_specials(self) -> None:
        observed = self.observed_specials()
        if observed.sha256() != self._specials.sha256():
            raise SelectorDispositionError(
                "observed special/sentinel set drifted from the pinned release "
                "profile"
            )

    def presence_combinations(
        self, names: Sequence[str] | None = None
    ) -> Mapping[tuple[str, ...], int]:
        wanted = tuple(names) if names is not None else self._schema.names
        unknown = sorted(set(wanted) - set(self._schema.names))
        if unknown:
            raise SelectorSchemaError("unknown selector field in presence request")
        combos: dict[tuple[str, ...], int] = {}
        for projection in self._projections:
            present = tuple(
                name for name in sorted(wanted) if projection.values[name].present
            )
            combos[present] = combos.get(present, 0) + 1
        return MappingProxyType(dict(sorted(combos.items())))

    def presence_digest(self, names: Sequence[str] | None = None) -> str:
        digest = sha256(_PRESENCE_DIGEST_DOMAIN)
        for combination, count in self.presence_combinations(names).items():
            digest.update(b"\x1e")
            digest.update(("|".join(combination) + f"\x1f{count}").encode("utf-8"))
        return digest.hexdigest()

    def records_without_selector(self) -> int:
        return sum(
            1 for projection in self._projections if not projection.declares_selector()
        )

    def parameter_fallback_alternatives(
        self, projection: SelectorProjection
    ) -> tuple[tuple[str, ...], ...]:
        """Keep both readings when an older selector resolves and the newer generation declares a sentinel."""

        parameters = [
            entry
            for entry in self._schema.fields
            if entry.kind == PARAMETER_KIND
        ]
        resolved = tuple(
            entry.generation
            for entry in parameters
            if projection.values[entry.name].disposition == RESOLVED
        )
        sentinel = tuple(
            entry.generation
            for entry in parameters
            if projection.values[entry.name].disposition == ZERO_SENTINEL
        )
        if not sentinel:
            return (resolved,) if resolved else ()
        alternatives = {resolved, tuple(sorted(set(resolved) | set(sentinel)))}
        return tuple(sorted(alternatives))

    def ambiguous_fallback_records(self) -> int:
        return sum(
            1
            for projection in self._projections
            if len(self.parameter_fallback_alternatives(projection)) > 1
        )

    def selector_signatures(self) -> tuple[str, ...]:
        return tuple(
            f"{projection.code}\x1f{projection.signature()}"
            for projection in self._projections
        )

    def projection_digest(self) -> str:
        digest = sha256(b"simplwin.tio-selector-projection/v1")
        for signature in self.selector_signatures():
            digest.update(b"\x1e")
            digest.update(signature.encode("utf-8"))
        return digest.hexdigest()

    def report(self) -> dict[str, object]:
        return {
            "records": len(self._projections),
            "fields": len(self._schema.fields),
            "dispositions": dict(sorted(self.disposition_counts().items())),
            "by_field": {
                name: dict(sorted(counts.items()))
                for name, counts in sorted(self.field_counts().items())
            },
            "specials": self._specials.report(),
            "presence_combinations": len(self.presence_combinations()),
            "presence_sha256": self.presence_digest(),
            "records_without_selector": self.records_without_selector(),
            "ambiguous_fallback_records": self.ambiguous_fallback_records(),
            "unavailable_generations": list(UNAVAILABLE_GENERATIONS),
            "declarations": {
                name: domain.report()
                for name, domain in sorted(self._declarations.items())
            },
            "declarations_sha256": self.declarations_sha256(),
            "projection_sha256": self.projection_digest(),
        }


def cross_check(primary: SelectorLibrary, reduced: SelectorLibrary) -> dict[str, object]:
    left = primary.selector_signatures()
    right = reduced.selector_signatures()
    if len(left) != len(right):
        raise SelectorDataError(
            "the reduced library projects a different number of records"
        )
    for index, (one, other) in enumerate(zip(left, right)):
        if one != other:
            raise SelectorDataError(
                f"the reduced library disagrees at physical record {index}"
            )
    return {
        "records": len(left),
        "projection_sha256": primary.projection_digest(),
        "matches": True,
    }
