"""Share catalog-driven record framing without pulling comparison readers into product builds."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from simpl_compiler.data_errors import DatasetError


class S10Error(DatasetError):
    """Base class for every record-synthesis refusal."""


class S10ScopeError(S10Error):
    """A request names a family/shape outside the exact catalog-admitted cells."""


class S10CatalogError(S10Error):
    """The supplied catalog is unusable, empty, or internally inconsistent."""


class S10SourceError(S10Error):
    """A program-instance source fact is missing, malformed, or does not match."""


class S10AmbiguityError(S10Error):
    """A value falls outside the observed evidence magnitude, never guessed."""


class S10LimitError(S10Error):
    """An independently enforced resource or magnitude ceiling was breached."""


Shape = tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]
Key = tuple[int, Shape]

NAME_FIELD_TYPE = 4
_RECORD_HEADER_BYTES = 16
_FIELD_HEADER_BYTES = 4
# Observed-magnitude ceilings, not a byte-order proof; larger values are refused.
_MAGNITUDE_CEILING_U32 = 1 << 24
_MAGNITUDE_CEILING_U16 = 1 << 8


@dataclass(frozen=True, slots=True)
class SynthesisLimits:
    max_catalog_bytes: int = 64 * 1024
    max_catalog_rows: int = 64
    max_json_nodes: int = 20_000
    max_json_depth: int = 16
    max_string_bytes: int = 4096
    max_evidence_identities_per_row: int = 64
    max_signum: int = 0xFFFFFFFF
    max_record_bytes: int = 4096
    max_program_bytes: int = 1 << 20

    def __post_init__(self) -> None:
        for field_name in self.__slots__:
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise S10LimitError(f"limit {field_name} must be a positive integer")


DEFAULT_SYNTHESIS_LIMITS = SynthesisLimits()


@dataclass(frozen=True, slots=True)
class ProfileRow:
    family_code: int
    shape: Shape
    input_pin_order: tuple[int, ...]
    output_pin_order: tuple[int, ...]
    kind_value: int
    kind_magnitude_ceiling: int
    name_length_min_units: int
    name_length_max_units: int
    name_codepoint_min: int
    name_codepoint_max: int


@dataclass(frozen=True, slots=True)
class SourceFacts:
    name: str = field(repr=False)
    input_pins: Mapping[int, int] = field(repr=False)
    output_pins: Mapping[int, int] = field(repr=False)
    signum_by_handle: Mapping[int, int] = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise S10SourceError("a source record name must be a non-empty string")
        for label, pins in (("input_pins", self.input_pins), ("output_pins", self.output_pins)):
            if not isinstance(pins, Mapping) or not pins:
                raise S10SourceError(f"source {label} must be a non-empty mapping")
            for pin, handle in pins.items():
                if isinstance(pin, bool) or not isinstance(pin, int) or pin < 1:
                    raise S10SourceError(f"source {label} declares a non-positive pin")
                if isinstance(handle, bool) or not isinstance(handle, int):
                    raise S10SourceError(f"source {label} declares a non-integer handle")
        if not isinstance(self.signum_by_handle, Mapping):
            raise S10SourceError("source signum_by_handle must be a mapping")
        object.__setattr__(self, "input_pins", MappingProxyType(dict(self.input_pins)))
        object.__setattr__(self, "output_pins", MappingProxyType(dict(self.output_pins)))
        object.__setattr__(
            self, "signum_by_handle", MappingProxyType(dict(self.signum_by_handle))
        )


def _pooled_name_domain(catalog: Mapping[Key, ProfileRow]) -> tuple[int, int, int, int]:
    """Pool name bounds across admitted rows because the name reflects the program position, independent of arity."""

    if not catalog:
        raise S10CatalogError("the catalog admits no profile rows")
    return (
        min(row.name_length_min_units for row in catalog.values()),
        max(row.name_length_max_units for row in catalog.values()),
        min(row.name_codepoint_min for row in catalog.values()),
        max(row.name_codepoint_max for row in catalog.values()),
    )


def _resolve_region_signums(
    pins: Mapping[int, int],
    order: tuple[int, ...],
    signum_by_handle: Mapping[int, int],
    *,
    limits: SynthesisLimits,
) -> tuple[int, ...]:
    signums: list[int] = []
    for pin in order:
        handle = pins[pin]
        if handle not in signum_by_handle:
            raise S10SourceError("a connected pin has no allocated signum")
        signum = signum_by_handle[handle]
        if isinstance(signum, bool) or not isinstance(signum, int):
            raise S10SourceError("an allocated signum is not an integer")
        if not 0 <= signum <= limits.max_signum:
            raise S10LimitError("a resolved signum is outside its bounded ceiling")
        signums.append(signum)
    return tuple(signums)


def synthesize_profile_record(
    family_code: int,
    shape: Shape,
    *,
    source: SourceFacts,
    catalog: Mapping[Key, ProfileRow],
    limits: SynthesisLimits = DEFAULT_SYNTHESIS_LIMITS,
) -> bytes:
    """Only the exact catalog row determines the record kind and serialized pin order."""

    if not catalog:
        raise S10CatalogError("the catalog admits no profile rows")

    key: Key = (family_code, shape)
    row = catalog.get(key)
    if row is None:
        raise S10ScopeError("the requested family/shape is outside the catalog-admitted cells")

    if set(source.input_pins) != set(row.input_pin_order) or len(source.input_pins) != len(
        row.input_pin_order
    ):
        raise S10SourceError(
            "the connected input pins do not match the catalog-declared input set exactly"
        )
    if set(source.output_pins) != set(row.output_pin_order) or len(source.output_pins) != len(
        row.output_pin_order
    ):
        raise S10SourceError(
            "the connected output pins do not match the catalog-declared output set exactly"
        )

    output_signums = _resolve_region_signums(
        source.output_pins, row.output_pin_order, source.signum_by_handle, limits=limits
    )
    input_signums = _resolve_region_signums(
        source.input_pins, row.input_pin_order, source.signum_by_handle, limits=limits
    )

    name_min, name_max, cp_min, cp_max = _pooled_name_domain(catalog)
    try:
        payload = source.name.encode("utf-16le")
    except UnicodeEncodeError:
        # from None: the codec error's repr would leak the rejected name.
        raise S10SourceError("the record name is not encodable as UTF-16LE") from None
    name_units = len(payload) // 2
    if not name_min <= name_units <= name_max:
        raise S10AmbiguityError("the record name length is outside the observed evidence magnitude")
    if any(not cp_min <= ord(ch) <= cp_max for ch in source.name):
        raise S10AmbiguityError(
            "the record name uses a codepoint outside the observed evidence range"
        )

    # The stored size counts the 2-byte type_id and the payload, not the size field itself.
    item_size = 2 + len(payload)
    if not 0 <= item_size < _MAGNITUDE_CEILING_U16:
        raise S10LimitError("the name field size exceeds its observed-domain magnitude ceiling")
    if not 0 <= NAME_FIELD_TYPE < _MAGNITUDE_CEILING_U16:
        raise S10LimitError("the name field type exceeds its observed-domain magnitude ceiling")

    field_end_offset = _RECORD_HEADER_BYTES + _FIELD_HEADER_BYTES + len(payload)
    extra2_offset = field_end_offset + 4 * len(output_signums)
    total_size = extra2_offset + 4 * len(input_signums)
    for value in (total_size, extra2_offset, field_end_offset):
        if not 0 <= value < _MAGNITUDE_CEILING_U32:
            raise S10LimitError("a header offset exceeds its observed-domain magnitude ceiling")

    record_kind = row.kind_value
    if not -(2**31) <= record_kind < _MAGNITUDE_CEILING_U32:
        raise S10LimitError("the record kind exceeds its observed-domain magnitude ceiling")

    header = (
        total_size.to_bytes(4, "little")
        + record_kind.to_bytes(4, "little", signed=True)
        + extra2_offset.to_bytes(4, "little")
        + field_end_offset.to_bytes(4, "little")
    )
    field_bytes = (
        item_size.to_bytes(2, "little") + NAME_FIELD_TYPE.to_bytes(2, "little") + payload
    )
    extra1 = b"".join(value.to_bytes(4, "little") for value in output_signums)
    extra2 = b"".join(value.to_bytes(4, "little") for value in input_signums)
    record_bytes = header + field_bytes + extra1 + extra2

    if len(record_bytes) > limits.max_record_bytes:
        raise S10LimitError("the synthesized record exceeds its bounded byte ceiling")
    if len(record_bytes) != total_size:
        raise S10Error("internal invariant: the encoded length disagrees with its own header")
    return record_bytes
