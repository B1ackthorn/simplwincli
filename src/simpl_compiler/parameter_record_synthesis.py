from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import re
from types import MappingProxyType
from typing import Mapping

from simpl_compiler.data_errors import DatasetError


Shape = tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]
Key = tuple[int, Shape]

_RECORD_HEADER_BYTES = 16
_MAGNITUDE_CEILING_U32 = 1 << 24
_MAGNITUDE_CEILING_U16 = 1 << 8
_PARAM_TEXT_RE = re.compile(r"^(-)?([0-9]*)(?:\.([0-9]+))?([A-Za-z%]+)$")


class ParameterSynthesisError(DatasetError):
    """Base class for every counted-parameter synthesis refusal."""


class ParameterCatalogError(ParameterSynthesisError):
    """The supplied catalog is empty or internally inconsistent."""


class ParameterScopeError(ParameterSynthesisError):
    """A request is outside the exact catalog-admitted cells."""


class ParameterSourceError(ParameterSynthesisError):
    """A source fact is malformed, missing, or inconsistent."""


class ParameterAmbiguityError(ParameterSynthesisError):
    """A source value is outside the catalog's evidence-backed grammar."""


class ParameterLimitError(ParameterSynthesisError):
    """A bounded resource or magnitude ceiling was breached."""


@dataclass(frozen=True, slots=True)
class ParameterSynthesisLimits:
    max_catalog_bytes: int = 64 * 1024
    max_catalog_rows: int = 64
    max_json_nodes: int = 20_000
    max_json_depth: int = 16
    max_string_bytes: int = 4096
    max_signum: int = 0xFFFFFFFF
    max_record_bytes: int = 4096
    max_param_text_bytes: int = 64
    max_parameter_integral_digits: int = 18
    max_parameter_fractional_digits: int = 18

    def __post_init__(self) -> None:
        for field_name in self.__slots__:
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ParameterLimitError(
                    f"limit {field_name} must be a positive integer"
                )


DEFAULT_PARAMETER_SYNTHESIS_LIMITS = ParameterSynthesisLimits()


@dataclass(frozen=True, slots=True)
class ParameterTransform:
    suffix: str
    scale_numerator: int
    scale_denominator: int
    rounding: str
    rule_digest: str
    allowed_encoded_values: frozenset[int] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.suffix, str) or not self.suffix:
            raise ParameterCatalogError("parameter transform suffix is empty")
        if (
            isinstance(self.scale_numerator, bool)
            or not isinstance(self.scale_numerator, int)
            or self.scale_numerator <= 0
            or isinstance(self.scale_denominator, bool)
            or not isinstance(self.scale_denominator, int)
            or self.scale_denominator <= 0
        ):
            raise ParameterCatalogError("parameter transform scale is invalid")
        if self.rounding != "exact-integer-only":
            raise ParameterCatalogError(
                "parameter transform rounding rule is unsupported"
            )
        if not re.fullmatch(r"[0-9a-f]{64}", self.rule_digest):
            raise ParameterCatalogError(
                "parameter transform rule identity is malformed"
            )
        if self.allowed_encoded_values is not None:
            if not isinstance(self.allowed_encoded_values, frozenset) or not all(
                isinstance(value, int)
                and not isinstance(value, bool)
                and 0 <= value <= 0xFFFFFFFF
                for value in self.allowed_encoded_values
            ):
                raise ParameterCatalogError(
                    "parameter transform value allowlist is malformed"
                )

    def apply(self, declared: Fraction) -> int:
        scaled = declared * Fraction(self.scale_numerator, self.scale_denominator)
        if scaled.denominator != 1:
            raise ParameterAmbiguityError(
                "declared parameter does not resolve to an exact encoded integer"
            )
        encoded = scaled.numerator
        if not 0 <= encoded <= 0xFFFFFFFF:
            raise ParameterLimitError(
                "encoded parameter value is outside its bounded u32 domain"
            )
        if (
            self.allowed_encoded_values is not None
            and encoded not in self.allowed_encoded_values
        ):
            raise ParameterAmbiguityError(
                "encoded parameter value is outside the witnessed allowlist"
            )
        return encoded


@dataclass(frozen=True, slots=True)
class ParameterProfileRow:
    family_code: int
    shape: Shape
    input_pin_order: tuple[int, ...]
    output_pin_order: tuple[int, ...]
    kind_value: int
    field_type_ids: tuple[int, ...]
    trailing_input_words: tuple[int, ...]
    transforms: Mapping[str, ParameterTransform]
    name_length_min_units: int
    name_length_max_units: int
    name_codepoint_min: int
    name_codepoint_max: int
    discovery_observations: int
    holdout_observations: int
    evidence_identities: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "transforms", MappingProxyType(dict(self.transforms)))

    @property
    def hidden_input_word_count(self) -> int:
        return len(self.trailing_input_words)


@dataclass(frozen=True, slots=True)
class ParameterSourceFacts:
    name: str = field(repr=False)
    input_pins: Mapping[int, int] = field(repr=False)
    output_pins: Mapping[int, int] = field(repr=False)
    signum_by_handle: Mapping[int, int] = field(repr=False)
    param_text: Mapping[int, str] = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ParameterSourceError(
                "a source record name must be a non-empty string"
            )
        for label, pins in (
            ("input_pins", self.input_pins),
            ("output_pins", self.output_pins),
        ):
            if not isinstance(pins, Mapping) or not pins:
                raise ParameterSourceError(
                    f"source {label} must be a non-empty mapping"
                )
            for pin, handle in pins.items():
                if isinstance(pin, bool) or not isinstance(pin, int) or pin < 1:
                    raise ParameterSourceError(
                        f"source {label} declares a non-positive pin"
                    )
                if isinstance(handle, bool) or not isinstance(handle, int):
                    raise ParameterSourceError(
                        f"source {label} declares a non-integer handle"
                    )
        if not isinstance(self.signum_by_handle, Mapping):
            raise ParameterSourceError("source signum_by_handle must be a mapping")
        if not isinstance(self.param_text, Mapping) or not self.param_text:
            raise ParameterSourceError("source param_text must be a non-empty mapping")
        raw_ordinals = list(self.param_text)
        if any(
            isinstance(ordinal, bool) or not isinstance(ordinal, int)
            for ordinal in raw_ordinals
        ):
            raise ParameterSourceError(
                "source param_text ordinals must be contiguous from 1"
            )
        ordinals = sorted(raw_ordinals)
        if ordinals != list(range(1, len(ordinals) + 1)) or not all(
            isinstance(text, str) for text in self.param_text.values()
        ):
            raise ParameterSourceError(
                "source param_text ordinals must be contiguous from 1"
            )
        object.__setattr__(self, "input_pins", MappingProxyType(dict(self.input_pins)))
        object.__setattr__(
            self, "output_pins", MappingProxyType(dict(self.output_pins))
        )
        object.__setattr__(
            self, "signum_by_handle", MappingProxyType(dict(self.signum_by_handle))
        )
        object.__setattr__(self, "param_text", MappingProxyType(dict(self.param_text)))


def parse_parameter_text(
    text: str,
    *,
    limits: ParameterSynthesisLimits = DEFAULT_PARAMETER_SYNTHESIS_LIMITS,
) -> tuple[str, Fraction]:
    if len(text.encode("utf-8")) > limits.max_param_text_bytes:
        raise ParameterSourceError(
            "declared parameter text exceeds its bounded byte ceiling"
        )
    match = _PARAM_TEXT_RE.fullmatch(text)
    if match is None:
        raise ParameterSourceError(
            "declared parameter text is not a recognized decimal-and-suffix form"
        )
    sign_text, int_text, frac_text, suffix_text = match.groups()
    int_text = int_text or ""
    frac_text = frac_text or ""
    if not int_text and not frac_text:
        raise ParameterSourceError("declared parameter text has no digits")
    if (
        len(int_text) > limits.max_parameter_integral_digits
        or len(frac_text) > limits.max_parameter_fractional_digits
    ):
        raise ParameterLimitError(
            "declared parameter text exceeds its bounded digit ceiling"
        )
    magnitude = Fraction(
        int(int_text or "0") * (10 ** len(frac_text)) + int(frac_text or "0"),
        10 ** len(frac_text),
    )
    return suffix_text, -magnitude if sign_text == "-" else magnitude


def encode_parameter_values(
    row: ParameterProfileRow,
    param_text: Mapping[int, str],
    *,
    limits: ParameterSynthesisLimits = DEFAULT_PARAMETER_SYNTHESIS_LIMITS,
) -> tuple[int, ...]:
    ordinals = list(param_text)
    if (
        any(
            isinstance(ordinal, bool) or not isinstance(ordinal, int)
            for ordinal in ordinals
        )
        or sorted(ordinals) != list(row.shape[2])
        or not all(isinstance(text, str) for text in param_text.values())
    ):
        raise ParameterSourceError(
            "declared parameter ordinals do not match the catalog-declared set exactly"
        )
    encoded: list[int] = []
    for ordinal in row.shape[2]:
        suffix, declared = parse_parameter_text(param_text[ordinal], limits=limits)
        transform = row.transforms.get(suffix)
        if transform is None:
            raise ParameterAmbiguityError(
                "declared parameter suffix is outside this row's proven set"
            )
        encoded.append(transform.apply(declared))
    return tuple(encoded)


def _resolve_region_signums(
    pins: Mapping[int, int],
    order: tuple[int, ...],
    signum_by_handle: Mapping[int, int],
    *,
    limits: ParameterSynthesisLimits,
) -> tuple[int, ...]:
    signums: list[int] = []
    for pin in order:
        handle = pins.get(pin)
        if handle is None or handle not in signum_by_handle:
            raise ParameterSourceError("a connected pin has no allocated signum")
        signum = signum_by_handle[handle]
        if (
            isinstance(signum, bool)
            or not isinstance(signum, int)
            or not 0 <= signum <= limits.max_signum
        ):
            raise ParameterSourceError(
                "an allocated signum is not a valid bounded integer"
            )
        signums.append(signum)
    return tuple(signums)


def _pooled_name_domain(
    catalog: Mapping[Key, ParameterProfileRow],
) -> tuple[int, int, int, int]:
    if not catalog:
        raise ParameterCatalogError("the catalog admits no profile rows")
    return (
        min(row.name_length_min_units for row in catalog.values()),
        max(row.name_length_max_units for row in catalog.values()),
        min(row.name_codepoint_min for row in catalog.values()),
        max(row.name_codepoint_max for row in catalog.values()),
    )


def synthesize_parameter_record(
    family_code: int,
    shape: Shape,
    *,
    source: ParameterSourceFacts,
    catalog: Mapping[Key, ParameterProfileRow],
    limits: ParameterSynthesisLimits = DEFAULT_PARAMETER_SYNTHESIS_LIMITS,
) -> bytes:
    if not catalog:
        raise ParameterCatalogError("the catalog admits no profile rows")
    row = catalog.get((family_code, shape))
    if row is None:
        raise ParameterScopeError(
            "the requested family/shape is outside the catalog-admitted cells"
        )
    if set(source.input_pins) != set(row.input_pin_order) or len(
        source.input_pins
    ) != len(row.input_pin_order):
        raise ParameterSourceError(
            "the connected input pins do not match the catalog-declared set exactly"
        )
    if set(source.output_pins) != set(row.output_pin_order) or len(
        source.output_pins
    ) != len(row.output_pin_order):
        raise ParameterSourceError(
            "the connected output pins do not match the catalog-declared set exactly"
        )

    output_signums = _resolve_region_signums(
        source.output_pins,
        row.output_pin_order,
        source.signum_by_handle,
        limits=limits,
    )
    input_signums = _resolve_region_signums(
        source.input_pins,
        row.input_pin_order,
        source.signum_by_handle,
        limits=limits,
    )
    value_words = encode_parameter_values(row, source.param_text, limits=limits)

    try:
        name_payload = source.name.encode("utf-16le")
    except UnicodeEncodeError:
        raise ParameterSourceError(
            "the record name is not encodable as UTF-16LE"
        ) from None
    name_item_size = 2 + len(name_payload)
    if not 0 <= name_item_size < _MAGNITUDE_CEILING_U16:
        raise ParameterLimitError(
            "the name field size exceeds its observed-domain magnitude ceiling"
        )
    name_min, name_max, codepoint_min, codepoint_max = _pooled_name_domain(catalog)
    name_units = len(name_payload) // 2
    if not name_min <= name_units <= name_max:
        raise ParameterAmbiguityError(
            "the record name length is outside the observed evidence magnitude"
        )
    if any(not codepoint_min <= ord(char) <= codepoint_max for char in source.name):
        raise ParameterAmbiguityError(
            "the record name uses a codepoint outside the observed evidence range"
        )

    name_field = (
        name_item_size.to_bytes(2, "little")
        + row.field_type_ids[0].to_bytes(2, "little")
        + name_payload
    )
    marker_field = (
        (6).to_bytes(2, "little")
        + row.field_type_ids[1].to_bytes(2, "little")
        + len(value_words).to_bytes(4, "little")
    )
    try:
        value_fields = b"".join(
            (6).to_bytes(2, "little")
            + field_type.to_bytes(2, "little")
            + word.to_bytes(4, "little")
            for field_type, word in zip(row.field_type_ids[2:], value_words)
        )
        extra1 = b"".join(value.to_bytes(4, "little") for value in output_signums)
        extra2 = b"".join(
            value.to_bytes(4, "little")
            for value in input_signums + row.trailing_input_words
        )
    except OverflowError:
        raise ParameterLimitError(
            "a resolved signum or parameter value exceeds its bounded ceiling"
        ) from None

    field_bytes = name_field + marker_field + value_fields
    field_end_offset = _RECORD_HEADER_BYTES + len(field_bytes)
    extra2_offset = field_end_offset + len(extra1)
    total_size = extra2_offset + len(extra2)
    for value in (total_size, extra2_offset, field_end_offset):
        if not 0 <= value < _MAGNITUDE_CEILING_U32:
            raise ParameterLimitError(
                "a header offset exceeds its observed-domain magnitude ceiling"
            )
    if not -(2**31) <= row.kind_value < _MAGNITUDE_CEILING_U32:
        raise ParameterLimitError(
            "the record kind exceeds its observed-domain magnitude ceiling"
        )

    header = (
        total_size.to_bytes(4, "little")
        + row.kind_value.to_bytes(4, "little", signed=True)
        + extra2_offset.to_bytes(4, "little")
        + field_end_offset.to_bytes(4, "little")
    )
    record_bytes = header + field_bytes + extra1 + extra2
    if len(record_bytes) > limits.max_record_bytes:
        raise ParameterLimitError(
            "the synthesized record exceeds its bounded byte ceiling"
        )
    if len(record_bytes) != total_size:
        raise ParameterSynthesisError(
            "internal invariant: the encoded length disagrees with its own header"
        )
    return record_bytes
