"""Every catalog fixture is synthetic clean-room text."""

from __future__ import annotations

import pytest

from simpl_compiler.dataset.records import parse_records
from simpl_compiler.dataset.selectors import (
    ABSENT,
    AMBIGUOUS,
    DEFAULT_SELECTOR_FIELDS,
    DEFAULT_SELECTOR_SCHEMA,
    DISPOSITIONS,
    NONNEGATIVE_DOMAIN,
    OPCODE_DECLARATION,
    OPCODE_KIND,
    OUT_OF_RANGE_SPECIAL,
    PARAMETER_KIND,
    RESOLVED,
    SIGNED_DOMAIN,
    STANDARD_COMMAND_KIND,
    CompilerDeclarationField,
    CompilerKeyCensus,
    SelectorDataError,
    SelectorDispositionError,
    SelectorField,
    SelectorLibrary,
    SelectorSchema,
    SelectorValue,
    SelectorSchemaError,
    SpecialValue,
    SpecialValueProfile,
    UNAVAILABLE_GENERATIONS,
    UNBOUND_TABLE,
    ZERO_SENTINEL,
    census_compiler_keys,
    cross_check,
    declaration_domains_digest,
    is_compiler_like_key,
    verify_compiler_keys,
)
from simpl_compiler.dataset.snapshot import (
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
from simpl_compiler.dataset.tio import SymbolLibrary


RANGES = {
    INS_BASE_ROLE: (1, 20),
    OUTS_BASE_ROLE: (1, 10),
    PARM_BASE_ROLE: (1, 38),
    INS_G5_ROLE: (1, 22),
    OUTS_G5_ROLE: (1, 11),
    PARM_G5_ROLE: (1, 1019),
    INS_G6_ROLE: (1, 22),
    OUTS_G6_ROLE: (1, 11),
    PARM_G6_ROLE: (1, 1020),
}

SPECIALS = SpecialValueProfile(
    entries=(
        SpecialValue("parameter-base", 359, 1, OUT_OF_RANGE_SPECIAL),
        SpecialValue("parameter-g5", 0, 1, ZERO_SENTINEL),
    )
)


def _catalog(*records: bytes) -> bytes:
    header = b"[BEGIN]\r\nObjTp=Header\r\nRelVrs=9001\r\n[END]\r\n"
    return header + b"".join(records)


def _record(code: int, *fields: bytes) -> bytes:
    body = b"".join(field + b"\r\n" for field in fields)
    return b"[BEGIN]\r\nObjTp=Symbol\r\nCode=%d\r\n" % code + body + b"[END]\r\n"


def _library(source: bytes, *, specials: SpecialValueProfile = SPECIALS, **kwargs):
    return SelectorLibrary(
        SymbolLibrary(parse_records(source)),
        method_ranges=RANGES,
        specials=specials,
        **kwargs,
    )


def test_every_field_has_exactly_one_disposition() -> None:
    library = _library(
        _catalog(
            _record(
                1,
                b"CompilerCode=-279",
                b"CompilerParamCode=12",
                b"CompilerParamCode5=0",
                b"CompilerInput=3",
                b"CompilerStdCmd=613",
            ),
            _record(2),
        )
    )
    first, second = library.projections()

    assert first.values["opcode-base"].disposition == OPCODE_DECLARATION
    assert first.values["opcode-base"].value == -279
    assert first.values["parameter-base"].disposition == RESOLVED
    assert first.values["parameter-g5"].disposition == ZERO_SENTINEL
    assert first.values["input-base"].disposition == RESOLVED
    assert first.values["standard-command"].disposition == UNBOUND_TABLE
    assert first.values["opcode-g6"].disposition == ABSENT
    assert second.presence() == ()
    assert library.records_without_selector() == 1
    counts = library.disposition_counts()
    assert set(counts) == set(DISPOSITIONS)
    assert sum(counts.values()) == 2 * len(DEFAULT_SELECTOR_FIELDS)


def test_negative_values_are_never_normalized() -> None:
    library = _library(_catalog(_record(1, b"CompilerCode5=-317")))

    assert library.projections()[0].values["opcode-g5"].value == -317


def test_out_of_range_special_and_drift() -> None:
    library = _library(
        _catalog(_record(1, b"CompilerParamCode=359", b"CompilerParamCode5=0"))
    )
    assert (
        library.projections()[0].values["parameter-base"].disposition
        == OUT_OF_RANGE_SPECIAL
    )
    library.verify_specials()

    with pytest.raises(SelectorDispositionError, match="pinned special set"):
        _library(_catalog(_record(1, b"CompilerParamCode=360")))

    drifted = _library(
        _catalog(_record(1, b"CompilerParamCode=1")),
    )
    with pytest.raises(SelectorDispositionError, match="drifted"):
        drifted.verify_specials()


def test_zero_is_a_sentinel_only_where_pinned() -> None:
    with pytest.raises(SelectorDispositionError, match="pinned special set"):
        _library(_catalog(_record(1, b"CompilerParamCode6=0")))


def test_special_profile_rejects_inconsistent_entries() -> None:
    with pytest.raises(SelectorDispositionError):
        SpecialValue("parameter-g5", 0, 1, OUT_OF_RANGE_SPECIAL)
    with pytest.raises(SelectorDispositionError):
        SpecialValue("parameter-base", 5, 1, ZERO_SENTINEL)
    with pytest.raises(SelectorDispositionError):
        SpecialValue("parameter-base", 5, 1, RESOLVED)
    with pytest.raises(SelectorDispositionError):
        SpecialValueProfile(
            entries=(
                SpecialValue("parameter-base", 5, 1, OUT_OF_RANGE_SPECIAL),
                SpecialValue("parameter-base", 5, 2, OUT_OF_RANGE_SPECIAL),
            )
        )


def test_conflicting_repeats_are_ambiguous_not_a_tiebreak() -> None:
    library = _library(
        _catalog(_record(1, b"CompilerParamCode=2", b"CompilerParamCode=3"))
    )
    value = library.projections()[0].values["parameter-base"]

    assert value.disposition == AMBIGUOUS
    assert value.value is None


def test_identical_repeats_are_one_value() -> None:
    library = _library(
        _catalog(_record(1, b"CompilerParamCode=2", b"CompilerParamCode=2"))
    )

    assert library.projections()[0].values["parameter-base"].value == 2


def test_duplicate_public_codes_stay_in_physical_order_and_are_flagged() -> None:
    library = _library(
        _catalog(
            _record(5, b"CompilerParamCode=1"),
            _record(5, b"CompilerParamCode=2"),
        )
    )
    first, second = library.projections()

    assert (first.code, second.code) == (5, 5)
    assert first.code_ambiguous and second.code_ambiguous
    assert first.values["parameter-base"].value == 1
    assert second.values["parameter-base"].value == 2


def test_non_integer_and_out_of_domain_selectors_fail() -> None:
    with pytest.raises(SelectorDataError, match="non-integer"):
        _library(_catalog(_record(1, b"CompilerParamCode=abc")))
    with pytest.raises(SelectorDataError, match="outside its domain"):
        _library(_catalog(_record(1, b"CompilerParamCode=-1")))


def test_presence_combinations_and_digest() -> None:
    library = _library(
        _catalog(
            _record(1, b"CompilerCode=1"),
            _record(2, b"CompilerCode=2"),
            _record(3, b"CompilerCode=1", b"CompilerParamCode=1"),
            _record(4),
        )
    )

    assert len(library.presence_combinations()) == 3
    assert len(library.presence_combinations(("opcode-base",))) == 2
    assert len(library.presence_digest()) == 64
    assert library.presence_digest() != library.presence_digest(("opcode-base",))
    with pytest.raises(SelectorSchemaError):
        library.presence_combinations(("nope",))


def test_generation_seven_is_explicitly_unavailable() -> None:
    assert UNAVAILABLE_GENERATIONS == ("7",)
    assert DEFAULT_SELECTOR_SCHEMA.available_generation("6") is True
    assert DEFAULT_SELECTOR_SCHEMA.available_generation("7") is False
    with pytest.raises(SelectorSchemaError):
        DEFAULT_SELECTOR_SCHEMA.available_generation("8")
    assert not [
        entry for entry in DEFAULT_SELECTOR_FIELDS if entry.generation == "7"
    ]


def test_alternative_fallback_chains_are_recorded_never_chosen() -> None:
    library = _library(
        _catalog(
            _record(1, b"CompilerParamCode=4", b"CompilerParamCode5=0"),
            _record(2, b"CompilerParamCode=4"),
        )
    )
    ambiguous, single = library.projections()

    alternatives = library.parameter_fallback_alternatives(ambiguous)
    assert len(alternatives) == 2
    assert ("base",) in alternatives
    assert library.parameter_fallback_alternatives(single) == (("base",),)
    assert library.ambiguous_fallback_records() == 1


def test_non_selector_declarations_get_their_own_domains() -> None:
    library = _library(
        _catalog(
            _record(1, b"CompilerTimePrecision=Some_Precision"),
            _record(2, b"CompilerTimePrecision=Some_Precision"),
            _record(3, b"CompilerMultNVRAM3=1"),
        )
    )
    declarations = library.declarations()

    assert declarations["time-precision"].occurrences == 2
    assert declarations["time-precision"].distinct == 1
    assert len(declarations["time-precision"].sha256) == 64
    assert "time-precision" not in library.projections()[0].values


def test_declaration_domains_digest_pins_identity_count_and_value_digest() -> None:
    library = _library(
        _catalog(
            _record(1, b"CompilerTimePrecision=Some_Precision"),
            _record(2, b"CompilerTimePrecision=Some_Precision"),
            _record(3, b"CompilerMultNVRAM3=1"),
        )
    )
    digest = library.declarations_sha256()
    assert len(digest) == 64
    assert digest == declaration_domains_digest(library.declarations())
    assert digest == library.report()["declarations_sha256"]

    other = _library(
        _catalog(_record(1, b"CompilerTimePrecision=Some_Precision"))
    )
    assert other.declarations_sha256() != digest

    reclassified = _library(
        _catalog(
            _record(1, b"CompilerTimePrecision=Some_Precision"),
            _record(2, b"CompilerTimePrecision=Other_Precision"),
            _record(3, b"CompilerMultNVRAM3=1"),
        )
    )
    assert reclassified.declarations_sha256() != digest


def test_reduced_library_cross_check_matches_and_detects_drift() -> None:
    source = _catalog(
        _record(1, b"CompilerParamCode=4"), _record(2, b"CompilerCode=-5")
    )
    primary = _library(source)
    reduced = _library(source)

    result = cross_check(primary, reduced)
    assert result["matches"] is True
    assert result["records"] == 2
    assert result["projection_sha256"] == primary.projection_digest()

    other = _library(
        _catalog(_record(1, b"CompilerParamCode=5"), _record(2, b"CompilerCode=-5"))
    )
    with pytest.raises(SelectorDataError, match="disagrees at physical record"):
        cross_check(primary, other)
    shorter = _library(_catalog(_record(1, b"CompilerParamCode=4")))
    with pytest.raises(SelectorDataError, match="different number of records"):
        cross_check(primary, shorter)


def test_schema_validation_is_strict() -> None:
    with pytest.raises(SelectorSchemaError, match="selector kind"):
        SelectorField("x", "X", "made-up", "base", SIGNED_DOMAIN)
    with pytest.raises(SelectorSchemaError, match="generation"):
        SelectorField("x", "X", OPCODE_KIND, "9", SIGNED_DOMAIN)
    with pytest.raises(SelectorSchemaError, match="domain"):
        SelectorField("x", "X", OPCODE_KIND, "base", "float")
    with pytest.raises(SelectorSchemaError, match="no CFG method table"):
        SelectorField("x", "X", OPCODE_KIND, "base", SIGNED_DOMAIN, PARM_G6_ROLE)
    with pytest.raises(SelectorSchemaError, match="framing character"):
        SelectorField("x", "X=Y", OPCODE_KIND, "base", SIGNED_DOMAIN)
    with pytest.raises(SelectorSchemaError, match="repeats"):
        SelectorSchema(
            fields=(
                SelectorField("x", "X", OPCODE_KIND, "base", SIGNED_DOMAIN),
                SelectorField("x", "Y", OPCODE_KIND, "5", SIGNED_DOMAIN),
            )
        )
    with pytest.raises(SelectorSchemaError, match="at least one field"):
        SelectorSchema(fields=())
    with pytest.raises(SelectorSchemaError, match="no selector field"):
        DEFAULT_SELECTOR_SCHEMA.field("nope")


def test_projection_requires_ranges_for_every_bound_field() -> None:
    with pytest.raises(SelectorSchemaError, match="needs method ranges"):
        SelectorLibrary(
            SymbolLibrary(parse_records(_catalog(_record(1)))),
            method_ranges={},
            specials=SPECIALS,
        )


def test_selector_value_invariants() -> None:
    with pytest.raises(SelectorDispositionError):
        SelectorValue("x", 1, "made-up")
    with pytest.raises(SelectorDispositionError):
        SelectorValue("x", 1, ABSENT)
    with pytest.raises(SelectorDispositionError):
        SelectorValue("x", None, RESOLVED)


def test_report_is_counts_and_digests_only() -> None:
    library = _library(_catalog(_record(1, b"CompilerParamCode=4")))
    report = library.report()

    assert report["records"] == 1
    assert report["fields"] == len(DEFAULT_SELECTOR_FIELDS)
    assert report["unavailable_generations"] == ["7"]
    assert set(report["dispositions"]) == set(DISPOSITIONS)
    assert len(report["projection_sha256"]) == 64


_MINI_SCHEMA = SelectorSchema(
    fields=(SelectorField("mini-opcode", "CompilerMiniCode", OPCODE_KIND, "base", SIGNED_DOMAIN),),
    declarations=(CompilerDeclarationField("mini-declaration", "CompilerMiniFlag"),),
)


def _symbol_records(source: bytes):
    return [symbol.record for symbol in SymbolLibrary(parse_records(source)).symbols()]


def test_is_compiler_like_key_matches_the_documented_families() -> None:
    assert is_compiler_like_key("CompilerCode")
    assert is_compiler_like_key("compilercode")
    assert is_compiler_like_key("StubCompilerCode5")
    assert is_compiler_like_key("RelocatedCompilerParamCode6")
    assert is_compiler_like_key("CompilerBrandNewField")
    assert not is_compiler_like_key("NotCompilerAnything")
    assert not is_compiler_like_key("Code")


def test_compiler_key_census_pins_modeled_counts_and_digest() -> None:
    records = _symbol_records(
        _catalog(
            _record(1, b"CompilerMiniCode=5", b"CompilerMiniFlag=A"),
            _record(2, b"CompilerMiniCode=6", b"CompilerMiniFlag=A"),
        )
    )
    census = census_compiler_keys(records, schema=_MINI_SCHEMA)

    assert census.modeled_distinct == 2
    assert census.modeled_occurrences == 4
    assert census.residual_distinct == 0
    assert census.residual_occurrences == 0
    verify_compiler_keys(census, census)


def test_compiler_key_census_requires_every_schema_key_to_occur() -> None:
    records = _symbol_records(_catalog(_record(1, b"CompilerMiniCode=5")))

    with pytest.raises(SelectorDataError, match="missing 1 of 2"):
        census_compiler_keys(records, schema=_MINI_SCHEMA)


def test_compiler_key_census_detects_a_previously_unseen_compiler_like_key() -> None:
    baseline_records = _symbol_records(
        _catalog(_record(1, b"CompilerMiniCode=5", b"CompilerMiniFlag=A"))
    )
    baseline = census_compiler_keys(baseline_records, schema=_MINI_SCHEMA)
    verify_compiler_keys(baseline, baseline)

    injected_records = _symbol_records(
        _catalog(
            _record(
                1,
                b"CompilerMiniCode=5",
                b"CompilerMiniFlag=A",
                b"CompilerNeverBeforeSeen=1",
            )
        )
    )
    injected = census_compiler_keys(injected_records, schema=_MINI_SCHEMA)

    assert injected.residual_distinct == 1
    assert injected.residual_occurrences == 1
    with pytest.raises(SelectorDataError, match="residual"):
        verify_compiler_keys(injected, baseline)


def test_compiler_key_census_drift_is_reported_per_field() -> None:
    base = CompilerKeyCensus(
        modeled_distinct=2,
        modeled_occurrences=4,
        modeled_sha256="a" * 64,
        residual_distinct=0,
        residual_occurrences=0,
        residual_sha256="b" * 64,
    )
    verify_compiler_keys(base, base)

    with pytest.raises(SelectorDataError, match="modeled distinct"):
        verify_compiler_keys(
            CompilerKeyCensus(1, 4, "a" * 64, 0, 0, "b" * 64), base
        )
    with pytest.raises(SelectorDataError, match="modeled occurrence"):
        verify_compiler_keys(
            CompilerKeyCensus(2, 5, "a" * 64, 0, 0, "b" * 64), base
        )
    with pytest.raises(SelectorDataError, match="modeled digest"):
        verify_compiler_keys(
            CompilerKeyCensus(2, 4, "c" * 64, 0, 0, "b" * 64), base
        )
    with pytest.raises(SelectorDataError, match="residual distinct"):
        verify_compiler_keys(
            CompilerKeyCensus(2, 4, "a" * 64, 1, 0, "b" * 64), base
        )
    with pytest.raises(SelectorDataError, match="residual occurrence"):
        verify_compiler_keys(
            CompilerKeyCensus(2, 4, "a" * 64, 0, 1, "b" * 64), base
        )
    with pytest.raises(SelectorDataError, match="residual digest"):
        verify_compiler_keys(
            CompilerKeyCensus(2, 4, "a" * 64, 0, 0, "d" * 64), base
        )


def test_compiler_key_census_validates_its_own_fields() -> None:
    with pytest.raises(SelectorSchemaError):
        CompilerKeyCensus(-1, 0, "a" * 64, 0, 0, "b" * 64)
    with pytest.raises(SelectorSchemaError):
        CompilerKeyCensus(0, 0, "short", 0, 0, "b" * 64)


def test_selector_library_computes_its_own_compiler_key_census() -> None:
    library = _library(
        _catalog(_record(1, b"CompilerCode=1", b"CompilerParamCode=1")),
    )
    with pytest.raises(SelectorDataError, match="missing"):
        library.compiler_key_census()


def test_the_eighteen_evidenced_fields_split_by_kind() -> None:
    kinds: dict[str, int] = {}
    for entry in DEFAULT_SELECTOR_FIELDS:
        kinds[entry.kind] = kinds.get(entry.kind, 0) + 1

    assert len(DEFAULT_SELECTOR_FIELDS) == 18
    assert kinds[OPCODE_KIND] == 3
    assert kinds[PARAMETER_KIND] == 3
    assert kinds[STANDARD_COMMAND_KIND] == 1
    assert sum(
        1 for entry in DEFAULT_SELECTOR_FIELDS if entry.domain == NONNEGATIVE_DOMAIN
    ) == 13
    assert len(DEFAULT_SELECTOR_SCHEMA.declarations) == 2
