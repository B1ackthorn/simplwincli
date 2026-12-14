"""Every catalog here is synthetic, with invented names, codes and selector values; only the anomaly shapes are real."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from simplwin_assets.models import AssetRef, AssetSnapshot
from simplwin_assets.store import AssetStore

from simpl_compiler.dataset.records import RecordAccessError, parse_records
from simpl_compiler.dataset.snapshot import (
    IODEV_ROLE,
    SYMLIB2_ROLE,
    SYMLIB_ROLE,
    DatasetSnapshot,
)
from simpl_compiler.dataset.tio import (
    BASE_GENERATION,
    DEFAULT_TIO_SCHEMA,
    GENERATIONS,
    TIO_DATASET_REPORT_FIELDS,
    TIO_DEVICES_REPORT_FIELDS,
    TIO_SYMBOLS_REPORT_FIELDS,
    Cardinality,
    CardinalityKeys,
    DeviceInventory,
    SymbolLibrary,
    TioAmbiguityError,
    TioDataError,
    TioDataset,
    TioSchema,
    TioSchemaError,
    consensus_text,
    find_signature,
    object_type_census,
)


ROOT = Path(__file__).parents[3]

SCHEMA = TioSchema(
    cardinality_keys={
        "variable-input": CardinalityKeys(maximum="MaxVariableInputs"),
        "digital-input": CardinalityKeys(
            fixed="FixedDigIn", minimum="MinDigIn", maximum="MaxDigIn"
        ),
    },
    cue_keys={"digital-input": "DigInCue", "digital-output": "DigOutCue"},
    signal_type_keys={"digital-input": "DigInType"},
)


def _document(*lines: str):
    return parse_records(("\r\n".join(lines) + "\r\n").encode("cp1252"))


HEADER = ("[BEGIN]", "ObjTp=Header", "RelVrs=9001", "[END]")

SYMLIB_LINES = (
    "[BEGIN]",
    "ObjTp=Widget",
    "Code=11",
    "Name=WIDGET-A",
    "SmplCName=WidgetA",
    "CompilerCode=41",
    "[END]",
    *HEADER,
    "[BEGIN]",
    "ObjTp=Symbol",
    "Code=4",
    "Name=SYN-NOR",
    "SmplCName=SynNor",
    "CompilerCode=3",
    "CompilerCode5=13",
    "CompilerCode6=23",
    "CompilerParamCode=0",
    "MaxVariableInputs=999",
    "FixedDigIn=2",
    "MinDigIn=1",
    "MaxDigIn=5",
    "DigInCue=in a",
    "DigInCue=in b",
    "DigOutCue=out",
    "DigInType=digital",
    "[END]",
    "[BEGIN]",
    "ObjTp=Symbol",
    "Code=205",
    "Name=SYN-NOT",
    "CompilerCode=3",
    "[END]",
)

IODEV_LINES = (
    *HEADER,
    "[BEGIN]",
    "ObjTp=IoDevice",
    "SymbolCode=4",
    "SymbolCode=205",
    "[END]",
    "[BEGIN]",
    "ObjTp=IoDevice",
    "SymbolCode=4",
    "SymbolCode5=777",
    "[END]",
)

DUPLICATE_LINES = (
    *HEADER,
    "[BEGIN]",
    "ObjTp=Symbol",
    "Code=4",
    "Name=SYN-FIRST",
    "CompilerCode=3",
    "[END]",
    "[BEGIN]",
    "ObjTp=Symbol",
    "Code=4",
    "Name=SYN-SECOND",
    "CompilerCode=3",
    "[END]",
    "[BEGIN]",
    "ObjTp=Symbol",
    "Code=9",
    "Name=SYN-OTHER",
    "CompilerCode=7",
    "[END]",
)

SYMLIB_BYTES = ("\r\n".join(SYMLIB_LINES) + "\r\n").encode("cp1252")
IODEV_BYTES = ("\r\n".join(IODEV_LINES) + "\r\n").encode("cp1252")
EXTRA_BYTES = (
    "\r\n".join(
        (
            *HEADER,
            "[BEGIN]",
            "ObjTp=Symbol",
            "Code=4",
            "Name=SYN-NOR",
            "CompilerCode=3",
            "[END]",
        )
    )
    + "\r\n"
).encode("cp1252")


def _library(*lines: str, schema: TioSchema = SCHEMA) -> SymbolLibrary:
    return SymbolLibrary(_document(*lines), schema=schema)


def test_the_signature_is_found_by_content_not_position() -> None:
    library = _library(*SYMLIB_LINES)
    signature = library.signature

    assert signature.record_index == 1
    assert signature.release == "9001"
    assert signature.release_key == "RelVrs"
    assert signature.object_type == "Header"
    assert library.release == "9001"


def test_relvrs_is_the_evidenced_default_release_key() -> None:
    assert DEFAULT_TIO_SCHEMA.release_keys == ("RelVrs",)
    with pytest.raises(TioDataError, match="no signature record"):
        find_signature(
            _document("[BEGIN]", "ObjTp=Header", "Release=9001", "[END]"),
            DEFAULT_TIO_SCHEMA,
        )


@pytest.mark.parametrize(
    ("lines", "match"),
    (
        (("[BEGIN]", "ObjTp=Header", "[END]"), "no signature record"),
        (
            (*HEADER, "[BEGIN]", "ObjTp=Other", "RelVrs=9002", "[END]"),
            "more than one signature record",
        ),
        (
            ("[BEGIN]", "RelVrs=9001", "RelVrs=9001", "[END]"),
            "repeats the release field",
        ),
        (("[BEGIN]", "RelVrs=", "[END]"), "malformed release"),
        (("[BEGIN]", "RelVrs=9001 beta", "[END]"), "malformed release"),
    ),
)
def test_signature_faults_fail_closed(lines: tuple[str, ...], match: str) -> None:
    with pytest.raises(TioDataError, match=match):
        find_signature(_document(*lines), SCHEMA)


def test_a_record_declaring_two_release_keys_fails_closed() -> None:
    schema = TioSchema(release_keys=("RelVrs", "DbRelease"))
    with pytest.raises(TioDataError, match="more than one release field"):
        find_signature(
            _document("[BEGIN]", "RelVrs=9001", "DbRelease=9001", "[END]"), schema
        )


def test_the_release_key_set_is_configurable_and_must_be_nonempty() -> None:
    library = _library(
        "[BEGIN]",
        "DbRelease=9001",
        "[END]",
        schema=TioSchema(release_keys=("DbRelease",)),
    )
    assert library.release == "9001"
    with pytest.raises(TioSchemaError, match="release_keys"):
        TioSchema(release_keys=())


def test_symbols_index_by_exact_code_and_keep_catalog_order() -> None:
    library = _library(*SYMLIB_LINES)

    assert library.codes() == (4, 205)
    assert len(library) == 2
    assert library.record_count == 2
    assert library.distinct_code_count == 2
    assert library.ambiguous_code_count == 0
    assert 4 in library and 777 not in library
    assert library.get(777) is None
    assert library.symbol(4).name == "SYN-NOR"
    assert 11 not in library

    with pytest.raises(TioDataError, match="no symbol code 777"):
        library.symbol(777)


def test_a_duplicate_public_code_is_inventoried_but_never_resolved() -> None:
    library = _library(*DUPLICATE_LINES)

    assert library.record_count == 3
    assert library.distinct_code_count == 2
    assert library.codes() == (4, 9)
    assert [entry.name for entry in library.symbols()] == [
        "SYN-FIRST",
        "SYN-SECOND",
        "SYN-OTHER",
    ]
    assert library.symbol(9).name == "SYN-OTHER"

    assert library.ambiguous_codes() == (4,)
    assert library.ambiguous_code_count == 1
    assert library.is_ambiguous(4) and not library.is_ambiguous(9)
    assert 4 in library
    assert [entry.name for entry in library.entries(4)] == ["SYN-FIRST", "SYN-SECOND"]
    assert library.entries(777) == ()

    for call in (lambda: library.get(4), lambda: library.symbol(4)):
        with pytest.raises(TioAmbiguityError, match="declares symbol code 4 2 times"):
            call()

    availability = library.availability(4)
    assert availability.vendor_declared is True
    assert availability.ambiguous is True
    assert library.availability(9).ambiguous is False


def test_only_the_library_can_construct_symbol_availability() -> None:
    library = _library(*DUPLICATE_LINES)
    entry = library.entries(4)[0]
    assert not hasattr(entry, "availability")


@pytest.mark.parametrize(
    ("code_line", "match"),
    (
        ("Code=-1", "unusable symbol code"),
        ("Code=0x4", "unusable symbol code"),
        ("Code=", "unusable symbol code"),
        ("Name=NoCode", "unusable symbol code"),
        ("Code=99999999", "unusable symbol code"),
    ),
)
def test_malformed_or_missing_symbol_codes_fail_load(
    code_line: str, match: str
) -> None:
    with pytest.raises(TioDataError, match=match):
        _library(
            *HEADER,
            "[BEGIN]",
            "ObjTp=Symbol",
            "Code=4",
            "[END]",
            "[BEGIN]",
            "ObjTp=Symbol",
            code_line,
            "[END]",
        )


def test_a_record_declaring_two_different_codes_fails_load() -> None:
    with pytest.raises(TioAmbiguityError, match="conflicting values for field Code"):
        _library(*HEADER, "[BEGIN]", "ObjTp=Symbol", "Code=4", "Code=5", "[END]")


def test_a_byte_identical_repeated_code_is_one_symbol() -> None:
    library = _library(*HEADER, "[BEGIN]", "ObjTp=Symbol", "Code=4", "Code=4", "[END]")

    assert library.codes() == (4,)
    assert library.record_count == 1
    assert library.is_ambiguous(4) is False


def test_repeated_object_types_are_consensus_and_conflicts_are_counted() -> None:
    identical = _library(
        *HEADER, "[BEGIN]", "ObjTp=Symbol", "ObjTp=Symbol", "Code=4", "[END]"
    )
    assert identical.codes() == (4,)
    assert identical.ambiguous_object_type_records == ()

    conflicting = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "ObjTp=Other",
        "Code=4",
        "[END]",
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=9",
        "[END]",
    )
    assert conflicting.codes() == (9,)
    assert conflicting.ambiguous_object_type_records == (1,)
    assert conflicting.report()["symbols"]["ambiguous_object_type_records"] == 1
    assert conflicting.report()["object_types"]["<ambiguous>"] == 1


def test_byte_identical_repeated_scalars_collapse_to_one_value() -> None:
    entry = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "Name=SYN-NOR",
        "Name=SYN-NOR",
        "SmplCName=SynNor",
        "SmplCName=SynNor",
        "CompilerCode5=13",
        "CompilerCode5=13",
        "CompilerParamCode5=2",
        "CompilerParamCode5=2",
        "MaxVariableInputs=8",
        "MaxVariableInputs=8",
        "DigInType=digital",
        "DigInType=digital",
        "[END]",
    ).symbol(4)

    assert entry.name == "SYN-NOR"
    assert entry.compiler_code("5") == 13
    assert entry.cardinality("variable-input").maximum == 8
    assert entry.signal_type("digital-input") == "digital"

    with pytest.raises(RecordAccessError, match="repeats"):
        entry.text("Name")
    with pytest.raises(RecordAccessError, match="repeats"):
        entry.record.optional("Name")
    assert entry.record.count("Name") == 2


def test_conflicting_repeated_scalars_are_ambiguous_everywhere() -> None:
    entry = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "Name=SYN-NOR",
        "Name=SYN-XOR",
        "SmplCName=SynNor",
        "SmplCName=SynXor",
        "CompilerCode5=13",
        "CompilerCode5=14",
        "CompilerParamCode5=2",
        "CompilerParamCode5=3",
        "MaxVariableInputs=8",
        "MaxVariableInputs=9",
        "DigInType=digital",
        "DigInType=analog",
        "[END]",
    ).symbol(4)

    for call in (
        lambda: entry.name,
        lambda: entry.compiler_code("5"),
        lambda: entry.cardinality("variable-input"),
        lambda: entry.signal_type("digital-input"),
    ):
        with pytest.raises(TioAmbiguityError, match="conflicting values"):
            call()



def test_consensus_compares_raw_bytes_not_decoded_text() -> None:
    record = _document(
        "[BEGIN]", "A=one", "A=one", "B=two", "B=two ", "[END]"
    ).records[0]

    assert consensus_text(record, "A") == "one"
    assert consensus_text(record, "Absent") is None
    with pytest.raises(TioAmbiguityError):
        consensus_text(record, "B")


def test_generation_selectors_are_explicit() -> None:
    entry = _library(*SYMLIB_LINES).symbol(4)

    assert entry.compiler_code() == 3
    assert entry.compiler_code("5") == 13
    assert entry.compiler_code("6") == 23

    with pytest.raises(TioSchemaError, match="unknown generation"):
        entry.compiler_code("8")
    with pytest.raises(TioSchemaError, match="no field for generation"):
        entry.compiler_code("7")
    bare = TioSchema(compiler_code_keys={"base": "CompilerCode"})
    with pytest.raises(TioSchemaError, match="no field for generation"):
        SymbolLibrary(_document(*SYMLIB_LINES), schema=bare).symbol(4).compiler_code("5")


def test_cardinalities_are_typed_bounded_and_consistent() -> None:
    entry = _library(*SYMLIB_LINES).symbol(4)

    assert entry.cardinality("variable-input") == Cardinality(
        family="variable-input", fixed=None, minimum=None, maximum=999
    )
    assert entry.cardinality("digital-input") == Cardinality(
        family="digital-input", fixed=2, minimum=1, maximum=5
    )
    assert entry.cardinality("digital-input").fixed == 2

    with pytest.raises(TioSchemaError, match="no cardinality family"):
        entry.cardinality("analog-input")


@pytest.mark.parametrize(
    ("lines", "match"),
    (
        (("MinDigIn=4", "MaxDigIn=2"), "minimum above maximum"),
        (("FixedDigIn=9", "MaxDigIn=5"), "fixed above maximum"),
        (("FixedDigIn=0", "MinDigIn=1"), "fixed below minimum"),
    ),
)
def test_inconsistent_cardinalities_fail_closed(
    lines: tuple[str, ...], match: str
) -> None:
    entry = _library(
        *HEADER, "[BEGIN]", "ObjTp=Symbol", "Code=4", *lines, "[END]"
    ).symbol(4)
    with pytest.raises(TioDataError, match=match):
        entry.cardinality("digital-input")


def test_negative_cardinalities_fail_closed() -> None:
    entry = _library(
        *HEADER, "[BEGIN]", "ObjTp=Symbol", "Code=4", "MaxDigIn=-1", "[END]"
    ).symbol(4)
    with pytest.raises(RecordAccessError, match="below 0"):
        entry.cardinality("digital-input")


def test_cue_and_signal_type_families_are_ordered_and_explicit() -> None:
    entry = _library(*SYMLIB_LINES).symbol(4)

    assert entry.cues("digital-input") == ("in a", "in b")
    assert entry.cues("digital-output") == ("out",)
    assert entry.signal_type("digital-input") == "digital"

    with pytest.raises(TioSchemaError, match="no cue family"):
        entry.cues("serial-input")
    with pytest.raises(TioSchemaError, match="no signal-type family"):
        entry.signal_type("analog-output")
    default_entry = _library(*SYMLIB_LINES, schema=DEFAULT_TIO_SCHEMA).symbol(4)
    with pytest.raises(TioSchemaError, match="no cue family"):
        default_entry.cues("digital-input")


def test_unnamed_fields_stay_reachable_but_strict() -> None:
    entry = _library(*SYMLIB_LINES).symbol(4)

    assert entry.text("Name") == "SYN-NOR"
    assert entry.integer("MaxDigIn") == 5
    assert entry.text("Absent") is None
    with pytest.raises(RecordAccessError, match="repeats"):
        entry.text("DigInCue")


def test_the_selector_census_groups_codes_per_generation() -> None:
    library = _library(*SYMLIB_LINES)


    census = library.selector_census()
    assert census.complete is True
    assert census.mapping == {3: (4, 205)}
    assert census.report() == {
        "codes_with_selector": 2,
        "distinct_selectors": 1,
        "ambiguous_codes": 0,
        "conflicting_codes": 0,
    }


def test_the_direct_mapping_refuses_to_be_incomplete() -> None:
    library = _library(*DUPLICATE_LINES)


    census = library.selector_census()
    assert census.complete is False
    assert census.mapping == {7: (9,)}
    assert census.ambiguous_codes == (4,)
    assert census.conflicting_codes == ()
    assert census.report()["ambiguous_codes"] == 1


def test_a_conflicting_selector_value_is_censused_not_chosen() -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "CompilerCode=3",
        "CompilerCode=4",
        "[END]",
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=9",
        "CompilerCode=7",
        "[END]",
    )

    census = library.selector_census()
    assert census.conflicting_codes == (4,)
    assert census.mapping == {7: (9,)}


def test_a_malformed_selector_value_still_fails_closed() -> None:
    library = _library(
        *HEADER, "[BEGIN]", "ObjTp=Symbol", "Code=4", "CompilerCode=x", "[END]"
    )
    with pytest.raises(RecordAccessError, match="not an integer"):
        library.selector_census()


def test_negative_compiler_selectors_survive_direct_access_and_mapping() -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "CompilerCode=-3",
        "CompilerCode5=-13",
        "CompilerCode6=-23",
        "[END]",
    )
    entry = library.symbol(4)

    assert entry.compiler_code() == -3
    assert entry.compiler_code("5") == -13
    assert entry.compiler_code("6") == -23

    census = library.selector_census()
    assert census.complete is True
    assert census.mapping == {-3: (4,)}


def test_negative_selectors_remain_distinct_from_positive_counterparts() -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "CompilerCode=-3",
        "[END]",
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=9",
        "CompilerCode=3",
        "[END]",
    )

    assert library.selector_census().mapping == {-3: (4,), 3: (9,)}


@pytest.mark.parametrize(
    ("value", "expected"),
    (
        (-(1 << 31), -(1 << 31)),
        ((1 << 31) - 1, (1 << 31) - 1),
    ),
)
def test_signed32_boundaries_are_accepted(value: int, expected: int) -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        f"CompilerCode={value}",
        "[END]",
    )

    assert library.symbol(4).compiler_code() == expected


@pytest.mark.parametrize(
    ("value", "match"),
    (
        (-(1 << 31) - 1, "below"),
        (1 << 31, "above"),
    ),
)
def test_values_just_beyond_the_signed32_boundary_fail_closed(
    value: int, match: str
) -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        f"CompilerCode={value}",
        "[END]",
    )

    with pytest.raises(RecordAccessError, match=match):
        library.symbol(4).compiler_code()


def test_negative_parameter_selectors_still_fail_closed() -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "CompilerParamCode=-1",
        "[END]",
    )

    with pytest.raises(RecordAccessError, match="below 0"):
        library.selector_census(parameter=True)


def test_conflicting_negative_selectors_are_still_ambiguous_not_chosen() -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "CompilerCode=-3",
        "CompilerCode=-4",
        "[END]",
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=9",
        "CompilerCode=-7",
        "[END]",
    )

    census = library.selector_census()
    assert census.conflicting_codes == (4,)
    assert census.mapping == {-7: (9,)}


def test_negative_selectors_never_appear_in_reports() -> None:
    library = _library(
        *HEADER,
        "[BEGIN]",
        "ObjTp=Symbol",
        "Code=4",
        "CompilerCode=-3",
        "[END]",
    )

    report = json.dumps(library.report())
    assert "-3" not in report
    families = library.report()["compiler_code_families"]["base"]
    assert families == {
        "codes_with_selector": 1,
        "distinct_selectors": 1,
        "ambiguous_codes": 0,
        "conflicting_codes": 0,
    }


def test_schema_field_spellings_are_validated() -> None:
    with pytest.raises(TioSchemaError, match="framing character"):
        TioSchema(code_key="Co=de")
    with pytest.raises(TioSchemaError, match="family tokens"):
        TioSchema(cue_keys={"Digital Input": "DigInCue"})
    with pytest.raises(TioSchemaError, match="unknown generation"):
        TioSchema(compiler_code_keys={"8": "CompilerCode8"})
    with pytest.raises(TioSchemaError, match="at least one key"):
        CardinalityKeys()
    with pytest.raises(TioSchemaError, match="repeats a field key"):
        TioSchema(symbol_reference_keys={"base": "SymbolCode", "5": "SymbolCode"})
    with pytest.raises(TioSchemaError, match="must be a mapping"):
        TioSchema(symbol_reference_keys=("SymbolCode",))


def test_device_inventory_counts_types_and_joins_references() -> None:
    library = _library(*SYMLIB_LINES)
    devices = DeviceInventory(_document(*IODEV_LINES), schema=SCHEMA)

    assert devices.release == "9001"
    assert devices.object_types() == {"Header": 1, "IoDevice": 2}
    assert devices.symbol_references() == (4, 205, 777)

    resolution = devices.resolve_against(library)
    assert resolution.resolved == (4, 205)
    assert resolution.ambiguous == ()
    assert resolution.unresolved == (777,)


def test_device_references_are_generation_aware() -> None:
    devices = DeviceInventory(_document(*IODEV_LINES), schema=SCHEMA)

    assert devices.reference_generations() == GENERATIONS
    assert DEFAULT_TIO_SCHEMA.symbol_reference_keys[BASE_GENERATION] == "SymbolCode"
    assert DEFAULT_TIO_SCHEMA.symbol_reference_keys["7"] == "SymbolCode7"

    assert devices.symbol_references(BASE_GENERATION) == (4, 205)
    assert devices.symbol_references("5") == (777,)
    assert devices.symbol_references("6") == ()
    assert devices.symbol_reference_occurrences(BASE_GENERATION) == (4, 205, 4)

    with pytest.raises(TioSchemaError, match="unknown generation"):
        devices.symbol_references("8")
    narrow = DeviceInventory(
        _document(*IODEV_LINES),
        schema=TioSchema(symbol_reference_keys={BASE_GENERATION: "SymbolCode"}),
    )
    with pytest.raises(TioSchemaError, match="no symbol reference for generation"):
        narrow.symbol_references("5")


def test_unfiltered_occurrences_keep_true_physical_field_order() -> None:
    devices = DeviceInventory(
        _document(
            *HEADER,
            "[BEGIN]",
            "ObjTp=IoDevice",
            "SymbolCode5=50",
            "SymbolCode=10",
            "SymbolCode6=60",
            "SymbolCode=11",
            "SymbolCode5=51",
            "[END]",
        ),
        schema=SCHEMA,
    )

    assert devices.symbol_reference_occurrences(None) == (50, 10, 60, 11, 51)
    assert devices.symbol_reference_occurrences(BASE_GENERATION) == (10, 11)
    assert devices.symbol_reference_occurrences("5") == (50, 51)
    assert devices.symbol_reference_occurrences("6") == (60,)


def test_a_4301_digit_device_reference_fails_closed_without_echo() -> None:
    devices = DeviceInventory(
        _document(
            *HEADER,
            "[BEGIN]",
            "ObjTp=IoDevice",
            f"SymbolCode={'9' * 4301}",
            "[END]",
        ),
        schema=SCHEMA,
    )

    with pytest.raises(TioDataError, match="unusable symbol code") as excinfo:
        devices.symbol_references()
    assert "9" * 4301 not in str(excinfo.value)


def test_reference_resolution_distinguishes_ambiguous_from_unresolved() -> None:
    library = _library(*DUPLICATE_LINES)
    devices = DeviceInventory(
        _document(
            *HEADER,
            "[BEGIN]",
            "ObjTp=IoDevice",
            "SymbolCode=4",
            "SymbolCode=9",
            "SymbolCode7=31",
            "[END]",
        ),
        schema=SCHEMA,
    )

    resolution = devices.resolve_against(library)
    assert resolution.resolved == (9,)
    assert resolution.ambiguous == (4,)
    assert resolution.unresolved == (31,)
    assert resolution.report() == {"resolved": 1, "ambiguous": 1, "unresolved": 1}


def test_reference_resolution_never_implies_support() -> None:
    library = _library(*SYMLIB_LINES)
    devices = DeviceInventory(_document(*IODEV_LINES), schema=SCHEMA)
    resolution = devices.resolve_against(library)

    for code in resolution.resolved:
        availability = library.availability(code)
        assert availability.vendor_declared is True
        assert availability.native_encodable is None
        assert availability.authoring_supported is None
        assert availability.runtime_semantics is None
    assert library.availability(777).vendor_declared is False


def test_a_schema_without_reference_keys_refuses_to_guess() -> None:
    devices = DeviceInventory(
        _document(*IODEV_LINES), schema=TioSchema(symbol_reference_keys={})
    )
    with pytest.raises(TioSchemaError, match="no symbol-reference field"):
        devices.symbol_references()
    assert devices.report()["symbol_references"] == {
        "declared": None,
        "by_generation": None,
    }


@pytest.mark.parametrize("value", ("-1", "4a", "", "99999999"))
def test_unusable_device_references_fail_closed(value: str) -> None:
    devices = DeviceInventory(
        _document(
            *HEADER, "[BEGIN]", "ObjTp=IoDevice", f"SymbolCode={value}", "[END]"
        ),
        schema=SCHEMA,
    )
    with pytest.raises(TioDataError, match="unusable symbol code"):
        devices.symbol_references()


def test_reports_expose_counts_and_identity_only() -> None:
    library = _library(*SYMLIB_LINES)
    devices = DeviceInventory(_document(*IODEV_LINES), schema=SCHEMA)

    symbols_report = library.report()
    assert set(symbols_report) == set(TIO_SYMBOLS_REPORT_FIELDS)
    assert symbols_report["release"] == "9001"
    assert symbols_report["symbols"] == {
        "records": 2,
        "distinct_codes": 2,
        "ambiguous_codes": 0,
        "ambiguous_object_type_records": 0,
    }
    assert symbols_report["object_types"] == {"Header": 1, "Symbol": 2, "Widget": 1}
    assert symbols_report["compiler_code_families"]["base"] == {
        "codes_with_selector": 2,
        "distinct_selectors": 1,
        "ambiguous_codes": 0,
        "conflicting_codes": 0,
    }
    assert set(symbols_report["compiler_param_code_families"]) == {"base", "5", "6"}
    assert symbols_report["identity"]["sha256"] == library.document.sha256

    devices_report = devices.report(resolution=devices.resolve_against(library))
    assert set(devices_report) == set(TIO_DEVICES_REPORT_FIELDS)
    assert devices_report["symbol_references"] == {
        "declared": 3,
        "by_generation": {"base": 2, "5": 1, "6": 0, "7": 0},
        "resolved": 2,
        "ambiguous": 0,
        "unresolved": 1,
    }

    serialized = json.dumps([symbols_report, devices_report])
    for leaked in ("SYN-NOR", "SynNor", "in a", "out", "MaxVariableInputs", "999"):
        assert leaked not in serialized


def test_a_whole_catalog_report_completes_over_every_anomaly() -> None:
    library = _library(*DUPLICATE_LINES)
    report = library.report()

    assert report["symbols"] == {
        "records": 3,
        "distinct_codes": 2,
        "ambiguous_codes": 1,
        "ambiguous_object_type_records": 0,
    }
    assert report["compiler_code_families"]["base"]["ambiguous_codes"] == 1
    serialized = json.dumps(report)
    for leaked in ("SYN-FIRST", "SYN-SECOND", "SYN-OTHER"):
        assert leaked not in serialized


def test_the_object_type_census_reserves_untyped_and_ambiguous_buckets() -> None:
    document = _document(
        "[BEGIN]",
        "ObjTp=Widget",
        "ObjTp=Widget",
        "[END]",
        "[BEGIN]",
        "ObjTp=Widget",
        "ObjTp=Gadget",
        "[END]",
        "[BEGIN]",
        "Other=1",
        "[END]",
    )

    assert object_type_census(document) == {
        "<ambiguous>": 1,
        "<untyped>": 1,
        "Widget": 1,
    }


def _dataset(
    tmp_path: Path,
    *,
    iodev: bytes = IODEV_BYTES,
    extra: bytes | None = None,
    **kwargs,
) -> TioDataset:
    store = AssetStore(tmp_path / "registry", create=True)
    roles = [("symlib", SYMLIB_BYTES), ("iodev", iodev)]
    if extra is not None:
        roles.append(("symlib2", extra))
    references = []
    for name, data in roles:
        source = tmp_path / f"{name}.src"
        source.write_bytes(data)
        descriptor = store.import_file(
            source,
            asset_id=f"crestron/database/{name}",
            version="1",
            kind="database",
            logical_path=f"Programming/{name}.tio",
            source_uri="file:///synthetic/clean-room",
            license_class="public",
            distribution="full-mirror",
        )
        references.append(
            AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
        )
    snapshot = AssetSnapshot(
        "crestron/programming-assets",
        "2026.07.27",
        tuple(references),
        state="validated",
        compatibility=dict(kwargs.pop("compatibility", {})),
    )
    store.create_snapshot(snapshot)
    store.mark_validated(
        snapshot.snapshot_id,
        snapshot.version,
        {"integrity": "passed", "provenance": "passed", "license": "passed"},
    )
    return TioDataset(DatasetSnapshot(store, snapshot), schema=SCHEMA, **kwargs)


def test_a_snapshot_backed_dataset_binds_identity_and_release(tmp_path: Path) -> None:
    dataset = _dataset(tmp_path, compatibility={"release": "9001"})

    assert dataset.release == "9001"
    assert dataset.symbols.codes() == (4, 205)
    assert dataset.devices.object_types() == {"Header": 1, "IoDevice": 2}
    assert dataset.extra_symbols is None

    report = dataset.report()
    assert set(report) == set(TIO_DATASET_REPORT_FIELDS)
    assert report["release"] == "9001"
    assert report["extra_symbols"] is None
    assert report["resolution"] == {"resolved": 2, "ambiguous": 0, "unresolved": 1}
    assert report["snapshot"]["snapshot_sha256"] == dataset.snapshot.snapshot_sha256
    assert report["snapshot"]["validation"]["gates"]["integrity"] == "passed"
    assert report["symbols"]["identity"]["sha256"] == dataset.snapshot.asset(
        SYMLIB_ROLE
    ).sha256
    assert report["devices"]["identity"]["sha256"] == dataset.snapshot.asset(
        IODEV_ROLE
    ).sha256

    serialized = json.dumps(report)
    for leaked in (str(tmp_path), "blobs", "SYN-NOR", "file:///synthetic/clean-room"):
        assert leaked not in serialized


def test_the_optional_second_catalog_is_loaded_checked_and_reported(
    tmp_path: Path,
) -> None:
    dataset = _dataset(tmp_path, extra=EXTRA_BYTES, compatibility={"release": "9001"})

    extra = dataset.extra_symbols
    assert extra is not None
    assert extra.codes() == (4,)
    assert dataset.snapshot.has_role(SYMLIB2_ROLE)
    assert dataset.release == "9001"

    report = dataset.report()
    assert report["extra_symbols"]["symbols"]["records"] == 1
    assert report["extra_symbols"]["identity"]["sha256"] == dataset.snapshot.asset(
        SYMLIB2_ROLE
    ).sha256


def test_optional_catalog_release_drift_fails_closed(tmp_path: Path) -> None:
    drifted = EXTRA_BYTES.replace(b"RelVrs=9001", b"RelVrs=9002")
    dataset = _dataset(tmp_path, extra=drifted)

    with pytest.raises(TioDataError, match="optional symbol catalog"):
        dataset.release


def test_release_drift_between_roles_fails_closed(tmp_path: Path) -> None:
    drifted = IODEV_BYTES.replace(b"RelVrs=9001", b"RelVrs=9002")
    dataset = _dataset(tmp_path, iodev=drifted)

    with pytest.raises(TioDataError, match="different releases"):
        dataset.release


def test_release_drift_against_the_snapshot_declaration_fails_closed(
    tmp_path: Path,
) -> None:
    dataset = _dataset(tmp_path, compatibility={"release": "9002"})

    with pytest.raises(TioDataError, match="snapshot declared release"):
        dataset.symbols


def test_a_caught_release_mismatch_never_lets_a_later_access_succeed(
    tmp_path: Path,
) -> None:
    dataset = _dataset(
        tmp_path, extra=EXTRA_BYTES, compatibility={"release": "9002"}
    )

    for _ in range(2):
        with pytest.raises(TioDataError, match="snapshot declared release"):
            dataset.symbols
    for _ in range(2):
        with pytest.raises(TioDataError, match="snapshot declared release"):
            dataset.devices
    for _ in range(2):
        with pytest.raises(TioDataError, match="snapshot declared release"):
            dataset.extra_symbols
    for _ in range(2):
        with pytest.raises(TioDataError, match="snapshot declared release"):
            dataset.report()


FORBIDDEN_MODULES = (
    "simpl_compiler.native",
    "simpl_compiler.ir_selection",
    "simpl_compiler.encoder_support",
    "simpl_compiler.closure",
    "simpl_compiler.codegen",
    "simpl_compiler.codegen.bin_gen",
    "simpl_compiler.umc_expand",
    "simpl_compiler.build_graph",
    "simpl_compiler.project_build",
    "simpl_compiler.product_cli",
    "simpl_compiler.splus",
    "simplwin_authoring",
    "simplwin_controller",
    "simplwin_catalog",
    "mcp_server",
)


def test_using_the_dataset_reader_imports_no_compiler_authority() -> None:
    program = (
        "import sys\n"
        "import json\n"
        "from simpl_compiler.dataset import SymbolLibrary, parse_records\n"
        "document = parse_records(b'[BEGIN]\\r\\nObjTp=Symbol\\r\\nCode=4\\r\\n"
        "RelVrs=9001\\r\\n[END]\\r\\n')\n"
        "library = SymbolLibrary(document)\n"
        "assert library.codes() == (4,)\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", program],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    loaded = set(json.loads(completed.stdout))

    assert "simpl_compiler.dataset" in loaded
    assert not loaded.intersection(FORBIDDEN_MODULES)


def test_the_dataset_package_is_not_imported_by_the_routed_compiler() -> None:
    program = (
        "import sys\n"
        "import json\n"
        "import simpl_compiler.native\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", program],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    loaded = set(json.loads(completed.stdout))

    assert "simpl_compiler.native" in loaded
    assert not {name for name in loaded if name.startswith("simpl_compiler.dataset")}
