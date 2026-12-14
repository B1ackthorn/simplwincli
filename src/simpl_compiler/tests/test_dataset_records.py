"""Every input here is synthetic clean-room text; no vendor record or catalog value appears."""

from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path

import pytest

from simpl_compiler.dataset import records as records_module
from simpl_compiler.dataset.records import (
    DEFAULT_LIMITS,
    MAX_INTEGER_DIGITS,
    DatasetError,
    RecordAccessError,
    RecordDecodeError,
    RecordFramingError,
    RecordLimits,
    RecordResourceLimitError,
    object_type_counts,
    parse_int,
    parse_records,
    read_record_file,
    semantic_text,
)


def _document(*lines: bytes, newline: bytes = b"\r\n") -> bytes:
    return newline.join(lines) + newline


SIMPLE = (
    b"; synthetic header comment",
    b"",
    b"[BEGIN]",
    b"ObjTp=Widget",
    b"Code=7",
    b"Cue=in a",
    b"Cue=in b",
    b"Note=value=with=equals",
    b"[END]",
    b"# trailing comment",
    b"[BEGIN]",
    b"ObjTp=Widget",
    b"Code=8",
    b"[END]",
)


def test_crlf_and_lf_sources_produce_identical_records() -> None:
    crlf = parse_records(_document(*SIMPLE))
    lf = parse_records(_document(*SIMPLE, newline=b"\n"))

    assert crlf.line_ending == "crlf"
    assert lf.line_ending == "lf"
    assert [record.pairs() for record in crlf.records] == [
        record.pairs() for record in lf.records
    ]
    assert crlf.sha256 != lf.sha256
    assert crlf.byte_count != lf.byte_count


def test_order_repeats_line_numbers_and_first_equals_split_are_preserved() -> None:
    document = parse_records(_document(*SIMPLE))

    assert len(document.records) == 2
    assert document.comment_lines == 2
    assert document.blank_lines == 1
    assert document.field_count == 7
    assert document.physical_lines == 14

    first = document.records[0]
    assert first.index == 0
    assert (first.begin_line, first.end_line) == (3, 9)
    assert first.keys() == ("ObjTp", "Code", "Cue", "Cue", "Note")
    assert first.values("Cue") == ("in a", "in b")
    assert first.optional("Note") == "value=with=equals"
    assert [field.line for field in first.fields] == [4, 5, 6, 7, 8]
    assert document.records[1].index == 1


def test_indented_comments_blanks_and_delimiters_parse_like_unindented() -> None:
    indented = (
        b"  ; synthetic header comment",
        b"\t",
        b"  [BEGIN]",
        b"\tObjTp=Widget",
        b"  Code=7",
        b"\tCue=in a",
        b"  Cue=in b",
        b"\tNote=value=with=equals",
        b"  [END]",
        b"\t# trailing comment",
        b"  [BEGIN]",
        b"\tObjTp=Widget",
        b"  Code=8",
        b"  [END]",
    )
    plain = parse_records(_document(*SIMPLE))
    dirty = parse_records(_document(*indented))

    assert [record.pairs() for record in dirty.records] == [
        record.pairs() for record in plain.records
    ]
    assert dirty.comment_lines == plain.comment_lines == 2
    assert dirty.blank_lines == plain.blank_lines == 1
    assert dirty.field_count == plain.field_count == 7
    assert dirty.physical_lines == plain.physical_lines == 14
    assert dirty.sha256 != plain.sha256
    assert dirty.byte_count != plain.byte_count


@pytest.mark.parametrize("prefix", (b" ", b"\t", b"   ", b"\t \t"))
def test_indented_fields_preserve_repeats_and_first_equals_value(
    prefix: bytes,
) -> None:
    document = parse_records(
        _document(
            prefix + b"[BEGIN]",
            prefix + b"Cue=in a",
            prefix + b"Cue=in b",
            prefix + b"Note=value=with=equals",
            prefix + b"[END]",
        )
    )
    record = document.records[0]

    assert record.keys() == ("Cue", "Cue", "Note")
    assert record.values("Cue") == ("in a", "in b")
    assert record.optional("Note") == "value=with=equals"
    assert record.fields[0].key == b"Cue"
    assert record.fields[2].value == b"value=with=equals"


def test_whitespace_only_lines_outside_a_record_count_as_blank() -> None:
    document = parse_records(
        _document(b"   ", b"\t\t", b" \t ", b"[BEGIN]", b"A=1", b"[END]")
    )

    assert document.blank_lines == 3
    assert document.records[0].optional("A") == "1"


@pytest.mark.parametrize("blank", (b"", b"   ", b"\t\t", b" \t "))
def test_blank_lines_inside_a_record_are_counted_not_fields(blank: bytes) -> None:
    document = parse_records(_document(b"[BEGIN]", b"A=1", blank, b"B=2", b"[END]"))
    record = document.records[0]

    assert record.keys() == ("A", "B")
    assert record.blank_lines == 1
    assert document.blank_lines == 1
    assert document.in_record_blank_lines == 1
    assert document.field_count == 2


@pytest.mark.parametrize("whitespace", (b"\x0b", b"\x0c", b"\xa0", b"\x85"))
def test_other_whitespace_only_lines_inside_a_record_stay_malformed(
    whitespace: bytes,
) -> None:
    with pytest.raises(RecordFramingError, match="no '='"):
        parse_records(_document(b"[BEGIN]", whitespace, b"[END]"))
    with pytest.raises(RecordFramingError, match="outside any record"):
        parse_records(_document(whitespace))


def test_in_record_and_global_counters_are_kept_separately() -> None:
    document = parse_records(
        _document(
            b"; outside comment",
            b"",
            b"[BEGIN]",
            b"  ; inside comment",
            b"A=1",
            b"\t",
            b"B=2",
            b"[END]",
            b"",
            b"[BEGIN]",
            b"; another inside comment",
            b"C=3",
            b"[END]",
        )
    )

    assert document.comment_lines == 3
    assert document.blank_lines == 3
    assert document.in_record_comment_lines == 2
    assert document.in_record_blank_lines == 1
    assert [record.comment_lines for record in document.records] == [1, 1]
    assert [record.blank_lines for record in document.records] == [1, 0]
    assert document.field_count == 3
    assert [record.keys() for record in document.records] == [("A", "B"), ("C",)]


def test_in_record_blanks_and_comments_do_not_disturb_byte_identity() -> None:
    plain = _document(b"[BEGIN]", b"A=1", b"B=2", b"[END]")
    padded = _document(b"[BEGIN]", b"A=1", b"", b"; note", b"B=2", b"[END]")

    plain_document = parse_records(plain)
    padded_document = parse_records(padded)

    assert [record.pairs() for record in padded_document.records] == [
        record.pairs() for record in plain_document.records
    ]
    assert padded_document.sha256 == sha256(padded).hexdigest()
    assert padded_document.byte_count == len(padded)
    assert padded_document.sha256 != plain_document.sha256


@pytest.mark.parametrize(
    ("lines", "match"),
    (
        ((b"[BEGIN] ", b"A=1", b"[END]"), "outside any record"),
        ((b"[BEGIN]\t", b"A=1", b"[END]"), "outside any record"),
        ((b"[BEGIN]", b"A=1", b"[END] "), "no '='"),
        ((b"[BEGIN]", b"A=1", b"[END]\t"), "no '='"),
    ),
)
def test_delimiters_with_trailing_horizontal_whitespace_remain_malformed(
    lines: tuple[bytes, ...], match: str
) -> None:
    with pytest.raises(RecordFramingError, match=match):
        parse_records(_document(*lines))


@pytest.mark.parametrize("prefix", (b"", b" ", b"\t", b"  \t"))
@pytest.mark.parametrize("comment", (b"; comment=1", b"; comment", b"#c", b"//c=1"))
def test_comment_prefixed_lines_inside_a_record_are_comments_not_fields(
    prefix: bytes, comment: bytes
) -> None:
    document = parse_records(
        _document(b"[BEGIN]", prefix + comment, b"A=1", b"[END]")
    )

    record = document.records[0]
    assert record.keys() == ("A",)
    assert record.optional("A") == "1"
    assert document.comment_lines == 1
    assert document.field_count == 1


def test_comment_recognition_precedes_equals_partitioning_inside_a_record() -> None:
    document = parse_records(
        _document(b"[BEGIN]", b"; key=value=with=equals", b"B=2", b"[END]")
    )

    assert document.comment_lines == 1
    assert document.records[0].keys() == ("B",)


@pytest.mark.parametrize("prefix", (b" ", b"\t", b"  \t"))
def test_indented_nested_begin_and_unmatched_end_are_still_detected(
    prefix: bytes,
) -> None:
    with pytest.raises(RecordFramingError, match="nested"):
        parse_records(_document(b"[BEGIN]", b"A=1", prefix + b"[BEGIN]", b"[END]"))
    with pytest.raises(RecordFramingError, match=r"\[END\] without"):
        parse_records(_document(prefix + b"[END]"))


def test_near_prefix_lines_inside_a_record_remain_fields_or_errors() -> None:
    document = parse_records(_document(b"[BEGIN]", b"/single=1", b"[END]"))
    assert document.comment_lines == 0
    assert document.records[0].optional("/single") == "1"

    document = parse_records(_document(b"[BEGIN]", b"; no equals here", b"[END]"))
    assert document.comment_lines == 1
    assert document.records[0].fields == ()

    document = parse_records(_document(b"[BEGIN]", b"A;B=1", b"[END]"))
    assert document.comment_lines == 0
    assert document.records[0].optional("A;B") == "1"


def test_other_whitespace_bytes_are_not_accepted_as_indentation() -> None:
    with pytest.raises(RecordFramingError, match="outside any record"):
        parse_records(_document(b"\x0c[BEGIN]", b"A=1", b"[END]"))
    with pytest.raises(RecordFramingError, match="outside any record"):
        parse_records(_document(b"\x0b; comment"))


def test_document_identity_binds_exact_bytes_and_counts() -> None:
    data = _document(*SIMPLE)
    document = parse_records(data)

    assert document.identity() == {
        "sha256": sha256(data).hexdigest(),
        "byte_count": len(data),
        "records": 2,
        "fields": 7,
        "physical_lines": 14,
        "comment_lines": 2,
        "blank_lines": 1,
        "in_record_comment_lines": 0,
        "in_record_blank_lines": 0,
        "line_ending": "crlf",
    }


def test_raw_bytes_stay_authoritative_under_the_cp1252_view() -> None:
    # 0x93/0x94 are CP1252 curly quotes and 0xA9 a copyright sign; Latin-1 would decode the quotes as controls.
    value = b"\x93quoted\x94 \xa9"
    document = parse_records(_document(b"[BEGIN]", b"Text=" + value, b"[END]"))
    field = document.records[0].fields[0]

    assert field.value == value
    assert field.value_text == "“quoted” ©"
    assert field.value_text.encode("cp1252") == value
    assert field.value_text != value.decode("latin-1")


def test_undecodable_bytes_fail_only_on_semantic_access() -> None:
    # 0x81 is unassigned in CP1252; the raw layer still round-trips it.
    document = parse_records(_document(b"[BEGIN]", b"Text=\x81", b"[END]"))
    field = document.records[0].fields[0]

    assert field.value == b"\x81"
    with pytest.raises(RecordDecodeError, match="cp1252"):
        field.value_text
    with pytest.raises(RecordDecodeError):
        document.records[0].optional("Text")
    with pytest.raises(RecordDecodeError):
        semantic_text(b"\x90")


@pytest.mark.parametrize(
    ("lines", "match"),
    (
        ((b"[BEGIN]", b"A=1", b"[BEGIN]", b"[END]"), "nested"),
        ((b"[END]",), r"\[END\] without"),
        ((b"[BEGIN]", b"A=1"), "unclosed"),
        ((b"A=1",), "outside any record"),
        ((b"[BEGIN]", b"novalue", b"[END]"), "no '='"),
        ((b"[BEGIN]", b"=1", b"[END]"), "empty key"),
        ((b"[BEGIN]", b"A]B=1", b"[END]"), "framing bracket"),
        ((b"[BEGIN]", b"A=1\x00", b"[END]"), "NUL"),
        ((b"[begin]", b"A=1", b"[END]"), "outside any record"),
        ((b"[BEGIN] ", b"A=1", b"[END]"), "outside any record"),
    ),
)
def test_structural_faults_fail_closed(lines: tuple[bytes, ...], match: str) -> None:
    with pytest.raises((RecordFramingError, RecordResourceLimitError), match=match):
        parse_records(_document(*lines))


def test_mixed_line_endings_fail_closed() -> None:
    data = b"[BEGIN]\r\nA=1\nB=2\r\n[END]\r\n"
    with pytest.raises(RecordFramingError, match="embedded CR or LF"):
        parse_records(data)


def test_a_source_without_a_final_newline_still_parses() -> None:
    document = parse_records(b"[BEGIN]\nA=1\n[END]")
    assert document.records[0].optional("A") == "1"
    assert document.physical_lines == 3


@pytest.mark.parametrize(
    ("limits", "lines", "match"),
    (
        (RecordLimits(max_bytes=8), (b"[BEGIN]", b"A=1", b"[END]"), "max bytes"),
        (
            RecordLimits(max_physical_lines=2),
            (b"[BEGIN]", b"A=1", b"[END]"),
            "max physical lines",
        ),
        (
            RecordLimits(max_line_bytes=4),
            (b"[BEGIN]", b"A=12345", b"[END]"),
            "max bytes",
        ),
        (
            RecordLimits(max_records=1),
            (b"[BEGIN]", b"[END]", b"[BEGIN]", b"[END]"),
            "max records",
        ),
        (
            RecordLimits(max_fields_per_record=1),
            (b"[BEGIN]", b"A=1", b"B=2", b"[END]"),
            "max fields",
        ),
        (
            RecordLimits(max_fields_per_record=1, max_total_fields=1),
            (b"[BEGIN]", b"A=1", b"[END]", b"[BEGIN]", b"B=2", b"[END]"),
            "max total fields",
        ),
        (
            RecordLimits(max_key_bytes=2),
            (b"[BEGIN]", b"ABC=1", b"[END]"),
            "field key exceeds",
        ),
        (
            RecordLimits(max_distinct_keys=2),
            (b"[BEGIN]", b"A=1", b"B=2", b"C=3", b"[END]"),
            "max distinct keys",
        ),
    ),
)
def test_resource_ceilings_fail_closed(
    limits: RecordLimits, lines: tuple[bytes, ...], match: str
) -> None:
    with pytest.raises(RecordResourceLimitError, match=match):
        parse_records(_document(*lines), limits=limits)


def test_limits_reject_nonpositive_ceilings() -> None:
    with pytest.raises(ValueError, match="max_records"):
        RecordLimits(max_records=0)
    with pytest.raises(ValueError, match="max_bytes"):
        replace(DEFAULT_LIMITS, max_bytes=-1)
    with pytest.raises(ValueError, match="max_distinct_keys"):
        RecordLimits(max_distinct_keys=0)


def test_limits_must_be_internally_consistent() -> None:
    with pytest.raises(ValueError, match="must not exceed max_total_fields"):
        RecordLimits(max_fields_per_record=1_000, max_total_fields=999)
    assert RecordLimits(
        max_fields_per_record=999, max_total_fields=999
    ).max_fields_per_record == 999


def test_the_default_per_record_field_ceiling_is_65536() -> None:
    assert DEFAULT_LIMITS.max_fields_per_record == 65_536
    assert DEFAULT_LIMITS.max_fields_per_record <= DEFAULT_LIMITS.max_total_fields

    fields = [b"K%d=1" % index for index in range(DEFAULT_LIMITS.max_fields_per_record)]
    at_limit = parse_records(_document(b"[BEGIN]", *fields, b"[END]"))
    assert at_limit.field_count == DEFAULT_LIMITS.max_fields_per_record
    assert len(at_limit.records[0].fields) == DEFAULT_LIMITS.max_fields_per_record

    with pytest.raises(RecordResourceLimitError, match="max fields"):
        parse_records(_document(b"[BEGIN]", *fields, b"Overflow=1", b"[END]"))


def test_the_document_key_pool_is_explicitly_bounded() -> None:
    assert DEFAULT_LIMITS.max_distinct_keys == 131_072

    limits = RecordLimits(max_distinct_keys=3)
    repeated = parse_records(
        _document(b"[BEGIN]", *[b"Same=1"] * 64, b"[END]"), limits=limits
    )
    assert repeated.field_count == 64

    parse_records(
        _document(b"[BEGIN]", b"A=1", b"B=2", b"[END]", b"[BEGIN]", b"C=3", b"[END]"),
        limits=limits,
    )
    with pytest.raises(RecordResourceLimitError, match="max distinct keys"):
        parse_records(
            _document(
                b"[BEGIN]", b"A=1", b"B=2", b"[END]", b"[BEGIN]", b"C=3", b"D=4", b"[END]"
            ),
            limits=limits,
        )


@pytest.mark.parametrize(
    "lines",
    (
        (b"[BEGIN]", b"Secret=licensed-value", b"Danger", b"[END]"),
        (b"Danger licensed-value",),
        (b"[BEGIN]", b"Secret=licensed-value", b"\x0cDanger", b"[END]"),
    ),
)
def test_structural_errors_never_echo_source_content(lines: tuple[bytes, ...]) -> None:
    with pytest.raises(RecordFramingError) as caught:
        parse_records(_document(*lines))

    message = str(caught.value)
    assert "Danger" not in message
    assert "licensed-value" not in message
    assert "line " in message


def test_comment_prefixes_may_not_collide_with_framing() -> None:
    with pytest.raises(ValueError, match="collide"):
        parse_records(b"", comment_prefixes=(b"[",))
    with pytest.raises(ValueError, match="non-empty"):
        parse_records(b"", comment_prefixes=(b"",))


def test_an_empty_source_is_a_valid_empty_document() -> None:
    document = parse_records(b"")
    assert document.records == ()
    assert document.identity()["records"] == 0


def test_typed_accessors_are_strict() -> None:
    document = parse_records(
        _document(
            b"[BEGIN]",
            b"Code=12",
            b"Cue=a",
            b"Cue=b",
            b"Bad= 3",
            b"Underscore=1_0",
            b"Signed=+4",
            b"Negative=-2",
            b"[END]",
        )
    )
    record = document.records[0]

    assert record.optional_int("Code") == 12
    assert record.optional_int("Missing") is None
    assert record.optional_int("Negative") == -2
    assert record.has("Cue") and record.count("Cue") == 2
    assert record.raw_first("Cue") == b"a"

    with pytest.raises(RecordAccessError, match="repeats"):
        record.optional("Cue")
    with pytest.raises(RecordAccessError, match="missing"):
        record.required("Missing")
    for key in ("Bad", "Underscore", "Signed"):
        with pytest.raises(RecordAccessError, match="not an integer"):
            record.optional_int(key)
    with pytest.raises(RecordAccessError, match="below"):
        record.optional_int("Negative", minimum=0)
    with pytest.raises(RecordAccessError, match="above"):
        record.optional_int("Code", maximum=11)
    with pytest.raises(RecordAccessError, match="framing character"):
        record.optional("A=B")
    with pytest.raises(RecordAccessError, match="non-empty"):
        record.optional("")


def test_object_type_counts_are_bounded_and_token_only() -> None:
    document = parse_records(
        _document(
            b"[BEGIN]",
            b"ObjTp=Widget",
            b"[END]",
            b"[BEGIN]",
            b"ObjTp=Widget",
            b"[END]",
            b"[BEGIN]",
            b"ObjTp=Gadget",
            b"[END]",
            b"[BEGIN]",
            b"Other=1",
            b"[END]",
        )
    )
    assert object_type_counts(document) == {
        "<untyped>": 1,
        "Gadget": 1,
        "Widget": 2,
    }
    with pytest.raises(RecordResourceLimitError, match="distinct object types"):
        object_type_counts(document, limit=1)

    freeform = parse_records(_document(b"[BEGIN]", b"ObjTp=a b", b"[END]"))
    with pytest.raises(RecordAccessError, match="non-token"):
        object_type_counts(freeform)

    repeated = parse_records(
        _document(b"[BEGIN]", b"ObjTp=A", b"ObjTp=B", b"[END]")
    )
    with pytest.raises(RecordAccessError, match="repeats"):
        object_type_counts(repeated)


def test_read_record_file_binds_size_and_digest(tmp_path: Path) -> None:
    data = _document(*SIMPLE)
    path = tmp_path / "catalog.tio"
    path.write_bytes(data)
    digest = sha256(data).hexdigest()

    document = read_record_file(
        path, expected_bytes=len(data), expected_sha256=digest
    )
    assert document.sha256 == digest
    assert len(document.records) == 2

    with pytest.raises(DatasetError, match="failed verification"):
        read_record_file(path, expected_bytes=len(data) - 1, expected_sha256=digest)
    with pytest.raises(DatasetError, match="failed verification"):
        read_record_file(
            path, expected_bytes=len(data), expected_sha256="0" * 64
        )
    with pytest.raises(RecordResourceLimitError, match="declared size"):
        read_record_file(
            path,
            expected_bytes=len(data),
            expected_sha256=digest,
            limits=RecordLimits(max_bytes=len(data) - 1),
        )


def test_read_record_file_refuses_symlinks_and_nonregular_sources(
    tmp_path: Path,
) -> None:
    data = _document(b"[BEGIN]", b"A=1", b"[END]")
    real = tmp_path / "real.tio"
    real.write_bytes(data)
    digest = sha256(data).hexdigest()

    link = tmp_path / "link.tio"
    link.symlink_to(real)
    with pytest.raises(DatasetError, match="regular non-symlink"):
        read_record_file(link, expected_bytes=len(data), expected_sha256=digest)

    directory = tmp_path / "directory.tio"
    directory.mkdir()
    with pytest.raises(DatasetError, match="regular non-symlink"):
        read_record_file(directory, expected_bytes=len(data), expected_sha256=digest)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.tio"
        os.mkfifo(fifo)
        with pytest.raises(DatasetError, match="regular non-symlink"):
            read_record_file(fifo, expected_bytes=len(data), expected_sha256=digest)

    with pytest.raises(DatasetError, match="unreadable"):
        read_record_file(
            tmp_path / "absent.tio", expected_bytes=len(data), expected_sha256=digest
        )


def test_growth_after_the_declared_size_fails_closed(tmp_path: Path) -> None:
    data = _document(b"[BEGIN]", b"A=1", b"[END]")
    path = tmp_path / "grown.tio"
    path.write_bytes(data)
    digest = sha256(data).hexdigest()
    path.write_bytes(data + _document(b"[BEGIN]", b"B=2", b"[END]"))

    with pytest.raises(DatasetError, match="failed verification"):
        read_record_file(path, expected_bytes=len(data), expected_sha256=digest)


def test_a_4301_digit_token_is_rejected_before_int_conversion() -> None:
    huge = "9" * 4301

    with pytest.raises(RecordAccessError, match=f"exceeds {MAX_INTEGER_DIGITS} digits") as excinfo:
        parse_int(huge, label="field")
    assert huge not in str(excinfo.value)

    with pytest.raises(RecordAccessError, match=f"exceeds {MAX_INTEGER_DIGITS} digits") as excinfo:
        parse_int("-" + huge, label="field")
    assert huge not in str(excinfo.value)


def test_a_19_digit_boundary_is_the_exact_ceiling() -> None:
    at_limit = "9" * MAX_INTEGER_DIGITS
    over_limit = "9" * (MAX_INTEGER_DIGITS + 1)

    assert parse_int(at_limit, label="field") == int(at_limit)
    with pytest.raises(RecordAccessError, match=f"exceeds {MAX_INTEGER_DIGITS} digits"):
        parse_int(over_limit, label="field")


def test_a_race_between_lstat_and_open_is_redacted_to_the_os_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _document(b"[BEGIN]", b"A=1", b"[END]")
    path = tmp_path / "raced.tio"
    path.write_bytes(data)
    digest = sha256(data).hexdigest()

    def _vanished(*_args: object, **_kwargs: object) -> bytes:
        raise OSError(2, "No such file or directory")

    monkeypatch.setattr(records_module, "read_verified", _vanished)

    with pytest.raises(DatasetError, match="No such file or directory") as excinfo:
        read_record_file(path, expected_bytes=len(data), expected_sha256=digest)
    assert str(tmp_path) not in str(excinfo.value)
    assert "raced.tio" not in str(excinfo.value)
