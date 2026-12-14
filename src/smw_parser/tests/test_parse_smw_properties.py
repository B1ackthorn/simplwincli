from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from smw_parser import parse_smw
from smw_parser.parse_smw import (
    LossyDocumentError,
    RawBlock,
    RawDocument,
    SmwFramingError,
    SmwParseError,
    SmwResourceLimitError,
)


_KEY_ALPHABET = "".join(
    chr(c) for c in range(0x20, 0x7F) if chr(c) not in "=[]"
) + "".join(chr(c) for c in range(0xA0, 0x100))
_VALUE_ALPHABET = "".join(chr(c) for c in range(0x20, 0x7F)) + "".join(
    chr(c) for c in range(0xA0, 0x100)
)


def _sample(alphabet: str, seed: int, length: int) -> str:
    out = []
    state = seed
    for _ in range(length):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append(alphabet[state % len(alphabet)])
    return "".join(out)


def _build_document(seed: int) -> list[list[tuple[str, str]]]:
    shared_value = _sample(_VALUE_ALPHABET, seed + 1, 6)
    block1 = [
        ("ObjTp", "Sg"),
        ("H", str(100 + seed)),
        ("Nm", _sample(_KEY_ALPHABET, seed + 2, 5)),
        ("Cmn1", ""),
        ("Dup", "first"),
        ("Dup", "second"),
        ("Shared", shared_value),
    ]
    block2 = [
        ("ObjTp", "Sm"),
        ("H", str(200 + seed)),
        ("Nm", _sample(_KEY_ALPHABET, seed + 3, 7)),
        ("Shared", shared_value),
        ("I1", "100"),
    ]
    block3 = [
        ("ObjTp", "Hd"),
        ("PrNm", _sample(_VALUE_ALPHABET, seed + 4, 12)),
    ]
    return [block1, block2, block3]


def _serialize(blocks: list[list[tuple[str, str]]], newline: bytes, final_newline: bool) -> bytes:
    parts: list[bytes] = []
    for pairs in blocks:
        parts.append(b"[" + newline)
        for k, v in pairs:
            parts.append(f"{k}={v}".encode("latin-1") + newline)
        parts.append(b"]" + newline)
    out = b"".join(parts)
    if not final_newline:
        assert out.endswith(newline)
        out = out[: -len(newline)]
    return out


def _write(tmp_path: Path, name: str, content: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(content)
    return p


@pytest.mark.parametrize(
    "newline,final_newline,seed",
    [
        (nl, fnl, seed)
        for nl in (b"\r\n", b"\n")
        for fnl in (True, False)
        for seed in (1, 2, 3)
    ],
)
def test_valid_document_round_trips_byte_exact(
    tmp_path: Path, newline: bytes, final_newline: bool, seed: int
) -> None:
    blocks = _build_document(seed)
    original = _serialize(blocks, newline, final_newline)
    path = _write(tmp_path, "doc.smw", original)

    doc = RawDocument.parse(path)
    assert doc.lossy is False
    assert doc.newline == newline
    assert [b.pairs for b in doc.blocks] == blocks
    assert doc.to_bytes() == original

    out_path = tmp_path / "roundtrip.smw"
    doc.write(out_path)
    assert out_path.read_bytes() == original


def test_unmatched_close_bracket_is_rejected(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"]\r\n")
    with pytest.raises(SmwFramingError, match="unmatched close bracket"):
        RawDocument.parse(p)


def test_nested_open_before_close_is_rejected(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nA=1\r\n[\r\nB=2\r\n]\r\n")
    with pytest.raises(SmwFramingError, match="nested block open before close"):
        RawDocument.parse(p)


def test_eof_with_unclosed_block_is_rejected(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nA=1\r\n")
    with pytest.raises(SmwFramingError, match="EOF with unclosed block"):
        RawDocument.parse(p)


def test_malformed_line_without_equals_is_rejected(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nnotafield\r\n]\r\n")
    with pytest.raises(SmwFramingError, match="malformed line"):
        RawDocument.parse(p)


def test_stray_line_outside_block_is_rejected(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nA=1\r\n]\r\nstray\r\n")
    with pytest.raises(SmwFramingError, match="line outside any block"):
        RawDocument.parse(p)


def test_parse_error_types_are_stable_bounded_value_errors() -> None:
    assert issubclass(SmwFramingError, SmwParseError)
    assert issubclass(SmwResourceLimitError, SmwParseError)
    assert issubclass(LossyDocumentError, SmwParseError)
    assert issubclass(SmwParseError, ValueError)


def test_error_messages_do_not_echo_unbounded_content(tmp_path: Path, monkeypatch) -> None:
    huge_line = "X" * 5000
    monkeypatch.setattr(parse_smw, "_MAX_LINE_BYTES", 10_000)
    p = _write(tmp_path, "bad.smw", ("[\r\n" + huge_line + "\r\n]\r\n").encode("latin-1"))
    with pytest.raises(SmwFramingError) as exc_info:
        RawDocument.parse(p)
    message = str(exc_info.value)
    assert len(message) < 500
    assert huge_line not in message


def test_bounded_helper_truncates_and_reports_original_length() -> None:
    text = "y" * 500
    out = parse_smw._bounded(text, limit=50)
    assert len(out) < 150
    assert "450 more chars" in out
    assert text not in out


def test_tolerant_trailing_blob_marks_document_lossy(tmp_path: Path) -> None:
    blocks = _build_document(1)
    valid = _serialize(blocks, b"\r\n", True)
    p = _write(tmp_path, "trailing.smw", valid + b"FeSchVr=1\r\nopaque-binary-tail")

    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == blocks
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()
    with pytest.raises(LossyDocumentError):
        doc.write(tmp_path / "out.smw")


def test_tolerant_blank_line_inside_block_marks_lossy_but_keeps_later_blocks(
    tmp_path: Path,
) -> None:
    p = _write(
        tmp_path,
        "blank.smw",
        b"[\r\nA=1\r\n\r\nB=2\r\n]\r\n[\r\nC=3\r\n]\r\n",
    )
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1"), ("B", "2")], [("C", "3")]]
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()


def test_tolerant_unmatched_close_marks_lossy_instead_of_raising(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nA=1\r\n]\r\n]\r\n")
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1")]]


def test_tolerant_nested_open_marks_lossy_and_discards_the_open_block(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nA=1\r\n]\r\n[\r\nB=2\r\n[\r\nC=3\r\n]\r\n")
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1")]]


def test_tolerant_eof_unclosed_block_marks_lossy(tmp_path: Path) -> None:
    p = _write(tmp_path, "bad.smw", b"[\r\nA=1\r\n]\r\n[\r\nB=2\r\n")
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1")]]


def test_clean_tolerant_parse_stays_writable(tmp_path: Path) -> None:
    blocks = _build_document(2)
    original = _serialize(blocks, b"\r\n", True)
    p = _write(tmp_path, "clean.smw", original)

    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is False
    assert doc.to_bytes() == original
    out_path = tmp_path / "clean-out.smw"
    doc.write(out_path)
    assert out_path.read_bytes() == original


def test_pooling_is_content_transparent_around_capacity_and_length_limits(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_LOCAL_STRING_POOL", 2)
    monkeypatch.setattr(parse_smw, "_MAX_POOLED_STRING_CHARS", 4)

    pairs = [
        ("K1", "aaaa"),
        ("K2", "bbbb"),
        ("K3", "cccc"),
        ("K1", "aaaa"),
        ("K4", "eeeee"),
    ]
    content = b"[\r\n" + b"".join(f"{k}={v}\r\n".encode() for k, v in pairs) + b"]\r\n"
    p = _write(tmp_path, "pool.smw", content)

    doc = RawDocument.parse(p)
    assert doc.blocks[0].pairs == pairs
    assert doc.to_bytes() == content


def test_rawblock_set_changes_first_occurrence_or_appends() -> None:
    block = RawBlock([("A", "1"), ("B", "2"), ("A", "3")])
    block.set("A", "changed")
    assert block.pairs == [("A", "changed"), ("B", "2"), ("A", "3")]
    block.set("C", "new")
    assert block.pairs[-1] == ("C", "new")


def test_rawblock_remove_removes_all_occurrences() -> None:
    block = RawBlock([("A", "1"), ("B", "2"), ("A", "3")])
    removed = block.remove("A")
    assert removed == 2
    assert block.pairs == [("B", "2")]
    assert block.remove("Z") == 0


def test_mutation_preserves_document_newline_and_final_newline_framing(tmp_path: Path) -> None:
    for index, (newline, final_newline) in enumerate(
        itertools.product((b"\r\n", b"\n"), (True, False))
    ):
        blocks = _build_document(7)
        original = _serialize(blocks, newline, final_newline)
        p = _write(tmp_path, f"mut{index}.smw", original)

        doc = RawDocument.parse(p)
        doc.blocks[0].set("Nm", "renamed")
        doc.blocks[1].remove("I1")
        out = doc.to_bytes()

        assert doc.newline == newline
        assert out.startswith(b"[" + newline)
        assert out.endswith(newline) == final_newline


@pytest.mark.parametrize("key", ("bad=key", "[key", "key]", "key\r", "key\n"))
def test_set_rejects_key_framing_injection_before_mutation(key: str) -> None:
    block = RawBlock([("A", "1")])
    with pytest.raises(SmwFramingError, match="key contains"):
        block.set(key, "2")
    assert block.pairs == [("A", "1")]


@pytest.mark.parametrize("value", ("first\rsecond", "first\nsecond"))
def test_set_rejects_value_line_injection_before_mutation(value: str) -> None:
    block = RawBlock([("A", "1")])
    with pytest.raises(SmwFramingError, match="value contains"):
        block.set("A", value)
    assert block.pairs == [("A", "1")]


def test_publication_revalidates_directly_constructed_pairs() -> None:
    doc = RawDocument(blocks=[RawBlock([("safe", "line\ninjection")])])
    with pytest.raises(SmwFramingError, match="value contains"):
        doc.to_bytes()


def test_source_byte_ceiling_enforced_before_reading(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_SOURCE_BYTES", 10)
    p = _write(tmp_path, "big.smw", b"[\r\nA=1\r\n]\r\n")
    with pytest.raises(SmwResourceLimitError, match="exceeds max bytes"):
        RawDocument.parse(p)


def test_physical_line_ceiling_enforced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_PHYSICAL_LINES", 3)
    p = _write(tmp_path, "lines.smw", b"[\r\nA=1\r\nB=2\r\n]\r\n")
    with pytest.raises(SmwResourceLimitError, match="max physical lines"):
        RawDocument.parse(p)


def test_line_byte_ceiling_enforced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_LINE_BYTES", 5)
    p = _write(tmp_path, "line.smw", b"[\r\nABCDEF=1\r\n]\r\n")
    with pytest.raises(SmwResourceLimitError, match="line exceeds max bytes"):
        RawDocument.parse(p)


def test_block_count_ceiling_enforced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_BLOCKS", 2)
    content = b"".join(b"[\r\nA=1\r\n]\r\n" for _ in range(3))
    p = _write(tmp_path, "blocks.smw", content)
    with pytest.raises(SmwResourceLimitError, match="max blocks"):
        RawDocument.parse(p)


def test_total_field_ceiling_enforced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_TOTAL_FIELDS", 3)
    content = b"[\r\n" + b"".join(f"K{i}=1\r\n".encode() for i in range(4)) + b"]\r\n"
    p = _write(tmp_path, "fields.smw", content)
    with pytest.raises(SmwResourceLimitError, match="max total fields"):
        RawDocument.parse(p)


def test_fields_per_block_ceiling_enforced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_FIELDS_PER_BLOCK", 3)
    content = b"[\r\n" + b"".join(f"K{i}=1\r\n".encode() for i in range(4)) + b"]\r\n"
    p = _write(tmp_path, "fields2.smw", content)
    with pytest.raises(SmwResourceLimitError, match="block exceeds max fields"):
        RawDocument.parse(p)


def test_read_never_calls_unbounded_read_bytes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_SOURCE_BYTES", 10)
    p = _write(tmp_path, "big.smw", b"X" * 100)

    def _boom(self: Path) -> bytes:
        raise AssertionError("read_bytes() must not be called; the read must be bounded")

    monkeypatch.setattr(Path, "read_bytes", _boom)
    with pytest.raises(SmwResourceLimitError, match="exceeds max bytes"):
        RawDocument.parse(p)


def test_read_bounded_helper_caps_at_limit_plus_one_byte(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_SOURCE_BYTES", 5)
    exact = _write(tmp_path, "exact.smw", b"A" * 5)
    assert parse_smw._read_bounded(exact) == b"A" * 5
    over = _write(tmp_path, "over.smw", b"A" * 6)
    with pytest.raises(SmwResourceLimitError, match="exceeds max bytes"):
        parse_smw._read_bounded(over)


class _NoSplitBytes(bytes):

    def split(self, *args: object, **kwargs: object) -> list[bytes]:
        raise AssertionError("split() must not be called before the line-count ceiling check")


def test_physical_line_ceiling_checked_before_allocating_split(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_PHYSICAL_LINES", 1)
    content = b"[\r\nA=1\r\nB=2\r\n]\r\n"
    p = _write(tmp_path, "lines.smw", content)
    monkeypatch.setattr(parse_smw, "_read_bounded", lambda _path: _NoSplitBytes(content))
    with pytest.raises(SmwResourceLimitError, match="max physical lines"):
        RawDocument.parse(p)


def test_mixed_line_endings_cannot_bypass_physical_line_ceiling(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_PHYSICAL_LINES", 4)
    content = b"[\r\nA=1\nB=2\nC=3\nD=4\r\n]\r\n"
    p = _write(tmp_path, "mixed-lines.smw", content)
    with pytest.raises(SmwResourceLimitError, match="max physical lines"):
        RawDocument.parse(p)


def test_lone_cr_endings_cannot_bypass_physical_line_ceiling(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(parse_smw, "_MAX_PHYSICAL_LINES", 3)
    content = b"[\rA=1\rB=2\r]\r"
    p = _write(tmp_path, "cr-only-lines.smw", content)
    with pytest.raises(SmwResourceLimitError, match="max physical lines"):
        RawDocument.parse(p)


def test_leading_blank_line_outside_block_rejected_strict(tmp_path: Path) -> None:
    p = _write(tmp_path, "lead.smw", b"\r\n[\r\nA=1\r\n]\r\n")
    with pytest.raises(SmwFramingError, match="blank line outside any block"):
        RawDocument.parse(p)


def test_leading_blank_line_tolerant_marks_lossy_and_keeps_later_block(tmp_path: Path) -> None:
    p = _write(tmp_path, "lead.smw", b"\r\n[\r\nA=1\r\n]\r\n")
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1")]]
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()
    with pytest.raises(LossyDocumentError):
        doc.write(tmp_path / "out.smw")


def test_between_block_blank_line_rejected_strict(tmp_path: Path) -> None:
    p = _write(tmp_path, "mid.smw", b"[\r\nA=1\r\n]\r\n\r\n[\r\nB=2\r\n]\r\n")
    with pytest.raises(SmwFramingError, match="blank line outside any block"):
        RawDocument.parse(p)


def test_between_block_blank_line_tolerant_marks_lossy_and_keeps_later_block(
    tmp_path: Path,
) -> None:
    p = _write(tmp_path, "mid.smw", b"[\r\nA=1\r\n]\r\n\r\n[\r\nB=2\r\n]\r\n")
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1")], [("B", "2")]]
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()


def test_trailing_extra_blank_line_rejected_strict(tmp_path: Path) -> None:
    p = _write(tmp_path, "trail.smw", b"[\r\nA=1\r\n]\r\n\r\n")
    with pytest.raises(SmwFramingError, match="blank line outside any block"):
        RawDocument.parse(p)


def test_trailing_extra_blank_line_tolerant_marks_lossy(tmp_path: Path) -> None:
    p = _write(tmp_path, "trail.smw", b"[\r\nA=1\r\n]\r\n\r\n")
    doc = RawDocument.parse(p, tolerant=True)
    assert doc.lossy is True
    assert [b.pairs for b in doc.blocks] == [[("A", "1")]]
    with pytest.raises(LossyDocumentError):
        doc.to_bytes()
