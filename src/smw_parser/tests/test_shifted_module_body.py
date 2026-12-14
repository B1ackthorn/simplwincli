from __future__ import annotations

import pytest

from smw_parser import module_inline
from smw_parser.module_inline import (
    ModuleDecodeLimitError,
    classify_module_source,
    decode_shifted_module_body,
)
from smw_parser.parse_smw import RawDocument

PLAIN = b"[\nObjTp=Sm\nH=4\nSmC=156\nNm=Logic\nmC=0\n]\n"
HEADER = b"[\nObjTp=Hd\n]\nFeSchVr=001\n"


def _shift(text: bytes) -> bytes:
    blocks = []
    for at in range(0, len(text), 1024):
        block = text[at:at + 1024]
        value, bits = int.from_bytes(block, "big"), 8 * len(block)
        blocks.append(((value << 1 | value >> bits - 1) & (1 << bits) - 1).to_bytes(len(block), "big"))
    return HEADER + b"".join(blocks)


def test_a_shifted_body_round_trips_to_its_plain_text() -> None:
    assert decode_shifted_module_body(_shift(PLAIN)) == PLAIN


def test_a_decoded_body_parses_as_an_ordinary_document() -> None:
    document = RawDocument.parse_bytes(
        decode_shifted_module_body(_shift(PLAIN)), tolerant=True
    )

    symbols = [block for block in document.blocks if block.obj_type == "Sm"]
    assert [block.get("Nm") for block in symbols] == ["Logic"]


def test_the_run_length_escape_is_expanded() -> None:
    payload = b"A" + b"\x1e" + b"12" + b"\x1d" + b"Z" + b"\x1f" + b"B"

    assert decode_shifted_module_body(_shift(payload)) == b"A" + b"Z" * 12 + b"B"


def test_a_body_without_the_marker_is_returned_unchanged() -> None:
    assert decode_shifted_module_body(PLAIN) is PLAIN


def test_a_marked_body_whose_payload_is_not_shifted_text_is_unchanged() -> None:
    payload = b"[\nObjTp=Hd\n]\nFeSchVr=001\nplain trailing text\n"

    assert decode_shifted_module_body(payload) == payload


def test_a_top_bit_carried_into_the_previous_byte_is_restored() -> None:
    text = b"; Reserved \x96 Use \xa9 2020\r\n" + PLAIN
    shifted = _shift(text)

    assert any(byte & 1 for byte in shifted)
    assert decode_shifted_module_body(shifted) == text


def test_each_block_rotates_on_its_own() -> None:
    text = b"\x93" + b"x" * 1023 + b"\x94" + PLAIN
    shifted = _shift(text)

    assert shifted[len(HEADER) + 1023] & 1 and shifted[-1] & 1
    assert decode_shifted_module_body(shifted) == text


def test_a_field_a_block_carries_is_removed() -> None:
    text = PLAIN * 20
    field = b"*PP*0123456789abcdef*EPP*"
    first = 1024 - len(field)

    decoded = decode_shifted_module_body(_shift(text[:first] + field + text[first:]))

    assert decoded == text


def test_a_run_the_field_splits_is_whole_again_once_the_field_is_removed() -> None:
    field = b"*PP*0123456789abcdef*EPP*"
    lead = b"x" * (1024 - len(field) - 3)
    stored = lead + b"\x1e4" + field + b"\x1d \x1fINTEGER i;\n"

    assert decode_shifted_module_body(_shift(stored)) == lead + b"    INTEGER i;\n"


@pytest.mark.parametrize("text", [
    PLAIN + b"*EPP*" + PLAIN + b"*PP*" + PLAIN,
    b"x" * 1020 + b"*PP*" + b"y" * 8 + b"*EPP*" + PLAIN,
])
def test_a_field_not_closed_after_it_opens_in_one_block_is_kept(text: bytes) -> None:
    assert decode_shifted_module_body(_shift(text)) == text


def test_a_stored_nul_is_not_the_shifted_form() -> None:
    payload = _shift(b"\x80A\n" + PLAIN)

    assert b"\x00" in payload
    assert decode_shifted_module_body(payload) is payload


@pytest.mark.parametrize("control", [b"\x00", b"\x07", b"\x0c", b"\x1a", b"\x7f", b"\x81", b"\x8d", b"\x9d"])
def test_a_payload_unshifting_to_a_byte_text_cannot_hold_is_unchanged(control: bytes) -> None:
    payload = _shift(b"A" + control + b"B\n")

    assert decode_shifted_module_body(payload) is payload


def test_an_empty_payload_after_the_marker_decodes_to_nothing() -> None:
    assert decode_shifted_module_body(b"FeSchVr=001\n") == b""


@pytest.mark.parametrize("line_end", [b"\r\n", b"\r"])
def test_the_marker_line_may_end_in_any_line_end(line_end: bytes) -> None:
    payload = _shift(PLAIN).replace(b"FeSchVr=001\n", b"FeSchVr=001" + line_end, 1)

    assert decode_shifted_module_body(payload) == PLAIN


def test_decoding_does_not_change_the_compiled_only_build_disposition() -> None:
    shifted = _shift(PLAIN)

    facts = classify_module_source(shifted, "Mod.umc", source_name="Mod.umc")

    assert facts.status == "compiled_only"
    assert decode_shifted_module_body(shifted) == PLAIN


def _run(count: bytes, character: bytes = b"A") -> bytes:
    return b"\x1e" + count + b"\x1d" + character + b"\x1f"


@pytest.mark.parametrize("count", [b"999999999999999999", b"9" * 5000])
def test_huge_repeat_counts_are_refused_without_expansion(count: bytes) -> None:
    with pytest.raises(ModuleDecodeLimitError, match="run exceeds"):
        decode_shifted_module_body(_shift(_run(count)))


@pytest.mark.parametrize("body", [
    _run(b"33"), _run(b"16") + _run(b"17"), b"X" + _run(b"32"), _run(b"32") + b"X", b"X" * 33,
])
def test_total_expansion_includes_runs_and_literal_bytes(monkeypatch, body: bytes) -> None:
    monkeypatch.setattr(module_inline, "MAX_DECODED_MODULE_BYTES", 32)
    with pytest.raises(ModuleDecodeLimitError, match="decoded byte limit"):
        decode_shifted_module_body(_shift(body))


def test_exact_limit_zero_runs_and_leading_zero_counts(monkeypatch) -> None:
    monkeypatch.setattr(module_inline, "MAX_DECODED_MODULE_BYTES", 32)
    body = b"X" + _run(b"0", b"Z") + _run(b"0" * 5000 + b"30") + b"Y"
    assert decode_shifted_module_body(_shift(body)) == b"X" + b"A" * 30 + b"Y"


def test_encoded_limit_applies_only_to_shifted_bodies(monkeypatch) -> None:
    monkeypatch.setattr(module_inline, "MAX_MODULE_SOURCE_BYTES", 16)
    with pytest.raises(ModuleDecodeLimitError, match="encoded body"):
        decode_shifted_module_body(_shift(b"A" * 17))
    plain = b"FeSchVr=001\n" + b"plain text " * 2
    assert decode_shifted_module_body(plain) is plain


def test_malformed_run_escape_is_preserved() -> None:
    body = b"\x1e-2\x1dA\x1f|\x1e2A\x1f|\x1e2\x1dA"
    assert decode_shifted_module_body(_shift(body)) == body
