from __future__ import annotations

import pytest

from simplwin_authoring.parameter_domains import (
    BYTE_SEQUENCE_NOTATION,
    MAX_BYTE_SEQUENCE_LENGTH,
    PARAMETER_VALUE_DOMAINS,
    ParameterDomainError,
    decode_byte_sequence_literal,
    decode_domain_literal,
    decode_ipv4_literal,
    decode_tcp_port_literal,
    decode_text_literal,
    encode_byte_sequence,
    parse_new_byte_sequence,
)


def test_domain_vocabulary_is_exactly_four() -> None:
    assert PARAMETER_VALUE_DOMAINS == {
        "text-literal",
        "ipv4-address-literal",
        "tcp-port-literal",
        "byte-sequence-literal",
    }


def test_text_literal_decodes_by_identity() -> None:
    assert decode_text_literal("Attribute_Code,mute") == {
        "domain": "text-literal",
        "text": "Attribute_Code,mute",
    }
    assert decode_text_literal("") == {"domain": "text-literal", "text": ""}


def test_text_literal_refuses_any_backslash() -> None:
    with pytest.raises(ParameterDomainError, match="backslash"):
        decode_text_literal("198.51.100.54\\x0D")
    with pytest.raises(ParameterDomainError):
        decode_text_literal("\\")


def test_ipv4_literal_happy_path() -> None:
    assert decode_ipv4_literal("198.51.100.54") == {
        "domain": "ipv4-address-literal",
        "form": "present",
        "address": "198.51.100.54",
    }


def test_ipv4_literal_empty_is_explicit_absent() -> None:
    assert decode_ipv4_literal("") == {
        "domain": "ipv4-address-literal",
        "form": "absent",
    }


@pytest.mark.parametrize(
    "literal",
    [
        "not-an-ip",
        "10.0.254.999",
        "10.0.254",
        "198.51.100.54.1",
        "010.0.254.54",
        "198.51.100.54 ",
    ],
)
def test_ipv4_literal_refuses_malformed_or_noncanonical(literal: str) -> None:
    with pytest.raises(ParameterDomainError):
        decode_ipv4_literal(literal)


def test_tcp_port_literal_happy_path() -> None:
    assert decode_tcp_port_literal("502") == {
        "domain": "tcp-port-literal",
        "form": "present",
        "port": 502,
    }
    assert decode_tcp_port_literal("1") == {
        "domain": "tcp-port-literal",
        "form": "present",
        "port": 1,
    }
    assert decode_tcp_port_literal("65535") == {
        "domain": "tcp-port-literal",
        "form": "present",
        "port": 65535,
    }


def test_tcp_port_literal_empty_is_explicit_absent() -> None:
    assert decode_tcp_port_literal("") == {
        "domain": "tcp-port-literal",
        "form": "absent",
    }


@pytest.mark.parametrize(
    "literal",
    ["0", "65536", "-1", "01", "5.0", "five", " 502", "502 ", "+502"],
)
def test_tcp_port_literal_refuses_out_of_range_or_malformed(literal: str) -> None:
    with pytest.raises(ParameterDomainError):
        decode_tcp_port_literal(literal)


def test_byte_sequence_round_trips_every_byte_value() -> None:
    for value in range(256):
        data = bytes([value])
        literal = encode_byte_sequence(data)
        decoded = decode_byte_sequence_literal(literal)
        assert decoded["bytes_hex"] == data.hex().upper()
        assert decoded["notation"] == BYTE_SEQUENCE_NOTATION


def test_byte_sequence_encode_is_total_over_multi_byte_values() -> None:
    data = bytes(range(256))
    literal = encode_byte_sequence(data)
    decoded = decode_byte_sequence_literal(literal)
    assert decoded["byte_count"] == 256
    assert decoded["bytes_hex"] == data.hex().upper()


def test_byte_sequence_empty_is_the_empty_run() -> None:
    assert decode_byte_sequence_literal("") == {
        "domain": "byte-sequence-literal",
        "notation": BYTE_SEQUENCE_NOTATION,
        "byte_count": 0,
        "bytes_hex": "",
    }
    assert encode_byte_sequence(b"") == ""


def test_byte_sequence_literal_reproduces_the_doubled_escape_incident() -> None:

    good = "\\x0D"
    doubled = "\\\\x0D"
    assert decode_byte_sequence_literal(good) == {
        "domain": "byte-sequence-literal",
        "notation": BYTE_SEQUENCE_NOTATION,
        "byte_count": 1,
        "bytes_hex": "0D",
    }
    with pytest.raises(ParameterDomainError):
        decode_byte_sequence_literal(doubled)


@pytest.mark.parametrize(
    "literal",
    [
        "\\\\x0D",
        "\\x0",
        "\\xGG",
        "x0D",
        "\\x0D\\",
        "\\x0d",
        "plain text",
    ],
)
def test_byte_sequence_refuses_anything_outside_its_own_grammar(literal: str) -> None:
    with pytest.raises(ParameterDomainError):
        decode_byte_sequence_literal(literal)


def test_byte_sequence_new_value_has_no_field_for_escape_text() -> None:

    data = parse_new_byte_sequence("0D")
    assert data == b"\x0d"
    literal = encode_byte_sequence(data)
    assert literal == "\\x0D"
    with pytest.raises(ParameterDomainError):
        parse_new_byte_sequence("\\x0D")


def test_byte_sequence_new_value_rejects_odd_length_or_lowercase_hex() -> None:
    with pytest.raises(ParameterDomainError):
        parse_new_byte_sequence("0")
    with pytest.raises(ParameterDomainError):
        parse_new_byte_sequence("0d")


def test_byte_sequence_new_value_bounded() -> None:
    max_hex = "AA" * MAX_BYTE_SEQUENCE_LENGTH
    assert len(parse_new_byte_sequence(max_hex)) == MAX_BYTE_SEQUENCE_LENGTH
    with pytest.raises(ParameterDomainError):
        parse_new_byte_sequence("AA" * (MAX_BYTE_SEQUENCE_LENGTH + 1))


def test_decode_domain_literal_dispatches_to_each_domain() -> None:
    assert decode_domain_literal("text-literal", "hello")["domain"] == "text-literal"
    assert (
        decode_domain_literal("ipv4-address-literal", "203.0.113.1")["domain"]
        == "ipv4-address-literal"
    )
    assert (
        decode_domain_literal("tcp-port-literal", "80")["domain"] == "tcp-port-literal"
    )
    assert (
        decode_domain_literal("byte-sequence-literal", "\\x41")["domain"]
        == "byte-sequence-literal"
    )


def test_decode_domain_literal_refuses_unrecognized_domain() -> None:
    with pytest.raises(ParameterDomainError):
        decode_domain_literal("serial-literal", "anything")


def test_declared_domain_narrower_than_on_disk_value_refuses() -> None:
    with pytest.raises(ParameterDomainError):
        decode_domain_literal("ipv4-address-literal", "Attribute_Code,mute")
    with pytest.raises(ParameterDomainError):
        decode_domain_literal("byte-sequence-literal", "1s")
    with pytest.raises(ParameterDomainError):
        decode_domain_literal("tcp-port-literal", "203.0.113.1")
