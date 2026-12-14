from __future__ import annotations

import ipaddress
import re
from typing import Any

PARAMETER_VALUE_DOMAINS = frozenset(
    {
        "text-literal",
        "ipv4-address-literal",
        "tcp-port-literal",
        "byte-sequence-literal",
    }
)

#: The vendor .ush convention reserves parameter 1 for the reference name (simpl_compiler/splus_ush.py).
RESERVED_MODULE_PARAMETER_REFERENCE_CUE = "[Reference Name]"

#: Canonical uppercase hex escapes give every byte sequence one on-disk representation.
BYTE_SEQUENCE_NOTATION = "backslash-hex"

MAX_BYTE_SEQUENCE_LENGTH = 128

_BACKSLASH_HEX_UNIT = re.compile(r"\\x([0-9A-Fa-f]{2})")
_BACKSLASH_HEX_FULL = re.compile(r"^(?:\\x[0-9A-Fa-f]{2})*$")
_HEX_PAIR_FULL = re.compile(r"^([0-9A-F]{2})*$")


class ParameterDomainError(ValueError):
    """One parameter literal does not decode under its plan-declared domain."""


def decode_text_literal(literal: str) -> dict[str, Any]:
    """Backslashes in SMW text fields have no escape codec and can be confused with byte-sequence notation."""

    if "\\" in literal:
        raise ParameterDomainError(
            "text-literal may not contain a backslash; use "
            "byte-sequence-literal for byte-valued content"
        )
    return {"domain": "text-literal", "text": literal}


def decode_ipv4_literal(literal: str) -> dict[str, Any]:
    if literal == "":
        return {"domain": "ipv4-address-literal", "form": "absent"}
    try:
        address = ipaddress.IPv4Address(literal)
    except ipaddress.AddressValueError as exc:
        raise ParameterDomainError(f"not a dotted-decimal IPv4 address: {exc}") from exc
    if str(address) != literal:
        raise ParameterDomainError(
            "IPv4 address is not in canonical dotted-decimal form"
        )
    return {"domain": "ipv4-address-literal", "form": "present", "address": literal}


_PORT = re.compile(r"^[1-9][0-9]{0,4}$")


def decode_tcp_port_literal(literal: str) -> dict[str, Any]:
    if literal == "":
        return {"domain": "tcp-port-literal", "form": "absent"}
    if not _PORT.fullmatch(literal):
        raise ParameterDomainError(
            "TCP port must be a decimal integer with no leading zero or sign"
        )
    port = int(literal)
    if not 1 <= port <= 65535:
        raise ParameterDomainError("TCP port must be between 1 and 65535")
    return {"domain": "tcp-port-literal", "form": "present", "port": port}


def encode_byte_sequence(data: bytes) -> str:
    return "".join(f"\\x{byte:02X}" for byte in data)


def decode_byte_sequence_literal(literal: str) -> dict[str, Any]:
    """Accept only complete, canonical byte escapes so doubled escapes cannot decode as bytes."""

    if not _BACKSLASH_HEX_FULL.fullmatch(literal):
        raise ParameterDomainError(
            f"byte-sequence-literal must be a run of \\xHH escapes in "
            f"{BYTE_SEQUENCE_NOTATION} notation with nothing else present"
        )
    data = bytes(int(group, 16) for group in _BACKSLASH_HEX_UNIT.findall(literal))
    if encode_byte_sequence(data) != literal:
        raise ParameterDomainError(
            "byte-sequence-literal did not round-trip through its own decoder"
        )
    return {
        "domain": "byte-sequence-literal",
        "notation": BYTE_SEQUENCE_NOTATION,
        "byte_count": len(data),
        "bytes_hex": data.hex().upper(),
    }


def parse_new_byte_sequence(bytes_hex: str) -> bytes:
    """Accept hex pairs in plans so a source escape cannot be escaped twice."""

    if not _HEX_PAIR_FULL.fullmatch(bytes_hex):
        raise ParameterDomainError(
            "new byte-sequence value must be an even-length run of uppercase "
            "hex-pair bytes"
        )
    data = bytes.fromhex(bytes_hex)
    if len(data) > MAX_BYTE_SEQUENCE_LENGTH:
        raise ParameterDomainError(
            f"byte-sequence value may carry at most {MAX_BYTE_SEQUENCE_LENGTH} bytes"
        )
    return data


def decode_domain_literal(domain: str, literal: str) -> dict[str, Any]:
    if domain == "text-literal":
        return decode_text_literal(literal)
    if domain == "ipv4-address-literal":
        return decode_ipv4_literal(literal)
    if domain == "tcp-port-literal":
        return decode_tcp_port_literal(literal)
    if domain == "byte-sequence-literal":
        return decode_byte_sequence_literal(literal)
    raise ParameterDomainError(f"unrecognized parameter domain {domain!r}")


__all__ = [
    "BYTE_SEQUENCE_NOTATION",
    "MAX_BYTE_SEQUENCE_LENGTH",
    "PARAMETER_VALUE_DOMAINS",
    "RESERVED_MODULE_PARAMETER_REFERENCE_CUE",
    "ParameterDomainError",
    "decode_byte_sequence_literal",
    "decode_domain_literal",
    "decode_ipv4_literal",
    "decode_tcp_port_literal",
    "decode_text_literal",
    "encode_byte_sequence",
    "parse_new_byte_sequence",
]
