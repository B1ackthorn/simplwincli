"""Detect embedded Authenticode certificates on SIMPL# assemblies without deciding signer trust."""

from __future__ import annotations

import struct


# Authenticode's encapsulated content type is SPC_INDIRECT_DATA_OBJID.
_SPC_INDIRECT_DATA = bytes.fromhex("060a2b060104018237020104")


def _has_certificates(data: bytes, start: int, end: int) -> bool:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization.pkcs7 import load_der_pkcs7_certificates

    # WIN_CERTIFICATE can include alignment padding after the outer DER sequence.
    if end - start < 2 or data[start] != 0x30:
        return False
    size = data[start + 1]
    cursor = start + 2
    if size >= 128:
        width = size - 128
        if not 1 <= width <= 4 or cursor + width > end:
            return False
        size = int.from_bytes(data[cursor:cursor + width], "big")
        cursor += width
    stop = cursor + size
    if not 0 <= end - stop < 8 or any(data[stop:end]):
        return False
    if data.find(_SPC_INDIRECT_DATA, cursor, stop) < 0:
        return False
    try:
        return bool(load_der_pkcs7_certificates(data[start:stop]))
    except (UnsupportedAlgorithm, ValueError):
        return False


def has_authenticode_certificate(data: bytes) -> bool:
    """Check the PE certificate table only. A CLI strong name is a separate field."""
    try:
        if data[:2] != b"MZ":
            return False
        pe, = struct.unpack_from("<I", data, 60)
        if data[pe:pe + 4] != b"PE\0\0":
            return False
        sections, optional_size = struct.unpack_from("<H12xH", data, pe + 6)
        optional = pe + 24
        magic, = struct.unpack_from("<H", data, optional)
        if magic not in (0x10B, 0x20B):
            return False
        directories = optional + (112 if magic == 0x20B else 96)
        count, = struct.unpack_from("<I", data, directories - 4)
        table = optional + optional_size
        if count < 5 or directories + count * 8 > table:
            return False
        # Unlike other PE directories, the certificate table uses a file offset.
        cursor, size = struct.unpack_from("<II", data, directories + 4 * 8)
        end = cursor + size
        headers, = struct.unpack_from("<I", data, optional + 60)
        if cursor % 8 or size % 8 or end > len(data) or cursor < max(headers, table + sections * 40):
            return False
        for section in range(sections):
            length, offset = struct.unpack_from("<II", data, table + section * 40 + 16)
            if length and offset + length > cursor:
                return False
        found = False
        while cursor < end:
            length, revision, kind = struct.unpack_from("<IHH", data, cursor)
            if length <= 8 or cursor + length > end:
                return False
            if (revision, kind) == (0x0200, 2):
                found |= _has_certificates(data, cursor + 8, cursor + length)
            cursor += (length + 7) & ~7
        return found
    except struct.error:
        return False
