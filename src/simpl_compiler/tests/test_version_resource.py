from __future__ import annotations

import struct

import pytest

from simpl_compiler.version_resource import VersionResourceError, pad_string_lengths


def _entry(key: str, value: bytes, kind: int, children: bytes = b"", value_length: int | None = None) -> bytes:
    """One version block with its own length stopping at the end of its value or children."""

    header = struct.pack("<HHH", 0, len(value) if value_length is None else value_length, kind) + key.encode("utf-16le") + b"\0\0"
    header += b"\0" * (-len(header) % 4)
    body = header + value
    if children:
        body += b"\0" * (-len(body) % 4) + children
    return struct.pack("<H", len(body)) + body[2:]


def _string(key: str, text: str) -> bytes:
    value = text.encode("utf-16le") + b"\0\0"
    return _entry(key, value, 1, value_length=len(value) // 2)


def _aligned(blocks: list[bytes]) -> bytes:
    out = b""
    for block in blocks:
        out += b"\0" * (-len(out) % 4) + block
    return out + b"\0" * (-len(out) % 4)


def _resource(strings: list[tuple[str, str]]) -> bytes:
    table = _entry("000004b0", b"", 1, _aligned([_string(*item) for item in strings]))
    info = _entry("StringFileInfo", b"", 1, table)
    root = _entry("VS_VERSION_INFO", b"\0" * 52, 0, _aligned([info]))
    return root + b"\0" * (-len(root) % 4)


def _image(resource: bytes) -> bytes:
    """A minimal PE32 image whose only resource is one RT_VERSION leaf."""

    directory = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 16, 0x80000018)
    directory += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1, 0x80000030)
    directory += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 0, 0x48)
    leaf_at = 0x1000 + len(directory) + 16
    directory += struct.pack("<IIII", leaf_at, len(resource), 0, 0)
    section = directory + resource
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<II", optional, 96 + 16, 0x1000, len(section))
    pe = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional), 0)
    header = b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + pe + bytes(optional)
    table = b".rsrc\0\0\0" + struct.pack("<IIIIIIHHI", len(section), 0x1000, len(section), 0x200, 0, 0, 0, 0, 0x40000040)
    head = header + table
    return head + b"\0" * (0x200 - len(head)) + section


def _lengths(image: bytes) -> list[int]:
    resource = image[0x200 + 0x48 + 16 :]
    out, offset = [], resource.index("000004b0".encode("utf-16le")) + 18
    offset += -offset % 4
    while offset + 6 <= len(resource) and resource[offset : offset + 2] != b"\0\0":
        length = struct.unpack_from("<H", resource, offset)[0]
        out.append(length)
        offset += length
        offset += -offset % 4
    return out


def test_a_string_whose_value_ends_off_alignment_spans_its_padding() -> None:
    image = _image(_resource([("InternalName", "Cam1.dll"), ("FileVersion", "0.0.0.0")]))
    before = _lengths(image)
    after = _lengths(pad_string_lengths(image))
    assert after[0] == before[0] + 2 and after[0] % 4 == 0
    assert after[1] == before[1]


def test_aligned_strings_and_the_rest_of_the_image_are_untouched() -> None:
    image = _image(_resource([("A", "xyz")]))
    assert pad_string_lengths(image) == image


def test_an_image_without_a_version_resource_is_refused() -> None:
    with pytest.raises(VersionResourceError):
        pad_string_lengths(b"MZ" + b"\0" * 200)
