import struct

import pytest

from simplwin_toolchain.installed_generation import ObservationError, tio_release
from simplwin_toolchain.pe_version import PeVersionError, resource_strings


def _block(key, value=b"", children=(), *, kind=1):
    result = bytearray(struct.pack("<HHH", 0, len(value) // (2 if kind else 1), kind))
    result.extend((key + "\0").encode("utf-16-le"))
    result.extend(b"\0" * (-len(result) % 4))
    result.extend(value)
    for child in children:
        result.extend(b"\0" * (-len(result) % 4))
        result.extend(child)
    struct.pack_into("<H", result, 0, len(result))
    return bytes(result)


def _pe(*versions, key="ProductVersion", identity=None):
    tables = [
        _block(
            f"{0x409 + index:04x}04b0",
            children=[
                _block(key, (value + "\0").encode("utf-16-le")),
                _block("FileVersion", "9.99.99\0".encode("utf-16-le")),
                *[_block(k, (v + "\0").encode("utf-16-le")) for k, v in (identity or {}).items()],
            ],
        )
        for index, value in enumerate(versions)
    ]
    version = _block(
        "VS_VERSION_INFO",
        b"\0" * 52,
        [
            _block("StringFileInfo", children=tables),
        ],
        kind=0,
    )
    resource = bytearray(256)
    for offset, name, child in (
        (0, 16, 0x80000020),
        (32, 1, 0x80000040),
        (64, 1033, 96),
    ):
        struct.pack_into("<H", resource, offset + 14, 1)
        struct.pack_into("<II", resource, offset + 16, name, child)
    struct.pack_into("<IIII", resource, 96, 0x1100, len(version), 0, 0)
    resource.extend(version)
    header = bytearray(512)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 128)
    header[128:132] = b"PE\0\0"
    struct.pack_into("<HH", header, 132, 0x14C, 1)
    struct.pack_into("<H", header, 148, 224)
    struct.pack_into("<H", header, 152, 0x10B)
    struct.pack_into("<I", header, 244, 16)
    struct.pack_into("<II", header, 264, 0x1000, len(resource))
    header[376:384] = b".rsrc\0\0\0"
    struct.pack_into("<IIII", header, 384, len(resource), 0x1000, len(resource), 512)
    return bytes(header + resource)


def _tio(release="1241", *, signature="SYMTIO", extra=b""):
    return (
        b";synthetic\n[BEGIN]\nObjTp=FSgntr\nSgntr="
        + signature.encode()
        + b"\nRelVrs="
        + release.encode()
        + b"\n"
        + extra
        + b"[END]\n"
    )


def test_symbol_release_reads_the_unique_signature():
    assert tio_release(_tio("1242"), "SYMTIO") == "1242"
    assert tio_release(_tio(signature="DVCTIO"), "DVCTIO") == "1241"


def test_tio_signature_is_not_assumed_to_be_first():
    assert tio_release(b"[BEGIN]\nObjTp=Symbol\nCode=1\n[END]\n" + _tio(), "SYMTIO") == "1241"


@pytest.mark.parametrize(
    "blob,state",
    [
        (_tio() + _tio(), "ambiguous"),
        (_tio(extra=b"RelVrs=1241\n"), "malformed"),
        (_tio(extra=b"ObjTp=Other\n"), "malformed"),
        (_tio(signature="DVCTIO"), "malformed"),
        (_tio().replace(b"RelVrs=1241\n", b""), "malformed"),
        (b"[BEGIN]\nObjTp=FSgntr\nRelVrs=1241\n", "malformed"),
        (b";comment only\n", "absent"),
    ],
)
def test_symbol_release_requires_one_unique_matching_declaration(blob, state):
    with pytest.raises(ObservationError) as raised:
        tio_release(blob, "SYMTIO")
    assert raised.value.state == state


def test_pe_reads_product_not_file_version_and_preserves_translation_conflict():
    assert resource_strings(_pe("3.03"), "ProductVersion") == ("3.03",)
    assert resource_strings(_pe("3.03"), "FileVersion") == ("9.99.99",)
    assert resource_strings(_pe("1", "2"), "ProductVersion") == ("1", "2")


def test_orphan_product_version_string_is_not_a_resource():
    with pytest.raises(PeVersionError):
        resource_strings(b"MZ" + ("ProductVersion\0" + "3.03\0").encode("utf-16-le"), "ProductVersion")
    assert resource_strings(_pe("3.03", key="OtherVersion"), "ProductVersion") == ()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda blob: blob[:100],
        lambda blob: blob[:528] + b"\0" * 8 + blob[536:],
        lambda blob: blob.replace(
            "VS_VERSION_INFO".encode("utf-16-le"), "XX_VERSION_INFO".encode("utf-16-le")
        ),
    ],
)
def test_malformed_pe_resource_is_refused(mutate):
    with pytest.raises(PeVersionError):
        resource_strings(mutate(_pe("3.03")), "ProductVersion")
