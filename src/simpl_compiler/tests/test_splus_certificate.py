import struct

import pytest

from simpl_compiler.splus_certificate import has_authenticode_certificate
from simplwin_clz.tests.managed_assembly import managed_assembly


def test_a_compact_assembly_and_a_cli_strong_name_do_not_prove_authenticode():
    image = bytearray(managed_assembly("Example", (), compact=True))
    assert not has_authenticode_certificate(image)
    struct.pack_into("<I", image, 0x200 + 16, 0x00000009)
    assert not has_authenticode_certificate(image)


@pytest.mark.parametrize(
    "offset, extent, size, revision, kind",
    [
        (0, 8, 8, 0x0200, 2),
        (1, 24, 24, 0x0200, 2),
        (-256, 24, 24, 0x0200, 2),
        (0, 32, 24, 0x0200, 2),
        (0, 24, 32, 0x0200, 2),
        (0, 24, 24, 0x0100, 2),
        (0, 24, 24, 0x0200, 1),
        (0, 24, 24, 0x0200, 2),
    ],
)
def test_invalid_certificate_tables_and_incomplete_pkcs7_are_refused(offset, extent, size, revision, kind):
    image = bytearray(managed_assembly("Example", (), compact=True))
    optional = struct.unpack_from("<I", image, 60)[0] + 24
    struct.pack_into("<II", image, optional + 96 + 4 * 8, len(image) + offset, extent)
    image.extend(struct.pack("<IHH", size, revision, kind))
    image.extend(bytes.fromhex("300c060a2b0601040182370201040000"))
    assert not has_authenticode_certificate(bytes(image))


def test_partial_pe_header_is_refused():
    image = managed_assembly("Example", ())
    for length in range(0, 512):
        assert not has_authenticode_certificate(image[:length])
