from __future__ import annotations

from io import BytesIO
from pathlib import Path
import stat
import zipfile

import pytest

from simplwin_artifact import ArtifactDiffError, load_lpz
from simplwin_artifact import diff as artifact_diff


def test_eocd_signature_inside_stored_entry_data_is_not_ambiguous(
    tmp_path: Path,
) -> None:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("marker.bin", b"before-PK\x05\x06-after")
    path = tmp_path / "embedded-eocd-marker.lpz"
    path.write_bytes(output.getvalue())
    assert len(load_lpz(path).entries) == 1


def _malicious_zip(name: str, data: bytes = b"x", *, attrs: int = 0) -> bytes:
    output = BytesIO()
    # On Windows zipfile rewrites a backslash when it writes a name, so put it back in the bytes.
    stored = name.replace("\\", "|")
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo(stored)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = attrs
        archive.writestr(info, data)
    return output.getvalue().replace(stored.encode(), name.encode())


@pytest.mark.parametrize(
    "name",
    ["../evil", "/absolute", "C:/drive", "safe/stream:ads", "a\\b", "a//b", "a/./b", "bad\x01name"],
)
def test_unsafe_entry_names_fail_closed(name: str, tmp_path: Path) -> None:
    path = tmp_path / "bad.lpz"
    path.write_bytes(_malicious_zip(name))
    with pytest.raises(ArtifactDiffError, match="unsafe|absolute|traversing|drive/ADS"):
        load_lpz(path)


@pytest.mark.parametrize("names", [("Thing.bin", "thing.bin"), ("café", "cafe\u0301")])
def test_case_and_unicode_collisions_fail_closed(
    names: tuple[str, str], tmp_path: Path
) -> None:
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(names[0], b"a")
        archive.writestr(names[1], b"b")
    path = tmp_path / "collision.lpz"
    path.write_bytes(output.getvalue())
    with pytest.raises(ArtifactDiffError, match="colliding"):
        load_lpz(path)


def test_symlink_directory_bomb_and_unsupported_compression_fail_closed(
    tmp_path: Path,
) -> None:
    cases = {
        "symlink.lpz": _malicious_zip(
            "link", b"target", attrs=(stat.S_IFLNK | 0o777) << 16
        ),
        "directory.lpz": _malicious_zip("folder/"),
        "bomb.lpz": _malicious_zip(
            "zeros.bin", b"\x00" * (artifact_diff.MAX_HIGH_RATIO_EXPANDED + 1)
        ),
    }
    bzip = BytesIO()
    with zipfile.ZipFile(bzip, "w", compression=zipfile.ZIP_BZIP2) as archive:
        archive.writestr("entry.bin", b"value")
    cases["bzip.lpz"] = bzip.getvalue()
    for name, payload in cases.items():
        path = tmp_path / name
        path.write_bytes(payload)
        with pytest.raises(ArtifactDiffError):
            load_lpz(path)


def test_entry_names_have_a_response_safe_bound(tmp_path: Path) -> None:
    path = tmp_path / "long-name.lpz"
    path.write_bytes(_malicious_zip("a" * 1025))
    with pytest.raises(ArtifactDiffError, match="unsafe"):
        load_lpz(path)
