from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import pytest

from smw_parser.bounded_io import (
    BoundedReadError,
    read_bounded,
    read_verified,
)
from smw_parser.module_inline import resolve_plaintext_umc
from smw_parser.pin_names import PinNameResolver
from smw_parser.sig_parser import HEADER, parse_sig
from smw_parser.ush_sig import ush_signature


def test_complete_read_uses_limit_plus_one_contract(tmp_path: Path) -> None:
    exact = tmp_path / "exact.bin"
    exact.write_bytes(b"abcde")
    assert read_bounded(exact, maximum=5) == b"abcde"

    over = tmp_path / "over.bin"
    over.write_bytes(b"abcdef")
    with pytest.raises(BoundedReadError, match="exceeds"):
        read_bounded(over, maximum=5)


def test_verified_read_binds_length_and_digest_in_one_read(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    payload = b"content-bound"
    source.write_bytes(payload)
    digest = sha256(payload).hexdigest()
    assert read_verified(
        source,
        expected_bytes=len(payload),
        expected_sha256=digest,
    ) == payload

    source.write_bytes(payload + b"!")
    with pytest.raises(BoundedReadError, match="size"):
        read_verified(
            source,
            expected_bytes=len(payload),
            expected_sha256=digest,
        )

    source.write_bytes(b"X" * len(payload))
    with pytest.raises(BoundedReadError, match="digest"):
        read_verified(
            source,
            expected_bytes=len(payload),
            expected_sha256=digest,
        )


@pytest.mark.parametrize("bad", (-1, True, 1.5))
def test_invalid_limits_fail_before_opening(tmp_path: Path, bad: object) -> None:
    missing = tmp_path / "missing.bin"
    with pytest.raises(ValueError, match="non-negative integer"):
        read_bounded(missing, maximum=bad)  # type: ignore[arg-type]


def test_parser_sidecar_readers_never_call_path_read_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sig = tmp_path / "empty.sig"
    sig.write_bytes(HEADER)
    ush = tmp_path / "Sidecar.ush"
    ush.write_bytes(b"[BEGIN]\r\nObjTp=Symbol\r\nInputCue1=[In]\r\n[END]\r\n")
    umc = tmp_path / "Macro.umc"
    umc.write_bytes(b"[\r\nObjTp=Sm\r\nH=1\r\nNm=NOT\r\n]\r\n")

    def unbounded_read_forbidden(_path: Path) -> bytes:
        raise AssertionError("Path.read_bytes must not be used by product readers")

    monkeypatch.setattr(Path, "read_bytes", unbounded_read_forbidden)
    assert parse_sig(sig).entries == []
    assert ush_signature(ush)["families"]["InputCue"][0][1] == "[In]"
    assert resolve_plaintext_umc("Macro.umc", [tmp_path]).status == "resolved"

    resolver = PinNameResolver(tmp_path)
    assert resolver._umc_symbol_block("Macro.umc") is None
