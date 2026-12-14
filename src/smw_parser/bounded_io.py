from __future__ import annotations

from hashlib import sha256
from pathlib import Path


MAX_SOURCE_BYTES = 64 * 1024 * 1024


class BoundedReadError(ValueError):
    """A bounded read exceeded or disagreed with its declared contract."""


def _limit(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def read_bounded(
    path: str | Path,
    *,
    maximum: int = MAX_SOURCE_BYTES,
) -> bytes:
    """Read a complete file while allocating at most ``maximum + 1`` bytes."""

    maximum = _limit(maximum, "maximum")
    with Path(path).open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise BoundedReadError(f"source exceeds the {maximum}-byte limit")
    return data


def read_verified(
    path: str | Path,
    *,
    expected_bytes: int,
    expected_sha256: str | None = None,
    maximum: int = MAX_SOURCE_BYTES,
) -> bytes:
    """Check size and digest on the same bytes the caller will consume."""

    expected_bytes = _limit(expected_bytes, "expected_bytes")
    maximum = _limit(maximum, "maximum")
    if expected_bytes > maximum:
        raise BoundedReadError("declared source size exceeds the product limit")
    with Path(path).open("rb") as stream:
        # Reading one extra byte distinguishes exact size from a file that grew after it was declared.
        data = stream.read(expected_bytes + 1)
    if len(data) != expected_bytes:
        raise BoundedReadError("source size disagrees with the declared size")
    if expected_sha256 is not None and sha256(data).hexdigest() != expected_sha256:
        raise BoundedReadError("source digest disagrees with the declared digest")
    return data
