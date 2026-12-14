from __future__ import annotations

from . import _platform


def group_other_bits(mode: int) -> int:
    """Windows mode bits do not represent ACL privacy, so return zero there."""

    return 0 if _platform.is_windows() else mode & 0o077
