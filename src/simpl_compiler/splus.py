"""The SIMPL+ compiler build stamp and the compiled-name rules shared with the header writer."""

from __future__ import annotations

from pathlib import Path
import re


# The SIMPL+ compiler build stamp that the interface header and a module's map file both carry.
SPLUS_COMPILER_STAMP = "4.06.00"

_COMPILED_STEM = re.compile(r"[^A-Za-z0-9_]")


class SPlusSignatureError(ValueError):
    """The source is outside the byte-backed public-signature subset."""


def compiled_stem(source_name: str | Path) -> str:
    stem = Path(source_name).stem
    normalized = _COMPILED_STEM.sub("_", stem)
    if not normalized:
        raise SPlusSignatureError("source filename has no usable compiled stem")
    return normalized
