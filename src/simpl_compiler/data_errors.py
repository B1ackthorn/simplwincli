"""Share DatasetError without making product leaf modules import the comparison readers."""

from __future__ import annotations


class DatasetError(ValueError):
    """Base error for every comparison-only dataset surface."""
