from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Finding:
    severity: str      # ERROR | WARN | INFO
    rule: str
    message: str
    block_index: int | None = None
    obj_type: str | None = None
    handle: str | None = None
