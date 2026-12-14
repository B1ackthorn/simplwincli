"""Targets and slots a live call takes from a document, collected schema-agnostically; all must be granted."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import errors
from .errors import AccessDenied

MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_NODES = 200_000
MAX_DEPTH = 64

HOST_KEY = "host"
SLOT_KEY = "slot"


def _refuse(detail: str) -> AccessDenied:
    return AccessDenied(errors.DOCUMENT_NOT_BOUND, detail)


def load_document(path: Path) -> Any:
    try:
        raw = Path(path).read_bytes()
    except OSError as failure:
        raise _refuse(f"a bound document could not be read ({type(failure).__name__})") from None
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise _refuse("a bound document is larger than this boundary will parse")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise _refuse("a bound document is not valid UTF-8 JSON") from None


def declared_target(document: Any) -> tuple[frozenset[str], frozenset[int]]:
    hosts: set[str] = set()
    slots: set[int] = set()
    nodes = 0
    stack: list[tuple[Any, int]] = [(document, 0)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            raise _refuse("a bound document is deeper or larger than this boundary will walk")
        if isinstance(value, dict):
            for key, item in value.items():
                if key == HOST_KEY and isinstance(item, str) and item.strip():
                    hosts.add(item.strip())
                elif (
                    key == SLOT_KEY
                    and isinstance(item, int)
                    and not isinstance(item, bool)
                ):
                    slots.add(int(item))
                stack.append((item, depth + 1))
        elif isinstance(value, list):
            for item in value:
                stack.append((item, depth + 1))
    return frozenset(hosts), frozenset(slots)


def read_target(path: Path) -> tuple[frozenset[str], frozenset[int]]:
    hosts, slots = declared_target(load_document(path))
    if not hosts or not slots:
        raise _refuse(
            "a bound document declares no host and slot this boundary can read, "
            "so the slot it would act on cannot be checked"
        )
    return hosts, slots
