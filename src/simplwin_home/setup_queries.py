"""Answer one question about saved Setup maps for the CLI and the MCP server."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .logs import DEFAULT_LIMIT
from .setup_map import HomeMapError, load_setup_map
from .setup_references import (
    configured_actions, configured_callers, configured_changes, find_item, list_gaps, list_items,
)

_TRACES = {"callers": configured_callers, "actions": configured_actions}


def read_map(
    path: str | Path, view: str = "items", *, item_id: str | None = None, label: str | None = None,
    kind: str | None = None, room: str | None = None, native_id: str | int | None = None,
    limit: int = DEFAULT_LIMIT, offset: int = 0, root: Path | None = None,
) -> dict[str, Any]:
    """List items, trace what can run one item (`callers`) or what it runs (`actions`), or list what the map leaves open.

    A server passes the `root` it checked `path` against.
    """

    filtered = any(value is not None for value in (label, kind, room, native_id))
    if view == "gaps" and (filtered or item_id is not None):
        raise HomeMapError("MAP-QUERY-INVALID", "gaps are listed for the whole map. Leave out the item and filters")
    if item_id is not None and filtered:
        raise HomeMapError("MAP-QUERY-INVALID", "an item ID stands alone. Leave out label, kind, room and native ID")
    if view in _TRACES and (native_id is not None or (item_id is None and label is None)):
        raise HomeMapError(
            "MAP-QUERY-INVALID", "give one item ID, or a label with a kind or room if it repeats. "
                                 "List items to turn a native ID into an item ID",
        )
    setup = load_setup_map(path, root)
    if view == "gaps":
        return list_gaps(setup, limit=limit, offset=offset)
    if view != "items":
        chosen = find_item(setup, label, kind=kind, room=room) if item_id is None else item_id
        return _TRACES[view](setup, chosen, limit=limit, offset=offset)
    if item_id is None:
        return list_items(setup, label=label, kind=kind, room=room, native_id=native_id, limit=limit, offset=offset)
    if item_id not in setup.items:
        raise HomeMapError("MAP-ITEM-ABSENT", f"the map has no item {item_id!r:.80}")
    # The listing has no ID filter. No other item can have this ID, whatever the map leaves out.
    page = list_items(setup, limit=1, offset=list(setup.items).index(item_id))
    return {**page, "exhaustive": True, "total": 1, "offset": 0, "next_offset": None, "truncated": False}


def compare_maps(
    before: str | Path, after: str | Path, *, limit: int = DEFAULT_LIMIT, offset: int = 0, root: Path | None = None,
) -> dict[str, Any]:
    maps = []
    for side, path in (("before", before), ("after", after)):
        try:
            maps.append(load_setup_map(path, root))
        except HomeMapError as exc:
            raise HomeMapError(exc.code, f"for the {side} map, {exc.message}") from None
    return configured_changes(*maps, limit=limit, offset=offset)
