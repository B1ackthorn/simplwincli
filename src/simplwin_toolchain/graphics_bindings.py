"""Check source CED identities and fixed pin extents before invoking the compiler."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
import re
from typing import Any, Mapping

from smw_parser.parse_smw import RawDocument

from .graphics_inputs import (
    MAX_GRAPHICS_BYTES, GraphicsInputError, ResolvedGraphicsInputs, _field, _handle,
    validate_definition, discover_graphics_requirements,
)

MAX_CONTROLS = 512
MAX_PINS = 32768
_GUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")


def _integer(values: dict[str, str], key: str, default: str = "0") -> int:
    value = values.get(key, default)
    if re.fullmatch(r"[0-9]{1,9}d?", value) is None:
        raise ValueError(f"{key} is not a bounded integer")
    return int(value.removesuffix("d"))


def _fields(block: Any, *, identical_duplicates: bool = False) -> dict[str, str]:
    values, seen = {}, set()
    for key, value in block.pairs:
        if key != key.strip() or (key.casefold() in seen and not (
            identical_duplicates and key in values and values[key] == value
        )):
            raise ValueError("ambiguous source or definition fields")
        values[key] = value
        seen.add(key.casefold())
    return values


def _definitions(assets: Mapping[str, bytes]) -> dict[str, dict[str, dict[str, str]]]:
    if sum(len(payload) for payload in assets.values()) > MAX_GRAPHICS_BYTES:
        raise ValueError("graphics definition bytes exceed the inspection limit")
    result = {}
    for filename, payload in assets.items():
        validate_definition(payload)
        content = b"".join(line for line in payload.splitlines(keepends=True)
                           if line.strip() and not line.lstrip().startswith(b";"))
        document = RawDocument.parse_bytes(content)
        rows = {}
        for block in document.blocks:
            if block.obj_type != "Symbol":
                continue
            row = _fields(block, identical_duplicates=True)
            guid = row.get("GUID", "")
            if not _GUID.fullmatch(guid) or guid.casefold() in rows:
                raise ValueError("definition GUID is invalid or ambiguous")
            rows[guid.casefold()] = row
            if len(rows) > MAX_CONTROLS:
                raise ValueError("graphics control count exceeds the inspection limit")
        result[filename.casefold()] = rows
    return result


def require_graphics_bindings(source: bytes, graphics: ResolvedGraphicsInputs) -> dict[str, Any]:
    try:
        graphics.validate(source)
        report = _inspect(source, {asset.filename: asset.payload for asset in graphics.assets})
        return {**report, "project_lock_sha256": graphics.project_lock_sha256}
    except GraphicsInputError:
        raise
    except (ValueError, KeyError) as exc:
        raise GraphicsInputError(str(exc), code="VL-GRAPHICS-SOURCE-BINDING") from exc


def _inspect(source: bytes, assets: Mapping[str, bytes]) -> dict[str, Any]:
    if not 0 < len(source) <= MAX_GRAPHICS_BYTES:
        raise ValueError("graphics source size exceeds the inspection limit")
    document = RawDocument.parse_bytes(source)
    definitions = _definitions(assets)
    requirements = {row.device_handle: row.filename.casefold() for row in discover_graphics_requirements(source)}
    symbols = {}
    for block in document.blocks:
        if block.obj_type == "Sm":
            handle = _handle(block, "H")
            if handle in symbols:
                raise ValueError("source symbol handles are ambiguous")
            symbols[handle] = block
    rows = []
    for ced in document.blocks:
        if ced.obj_type != "CED":
            continue
        if len(rows) >= MAX_CONTROLS:
            raise ValueError("source CED count exceeds the inspection limit")
        handle = _handle(ced, "SmH")
        symbol = symbols[handle]
        guid = _field(ced, "GUID")
        if not _GUID.fullmatch(guid):
            raise ValueError(f"CED for symbol H={handle} has an unsupported GUID")
        ancestor, seen = symbol, set()
        while ancestor.get("DvH") is None:
            parent = _handle(ancestor, "PrH")
            if parent in seen or len(seen) >= 64:
                raise ValueError("graphics ancestry is cyclic or exceeds its limit")
            seen.add(parent)
            ancestor = symbols[parent]
        filename = requirements[_handle(ancestor, "DvH")]
        definition = definitions[filename].get(guid.casefold())
        if definition is None:
            raise ValueError(f"symbol H={handle}: GUID is absent from {filename}")
        values = _fields(symbol)
        if definition.get("Name") != values.get("Nm"):
            raise ValueError(f"symbol H={handle}: definition name differs")
        if (
            _integer(definition, "NumFixedParams") != 1
            or _integer(definition, "SmartObjId", "") != _integer(values, "P1", "")
            or {key for key in values if re.fullmatch(r"P[0-9]+", key)} != {"P1"}
        ):
            raise ValueError(f"symbol H={handle}: smart-object parameter differs")
        sides = {}
        for side, direction in (("I", "Input"), ("O", "Output")):
            if side == "I":
                first, second, total = (_integer(values, key) for key in ("n1I", "n2I", "mI"))
                extents = (first, second, total - first - second)
            else:
                first, middle, total = (_integer(values, key) for key in ("n1O", "mO", "tO"))
                extents = (first, middle - first, total - middle)
            if min(extents) < 0 or total > MAX_PINS:
                raise ValueError(f"symbol H={handle}: pin extents are unsupported")
            for partition, extent in enumerate(extents, 1):
                tail = "" if partition == 1 else f"List{partition}"
                if any(_integer(definition, f"{bound}Variable{direction}s{tail}") != extent
                       for bound in ("Min", "Max")):
                    raise ValueError(f"symbol H={handle}: {direction.lower()} partition {partition} count differs")
            sides[direction.lower()] = list(extents)
        rows.append({"symbol_handle": handle, "ced_handle": _handle(ced, "H"),
                     "graphics_filename": filename, "guid": guid, "pin_counts": sides})
    if any(count != 1 for count in Counter(row["symbol_handle"] for row in rows).values()):
        raise ValueError("source CED ownership is ambiguous")
    return {
        "schema_version": "simplwin.graphics-bindings/v1", "passed": True,
        "source_sha256": sha256(source).hexdigest(),
        "controls_checked": len(rows), "controls": rows,
        "claims": {"guid_and_fixed_counts_verified": True, "compiled_structure_verified": False,
                   "visual_behavior_verified": False},
    }
