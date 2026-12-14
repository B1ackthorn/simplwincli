"""Read slot classes and device records from the locked device table."""

from __future__ import annotations

from dataclasses import dataclass, field

from .blocks import Block, indexed_table_blocks

OBJECT_KEY = "ObjTp"
SLOT_OBJECT = "Slot"
DEVICE_OBJECT = "IoDevice"
TREE_OBJECT = "DeviceTree"
ENVIRONMENT_OBJECT = "CompilerEnv"
CODE_KEY = "Code"


@dataclass(frozen=True)
class IoLibrary:
    slots: dict[int, Block] = field(default_factory=dict)
    devices: dict[int, Block] = field(default_factory=dict)
    slots_by_name: dict[str, Block] = field(default_factory=dict)
    # Nodes of the device library's browsing tree, which a device entry names.
    trees: dict[int, Block] = field(default_factory=dict)
    # Compiler environments are selected by the control system's rack code.
    environments: dict[int, Block] = field(default_factory=dict)


def _code(fields: dict[str, str]) -> int | None:
    value = fields.get(CODE_KEY)
    return int(value) if value is not None and value.lstrip("-").isdigit() else None


def parse_io_library(data: bytes) -> IoLibrary:
    slots: dict[int, Block] = {}
    devices: dict[int, Block] = {}
    by_name: dict[str, Block] = {}
    trees: dict[int, Block] = {}
    environments: dict[int, Block] = {}
    for fields, block in indexed_table_blocks(data):
        kind = fields.get(OBJECT_KEY)
        if kind == ENVIRONMENT_OBJECT:
            rack = fields.get("RackCode")
            if rack is not None and rack.isdigit():
                environments.setdefault(int(rack), block)
            continue
        target = {SLOT_OBJECT: slots, DEVICE_OBJECT: devices, TREE_OBJECT: trees}.get(kind)
        code = _code(fields) if target is not None else None
        if code is not None:
            target.setdefault(code, block)
            if kind == SLOT_OBJECT and fields.get("Name") is not None:
                by_name.setdefault(fields["Name"], block)
    return IoLibrary(slots, devices, by_name, trees, environments)
