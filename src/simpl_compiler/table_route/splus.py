"""Derive archive order and instance parameters for compiled SIMPL+ modules."""

from __future__ import annotations

import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from . import classes
from . import image as imaging
from .splus_reuse import Decision

LIBRARY_KEY = re.compile(r"clz(\d+)$")
PARAMETER_FILE_SUFFIX = ".spp"
# Entry kinds of the parameter file; a parameter keeps its image field's tag.
ENTRY_INSTANCE = 1
TAG_DWORD = 2
# The first parameter, the eight reserved fields and the storage fields precede a module's own parameters.
FIRST_PARAMETER_INDEX = 2


@dataclass(frozen=True)
class Library:
    """Linked assemblies precede runtime files, while spare files follow them."""

    linked: tuple[str, ...]
    spare: tuple[str, ...] = ()


@dataclass(frozen=True)
class SplusInputs:
    members: Mapping[str, bytes]
    libraries: Mapping[str, Library]
    # Members every program with compiled modules carries, in archive order.
    runtime: Sequence[str]
    minimum_firmware: str | None = None
    decisions: Sequence[Decision] = ()
    source_libraries: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def library_keys(definition) -> list[str]:
    if definition is None:
        return []
    found = []
    for key in definition.keys():
        match = LIBRARY_KEY.match(key)
        if match:
            found.append((int(match.group(1)), definition.get(key)))
    return [value for _, value in sorted(found) if value]


def instance_libraries(instance) -> list[str]:
    """Source directives take precedence because a stale interface can still name an unlinked library."""

    if instance.stored is not None:
        return list(instance.libraries)
    return library_keys(instance.definition)


@dataclass(frozen=True)
class Layout:
    linked: list[str]
    spare: list[str]


def layout(built: imaging.BuiltImage, inputs: SplusInputs) -> Layout:
    """Each module's assembly in first-use order; the libraries it names follow it, once."""

    return arrange((item.instance for item in built.items), inputs)


def arrange(instances, inputs: SplusInputs) -> Layout:
    linked: list[str] = []
    spare: list[str] = []
    for instance in instances:
        if not instance.compiled:
            continue
        name = classes.compiled_module_library(instance.block.get("Nm", "") or "")
        if name not in linked:
            linked.append(name)
        for library_name in inputs.source_libraries.get(name, ()):
            if library_name not in linked:
                linked.append(library_name)
        for key in instance_libraries(instance):
            library = inputs.libraries.get(key)
            if library is None:
                raise imaging.ImageBuildError(f"library not supplied: {key}")
            for assembly in library.linked:
                if assembly not in linked:
                    linked.append(assembly)
            spare.extend(extra for extra in library.spare if extra not in spare)
    spare = [name for name in spare if name not in linked and name not in inputs.runtime]
    for name in (*linked, *inputs.runtime, *spare):
        if name not in inputs.members:
            raise imaging.ImageBuildError(f"assembly not supplied: {name}")
    return Layout(linked, spare)


def _entry(kind: int, index: int, payload: bytes) -> bytes:
    return struct.pack("<III", 8 + len(payload), kind, index) + payload


def parameter_file(built: imaging.BuiltImage) -> bytes:
    """Per compiled instance with parameters of its own: its path, then each parameter by field position."""

    out = bytearray()
    for item in built.items:
        if not item.instance.compiled:
            continue
        fields = item.record.fields
        start = next((i for i, entry in enumerate(fields) if entry[0] == classes.TAG_COMPILED_MODULE_ENCODING), None)
        if start is None:
            continue
        own = list(enumerate(fields[start + 1 :], FIRST_PARAMETER_INDEX))[classes.COMPILED_MODULE_RESERVED_PARAMETERS :]
        if not own:
            continue
        out += _entry(ENTRY_INSTANCE, 0, item.record.path.encode("utf-16le"))
        for index, (tag, payload) in own:
            out += _entry(tag, index, payload)
    return bytes(out)
