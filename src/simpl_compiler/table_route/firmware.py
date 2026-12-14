"""Minimum firmware required by the control system, emitted symbols and runtime."""

from __future__ import annotations

import re

from .image import ImageBuildError

_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,2}\Z")
# Only this generation's symbol revision lookup has been qualified.
_SYMBOL_REVISION_KEYS = {"6": "SysRev6"}
UNREADABLE = "firmware-revision-unreadable"
_RUNTIME_MINIMUM = re.compile(r"^Min3SeriesFirmware=(.*)$", re.M)


def _version(text: str, subject: str) -> tuple[int, int, int]:
    if not _VERSION.fullmatch(text):
        raise ImageBuildError(f"{UNREADABLE}: {subject}")
    parts = tuple(int(part) for part in text.split("."))
    return (*parts, 0) if len(parts) == 2 else parts


def _rack_environment(header, io):
    rack = header.get("CnC") if header is not None else None
    return io.environments.get(int(rack)) if io is not None and rack is not None and rack.isdigit() else None


def rack_environment(document, io):
    return _rack_environment(document.header, io)


def header_splus_series(header, io) -> int | None:
    environment = _rack_environment(header, io)
    return {"6": 3, "7": 4}.get(environment.get("CompilerRackType")) if environment is not None else None


def splus_series(document, io) -> int | None:
    return header_splus_series(document.header, io)


def minimum(built, document, io, *, base: str, runtime: str | None = None) -> str:
    """The numeric maximum; an unqualified generation keeps the existing symbol policy."""

    environment = rack_environment(document, io)
    required = _version(base, "compiler minimum")
    key = None
    if environment is not None:
        stated = environment.get("MinSysRev")
        if stated is None:
            raise ImageBuildError(f"{UNREADABLE}: control system MinSysRev")
        required = _version(stated, "control system MinSysRev")
        key = _SYMBOL_REVISION_KEYS.get(environment.get("CompilerRackType"))
    if key is not None:
        for item in built.items:
            definition = item.instance.definition
            revision = _last(definition, key) if definition is not None else None
            if revision is not None:
                required = max(required, _version(revision, f"{item.record.path} {key}"))
    if runtime is not None:
        required = max(required, _version(runtime, "SIMPL+ runtime minimum"))
    return f"{required[0]}.{required[1]:03d}.{required[2]:04d}"


def _last(definition, key: str) -> str | None:
    # A revision stated twice in one entry counts by its last statement, as the vendor reads it.
    return next((value for name, value in reversed(definition.pairs) if name == key), None)


def runtime_minimum(runtime) -> str | None:
    """Read the minimum from an include-version INI supplied in the locked runtime set."""

    revisions = set()
    for item in runtime:
        if item.name.casefold().endswith(".ini"):
            for match in _RUNTIME_MINIMUM.finditer(item.data.decode("latin-1")):
                revisions.add(_version(match.group(1).strip(), "SIMPL+ runtime minimum"))
    if len(revisions) > 1:
        raise ImageBuildError("firmware-runtime-minimum-ambiguous: locked runtime")
    if not revisions:
        return None
    revision = revisions.pop()
    return f"{revision[0]}.{revision[1]:03d}.{revision[2]:04d}"
