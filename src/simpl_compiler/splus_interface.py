"""Resolve locked sibling USH bytes for staging; the IDE's staleness check compares USP and USH timestamps."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from .confined_input import ConfinementError, ConfinedInputLimitError, iter_confined_relative_paths, read_confined_regular_file
from .splus_library import LOCK_SCHEMA_VERSION, SPlusLibraryError, _flat_filename, load_managed_lock_document
from .splus_translate import mangle_stem
from .splus_ush import UshError, parse_ush

__all__ = [
    "LOCK_SCHEMA_VERSION",
    "USH_LOCK_SCHEMA_INVALID",
    "USH_NOT_LOCKED",
    "USH_LOCK_MISSING",
    "USH_LOCK_DRIFT",
    "USH_LOCK_AMBIGUOUS",
    "USH_LOCK_SOURCE_DRIFT",
    "USH_LOCK_UNPARSEABLE",
    "USH_INPUT_LIMIT",
    "SPlusInterfaceError",
    "LockedInterface",
    "ResolvedInterface",
    "load_locked_interfaces",
    "resolve_locked_interface",
]

USH_LOCK_SCHEMA_INVALID = "VLP-USH-LOCK-SCHEMA-INVALID"
USH_NOT_LOCKED = "VLP-USH-NOT-LOCKED"
USH_LOCK_MISSING = "VLP-USH-LOCK-MISSING"
USH_LOCK_DRIFT = "VLP-USH-LOCK-DRIFT"
USH_LOCK_AMBIGUOUS = "VLP-USH-LOCK-AMBIGUOUS"
USH_LOCK_SOURCE_DRIFT = "VLP-USH-LOCK-SOURCE-DRIFT"
USH_LOCK_UNPARSEABLE = "VLP-USH-LOCK-UNPARSEABLE"
USH_INPUT_LIMIT = "VLP-USH-INPUT-LIMIT"
MAX_INTERFACE_BYTES = 4 * 1024 * 1024
MAX_INTERFACE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_INTERFACE_MODULES = 512
MAX_INTERFACE_ROOTS = 32


class SPlusInterfaceError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class LockedInterface:
    stem: str
    usp_sha256: str
    ush_sha256: str


@dataclass(frozen=True)
class ResolvedInterface:
    stem: str
    usp_sha256: str
    ush_sha256: str
    payload: bytes
    # The interface's own ``SmplCName``, checked against the staged source's filename.
    source_filename: str


def _require_hex_digest(value: object, subject: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise SPlusInterfaceError(
            USH_LOCK_SCHEMA_INVALID, f"{subject} is not a sha256 hex digest"
        )
    lowered = value.lower()
    if any(character not in "0123456789abcdef" for character in lowered):
        raise SPlusInterfaceError(
            USH_LOCK_SCHEMA_INVALID, f"{subject} is not a sha256 hex digest"
        )
    return lowered


def load_locked_interfaces(
    source: str | Path | Mapping[str, object],
) -> dict[str, LockedInterface]:
    """Index pinned sibling interfaces by case-folded stem in the shared managed lock."""

    if isinstance(source, (str, Path)):
        try:
            document = load_managed_lock_document(source)
        except (OSError, ValueError) as exc:
            raise SPlusInterfaceError(
                USH_LOCK_SCHEMA_INVALID, f"managed lock is unreadable: {exc}"
            ) from exc
    else:
        document = source
    if not isinstance(document, Mapping):
        raise SPlusInterfaceError(
            USH_LOCK_SCHEMA_INVALID, "managed lock is not a JSON object"
        )
    version = document.get("schema_version")
    if version != LOCK_SCHEMA_VERSION:
        raise SPlusInterfaceError(
            USH_LOCK_SCHEMA_INVALID,
            f"lock schema {version!r} is not {LOCK_SCHEMA_VERSION!r}",
        )
    rows = document.get("modules", ())
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise SPlusInterfaceError(
            USH_LOCK_SCHEMA_INVALID, "managed lock 'modules' is not a list"
        )
    if len(rows) > MAX_INTERFACE_MODULES:
        raise SPlusInterfaceError(USH_INPUT_LIMIT, "managed lock exceeds the module-count limit")
    interfaces: dict[str, LockedInterface] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise SPlusInterfaceError(
                USH_LOCK_SCHEMA_INVALID, "managed lock module row is not an object"
            )
        stem = row.get("stem")
        try:
            stem = _flat_filename(stem, "module stem")
        except SPlusLibraryError as exc:
            raise SPlusInterfaceError(
                USH_LOCK_SCHEMA_INVALID, str(exc)
            ) from exc
        folded = stem.casefold()
        if folded in interfaces:
            raise SPlusInterfaceError(
                USH_LOCK_SCHEMA_INVALID,
                f"managed lock names module stem {stem!r} more than once",
            )
        interfaces[folded] = LockedInterface(
            stem=stem,
            usp_sha256=_require_hex_digest(row.get("usp_sha256"), f"{stem} usp_sha256"),
            ush_sha256=_require_hex_digest(row.get("ush_sha256"), f"{stem} ush_sha256"),
        )
    return interfaces


def _candidate_names(usp_filename: str) -> tuple[str, ...]:
    """Retained copies can use the assembly's mangled stem in place of the source stem."""

    try:
        _flat_filename(usp_filename, "SIMPL+ source filename")
    except SPlusLibraryError as exc:
        raise SPlusInterfaceError(USH_LOCK_SOURCE_DRIFT, str(exc)) from exc
    stem = Path(usp_filename).stem
    names = [f"{stem}.ush"]
    mangled = f"{mangle_stem(stem)}.ush"
    if mangled.casefold() != names[0].casefold():
        names.append(mangled)
    return tuple(names)


def resolve_locked_interface(
    usp_filename: str,
    usp_bytes: bytes,
    *,
    interfaces: Mapping[str, LockedInterface],
    search_roots: Iterable[str | Path],
) -> ResolvedInterface:
    candidate_names = _candidate_names(usp_filename)
    stem = Path(usp_filename).stem
    locked = interfaces.get(mangle_stem(stem).casefold()) or interfaces.get(
        stem.casefold()
    )
    if locked is None:
        raise SPlusInterfaceError(
            USH_NOT_LOCKED,
            f"managed lock names no interface for module stem {stem!r}",
        )

    source_digest = sha256(usp_bytes).hexdigest()
    if source_digest != locked.usp_sha256:
        raise SPlusInterfaceError(
            USH_LOCK_SOURCE_DRIFT,
            f"locked module {locked.stem!r} pins source {locked.usp_sha256} but "
            f"the staged .usp hashes to {source_digest}: its locked interface "
            "describes different source and would rebind every instance's pins",
        )

    found: dict[str, bytes] = {}
    total = 0
    try:
        for index, root in enumerate(search_roots):
            if index >= MAX_INTERFACE_ROOTS:
                raise SPlusInterfaceError(USH_INPUT_LIMIT, "interface search exceeds the root-count limit")
            base = Path(root).expanduser()
            for name in candidate_names:
                for relative in iter_confined_relative_paths(base, name, recursive=False):
                    confined = read_confined_regular_file(base, relative, maximum=MAX_INTERFACE_BYTES)
                    if confined is None:
                        continue
                    total += len(confined.payload)
                    if total > MAX_INTERFACE_TOTAL_BYTES:
                        raise SPlusInterfaceError(USH_INPUT_LIMIT, "interface search exceeds the total-byte limit")
                    found.setdefault(sha256(confined.payload).hexdigest(), confined.payload)
                    if len(found) > 1:
                        raise SPlusInterfaceError(
                            USH_LOCK_AMBIGUOUS, f"locked interface for {locked.stem!r} resolves to byte-different files",
                        )
    except ConfinedInputLimitError as exc:
        raise SPlusInterfaceError(USH_INPUT_LIMIT, str(exc)) from exc
    except ConfinementError as exc:
        raise SPlusInterfaceError(USH_LOCK_MISSING, str(exc)) from exc
    if not found:
        raise SPlusInterfaceError(
            USH_LOCK_MISSING,
            f"locked interface for {locked.stem!r} was not found under any "
            "supplied search root",
        )
    digest, payload = next(iter(found.items()))
    if digest != locked.ush_sha256:
        raise SPlusInterfaceError(
            USH_LOCK_DRIFT,
            f"locked interface for {locked.stem!r} pins {locked.ush_sha256} but "
            f"the file on disk hashes to {digest}",
        )
    try:
        interface = parse_ush(payload)
    except UshError as exc:
        raise SPlusInterfaceError(
            USH_LOCK_UNPARSEABLE,
            f"locked interface for {locked.stem!r} is not readable: {exc}",
        ) from exc
    declared = interface.source_filename
    if declared and declared.casefold() != usp_filename.casefold():
        raise SPlusInterfaceError(
            USH_LOCK_SOURCE_DRIFT,
            f"locked interface for {locked.stem!r} names source {declared!r}, "
            f"not the staged {usp_filename!r}",
        )
    return ResolvedInterface(
        stem=locked.stem,
        usp_sha256=locked.usp_sha256,
        ush_sha256=locked.ush_sha256,
        payload=payload,
        source_filename=declared,
    )
