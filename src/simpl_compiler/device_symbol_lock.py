"""Resolve device pin contracts from the pinned build library, which may differ from the authored release."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

__all__ = [
    "DEVICE_SYMBOL_LOCK_SCHEMA",
    "DSL_AMBIGUOUS",
    "DSL_DRIFT",
    "DSL_MALFORMED",
    "DSL_NOT_FOUND",
    "DSL_RELEASE_DISAGREES",
    "DSL_SELECTOR_UNREADABLE",
    "DeviceSymbolLibraryError",
    "DeviceSymbolLibrarySelector",
    "LockedLibraryFile",
    "ResolvedDeviceSymbolLibrary",
    "resolve_device_symbol_library",
]

DEVICE_SYMBOL_LOCK_SCHEMA = "simpl-compiler.device-symbol-lock/v1"

DSL_SELECTOR_UNREADABLE = "DSL-SELECTOR-UNREADABLE"
DSL_NOT_FOUND = "DSL-NOT-FOUND"
DSL_DRIFT = "DSL-DRIFT"
DSL_AMBIGUOUS = "DSL-AMBIGUOUS"
DSL_MALFORMED = "DSL-MALFORMED"
DSL_RELEASE_DISAGREES = "DSL-RELEASE-DISAGREES"

_MAX_LIBRARY_BYTES = 512 * 1024 * 1024

# The library is a flat [BEGIN]/[END] record stream, the same shape .smw uses.
_BEGIN = b"[BEGIN]"
_END = b"[END]"

#: The signature record declares the library release.
_RELEASE_KEY = "RelVrs"
_SIGNATURE_KEY = "Sgntr"
_SIGNATURE_VALUE = "SYMTIO"
_OBJECT_TYPE_KEY = "ObjTp"
_SYMBOL_OBJECT_TYPE = "Symbol"
_CODE_KEY = "Code"

_RELEASE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FLAT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")

_MAX_RECORD_BYTES = 4 * 1024 * 1024
_MAX_FIELDS_PER_RECORD = 65_536


class DeviceSymbolLibraryError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class LockedLibraryFile:
    filename: str
    sha256: str

    @classmethod
    def from_dict(cls, value: Any, label: str) -> "LockedLibraryFile":
        if not isinstance(value, Mapping):
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE, f"{label} is not an object"
            )
        if set(value) != {"filename", "sha256"}:
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE,
                f"{label} must carry exactly a filename and a sha256",
            )
        filename = value.get("filename")
        digest = value.get("sha256")
        if not isinstance(filename, str) or not _FLAT_NAME.fullmatch(filename):
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE, f"{label} filename is not a flat name"
            )
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest.lower())
        ):
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE, f"{label} has no sha256 digest"
            )
        return cls(filename, digest.lower())

    def to_dict(self) -> dict[str, Any]:
        return {"filename": self.filename, "sha256": self.sha256}


@dataclass(frozen=True)
class DeviceSymbolLibrarySelector:
    enumerated: LockedLibraryFile
    compact: LockedLibraryFile
    release: str

    @classmethod
    def from_dict(cls, value: Any) -> "DeviceSymbolLibrarySelector":
        if not isinstance(value, Mapping):
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE, "library selector is not an object"
            )
        if set(value) != {"enumerated", "compact", "release"}:
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE,
                "library selector must carry exactly an enumerated view, a "
                "compact view and a release",
            )
        release = value.get("release")
        if not isinstance(release, str) or not _RELEASE.fullmatch(release):
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE, "library release is malformed"
            )
        enumerated = LockedLibraryFile.from_dict(
            value.get("enumerated"), "enumerated library view"
        )
        compact = LockedLibraryFile.from_dict(
            value.get("compact"), "compact library view"
        )
        if enumerated.filename.casefold() == compact.filename.casefold():
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE,
                "the enumerated and compact library views must be two files",
            )
        if enumerated.sha256 == compact.sha256:
            raise DeviceSymbolLibraryError(
                DSL_SELECTOR_UNREADABLE,
                "the enumerated and compact library views must differ in content",
            )
        return cls(enumerated, compact, release)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enumerated": self.enumerated.to_dict(),
            "compact": self.compact.to_dict(),
            "release": self.release,
        }


def _fields(payload: bytes, *, subject: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for raw_line in payload.split(b"\n"):
        line = raw_line.strip()
        if not line or line.startswith(b";"):
            continue
        key, separator, value = line.partition(b"=")
        if not separator:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} carries a line that is not a field"
            )
        try:
            decoded_key = key.decode("ascii")
            decoded_value = value.decode("latin-1")
        except UnicodeDecodeError as exc:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} carries an undecodable field"
            ) from exc
        if not decoded_key:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} carries an empty field key"
            )
        pairs.append((decoded_key, decoded_value))
        if len(pairs) > _MAX_FIELDS_PER_RECORD:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} carries more fields than are readable"
            )
    return pairs


def _records(payload: bytes, *, subject: str):
    """Library records cannot nest, so a second opening delimiter is a malformed record."""

    position = 0
    while True:
        begin = payload.find(_BEGIN, position)
        if begin < 0:
            return
        body_start = begin + len(_BEGIN)
        end = payload.find(_END, body_start)
        if end < 0:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} has a record that is never closed"
            )
        if payload.find(_BEGIN, body_start, end) >= 0:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} has a record opened inside a record"
            )
        if end - body_start > _MAX_RECORD_BYTES:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} has a record larger than is readable"
            )
        yield payload[body_start:end]
        position = end + len(_END)


def _declared_release(payload: bytes, *, subject: str) -> str:
    found: str | None = None
    for body in _records(payload, subject=subject):
        if _SIGNATURE_KEY.encode("ascii") not in body:
            continue
        pairs = _fields(body, subject=subject)
        mapping: dict[str, list[str]] = {}
        for key, value in pairs:
            mapping.setdefault(key, []).append(value)
        signature = mapping.get(_SIGNATURE_KEY)
        if not signature or signature[0] != _SIGNATURE_VALUE:
            continue
        releases = mapping.get(_RELEASE_KEY)
        if not releases or len(releases) != 1:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} signature declares no single release"
            )
        if found is not None:
            raise DeviceSymbolLibraryError(
                DSL_MALFORMED, f"{subject} declares more than one signature"
            )
        found = releases[0]
    if found is None or not _RELEASE.fullmatch(found):
        raise DeviceSymbolLibraryError(
            DSL_MALFORMED, f"{subject} declares no readable release"
        )
    return found


def _symbol_record(payload: bytes, code: int, *, subject: str) -> dict[str, list[str]]:
    needle = f"{_CODE_KEY}={code}".encode("ascii")
    found: dict[str, list[str]] | None = None
    for body in _records(payload, subject=subject):
        if needle not in body:
            continue
        mapping: dict[str, list[str]] = {}
        for key, value in _fields(body, subject=subject):
            mapping.setdefault(key, []).append(value)
        if mapping.get(_OBJECT_TYPE_KEY) != [_SYMBOL_OBJECT_TYPE]:
            continue
        if mapping.get(_CODE_KEY) != [str(code)]:
            continue
        if found is not None:
            raise DeviceSymbolLibraryError(
                DSL_AMBIGUOUS,
                f"{subject} declares symbol code {code} more than once",
            )
        found = mapping
    if found is None:
        raise DeviceSymbolLibraryError(
            DSL_NOT_FOUND, f"{subject} declares no symbol code {code}"
        )
    return found


def _resolve_one(locked: LockedLibraryFile, search_roots: Sequence[str | Path]) -> bytes:
    found: list[Path] = []
    for root in search_roots:
        root_path = Path(root)
        if not root_path.is_dir():
            continue
        for candidate in sorted(root_path.rglob(locked.filename, case_sensitive=False)):
            if candidate.is_file():
                found.append(candidate)
    if not found:
        raise DeviceSymbolLibraryError(
            DSL_NOT_FOUND,
            f"pinned symbol library {locked.filename!r} was not found under any "
            "supplied search root",
        )
    accepted: bytes | None = None
    accepted_identity = None
    for candidate in found:
        with candidate.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_size > _MAX_LIBRARY_BYTES:
                continue
            payload = stream.read(info.st_size + 1)
        if len(payload) != info.st_size or sha256(payload).hexdigest() != locked.sha256:
            continue
        identity = info.st_dev, info.st_ino
        if accepted is not None and accepted_identity != identity:
            raise DeviceSymbolLibraryError(
                DSL_AMBIGUOUS,
                f"symbol library {locked.filename!r} resolves to more than one distinct "
                "path; the search roots are ambiguous",
            )
        accepted, accepted_identity = payload, identity
    if accepted is None:
        raise DeviceSymbolLibraryError(
            DSL_DRIFT,
            f"every candidate for symbol library {locked.filename!r} drifted from "
            f"the pinned digest {locked.sha256}",
        )
    return accepted


@dataclass(frozen=True)
class ResolvedDeviceSymbolLibrary:
    selector: DeviceSymbolLibrarySelector
    declared_release: str
    _enumerated: bytes
    _compact: bytes

    def rows(self, code: int) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """The enumerated and compact records for one symbol code."""

        if not isinstance(code, int) or isinstance(code, bool) or code <= 0:
            raise DeviceSymbolLibraryError(
                DSL_NOT_FOUND, "symbol code must be a positive integer"
            )
        enumerated = _symbol_record(
            self._enumerated, code, subject="the enumerated symbol library"
        )
        compact = _symbol_record(
            self._compact, code, subject="the compact symbol library"
        )
        return enumerated, compact

    def to_evidence(self) -> dict[str, Any]:
        return {
            "schema_version": DEVICE_SYMBOL_LOCK_SCHEMA,
            "enumerated": self.selector.enumerated.to_dict(),
            "compact": self.selector.compact.to_dict(),
            "declared_release": self.declared_release,
        }


def resolve_device_symbol_library(
    selector: DeviceSymbolLibrarySelector, *, search_roots: Sequence[str | Path]
) -> ResolvedDeviceSymbolLibrary:
    """Cross-check counts in both views because only the enumerated view names cues past the first."""

    if not search_roots:
        raise DeviceSymbolLibraryError(
            DSL_NOT_FOUND,
            "a device pin contract needs at least one symbol-library search root",
        )
    enumerated = _resolve_one(selector.enumerated, search_roots)
    compact = _resolve_one(selector.compact, search_roots)
    for payload, subject in (
        (enumerated, "the enumerated symbol library"),
        (compact, "the compact symbol library"),
    ):
        declared = _declared_release(payload, subject=subject)
        if declared != selector.release:
            raise DeviceSymbolLibraryError(
                DSL_RELEASE_DISAGREES,
                f"{subject} declares release {declared!r}, the plan pins "
                f"{selector.release!r}",
            )
    return ResolvedDeviceSymbolLibrary(
        selector=selector,
        declared_release=selector.release,
        _enumerated=enumerated,
        _compact=compact,
    )
