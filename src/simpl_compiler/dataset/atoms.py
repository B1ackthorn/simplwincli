"""Domain-separated identity digests for the table route's atom vocabulary."""

from __future__ import annotations

from hashlib import sha256

from .records import DatasetError

_IDENTITY_DIGEST_DOMAIN = b"simplwin.atom-identity/v1"
_MAX_IDENTITY_SPELLING_BYTES = 4_096

ATOM_TARGET_CLASS = "target"
ATOM_MODE_CLASS = "mode"
ATOM_QUALIFIER_CLASS = "qualifier"
ATOM_FIELD_CLASS = "field"
ATOM_IDENTITY_CLASSES: tuple[str, ...] = (
    ATOM_TARGET_CLASS,
    ATOM_MODE_CLASS,
    ATOM_QUALIFIER_CLASS,
    ATOM_FIELD_CLASS,
)


class AtomError(DatasetError):
    """Base class for every atom-model refusal."""


class AtomBindingError(AtomError):
    """An identity class or digest is unknown or malformed."""


def atom_identity_digest(class_name: str, spelling: str) -> str:
    if class_name not in ATOM_IDENTITY_CLASSES:
        raise AtomBindingError(f"unknown atom identity class {class_name!r}")
    if not isinstance(spelling, str) or not spelling:
        raise AtomBindingError("an atom identity spelling must be a non-empty string")
    try:
        spelling_bytes = spelling.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AtomBindingError(
            "an atom identity spelling must be valid UTF-8"
        ) from exc
    if len(spelling_bytes) > _MAX_IDENTITY_SPELLING_BYTES:
        raise AtomBindingError(
            "an atom identity spelling exceeds the bounded byte limit"
        )
    digest = sha256(_IDENTITY_DIGEST_DOMAIN + b"\x00" + class_name.encode("ascii"))
    digest.update(b"\x00")
    digest.update(spelling_bytes)
    return digest.hexdigest()
