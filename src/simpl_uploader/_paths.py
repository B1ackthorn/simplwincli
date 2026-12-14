from __future__ import annotations

from ._ssh import UploadError


MIN_PROGRAM_SLOT = 1
MAX_PROGRAM_SLOT = 10


def validate_slot(slot: int) -> int:
    if isinstance(slot, bool) or not isinstance(slot, int):
        raise UploadError(
            "invalid_input", "program slot must be an integer from 1 through 10"
        )
    if not MIN_PROGRAM_SLOT <= slot <= MAX_PROGRAM_SLOT:
        raise UploadError("invalid_input", "program slot must be from 1 through 10")
    return slot


def program_directory(slot: int) -> str:
    return f"/simpl/app{validate_slot(slot):02d}"


def program_directory_sftp(slot: int) -> str:
    """SFTP resolves the slot as lowercase /programNN. Confirm the console alias by listed filename and length before digesting."""

    return f"/program{validate_slot(slot):02d}"
