from __future__ import annotations

# Device names from Microsoft's "Naming Files, Paths, and Namespaces", which also lists COM0, LPT0 and the
# superscript digits.
_DEVICE_DIGITS = "0123456789¹²³"
WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{digit}" for digit in _DEVICE_DIGITS}
    | {f"LPT{digit}" for digit in _DEVICE_DIGITS}
)
_FORBIDDEN = frozenset('"*/:<>?\\|') | frozenset(map(chr, range(32)))


def windows_cannot_store(name: str) -> bool:
    """True when ``name``, one path part, cannot be a file or folder name on Windows.

    The answer is the same on every operating system and Python version.
    """

    # Windows drops a trailing dot or space, and opens the device for its name followed by spaces or any extension.
    return (
        name in {"", ".", ".."}
        or name[-1] in ". "
        or not _FORBIDDEN.isdisjoint(name)
        or name.partition(".")[0].rstrip(" ").upper() in WINDOWS_DEVICE_NAMES
    )
