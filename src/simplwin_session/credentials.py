from __future__ import annotations

from pathlib import Path

from simplwin_fsio.privacy import PrivateFileError, private_input

MAX_SECRET_BYTES = 4096
CREDENTIAL_FILE_KEYS = ("CRESTRON_USER", "CRESTRON_PASS")


class CredentialFileError(ValueError):
    """A refusal that names the file and never a value."""


def read_credential_file(path: str | Path) -> tuple[str | None, str]:
    def refuse(reason: str) -> CredentialFileError:
        return CredentialFileError(f"credential file {reason}")

    text = _read_text(Path(path).expanduser(), "credential file")
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or key not in CREDENTIAL_FILE_KEYS or key in values:
            raise refuse(f"line {number} must set one of {', '.join(CREDENTIAL_FILE_KEYS)} once")
        values[key] = value.strip()
    password = values.get("CRESTRON_PASS")
    if not password or len(password) > MAX_SECRET_BYTES or "\x00" in password:
        raise refuse("sets no usable CRESTRON_PASS")
    if len(values.get("CRESTRON_USER", "")) > MAX_SECRET_BYTES:
        raise refuse("has an oversized username")
    return values.get("CRESTRON_USER") or None, password


CREDENTIAL_KEYS = frozenset({"CRESTRON_USER", "CRESTRON_PASS"})


def read_credential_env(path: Path) -> dict[str, str]:
    text = _read_text(path, "credential env file")
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or key not in CREDENTIAL_KEYS:
            raise ValueError(f"credential env file line {number} is not one of {sorted(CREDENTIAL_KEYS)}")
        if key in values:
            raise ValueError(f"credential env file sets {key} twice")
        values[key] = value.strip()
    if any(len(value) > MAX_SECRET_BYTES for value in values.values()):
        raise CredentialFileError("credential env file has an oversized value")
    if not values.get("CRESTRON_PASS"):
        raise ValueError("credential env file sets no CRESTRON_PASS")
    return values


def _read_text(path: Path, label: str) -> str:
    try:
        with private_input(path, label=label) as stream:
            data = stream.read(4 * MAX_SECRET_BYTES + 1)
        if len(data) > 4 * MAX_SECRET_BYTES:
            raise CredentialFileError(f"{label} is too large")
        if b"\x00" in data:
            raise CredentialFileError(f"{label} has an invalid character")
        return data.decode("utf-8")
    except PrivateFileError as exc:
        raise CredentialFileError(str(exc)) from None
    except (OSError, UnicodeError):
        raise CredentialFileError(f"{label} is unreadable") from None
