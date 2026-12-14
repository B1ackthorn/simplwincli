"""HTTP Basic logins that map to an existing `swm_` handle and carry no authority of their own."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from simplwin_fsio import FileLock, retry_sharing, sidecar_lock_path, write_atomic

from simplwin_fsio.privacy import PrivateFileError, private_input

from . import errors
from .errors import AccessContractError

STORE_SCHEMA = "simplwin.mcp-basic-store/v1"
MAX_USERS = 64
MAX_USERNAME = 128
MAX_PASSWORD = 1024
MAX_STORE_BYTES = 1024 * 1024

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16

_RECORD_FIELDS = frozenset(
    {"handle", "salt_hex", "hash_hex", "n", "r", "p", "created_utc", "created_by"}
)

#: Basic splits at the first colon, so passwords may contain colons and spaces.
_CONTROL_CHAR = frozenset(range(0x00, 0x20)) | {0x7F}


def _has_control_char(value: str) -> bool:
    return any(ord(ch) in _CONTROL_CHAR for ch in value)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scrypt(password: str, salt: bytes, *, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=64 * 1024 * 1024,
        dklen=SCRYPT_DKLEN,
    )


#: Unknown usernames incur the same scrypt work as a wrong password.
_DECOY_SALT = b"\x00" * SALT_BYTES


def _validate_record(username: object, record: object) -> None:
    if not isinstance(username, str) or not username or len(username) > MAX_USERNAME:
        raise AccessContractError("basic-store username is not a bounded string")
    if not isinstance(record, Mapping):
        raise AccessContractError("basic-store record must be an object")
    missing = sorted(_RECORD_FIELDS - set(record))
    if missing:
        raise AccessContractError(f"basic-store record is missing fields: {missing}")
    unexpected = sorted(set(record) - _RECORD_FIELDS)
    if unexpected:
        raise AccessContractError(
            f"basic-store record carries unexpected fields: {unexpected}"
        )
    if _has_control_char(username) or ":" in username:
        raise AccessContractError("basic-store username must not contain ':' or a control character")
    handle = record["handle"]
    if not isinstance(handle, str) or not handle.startswith("swm_") or len(handle) < 5:
        raise AccessContractError("basic-store record handle must be one swm_<id> handle")
    for field, expected_bytes in (("salt_hex", SALT_BYTES), ("hash_hex", SCRYPT_DKLEN)):
        value = record[field]
        if not isinstance(value, str):
            raise AccessContractError(f"basic-store record {field} must be a hex string")
        try:
            decoded = bytes.fromhex(value)
        except ValueError as exc:
            raise AccessContractError(f"basic-store record {field} is not hex") from exc
        if len(decoded) != expected_bytes:
            raise AccessContractError(
                f"basic-store record {field} must decode to exactly {expected_bytes} bytes"
            )
    for field, expected in (("n", SCRYPT_N), ("r", SCRYPT_R), ("p", SCRYPT_P)):
        value = record[field]
        if not isinstance(value, int) or isinstance(value, bool) or value != expected:
            raise AccessContractError(f"basic-store record {field} must be exactly {expected}")


class BasicCredentialStore:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._data: dict[str, Any] = {"schema_version": STORE_SCHEMA, "users": {}}
        self._load()

    def _read_bounded(self) -> bytes:
        try:
            with private_input(self.path, label="basic-store") as stream:
                return stream.read(MAX_STORE_BYTES + 1)
        except PrivateFileError as exc:
            raise AccessContractError(str(exc)) from None

    def _load(self) -> None:
        try:
            # A Windows reader can meet another process's atomic replace of this file.
            raw = retry_sharing(self._read_bounded)
        except FileNotFoundError:
            self._data = {"schema_version": STORE_SCHEMA, "users": {}}
            return
        if len(raw) > MAX_STORE_BYTES:
            raise AccessContractError("basic-store exceeds its bounded size")
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise AccessContractError("basic-store is not valid UTF-8 JSON") from exc
        if not isinstance(data, dict):
            raise AccessContractError("basic-store must be a JSON object")
        if data.get("schema_version") != STORE_SCHEMA:
            raise AccessContractError(f"basic-store schema must be {STORE_SCHEMA}")
        users = data.get("users")
        if not isinstance(users, dict):
            raise AccessContractError("basic-store must carry a users object")
        if len(users) > MAX_USERS:
            raise AccessContractError("basic-store exceeds its bounded capacity")
        for username, record in users.items():
            _validate_record(username, record)
        self._data = {"schema_version": STORE_SCHEMA, "users": users}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(self._data, indent=2, sort_keys=True).encode("utf-8")
        write_atomic(self.path, encoded, mode=stat.S_IRUSR | stat.S_IWUSR)

    @contextmanager
    def _mutation(self) -> Iterator[None]:
        """The lock is a sidecar: the atomic save replaces the data file, so locking it would not exclude writers."""

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with FileLock(sidecar_lock_path(self.path)):
            self._load()
            before = copy.deepcopy(self._data)
            yield
            if self._data != before:
                self._save()

    def set_user(
        self,
        username: str,
        password: str,
        *,
        handle: str,
        created_by: str,
        now: datetime | None = None,
    ) -> None:
        """The caller must refuse an unknown, revoked or expired handle; this checks only the record shape."""

        if not username or len(username) > MAX_USERNAME:
            raise AccessContractError("username must be a bounded nonempty string")
        if _has_control_char(username) or ":" in username:
            raise AccessContractError("username must not contain ':' or a control character")
        if not password or len(password) > MAX_PASSWORD:
            raise AccessContractError("password must be a bounded nonempty string")
        if _has_control_char(password):
            raise AccessContractError("password must not contain a control character")
        if not isinstance(handle, str) or not handle.startswith("swm_") or len(handle) < 5:
            raise AccessContractError("handle must be one swm_<id> handle")
        salt = os.urandom(SALT_BYTES)
        digest = _scrypt(password, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
        record = {
            "handle": handle,
            "salt_hex": salt.hex(),
            "hash_hex": digest.hex(),
            "n": SCRYPT_N,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "created_utc": _iso(now or _now()),
            "created_by": str(created_by),
        }
        _validate_record(username, record)
        with self._mutation():
            if username not in self._data["users"] and len(self._data["users"]) >= MAX_USERS:
                raise AccessContractError("basic-store is at its bounded capacity")
            self._data["users"][username] = record

    def remove_user(self, username: str) -> bool:
        with self._mutation():
            return self._data["users"].pop(username, None) is not None

    def verify(self, username: str, password: str) -> tuple[str | None, str]:
        """Returns (token id, "ok") or (None, reason); the id still has to clear `principal_for`."""

        if not username or not password:
            return None, errors.NO_CREDENTIAL
        if len(username) > MAX_USERNAME or len(password) > MAX_PASSWORD:
            return None, errors.MALFORMED_CREDENTIAL
        if _has_control_char(username) or ":" in username or _has_control_char(password):
            return None, errors.MALFORMED_CREDENTIAL
        record = self._data["users"].get(username)
        if record is None:
            _scrypt(password, _DECOY_SALT, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
            return None, errors.UNKNOWN_CREDENTIAL
        salt = bytes.fromhex(record["salt_hex"])
        computed = _scrypt(password, salt, n=record["n"], r=record["r"], p=record["p"])
        if not hmac.compare_digest(computed.hex(), record["hash_hex"]):
            return None, errors.BAD_SECRET
        return record["handle"][len("swm_") :], "ok"

    def list_users(self) -> list[dict[str, Any]]:
        items = sorted(
            self._data["users"].items(),
            key=lambda item: item[1]["created_utc"],
            reverse=True,
        )
        return [
            {
                "username": username,
                "handle": record["handle"],
                "created_utc": record["created_utc"],
                "created_by": record["created_by"],
            }
            for username, record in items
        ]
