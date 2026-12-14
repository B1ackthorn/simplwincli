from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import stat
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from simplwin_fsio import FileLock, retry_sharing, sidecar_lock_path, write_atomic

from simplwin_fsio.privacy import PrivateFileError, private_input

from . import errors
from .errors import AccessContractError
from .grant import AccessGrant

PREFIX = "swm_"
STORE_SCHEMA = "simplwin.mcp-access-store/v1"
MAX_TTL_DAYS = 30
MAX_TOKENS = 4096
_TOKEN_ID_BYTES = 4
_SECRET_BYTES = 32

# A record's non-secret view: `token_sha256` is never included.
_PUBLIC_FIELDS = (
    "handle",
    "label",
    "grant",
    "created_by",
    "created_utc",
    "expires_utc",
    "revoked",
    "revoked_utc",
    "revoked_by",
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    """Holds the grant and public handle only, never the bearer secret."""

    token_id: str
    grant: AccessGrant
    expires_utc: str
    #: Sandbox principals have no store record that can be revoked or reloaded.
    handle_override: str | None = field(default=None, repr=False)

    @property
    def handle(self) -> str:
        return self.handle_override if self.handle_override is not None else PREFIX + self.token_id

    @property
    def subject(self) -> str:
        return self.grant.subject

    @property
    def audience(self) -> str:
        return self.grant.audience

    def identity(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "subject": self.grant.subject,
            "audience": self.grant.audience,
            "operations": sorted(self.grant.operations),
            "corpus": list(self.grant.corpus),
            "targets": [target.to_dict() for target in self.grant.targets],
            "output_namespace": self.grant.output_namespace,
            "expires_utc": self.expires_utc,
        }


@dataclass(frozen=True)
class MintedToken:
    """`token` is the only time the secret exists outside the caller."""

    handle: str
    token: str
    expires_utc: str
    grant: AccessGrant


class McpTokenStore:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._data: dict[str, Any] = {"schema_version": STORE_SCHEMA, "tokens": {}}
        self._load()

    def _read_private(self) -> str:
        try:
            with private_input(self.path, label="credential store") as stream:
                return stream.read().decode("utf-8")
        except PrivateFileError as exc:
            raise AccessContractError(str(exc)) from None
        except UnicodeError:
            raise AccessContractError("credential store is not UTF-8") from None

    def _load(self) -> None:
        try:
            # A Windows reader can meet another process's atomic replace of this file.
            raw = retry_sharing(self._read_private)
        except FileNotFoundError:
            self._data = {"schema_version": STORE_SCHEMA, "tokens": {}}
            return
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise AccessContractError(f"credential store is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise AccessContractError("credential store must be a JSON object")
        if data.get("schema_version") != STORE_SCHEMA:
            raise AccessContractError(
                f"credential store schema must be {STORE_SCHEMA}"
            )
        tokens = data.get("tokens")
        if not isinstance(tokens, dict):
            raise AccessContractError("credential store must carry a tokens object")
        if len(tokens) > MAX_TOKENS:
            raise AccessContractError("credential store exceeds its bounded capacity")
        for token_id, record in tokens.items():
            _validate_record(token_id, record)
        self._data = {"schema_version": STORE_SCHEMA, "tokens": tokens}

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

    def mint(
        self,
        *,
        grant: AccessGrant,
        label: str,
        created_by: str,
        ttl_days: int,
        now: datetime | None = None,
    ) -> MintedToken:
        """The secret is returned once and never stored."""

        if not isinstance(grant, AccessGrant):
            raise AccessContractError("mint requires a validated AccessGrant")
        moment = now or _now()
        ttl = max(1, min(int(ttl_days), MAX_TTL_DAYS))
        secret = secrets.token_urlsafe(_SECRET_BYTES)
        with self._mutation():
            if len(self._data["tokens"]) >= MAX_TOKENS:
                raise AccessContractError("credential store is at its bounded capacity")
            token_id = secrets.token_hex(_TOKEN_ID_BYTES)
            while token_id in self._data["tokens"]:
                token_id = secrets.token_hex(_TOKEN_ID_BYTES)
            record = {
                "token_sha256": _sha256(secret),
                "handle": PREFIX + token_id,
                "label": str(label),
                "grant": grant.to_dict(),
                "created_by": str(created_by),
                "created_utc": _iso(moment),
                "expires_utc": _iso(moment + timedelta(days=ttl)),
                "revoked": False,
                "revoked_utc": None,
                "revoked_by": None,
            }
            _validate_record(token_id, record)
            self._data["tokens"][token_id] = record
        return MintedToken(
            handle=PREFIX + token_id,
            token=PREFIX + token_id + "." + secret,
            expires_utc=record["expires_utc"],
            grant=grant,
        )

    def verify(
        self,
        token: str,
        *,
        audience: str,
        now: datetime | None = None,
    ) -> tuple[Principal | None, str]:
        """Returns (principal, "ok") or (None, reason); writes nothing, so the store can be mounted read-only."""

        moment = now or _now()
        if not token or not isinstance(token, str):
            return None, errors.NO_CREDENTIAL
        if not token.startswith(PREFIX) or "." not in token:
            return None, errors.MALFORMED_CREDENTIAL
        handle, _, secret = token.partition(".")
        token_id = handle[len(PREFIX) :]
        if not token_id or not secret:
            return None, errors.MALFORMED_CREDENTIAL
        record = self._data["tokens"].get(token_id)
        if record is None:
            # Unknown IDs take the same comparison path as wrong secrets.
            hmac.compare_digest(_sha256(secret), _sha256(""))
            return None, errors.UNKNOWN_CREDENTIAL
        if not hmac.compare_digest(_sha256(secret), record["token_sha256"]):
            return None, errors.BAD_SECRET
        return self.principal_for(token_id, audience=audience, now=moment)

    def principal_for(
        self,
        token_id: str,
        *,
        audience: str,
        now: datetime | None = None,
    ) -> tuple[Principal | None, str]:
        """Grant, expiry and audience checks for an already authenticated token id."""

        moment = now or _now()
        record = self._data["tokens"].get(token_id)
        if record is None:
            return None, errors.UNKNOWN_CREDENTIAL
        if record.get("revoked"):
            return None, errors.REVOKED_CREDENTIAL
        if _parse_iso(record["expires_utc"]) <= moment:
            return None, errors.EXPIRED_CREDENTIAL
        try:
            grant = AccessGrant.from_dict(record["grant"])
        except AccessContractError:
            return None, errors.UNKNOWN_CREDENTIAL
        if not hmac.compare_digest(grant.audience, str(audience)):
            return None, errors.WRONG_AUDIENCE
        return (
            Principal(
                token_id=token_id, grant=grant, expires_utc=record["expires_utc"]
            ),
            "ok",
        )

    def token_status(self, token_id: str, *, now: datetime | None = None) -> str:
        """`unknown`, `revoked`, `expired` or `live`, ignoring audience; for the provisioning CLI only."""

        moment = now or _now()
        record = self._data["tokens"].get(token_id)
        if record is None:
            return "unknown"
        if record.get("revoked"):
            return "revoked"
        if _parse_iso(record["expires_utc"]) <= moment:
            return "expired"
        return "live"

    def revoke(self, token_id: str, *, by: str, now: datetime | None = None) -> bool:
        with self._mutation():
            record = self._data["tokens"].get(token_id.removeprefix(PREFIX))
            if record is None:
                return False
            if not record.get("revoked"):
                record["revoked"] = True
                record["revoked_utc"] = _iso(now or _now())
                record["revoked_by"] = str(by)
            return True

    def list_tokens(self) -> list[dict[str, Any]]:
        items = sorted(
            self._data["tokens"].items(),
            key=lambda item: item[1]["created_utc"],
            reverse=True,
        )
        out = []
        for token_id, record in items:
            view = {field: record.get(field) for field in _PUBLIC_FIELDS}
            view["token_id"] = token_id
            out.append(view)
        return out


_RECORD_FIELDS = frozenset(
    {
        "token_sha256",
        "handle",
        "label",
        "grant",
        "created_by",
        "created_utc",
        "expires_utc",
        "revoked",
        "revoked_utc",
        "revoked_by",
    }
)


def _validate_record(token_id: object, record: object) -> None:
    if not isinstance(token_id, str) or not token_id or len(token_id) > 64:
        raise AccessContractError("credential record key is not a bounded token id")
    if not isinstance(record, Mapping):
        raise AccessContractError("credential record must be an object")
    missing = sorted(_RECORD_FIELDS - set(record))
    if missing:
        raise AccessContractError(f"credential record is missing fields: {missing}")
    unexpected = sorted(set(record) - _RECORD_FIELDS)
    if unexpected:
        raise AccessContractError(
            f"credential record carries unexpected fields: {unexpected}"
        )
    digest = record["token_sha256"]
    if not isinstance(digest, str) or len(digest) != 64:
        raise AccessContractError("credential record must carry one sha256 digest")
    if record["handle"] != PREFIX + token_id:
        raise AccessContractError("credential record handle disagrees with its id")
    for stamp in ("created_utc", "expires_utc"):
        _parse_iso(str(record[stamp]))
    AccessGrant.from_dict(record["grant"])


def redacted(values: Iterable[str]) -> list[str]:
    out = []
    for value in values:
        handle, _, _ = str(value).partition(".")
        out.append(handle if handle.startswith(PREFIX) else "<not-an-mcp-credential>")
    return out
