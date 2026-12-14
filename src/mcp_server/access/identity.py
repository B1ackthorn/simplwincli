"""Deployment-durable keyed identity for discovery handles and cursors, derived from an owner-supplied secret."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from simplwin_fsio.privacy import PrivateFileError, private_input

from .errors import AccessContractError

IDENTITY_SCHEMA = "simplwin.mcp-discovery-identity/v1"

ENV_IDENTITY = "SIMPLWIN_MCP_DISCOVERY_IDENTITY"
ENV_MIN_GENERATION = "SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION"

#: Authenticated service requires durable keys; development identity is local-only.
DURABLE = "durable"
DEVELOPMENT = "development"

MAX_STATE_BYTES = 65_536
MAX_RETIRING_KEYS = 2
MAX_STATE_KEYS = 8
#: The distinct-byte floor rejects placeholder key material even when its length is correct.
MIN_SECRET_BYTES = 32
MAX_SECRET_BYTES = 4_096
MIN_SECRET_DISTINCT_BYTES = 16

PROGRAM_HANDLE_PREFIX = "prg_"
PROGRAM_HANDLE_HEX = 32

#: The wire version binds cursors to the keyed query fingerprint format.
CURSOR_VERSION = 3
_CURSOR_SIGNATURE_HEX = 32
_SCOPE_FINGERPRINT_HEX = 16
#: Durable cursors need an explicit expiry because a restart can no longer invalidate them.
CURSOR_MAX_AGE_SECONDS = 3_600
CURSOR_MAX_SKEW_SECONDS = 300
MAX_COLLECTION_CURSOR_BYTES = 4_096

NOT_CONFIGURED = "MCPD-IDENTITY-NOT-CONFIGURED"
ABSENT = "MCPD-IDENTITY-ABSENT"
UNREADABLE = "MCPD-IDENTITY-UNREADABLE"
PERMISSIVE_MODE = "MCPD-IDENTITY-PERMISSIVE-MODE"
OVERSIZE = "MCPD-IDENTITY-OVERSIZE"
MALFORMED = "MCPD-IDENTITY-MALFORMED"
UNEXPECTED_FIELD = "MCPD-IDENTITY-UNEXPECTED-FIELD"
BAD_KEY_ID = "MCPD-IDENTITY-BAD-KEY-ID"
NO_ACTIVE_KEY = "MCPD-IDENTITY-NO-ACTIVE-KEY"
AMBIGUOUS_ACTIVE_KEY = "MCPD-IDENTITY-AMBIGUOUS-ACTIVE-KEY"
UNKNOWN_STATUS = "MCPD-IDENTITY-UNKNOWN-STATUS"
RETIRED_SECRET = "MCPD-IDENTITY-RETIRED-SECRET"
GRACE_TOO_WIDE = "MCPD-IDENTITY-GRACE-TOO-WIDE"
BAD_GENERATION = "MCPD-IDENTITY-BAD-GENERATION"
WEAK_SECRET = "MCPD-IDENTITY-WEAK-SECRET"
DUPLICATE_SECRET = "MCPD-IDENTITY-DUPLICATE-SECRET"
ROLLBACK = "MCPD-IDENTITY-ROLLBACK"
BAD_MIN_GENERATION = "MCPD-IDENTITY-BAD-MIN-GENERATION"
NOT_DURABLE = "MCPD-IDENTITY-NOT-DURABLE"

CURSOR_MALFORMED = "MCPD-CURSOR-MALFORMED"
CURSOR_UNVERIFIED = "MCPD-CURSOR-UNVERIFIED"
CURSOR_EXPIRED = "MCPD-CURSOR-EXPIRED"
CURSOR_NOT_YET_VALID = "MCPD-CURSOR-NOT-YET-VALID"
CURSOR_QUERY_MISMATCH = "MCPD-CURSOR-QUERY-MISMATCH"
CURSOR_SCOPE_MISMATCH = "MCPD-CURSOR-SCOPE-MISMATCH"
CURSOR_KEY_MISMATCH = "MCPD-CURSOR-KEY-MISMATCH"
COLLECTION_CURSOR_MALFORMED = "MCPD-COLLECTION-CURSOR-MALFORMED"
COLLECTION_CURSOR_UNVERIFIED = "MCPD-COLLECTION-CURSOR-UNVERIFIED"
COLLECTION_CURSOR_EXPIRED = "MCPD-COLLECTION-CURSOR-EXPIRED"
COLLECTION_CURSOR_NOT_YET_VALID = "MCPD-COLLECTION-CURSOR-NOT-YET-VALID"
COLLECTION_CURSOR_BINDING_MISMATCH = "MCPD-COLLECTION-CURSOR-BINDING-MISMATCH"
COLLECTION_CURSOR_KEY_MISMATCH = "MCPD-COLLECTION-CURSOR-KEY-MISMATCH"

_ACTIVE = "active"
_RETIRING = "retiring"
_RETIRED = "retired"
_STATUSES = (_ACTIVE, _RETIRING, _RETIRED)

_STATE_FIELDS = frozenset({"schema_version", "generation", "active", "keys"})
_KEY_FIELDS = frozenset({"status", "generation", "secret_base64"})
_KEY_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
)
_MAX_KEY_ID = 64

#: Separate MAC domains keep handles, scopes and cursors from being interchangeable.
_SUBKEY_DOMAIN = b"simplwin.mcp-discovery-subkey/v1\x00"
_HANDLE_DOMAIN = b"simplwin.mcp-program-handle/v2\x00"
_SCOPE_DOMAIN = b"simplwin.mcp-discovery-scope/v1\x00"
_QUERY_DOMAIN = b"simplwin.mcp-discovery-query/v1\x00"
_KEY_IDENTITY_DOMAIN = b"simplwin.mcp-discovery-cursor-key/v1\x00"
_CURSOR_SIGNATURE_DOMAIN = b"simplwin.mcp-discovery-cursor/v1\x00"
_COLLECTION_BINDING_DOMAIN = b"simplwin.mcp-collection-cursor-binding/v1\x00"
_COLLECTION_CURSOR_SIGNATURE_DOMAIN = b"simplwin.mcp-collection-cursor/v1\x00"
_COLLECTION_CURSOR_VERSION = 1

#: The published development seed is usable only in local mode.
_DEVELOPMENT_SEED = b"simplwin.mcp-discovery-development-unkeyed/v1"


class CursorRefused(ValueError):
    """Names the reason, never a path."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for name, _value in pairs:
        if name in seen:
            raise ValueError(f"duplicate JSON member {name!r}")
        seen.add(name)
    return dict(pairs)


def _strict_json(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_reject_duplicate_members)


def derive_subkey(secret: bytes, purpose: bytes) -> bytes:
    return hmac.new(secret, _SUBKEY_DOMAIN + purpose, hashlib.sha256).digest()


@dataclass(frozen=True)
class IdentityKey:
    """One generation's derived subkeys; the deployment secret is not retained."""

    key_id: str
    generation: int
    handle_key: bytes
    cursor_key: bytes

    @classmethod
    def from_secret(cls, *, key_id: str, generation: int, secret: bytes) -> "IdentityKey":
        return cls(
            key_id=key_id,
            generation=generation,
            handle_key=derive_subkey(secret, b"program-handle"),
            cursor_key=derive_subkey(secret, b"discovery-cursor"),
        )


@dataclass(frozen=True)
class DeploymentIdentity:
    """`keys[0]` is the active key; the rest are the retiring grace set, newest first."""

    mode: str
    generation: int
    keys: tuple[IdentityKey, ...]
    min_generation: int

    @property
    def durable(self) -> bool:
        return self.mode == DURABLE

    @property
    def active(self) -> IdentityKey:
        return self.keys[0]

    def posture(self) -> dict[str, Any]:
        """Credential-free: never key material or any value derived from it, not even a truncated MAC."""

        return {
            "mode": self.mode,
            "durable": self.durable,
            "generation": self.generation,
            "min_generation": self.min_generation,
            "accepted_generations": [key.generation for key in self.keys],
        }

    def program_handle(self, programs_relative_posix: str) -> str:
        return _handle_under(self.active, programs_relative_posix)

    def handle_under(self, key: IdentityKey, programs_relative_posix: str) -> str:
        """Handles are key-dependent, so a pagination walk must stay under the key that minted its `after` marker."""

        if key not in self.keys:
            raise CursorRefused(
                CURSOR_UNVERIFIED, "that key is not accepted by this deployment"
            )
        return _handle_under(key, programs_relative_posix)

    def accepts_program_handle(self, handle: str, programs_relative_posix: str) -> bool:
        matched = False
        for key in self.keys:
            if hmac.compare_digest(_handle_under(key, programs_relative_posix), handle):
                matched = True
        return matched

    def mint_cursor(
        self,
        *,
        after: str,
        query: str,
        scope: str,
        key: IdentityKey | None = None,
        now: float | None = None,
    ) -> str:
        minting = self.active if key is None else key
        if minting not in self.keys:
            raise CursorRefused(
                CURSOR_UNVERIFIED, "that key is not accepted by this deployment"
            )
        payload = json.dumps(
            {
                "v": CURSOR_VERSION,
                "a": after,
                "k": _key_identity_under(minting),
                "q": _query_under(minting, query),
                "s": _scope_under(minting, scope),
                "t": int(now if now is not None else time.time()),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        body = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        return f"{body}.{_cursor_signature(minting, payload)}"

    def open_cursor(
        self, cursor: str, *, query: str, scope: str, now: float | None = None
    ) -> "CursorState":
        """Every verification failure shares one reason, so a caller cannot tell which check failed."""

        body, dot, signature = str(cursor).rpartition(".")
        if not dot or not body or not signature:
            raise CursorRefused(CURSOR_MALFORMED, "a cursor is body.signature")
        try:
            payload = base64.urlsafe_b64decode(
                (body + "=" * (-len(body) % 4)).encode("ascii")
            )
        except (binascii.Error, UnicodeError, ValueError):
            raise CursorRefused(CURSOR_MALFORMED, "cursor body is not base64url") from None

        for key in self.keys:
            if hmac.compare_digest(_cursor_signature(key, payload), signature):
                return _open_verified(
                    key,
                    payload,
                    query=query,
                    scope=scope,
                    now=now if now is not None else time.time(),
                )
        raise CursorRefused(
            CURSOR_UNVERIFIED, "this cursor was not minted by this deployment"
        )

    def mint_collection_cursor(
        self,
        *,
        after: str | int,
        resource: str,
        snapshot: str,
        query: str,
        section: str,
        scope: str,
        key: IdentityKey | None = None,
        now: float | None = None,
    ) -> str:
        if isinstance(after, bool) or not isinstance(after, (str, int)):
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED, "collection ordering key is invalid"
            )
        if isinstance(after, str) and len(after.encode("utf-8")) > 1_024:
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED, "collection ordering key is oversized"
            )
        minting = self.active if key is None else key
        if minting not in self.keys:
            raise CursorRefused(
                COLLECTION_CURSOR_UNVERIFIED,
                "that key is not accepted by this deployment",
            )
        binding = _collection_binding(resource, snapshot, query, section, scope)
        payload = json.dumps(
            {
                "v": _COLLECTION_CURSOR_VERSION,
                "a": after,
                "b": _collection_binding_under(minting, binding),
                "k": _key_identity_under(minting),
                "t": int(now if now is not None else time.time()),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        body = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        return f"{body}.{_collection_cursor_signature(minting, payload)}"

    def open_collection_cursor(
        self,
        cursor: str,
        *,
        resource: str,
        snapshot: str,
        query: str,
        section: str,
        scope: str,
        now: float | None = None,
    ) -> "CollectionCursorState":
        if not isinstance(cursor, str):
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED, "collection cursor must be text"
            )
        try:
            cursor_bytes = cursor.encode("ascii")
        except UnicodeEncodeError:
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED, "collection cursor must be ASCII"
            ) from None
        if len(cursor_bytes) > MAX_COLLECTION_CURSOR_BYTES:
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED, "collection cursor is oversized"
            )
        body, dot, signature = cursor.rpartition(".")
        if not dot or not body or not signature:
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED,
                "a collection cursor is body.signature",
            )
        try:
            payload = base64.urlsafe_b64decode(
                (body + "=" * (-len(body) % 4)).encode("ascii")
            )
        except (binascii.Error, UnicodeError, ValueError):
            raise CursorRefused(
                COLLECTION_CURSOR_MALFORMED,
                "collection cursor body is not base64url",
            ) from None
        binding = _collection_binding(resource, snapshot, query, section, scope)
        for key in self.keys:
            if hmac.compare_digest(
                _collection_cursor_signature(key, payload), signature
            ):
                return _open_verified_collection(
                    key,
                    payload,
                    binding=binding,
                    now=now if now is not None else time.time(),
                )
        raise CursorRefused(
            COLLECTION_CURSOR_UNVERIFIED,
            "this collection cursor was not minted by this deployment",
        )


@dataclass(frozen=True)
class CursorState:
    """Page under `key`, the key that verified the cursor; the active key may order handles differently."""

    after: str
    key: IdentityKey


@dataclass(frozen=True)
class CollectionCursorState:
    after: str | int
    key: IdentityKey


def _cursor_signature(key: IdentityKey, payload: bytes) -> str:
    return hmac.new(
        key.cursor_key, _CURSOR_SIGNATURE_DOMAIN + payload, hashlib.sha256
    ).hexdigest()[:_CURSOR_SIGNATURE_HEX]


def _collection_binding(
    resource: str, snapshot: str, query: str, section: str, scope: str
) -> bytes:
    fields = (resource, snapshot, query, section, scope)
    if any(not isinstance(value, str) for value in fields):
        raise CursorRefused(
            COLLECTION_CURSOR_MALFORMED, "collection cursor binding is invalid"
        )
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def _collection_binding_under(key: IdentityKey, binding: bytes) -> str:
    return hmac.new(
        key.cursor_key,
        _COLLECTION_BINDING_DOMAIN + binding,
        hashlib.sha256,
    ).hexdigest()


def _collection_cursor_signature(key: IdentityKey, payload: bytes) -> str:
    return hmac.new(
        key.cursor_key,
        _COLLECTION_CURSOR_SIGNATURE_DOMAIN + payload,
        hashlib.sha256,
    ).hexdigest()[:_CURSOR_SIGNATURE_HEX]


def _open_verified_collection(
    key: IdentityKey, payload: bytes, *, binding: bytes, now: float
) -> CollectionCursorState:
    try:
        data = _strict_json(payload.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise CursorRefused(
            COLLECTION_CURSOR_MALFORMED,
            "collection cursor payload is not JSON",
        ) from None
    if (
        not isinstance(data, dict)
        or set(data) != {"v", "a", "b", "k", "t"}
        or data.get("v") != _COLLECTION_CURSOR_VERSION
    ):
        raise CursorRefused(
            COLLECTION_CURSOR_MALFORMED, "unsupported collection cursor version"
        )
    after = data.get("a")
    if isinstance(after, bool) or not isinstance(after, (str, int)):
        raise CursorRefused(
            COLLECTION_CURSOR_MALFORMED, "collection cursor has no ordering key"
        )
    if isinstance(after, str) and len(after.encode("utf-8")) > 1_024:
        raise CursorRefused(
            COLLECTION_CURSOR_MALFORMED,
            "collection cursor ordering key is oversized",
        )
    stamp = data.get("t")
    if isinstance(stamp, bool) or not isinstance(stamp, int):
        raise CursorRefused(
            COLLECTION_CURSOR_MALFORMED, "collection cursor carries no issue time"
        )
    if stamp > now + CURSOR_MAX_SKEW_SECONDS:
        raise CursorRefused(
            COLLECTION_CURSOR_NOT_YET_VALID,
            "collection cursor is stamped in the future",
        )
    if stamp + CURSOR_MAX_AGE_SECONDS < now:
        raise CursorRefused(
            COLLECTION_CURSOR_EXPIRED,
            "collection cursor is older than its bounded lifetime",
        )
    if not isinstance(data.get("k"), str) or not hmac.compare_digest(
        str(data.get("k")), _key_identity_under(key)
    ):
        raise CursorRefused(
            COLLECTION_CURSOR_KEY_MISMATCH,
            "collection cursor names a different key identity",
        )
    if not isinstance(data.get("b"), str) or not hmac.compare_digest(
        str(data.get("b")), _collection_binding_under(key, binding)
    ):
        raise CursorRefused(
            COLLECTION_CURSOR_BINDING_MISMATCH,
            "collection cursor belongs to another resource, snapshot, query, section, or identity",
        )
    return CollectionCursorState(after=after, key=key)


def _handle_under(key: IdentityKey, programs_relative_posix: str) -> str:
    digest = hmac.new(
        key.handle_key,
        _HANDLE_DOMAIN + programs_relative_posix.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return PROGRAM_HANDLE_PREFIX + digest[:PROGRAM_HANDLE_HEX]


def _scope_under(key: IdentityKey, scope: str) -> str:
    """A keyed scope fingerprint prevents a readable cursor from disclosing its principal."""

    return hmac.new(
        key.cursor_key, _SCOPE_DOMAIN + scope.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:_SCOPE_FINGERPRINT_HEX]


def _key_identity_under(key: IdentityKey) -> str:
    message = f"{key.key_id}\x00{key.generation}".encode("utf-8")
    return hmac.new(
        key.cursor_key, _KEY_IDENTITY_DOMAIN + message, hashlib.sha256
    ).hexdigest()[:_SCOPE_FINGERPRINT_HEX]


def _query_under(key: IdentityKey, query: str) -> str:
    """Key the query fingerprint because short discovery queries are guessable from ordinary hashes."""

    return hmac.new(
        key.cursor_key, _QUERY_DOMAIN + query.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:_SCOPE_FINGERPRINT_HEX]


def _open_verified(
    key: IdentityKey,
    payload: bytes,
    *,
    query: str,
    scope: str,
    now: float,
) -> CursorState:
    try:
        data = _strict_json(payload.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise CursorRefused(CURSOR_MALFORMED, "cursor payload is not JSON") from None
    if not isinstance(data, dict) or data.get("v") != CURSOR_VERSION:
        raise CursorRefused(CURSOR_MALFORMED, "unsupported cursor version")
    after = data.get("a")
    if not isinstance(after, str) or not is_program_handle(after):
        raise CursorRefused(CURSOR_MALFORMED, "cursor names no program handle")
    stamp = data.get("t")
    if isinstance(stamp, bool) or not isinstance(stamp, int):
        raise CursorRefused(CURSOR_MALFORMED, "cursor carries no issue time")
    if stamp > now + CURSOR_MAX_SKEW_SECONDS:
        raise CursorRefused(CURSOR_NOT_YET_VALID, "cursor is stamped in the future")
    if stamp + CURSOR_MAX_AGE_SECONDS < now:
        raise CursorRefused(CURSOR_EXPIRED, "cursor is older than its bounded lifetime")
    if not isinstance(data.get("k"), str) or not hmac.compare_digest(
        str(data.get("k")), _key_identity_under(key)
    ):
        raise CursorRefused(
            CURSOR_KEY_MISMATCH, "cursor names a different key identity"
        )
    if not isinstance(data.get("q"), str) or not hmac.compare_digest(
        str(data.get("q")), _query_under(key, query)
    ):
        raise CursorRefused(
            CURSOR_QUERY_MISMATCH, "cursor was minted for a different query"
        )
    if not isinstance(data.get("s"), str) or not hmac.compare_digest(
        str(data.get("s")), _scope_under(key, scope)
    ):
        raise CursorRefused(
            CURSOR_SCOPE_MISMATCH, "cursor was minted for a different identity"
        )
    return CursorState(after=after, key=key)


def is_program_handle(text: str) -> bool:
    """Shape only; `accepts_program_handle` decides whether a program answers to it."""

    if not isinstance(text, str) or not text.startswith(PROGRAM_HANDLE_PREFIX):
        return False
    body = text[len(PROGRAM_HANDLE_PREFIX) :]
    return len(body) == PROGRAM_HANDLE_HEX and all(
        char in "0123456789abcdef" for char in body
    )


def development_identity() -> DeploymentIdentity:
    """Local-only posture from a published seed: handles are stable but computable by anyone."""

    return DeploymentIdentity(
        mode=DEVELOPMENT,
        generation=0,
        keys=(
            IdentityKey.from_secret(
                key_id=DEVELOPMENT, generation=0, secret=_DEVELOPMENT_SEED
            ),
        ),
        min_generation=0,
    )


def resolve(
    environment: Mapping[str, str] | None = None, *, require_durable: bool
) -> DeploymentIdentity:
    """Never a downgrade: configured key state is always validated; `require_durable` only makes absence an error."""

    env = os.environ if environment is None else environment
    path = str(env.get(ENV_IDENTITY, "")).strip()
    floor = str(env.get(ENV_MIN_GENERATION, "")).strip()

    if not path:
        if require_durable:
            raise AccessContractError(
                f"{NOT_CONFIGURED}: an authenticated runtime requires durable "
                f"discovery identity; set {ENV_IDENTITY} and {ENV_MIN_GENERATION}"
            )
        if floor:
            raise AccessContractError(
                f"{NOT_CONFIGURED}: {ENV_MIN_GENERATION} is set but "
                f"{ENV_IDENTITY} names no key state"
            )
        return development_identity()

    if not floor:
        raise AccessContractError(
            f"{NOT_CONFIGURED}: {ENV_IDENTITY} requires {ENV_MIN_GENERATION}, the "
            f"anti-rollback floor, which must live outside the key state it bounds"
        )
    try:
        min_generation = int(floor)
    except ValueError:
        raise AccessContractError(
            f"{BAD_MIN_GENERATION}: {ENV_MIN_GENERATION} must be a positive integer"
        ) from None
    if min_generation < 1 or str(min_generation) != floor:
        raise AccessContractError(
            f"{BAD_MIN_GENERATION}: {ENV_MIN_GENERATION} must be a positive integer"
        )
    return load_state(Path(path), min_generation=min_generation)


def load_state(path: Path, *, min_generation: int) -> DeploymentIdentity:
    """Validate one key-state file whole, or refuse it whole."""

    try:
        status = path.lstat()
    except FileNotFoundError:
        raise AccessContractError(
            f"{ABSENT}: no discovery key state at the configured path"
        ) from None
    except OSError as failure:
        raise AccessContractError(
            f"{UNREADABLE}: discovery key state cannot be examined "
            f"({type(failure).__name__})"
        ) from None
    if status.st_size > MAX_STATE_BYTES:
        raise AccessContractError(
            f"{OVERSIZE}: discovery key state exceeds {MAX_STATE_BYTES} bytes"
        )
    try:
        with private_input(path, label="discovery key state") as stream:
            data = stream.read(MAX_STATE_BYTES + 1)
        if len(data) > MAX_STATE_BYTES:
            raise AccessContractError(f"{OVERSIZE}: discovery key state exceeds {MAX_STATE_BYTES} bytes")
        raw = data.decode("utf-8")
    except PrivateFileError as exc:
        raise AccessContractError(f"{PERMISSIVE_MODE}: {exc}") from None
    except OSError as failure:
        raise AccessContractError(
            f"{UNREADABLE}: discovery key state cannot be read "
            f"({type(failure).__name__})"
        ) from None
    except UnicodeError:
        raise AccessContractError(f"{MALFORMED}: discovery key state is not UTF-8") from None
    return parse_state(raw, min_generation=min_generation)


def parse_state(raw: str, *, min_generation: int) -> DeploymentIdentity:
    try:
        document = _strict_json(raw)
    except ValueError as failure:
        raise AccessContractError(
            f"{MALFORMED}: discovery key state is not valid JSON: {failure}"
        ) from None
    if not isinstance(document, dict):
        raise AccessContractError(f"{MALFORMED}: discovery key state must be an object")
    if document.get("schema_version") != IDENTITY_SCHEMA:
        raise AccessContractError(
            f"{MALFORMED}: discovery key state schema must be {IDENTITY_SCHEMA}"
        )
    _reject_unexpected(document, _STATE_FIELDS, "discovery key state")

    generation = _positive_int(document.get("generation"), "generation")
    active_id = document.get("active")
    if not isinstance(active_id, str) or not _valid_key_id(active_id):
        raise AccessContractError(f"{BAD_KEY_ID}: `active` must name one key id")
    keys = document.get("keys")
    if not isinstance(keys, dict) or not keys:
        raise AccessContractError(f"{MALFORMED}: discovery key state carries no keys")
    if len(keys) > MAX_STATE_KEYS:
        raise AccessContractError(
            f"{GRACE_TOO_WIDE}: discovery key state carries more than "
            f"{MAX_STATE_KEYS} entries"
        )

    accepted: list[IdentityKey] = []
    secrets_seen: dict[bytes, str] = {}
    generations: dict[int, str] = {}
    active_seen: list[str] = []
    for key_id, record in sorted(keys.items()):
        if not isinstance(key_id, str) or not _valid_key_id(key_id):
            raise AccessContractError(
                f"{BAD_KEY_ID}: a key id must be 1..{_MAX_KEY_ID} of [A-Za-z0-9._-]"
            )
        if not isinstance(record, Mapping):
            raise AccessContractError(f"{MALFORMED}: key {key_id!r} is not an object")
        _reject_unexpected(record, _KEY_FIELDS, f"key {key_id!r}")
        status = record.get("status")
        if status not in _STATUSES:
            raise AccessContractError(
                f"{UNKNOWN_STATUS}: key {key_id!r} declares no status in {list(_STATUSES)}"
            )
        key_generation = _positive_int(record.get("generation"), f"key {key_id!r} generation")
        if key_generation in generations:
            raise AccessContractError(
                f"{BAD_GENERATION}: keys {generations[key_generation]!r} and "
                f"{key_id!r} declare the same generation"
            )
        generations[key_generation] = key_id
        if status == _ACTIVE:
            active_seen.append(key_id)
        if status == _RETIRED:
            if "secret_base64" in record:
                raise AccessContractError(
                    f"{RETIRED_SECRET}: retired key {key_id!r} still carries secret "
                    f"material; a key nothing accepts must not keep one"
                )
            continue
        secret = _secret_bytes(record.get("secret_base64"), key_id)
        previous = secrets_seen.get(secret)
        if previous is not None:
            raise AccessContractError(
                f"{DUPLICATE_SECRET}: keys {previous!r} and {key_id!r} share the same "
                f"secret material, so rotating between them changes nothing"
            )
        secrets_seen[secret] = key_id
        if key_generation < min_generation:
            raise AccessContractError(
                f"{ROLLBACK}: key {key_id!r} is generation {key_generation}, below the "
                f"configured floor {min_generation}; retire it or lower the floor "
                f"deliberately"
            )
        accepted.append(
            IdentityKey.from_secret(
                key_id=key_id, generation=key_generation, secret=secret
            )
        )

    if not active_seen:
        raise AccessContractError(f"{NO_ACTIVE_KEY}: no key declares status {_ACTIVE!r}")
    if len(active_seen) > 1:
        raise AccessContractError(
            f"{AMBIGUOUS_ACTIVE_KEY}: keys {sorted(active_seen)} all declare status "
            f"{_ACTIVE!r}; exactly one key mints"
        )
    if active_seen[0] != active_id:
        raise AccessContractError(
            f"{AMBIGUOUS_ACTIVE_KEY}: `active` names {active_id!r} but "
            f"{active_seen[0]!r} declares status {_ACTIVE!r}"
        )
    if generation < min_generation:
        raise AccessContractError(
            f"{ROLLBACK}: discovery key state is generation {generation}, below the "
            f"configured floor {min_generation}"
        )

    active = next(key for key in accepted if key.key_id == active_id)
    if active.generation != generation:
        raise AccessContractError(
            f"{BAD_GENERATION}: the active key is generation {active.generation} but the "
            f"state declares {generation}"
        )
    retiring = sorted(
        (key for key in accepted if key.key_id != active_id),
        key=lambda key: key.generation,
        reverse=True,
    )
    if len(retiring) > MAX_RETIRING_KEYS:
        raise AccessContractError(
            f"{GRACE_TOO_WIDE}: {len(retiring)} keys are still accepted beside the "
            f"active one; at most {MAX_RETIRING_KEYS} may be"
        )
    for key in retiring:
        if key.generation > generation:
            raise AccessContractError(
                f"{BAD_GENERATION}: retiring key {key.key_id!r} is generation "
                f"{key.generation}, above the active generation {generation}"
            )
    return DeploymentIdentity(
        mode=DURABLE,
        generation=generation,
        keys=(active, *retiring),
        min_generation=min_generation,
    )


def posture_warning(identity: DeploymentIdentity, *, loopback: bool) -> str | None:
    """Warns, never refuses, when development handles are served past loopback."""

    if identity.durable or loopback:
        return None
    return (
        f"{DEVELOPMENT} discovery identity is reachable past loopback: program "
        f"handles on this bind are derived from a published constant and are "
        f"computable by anyone who can reach the port. Configure "
        f"{ENV_IDENTITY}/{ENV_MIN_GENERATION} for the durable contract."
    )


def require_durable(identity: DeploymentIdentity) -> DeploymentIdentity:
    if not identity.durable:
        raise AccessContractError(
            f"{NOT_DURABLE}: this runtime serves authenticated discovery and cannot "
            f"use the {DEVELOPMENT} identity posture"
        )
    return identity


def _reject_unexpected(record: Mapping[str, Any], allowed: Iterable[str], what: str) -> None:
    unexpected = sorted(set(record) - set(allowed))
    if unexpected:
        raise AccessContractError(f"{UNEXPECTED_FIELD}: {what} carries {unexpected}")


def _positive_int(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AccessContractError(f"{BAD_GENERATION}: {what} must be a positive integer")
    return value


def _valid_key_id(text: str) -> bool:
    return bool(text) and len(text) <= _MAX_KEY_ID and set(text) <= _KEY_ID_CHARS


def _secret_bytes(value: object, key_id: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise AccessContractError(
            f"{WEAK_SECRET}: key {key_id!r} carries no base64 secret material"
        )
    # Strict base64 prevents invalid characters from silently changing the decoded key.
    text = value.strip()
    padded = (text + "=" * (-len(text) % 4)).replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        raise AccessContractError(
            f"{MALFORMED}: key {key_id!r} secret material is not base64"
        ) from None
    if not MIN_SECRET_BYTES <= len(raw) <= MAX_SECRET_BYTES:
        raise AccessContractError(
            f"{WEAK_SECRET}: key {key_id!r} must carry {MIN_SECRET_BYTES}.."
            f"{MAX_SECRET_BYTES} bytes of secret material"
        )
    if len(set(raw)) < MIN_SECRET_DISTINCT_BYTES:
        raise AccessContractError(
            f"{WEAK_SECRET}: key {key_id!r} secret material is not random enough to "
            f"key a deployment identity"
        )
    return raw
