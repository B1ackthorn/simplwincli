"""The single route from a presented credential to an authorized, audited request."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import stat as _stat_module
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Mapping

from . import context as access_context
from . import errors
from simplwin_controller.site_profile import NEUTRAL, SiteProfile, load_site_profile
from simplwin_fsio.privacy import PrivateFileError, private_input

from . import sandbox as sandbox_mod
from .audit import AccessAuditLog
from .basic import MAX_STORE_BYTES, BasicCredentialStore
from .errors import AccessContractError, AccessDenied
from .grant import BENCH_LIVE, EDIT_BUILD, FIELD_LIVE
from .policy import Decision, decide, visible_tools
from .tokens import McpTokenStore, Principal

LOCAL_ONLY = "local-only"
AUTHENTICATED = "authenticated"
MODES = (LOCAL_ONLY, AUTHENTICATED)

ENV_MODE = "SIMPLWIN_MCP_ACCESS_MODE"
ENV_TOKENS = "SIMPLWIN_MCP_ACCESS_TOKENS"
ENV_AUDIENCE = "SIMPLWIN_MCP_ACCESS_AUDIENCE"
ENV_AUDIT = "SIMPLWIN_MCP_ACCESS_AUDIT"
ENV_REQUIRE = "SIMPLWIN_MCP_REQUIRE_ACCESS"
ENV_BASIC = "SIMPLWIN_MCP_ACCESS_BASIC"
ENV_SANDBOX = sandbox_mod.ENV_SANDBOX
ENV_SANDBOX_CORPUS = sandbox_mod.ENV_SANDBOX_CORPUS

DEFAULT_AUDIENCE = "simplwin-mcp"

BEARER = "bearer "
BASIC = "basic "
_TRUE = frozenset({"1", "true", "yes", "on"})

_BASIC_CACHE_LIMIT = 256

#: A missing store is an empty store; an unreadable one cannot establish authority.
STORE_MISSING = (-1, -1)


@dataclass(frozen=True)
class AccessConfig:
    store_path: Path
    audience: str
    audit_path: Path
    default_slot: int
    basic_path: Path | None = None
    sandbox_corpus: tuple[str, ...] | None = None
    sandbox_profile: SiteProfile = NEUTRAL


@dataclass(frozen=True)
class Credential:
    scheme: str
    bearer: str | None = field(default=None, repr=False)
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)


def is_loopback(bind_host: str) -> bool:
    """Only `localhost` and loopback literals count; any other name is treated as public."""

    text = str(bind_host).strip().strip("[]")
    if not text:
        return False
    if text.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def resolve_access(
    environment: Mapping[str, str] | None = None,
    *,
    bind_host: str = "",
    default_slot: int = 1,
) -> AccessConfig | None:
    """The configured mode, or None for `local-only`; raises rather than downgrading."""

    env = os.environ if environment is None else environment
    declared = str(env.get(ENV_MODE, "")).strip().lower()
    if declared and declared not in MODES:
        raise AccessContractError(
            f"{errors.ACCESS_NOT_CONFIGURED}: {ENV_MODE} must be one of "
            f"{list(MODES)}, got {declared!r}"
        )
    store = str(env.get(ENV_TOKENS, "")).strip()
    audience = str(env.get(ENV_AUDIENCE, "")).strip()
    audit = str(env.get(ENV_AUDIT, "")).strip()
    basic = str(env.get(ENV_BASIC, "")).strip()
    sandbox_declared = str(env.get(ENV_SANDBOX, "")).strip().lower() in _TRUE
    sandbox_corpus_raw = str(env.get(ENV_SANDBOX_CORPUS, "")).strip()
    required = str(env.get(ENV_REQUIRE, "")).strip().lower() in _TRUE

    if (
        declared == AUTHENTICATED
        or store
        or audience
        or audit
        or basic
        or sandbox_declared
        or sandbox_corpus_raw
    ):
        if declared == LOCAL_ONLY:
            raise AccessContractError(
                f"{errors.ACCESS_NOT_CONFIGURED}: {ENV_MODE}={LOCAL_ONLY} contradicts "
                f"the configured {ENV_TOKENS}/{ENV_AUDIENCE}/{ENV_BASIC}/{ENV_SANDBOX}"
            )
        missing = [
            name
            for name, value in ((ENV_TOKENS, store), (ENV_AUDIENCE, audience), (ENV_AUDIT, audit))
            if not value
        ]
        if missing:
            raise AccessContractError(
                f"{errors.ACCESS_NOT_CONFIGURED}: {AUTHENTICATED} mode requires "
                f"{[ENV_TOKENS, ENV_AUDIENCE, ENV_AUDIT]}; missing {missing}"
            )
        sandbox_mod.require_paired(declared=sandbox_declared, corpus_raw=sandbox_corpus_raw)
        return AccessConfig(
            store_path=Path(store),
            audience=audience,
            audit_path=Path(audit),
            default_slot=int(default_slot),
            basic_path=Path(basic) if basic else None,
            sandbox_profile=load_site_profile(env) if sandbox_declared else NEUTRAL,
            sandbox_corpus=sandbox_mod.parse_corpus(sandbox_corpus_raw) if sandbox_declared else None,
        )

    if required:
        raise AccessContractError(
            f"{errors.ACCESS_NOT_CONFIGURED}: {ENV_REQUIRE} is set but no "
            f"credential store is configured"
        )
    if is_loopback(bind_host):
        return None
    raise AccessContractError(
        f"{errors.ACCESS_NOT_CONFIGURED}: binding {bind_host!r} is not loopback, "
        f"so this server requires {AUTHENTICATED} mode"
    )


def _refusal_policy(principal: Principal, decision: Decision) -> str:
    if decision.reason == errors.TARGET_NOT_GRANTED and not principal.grant.targets:
        return errors.NO_TARGET_AUTHORITY
    return ""


def _unwrap_access_denied(failure: BaseException) -> AccessDenied | None:
    """FastMCP wraps tool exceptions in ToolError; follow `__cause__` to the original refusal."""

    seen: set[int] = set()
    current: BaseException | None = failure
    while current is not None and id(current) not in seen:
        if isinstance(current, AccessDenied):
            return current
        seen.add(id(current))
        current = current.__cause__
    return None


def bearer_from_headers(headers: Mapping[str, str] | None) -> str | None:
    if not headers:
        return None
    for name, value in headers.items():
        if str(name).lower() != "authorization":
            continue
        text = str(value).strip()
        if text.lower().startswith(BEARER):
            return text[len(BEARER) :].strip() or None
        return None
    return None


_MAX_BASIC_HEADER = 2048


def credential_from_headers(headers: Mapping[str, str] | None) -> Credential | None:
    """None only when no Authorization header was sent; an unparseable one is still a Credential to refuse."""

    if not headers:
        return None
    for name, value in headers.items():
        if str(name).lower() != "authorization":
            continue
        text = str(value).strip()
        lowered = text.lower()
        if lowered.startswith(BEARER):
            token = text[len(BEARER) :].strip()
            return Credential(scheme="bearer", bearer=token or None)
        if lowered.startswith(BASIC):
            return _parse_basic(text[len(BASIC) :].strip())
        return None
    return None


#: Control characters would make the credential pair ambiguous in the cache key.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _parse_basic(encoded: str) -> Credential:
    if not encoded or len(encoded) > _MAX_BASIC_HEADER:
        return Credential(scheme="basic")
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return Credential(scheme="basic")
    if ":" not in decoded:
        return Credential(scheme="basic")
    username, _, password = decoded.partition(":")
    # An empty password is legal Basic (RFC 7617); the store still refuses one for a real login.
    if not username:
        return Credential(scheme="basic")
    if _CONTROL_CHAR_RE.search(username) or _CONTROL_CHAR_RE.search(password):
        return Credential(scheme="basic")
    return Credential(scheme="basic", username=username, password=password)


class AccessService:
    def __init__(self, config: AccessConfig) -> None:
        self.config = config
        self.store = McpTokenStore(config.store_path)
        self.basic = (
            BasicCredentialStore(config.basic_path)
            if config.basic_path is not None
            else None
        )
        self.sandbox = None
        self._sandbox_login = b""
        if config.sandbox_corpus is not None:
            self._sandbox_login = sandbox_mod.login(config.sandbox_profile.mcp_authorization)
            self.sandbox = sandbox_mod.build_principal(
                corpus=config.sandbox_corpus, audience=config.audience,
                namespace=config.sandbox_profile.sandbox_namespace,
            )
        self._sandbox_build_lock = threading.Lock()
        self.audit = AccessAuditLog(config.audit_path)
        self._stamp = self._store_stamp()
        self._unavailable: str | None = None
        # Caches successful password checks only; every hit still rechecks the handle's authority.
        self._basic_cache: OrderedDict[str, str] = OrderedDict()

    @staticmethod
    def _file_stamp(path: Path, *, max_bytes: int | None = None) -> tuple[int, str] | None:
        """Mode bits plus content digest, since mtime and size miss same-length rewrites; None if unreadable."""

        digest = hashlib.sha256()
        size = 0
        try:
            with private_input(path, label="access store") as stream:
                status = os.fstat(stream.fileno())
                while chunk := stream.read(65_536):
                    size += len(chunk)
                    if max_bytes is not None and size > max_bytes:
                        return None
                    digest.update(chunk)
        except FileNotFoundError:
            return STORE_MISSING
        except (OSError, PrivateFileError):
            return None
        return (_stat_module.S_IMODE(status.st_mode), digest.hexdigest())

    def _store_stamp(self) -> tuple[Any, ...] | None:
        token_stamp = self._file_stamp(self.config.store_path)
        if token_stamp is None:
            return None
        if self.config.basic_path is None:
            return (token_stamp, None)
        basic_stamp = self._file_stamp(self.config.basic_path, max_bytes=MAX_STORE_BYTES)
        if basic_stamp is None:
            return None
        return (token_stamp, basic_stamp)

    @property
    def mode(self) -> str:
        return AUTHENTICATED

    def reload(self) -> None:
        """Re-read changed stores per request; an unreadable store refuses rather than serving the in-memory copy."""

        stamp = self._store_stamp()
        if stamp is None:
            self._unavailable = "the credential store cannot be read"
            return
        if stamp == self._stamp and self._unavailable is None:
            return
        try:
            store = McpTokenStore(self.config.store_path)
            basic = (
                BasicCredentialStore(self.config.basic_path)
                if self.config.basic_path is not None
                else None
            )
        except (AccessContractError, OSError) as failure:
            self._unavailable = type(failure).__name__
            return
        self.store = store
        self.basic = basic
        self._basic_cache.clear()
        self._stamp = stamp
        self._unavailable = None

    def _basic_cache_get(self, key: str) -> str | None:
        token_id = self._basic_cache.get(key)
        if token_id is not None:
            self._basic_cache.move_to_end(key)
        return token_id

    def _basic_cache_put(self, key: str, token_id: str) -> None:
        self._basic_cache[key] = token_id
        self._basic_cache.move_to_end(key)
        while len(self._basic_cache) > _BASIC_CACHE_LIMIT:
            self._basic_cache.popitem(last=False)

    def authenticate(self, credential: str | Credential | None) -> Principal:
        """Re-reads the store first; a bare `str` is taken as a Bearer token."""

        self.reload()
        if self._unavailable is not None:
            raise AccessDenied(
                errors.STORE_UNAVAILABLE,
                "this edge cannot read its credential store, so no authority "
                "can be established for any credential",
            )
        if credential is None:
            raise AccessDenied(
                errors.NO_CREDENTIAL, "no credential was presented"
            )
        if isinstance(credential, str):
            credential = Credential(scheme="bearer", bearer=credential)

        if self.sandbox is not None:
            if credential.scheme == "bearer" and sandbox_mod.matches(self._sandbox_login, credential.bearer):
                return self.sandbox
            if credential.scheme == "basic" and credential.password == "" and sandbox_mod.matches(
                self._sandbox_login, credential.username
            ):
                return self.sandbox

        if credential.scheme == "bearer":
            if not credential.bearer:
                raise AccessDenied(
                    errors.NO_CREDENTIAL, "no bearer credential was presented"
                )
            principal, reason = self.store.verify(
                credential.bearer, audience=self.config.audience
            )
            if principal is None:
                raise AccessDenied(reason, "the presented credential was not accepted")
            return principal

        if credential.scheme == "basic":
            if self.basic is None:
                raise AccessDenied(
                    errors.NO_CREDENTIAL,
                    "this edge does not accept username/password credentials",
                )
            if not credential.username or not credential.password:
                raise AccessDenied(
                    errors.MALFORMED_CREDENTIAL,
                    "the presented credential could not be parsed",
                )
            cache_key = hashlib.sha256(
                credential.username.encode("utf-8")
                + b"\x00"
                + credential.password.encode("utf-8")
            ).hexdigest()
            token_id = self._basic_cache_get(cache_key)
            if token_id is None:
                token_id, reason = self.basic.verify(
                    credential.username, credential.password
                )
                if token_id is None:
                    raise AccessDenied(
                        reason, "the presented credential was not accepted"
                    )
                self._basic_cache_put(cache_key, token_id)
            principal, reason = self.store.principal_for(
                token_id, audience=self.config.audience
            )
            if principal is None:
                self._basic_cache.pop(cache_key, None)
                raise AccessDenied(reason, "the presented credential was not accepted")
            return principal

        raise AccessDenied(
            errors.MALFORMED_CREDENTIAL, "the presented credential could not be parsed"
        )

    def authorize(
        self, principal: Principal, tool_name: str, arguments: Mapping[str, Any] | None
    ) -> Decision:
        return decide(
            principal, tool_name, arguments, default_slot=self.config.default_slot
        )

    def visible_tools(self, principal: Principal, tool_names: list[str]) -> list[str]:
        return visible_tools(principal, tool_names)

    def record(
        self,
        principal: Principal | None,
        decision: Decision | None,
        *,
        request: Mapping[str, Any],
        touched: Mapping[str, Any] | None = None,
        outcome: Mapping[str, Any],
    ) -> dict[str, Any]:
        return self.audit.append(
            principal=principal,
            decision=decision,
            request={**access_context.request_metadata(), **request},
            touched=dict(
                touched or {"corpus": [], "outputs": [], "targets": [], "slots": []}
            ),
            outcome=dict(outcome),
        )

    def record_authentication_failure(
        self, denied: AccessDenied, *, request: Mapping[str, Any]
    ) -> dict[str, Any]:
        return self.record(
            None,
            None,
            request=request,
            outcome={"status": "refused", "reason": denied.reason},
        )

    @contextmanager
    def request(
        self,
        credential: str | Credential | None,
        tool_name: str,
        arguments: Mapping[str, Any] | None,
        *,
        client: str | None = None,
    ) -> Iterator[access_context.AccessContext]:
        """Bind one authorized request and audit it however it ends, refusals included."""

        request = {
            "tool": tool_name,
            "argument_names": sorted(str(name) for name in (arguments or {})),
            "client": client,
        }
        started = time.monotonic()
        try:
            principal = self.authenticate(credential)
        except AccessDenied as denied:
            self.record_authentication_failure(denied, request=request)
            raise

        decision = self.authorize(principal, tool_name, arguments)
        if not decision.allowed:
            self.record(
                principal,
                decision,
                request=request,
                outcome={"status": "refused", "reason": decision.reason},
            )
            raise AccessDenied(
                decision.reason,
                f"{tool_name} is not authorized for {principal.subject}",
                _refusal_policy(principal, decision),
            )

        live = decision.operation in (BENCH_LIVE, FIELD_LIVE)
        if live:
            try:
                start = self.record(
                    principal, decision, request=request,
                    outcome={"status": "started", "reason": "authorized"},
                )
            except (AccessContractError, OSError):
                raise AccessDenied(
                    errors.AUDIT_UNAVAILABLE, policy="Audit is unavailable. The tool did not start."
                ) from None
            request["start_sha256"] = start["event_sha256"]

        # AnyIO waits for the synchronous worker on cancellation, so the sandbox slot covers its entire call.
        sandbox_guarded = (
            self.sandbox is not None
            and principal is self.sandbox
            and decision.operation == EDIT_BUILD
        )
        if sandbox_guarded and not self._sandbox_build_lock.acquire(blocking=False):
            busy = f"MCPA-{principal.grant.output_namespace.upper()}-BUSY"
            self.record(
                principal,
                decision,
                request=request,
                outcome={"status": "refused", "reason": busy},
            )
            raise AccessDenied(
                busy,
                "this identity's single expensive-call slot is already in use; "
                "retry once the in-flight call completes",
            )

        try:
            bound, token = access_context.bind(principal)
            outcome: dict[str, Any] = {"status": "completed", "reason": "ok"}
            try:
                yield bound
                outcome.update(bound.outcome_summary)
            except AccessDenied as denied:
                outcome = {"status": "refused", "reason": denied.reason}
                raise
            except Exception as failure:  # noqa: BLE001 -- outcome is recorded, not swallowed
                denied = _unwrap_access_denied(failure)
                if denied is not None:
                    outcome = {"status": "refused", "reason": denied.reason}
                else:
                    outcome = {"status": "failed", "reason": type(failure).__name__}
                raise
            except BaseException:
                outcome = {"status": "cancelled", "reason": "request-interrupted"}
                raise
            finally:
                access_context.unbind(token)
                request["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
                try:
                    self.record(
                        principal,
                        decision,
                        request=request,
                        touched=bound.touched(),
                        outcome=outcome,
                    )
                except (AccessContractError, OSError):
                    if not live:
                        raise
                    raise errors.AuditIncomplete(
                        f"{errors.AUDIT_INCOMPLETE} The final audit entry is unconfirmed. "
                        "The tool may have changed the target. Check its state before any retry."
                    ) from None
        finally:
            if sandbox_guarded:
                self._sandbox_build_lock.release()
