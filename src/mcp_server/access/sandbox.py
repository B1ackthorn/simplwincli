"""Explicitly enabled, corpus-bound sandbox access with no live targets."""

from __future__ import annotations

import base64
import hmac
import re

from .errors import AccessContractError
from .grant import EDIT_BUILD, READ, build_grant
from .tokens import Principal

NO_EXPIRY = "none"
ENV_SANDBOX = "SIMPLWIN_MCP_ACCESS_SANDBOX"
ENV_SANDBOX_CORPUS = "SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS"


def login(authorization: str | None) -> bytes:
    """The sandbox accepts its own bearer or the same username with an empty Basic password."""
    scheme, _, value = (authorization or "").partition(" ")
    if scheme.casefold() == "basic":
        try:
            userinfo = base64.b64decode(value, validate=True).decode("ascii")
        except (ValueError, UnicodeError):
            userinfo = ""
        value = userinfo[:-1] if userinfo.endswith(":") else ""
    elif scheme.casefold() != "bearer":
        value = ""
    if not re.fullmatch(r"[A-Za-z0-9-]{1,128}", value):
        raise AccessContractError("sandbox access requires a site profile with a dedicated shared login")
    return value.encode("ascii")


def matches(expected: bytes, presented: str | None) -> bool:
    return presented is not None and hmac.compare_digest(expected, presented.encode("utf-8"))


def parse_corpus(raw: str) -> tuple[str, ...]:
    entries = tuple(item.strip() for item in raw.split(",") if item.strip())
    if not entries:
        raise AccessContractError(
            f"{ENV_SANDBOX_CORPUS} must name at least one bounded corpus prefix, or `*` "
            f"for this deployment's whole public corpus"
        )
    return entries


def require_paired(*, declared: bool, corpus_raw: str) -> None:
    if declared and not corpus_raw:
        raise AccessContractError(
            f"MCPA-ACCESS-NOT-CONFIGURED: {ENV_SANDBOX}=1 requires {ENV_SANDBOX_CORPUS}, "
            f"its bounded corpus scope; nothing here infers or defaults it"
        )
    if corpus_raw and not declared:
        raise AccessContractError(
            f"MCPA-ACCESS-NOT-CONFIGURED: {ENV_SANDBOX_CORPUS} is set but {ENV_SANDBOX}=1 "
            f"was not; sandbox mode must be opted into explicitly, never implied by "
            f"one variable alone"
        )


def build_principal(*, corpus: tuple[str, ...], audience: str, namespace: str = "sandbox") -> Principal:
    handle = f"{namespace}-public"
    grant = build_grant(
        subject=handle, audience=audience, operations=(READ, EDIT_BUILD),
        corpus=corpus, targets=(), output_namespace=namespace,
    )
    return Principal(token_id=namespace, grant=grant, expires_utc=NO_EXPIRY, handle_override=handle)
