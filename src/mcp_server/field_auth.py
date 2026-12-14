from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastmcp.server.auth import TokenVerifier
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.dependencies import get_access_token

from simplwin_fsio.privacy import PrivateFileError, private_input
from mcp_server.access import build_grant
from mcp_server.access.binding import AccessGuard
from mcp_server.access.errors import AccessDenied
from mcp_server.access.service import AccessService, Credential
from mcp_server.access.tokens import Principal


class ForgejoVerifier(TokenVerifier):
    def __init__(self, issuer: str, allowed_users: tuple[str, ...], *, transport=None):
        super().__init__(required_scopes=["openid"])
        self.issuer = issuer.rstrip("/")
        self.allowed_users = allowed_users
        self.transport = transport

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            async with httpx.AsyncClient(
                timeout=8, transport=self.transport, follow_redirects=False
            ) as client:
                response = await client.get(
                    self.issuer + "/login/oauth/userinfo",
                    headers={"Authorization": "Bearer " + token},
                )
            if response.status_code != 200:
                return None
            user = response.json()
            subject = str(user.get("sub", ""))
            if subject not in self.allowed_users:
                return None
            return AccessToken(
                token=token,
                client_id=subject,
                scopes=["openid"],
                claims={"sub": subject, "field_issuer": self.issuer},
            )
        except (httpx.HTTPError, ValueError, TypeError):
            return None


def _field_grant(config, corpus, targets):
    if not isinstance(corpus, (tuple, list)) or not all(isinstance(entry, str) for entry in corpus):
        raise ValueError("field authentication requires a corpus list")
    if not isinstance(targets, list) or not targets or any(
        not isinstance(target, dict) or not isinstance(target.get("host"), str)
        or target["host"].strip() == "*" for target in targets
    ):
        raise ValueError("field authentication requires explicit targets with hosts and slots")
    return build_grant(
        subject="field", audience=config.audience, operations=("read", "field-live"),
        corpus=corpus, targets=targets, output_namespace="field",
    )


class FieldOAuthAccess(AccessService):
    def __init__(
        self,
        config,
        *,
        issuer: str,
        allowed_users: tuple[str, ...],
        grant,
    ):
        super().__init__(config)
        self.issuer = issuer.rstrip("/")
        self.allowed_users = allowed_users
        self.grant = grant

    def authenticate(self, credential=None) -> Principal:
        token = get_access_token()
        claims = token.claims if token is not None else {}
        subject = str(claims.get("sub", ""))
        if (
            claims.get("field_issuer") != self.issuer
            or subject not in self.allowed_users
        ):
            raise AccessDenied(
                "MCPA-NO-CREDENTIAL", "sign in with an authorized Forgejo account"
            )
        identity = "forgejo-" + subject
        grant = replace(self.grant, subject=identity, output_namespace=identity)
        return Principal(
            token_id=identity,
            handle_override=identity,
            grant=grant,
            expires_utc="oauth-session",
        )


def install(server, access_config, config_path: Path):
    if os.environ.get("SIMPLWIN_FIELD_ONLY") != "1":
        raise ValueError("field OAuth requires the field-only server")
    try:
        with private_input(config_path, label="field OAuth configuration") as stream:
            config = json.load(stream)
    except PrivateFileError as exc:
        raise ValueError("field OAuth configuration must be owner-only") from exc
    issuer = config["issuer"].rstrip("/")
    base = config["base_url"].rstrip("/")
    for value in (issuer, base):
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "field OAuth URLs must be HTTPS without credentials or query parameters"
            )
    allowed = tuple(str(x) for x in config["allowed_user_ids"])
    if not allowed or any(not x.isdecimal() for x in allowed):
        raise ValueError("field OAuth requires explicit numeric Forgejo user IDs")
    if access_config.sandbox_corpus is not None or access_config.basic_path is not None:
        raise ValueError("field OAuth cannot share the public sandbox or Basic login")
    grant = _field_grant(access_config, config.get("corpus"), config.get("targets"))
    server.auth = OAuthProxy(
        upstream_authorization_endpoint=issuer + "/login/oauth/authorize",
        upstream_token_endpoint=issuer + "/login/oauth/access_token",
        upstream_client_id=config["client_id"],
        upstream_client_secret=config["client_secret"],
        token_verifier=ForgejoVerifier(issuer, allowed),
        base_url=base,
        forward_resource=False,
        require_authorization_consent=True,
        enable_cimd=False,
    )
    service = FieldOAuthAccess(
        access_config,
        issuer=issuer,
        allowed_users=allowed,
        grant=grant,
    )
    server.add_middleware(AccessGuard(service))
    return service


class FieldPasswordAccess(AccessService):
    def __init__(self, config, *, grant):
        super().__init__(config)
        self.grant = grant

    def authenticate(self, credential=None) -> Principal:
        self.reload()
        if self._unavailable is not None or self.basic is None:
            raise AccessDenied(
                "MCPA-STORE-UNAVAILABLE", "the operator credential store is unavailable"
            )
        if not isinstance(credential, Credential) or credential.scheme != "basic":
            raise AccessDenied(
                "MCPA-NO-CREDENTIAL",
                "use the configured field operator username and password",
            )
        username, password = credential.username or "", credential.password or ""
        cache_key = hashlib.sha256((username + "\0" + password).encode()).hexdigest()
        identity = self._basic_cache_get(cache_key)
        if identity is None:
            identity, reason = self.basic.verify(username, password)
            if identity is None:
                raise AccessDenied(reason, "the operator login was not accepted")
            self._basic_cache_put(cache_key, identity)
        subject = "field-" + identity
        grant = replace(self.grant, subject=subject, output_namespace=subject)
        return Principal(
            token_id=identity,
            handle_override=subject,
            grant=grant,
            expires_utc="until-removed",
        )


def install_password(server, config):
    if (
        os.environ.get("SIMPLWIN_FIELD_ONLY") != "1"
        or config.basic_path is None
        or config.sandbox_corpus is not None
    ):
        raise ValueError(
            "field password authentication requires the field-only server and a private Basic credential store"
        )
    corpus = tuple(
        x.strip()
        for x in os.environ.get("SIMPLWIN_FIELD_CORPUS", "").split(",")
        if x.strip()
    )
    if not corpus:
        raise ValueError(
            "field password authentication requires an explicit corpus scope"
        )
    try:
        targets = json.loads(os.environ.get("SIMPLWIN_FIELD_TARGETS", "null"))
    except ValueError:
        raise ValueError("SIMPLWIN_FIELD_TARGETS must be a JSON array of targets") from None
    service = FieldPasswordAccess(config, grant=_field_grant(config, corpus, targets))
    server.add_middleware(AccessGuard(service))
    return service
