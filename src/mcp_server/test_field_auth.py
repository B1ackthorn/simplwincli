from __future__ import annotations

import os
import asyncio
import json

import httpx
import pytest

pytest.importorskip("fastmcp")
from fastmcp import FastMCP
from fastmcp.server.auth.auth import AccessToken

from simplwin_fsio import write_atomic
from mcp_server.access.errors import AccessDenied
from mcp_server.access.service import AccessConfig
from mcp_server import field_auth


def configuration(tmp_path, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_FIELD_ONLY", "1")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "state"))
    path = tmp_path / "oauth.json"
    write_atomic(
        path,
        json.dumps(
            {
                "issuer": "https://forgejo.example",
                "base_url": "https://mcp.example/field",
                "client_id": "fixture",
                "client_secret": "example-secret",
                "allowed_user_ids": ["1"],
                "corpus": ["*"],
                "targets": [{"host": "lab.example", "slots": [2]}],
            }
        ).encode(),
    )
    access = AccessConfig(tmp_path / "tokens.json", "test", tmp_path / "audit.jsonl", 1)
    return path, access


def test_forgejo_identity_is_verified_and_allowlisted():
    async def run():
        def response(request):
            assert request.url == "https://forgejo.example/login/oauth/userinfo"
            assert request.headers["Authorization"] == "Bearer fixture-secret"
            return httpx.Response(200, json={"sub": "1", "email": "unused@example.com"})

        verifier = field_auth.ForgejoVerifier(
            "https://forgejo.example", ("1",), transport=httpx.MockTransport(response)
        )
        verified = await verifier.verify_token("fixture-secret")
        assert verified.claims == {
            "sub": "1",
            "field_issuer": "https://forgejo.example",
        }
        verifier.allowed_users = ("2",)
        assert await verifier.verify_token("fixture-secret") is None

    asyncio.run(run())


def test_revoked_upstream_credentials_are_not_cached():
    async def run():
        statuses = iter([200, 401])
        verifier = field_auth.ForgejoVerifier(
            "https://forgejo.example",
            ("1",),
            transport=httpx.MockTransport(
                lambda request: httpx.Response(next(statuses), json={"sub": "1"})
            ),
        )
        assert await verifier.verify_token("fixture") is not None
        assert await verifier.verify_token("fixture") is None

    asyncio.run(run())


def test_verified_identity_gets_field_authority_only(tmp_path, monkeypatch):
    path, config = configuration(tmp_path, monkeypatch)
    service = field_auth.install(FastMCP("fixture"), config, path)
    monkeypatch.setattr(field_auth, "get_access_token", lambda: None)
    with pytest.raises(AccessDenied):
        service.authenticate("Demo")
    monkeypatch.setattr(
        field_auth,
        "get_access_token",
        lambda: AccessToken(
            token="opaque",
            client_id="1",
            scopes=["openid"],
            claims={"sub": "1", "field_issuer": "https://forgejo.example"},
        ),
    )
    principal = service.authenticate()
    assert principal.handle == "forgejo-1"
    assert principal.grant.slots_for("lab.example") == {2}
    assert not principal.grant.permits_target("other.example")
    assert service.visible_tools(
        principal, ["field_open", "deploy_program", "transaction_run"]
    ) == ["field_open"]


def test_http_challenges_and_advertises_browser_sign_in(tmp_path, monkeypatch):
    async def run():
        path, config = configuration(tmp_path, monkeypatch)
        server = FastMCP("fixture")
        field_auth.install(server, config, path)
        app = server.http_app()
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://mcp.example"
            ) as client:
                response = await client.post(
                    "/mcp", headers={"Authorization": "Bearer Demo"}, json={}
                )
                assert response.status_code == 401
                assert "resource_metadata=" in response.headers["www-authenticate"]
                paths = [r.path for r in app.routes if hasattr(r, "path")]
                metadata = next(x for x in paths if "oauth-authorization-server" in x)
                info = (await client.get(metadata)).json()
                assert (
                    info["authorization_endpoint"]
                    == "https://mcp.example/field/authorize"
                )
                assert info["token_endpoint"] == "https://mcp.example/field/token"
                assert "registration_endpoint" in info

    asyncio.run(run())


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_unsafe_oauth_configuration_refused(tmp_path, monkeypatch):
    path, config = configuration(tmp_path, monkeypatch)
    path.chmod(0o644)
    with pytest.raises(ValueError, match="owner-only"):
        field_auth.install(FastMCP("fixture"), config, path)
    path.chmod(0o600)
    monkeypatch.setenv("SIMPLWIN_FIELD_ONLY", "0")
    with pytest.raises(ValueError, match="field-only"):
        field_auth.install(FastMCP("fixture"), config, path)


def password_service(tmp_path, monkeypatch):
    from mcp_server.access.basic import BasicCredentialStore

    monkeypatch.setenv("SIMPLWIN_FIELD_ONLY", "1")
    monkeypatch.setenv("SIMPLWIN_FIELD_CORPUS", "*")
    monkeypatch.setenv("SIMPLWIN_FIELD_TARGETS", '[{"host":"lab.example","slots":[2]}]')
    path = tmp_path / "operators.json"
    store = BasicCredentialStore(path)
    store.set_user(
        "operator", "fixture-password", handle="swm_operator", created_by="fixture"
    )
    config = AccessConfig(
        tmp_path / "unused-tokens.json",
        "test",
        tmp_path / "audit.jsonl",
        1,
        basic_path=path,
    )
    server = FastMCP("fixture")
    return server, field_auth.install_password(server, config), store


def test_field_password_has_no_token_expiry_and_removal_invalidates_cache(
    tmp_path, monkeypatch
):
    from mcp_server.access.service import Credential

    _, service, store = password_service(tmp_path, monkeypatch)
    login = Credential("basic", username="operator", password="fixture-password")
    first = service.authenticate(login)
    assert first.expires_utc == "until-removed"
    assert first.grant.slots_for("lab.example") == {2}
    assert not first.grant.permits_target("other.example")
    assert first.grant.operations == {"read", "field-live"}
    assert not service.config.store_path.exists()
    assert service.authenticate(login) == first
    store.remove_user("operator")
    with pytest.raises(AccessDenied):
        service.authenticate(login)


@pytest.mark.parametrize(
    "credential",
    [
        None,
        "Demo",
        field_auth.Credential("basic", username="operator", password="wrong"),
    ],
)
def test_field_password_rejects_missing_shared_sandbox_and_wrong_login(
    tmp_path, monkeypatch, credential
):
    _, service, _ = password_service(tmp_path, monkeypatch)
    with pytest.raises(AccessDenied):
        service.authenticate(credential)


def test_http_basic_field_login_uses_same_access_guard(tmp_path, monkeypatch):
    async def run():
        from mcp_server.access.binding import http_middleware

        server, service, _ = password_service(tmp_path, monkeypatch)
        app = server.http_app(middleware=http_middleware(service))
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "field-fixture", "version": "1"},
            },
        }
        headers = {"Accept": "application/json, text/event-stream"}
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://mcp.example"
            ) as client:
                denied = await client.post("/mcp", headers=headers, json=body)
                assert (
                    denied.status_code == 401
                    and "Basic" in denied.headers["www-authenticate"]
                )
                admitted = await client.post(
                    "/mcp",
                    headers=headers,
                    json=body,
                    auth=("operator", "fixture-password"),
                )
                assert admitted.status_code == 200
        assert "fixture-password" not in service.config.audit_path.read_text()

    asyncio.run(run())


@pytest.mark.parametrize("targets", [None, [], [{"host": "*", "slots": [1]}], [{"host": "lab.example", "slots": [11]}]])
def test_field_login_modes_require_explicit_hosts_and_slots(tmp_path, monkeypatch, targets):
    path, config = configuration(tmp_path, monkeypatch)
    document = json.loads(path.read_text())
    document["targets"] = targets
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="target|slot"):
        field_auth.install(FastMCP("fixture"), config, path)
    _, service, _ = password_service(tmp_path, monkeypatch)
    monkeypatch.setenv("SIMPLWIN_FIELD_TARGETS", json.dumps(targets))
    with pytest.raises(ValueError, match="target|slot"):
        field_auth.install_password(FastMCP("fixture"), service.config)
