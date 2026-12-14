from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone

import pytest

pytest.importorskip("starlette")

from mcp_server.access import grant as grant_mod  # noqa: E402
from mcp_server.access.binding import BasicChallengeGuard, http_middleware  # noqa: E402
from mcp_server.access.service import AccessConfig, AccessService  # noqa: E402

AUDIENCE = "simplwin-mcp-test"
NOW = datetime.now(timezone.utc)


def make_grant(**overrides):
    fields = {
        "subject": "sandbox",
        "audience": AUDIENCE,
        "operations": ["read"],
        "corpus": ["Site/Building"],
        "targets": [],
        "output_namespace": "sandbox",
    }
    fields.update(overrides)
    return grant_mod.build_grant(**fields)


@pytest.fixture
def basic_service(tmp_path):
    return AccessService(
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
            basic_path=tmp_path / "basic.json",
        )
    )


@pytest.fixture
def bearer_only_service(tmp_path):
    return AccessService(
        AccessConfig(
            store_path=tmp_path / "grants2.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit2.jsonl",
            default_slot=1,
        )
    )


async def _downstream_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"reached"})


def _http_scope(headers: dict[str, str], *, method: str = "POST") -> dict:
    return {
        "type": "http",
        "method": method,
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
    }


def _run(guard: BasicChallengeGuard, scope: dict) -> list[dict]:
    messages: list[dict] = []

    async def send(message):
        messages.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(guard(scope, receive, send))
    return messages


def _basic_header(username: str, password: str) -> str:
    encoded = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def _status_and_headers(messages: list[dict]) -> tuple[int, dict[str, str]]:
    start = messages[0]
    headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start["headers"]}
    return start["status"], headers


def test_a_missing_credential_gets_401_with_a_basic_challenge(basic_service):
    guard = BasicChallengeGuard(_downstream_app, service=basic_service)
    status, headers = _status_and_headers(_run(guard, _http_scope({})))
    assert status == 401
    assert headers["www-authenticate"].startswith("Basic")


def test_a_wrong_password_also_gets_401_never_reaching_the_app(basic_service):
    minted = basic_service.store.mint(
        grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW
    )
    basic_service.basic.set_user("sandbox", "right-password", handle=minted.handle, created_by="op")
    guard = BasicChallengeGuard(_downstream_app, service=basic_service)
    scope = _http_scope({"Authorization": _basic_header("sandbox", "wrong-password")})
    status, _ = _status_and_headers(_run(guard, scope))
    assert status == 401


def test_a_correct_basic_credential_reaches_the_downstream_app(basic_service):
    minted = basic_service.store.mint(
        grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW
    )
    basic_service.basic.set_user("sandbox", "right-password", handle=minted.handle, created_by="op")
    guard = BasicChallengeGuard(_downstream_app, service=basic_service)
    scope = _http_scope({"Authorization": _basic_header("sandbox", "right-password")})
    messages = _run(guard, scope)
    assert messages[0]["status"] == 200
    assert messages[1]["body"] == b"reached"


def test_a_valid_bearer_credential_also_reaches_the_downstream_app(basic_service):
    minted = basic_service.store.mint(
        grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW
    )
    guard = BasicChallengeGuard(_downstream_app, service=basic_service)
    scope = _http_scope({"Authorization": f"Bearer {minted.token}"})
    messages = _run(guard, scope)
    assert messages[0]["status"] == 200


def test_every_verb_the_streamable_transport_uses_is_covered(basic_service):
    guard = BasicChallengeGuard(_downstream_app, service=basic_service)
    for method in ("POST", "GET", "DELETE"):
        status, _ = _status_and_headers(_run(guard, _http_scope({}, method=method)))
        assert status == 401


def test_a_non_http_scope_passes_straight_through_unauthenticated(basic_service):
    calls: list[dict] = []

    async def recording_app(scope, receive, send):
        calls.append(scope)

    guard = BasicChallengeGuard(recording_app, service=basic_service)

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        raise AssertionError("nothing should be sent for a lifespan scope")

    asyncio.run(guard({"type": "lifespan"}, receive, send))
    assert calls == [{"type": "lifespan"}]


def test_http_middleware_is_empty_for_a_bearer_only_service(bearer_only_service):
    assert http_middleware(bearer_only_service) == []


def test_http_middleware_installs_one_guard_when_basic_is_configured(basic_service):
    assert len(http_middleware(basic_service)) == 1


def test_a_duplicate_authorization_header_is_refused_never_reaching_the_app(basic_service):
    minted = basic_service.store.mint(
        grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW
    )
    calls: list[dict] = []

    async def recording_app(scope, receive, send):
        calls.append(scope)

    guard = BasicChallengeGuard(recording_app, service=basic_service)
    scope = {
        "type": "http",
        "method": "POST",
        "headers": [
            (b"authorization", f"Bearer {minted.token}".encode("latin-1")),
            (b"Authorization", b"Basic " + base64.b64encode(b"sandbox:pw")),
        ],
    }
    status, _ = _status_and_headers(_run(guard, scope))
    assert status == 401
    assert calls == []
