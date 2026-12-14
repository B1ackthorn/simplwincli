from __future__ import annotations

import hashlib

import pytest

from mcp_server.access import identity


NOW = 1_700_000_000.0


def deployment(seed: str = "active") -> identity.DeploymentIdentity:
    key = identity.IdentityKey.from_secret(
        key_id="k7", generation=7, secret=hashlib.sha256(seed.encode()).digest()
    )
    return identity.DeploymentIdentity(identity.DURABLE, 7, (key,), 1)


def bindings(**changes):
    value = {
        "resource": "program:prg_fixture",
        "snapshot": "a" * 64,
        "query": "router.umc",
        "section": "inputs",
        "scope": "swm_fixture",
    }
    value.update(changes)
    return value


def test_collection_cursor_round_trips_string_and_numeric_ordering_keys() -> None:
    value = deployment()
    for after in (17, "Router.umc\x1f1.0\x1fsandbox/router\x1fuser"):
        cursor = value.mint_collection_cursor(after=after, now=NOW, **bindings())
        opened = value.open_collection_cursor(cursor, now=NOW, **bindings())
        assert opened.after == after
        assert opened.key == value.active


@pytest.mark.parametrize(
    "changed",
    [
        {"resource": "program:other"},
        {"snapshot": "b" * 64},
        {"query": "switch.umc"},
        {"section": "outputs"},
        {"scope": "swm_other"},
    ],
)
def test_collection_cursor_refuses_every_binding_change(changed) -> None:
    value = deployment()
    cursor = value.mint_collection_cursor(after=17, now=NOW, **bindings())
    with pytest.raises(identity.CursorRefused) as excinfo:
        value.open_collection_cursor(cursor, now=NOW, **bindings(**changed))
    assert excinfo.value.reason == identity.COLLECTION_CURSOR_BINDING_MISMATCH


def test_collection_cursor_refuses_tampering_foreign_deployment_and_oversize() -> None:
    value = deployment()
    cursor = value.mint_collection_cursor(after=17, now=NOW, **bindings())
    body, signature = cursor.rsplit(".", 1)
    tampered = body[:-1] + ("A" if body[-1] != "A" else "B") + "." + signature
    for candidate, expected in (
        (tampered, identity.COLLECTION_CURSOR_UNVERIFIED),
        (
            "x" * (identity.MAX_COLLECTION_CURSOR_BYTES + 1),
            identity.COLLECTION_CURSOR_MALFORMED,
        ),
    ):
        with pytest.raises(identity.CursorRefused) as excinfo:
            value.open_collection_cursor(candidate, now=NOW, **bindings())
        assert excinfo.value.reason == expected
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment("foreign").open_collection_cursor(cursor, now=NOW, **bindings())
    assert excinfo.value.reason == identity.COLLECTION_CURSOR_UNVERIFIED


def test_collection_cursor_rotation_grace_and_retirement() -> None:
    old = deployment("old").active
    new = deployment("new").active
    before = identity.DeploymentIdentity(identity.DURABLE, 7, (old,), 1)
    cursor = before.mint_collection_cursor(after=17, now=NOW, **bindings())
    grace = identity.DeploymentIdentity(identity.DURABLE, 8, (new, old), 1)
    opened = grace.open_collection_cursor(cursor, now=NOW, **bindings())
    assert opened.key == old
    resumed = grace.mint_collection_cursor(
        after=18, key=opened.key, now=NOW, **bindings()
    )
    assert grace.open_collection_cursor(resumed, now=NOW, **bindings()).after == 18
    retired = identity.DeploymentIdentity(identity.DURABLE, 8, (new,), 1)
    with pytest.raises(identity.CursorRefused) as excinfo:
        retired.open_collection_cursor(cursor, now=NOW, **bindings())
    assert excinfo.value.reason == identity.COLLECTION_CURSOR_UNVERIFIED


def test_collection_cursor_refuses_expired_and_future_stamps() -> None:
    value = deployment()
    cursor = value.mint_collection_cursor(after=17, now=NOW, **bindings())
    with pytest.raises(identity.CursorRefused) as expired:
        value.open_collection_cursor(
            cursor, now=NOW + identity.CURSOR_MAX_AGE_SECONDS + 1, **bindings()
        )
    assert expired.value.reason == identity.COLLECTION_CURSOR_EXPIRED
    with pytest.raises(identity.CursorRefused) as future:
        value.open_collection_cursor(
            cursor, now=NOW - identity.CURSOR_MAX_SKEW_SECONDS - 1, **bindings()
        )
    assert future.value.reason == identity.COLLECTION_CURSOR_NOT_YET_VALID


def test_legacy_program_cursor_remains_handle_only() -> None:
    value = deployment()
    legacy = value.mint_cursor(after="17", query="q", scope="s", now=NOW)
    with pytest.raises(identity.CursorRefused):
        value.open_cursor(legacy, query="q", scope="s", now=NOW)
    cursor = value.mint_collection_cursor(after=17, now=NOW, **bindings())
    with pytest.raises(identity.CursorRefused):
        value.open_cursor(cursor, query="q", scope="s", now=NOW)
