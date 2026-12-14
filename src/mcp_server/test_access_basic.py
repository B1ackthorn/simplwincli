from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from mcp_server.access import errors, grant as grant_mod
from mcp_server.access.basic import MAX_STORE_BYTES, BasicCredentialStore
from mcp_server.access.cli import main as cli_main
from mcp_server.access.errors import AccessContractError, AccessDenied
from mcp_server.access.service import (
    AccessConfig,
    AccessService,
    Credential,
    credential_from_headers,
    resolve_access,
)
from mcp_server.access.tokens import McpTokenStore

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
def service(tmp_path):
    return AccessService(
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
            basic_path=tmp_path / "basic.json",
        )
    )


def mint(service, *, ttl_days=7, now=NOW, **overrides):
    return service.store.mint(
        grant=make_grant(**overrides), label="t", created_by="test", ttl_days=ttl_days, now=now
    )


def test_a_bound_username_verifies_to_its_handles_token_id(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    store.set_user("sandbox", "correct horse battery staple", handle="swm_deadbeef", created_by="op")
    token_id, reason = store.verify("sandbox", "correct horse battery staple")
    assert (token_id, reason) == ("deadbeef", "ok")


def test_wrong_password_is_bad_secret_not_unknown_credential(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    store.set_user("sandbox", "right-password", handle="swm_deadbeef", created_by="op")
    _, reason = store.verify("sandbox", "wrong-password")
    assert reason == errors.BAD_SECRET


def test_unknown_username_is_unknown_credential(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    _, reason = store.verify("nobody", "whatever")
    assert reason == errors.UNKNOWN_CREDENTIAL


def test_empty_username_or_password_is_no_credential(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    assert store.verify("", "x")[1] == errors.NO_CREDENTIAL
    assert store.verify("sandbox", "")[1] == errors.NO_CREDENTIAL


def test_oversized_username_or_password_is_malformed(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    assert store.verify("h" * 200, "x")[1] == errors.MALFORMED_CREDENTIAL
    assert store.verify("sandbox", "p" * 2000)[1] == errors.MALFORMED_CREDENTIAL


def test_list_users_never_carries_salt_or_hash(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    store.set_user("sandbox", "example-password", handle="swm_deadbeef", created_by="op")
    [entry] = store.list_users()
    assert set(entry) == {"username", "handle", "created_utc", "created_by"}
    assert entry["handle"] == "swm_deadbeef"


def test_remove_user_drops_the_login_and_reports_whether_one_existed(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    assert store.remove_user("sandbox") is False
    store.set_user("sandbox", "example-password", handle="swm_deadbeef", created_by="op")
    assert store.remove_user("sandbox") is True
    assert store.list_users() == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_the_store_file_is_written_owner_only(tmp_path):
    path = tmp_path / "basic.json"
    BasicCredentialStore(path).set_user(
        "sandbox", "example-password", handle="swm_deadbeef", created_by="op"
    )
    mode = path.stat().st_mode & 0o777
    assert mode == 0o600


def test_a_record_missing_a_field_refuses_to_load(tmp_path):
    path = tmp_path / "basic.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": "simplwin.mcp-basic-store/v1",
                "users": {"sandbox": {"handle": "swm_deadbeef"}},
            }
        )
    )
    path.chmod(0o600)
    with pytest.raises(AccessContractError):
        BasicCredentialStore(path)


def test_the_password_itself_never_appears_in_the_stored_record(tmp_path):
    path = tmp_path / "basic.json"
    password = "the-actual-secret-value"
    BasicCredentialStore(path).set_user("sandbox", password, handle="swm_deadbeef", created_by="op")
    assert password not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "headers,expected",
    [
        ({}, None),
        ({"Authorization": "Basic " + base64.b64encode(b"sandbox:pw").decode()}, Credential("basic", None, "sandbox", "pw")),
        ({"authorization": "basic " + base64.b64encode(b"sandbox:pw").decode()}, Credential("basic", None, "sandbox", "pw")),
        ({"Authorization": "Bearer swm_a.b"}, Credential("bearer", "swm_a.b", None, None)),
        ({"Authorization": "Basic not-base64!!"}, Credential("basic")),
        ({"Authorization": "Basic " + "A" * 4000}, Credential("basic")),
        ({"Authorization": "Basic " + base64.b64encode(b"sandbox").decode()}, Credential("basic")),
        ({"Authorization": "Basic Og=="}, Credential("basic")),  # ":", both sides empty
        ({"Authorization": "Digest x"}, None),
    ],
)
def test_credential_from_headers_covers_both_schemes_and_malformed_basic(headers, expected):
    assert credential_from_headers(headers) == expected


def test_a_correct_basic_login_resolves_the_same_principal_as_its_bearer(service):
    minted = mint(service)
    service.basic.set_user(
        "sandbox", "example-password", handle=minted.handle, created_by="op"
    )
    bearer_principal = service.authenticate(minted.token)
    basic_principal = service.authenticate(
        Credential(scheme="basic", username="sandbox", password="example-password")
    )
    assert basic_principal.handle == bearer_principal.handle
    assert basic_principal.grant == bearer_principal.grant


def test_a_wrong_password_is_refused(service):
    minted = mint(service)
    service.basic.set_user("sandbox", "right", handle=minted.handle, created_by="op")
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(Credential(scheme="basic", username="sandbox", password="wrong"))
    assert excinfo.value.reason == errors.BAD_SECRET


def test_revoking_the_bound_handle_refuses_the_next_basic_login_even_cached(service):
    minted = mint(service)
    service.basic.set_user("sandbox", "example-password", handle=minted.handle, created_by="op")
    credential = Credential(scheme="basic", username="sandbox", password="example-password")
    assert service.authenticate(credential).handle == minted.handle  # primes the cache
    service.store.revoke(minted.handle, by="op")
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(credential)
    assert excinfo.value.reason == errors.REVOKED_CREDENTIAL


def test_an_expired_handle_is_refused_through_basic(service):
    minted = mint(service, ttl_days=1, now=NOW - timedelta(days=2))
    service.basic.set_user("sandbox", "example-password", handle=minted.handle, created_by="op")
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(
            Credential(scheme="basic", username="sandbox", password="example-password")
        )
    assert excinfo.value.reason == errors.EXPIRED_CREDENTIAL


def test_a_handle_minted_for_a_different_audience_is_wrong_audience_through_basic(service):
    other = make_grant(audience="a-different-audience")
    minted = service.store.mint(grant=other, label="t", created_by="test", ttl_days=7, now=NOW)
    service.basic.set_user("sandbox", "example-password", handle=minted.handle, created_by="op")
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(
            Credential(scheme="basic", username="sandbox", password="example-password")
        )
    assert excinfo.value.reason == errors.WRONG_AUDIENCE


def test_basic_is_refused_outright_when_this_edge_configures_no_basic_store(tmp_path):
    bearer_only = AccessService(
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
        )
    )
    assert bearer_only.config.basic_path is None
    with pytest.raises(AccessDenied) as excinfo:
        bearer_only.authenticate(Credential(scheme="basic", username="sandbox", password="x"))
    assert excinfo.value.reason == errors.NO_CREDENTIAL


def test_a_malformed_basic_credential_is_refused_before_any_lookup(service):
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(Credential(scheme="basic"))
    assert excinfo.value.reason == errors.MALFORMED_CREDENTIAL


def test_a_password_change_invalidates_the_old_password_on_the_next_call(service):
    minted = mint(service)
    service.basic.set_user("sandbox", "first-password", handle=minted.handle, created_by="op")
    assert service.authenticate(
        Credential(scheme="basic", username="sandbox", password="first-password")
    ).handle == minted.handle
    service.basic.set_user("sandbox", "second-password", handle=minted.handle, created_by="op")
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(
            Credential(scheme="basic", username="sandbox", password="first-password")
        )
    assert excinfo.value.reason == errors.BAD_SECRET
    assert service.authenticate(
        Credential(scheme="basic", username="sandbox", password="second-password")
    ).handle == minted.handle


def test_an_unreadable_basic_store_refuses_every_call_including_bearer(service, tmp_path):
    minted = mint(service)
    service.basic.set_user("sandbox", "example-password", handle=minted.handle, created_by="op")
    service.config.basic_path.write_text("not json", encoding="utf-8")
    with pytest.raises(AccessDenied) as excinfo:
        service.authenticate(minted.token)
    assert excinfo.value.reason == errors.STORE_UNAVAILABLE
    service.config.basic_path.write_text(
        json.dumps({"schema_version": "simplwin.mcp-basic-store/v1", "users": {}}),
        encoding="utf-8",
    )
    assert service.authenticate(minted.token).handle == minted.handle


def test_authenticate_still_accepts_a_bare_bearer_string_unchanged(service):
    minted = mint(service)
    assert service.authenticate(minted.token).handle == minted.handle


@pytest.mark.parametrize("contents", [b"\xff", b" " * (MAX_STORE_BYTES + 1)], ids=["corrupt", "oversized"])
def test_corrupt_or_oversized_basic_store_refuses_cached_credentials(service, contents):
    minted = mint(service)
    service.basic.set_user("sandbox", "fixture-password", handle=minted.handle, created_by="test")
    credential = Credential(scheme="basic", username="sandbox", password="fixture-password")
    assert service.authenticate(credential).handle == minted.handle
    service.config.basic_path.write_bytes(contents)
    with pytest.raises(AccessContractError):
        BasicCredentialStore(service.config.basic_path)
    for presented in (credential, minted.token):
        with pytest.raises(AccessDenied) as failure:
            service.authenticate(presented)
        assert failure.value.reason == errors.STORE_UNAVAILABLE


def test_resolve_access_accepts_an_optional_basic_path(tmp_path):
    store = tmp_path / "grants.json"
    audit = tmp_path / "audit.jsonl"
    basic = tmp_path / "basic.json"
    config = resolve_access(
        {
            "SIMPLWIN_MCP_ACCESS_MODE": "authenticated",
            "SIMPLWIN_MCP_ACCESS_TOKENS": str(store),
            "SIMPLWIN_MCP_ACCESS_AUDIENCE": AUDIENCE,
            "SIMPLWIN_MCP_ACCESS_AUDIT": str(audit),
            "SIMPLWIN_MCP_ACCESS_BASIC": str(basic),
        },
        bind_host="0.0.0.0",
    )
    assert config.basic_path == basic


def test_resolve_access_is_bearer_only_when_basic_is_unset(tmp_path):
    config = resolve_access(
        {
            "SIMPLWIN_MCP_ACCESS_MODE": "authenticated",
            "SIMPLWIN_MCP_ACCESS_TOKENS": str(tmp_path / "grants.json"),
            "SIMPLWIN_MCP_ACCESS_AUDIENCE": AUDIENCE,
            "SIMPLWIN_MCP_ACCESS_AUDIT": str(tmp_path / "audit.jsonl"),
        },
        bind_host="0.0.0.0",
    )
    assert config.basic_path is None


def test_resolve_access_refuses_basic_alongside_declared_local_only(tmp_path):
    with pytest.raises(AccessContractError):
        resolve_access(
            {
                "SIMPLWIN_MCP_ACCESS_MODE": "local-only",
                "SIMPLWIN_MCP_ACCESS_BASIC": str(tmp_path / "basic.json"),
            },
            bind_host="0.0.0.0",
        )


def test_basic_set_refuses_an_unknown_handle(tmp_path, capsys):
    store_path = tmp_path / "grants.json"
    McpTokenStore(store_path)  # touch it into existence, empty
    basic_path = tmp_path / "basic.json"
    password_file = tmp_path / "pw.txt"
    password_file.write_text("example-password\n", encoding="utf-8")
    rc = cli_main(
        [
            "--store", str(store_path),
            "--basic", str(basic_path),
            "basic-set",
            "--username", "sandbox",
            "--handle", "swm_deadbeef",
            "--password-file", str(password_file),
        ]
    )
    assert rc == 2
    assert not basic_path.exists()


def test_basic_set_binds_a_live_handle_and_basic_list_names_no_secret(tmp_path, capsys):
    store_path = tmp_path / "grants.json"
    store = McpTokenStore(store_path)
    minted = store.mint(
        grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW
    )
    basic_path = tmp_path / "basic.json"
    password_file = tmp_path / "pw.txt"
    password_file.write_text("example-password\n", encoding="utf-8")
    password_file.chmod(0o600)

    rc = cli_main(
        [
            "--store", str(store_path),
            "--basic", str(basic_path),
            "basic-set",
            "--username", "sandbox",
            "--handle", minted.handle,
            "--password-file", str(password_file),
        ]
    )
    assert rc == 0
    capsys.readouterr()

    cli_main(["--basic", str(basic_path), "basic-list"])
    out = capsys.readouterr().out
    assert "sandbox" in out
    assert minted.handle in out
    assert "example-password" not in out
    assert "salt_hex" not in out
    assert "hash_hex" not in out

    rc = cli_main(["--basic", str(basic_path), "basic-remove", "sandbox"])
    assert rc == 0
    capsys.readouterr()
    cli_main(["--basic", str(basic_path), "basic-list"])
    assert capsys.readouterr().out.strip() == "[]"


def test_basic_set_reads_the_password_from_a_file_never_from_argv(tmp_path):
    store_path = tmp_path / "grants.json"
    store = McpTokenStore(store_path)
    minted = store.mint(
        grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW
    )
    basic_path = tmp_path / "basic.json"
    password_file = tmp_path / "pw.txt"
    password_file.write_text("a-fixture-only-password", encoding="utf-8")
    password_file.chmod(0o600)

    argv = [
        "--store", str(store_path),
        "--basic", str(basic_path),
        "basic-set",
        "--username", "sandbox",
        "--handle", minted.handle,
        "--password-file", str(password_file),
    ]
    assert not any("a-fixture-only-password" in arg for arg in argv)
    rc = cli_main(argv)
    assert rc == 0

    verified_id, reason = BasicCredentialStore(basic_path).verify(
        "sandbox", "a-fixture-only-password"
    )
    assert (verified_id, reason) == (minted.handle[len("swm_"):], "ok")


def test_validate_record_rejects_a_non_default_scrypt_cost(tmp_path):
    path = tmp_path / "basic.json"
    BasicCredentialStore(path).set_user("sandbox", "example-password", handle="swm_deadbeef", created_by="op")
    record = json.loads(path.read_text(encoding="utf-8"))
    record["users"]["sandbox"]["n"] = 2**10
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(AccessContractError):
        BasicCredentialStore(path)


def test_validate_record_rejects_a_wrong_length_salt(tmp_path):
    path = tmp_path / "basic.json"
    BasicCredentialStore(path).set_user("sandbox", "example-password", handle="swm_deadbeef", created_by="op")
    record = json.loads(path.read_text(encoding="utf-8"))
    record["users"]["sandbox"]["salt_hex"] = "ab"
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(AccessContractError):
        BasicCredentialStore(path)


def test_set_user_rejects_a_colon_in_the_username(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    with pytest.raises(AccessContractError):
        store.set_user("hu:nt", "example-password", handle="swm_deadbeef", created_by="op")


def test_set_user_rejects_a_control_character_in_the_password(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    with pytest.raises(AccessContractError):
        store.set_user("sandbox", "bad\x00password", handle="swm_deadbeef", created_by="op")


def test_set_user_still_accepts_spaces_and_colons_in_the_password(tmp_path):
    store = BasicCredentialStore(tmp_path / "basic.json")
    store.set_user("sandbox", "correct horse: battery staple", handle="swm_deadbeef", created_by="op")
    assert store.verify("sandbox", "correct horse: battery staple")[1] == "ok"


def test_credential_from_headers_rejects_a_nul_in_the_password(tmp_path):
    header = "Basic " + base64.b64encode(b"sandbox:bad\x00pw").decode("ascii")
    credential = credential_from_headers({"Authorization": header})
    assert credential == Credential(scheme="basic")


def test_credential_from_headers_still_accepts_a_password_with_a_colon(tmp_path):
    header = "Basic " + base64.b64encode(b"sandbox:pa:ss word").decode("ascii")
    credential = credential_from_headers({"Authorization": header})
    assert credential.username == "sandbox"
    assert credential.password == "pa:ss word"


def test_a_password_replaced_with_the_same_size_and_mode_is_detected(service):
    minted = mint(service)
    service.basic.set_user("sandbox", "aaaaaaaaaa", handle=minted.handle, created_by="op")
    stamp_before = service._file_stamp(service.config.basic_path)
    # Same length and a forced same mtime: only a content digest can tell this rewrite apart.
    stat_before = service.config.basic_path.stat()
    service.basic.set_user("sandbox", "bbbbbbbbbb", handle=minted.handle, created_by="op")
    os.utime(service.config.basic_path, ns=(stat_before.st_mtime_ns, stat_before.st_mtime_ns))
    assert service.config.basic_path.stat().st_size == service.config.basic_path.stat().st_size
    stamp_after = service._file_stamp(service.config.basic_path)
    assert stamp_after != stamp_before
    with pytest.raises(AccessDenied):
        service.authenticate(Credential(scheme="basic", username="sandbox", password="aaaaaaaaaa"))
    assert service.authenticate(
        Credential(scheme="basic", username="sandbox", password="bbbbbbbbbb")
    ).handle == minted.handle


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_a_permission_only_change_moves_the_file_stamp(tmp_path):
    path = tmp_path / "basic.json"
    BasicCredentialStore(path).set_user("sandbox", "example-password", handle="swm_deadbeef", created_by="op")
    before = AccessService._file_stamp(path)
    path.chmod(0o640)
    after = AccessService._file_stamp(path)
    assert before != after


def test_credential_repr_never_shows_a_bearer_or_password_value(service):
    minted = mint(service)
    bearer_credential = Credential(scheme="bearer", bearer=minted.token)
    assert minted.token not in repr(bearer_credential)
    basic_credential = Credential(scheme="basic", username="sandbox", password="example-password")
    assert "example-password" not in repr(basic_credential)
    assert repr(basic_credential) == "Credential(scheme='basic')"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_basic_set_refuses_a_group_readable_password_file(tmp_path):
    store_path = tmp_path / "grants.json"
    store = McpTokenStore(store_path)
    minted = store.mint(grant=make_grant(), label="t", created_by="test", ttl_days=7, now=NOW)
    basic_path = tmp_path / "basic.json"
    password_file = tmp_path / "pw.txt"
    password_file.write_text("example-password\n", encoding="utf-8")
    password_file.chmod(0o644)
    rc = cli_main(
        [
            "--store", str(store_path),
            "--basic", str(basic_path),
            "basic-set",
            "--username", "sandbox",
            "--handle", minted.handle,
            "--password-file", str(password_file),
        ]
    )
    assert rc == 2
    assert not basic_path.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.parametrize("store", ["store_path", "basic_path"])
def test_permission_change_invalidates_cached_access(service, store):
    minted = mint(service)
    service.basic.set_user("operator", "fixture-login", handle=minted.handle, created_by="fixture")
    login = Credential(scheme="basic", username="operator", password="fixture-login")
    assert service.authenticate(login).handle == minted.handle
    path = getattr(service.config, store)
    path.chmod(0o640)
    for presented in (login, minted.token):
        with pytest.raises(AccessDenied, match=errors.STORE_UNAVAILABLE):
            service.authenticate(presented)
    path.chmod(0o600)
    assert service.authenticate(login).handle == minted.handle


def test_a_symlinked_token_store_never_confers_authority(service):
    minted = mint(service)
    path = service.config.store_path
    other = path.with_name("backup.json")
    path.rename(other)
    try:
        path.symlink_to(other)
    except OSError:
        pytest.skip("symlink unavailable")
    with pytest.raises(AccessDenied, match=errors.STORE_UNAVAILABLE):
        service.authenticate(minted.token)
