from __future__ import annotations

import io
import json
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest

from simplwin_home import cli
from simplwin_home.diagnostics import (
    AUTH_KEY_HEADER,
    AUTH_TOKEN_HEADER,
    HomeDiagnosticsError,
    probe_home_rest,
)

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas" / "home-diagnostics-report-v1.schema.json").read_text()
)
TOKEN_SECRET = "fixture-web-api-token-0123456789"
AUTHKEY_SECRET = "fixture-authkey-abcdef0123456789"


def _http(status: int, body: bytes, *, reason: str = "OK") -> bytes:
    return (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"\r\n"
    ).encode("ascii") + body


class _FakeSocket:
    def __init__(self, response_bytes: bytes) -> None:
        self._buffer = io.BytesIO(response_bytes)
        self.sent = b""

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def makefile(self, mode: str = "r", *args, **kwargs):
        return self._buffer

    def settimeout(self, value) -> None:
        pass

    def close(self) -> None:
        pass


def _sequenced_factory(*responses: bytes):
    remaining = list(responses)

    def factory():
        if not remaining:
            raise AssertionError("no more fake responses queued")
        return _FakeSocket(remaining.pop(0))

    return factory


def _login_body(authkey: str = AUTHKEY_SECRET, *, raw: dict | None = None) -> bytes:
    return json.dumps(raw if raw is not None else {"version": "2.0", "AuthKey": authkey}).encode()


def _devices_body(items=None) -> bytes:
    items = items if items is not None else [
        {"id": 3, "name": "Family Room Shade", "type": "Shade", "subType": "Shade", "roomId": 2},
    ]
    return json.dumps({"devices": items, "version": "2.0"}).encode()


def _rooms_body(items=None) -> bytes:
    items = items if items is not None else [{"id": 2, "name": "Family Room"}]
    return json.dumps({"rooms": items, "version": "2.0"}).encode()


def _run(monkeypatch, factory, **kwargs) -> dict:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    return probe_home_rest(
        "home.invalid",
        auth_token_ref="env-dev:HOME_DIAG_TOKEN",
        connect_socket_factory=factory,
        **kwargs,
    )


def _validate(report: dict) -> None:
    Draft202012Validator(SCHEMA).validate(report)




def test_success_reports_reachable_authenticated_inventory(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body()),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "ok"
    assert report["reachability"] == "reachable"
    assert report["authentication"] == "authenticated"
    assert report["devices"]["outcome"] == "ok"
    assert report["devices"]["count"] == 1
    assert report["devices"]["items"][0]["name"] == "Family Room Shade"
    assert report["devices"]["type_unknown_count"] == 0
    assert report["rooms"]["outcome"] == "ok"
    assert report["rooms"]["items"][0]["name"] == "Family Room"
    assert report["failure"] is None
    assert "home-driver-runtime-health" in report["not_claimed"]


def test_success_uses_documented_headers(monkeypatch) -> None:
    sockets: list[_FakeSocket] = []

    def factory():
        body = {
            0: _http(200, _login_body()),
            1: _http(200, _devices_body()),
            2: _http(200, _rooms_body()),
        }[len(sockets)]
        sock = _FakeSocket(body)
        sockets.append(sock)
        return sock

    _run(monkeypatch, factory)
    assert AUTH_TOKEN_HEADER.encode() in sockets[0].sent
    assert TOKEN_SECRET.encode() in sockets[0].sent
    assert AUTH_KEY_HEADER.encode() in sockets[1].sent
    assert AUTHKEY_SECRET.encode() in sockets[1].sent
    assert AUTH_KEY_HEADER.encode() in sockets[2].sent




def test_partial_when_rooms_fetch_returns_error_status(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body()),
        _http(500, b"internal error", reason="Internal Server Error"),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "partial"
    assert report["devices"]["outcome"] == "ok"
    assert report["rooms"]["outcome"] == "unexpected_status"
    assert report["rooms"]["http_status"] == 500
    assert report["failure"] == "inventory_incomplete"


def test_partial_when_inventory_authkey_is_rejected_as_expired(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body()),
        _http(511, b"network authentication required", reason="Network Authentication Required"),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["rooms"]["outcome"] == "unauthorized"
    assert report["status"] == "partial"




def test_malformed_when_login_returns_generic_pyng_page(monkeypatch) -> None:
    factory = _sequenced_factory(_http(200, b"<html>Pyng RESTAPI</html>", reason="OK"))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "malformed"
    assert report["authentication"] == "malformed_response"
    assert report["reachability"] == "reachable"


def test_malformed_when_login_shape_lacks_authkey(monkeypatch) -> None:
    factory = _sequenced_factory(_http(200, json.dumps({"unexpected": "shape"}).encode()))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "malformed"
    assert report["authentication"] == "unexpected_shape"


def test_malformed_when_login_has_ambiguous_authkey_casing(monkeypatch) -> None:
    body = b'{"AuthKey": "one-value", "authkey": "different-value"}'
    factory = _sequenced_factory(_http(200, body))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["authentication"] == "unexpected_shape"


def test_malformed_when_login_has_duplicate_json_key(monkeypatch) -> None:
    body = b'{"AuthKey": "one-value", "AuthKey": "two-value"}'
    factory = _sequenced_factory(_http(200, body))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["authentication"] == "malformed_response"


def test_malformed_when_authkey_contains_header_unsafe_characters(monkeypatch) -> None:
    factory = _sequenced_factory(_http(200, _login_body(raw={"AuthKey": "bad\r\nvalue"})))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["authentication"] == "unexpected_shape"


def test_malformed_when_login_json_is_pathologically_deep(monkeypatch) -> None:
    deep = ("[" * 20000) + ("]" * 20000)
    factory = _sequenced_factory(_http(200, deep.encode()))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["authentication"] == "malformed_response"
    assert report["status"] == "malformed"


def test_malformed_when_devices_shape_is_not_wrapped_in_object(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, json.dumps([{"id": 1, "name": "Light", "type": "light"}]).encode()),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["devices"]["outcome"] == "unexpected_shape"


def test_malformed_when_devices_shape_is_not_a_list(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, json.dumps({"devices": "not-a-list"}).encode()),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["devices"]["outcome"] == "unexpected_shape"
    assert report["status"] == "partial"


def test_malformed_when_devices_are_empty_objects_not_null_entries(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(items=[{}, {}])),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["devices"]["outcome"] == "unexpected_shape"
    assert report["devices"]["count"] is None
    assert report["status"] == "partial"


def test_devices_with_missing_required_name_field_is_unexpected_shape(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(items=[{"id": 1, "type": "light"}])),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["devices"]["outcome"] == "unexpected_shape"


def test_empty_device_list_is_a_valid_ok_inventory(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(items=[])),
        _http(200, _rooms_body(items=[])),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "ok"
    assert report["devices"]["count"] == 0
    assert report["rooms"]["count"] == 0
    assert report["devices"]["type_unknown_count"] == 0
    assert report["rooms"]["type_unknown_count"] is None




def test_devices_missing_type_are_reported_ok_with_explicit_unknown_count(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(items=[
            {"id": 1, "name": "Kitchen Light", "level": 0, "subType": "Dimmer", "roomId": 2},
            {"id": 2, "name": "Hall Light", "level": 65535, "subType": "Dimmer", "roomId": 2},
            {"id": 3, "name": "Family Room Shade", "type": "shade", "subType": "Shade", "roomId": 2},
        ])),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "ok"
    assert report["devices"]["outcome"] == "ok"
    assert report["devices"]["count"] == 3
    assert report["devices"]["type_unknown_count"] == 2
    by_id = {item["id"]: item for item in report["devices"]["items"]}
    assert by_id[1]["type"] is None
    assert by_id[1]["name"] == "Kitchen Light"
    assert by_id[3]["type"] == "shade"
    assert "home-driver-runtime-health" in report["not_claimed"]


def test_devices_with_present_but_malformed_type_still_refuses_whole_shape(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(items=[
            {"id": 1, "name": "Kitchen Light", "level": 0, "roomId": 2},
            {"id": 2, "name": "Bad Device", "type": "", "roomId": 2},
        ])),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["devices"]["outcome"] == "unexpected_shape"
    assert report["devices"]["count"] is None
    assert report["devices"]["type_unknown_count"] is None


def test_devices_with_non_string_type_still_refuses_whole_shape(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(items=[{"id": 1, "name": "Weird", "type": 7, "roomId": 2}])),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["devices"]["outcome"] == "unexpected_shape"




def test_error_when_connection_is_refused(monkeypatch) -> None:
    def factory():
        raise ConnectionRefusedError("connection refused")

    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "error"
    assert report["reachability"] == "unreachable"
    assert report["authentication"] == "not-attempted"


def test_error_when_login_token_is_rejected(monkeypatch) -> None:
    factory = _sequenced_factory(_http(401, b"unauthorized", reason="Unauthorized"))
    report = _run(monkeypatch, factory)
    _validate(report)
    assert report["status"] == "error"
    assert report["authentication"] == "rejected"
    assert report["failure"] == "login_http_401"


class _UnusedTcp:
    def settimeout(self, value) -> None:
        pass

    def close(self) -> None:
        pass


def _stub_proxy(monkeypatch, fake_socks5_connect) -> None:
    from simplwin_home import diagnostics as diag_mod

    monkeypatch.setattr(diag_mod, "_open_tcp", lambda host, port, timeout, budget: _UnusedTcp())
    monkeypatch.setattr(diag_mod, "_socks5_connect", fake_socks5_connect)


def test_error_when_proxy_refuses_the_connection(monkeypatch) -> None:
    from simplwin_home import diagnostics as diag_mod

    def fake_socks5_connect(sock, target_host, target_port, *, username, password):
        raise diag_mod._ProxyError("proxy_connection_refused", "refused")

    _stub_proxy(monkeypatch, fake_socks5_connect)
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    report = probe_home_rest(
        "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", proxy="127.0.0.1:7103",
    )
    _validate(report)
    assert report["status"] == "error"
    assert report["reachability"] == "proxy_failed"
    assert report["failure"] == "proxy_connection_refused"
    assert report["target"]["via_proxy"] is True
    assert report["target"]["proxy_authenticated"] is False


def test_error_when_proxy_credentials_rejected_by_proxy(monkeypatch) -> None:
    from simplwin_home import diagnostics as diag_mod

    def fake_socks5_connect(sock, target_host, target_port, *, username, password):
        assert username == "SITE-NODE"
        assert password == "correct-horse"
        raise diag_mod._ProxyError("proxy_auth_rejected", "bad creds")

    _stub_proxy(monkeypatch, fake_socks5_connect)
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    monkeypatch.setenv("HOME_DIAG_PROXY_PASSWORD", "correct-horse")
    report = probe_home_rest(
        "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", proxy="127.0.0.1:7103",
        proxy_username="SITE-NODE", proxy_password_ref="env-dev:HOME_DIAG_PROXY_PASSWORD",
    )
    _validate(report)
    assert report["failure"] == "proxy_auth_rejected"
    assert report["target"]["proxy_authenticated"] is True




def test_size_limit_on_login_response(monkeypatch) -> None:
    big_authkey = "a" * 5000
    factory = _sequenced_factory(_http(200, _login_body(big_authkey)))
    report = _run(monkeypatch, factory, max_response_bytes=1024)
    _validate(report)
    assert report["status"] == "size_limit"
    assert report["authentication"] == "size_limit"
    assert report["failure"] == "login_response_too_large"


def test_size_limit_on_inventory_response_is_partial_or_size_limit(monkeypatch) -> None:
    many_devices = [{"id": i, "name": "x" * 200, "type": "light"} for i in range(200)]
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body(many_devices)),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory, max_response_bytes=1024)
    _validate(report)
    assert report["devices"]["outcome"] == "size_limit"
    assert report["status"] in {"size_limit", "partial"}




def test_secrets_never_appear_in_the_report_on_success(monkeypatch) -> None:
    factory = _sequenced_factory(
        _http(200, _login_body()),
        _http(200, _devices_body()),
        _http(200, _rooms_body()),
    )
    report = _run(monkeypatch, factory)
    dumped = json.dumps(report)
    assert TOKEN_SECRET not in dumped
    assert AUTHKEY_SECRET not in dumped


def test_secrets_never_appear_in_the_report_when_error_message_echoes_them(monkeypatch) -> None:
    reflecting_body = f"you sent token {TOKEN_SECRET}".encode()
    factory = _sequenced_factory(_http(200, reflecting_body))
    report = _run(monkeypatch, factory)
    dumped = json.dumps(report)
    assert TOKEN_SECRET not in dumped
    assert report["status"] == "malformed"


def test_secrets_never_appear_when_transport_fails(monkeypatch) -> None:
    def factory():
        raise OSError("network is unreachable")

    report = _run(monkeypatch, factory)
    dumped = json.dumps(report)
    assert TOKEN_SECRET not in dumped


def test_proxy_password_never_appears_in_the_report(monkeypatch) -> None:
    from simplwin_home import diagnostics as diag_mod

    def fake_socks5_connect(sock, target_host, target_port, *, username, password):
        assert password == "super-secret-proxy-pw"
        raise diag_mod._ProxyError("proxy_auth_rejected", "bad creds: super-secret-proxy-pw")

    _stub_proxy(monkeypatch, fake_socks5_connect)
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    monkeypatch.setenv("HOME_DIAG_PROXY_PASSWORD", "super-secret-proxy-pw")
    report = probe_home_rest(
        "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", proxy="127.0.0.1:7103",
        proxy_username="SITE-NODE", proxy_password_ref="env-dev:HOME_DIAG_PROXY_PASSWORD",
    )
    assert report["failure"] == "proxy_auth_rejected"
    assert "super-secret-proxy-pw" not in json.dumps(report)




def test_refuses_a_bare_password_credential(monkeypatch) -> None:
    with pytest.raises(HomeDiagnosticsError) as exc:
        probe_home_rest("home.invalid", auth_token_ref="hunter2", connect_socket_factory=lambda: None)
    assert exc.value.code == "credential_invalid"


def test_refuses_an_out_of_range_port(monkeypatch) -> None:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    with pytest.raises(HomeDiagnosticsError) as exc:
        probe_home_rest(
            "home.invalid", port=70000, auth_token_ref="env-dev:HOME_DIAG_TOKEN",
            connect_socket_factory=lambda: None,
        )
    assert exc.value.code == "target_invalid"


def test_refuses_a_malformed_proxy(monkeypatch) -> None:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    with pytest.raises(HomeDiagnosticsError) as exc:
        probe_home_rest(
            "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", proxy="not-a-proxy",
            connect_socket_factory=lambda: None,
        )
    assert exc.value.code == "proxy_invalid"


def test_refuses_proxy_username_without_a_proxy(monkeypatch) -> None:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    with pytest.raises(HomeDiagnosticsError) as exc:
        probe_home_rest(
            "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", proxy_username="someone",
            connect_socket_factory=lambda: None,
        )
    assert exc.value.code == "proxy_invalid"


def test_refuses_proxy_username_without_password_ref(monkeypatch) -> None:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    with pytest.raises(HomeDiagnosticsError) as exc:
        probe_home_rest(
            "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", proxy="127.0.0.1:7103",
            proxy_username="someone", connect_socket_factory=lambda: None,
        )
    assert exc.value.code == "proxy_invalid"


def test_refuses_an_out_of_range_deadline(monkeypatch) -> None:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    with pytest.raises(HomeDiagnosticsError) as exc:
        probe_home_rest(
            "home.invalid", auth_token_ref="env-dev:HOME_DIAG_TOKEN", deadline_seconds=1,
            connect_socket_factory=lambda: None,
        )
    assert exc.value.code == "bound_invalid"




def test_cli_diagnostics_prints_report_and_maps_exit_code(monkeypatch, capsys) -> None:
    expected = {"schema_version": "simplwin.home-diagnostics-report/v1", "status": "partial"}

    def fake_probe(host, **kwargs):
        assert host == "home.invalid"
        assert kwargs["auth_token_ref"] == "env-dev:HOME_DIAG_TOKEN"
        assert kwargs["proxy_username"] == "SITE-NODE"
        return expected

    monkeypatch.setattr(cli, "probe_home_rest", fake_probe)
    code = cli.main([
        "diagnostics", "--host", "home.invalid", "--auth-token-ref", "env-dev:HOME_DIAG_TOKEN",
        "--proxy", "127.0.0.1:7103", "--proxy-username", "SITE-NODE",
        "--proxy-password-ref", "env-dev:HOME_DIAG_PROXY_PASSWORD",
    ])
    assert code == 1
    assert json.loads(capsys.readouterr().out) == expected


def test_cli_diagnostics_refusal_exits_2(monkeypatch, capsys) -> None:
    def fake_probe(*args, **kwargs):
        raise HomeDiagnosticsError("credential_invalid", "bad token ref")

    monkeypatch.setattr(cli, "probe_home_rest", fake_probe)
    code = cli.main([
        "diagnostics", "--host", "home.invalid", "--auth-token-ref", "not-a-ref",
    ])
    assert code == 2
    assert "credential_invalid" in capsys.readouterr().err
