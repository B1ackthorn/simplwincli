from __future__ import annotations

import json
from unittest.mock import Mock, patch

import paramiko
import pytest

from simpl_uploader._ssh import UploadError, open_ssh
from simplwin_session import auth_ledger, transports
from simplwin_session.auth_ledger import (
    FAILURE_COOLDOWN_SECONDS,
    MAX_ATTEMPTS_PER_WINDOW,
    REFUSAL_HOLD_SECONDS,
    WINDOW_SECONDS,
    AccountKey,
    AuthLedger,
    charged_login,
    classify_connect_failure,
)
from simplwin_session.connection import (
    SessionAuthenticationRefused,
    SessionConnectionFailed,
    SessionReconnectBlocked,
)

KEY = AccountKey("bench.invalid", 22, "benchuser")


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return Clock()


def ledger(tmp_path, clock):
    return AuthLedger(tmp_path, clock=clock)


def _client(auth_started: bool):
    client = Mock()
    transport = Mock()
    transport.auth_handler = object() if auth_started else None
    client.get_transport.return_value = transport
    return client


def test_limits_are_single_digit_and_tens_of_minutes():
    assert 1 <= MAX_ATTEMPTS_PER_WINDOW <= 9
    assert FAILURE_COOLDOWN_SECONDS >= 10 * 60
    assert REFUSAL_HOLD_SECONDS >= 60 * 60
    assert WINDOW_SECONDS >= 10 * 60


def test_a_refusal_is_never_retried_by_any_later_process(tmp_path, clock):
    ticket = ledger(tmp_path, clock).admit(KEY)
    ticket.settle("refused")
    for _ in range(20):
        clock.now += 60
        with pytest.raises(SessionAuthenticationRefused):
            ledger(tmp_path, clock).admit(KEY)
    clock.now += REFUSAL_HOLD_SECONDS
    ledger(tmp_path, clock).admit(KEY).settle("authenticated")


def test_only_an_operator_clears_a_refusal_hold(tmp_path, clock):
    ledger(tmp_path, clock).admit(KEY).settle("refused")
    assert ledger(tmp_path, clock).clear_refusal(KEY) is True
    ledger(tmp_path, clock).admit(KEY).settle("authenticated")


def test_a_failure_after_authentication_began_imposes_a_shared_cooldown(tmp_path, clock):
    ledger(tmp_path, clock).admit(KEY).settle("failed")
    clock.now += FAILURE_COOLDOWN_SECONDS - 1
    with pytest.raises(SessionReconnectBlocked) as caught:
        ledger(tmp_path, clock).admit(KEY)
    assert caught.value.code == "SESSION-AUTH-COOLDOWN"
    assert caught.value.retry_after_seconds == pytest.approx(1)
    clock.now += 1
    ledger(tmp_path, clock).admit(KEY).settle("authenticated")


def test_a_failure_before_authentication_is_refunded(tmp_path, clock):
    for _ in range(3 * MAX_ATTEMPTS_PER_WINDOW):
        ledger(tmp_path, clock).admit(KEY).settle("transport")
    status = ledger(tmp_path, clock).status(KEY)
    assert status["admissible"] and status["charged_in_window"] == 0


def test_successful_logins_are_capped_per_window_across_processes(tmp_path, clock):
    for _ in range(MAX_ATTEMPTS_PER_WINDOW):
        ledger(tmp_path, clock).admit(KEY).settle("authenticated")
        clock.now += 1
    with pytest.raises(SessionReconnectBlocked) as caught:
        ledger(tmp_path, clock).admit(KEY)
    assert caught.value.code == "SESSION-AUTH-WINDOW-CAP"
    clock.now += WINDOW_SECONDS
    ledger(tmp_path, clock).admit(KEY).settle("authenticated")


def test_an_attempt_whose_process_died_counts_as_a_failure(tmp_path, clock):
    ledger(tmp_path, clock).admit(KEY)
    path = AuthLedger(tmp_path).path(KEY)
    state = json.loads(path.read_text())
    state["attempts"][0]["pid"] = 2**22 + 12345
    path.write_text(json.dumps(state))
    with pytest.raises(SessionReconnectBlocked) as caught:
        ledger(tmp_path, clock).admit(KEY)
    assert caught.value.code == "SESSION-AUTH-COOLDOWN"


def test_an_unreadable_ledger_fails_closed(tmp_path, clock):
    AuthLedger(tmp_path).path(KEY).parent.mkdir(parents=True, exist_ok=True)
    AuthLedger(tmp_path).path(KEY).write_text("{not json")
    with pytest.raises(SessionReconnectBlocked) as caught:
        ledger(tmp_path, clock).admit(KEY)
    assert caught.value.code == "SESSION-AUTH-LEDGER-UNREADABLE"


def test_accounts_are_independent(tmp_path, clock):
    ledger(tmp_path, clock).admit(KEY).settle("refused")
    ledger(tmp_path, clock).admit(AccountKey("bench.invalid", 22, "operator")).settle("authenticated")


@pytest.mark.parametrize(
    "exc,auth_started,expected",
    [
        (paramiko.AuthenticationException("Authentication failed: transport shut down or saw EOF"), True, "refused"),
        (paramiko.BadAuthenticationType("bad", ["publickey"]), True, "refused"),
        (paramiko.SSHException("Error reading SSH protocol banner"), False, "transport"),
        (EOFError(), True, "failed"),
        (paramiko.SSHException("No existing session"), True, "failed"),
        (SessionConnectionFailed("proxy down"), False, "transport"),
    ],
)
def test_failure_classification(exc, auth_started, expected):
    assert classify_connect_failure(_client(auth_started), exc) == expected


def test_charged_login_settles_from_the_clients_transport(tmp_path, clock):
    book = ledger(tmp_path, clock)
    with pytest.raises(paramiko.SSHException):
        with charged_login(KEY.host, KEY.port, KEY.username, client=_client(False), ledger=book):
            raise paramiko.SSHException("Error reading SSH protocol banner")
    assert book.status(KEY)["charged_in_window"] == 0
    with pytest.raises(paramiko.AuthenticationException):
        with charged_login(KEY.host, KEY.port, KEY.username, client=_client(True), ledger=book):
            raise paramiko.AuthenticationException("refused")
    assert book.status(KEY)["blocked_code"] == "SESSION-AUTH-REFUSAL-HOLD"


def test_new_factories_cannot_reset_the_allowance_after_a_refusal(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.touch()
    client = _client(True)
    client.connect.side_effect = paramiko.AuthenticationException(
        "Authentication failed: transport shut down or saw EOF"
    )
    with patch.object(paramiko, "SSHClient", return_value=client):
        for _ in range(12):
            factory = transports.validated_ssh_factory(
                "bench.invalid", 22, username="benchuser", password="sentinel",
                known_hosts=known_hosts, identity_file=None, timeout=1,
            )
            with pytest.raises(SessionAuthenticationRefused):
                factory()
    client.connect.assert_called_once()


def test_deploy_logins_share_the_ledger(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("fixture\n")
    client = _client(True)
    client.connect.side_effect = paramiko.AuthenticationException("refused")
    with patch("simpl_uploader._ssh.paramiko.SSHClient", return_value=client):
        for _ in range(5):
            with pytest.raises(UploadError) as caught:
                open_ssh("bench.invalid", "benchuser", "sentinel", known_hosts)
            assert caught.value.fail_stage == "auth"
    client.connect.assert_called_once()


def test_deploy_reports_a_budget_block_as_its_own_pre_mutation_stage(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("fixture\n")
    AuthLedger().admit(AccountKey("bench.invalid", 22, "benchuser")).settle("failed")
    client = _client(False)
    with patch("simpl_uploader._ssh.paramiko.SSHClient", return_value=client):
        with pytest.raises(UploadError) as caught:
            open_ssh("bench.invalid", "benchuser", "sentinel", known_hosts)
    assert caught.value.fail_stage == "auth_budget"
    client.connect.assert_not_called()
    from simpl_uploader.transaction import _PROVEN_PRE_MUTATION_FAILURES

    assert "auth_budget" in _PROVEN_PRE_MUTATION_FAILURES


def test_ledger_default_dir_honours_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv(auth_ledger.LEDGER_ENV_VAR, str(tmp_path / "x"))
    assert auth_ledger.default_ledger_dir() == tmp_path / "x"


def test_failures_by_any_account_are_capped_per_host(tmp_path, clock):
    from simplwin_session.auth_ledger import MAX_HOST_FAILURES

    for index in range(MAX_HOST_FAILURES):
        ledger(tmp_path, clock).admit(AccountKey(KEY.host, KEY.port, f"user{index}")).settle("failed")
    with pytest.raises(SessionReconnectBlocked) as caught:
        ledger(tmp_path, clock).admit(AccountKey(KEY.host, KEY.port, "someone-else"))
    assert caught.value.code == "SESSION-AUTH-HOST-FAILURES"
    assert ledger(tmp_path, clock).status(KEY)["blocked_code"] is not None
    ledger(tmp_path, clock).admit(AccountKey("other.invalid", 22, "user0")).settle("authenticated")
    clock.now += FAILURE_COOLDOWN_SECONDS
    ledger(tmp_path, clock).admit(AccountKey(KEY.host, KEY.port, "someone-else")).settle("authenticated")


def test_transport_failures_do_not_count_against_the_host(tmp_path, clock):
    for index in range(10):
        ledger(tmp_path, clock).admit(AccountKey(KEY.host, KEY.port, f"u{index}")).settle("transport")
    ledger(tmp_path, clock).admit(KEY).settle("authenticated")
