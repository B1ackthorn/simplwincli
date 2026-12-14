from unittest.mock import Mock, patch

import paramiko
import pytest

from simplwin_session import actor, transports
from simplwin_session.connection import (
    MAX_CONNECTION_ATTEMPTS,
    RETRY_COOLDOWN_SECONDS,
    ConnectionFactory,
    SessionAuthenticationRefused,
    SessionConnectionFailed,
    SessionReconnectBlocked,
)
from ._fakes import FakeDevice


def test_a_validated_factory_never_retries_an_authentication_refusal(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.touch()
    client = Mock()
    client.connect.side_effect = paramiko.AuthenticationException(
        "Authentication failed: transport shut down or saw EOF"
    )
    with patch.object(paramiko, "SSHClient", return_value=client):
        factory = transports.validated_ssh_factory(
            "bench.invalid", 22, username="test", password="sentinel",
            known_hosts=known_hosts, identity_file=None, timeout=1,
        )
        for _ in range(12):
            with pytest.raises(SessionAuthenticationRefused):
                factory()
    assert factory.attempt_count == factory.failure_count == 1
    client.connect.assert_called_once()
    client.close.assert_called_once()
    client.invoke_shell.assert_not_called()


def test_transport_failure_has_a_thirty_minute_cooldown_and_total_attempt_cap():
    now = [0.0]
    connect = Mock(side_effect=SessionConnectionFailed("unavailable"))
    factory = ConnectionFactory(connect, clock=lambda: now[0])
    for attempt in range(MAX_CONNECTION_ATTEMPTS):
        with pytest.raises(SessionConnectionFailed):
            factory()
        assert factory.attempt_count == attempt + 1
        if attempt < MAX_CONNECTION_ATTEMPTS - 1:
            now[0] += RETRY_COOLDOWN_SECONDS - 1
            with pytest.raises(SessionReconnectBlocked) as caught:
                factory()
            assert caught.value.code == "SESSION-RETRY-COOLDOWN"
            assert caught.value.retry_after_seconds == 1
            assert factory.attempt_count == attempt + 1
            now[0] += 1
    now[0] += 100 * RETRY_COOLDOWN_SECONDS
    with pytest.raises(SessionReconnectBlocked) as caught:
        factory()
    assert caught.value.code == "SESSION-ATTEMPT-LIMIT"
    assert connect.call_count == MAX_CONNECTION_ATTEMPTS < 10
    assert factory.failure_count == MAX_CONNECTION_ATTEMPTS


def test_successful_replacements_are_also_capped():
    connect = Mock(return_value=object())
    factory = ConnectionFactory(connect)
    for _ in range(MAX_CONNECTION_ATTEMPTS):
        factory()
    with pytest.raises(SessionReconnectBlocked):
        factory()
    assert connect.call_count == MAX_CONNECTION_ATTEMPTS


def test_rejected_reconnect_is_terminal_and_counted_without_a_second_live_transport(tmp_path):
    target = actor.TargetKey("bench.invalid", 22)
    device = FakeDevice()
    connect = Mock(side_effect=[device, SessionAuthenticationRefused("refused")])
    transcript = actor.new_transcript(target, operation="test-auth")
    session = actor.open_session(
        target, connect, operation="test-auth", lease_dir=tmp_path, transcript=transcript
    )
    try:
        with pytest.raises(SessionAuthenticationRefused):
            session.reconnect()
        for _ in range(8):
            with pytest.raises(SessionAuthenticationRefused):
                session.reconnect()
        assert connect.call_count == session.transport_attempt_count == 2
        assert session.transport_open_count == session.transport_close_count == 1
        assert session.transport_failure_count == 1
        assert session.disconnected
        records = transcript.events
        assert any(record.get("connection_attempts") == 2 for record in records)
        assert not any(record.get("kind") == "reconnect" for record in records)
    finally:
        session.close()
    assert not actor.lease_path(target, tmp_path).exists()


def test_exhausted_reconnect_budget_preserves_the_usable_connection(tmp_path):
    devices = [FakeDevice(responses={"ver": "fixture"}) for _ in range(MAX_CONNECTION_ATTEMPTS)]
    connect = Mock(side_effect=devices)
    with actor.open_session(
        actor.TargetKey("bench.invalid", 22), connect, operation="budget", lease_dir=tmp_path
    ) as session:
        for _ in range(MAX_CONNECTION_ATTEMPTS - 1):
            session.reconnect()
        with pytest.raises(SessionReconnectBlocked):
            session.reconnect()
        assert session.run_command("ver").ok
        assert session.transport_attempt_count == MAX_CONNECTION_ATTEMPTS
        assert session.transport_close_count == MAX_CONNECTION_ATTEMPTS - 1
        assert not devices[-1].closed
    assert all(device.closed for device in devices)


@pytest.mark.parametrize("error", [paramiko.SSHException, OSError, EOFError])
def test_transport_eof_is_not_classified_as_authentication_refusal(tmp_path, error):
    client = Mock()
    client.connect.side_effect = error("connection dropped")
    with patch.object(paramiko, "SSHClient", return_value=client):
        with pytest.raises(SessionConnectionFailed):
            transports.connect_ssh_shell(
                "bench.invalid", 22, username="test", password="sentinel",
                key_filename=None, known_hosts=tmp_path / "known_hosts", timeout=1,
            )
    client.close.assert_called_once()
