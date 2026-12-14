from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import ctpdbg

from simplwin_session import actor as session_actor
from simplwin_session.tests._fakes import FakeDevice


@pytest.fixture
def device_client(monkeypatch, tmp_path: Path):
    devices: list[FakeDevice] = []

    def make(host, port, *, timeout):
        device = FakeDevice(responses={"ver": "MC4 [v2.8005.00031]"})
        devices.append(device)
        return device

    monkeypatch.setattr(ctpdbg.session_transports, "connect_tcp", make)
    client = ctpdbg.CtpClient(
        "192.0.2.100",
        port=41795,
        transport="tcp",
        allow_insecure_legacy_tcp=True,
        lease_dir=tmp_path,
    )
    client.connect(timeout=2.0)
    try:
        yield client, devices
    finally:
        client.close()


def test_the_client_owns_its_target_and_refuses_a_second_owner(device_client, tmp_path):
    client, _ = device_client
    assert client.prompt == "MC4"
    assert session_actor.active_owner(client.target) is client.session

    rival = ctpdbg.CtpClient(
        "192.0.2.100",
        port=41795,
        transport="tcp",
        allow_insecure_legacy_tcp=True,
        lease_dir=tmp_path,
    )
    with pytest.raises(session_actor.TwoOwnerRefusal, match="192.0.2.100:41795"):
        rival.connect(timeout=2.0)


def test_a_command_leaves_the_events_queued_beside_it(device_client):
    client, devices = device_client
    devices[0].inject("0000000B:1=1")
    devices[0].inject("0000000C:1=0")

    assert client.run_command("ver", timeout=2.0) == "MC4 [v2.8005.00031]"

    seen = [client.session.next_event(timeout=1.0) for _ in range(2)]
    assert [event.text for event in seen] == ["0000000B:1=1", "0000000C:1=0"]


def test_lines_yields_only_asynchronous_output_never_command_replies(device_client):
    client, devices = device_client
    devices[0].inject("NOTICE: program 01 stopped")
    devices[0].wait_read()
    assert client.run_command("ver", timeout=2.0) == "MC4 [v2.8005.00031]"

    stream = client.lines(timeout=1.0)
    assert next(stream) == "NOTICE: program 01 stopped"


def test_a_transcript_records_the_session_and_replays_offline(
    monkeypatch, tmp_path: Path
):
    from simplwin_session import transcript as tr

    device = FakeDevice(responses={"ver": "MC4 [v2.8005.00031]"})
    monkeypatch.setattr(
        ctpdbg.session_transports, "connect_tcp", lambda *a, **k: device
    )
    transcript = session_actor.new_transcript(
        session_actor.TargetKey("192.0.2.100", 41795),
        operation="ctpdbg-discover",
        purpose="ctpdbg",
    )
    client = ctpdbg.CtpClient(
        "192.0.2.100",
        port=41795,
        transport="tcp",
        allow_insecure_legacy_tcp=True,
        lease_dir=tmp_path,
        transcript=transcript,
    )
    client.connect(timeout=2.0)
    try:
        client.run_command("ver", timeout=2.0)
    finally:
        client.close()

    written = transcript.write(tmp_path / "session.jsonl")
    verified = tr.replay(written)
    assert verified.operation == "ctpdbg-discover"
    assert verified.target == session_actor.TargetKey("192.0.2.100", 41795)
    assert verified.verify_expected(
        [tr.Expectation("ver", contains="2.8005.00031")]
    ) == []
    assert verified.of_kind("session_close")[0]["lease_released"] is True


def test_a_pulse_set_is_reported_without_a_re_read_it_cannot_confirm(
    device_client, capsys
):
    client, devices = device_client
    devices[0].default_response = lambda command: "OK"
    args = SimpleNamespace(
        signal="0x000B", sig=None, slot=1, value="p100", timeout=2.0,
        cmd_format="setsignal:{slot} {sig} {val}",
    )
    assert ctpdbg.cmd_set(client, args) == 0
    assert devices[0].sent == ["setsignal:1 0x000B p100"], (
        "a pulse must not be followed by a re-read that cannot confirm it"
    )


def test_a_set_is_confirmed_only_by_an_independent_re_read(device_client):
    client, devices = device_client
    devices[0].responses.update(
        {
            "setsignal:1 0x000B 1": "OK",
            "dbgsignal:1 0x000B sync": "0000000B:1=1",
        }
    )
    args = SimpleNamespace(
        signal="0x000B", sig=None, slot=1, value="1", timeout=2.0,
        cmd_format="setsignal:{slot} {sig} {val}",
    )
    assert ctpdbg.cmd_set(client, args) == 0
    assert devices[0].sent == ["setsignal:1 0x000B 1", "dbgsignal:1 0x000B sync"]


def test_a_set_whose_re_read_disagrees_reports_failure(device_client, capsys):
    client, devices = device_client
    devices[0].responses.update(
        {
            "setsignal:1 0x000B 1": "OK",
            "dbgsignal:1 0x000B sync": "0000000B:1=0",
        }
    )
    args = SimpleNamespace(
        signal="0x000B", sig=None, slot=1, value="1", timeout=2.0,
        cmd_format="setsignal:{slot} {sig} {val}",
    )
    assert ctpdbg.cmd_set(client, args) == 3
    assert "not confirmed" in capsys.readouterr().err
