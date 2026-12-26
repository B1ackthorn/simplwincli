from __future__ import annotations

import re
import threading
import time
from pathlib import Path

import pytest

from simplwin_session import actor as session
from simplwin_session.tests._fakes import SILENT, FakeDevice, RecordingFactory

TARGET = session.TargetKey("192.0.2.100", 22)

SIGNAL_RE = re.compile(r"^[0-9A-Fa-f]{4,16}:\d+=")


def is_signal_event(line: str) -> bool:
    return bool(SIGNAL_RE.match(line.strip()))


def open_actor(tmp_path: Path, device: FakeDevice, **kwargs) -> session.SessionActor:
    return session.open_session(
        TARGET,
        lambda: device,
        operation=kwargs.pop("operation", "test"),
        lease_dir=tmp_path,
        event_predicate=is_signal_event,
        **kwargs,
    )


@pytest.fixture(autouse=True)
def _no_owner_leaks():
    yield
    owner = session.active_owner(TARGET)
    if owner is not None:
        owner.close()
    assert owner is None, f"a test left {TARGET} owned by {owner!r}"




def test_a_second_in_process_owner_is_refused_before_the_factory_is_called(tmp_path: Path):
    device = FakeDevice()
    first = open_actor(tmp_path, device)
    try:
        rival = RecordingFactory()
        with pytest.raises(session.TwoOwnerRefusal) as excinfo:
            session.open_session(
                TARGET, rival, operation="rival", lease_dir=tmp_path
            )
        assert rival.calls == 0, "the refusal must precede any network access"
        assert excinfo.value.scope == "process"
        assert "192.0.2.100:22" in str(excinfo.value)
    finally:
        first.close()


def test_a_second_host_owner_is_refused_before_the_factory_is_called(tmp_path: Path):
    from simplwin_session.lease import acquire_lease

    held = acquire_lease(TARGET, lease_dir=tmp_path, purpose="another-process")
    try:
        rival = RecordingFactory()
        with pytest.raises(session.TwoOwnerRefusal) as excinfo:
            session.open_session(TARGET, rival, operation="rival", lease_dir=tmp_path)
        assert rival.calls == 0
        assert excinfo.value.scope == "host"
        assert excinfo.value.holder["purpose"] == "another-process"
    finally:
        held.release()


def test_closing_an_owner_frees_the_target_for_the_next_one(tmp_path: Path):
    first = open_actor(tmp_path, FakeDevice())
    first.close()
    assert session.active_owner(TARGET) is None
    second = open_actor(tmp_path, FakeDevice())
    second.close()


def test_a_failed_open_releases_the_lease_it_took(tmp_path: Path):
    def boom():
        raise RuntimeError("connection refused")

    with pytest.raises(RuntimeError, match="connection refused"):
        session.open_session(TARGET, boom, operation="fail", lease_dir=tmp_path)
    assert session.active_owner(TARGET) is None
    assert not session.lease_path(TARGET, tmp_path).is_file()
    open_actor(tmp_path, FakeDevice()).close()


def test_a_handshake_that_never_sees_a_prompt_refuses_and_releases(tmp_path: Path):
    mute = FakeDevice(banner=False)
    with pytest.raises(session.SessionActorError, match="no prompt"):
        session.open_session(
            TARGET,
            lambda: mute,
            operation="mute",
            lease_dir=tmp_path,
            handshake_deadline=0.2,
        )
    assert session.active_owner(TARGET) is None
    assert not session.lease_path(TARGET, tmp_path).is_file()
    assert mute.closed, "the transport opened for a failed handshake must be closed"


def test_the_owner_is_a_context_manager_that_cleans_up(tmp_path: Path):
    device = FakeDevice()
    with session.open_session(
        TARGET, lambda: device, operation="ctx", lease_dir=tmp_path
    ) as actor:
        assert actor.prompt == "MC4"
    assert session.active_owner(TARGET) is None
    assert device.closed




def test_a_command_collects_exactly_its_own_reply(tmp_path: Path):
    device = FakeDevice(responses={"ver": "MC4 [v2.8005.00031]"})
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("ver", timeout=2.0)
        assert result.ok
        assert result.response == "MC4 [v2.8005.00031]"
        assert device.sent == ["ver"], "the echo must not be re-sent"
    finally:
        actor.close()


def test_an_event_arriving_mid_command_reaches_the_event_stream_not_the_reply(
    tmp_path: Path,
):
    device = FakeDevice()

    def reply(command: str) -> str:
        if command == "appstat":
            device.inject("0000000B:1=1")
            return "Program 01 : Running"
        return ""

    device.default_response = reply
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("appstat", timeout=2.0)
        assert result.ok
        assert result.response == "Program 01 : Running"
        assert "0000000B" not in result.response

        events = _collect_events(actor, expect=1)
        assert [(e.channel, e.text) for e in events] == [("signal", "0000000B:1=1")]
    finally:
        actor.close()


def test_events_that_arrive_before_a_command_survive_it(tmp_path: Path):

    device = FakeDevice(responses={"ver": "MC4"})
    actor = open_actor(tmp_path, device)
    try:
        device.inject("0000000B:1=1")
        device.inject("0000000C:1=0")
        _wait_for(lambda: actor._events.qsize() == 2)

        result = actor.run_command("ver", timeout=2.0)
        assert result.ok and result.response == "MC4"

        events = _collect_events(actor, expect=2)
        assert [e.text for e in events] == ["0000000B:1=1", "0000000C:1=0"]
    finally:
        actor.close()


def test_a_console_that_never_echoes_still_works(tmp_path: Path):
    device = FakeDevice(responses={"ver": "MC4"}, echo=False)
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("ver", timeout=2.0)
        assert result.ok
        assert result.response == "MC4"
        assert result.echo_seen is False
    finally:
        actor.close()


def test_an_echo_is_dropped_from_the_reply_where_a_transport_produces_one(
    tmp_path: Path,
):
    device = FakeDevice(responses={"ver": "MC4"}, echo=True)
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("ver", timeout=2.0)
        assert result.ok
        assert result.response == "MC4", "the echo must not appear in the reply"
        assert result.echo_seen is True
    finally:
        actor.close()


class _GluingDevice(FakeDevice):
    def __init__(self, *, glue_after: str, event: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self._glue_after = glue_after
        self._event = event

    def _reply(self, command: str) -> None:
        if command == self._glue_after:
            self._push(f"{self.prompt}>{self._event}\r\n")
            return
        super()._reply(command)


def test_an_event_glued_to_the_terminating_prompt_still_ends_the_command(
    tmp_path: Path,
):
    device = _GluingDevice(
        glue_after="setsignal:1 0xB 1",
        event="0000000B:1=1",
        responses={"ver": "MC4"},
        echo=False,
    )
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("setsignal:1 0xB 1", timeout=2.0)
        assert result.ok, f"the glued prompt must still terminate: {result.status}"
        assert actor.desynchronized is None
        assert [event.text for event in _collect_events(actor, expect=1)] == [
            "0000000B:1=1"
        ], "and the event must survive as an event"
        assert actor.run_command("ver", timeout=2.0).response == "MC4"
    finally:
        actor.close()


class _SubscribedConsole(FakeDevice):
    def __init__(self, *, values: dict[str, str], **kwargs) -> None:
        super().__init__(**kwargs)
        self._values = dict(values)
        self._subscribed = False

    def _reply(self, command: str) -> None:
        token = command.split()
        if len(token) == 3 and token[2] == "sync":
            block = f"\x01\r\n{self._values[token[1]]}\r\n\x03\r\n"
            if self._subscribed:
                self._push(f"\r\n\r\n\r\n{self.prompt}>{block}{self.prompt}>")
            else:
                self._push(f"\r\n{block}\r\n{self.prompt}>")
            return
        if len(token) == 3 and token[2] == "on":
            self._push(f"\r\n\r\n{self.prompt}>")
            self._subscribed = True
            return
        if len(token) == 2 and token[1] == "reset":
            self._push(f"\r\n\r\n\r\n{self.prompt}>\r\n\r\n{self.prompt}>")
            self._subscribed = False
            return
        super()._reply(command)


def test_a_declared_leading_prompt_is_framing_and_not_a_terminator(tmp_path: Path):
    device = _SubscribedConsole(
        values={"0x20": "00000020:1=1", "0x22": "00000022:1=0"},
        echo=False,
    )
    actor = open_actor(tmp_path, device)
    try:
        unsubscribed = actor.run_command(
            "dbgsignal:1 0x20 sync", timeout=2.0, event_shaped_reply=True
        )
        assert unsubscribed.ok
        assert "00000020:1=1" in unsubscribed.response

        assert actor.run_command("dbgsignal:1 0x22 on", timeout=2.0).ok
        subscribed = actor.run_command(
            "dbgsignal:1 0x20 sync",
            timeout=2.0,
            event_shaped_reply=True,
            leading_prompt=True,
        )
        assert subscribed.ok, f"the subscribed read must complete: {subscribed.status}"
        assert subscribed.response == unsubscribed.response, (
            "a subscription changes the framing, not the answer"
        )
        assert actor.desynchronized is None

        assert actor.run_command(
            "dbgsignal:1 reset", timeout=2.0, leading_prompt=True
        ).ok
        assert actor.run_command(
            "dbgsignal:1 0x20 sync", timeout=2.0, event_shaped_reply=True
        ).response == unsubscribed.response
    finally:
        actor.close()


def test_the_leading_prompt_regime_is_declared_and_not_inferred(tmp_path: Path):
    device = _SubscribedConsole(values={"0x20": "00000020:1=1"}, echo=False)
    actor = open_actor(tmp_path, device)
    try:
        assert actor.run_command("dbgsignal:1 0x20 on", timeout=2.0).ok
        undeclared = actor.run_command(
            "dbgsignal:1 0x20 sync", timeout=1.0, event_shaped_reply=True
        )
        assert undeclared.response == "", (
            "without the declaration the leading prompt reads as a terminator"
        )
    finally:
        actor.close()


def test_a_glued_echo_is_still_read_as_an_echo(tmp_path: Path):
    device = FakeDevice(responses={"ver": "MC4"}, echo=True)
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("ver", timeout=2.0)
        assert result.ok
        assert result.echo_seen is True
        assert result.response == "MC4"
    finally:
        actor.close()


def test_output_already_in_flight_is_settled_out_before_a_command_is_sent(
    tmp_path: Path,
):
    device = FakeDevice(responses={"ver": "MC4"})
    actor = open_actor(tmp_path, device)
    try:
        device.inject("NOTICE: program 01 stopped")
        _wait_for(lambda: actor._events.qsize() == 1)

        result = actor.run_command("ver", timeout=2.0)
        assert result.response == "MC4", "a settled notice must not join the reply"
        assert _collect_events(actor, expect=1)[0].text == "NOTICE: program 01 stopped"
    finally:
        actor.close()


def test_an_event_shaped_reply_reaches_its_caller_only_when_declared(tmp_path: Path):
    responses = {"dbgsignal:1 0x000B sync": "0000000B:1=1"}
    device = FakeDevice(responses=responses)
    actor = open_actor(tmp_path, device)
    try:
        undeclared = actor.run_command("dbgsignal:1 0x000B sync", timeout=2.0)
        assert undeclared.response == "", "the default keeps event-shaped lines out"
        assert _collect_events(actor, expect=1)[0].text == "0000000B:1=1"

        declared = actor.run_command(
            "dbgsignal:1 0x000B sync", timeout=2.0, event_shaped_reply=True
        )
        assert declared.response == "0000000B:1=1"
        assert actor._events.qsize() == 0, "a declared reply is not also an event"
    finally:
        actor.close()


def test_unsolicited_console_output_is_an_event_not_an_orphan(tmp_path: Path):
    device = FakeDevice()
    actor = open_actor(tmp_path, device)
    try:
        device.inject("NOTICE: program 01 stopped")
        events = _collect_events(actor, expect=1)
        assert events[0].channel == "console"
        assert events[0].text == "NOTICE: program 01 stopped"
    finally:
        actor.close()


def test_concurrent_commands_serialize_and_never_cross_replies(tmp_path: Path):
    device = FakeDevice(
        responses={f"probe{i}": f"answer-{i}" for i in range(8)},
    )
    actor = open_actor(tmp_path, device)
    results: dict[str, str] = {}
    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def call(index: int) -> None:
        try:
            barrier.wait(timeout=5)
            result = actor.run_command(f"probe{index}", timeout=5.0)
            results[f"probe{index}"] = result.response
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=call, args=(i,)) for i in range(8)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        assert errors == []
        assert results == {f"probe{i}": f"answer-{i}" for i in range(8)}
        assert sorted(device.sent) == sorted(f"probe{i}" for i in range(8))
    finally:
        actor.close()




def test_a_command_with_no_reply_times_out_and_desynchronizes_the_session(
    tmp_path: Path,
):
    device = FakeDevice(responses={"hang": SILENT, "ver": "MC4"})
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_command("hang", timeout=0.3)
        assert result.status == "timeout"
        assert actor.desynchronized is not None

        with pytest.raises(session.SessionDesynchronized, match="desynchronized"):
            actor.run_command("ver", timeout=1.0)
    finally:
        actor.close()


def test_a_late_reply_resynchronizes_the_session_and_surfaces_as_an_event(
    tmp_path: Path,
):
    device = FakeDevice(responses={"slow": "eventually-here", "ver": "MC4"})
    device.defer("slow")
    actor = open_actor(tmp_path, device)
    try:
        assert actor.run_command("slow", timeout=0.3).status == "timeout"
        assert actor.desynchronized is not None

        device.release_deferred()
        _wait_for(lambda: actor.desynchronized is None)

        events = _collect_events(actor, expect=1)
        assert events[0].channel == "late_response"
        assert "eventually-here" in events[0].text
        assert "'slow'" in events[0].text

        assert actor.run_command("ver", timeout=2.0).response == "MC4"
    finally:
        actor.close()


def test_a_cancelled_command_reports_cancelled_rather_than_timeout(tmp_path: Path):
    device = FakeDevice(responses={"hang": SILENT})
    actor = open_actor(tmp_path, device)
    cancel = threading.Event()
    try:
        threading.Timer(0.15, cancel.set).start()
        result = actor.run_command("hang", timeout=10.0, cancel=cancel)
        assert result.status == "cancelled"
        assert result.duration_ms < 5000, "cancel must not wait out the timeout"
        assert actor.desynchronized is not None
    finally:
        actor.close()




def test_a_dropped_transport_is_reported_and_refuses_further_commands(tmp_path: Path):
    device = FakeDevice(responses={"ver": "MC4"})
    actor = open_actor(tmp_path, device)
    try:
        assert actor.run_command("ver", timeout=2.0).ok
        device.drop()
        _wait_for(lambda: any(e.channel == "disconnect" for e in actor.drain_events()))
        with pytest.raises(session.SessionDisconnected, match="reconnect"):
            actor.run_command("ver", timeout=1.0)
    finally:
        actor.close()


@pytest.mark.parametrize("failure", [OSError, EOFError, RuntimeError])
@pytest.mark.parametrize("echo", [False, True])
def test_failed_write_blocks_transport_operations_until_explicit_reconnect(tmp_path, failure, echo):
    def interrupted(command):
        raise failure("untrusted transport detail")

    first = FakeDevice(echo=echo, default_response=interrupted)
    first.target_identity_sha256 = lambda timeout: pytest.fail("identity probe on failed transport")
    second = FakeDevice(responses={"ver": "MC4"})
    devices = iter((first, second))
    actor = session.open_session(TARGET, lambda: next(devices), operation="test", lease_dir=tmp_path)
    try:
        with pytest.raises(session.SessionDisconnected) as refused:
            actor.run_command("ver")
        assert "untrusted transport detail" not in str(refused.value)
        assert actor.disconnected
        first.inject_raw("MC4>")
        first.wait_read()
        with pytest.raises(session.SessionDisconnected):
            actor.run_command("hostname")
        with pytest.raises(session.SessionDisconnected):
            actor.send_line("hostname")
        with pytest.raises(session.SessionDisconnected):
            actor.open_sftp()
        with pytest.raises(session.SessionDisconnected):
            actor.target_identity_sha256(1.0)
        assert first.sent == ["ver"] and actor.transport_open_count == 1
        actor.reconnect(reason="test")
        assert first.closed and actor.run_command("ver").response.strip() == "MC4"
    finally:
        actor.close()


def test_reconnect_never_holds_two_connections_to_one_target(tmp_path: Path):
    factory = RecordingFactory(lambda: FakeDevice(responses={"ver": "MC4"}))
    actor = session.open_session(
        TARGET, factory, operation="reconnect", lease_dir=tmp_path
    )
    lease_file = session.lease_path(TARGET, tmp_path)
    try:
        assert actor.run_command("ver", timeout=2.0).ok
        for _ in range(3):
            assert lease_file.is_file(), "the lease must be held across the swap"
            actor.reconnect(reason="test")
            assert lease_file.is_file()
            assert actor.run_command("ver", timeout=2.0).ok

        assert factory.calls == 4
        assert actor.generation == 3
        assert factory.max_concurrent == 1, (
            "two transports to one target existed at once; timeline="
            f"{factory.timeline}"
        )
        assert factory.timeline == [
            "open:0", "close:0", "open:1", "close:1",
            "open:2", "close:2", "open:3",
        ]
        assert factory.live == 1
    finally:
        actor.close()
        assert factory.live == 0


def test_reconnect_recovers_a_dropped_session_and_stamps_a_new_generation(
    tmp_path: Path,
):
    factory = RecordingFactory(lambda: FakeDevice(responses={"ver": "MC4"}))
    actor = session.open_session(
        TARGET, factory, operation="recovery", lease_dir=tmp_path
    )
    try:
        assert actor.run_command("ver", timeout=2.0).ok
        factory.devices[0].drop()
        _collect_events(actor, expect=1, predicate=lambda e: e.channel == "disconnect")
        with pytest.raises(session.SessionDisconnected):
            actor.run_command("ver", timeout=1.0)

        actor.reconnect(reason="dropped")
        assert actor.generation == 1
        result = actor.run_command("ver", timeout=2.0)
        assert result.ok and result.generation == 1

        factory.devices[1].inject("0000000B:1=1")
        events = _collect_events(actor, expect=1, predicate=lambda e: e.channel != "disconnect")
        assert events[0].generation == 1
    finally:
        actor.close()


def test_a_closed_session_refuses_reuse(tmp_path: Path):
    actor = open_actor(tmp_path, FakeDevice())
    actor.close()
    actor.close()
    with pytest.raises(session.SessionClosed):
        actor.run_command("ver", timeout=1.0)
    with pytest.raises(session.SessionClosed):
        actor.reconnect()




def test_run_verb_refuses_a_reread_identical_to_the_command():
    with pytest.raises(session.SessionActorError, match="independently differ"):
        session.run_verb(
            lambda cmd: "ok",
            verb="set",
            command="setsignal:1 0x000B 1",
            reread_command="setsignal:1 0x000B 1",
            confirm=lambda sent, reread: True,
        )


def test_run_verb_confirms_from_the_reread_not_the_commands_own_echo(tmp_path: Path):
    device = FakeDevice(
        responses={
            "setsignal:1 0x000B 1": "OK",
            "dbgsignal:1 0x000B sync": "0000000B:1=1",
        }
    )
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_verb(
            verb="set",
            command="setsignal:1 0x000B 1",
            reread_command="dbgsignal:1 0x000B sync",
            confirm=lambda sent, reread: reread.strip().endswith("=1"),
        )
        assert result.confirmed is True
        assert result.command_output == "OK"
        assert device.sent == ["setsignal:1 0x000B 1", "dbgsignal:1 0x000B sync"]
    finally:
        actor.close()


def test_run_verb_reports_unconfirmed_when_the_reread_disagrees(tmp_path: Path):
    device = FakeDevice(
        responses={
            "setsignal:1 0x000B 1": "OK",
            "dbgsignal:1 0x000B sync": "0000000B:1=0",
        }
    )
    actor = open_actor(tmp_path, device)
    try:
        result = actor.run_verb(
            verb="set",
            command="setsignal:1 0x000B 1",
            reread_command="dbgsignal:1 0x000B sync",
            confirm=lambda sent, reread: reread.strip().endswith("=1"),
        )
        assert result.confirmed is False
    finally:
        actor.close()




def test_owned_transport_shares_the_registry_with_the_actor(tmp_path: Path):
    device = FakeDevice()
    actor = open_actor(tmp_path, device)
    try:
        with pytest.raises(session.TwoOwnerRefusal):
            with session.owned_transport(
                TARGET, lambda: object(), operation="native_deploy", lease_dir=tmp_path
            ):
                pass
    finally:
        actor.close()

    calls = []

    class Handle:
        def close(self):
            calls.append("closed")

    with session.owned_transport(
        TARGET, Handle, operation="native_deploy", lease_dir=tmp_path
    ) as owner:
        assert session.active_owner(TARGET) is owner
        with pytest.raises(session.TwoOwnerRefusal):
            open_actor(tmp_path, FakeDevice())
    assert calls == ["closed"]
    assert session.active_owner(TARGET) is None
    assert not session.lease_path(TARGET, tmp_path).is_file()


def test_owned_transport_releases_when_its_factory_fails(tmp_path: Path):
    with pytest.raises(RuntimeError, match="no route"):
        with session.owned_transport(
            TARGET,
            lambda: (_ for _ in ()).throw(RuntimeError("no route")),
            operation="native_deploy",
            lease_dir=tmp_path,
        ):
            pass
    assert session.active_owner(TARGET) is None
    assert not session.lease_path(TARGET, tmp_path).is_file()




def _wait_for(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"condition not reached within {timeout}s")


def _collect_events(actor, *, expect: int, predicate=None, timeout: float = 3.0):
    out = []
    deadline = time.monotonic() + timeout
    while len(out) < expect and time.monotonic() < deadline:
        event = actor.next_event(timeout=0.05)
        if event is None:
            continue
        if predicate is not None and not predicate(event):
            continue
        out.append(event)
    assert len(out) == expect, f"expected {expect} events, got {out}"
    return out


@pytest.mark.parametrize("command", ["one\rtwo", "one\ntwo", "one\x00two", "one\x1btwo"])
def test_invalid_console_lines_are_refused_before_writing(tmp_path: Path, command: str):
    device = FakeDevice(responses={"ver": "example"})
    with open_actor(tmp_path, device) as actor:
        with pytest.raises(ValueError, match="one printable line"):
            actor.send_line(command)
        with pytest.raises(ValueError, match="one printable line"):
            actor.run_command(command)
        assert actor.run_command("ver").ok
    assert device.sent == ["ver"]
