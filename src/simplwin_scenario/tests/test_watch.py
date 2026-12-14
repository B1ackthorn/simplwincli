from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from simplwin_scenario import watch
from simplwin_scenario.contract import ScenarioError, SignalContract, SignalEntry
from simplwin_session.connection import MAX_CONNECTION_ATTEMPTS, SessionAuthenticationRefused

from ._processor import DEFAULT_IDENTITY, ProcessorFactory

SLOT = 2
TYPES = {0x20: "digital", 0x21: "analog", 0x22: "digital"}
ENTRIES = (
    SignalEntry("Power_On", 0x20, "digital", "input"),
    SignalEntry("Volume", 0x21, "analog", "input"),
    SignalEntry("Mute_Fb", 0x22, "digital", "output"),
)
CONTRACT = SignalContract(
    source_path=Path("fixture.smw"),
    source_sha256="a" * 64,
    reserved_signal_count=0,
    entries=ENTRIES,
    ambiguous_names=frozenset(),
    derivation="vendor-sig",
    raw_input_sha256="b" * 64,
)
BINDING = watch.WatchBinding(
    verified=False, host="bench.invalid", port=22, slot=SLOT,
    route={"kind": "direct"}, expected_compiled_on=None, documents={},
)


def _banner(results):
    calls = []

    def read(host, port, timeout):
        calls.append(host)
        ok = results.pop(0) if results else True
        return {"ssh_banner_received": ok, "reason": None if ok else "transport_error"}

    read.calls = calls
    return read


def _start(tmp_path, factory, *, duration=1.5, banner=None, **kwargs):
    out = {}
    record = tmp_path / "watch.jsonl"

    def go():
        out["report"] = watch.run_watch(
            CONTRACT, BINDING, ENTRIES, duration_s=duration, record_path=record,
            username="benchuser", lease_dir=tmp_path / "leases", timeout=2.0,
            transport_factory=factory, banner_reader=banner or _banner([]),
            probe_interval=0.01, recovery_window=5.0, **kwargs,
        )

    thread = threading.Thread(target=go)
    thread.start()
    return thread, out, record


def _wait_subscribed(factory, count, generation=1):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if len(factory.devices) >= generation and len(factory.devices[generation - 1].subscribed) == count:
            return
        time.sleep(0.01)
    raise AssertionError("watch never subscribed")


def _records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_a_watch_samples_named_signals_and_replays(tmp_path):
    factory = ProcessorFactory(types=TYPES, slot=SLOT, values={0x21: 512})
    thread, out, record = _start(tmp_path, factory)
    _wait_subscribed(factory, 3)
    factory.latest.inject_signal(0x20, 1)
    factory.latest.inject_signal(0x99, 1)
    thread.join(10)
    report = out["report"]
    assert report["status"] == "completed", report
    assert report["auth_attempts"] == 1
    assert report["samples"] == 4 and report["events"] == 1
    commands = factory.commands
    assert commands[0] == f"progcomments:{SLOT}"
    assert commands[1] == f"dbgsignal:{SLOT} reset"
    assert commands[-1] == f"dbgsignal:{SLOT} reset"
    assert sum(c.endswith(" on") for c in commands) == 3
    final = _records(record)[-1]
    assert final["final"] == {"Mute_Fb": 0, "Power_On": 1, "Volume": 512}
    replay = watch.replay_watch(record)
    assert replay["passed"], replay["failures"]
    assert replay["samples"] == 4


def test_a_dropped_transport_is_probed_without_login_then_resubscribed(tmp_path):
    factory = ProcessorFactory(types=TYPES, slot=SLOT)
    banner = _banner([False, False, True])
    thread, out, record = _start(tmp_path, factory, duration=3.0, banner=banner)
    _wait_subscribed(factory, 3)
    factory.latest.drop()
    _wait_subscribed(factory, 3, generation=2)
    factory.latest.inject_signal(0x22, 1)
    thread.join(15)
    report = out["report"]
    assert report["status"] == "completed", report
    assert report["reconnects"] == 1 and report["disconnects"] == 1
    assert report["auth_attempts"] == 2 <= MAX_CONNECTION_ATTEMPTS
    assert len(banner.calls) == 3
    kinds = [r["kind"] for r in _records(record)]
    assert kinds.count("probe") == 3
    assert kinds.index("disconnect") < kinds.index("probe") < kinds.index("reconnect")
    assert factory.devices[1].commands[:2] == [f"progcomments:{SLOT}", f"dbgsignal:{SLOT} reset"]
    replay = watch.replay_watch(record)
    assert replay["passed"], replay["failures"]
    assert replay["reconnects"] == 1


def test_a_refused_reconnect_ends_the_watch_and_is_never_retried(tmp_path):
    inner = ProcessorFactory(types=TYPES, slot=SLOT)
    calls = []

    def factory():
        calls.append(1)
        if len(calls) > 1:
            raise SessionAuthenticationRefused("refused")
        return inner()

    thread, out, record = _start(tmp_path, factory, duration=5.0)
    _wait_subscribed(inner, 3)
    inner.latest.drop()
    thread.join(15)
    assert out["report"]["status"] == "auth_refused"
    assert len(calls) == 2
    assert watch.replay_watch(record)["passed"]


def test_a_route_that_never_returns_spends_no_login(tmp_path):
    factory = ProcessorFactory(types=TYPES, slot=SLOT)
    banner = _banner([False] * 10_000)
    thread, out, _ = _start(tmp_path, factory, duration=0.8, banner=banner)
    _wait_subscribed(factory, 3)
    factory.latest.drop()
    thread.join(15)
    assert out["report"]["status"] == "unreachable"
    assert factory.calls == 1


def test_a_different_program_after_reconnect_ends_the_watch(tmp_path):
    changed = dict(DEFAULT_IDENTITY, **{"Compiled On": "1/1/2030 12:00 AM"})
    first = ProcessorFactory(types=TYPES, slot=SLOT)
    second = ProcessorFactory(types=TYPES, slot=SLOT, identity=changed)

    def factory():
        return first() if not first.devices else second()

    thread, out, record = _start(tmp_path, factory, duration=5.0)
    _wait_subscribed(first, 3)
    first.latest.drop()
    thread.join(15)
    assert out["report"]["status"] == "identity_mismatch"
    assert second.commands == [f"progcomments:{SLOT}"]
    assert watch.replay_watch(record)["passed"]


def test_a_drop_while_subscribing_is_recovered_not_aborted(tmp_path):
    factory = ProcessorFactory(types=TYPES, slot=SLOT)
    dropped = []

    def on_command(command):
        if command.endswith(" on") and not dropped:
            dropped.append(command)
            factory.latest.drop()

    factory._kwargs["on_command"] = on_command
    thread, out, record = _start(tmp_path, factory, duration=3.0)
    thread.join(15)
    assert out["report"]["status"] == "completed", out["report"]
    assert out["report"]["reconnects"] == 1
    assert sum(c.endswith(" on") for c in factory.devices[1].commands) == 3
    assert watch.replay_watch(record)["passed"]


def test_replay_refuses_an_edited_record(tmp_path):
    factory = ProcessorFactory(types=TYPES, slot=SLOT)
    thread, _, record = _start(tmp_path, factory, duration=0.5)
    thread.join(10)
    lines = record.read_text().splitlines()
    sample = next(i for i, line in enumerate(lines) if '"kind":"sample"' in line)
    lines[sample] = lines[sample].replace('"value":0', '"value":1')
    record.write_text("\n".join(lines) + "\n")
    replay = watch.replay_watch(record)
    assert not replay["passed"]
    assert any("hash chain" in failure for failure in replay["failures"])


def test_an_existing_record_is_never_overwritten(tmp_path):
    (tmp_path / "watch.jsonl").write_text("keep")
    with pytest.raises(FileExistsError):
        watch.run_watch(
            CONTRACT, BINDING, ENTRIES, duration_s=1, record_path=tmp_path / "watch.jsonl",
            username="u", transport_factory=ProcessorFactory(types=TYPES, slot=SLOT),
        )
    assert (tmp_path / "watch.jsonl").read_text() == "keep"


def test_names_resolve_through_the_contract_and_are_bounded():
    assert [e.signum for e in watch.resolve_watch_signals(CONTRACT, ["Volume", "Power_On", "Volume"])] == [0x21, 0x20]
    with pytest.raises(ScenarioError) as caught:
        watch.resolve_watch_signals(CONTRACT, ["Nope"])
    assert caught.value.code == "SCN-SIGNAL-MISSING"
    with pytest.raises(ScenarioError):
        watch.resolve_watch_signals(CONTRACT, [])
    with pytest.raises(ScenarioError):
        watch.resolve_watch_signals(CONTRACT, ["Volume"] * (watch.MAX_WATCH_SIGNALS + 1))


def _policy(tmp_path, **extra):
    value = {
        "schema_version": "simplwin.target-policy/v1",
        "target_id": "lab/dev/processor",
        "target_profile": "crestron/cp4n/logic-micro-v1",
        "endpoint": {"host": "192.0.2.175", "port": 22},
        "identity_sha256": "0" * 64,
        "classification": "lab",
        "allowed_slots": [2],
        "transactional_deploy": True,
        "runtime_truth_table_required": False,
        **extra,
    }
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(value))
    return path


@pytest.mark.parametrize("host,slot", [("192.0.2.176", 2), ("192.0.2.175", 3)])
def test_an_unverified_binding_still_needs_the_policy(tmp_path, monkeypatch, host, slot):
    monkeypatch.setattr(watch, "load_vendor_sig_contract", lambda sig, source: CONTRACT)
    with pytest.raises(ScenarioError) as caught:
        watch.bind_unverified(
            source="x.smw", vendor_sig="x.sig", host=host, slot=slot, target_policy=_policy(tmp_path)
        )
    assert caught.value.code == "SCN-WATCH-POLICY"


def test_an_unverified_binding_enforces_the_policy_route(tmp_path, monkeypatch):
    monkeypatch.setattr(watch, "load_vendor_sig_contract", lambda sig, source: CONTRACT)
    policy = _policy(tmp_path, route={"kind": "node-socks5", "node": "SITE-NODE"})
    with pytest.raises(ScenarioError):
        watch.bind_unverified(source="x", vendor_sig="x", host="192.0.2.175", slot=2, target_policy=policy)
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", "192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213")
    _, binding = watch.bind_unverified(
        source="x", vendor_sig="x", host="192.0.2.175", slot=2, target_policy=policy
    )
    assert binding.verified is False
    assert binding.route["node"] == "SITE-NODE"
    assert "unverified_reason" in binding.documents
