from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

from simplwin_session import lease as leases

TARGET = leases.TargetKey("192.0.2.100", 22)


def test_a_live_holder_refuses_the_second_owner_by_name(tmp_path: Path):
    first = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="watch-loop")
    try:
        with pytest.raises(leases.TwoOwnerRefusal) as excinfo:
            leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="rival")
        assert excinfo.value.holder["purpose"] == "watch-loop"
        assert excinfo.value.holder["pid"] == os.getpid()
        assert "192.0.2.100:22" in str(excinfo.value)
    finally:
        first.release()


def test_a_dead_holder_is_reclaimed_rather_than_refused(tmp_path: Path):
    path = leases.lease_path(TARGET, tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "token": "stale",
                "pid": 2**30,
                "host": TARGET.host,
                "port": TARGET.port,
                "purpose": "crashed-worker",
                "acquired_wall": "2020-01-01T00:00:00Z",
            }
        )
    )
    fresh = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="recovering")
    try:
        assert fresh.token != "stale"
        assert leases.read_holder(path)["purpose"] == "recovering"
    finally:
        fresh.release()


def test_staleness_is_judged_by_liveness_not_by_age(tmp_path: Path):
    old = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="long-watch")
    path = leases.lease_path(TARGET, tmp_path)
    record = leases.read_holder(path)
    record["acquired_wall"] = "1999-01-01T00:00:00.000+00:00"
    path.write_text(json.dumps(record))
    try:
        with pytest.raises(leases.TwoOwnerRefusal):
            leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="impatient")
    finally:
        old.release()


def test_release_is_idempotent_and_only_removes_its_own_token(tmp_path: Path):
    path = leases.lease_path(TARGET, tmp_path)
    first = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="p")
    first.release()
    first.release()
    assert not path.is_file()

    successor = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="successor")
    first.release()
    assert path.is_file()
    assert leases.read_holder(path)["purpose"] == "successor"
    successor.release()


def test_an_unreadable_holder_record_fails_closed(tmp_path: Path):
    path = leases.lease_path(TARGET, tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json")
    with pytest.raises(leases.SessionLeaseError, match="unreadable"):
        leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="rival")
    assert leases.peek_holder(TARGET, tmp_path) == {"unreadable": True}
    assert leases.force_release(TARGET, tmp_path) is True
    leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="after-force").release()


def test_a_target_key_ignores_the_program_slot_because_the_console_does(tmp_path: Path):
    slot_one = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="slot-1-deploy")
    try:
        with pytest.raises(leases.TwoOwnerRefusal):
            leases.acquire_lease(
                leases.TargetKey(TARGET.host, TARGET.port),
                lease_dir=tmp_path,
                purpose="slot-2-watch",
            )
    finally:
        slot_one.release()


def test_different_targets_do_not_contend(tmp_path: Path):
    a = leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="a")
    b = leases.acquire_lease(
        leases.TargetKey("192.0.2.101", 22), lease_dir=tmp_path, purpose="b"
    )
    c = leases.acquire_lease(
        leases.TargetKey(TARGET.host, 41795), lease_dir=tmp_path, purpose="c"
    )
    for held in (a, b, c):
        held.release()


def test_exactly_one_of_many_racing_acquirers_wins(tmp_path: Path):
    winners: list[leases.Lease] = []
    refusals: list[BaseException] = []
    barrier = threading.Barrier(12)

    def race() -> None:
        try:
            barrier.wait(timeout=5)
            winners.append(leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="racer"))
        except leases.TwoOwnerRefusal as exc:
            refusals.append(exc)

    threads = [threading.Thread(target=race) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert len(winners) == 1, f"{len(winners)} owners acquired one console"
    assert len(refusals) == 11
    winners[0].release()


def test_a_lease_is_a_context_manager(tmp_path: Path):
    path = leases.lease_path(TARGET, tmp_path)
    with leases.acquire_lease(TARGET, lease_dir=tmp_path, purpose="ctx"):
        assert path.is_file()
    assert not path.is_file()


def test_the_lease_directory_is_overridable_by_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv(leases.LEASE_ENV_VAR, str(tmp_path / "elsewhere"))
    assert leases.default_lease_dir() == tmp_path / "elsewhere"
    held = leases.acquire_lease(TARGET, purpose="env")
    try:
        assert (tmp_path / "elsewhere").is_dir()
        assert leases.lease_path(TARGET).is_file()
    finally:
        held.release()


def test_a_slug_cannot_escape_the_lease_directory(tmp_path: Path):
    hostile = leases.TargetKey("../../etc/passwd", 22)
    path = leases.lease_path(hostile, tmp_path)
    assert path.parent == tmp_path
    assert "/" not in path.name.removesuffix(".lease.json").replace("_", "")
