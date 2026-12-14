from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path, PurePosixPath
from unittest.mock import MagicMock, patch

import pytest

from simplwin_assets import AssetRef, canonical_json
from simplwin_project import ProjectLock
from simplwin_session.auth_ledger import MAX_ATTEMPTS_PER_WINDOW, AccountKey, AuthLedger
from simplwin_session.connection import SessionReconnectBlocked
from simplwin_session.lease import TargetKey, TwoOwnerRefusal, acquire_lease, lease_entries, lease_path
from simpl_uploader._ssh import UploadError
from simpl_uploader._stage import SlotCopy
from simpl_uploader.deploy_plan import LOGIN_MARGIN, plan_deploy
from simpl_uploader.tests.test_transaction_unit import _fixture, _hash, _truth_result
from simpl_uploader.transaction import admit_deploy, deploy_transactional

HOST, PORT, USER = "bench.example", 22, "admin"
ROUTES = f"{HOST}=socks5://NODE-A@localhost:7103"
RUNNING = "2026/07/16 09:30:00"


@pytest.fixture(autouse=True)
def _leases(tmp_path, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_SESSION_LEASE_DIR", str(tmp_path / "leases"))


def _deployment(tmp_path: Path, *, truth_table: bool) -> dict:
    new, rollback, lock_path, build_path, policy_path, known_hosts, identity, scenario = _fixture(tmp_path)
    if not truth_table:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        policy["runtime_truth_table_required"] = False
        policy_path.write_bytes(canonical_json(policy))
        lock = ProjectLock.load(lock_path)
        assets = tuple(
            AssetRef(ref.asset_id, ref.version, _hash(policy_path)[0]) if ref.asset_id.startswith("targets/") else ref
            for ref in lock.assets
        )
        lock = dataclasses.replace(lock, assets=assets)
        lock_path.write_bytes(canonical_json(lock.to_dict()))
        build = json.loads(build_path.read_text(encoding="utf-8"))
        build["project"]["lock_sha256"] = lock.sha256
        build_path.write_bytes(canonical_json(build))
    return {
        "inputs": {
            "lpz_path": new,
            "build_result_path": build_path,
            "lock_path": lock_path,
            "rollback_lpz_path": rollback,
            "target_policy_path": policy_path,
            "actor_id": "agent/codex",
            "slot": 1,
            "truth_table_path": scenario if truth_table else None,
        },
        "known_hosts": known_hosts,
        "identity": identity,
        "scenario": scenario,
    }


def _plan(deployment: dict) -> dict:
    return plan_deploy(
        **deployment["inputs"], user=USER, known_hosts=deployment["known_hosts"], running_compiled_on=RUNNING
    )


def _check(document: dict, name: str) -> dict:
    return next(item for item in document["checks"] if item["check"] == name)


def _need(deployment: dict) -> int:
    return sum(admit_deploy(**deployment["inputs"]).logins().values())


def _spend(count: int) -> None:
    ledger = AuthLedger()
    for _ in range(count):
        ledger.admit(AccountKey(HOST, PORT, USER), operation="test").settle("authenticated")


def _live_run(deployment: dict, *, candidate_verifies: bool = True, truth_table_passes: bool = True):
    from ._installed import members, slot_client

    client = slot_client(deployment["inputs"]["rollback_lpz_path"])
    sessions: list[str] = []
    staged: dict[str, Path] = {}
    verdicts = iter([candidate_verifies, True])

    def open_ssh(host, user, password, known_hosts, connect_timeout_sec=10.0, port=22, operation="deploy"):
        try:
            AuthLedger().admit(AccountKey(host, port, user), operation=operation).settle("authenticated")
        except SessionReconnectBlocked as exc:
            raise UploadError("auth_budget", str(exc)) from exc
        sessions.append(host)
        return client

    def sftp_put(client, lpz, timeout, *, remote_name):
        staged["lpz"] = Path(lpz)
        return f"/user/{remote_name}", staged["lpz"].stat().st_size

    def copy_to_program_slot(client, staged_path, slot, timeout):
        name = PurePosixPath(staged_path).name
        return SlotCopy(f"/simpl/app{slot:02d}/{name}", "copy proof", staged["lpz"].stat().st_size)

    def load(session, slot, timeout):
        assert session is client
        client.files = members(staged["lpz"])
        return True, "Program Start successfully sent to slot 1", 0

    truth = _truth_result(
        deployment["scenario"], passed=truth_table_passes, observed_output=1 if truth_table_passes else 0
    )
    host_identity = {"identity_sha256": deployment["identity"], "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64}}
    with (
        patch("simpl_uploader.transaction.open_ssh", side_effect=open_ssh),
        patch("simpl_uploader.open_ssh", side_effect=open_ssh),
        patch("simpl_uploader.sftp_put", side_effect=sftp_put),
        patch("simpl_uploader.sftp_sha256", side_effect=lambda *args, **kwargs: _hash(staged["lpz"])),
        patch("simpl_uploader.copy_to_program_slot", side_effect=copy_to_program_slot),
        patch("simpl_uploader.run_progload", side_effect=load),
        patch("simpl_uploader.verify_upload", side_effect=lambda *args, **kwargs: (RUNNING, RUNNING, next(verdicts))),
        patch("simpl_uploader.sftp_remove"),
        patch("simpl_uploader.transaction.capture_target_identity_on_client", return_value=host_identity),
        patch("simpl_uploader.transaction._run_progcomments", return_value=f"Compiled On: {RUNNING}\r\n"),
    ):
        result = deploy_transactional(
            **deployment["inputs"],
            user=USER,
            password="sentinel",
            known_hosts=deployment["known_hosts"],
            truth_table_fn=MagicMock(return_value=truth),
        )
    return result.to_dict(), len(sessions)


def _worst_case(truth_table: bool) -> dict:
    return {"truth_table_passes": False} if truth_table else {"candidate_verifies": False}


@pytest.mark.parametrize("truth_table", [False, True], ids=["no-truth-table", "truth-table"])
def test_the_login_need_is_the_most_sessions_the_transaction_opens(tmp_path, monkeypatch, truth_table) -> None:
    deployment = _deployment(tmp_path / "inputs", truth_table=truth_table)
    runs = [{}, {"candidate_verifies": False}, *([{"truth_table_passes": False}] if truth_table else [])]
    spent = []
    for index, failure in enumerate(runs):
        monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path / f"ledger-{index}"))
        report, sessions = _live_run(deployment, **failure)
        spent.append((report["state"], sessions))
    assert spent[0] == ("committed", 1)
    assert {state for state, _ in spent[1:]} == {"rolled_back"}
    assert max(sessions for _, sessions in spent) == _need(deployment) == 1


@pytest.mark.parametrize("truth_table", [False, True], ids=["no-truth-table", "truth-table"])
def test_the_plan_keeps_a_login_spare_beyond_the_worst_case_run(tmp_path, monkeypatch, truth_table) -> None:
    deployment = _deployment(tmp_path / "inputs", truth_table=truth_table)
    need = _need(deployment)

    monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path / "with-margin"))
    _spend(MAX_ATTEMPTS_PER_WINDOW - need - LOGIN_MARGIN)
    budget = _check(_plan(deployment), "login_budget")
    assert budget["status"] == "passed"
    assert budget["detail"].endswith(f"needs {need + LOGIN_MARGIN}: at most {need} (session 1) and 1 spare")
    report, sessions = _live_run(deployment, **_worst_case(truth_table))
    assert report["state"] == "rolled_back" and sessions == 1

    monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path / "without-margin"))
    _spend(MAX_ATTEMPTS_PER_WINDOW - need)
    budget = _check(_plan(deployment), "login_budget")
    assert budget["status"] == "failed"
    assert budget["detail"].startswith(f"{need} of {MAX_ATTEMPTS_PER_WINDOW} logins left")
    report, sessions = _live_run(deployment, **_worst_case(truth_table))
    assert report["state"] == "aborted" and sessions == 0
    assert report["fail_stage"] == "auth_budget"


def test_the_lease_entries_are_the_ones_a_live_session_takes(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", ROUTES)
    target = TargetKey(HOST, PORT)
    with acquire_lease(target, purpose="routed session"):
        held = set((tmp_path / "leases").glob("*.lease.json"))
    assert held == {lease_path(entry) for entry in lease_entries(target)}
    assert len(held) == 2


def test_the_plan_refuses_a_live_owner_of_the_legacy_entry(tmp_path, monkeypatch) -> None:
    deployment = _deployment(tmp_path / "inputs", truth_table=True)
    unrouted = acquire_lease(TargetKey(HOST, PORT), purpose="unrouted session")
    try:
        monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", ROUTES)
        own, legacy = lease_entries(TargetKey(HOST, PORT))
        assert lease_path(legacy) == unrouted.path != lease_path(own)
        with pytest.raises(TwoOwnerRefusal):
            acquire_lease(TargetKey(HOST, PORT), purpose="live run")
        console = _check(_plan(deployment), "console_owner")
    finally:
        unrouted.release()
    assert console["status"] == "failed"
    assert console["detail"] == f"a live session (pid {os.getpid()}) owns the console"


def test_the_plan_refuses_a_held_lock_whatever_pid_its_record_names(tmp_path) -> None:
    deployment = _deployment(tmp_path / "inputs", truth_table=True)
    lease = acquire_lease(TargetKey(HOST, PORT), purpose="another pid namespace")
    try:
        record = json.loads(lease.path.read_text(encoding="utf-8"))
        lease.path.write_text(json.dumps({**record, "pid": 2**30}), encoding="utf-8")
        with pytest.raises(TwoOwnerRefusal):
            acquire_lease(TargetKey(HOST, PORT), purpose="live run")
        console = _check(_plan(deployment), "console_owner")
    finally:
        lease.release()
    assert console["status"] == "failed"


@pytest.mark.parametrize("pid, owned", [(os.getpid(), True), (2**30, False)], ids=["live", "dead"])
def test_a_pre_lock_legacy_record_is_judged_by_its_pid(tmp_path, monkeypatch, pid, owned) -> None:
    deployment = _deployment(tmp_path / "inputs", truth_table=True)
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", ROUTES)
    path = lease_path(lease_entries(TargetKey(HOST, PORT))[1])
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"token": "old", "pid": pid, "host": HOST, "port": PORT}), encoding="utf-8")
    console = _check(_plan(deployment), "console_owner")
    assert console["status"] == ("failed" if owned else "passed")
    if owned:
        with pytest.raises(TwoOwnerRefusal):
            acquire_lease(TargetKey(HOST, PORT), purpose="live run")
    else:
        acquire_lease(TargetKey(HOST, PORT), purpose="live run").release()


def test_an_unreadable_legacy_record_fails_the_plan_as_it_fails_acquisition(tmp_path, monkeypatch) -> None:
    deployment = _deployment(tmp_path / "inputs", truth_table=True)
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", ROUTES)
    path = lease_path(lease_entries(TargetKey(HOST, PORT))[1])
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")
    console = _check(_plan(deployment), "console_owner")
    assert console["status"] == "failed"
    assert console["detail"].startswith("the console lease cannot be read")


def test_live_deploy_refuses_a_busy_console_before_login(tmp_path):
    deployment = _deployment(tmp_path, truth_table=False)
    with acquire_lease(TargetKey(HOST, PORT)):
        report, sessions = _live_run(deployment)
    assert sessions == 0
    assert report["state"] == "aborted" and report["fail_stage"] == "console_owner"


def test_live_deploy_reserves_a_spare_login_before_contact(tmp_path, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path / "ledger"))
    deployment = _deployment(tmp_path, truth_table=True)
    _spend(MAX_ATTEMPTS_PER_WINDOW - 1)
    report, sessions = _live_run(deployment)
    assert sessions == 0
    assert report["state"] == "aborted" and report["fail_stage"] == "auth_budget"


@pytest.mark.parametrize("drift", ("member", "extra", "candidate", "rollback"))
def test_deploy_requires_both_archives_and_complete_installed_bytes(tmp_path, monkeypatch, drift):
    from ._installed import slot_client
    from simpl_uploader import transaction

    deployment = _deployment(tmp_path, truth_table=True)
    inputs = deployment["inputs"]
    client = slot_client(inputs["rollback_lpz_path"])
    if drift == "member":
        client.files["boot.bt"] += b"same compile time"
    if drift == "extra":
        client.files["unrelated.txt"] = b"keep"
    def planned(**kwargs):
        result = admit_deploy(**kwargs)
        if drift in ("candidate", "rollback"):
            archive = result.new_lpz if drift == "candidate" else result.rollback_lpz
            archive.write_bytes(archive.read_bytes() + b"changed")
        return result
    monkeypatch.setattr(transaction, "admit_deploy", planned)
    monkeypatch.setattr(transaction, "open_ssh", lambda *a, **kw: client)
    monkeypatch.setattr(transaction, "capture_target_identity_on_client", lambda *a, **kw: {
        "identity_sha256": deployment["identity"], "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64}})
    monkeypatch.setattr(transaction, "_run_progcomments", lambda *a, **kw: f"Compiled On: {RUNNING}\r\n")
    provider = MagicMock()
    report = deploy_transactional(**inputs, user=USER, password="", known_hosts=deployment["known_hosts"],
                                  upload_fn=provider)
    provider.assert_not_called()
    assert report.state == "aborted"


def test_one_session_is_held_through_mutation_and_runtime_check(tmp_path, monkeypatch):
    from ._installed import slot_client, install
    from simpl_uploader.result import UploadResult
    from simpl_uploader import transaction

    monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path / "ledger"))
    deployment = _deployment(tmp_path, truth_table=True)
    inputs = deployment["inputs"]
    client = slot_client(inputs["rollback_lpz_path"])
    connect = MagicMock(side_effect=[client])
    monkeypatch.setattr(transaction, "open_ssh", connect)
    monkeypatch.setattr(transaction, "capture_target_identity_on_client", lambda *a, **kw: {
        "identity_sha256": deployment["identity"], "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64}})
    monkeypatch.setattr(transaction, "_run_progcomments", lambda *a, **kw: f"Compiled On: {RUNNING}\r\n")

    def transfer(path, *args, **kwargs):
        assert kwargs["session"] is client
        assert lease_path(TargetKey(HOST, PORT)).exists()
        return install(client, path, UploadResult(success=True))

    def changed(session, scenario, *, slot):
        assert session is client
        assert lease_path(TargetKey(HOST, PORT)).exists()
        session.files["other.txt"] = b"do not replace"
        return _truth_result(deployment["scenario"], passed=False, observed_output=0)

    upload = MagicMock(side_effect=transfer)
    result = deploy_transactional(**inputs, user=USER, password="", known_hosts=deployment["known_hosts"],
                                  upload_fn=upload, truth_table_fn=changed)
    assert result.state == "rollback_failed"
    assert client.files["other.txt"] == b"do not replace"
    assert upload.call_count == connect.call_count == client.close.call_count == 1
    assert not lease_path(TargetKey(HOST, PORT)).exists()


def test_supplied_timestamp_does_not_verify_the_running_program(tmp_path):
    report = _plan(_deployment(tmp_path / "inputs", truth_table=False))
    assert report["success"] and report["target_contact_attempted"] is False
    assert _check(report, "rollback_is_running")["status"] == "at_contact"
    assert "rollback_is_running" in report["at_contact"]
