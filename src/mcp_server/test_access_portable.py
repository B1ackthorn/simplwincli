from __future__ import annotations

import json
import multiprocessing
import os
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from mcp_server import receipts
from mcp_server.access import audit, grant as grant_mod
from mcp_server.access.basic import BasicCredentialStore
from mcp_server.access.errors import AccessContractError
from mcp_server.access.tokens import McpTokenStore
from simplwin_fsio import FileLock, _platform, sidecar_lock_path

ROOT = Path(__file__).resolve().parents[2]
CTX = multiprocessing.get_context("spawn")
AUDIENCE = "simplwin-mcp-test"


def _grant():
    return grant_mod.build_grant(
        subject="sandbox", audience=AUDIENCE, operations=["read"], corpus=["Site/Building"],
        targets=[], output_namespace="sandbox",
    )


def _run(target, *args, count=3):
    processes = [CTX.Process(target=target, args=(*args, index)) for index in range(count)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=120)
        assert process.exitcode == 0
    return count


def _mint_worker(path, rounds, index):
    store = McpTokenStore(path)
    for number in range(rounds):
        store.mint(grant=_grant(), label=f"{index}:{number}", created_by="test", ttl_days=1)


def _basic_worker(path, rounds, index):
    store = BasicCredentialStore(path)
    for number in range(rounds):
        store.set_user(f"user-{index}-{number}", "synthetic-pass", handle=f"swm_{index:02x}{number:02x}", created_by="test")


def _append_worker(path, rounds, index):
    log = audit.AccessAuditLog(path)
    for number in range(rounds):
        log.append(principal=None, decision=None, request={"worker": index, "n": number}, touched={}, outcome={"status": "completed"})


def test_concurrent_token_writers_lose_no_update(tmp_path):
    path = tmp_path / "tokens.json"
    count = _run(_mint_worker, path, 8)
    labels = {item["label"] for item in McpTokenStore(path).list_tokens()}
    assert labels == {f"{i}:{n}" for i in range(count) for n in range(8)}


def test_concurrent_basic_writers_lose_no_update(tmp_path):
    path = tmp_path / "basic.json"
    count = _run(_basic_worker, path, 4)
    users = {item["username"] for item in BasicCredentialStore(path).list_users()}
    assert users == {f"user-{i}-{n}" for i in range(count) for n in range(4)}


@pytest.mark.parametrize("kind", ("token", "basic"))
def test_a_reader_outlasts_another_process_replacing_the_store(tmp_path, monkeypatch, kind):
    path = tmp_path / f"{kind}.json"
    if kind == "token":
        McpTokenStore(path).mint(grant=_grant(), label="x", created_by="t", ttl_days=1)
    else:
        BasicCredentialStore(path).set_user("u", "pass", handle="swm_aa", created_by="t")
    real_open, refused = os.open, []

    def busy_then_open(self, *args, **kwargs):
        if self == path and len(refused) < 2:
            refused.append(1)
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    if os.name != "nt":
        monkeypatch.setattr("simplwin_fsio.privacy._windows_private", lambda fd: True)
    monkeypatch.setattr(os, "open", busy_then_open)
    if kind == "token":
        assert [item["label"] for item in McpTokenStore(path).list_tokens()] == ["x"]
    else:
        assert [item["username"] for item in BasicCredentialStore(path).list_users()] == ["u"]
    assert len(refused) == 2


def test_a_stale_instance_merges_instead_of_overwriting(tmp_path):
    path = tmp_path / "tokens.json"
    first, second = McpTokenStore(path), McpTokenStore(path)
    kept = first.mint(grant=_grant(), label="first", created_by="test", ttl_days=1)
    second.mint(grant=_grant(), label="second", created_by="test", ttl_days=1)
    assert second.revoke(kept.handle, by="test")
    assert {item["label"]: item["revoked"] for item in McpTokenStore(path).list_tokens()} == {
        "first": True, "second": False,
    }


def test_basic_stale_instance_merges_and_removal_is_exact(tmp_path):
    path = tmp_path / "basic.json"
    first, second = BasicCredentialStore(path), BasicCredentialStore(path)
    first.set_user("one", "pass-one", handle="swm_aa", created_by="test")
    second.set_user("two", "pass-two", handle="swm_bb", created_by="test")
    assert first.remove_user("two") and not first.remove_user("two")
    assert [item["username"] for item in BasicCredentialStore(path).list_users()] == ["one"]


@pytest.mark.parametrize("kind", ("token", "basic"))
def test_mutation_waits_for_the_sidecar_lock_and_keeps_mode(tmp_path, kind):
    path = tmp_path / f"{kind}.json"
    def change():
        if kind == "token":
            McpTokenStore(path).mint(grant=_grant(), label="x", created_by="t", ttl_days=1)
        else:
            BasicCredentialStore(path).set_user("u", "pass", handle="swm_aa", created_by="t")

    done = threading.Event()
    thread = threading.Thread(target=lambda: (change(), done.set()))
    with FileLock(sidecar_lock_path(path)):
        thread.start()
        assert not done.wait(0.4)
    thread.join(timeout=30)
    assert done.is_set()
    assert os.name == "nt" or stat.S_IMODE(path.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == [path.name, path.name + ".lock"]


def test_a_noop_change_writes_nothing(tmp_path):
    path = tmp_path / "tokens.json"
    store = McpTokenStore(path)
    assert store.revoke("swm_unknown", by="test") is False
    assert not path.exists()


def test_two_processes_append_whole_ordered_audit_records(tmp_path):
    path = tmp_path / "audit.jsonl"
    count = _run(_append_worker, path, 10, count=2)
    assert audit.verify_chain(path) == count * 10
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    assert [r["sequence"] for r in records] == list(range(1, count * 10 + 1))


def test_raw_flock_on_the_audit_file_excludes_the_new_code(tmp_path):
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "audit.jsonl"
    audit.AccessAuditLog(path).append(principal=None, decision=None, request={}, touched={}, outcome={"status": "completed"})
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(descriptor, fcntl.LOCK_EX)
    done = threading.Event()
    thread = threading.Thread(target=lambda: (audit.verify_chain(path), done.set()))
    try:
        thread.start()
        assert not done.wait(0.4)
    finally:
        os.close(descriptor)
    thread.join(timeout=30)
    assert done.is_set()


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    if os.name != "nt":
        monkeypatch.setattr("simplwin_fsio.privacy._windows_private", lambda fd: not os.fstat(fd).st_mode & 0o077)


def test_audit_locks_a_sidecar_where_windows_does(tmp_path, windows):
    path = tmp_path / "audit.jsonl"
    assert audit.verify_chain(path) == 0
    assert list(tmp_path.iterdir()) == []
    log = audit.AccessAuditLog(path)
    log.append(principal=None, decision=None, request={}, touched={}, outcome={"status": "completed"})
    assert audit.verify_chain(path) == 1
    assert (tmp_path / "audit.jsonl.lock").exists()
    done = threading.Event()
    thread = threading.Thread(target=lambda: (audit.verify_chain(path), done.set()))
    with FileLock(tmp_path / "audit.jsonl.lock"):
        thread.start()
        assert not done.wait(0.4)
    thread.join(timeout=30)
    assert done.is_set()


def test_windows_audit_still_refuses_a_symlink_sink(tmp_path, windows):
    target = tmp_path / "elsewhere"
    target.write_bytes(b"")
    path = tmp_path / "audit.jsonl"
    path.symlink_to(target)
    with pytest.raises(AccessContractError, match="unavailable"):
        audit.AccessAuditLog(path)


def test_receipt_is_written_atomically_and_leaves_no_temporary(tmp_path):
    call_id = "a" * 32
    receipts.persist(tmp_path, call_id=call_id, tool="fixture", report={"ok": True}, terminal={"status": "ok"})
    store = tmp_path / receipts.STORE_DIR
    assert [p.name for p in store.iterdir()] == [f"{call_id}.json"]
    assert os.name == "nt" or stat.S_IMODE((store / f"{call_id}.json").stat().st_mode) == 0o600
    assert receipts.load(tmp_path, call_id) is not None


def test_migrated_sites_import_without_fcntl():
    script = (
        f"import sys\nsys.path.insert(0, {str(ROOT / "src")!r})\nsys.modules['fcntl']=None\n"
        "import mcp_server.access.audit, mcp_server.access.basic, mcp_server.access.tokens, mcp_server.receipts\n"
        "print('imported')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=120,
        env={"PATH": ""},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "imported"


def test_migrated_sites_do_not_use_fcntl_directly():
    for name in ("access/audit.py", "access/basic.py", "access/tokens.py", "receipts.py"):
        assert "fcntl" not in (ROOT / "src" / "mcp_server" / name).read_text(), name


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_do_not_append_to_a_public_audit_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"")
    path.chmod(0o644)
    log = audit.AccessAuditLog(path)
    with pytest.raises(AccessContractError, match="private permissions"):
        log.append(principal=None, decision=None, request={}, touched={}, outcome={"status": "completed"})
    assert path.read_bytes() == b""
