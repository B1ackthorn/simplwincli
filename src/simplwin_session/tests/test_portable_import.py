from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]

_SCRIPT = """
import sys
sys.modules["fcntl"] = None
import simplwin_session, simplwin_session.lease, simplwin_session.auth_ledger, simplwin_session.transports
print("imported")
"""


def test_session_imports_without_fcntl():
    result = subprocess.run(
        [sys.executable, "-I", "-c", _SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=120,
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": ""},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "imported"


def test_fsio_imports_without_fcntl_or_msvcrt():
    script = "import sys\nsys.modules['fcntl']=None\nsys.modules['msvcrt']=None\nimport simplwin_fsio\nprint('ok')\n"
    result = subprocess.run(
        [sys.executable, "-I", "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=60,
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": ""},
    )
    assert result.returncode == 0, result.stderr


def test_migrated_modules_use_no_direct_locking_or_signalling():
    for name in ("lease.py", "auth_ledger.py", "transports.py"):
        source = (ROOT / "src" / "simplwin_session" / name).read_text()
        assert "fcntl" not in source and "os.kill" not in source, name


def _flock(path: Path):
    import fcntl

    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return descriptor


def test_lease_excludes_a_holder_using_the_original_lock_file(tmp_path):
    pytest.importorskip("fcntl")
    from simplwin_session import lease as leases

    target = leases.TargetKey("192.0.2.100", 22)
    entry = leases.lease_path(target, tmp_path)
    descriptor = _flock(Path(str(entry) + ".lock"))
    try:
        with pytest.raises(leases.TwoOwnerRefusal):
            leases.acquire_lease(target, lease_dir=tmp_path)
        assert leases.owner_of(target, tmp_path) == {}
    finally:
        os.close(descriptor)
    leases.acquire_lease(target, lease_dir=tmp_path).release()


def test_ledger_locks_its_data_file_on_posix(tmp_path):
    pytest.importorskip("fcntl")
    from simplwin_fsio import FileLock, LockTimeout
    from simplwin_session.auth_ledger import AccountKey, AuthLedger

    key = AccountKey("bench.invalid", 22, "benchuser")
    ledger = AuthLedger(tmp_path)
    with ledger._locked(key):
        with pytest.raises(LockTimeout):
            FileLock(ledger.path(key), timeout=0, follow_symlinks=True).acquire()


def test_ledger_on_the_windows_path_locks_a_sidecar_and_replaces_atomically(tmp_path, monkeypatch):
    from simplwin_fsio import FileLock, LockTimeout, _platform
    from simplwin_session.auth_ledger import AccountKey, AuthLedger

    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    key = AccountKey("bench.invalid", 22, "benchuser")
    ledger = AuthLedger(tmp_path)
    with ledger._locked(key) as state:
        state["attempts"].append({"id": "a", "wall": 1.0, "pid": 1, "operation": "", "outcome": "pending"})
        with pytest.raises(LockTimeout):
            FileLock(Path(str(ledger.path(key)) + ".lock"), timeout=0).acquire()
        FileLock(ledger.path(key), timeout=0, follow_symlinks=True).acquire().release()
    assert json.loads(ledger.path(key).read_text())["attempts"][0]["id"] == "a"
    with ledger._locked(key) as state:
        assert state["attempts"][0]["id"] == "a"
    assert sorted(p.name for p in tmp_path.iterdir()) == [ledger.path(key).name, ledger.path(key).name + ".lock"]
