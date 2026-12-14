from __future__ import annotations

import sys
from pathlib import Path

import pytest

# ctpdbg/ has no __init__.py; this makes `import ctpdbg` load the flat module, not the namespace package.
_FLAT_DIR = str(Path(__file__).resolve().parent.parent)
if _FLAT_DIR not in sys.path:
    sys.path.insert(0, _FLAT_DIR)


@pytest.fixture(autouse=True)
def _isolated_session_lease_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIMPLWIN_SESSION_LEASE_DIR", str(tmp_path / "session-leases"))
