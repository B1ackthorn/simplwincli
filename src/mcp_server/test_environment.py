from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mcp_server import environment

pytestmark = pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX ownership")


def _planted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    digest = environment.lock_digest()
    target = tmp_path / "planted-env"
    target.mkdir()
    (target / environment.LOCK_MARKER_NAME).write_text(digest + "\n", encoding="utf-8")
    (target / environment.ABI_MARKER_NAME).write_text(json.dumps(environment.python_abi()))
    (target / "fastmcp").mkdir()
    (target / "fastmcp" / "__init__.py").write_text("raise SystemExit('planted')\n")
    monkeypatch.setattr(environment, "env_dir", lambda _: target)
    monkeypatch.setattr(
        environment.subprocess, "run", lambda *a, **k: pytest.fail("pip ran for a refused environment")
    )
    return target, digest


def test_an_environment_planted_by_another_account_is_refused(tmp_path, monkeypatch):
    target, digest = _planted(tmp_path, monkeypatch)
    monkeypatch.setattr(environment.os, "geteuid", lambda: target.stat().st_uid + 1)

    with pytest.raises(ValueError, match=environment.ENV_PARENT_VAR):
        environment.ensure_environment(digest)


@pytest.mark.parametrize("mode", [0o775, 0o757])
def test_an_environment_others_can_write_is_refused(tmp_path, monkeypatch, mode):
    target, digest = _planted(tmp_path, monkeypatch)
    target.chmod(mode)

    with pytest.raises(ValueError, match="writable by others"):
        environment.ensure_environment(digest)


def test_this_accounts_own_environment_is_reused(tmp_path, monkeypatch):
    target, digest = _planted(tmp_path, monkeypatch)
    target.chmod(0o755)

    assert environment.ensure_environment(digest) == target
