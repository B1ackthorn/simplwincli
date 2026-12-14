import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from simplwin_fsio import FileLock, _platform

ROOT = Path(__file__).resolve().parents[2]

_MODULES = (
    "mcp_server.environment",
    "mcp_server.runtime",
    "mcp_server.field_runtime",
    "mcp_server.updater",
    "simplwin_project.crestron_update",
    "simplwin_project.generation_folder",
)


@pytest.mark.parametrize("module", _MODULES)
def test_module_imports_without_fcntl(module):
    script = f"import sys\nsys.modules['fcntl'] = None\nimport {module}\n"
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=120,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_credential_file_modes_are_enforced_on_posix(tmp_path, monkeypatch):
    from mcp_server.runtime import read_credential_env

    monkeypatch.setattr(_platform, "is_windows", lambda: False)
    path = tmp_path / "creds.env"
    path.write_text("CRESTRON_USER=u\nCRESTRON_PASS=p\n")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="mode 0600"):
        read_credential_env(path)
    path.chmod(0o600)
    assert read_credential_env(path)["CRESTRON_PASS"] == "p"


@pytest.mark.parametrize("private", [True, False, None])
def test_windows_checks_the_access_list_instead_of_mode_bits(tmp_path, monkeypatch, private):
    from mcp_server.runtime import read_credential_env

    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    monkeypatch.delattr(os, "getuid", raising=False)
    path = tmp_path / "creds.env"
    path.write_text("CRESTRON_USER=u\nCRESTRON_PASS=p\n")
    path.chmod(0o666)

    def check(fd):
        if private is None:
            raise OSError("ACL unavailable")
        return private

    monkeypatch.setattr("simplwin_fsio.privacy._windows_private", check)
    if private:
        assert read_credential_env(path)["CRESTRON_PASS"] == "p"
    else:
        with pytest.raises(ValueError, match="private Windows"):
            read_credential_env(path)


def test_work_root_is_the_resolved_temporary_directory_behind_a_symlink(tmp_path, monkeypatch):
    from mcp_server import simpl_mcp
    from simplwin_clz.project_build import _work_root

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(link))
    scratch = simpl_mcp._scratch_root()
    assert scratch == str(real.resolve())
    assert _work_root(scratch) == real.resolve()


def test_environment_install_lock_excludes_a_second_holder(tmp_path, monkeypatch):
    from mcp_server import environment

    monkeypatch.setattr(environment, "lock_digest", lambda lock_path=None: "d")
    monkeypatch.setattr(environment, "_ready", lambda target, digest: False)
    monkeypatch.setattr(environment, "env_dir", lambda digest: tmp_path / "env" / "e")
    held = FileLock((tmp_path / "env" / "e").with_suffix(".install-lock"))
    (tmp_path / "env").mkdir()
    held.acquire()
    monkeypatch.setattr(environment, "FileLock", lambda path, timeout: FileLock(path, timeout=0.05))
    try:
        with pytest.raises(RuntimeError, match="still in progress"):
            environment.ensure_environment("d")
    finally:
        held.release()
