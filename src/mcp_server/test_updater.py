import os
from pathlib import Path
import tempfile

import pytest

from mcp_server import updater
from simplwin_project import crestron_update

CREDENTIALS = {
    "SIMPLWIN_CRESTRON_MASTER_INSTALLER_USERNAME": "synthetic-user",
    "SIMPLWIN_CRESTRON_MASTER_INSTALLER_PASSWORD": "synthetic-password",
}


def test_it_runs_with_credentials_from_the_env_file_or_file_secrets(tmp_path):
    assert updater.hold_reason(CREDENTIALS, tmp_path) is None
    (tmp_path / "secrets/crestron").mkdir(parents=True)
    (tmp_path / "secrets/crestron/master-installer-username").write_text("u\n")
    (tmp_path / "secrets/crestron/master-installer-password").write_text("p\n")
    for secret in (tmp_path / "secrets/crestron").iterdir():
        secret.chmod(0o600)
    assert updater.hold_reason({"SIMPLWIN_SECRET_ROOT": str(tmp_path / "secrets")}, tmp_path) is None


@pytest.mark.parametrize("value", ["off", "OFF", "0", "false", "no"])
def test_the_switch_turns_it_off(tmp_path, value):
    assert "switched off" in updater.hold_reason({**CREDENTIALS, "SIMPLWIN_CRESTRON_UPDATE": value}, tmp_path)
    assert updater.hold_reason({**CREDENTIALS, "SIMPLWIN_CRESTRON_UPDATE": "on"}, tmp_path) is None


def test_it_holds_without_credentials_and_names_neither_value(tmp_path):
    reason = updater.hold_reason({"SIMPLWIN_SECRET_ROOT": str(tmp_path / "none")}, tmp_path)
    assert reason == "Master Installer credentials are not configured"


@pytest.mark.skipif(os.name == "nt" or os.getuid() == 0,
                    reason="Windows ignores a read-only directory mode, and root writes anywhere")
def test_it_holds_on_a_read_only_store(tmp_path):
    tmp_path.chmod(0o555)
    try:
        assert "not writable" in updater.hold_reason(CREDENTIALS, tmp_path)
    finally:
        tmp_path.chmod(0o755)


def test_a_held_cycle_runs_nothing_and_a_crashing_cycle_does_not_end_the_schedule(tmp_path, monkeypatch):
    calls, lines = [], []

    def crash(*args, **kwargs):
        calls.append(kwargs["mode"])
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(crestron_update, "run_update", crash)
    held = {"SIMPLWIN_ASSET_STORE": str(tmp_path), "SIMPLWIN_CRESTRON_UPDATE": "off"}
    assert updater.main(held, runs=2, sleep=lambda _: None) == 0 and calls == []
    live = {**CREDENTIALS, "SIMPLWIN_ASSET_STORE": str(tmp_path), "SIMPLWIN_CRESTRON_HOME": str(tmp_path / "home"),
            "SIMPLWIN_CRESTRON_UPDATE_INTERVAL": "1"}
    monkeypatch.setattr("builtins.print", lambda *a, **k: lines.append(" ".join(map(str, a))))
    assert updater.main(live, runs=3, sleep=lambda _: None) == 0
    assert calls == ["promote"] * 3
    assert all("synthetic" not in line for line in lines) and any("update crashed" in line for line in lines)


@pytest.mark.parametrize("blocked", [False, True])
def test_the_updater_prepares_tmpdir_in_the_crestron_home(tmp_path, monkeypatch, capsys, blocked):
    home = tmp_path / "home"
    home.mkdir()
    directory = home / "tmp"
    if blocked:
        directory.touch()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    calls = []

    def update(*args, **kwargs):
        with tempfile.TemporaryDirectory() as used:
            calls.append(Path(used).parent)
        return {"status": "current"}

    monkeypatch.setattr(crestron_update, "run_update", update)
    live = {**CREDENTIALS, "SIMPLWIN_ASSET_STORE": str(tmp_path),
            "SIMPLWIN_CRESTRON_HOME": str(home), "TMPDIR": str(directory)}
    assert updater.main(live, runs=1) == 0
    if blocked:
        assert calls == []
        assert f"update held: cannot use TMPDIR {directory}" in capsys.readouterr().err
    else:
        assert calls == [directory]
        assert directory.is_dir()


def test_the_image_and_compose_ship_the_updater():
    root = Path(__file__).resolve().parents[2]
    assert "COPY src/mcp_server/updater.py" in (root / "src/mcp_server/Dockerfile").read_text()
    assert "innoextract" in (root / "src/mcp_server/Dockerfile").read_text()
    compose = (root / "src/mcp_server/docker-compose.yml").read_text()
    assert "mcp_server.updater" in compose and "/assets\"\n" in compose
    assert "!src/mcp_server/updater.py" in (root / ".dockerignore").read_text()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_updater_refuses_readable_secrets_even_if_an_environment_fallback_exists(tmp_path):
    (tmp_path / "crestron").mkdir()
    path = tmp_path / "crestron/master-installer-password"
    path.write_text("fixture")
    path.chmod(0o644)
    env = {**CREDENTIALS, "SIMPLWIN_SECRET_ROOT": str(tmp_path)}
    assert updater.hold_reason(env, tmp_path) == "Master Installer credentials are not configured"
    path.chmod(0o600)
    assert updater.hold_reason(env, tmp_path) is None
