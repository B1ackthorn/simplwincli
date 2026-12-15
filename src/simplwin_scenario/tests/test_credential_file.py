from __future__ import annotations

import os
from pathlib import Path

import pytest

from simplwin_fsio import write_atomic
from simplwin_scenario import cli, service
from simplwin_scenario.contract import ScenarioError

SECRET = "synthetic-console-secret"
POSIX = pytest.mark.skipif(os.name == "nt", reason="permission bits mean nothing on Windows")


def _file(tmp_path: Path, text: str = f"CRESTRON_USER=operator\nCRESTRON_PASS={SECRET}\n", mode: int = 0o600) -> Path:
    path = tmp_path / "console.env"
    write_atomic(path, text.encode())
    if mode != 0o600:
        path.chmod(mode)
    return path


def test_the_file_supplies_the_login_and_the_redactor_knows_the_secret(tmp_path: Path, monkeypatch) -> None:
    seen: dict = {}

    def factory(host, port, **kwargs):
        seen.update(kwargs)
        return "factory"

    monkeypatch.setattr(service.session_transports, "validated_ssh_factory", factory)

    built, redactor, username = service._session_factory(
        "192.0.2.10", 22, username="crestron", credential_ref=None, identity_file=None,
        known_hosts=None, timeout=1.0, credential_file=_file(tmp_path),
    )

    assert (built, username, seen["username"], seen["password"]) == ("factory", "operator", "operator", SECRET)
    assert SECRET not in redactor.apply(f"login {SECRET}")


def test_a_file_without_a_username_keeps_the_named_one(tmp_path: Path) -> None:
    assert service.read_credential_file(_file(tmp_path, f"# console\nCRESTRON_PASS={SECRET}\n")) == (None, SECRET)


@POSIX
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660])
def test_a_file_others_can_read_is_refused(tmp_path: Path, mode: int) -> None:
    with pytest.raises(ScenarioError, match="mode 0600") as refused:
        service.read_credential_file(_file(tmp_path, mode=mode))
    assert refused.value.code == "SCN-CREDENTIAL-FILE" and SECRET not in str(refused.value)


@pytest.mark.parametrize("text", [
    f"CRESTRON_PASS={SECRET}\nOTHER=1\n",
    f"CRESTRON_PASS={SECRET}\nCRESTRON_PASS={SECRET}\n",
    f"export {SECRET}\n",
    "CRESTRON_USER=operator\n",
    "CRESTRON_PASS=\n",
])
def test_a_malformed_file_is_refused_without_echoing_a_value(tmp_path: Path, text: str) -> None:
    with pytest.raises(ScenarioError) as refused:
        service.read_credential_file(_file(tmp_path, text))
    assert refused.value.code == "SCN-CREDENTIAL-FILE" and SECRET not in str(refused.value)


def test_a_symlink_or_missing_file_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "link.env"
    try:
        link.symlink_to(_file(tmp_path))
    except OSError:
        pytest.skip("symlinks are unavailable")
    for path in (link, tmp_path / "absent.env"):
        with pytest.raises(ScenarioError, match="SCN-CREDENTIAL-FILE|credential file"):
            service.read_credential_file(path)


def test_two_credential_sources_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ScenarioError, match="exactly one"):
        service._session_factory(
            "192.0.2.10", 22, username="crestron", credential_ref="env-dev:NAME", identity_file=None,
            known_hosts=None, timeout=1.0, credential_file=_file(tmp_path),
        )


@pytest.mark.parametrize("command", ["run", "probe", "watch"])
def test_each_live_command_offers_the_option(command: str, capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main([command, "--help"])
    assert "--credential-file" in capsys.readouterr().out
