from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_session import cli, lease, transcript as tr

TARGET = lease.TargetKey("192.0.2.100", 22)


def run(capsys, *argv: str) -> tuple[int, dict]:
    code = cli.main(argv)
    out = capsys.readouterr().out
    return code, (json.loads(out) if out.strip() else {})


def test_status_reports_no_owner_then_names_the_live_one(capsys, tmp_path: Path):
    code, report = run(capsys, "--lease-dir", str(tmp_path), "status", "192.0.2.100", "22")
    assert code == 0
    assert report == {"leased": False, "target": "192.0.2.100:22"}

    held = lease.acquire_lease(TARGET, lease_dir=tmp_path, purpose="watch-loop")
    try:
        code, report = run(
            capsys, "--lease-dir", str(tmp_path), "status", "192.0.2.100", "22"
        )
        assert code == 0
        assert report["leased"] is True
        assert report["holder_pid_alive"] is True
        assert report["purpose"] == "watch-loop"
    finally:
        held.release()


def test_release_refuses_a_live_holder_without_force(capsys, tmp_path: Path):
    held = lease.acquire_lease(TARGET, lease_dir=tmp_path, purpose="running")
    try:
        code, report = run(
            capsys, "--lease-dir", str(tmp_path), "release", "192.0.2.100", "22"
        )
        assert code == 1
        assert report["released"] is False
        assert "alive" in report["reason"]
        assert lease.lease_path(TARGET, tmp_path).is_file()

        code, report = run(
            capsys, "--lease-dir", str(tmp_path), "release", "192.0.2.100", "22", "--force"
        )
        assert code == 0 and report["released"] is True
        assert not lease.lease_path(TARGET, tmp_path).is_file()
    finally:
        held.release()


def test_release_reclaims_a_dead_holder_without_force(capsys, tmp_path: Path):
    path = lease.lease_path(TARGET, tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"token": "t", "pid": 2**30, "purpose": "crashed"}))
    code, report = run(
        capsys, "--lease-dir", str(tmp_path), "release", "192.0.2.100", "22"
    )
    assert code == 0 and report["released"] is True


def test_replay_verifies_a_transcript_and_reports_its_identity(capsys, tmp_path: Path):
    transcript = tr.Transcript(TARGET, operation="verify", session_id="abc123")
    transcript.record_command(
        command="proginfo", response="Program File: Main.lpz", status="ok", duration_ms=20
    )
    transcript.record_event("0000000B:1=1", channel="signal")
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    code, report = run(capsys, "replay", str(path))
    assert code == 0
    assert report["passed"] is True
    assert report["content_sha256"] == transcript.content_sha256()
    assert report["schema"] == tr.SCHEMA
    assert report["target"] == "192.0.2.100:22"
    assert report["operation"] == "verify"
    assert report["session_id"] == "abc123"
    assert report["commands"] == 1 and report["events"] == 1


def test_replay_grades_against_an_expectation_file(capsys, tmp_path: Path):
    transcript = tr.Transcript(TARGET, operation="verify", session_id="abc123")
    transcript.record_command(
        command="proginfo", response="Program File: Main.lpz", status="ok", duration_ms=20
    )
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    expectations = tmp_path / "expect.json"
    expectations.write_text(json.dumps([{"command": "proginfo", "contains": "Main.lpz"}]))
    code, report = run(capsys, "replay", str(path), "--expect-file", str(expectations))
    assert code == 0 and report["passed"] is True and report["expectations_checked"] == 1

    expectations.write_text(json.dumps([{"command": "proginfo", "contains": "Other.lpz"}]))
    code, report = run(capsys, "replay", str(path), "--expect-file", str(expectations))
    assert code == 1
    assert report["passed"] is False
    assert report["expectation_failures"] == [
        "command 'proginfo' response does not contain 'Other.lpz'"
    ]


def test_replay_refuses_a_tampered_transcript_with_a_named_error(capsys, tmp_path: Path):
    transcript = tr.Transcript(TARGET, operation="verify", session_id="abc123")
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")
    path.write_text(path.read_text().replace('"verify"', '"something-else"'))

    assert cli.main(["replay", str(path)]) == 2
    assert "digest mismatch" in capsys.readouterr().err


def test_the_session_domain_is_reachable_from_the_product_cli(capsys, tmp_path: Path):
    import simplwin_cli

    code = simplwin_cli.main(
        ["session", "--lease-dir", str(tmp_path), "status", "192.0.2.100", "22"]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["leased"] is False


def test_the_help_route_advertises_the_session_domain(capsys):
    import simplwin_cli

    assert simplwin_cli.main(["--help"]) == 0
    assert "session" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["status", "h", "22"], ["release", "h", "22"]])
def test_local_recovery_needs_no_network_stack(monkeypatch, tmp_path: Path, argv):
    import socket

    def refuse(*args, **kwargs):  # pragma: no cover - the point is it is not hit
        raise AssertionError("simplwin session must not open a connection")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    assert cli.main(["--lease-dir", str(tmp_path), *argv]) in (0, 1)


def test_probe_is_reachable_through_product_cli(monkeypatch, tmp_path, capsys):
    import simplwin_cli

    calls = []

    def probe(host, port, **kwargs):
        calls.append((host, port, kwargs))
        return {"ssh_banner_received": True, "authentication_attempts": 0}

    monkeypatch.setattr(cli, "probe_banner", probe)
    assert simplwin_cli.main([
        "session", "--lease-dir", str(tmp_path), "probe", "example.test", "--timeout", "3"
    ]) == 0
    assert json.loads(capsys.readouterr().out)["authentication_attempts"] == 0
    assert calls == [("example.test", 22, {"timeout": 3, "lease_dir": str(tmp_path)})]
