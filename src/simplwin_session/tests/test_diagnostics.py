from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import jsonschema
import pytest

from simplwin_fsio import write_atomic
from simplwin_session.connection import SessionAuthenticationRefused
from simplwin_session.diagnostics import (_MAX_RECEIVE_BYTES, diagnose_processor, error_log_entries,
                                           error_log_is_whole)
from simplwin_session.tests._fakes import FakeDevice, RecordingFactory, SILENT


def _run(tmp_path, monkeypatch, factory, **changes):
    monkeypatch.setenv("DIAGNOSTICS_TEST_SECRET", "secret-value")
    args = {
        "host": "fixture.invalid", "slot": 1, "username": "operator",
        "credential_ref": "env-dev:DIAGNOSTICS_TEST_SECRET",
        "known_hosts": tmp_path / "known_hosts", "lease_dir": tmp_path,
        "transport_factory": factory, "timeout": 1,
    }
    args.update(changes)
    return diagnose_processor(**args)


def test_one_connection_fixed_reads_and_redacted_bounded_output(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        "ver": "secret-value " + "X" * 3000,
        "appstat": "running", "proginfo:1": "slot 1",
        "who": "operator", "taskstat": "tasks",
    }))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["status"] == "complete"
    assert report["commands_planned"] == ["ver", "appstat", "proginfo:1", "who", "taskstat"]
    assert report["transport_factory_attempts"] == factory.calls == 1
    assert factory.devices[0].closed
    assert factory.devices[0].sent == report["commands_planned"]
    assert report["observations"][0]["truncated"]
    assert len(report["observations"][0]["output"]) == 2048
    assert all(item["data_available"] for item in report["observations"])
    assert "secret-value" not in str(report)
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "processor-diagnostics-v1.schema.json").read_text())
    jsonschema.validate(report, schema)


def test_usage_banner_is_unavailable_not_program_health(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        "ver": "version", "appstat": "running",
        "proginfo:1": "PROGINFO[:program#] {No arguments}\n\tprogram#: number of program to execute. (default=1)\n\tShows program information.",
        "who": "operator", "taskstat": "tasks",
    }))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["status"] == "incomplete"
    assert report["failure"] == "command_unavailable"
    assert [item["command"] for item in report["observations"]] == ["ver", "appstat", "proginfo:1"]
    assert report["observations"][-1]["status"] == "ok"
    assert report["observations"][-1]["data_available"] is False
    assert all(item["data_available"] for item in report["observations"][:-1])
    assert factory.devices[0].sent == ["ver", "appstat", "proginfo:1"]
    assert factory.devices[0].closed
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "processor-diagnostics-v1.schema.json").read_text())
    jsonschema.validate(report, schema)


@pytest.mark.parametrize("banner", [
    "Bad Command", "Bad or Incomplete Command", "Incomplete Command", "Unknown command", "Invalid command",
    "ERROR: Bad or Incomplete Command", "Error: Unknown command",
])
def test_anchored_rejection_phrase_is_unavailable_not_program_health(tmp_path, monkeypatch, banner):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        "ver": "version", "appstat": "running", "proginfo:1": f"{banner}\r\n",
        "who": "operator", "taskstat": "tasks",
    }))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["failure"] == "command_unavailable"
    assert report["observations"][-1]["data_available"] is False
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "processor-diagnostics-v1.schema.json").read_text())
    jsonschema.validate(report, schema)


def test_empty_reply_is_unavailable(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        "ver": "version", "appstat": "running", "proginfo:1": "   ",
        "who": "operator", "taskstat": "tasks",
    }))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["failure"] == "command_unavailable"
    assert report["observations"][-1]["status"] == "ok"
    assert report["observations"][-1]["data_available"] is False


def test_bracketed_reply_for_a_different_token_is_not_misclassified(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        "ver": "version", "appstat": "running",
        "proginfo:1": "TASK[urgent] unrelated bracketed status text",
        "who": "operator", "taskstat": "tasks",
    }))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["status"] == "complete"
    assert report["failure"] is None
    assert all(item["data_available"] for item in report["observations"])


def test_valid_output_mentioning_a_rejection_word_is_not_misclassified(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        "ver": "version", "appstat": "running",
        "proginfo:1": "3 invalid command attempts logged since last reset",
        "who": "operator", "taskstat": "tasks",
    }))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["status"] == "complete"
    assert report["failure"] is None
    assert all(item["data_available"] for item in report["observations"])


def test_auth_refusal_is_terminal_without_guessing_a_count(tmp_path, monkeypatch):
    calls = []

    def refused():
        calls.append(1)
        raise SessionAuthenticationRefused("secret-value")

    report = _run(tmp_path, monkeypatch, refused)
    assert report["failure"] == "authentication_refused"
    assert report["commands_attempted"] == 0
    assert report["transport_factory_attempts"] == len(calls) == 1
    assert "secret-value" not in str(report)


def test_command_timeout_retains_prior_observations_and_closes(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={"appstat": SILENT, "ver": "version"}))
    report = _run(tmp_path, monkeypatch, factory)
    assert report["failure"] == "command_timeout"
    assert [item["command"] for item in report["observations"]] == ["ver", "appstat"]
    assert report["observations"][0]["output"] == "version"
    assert report["observations"][0]["data_available"] is True
    assert report["observations"][1]["data_available"] is False
    assert factory.devices[0].sent == ["ver", "appstat"]
    assert factory.devices[0].closed


def test_bad_credential_reference_refuses_before_connection(tmp_path, monkeypatch):
    factory = RecordingFactory()
    with pytest.raises(ValueError, match="env-dev:NAME"):
        _run(tmp_path, monkeypatch, factory, credential_ref="secret-value")
    assert factory.calls == 0


def test_prompt_failure_is_not_an_auth_refusal_and_does_not_retry(tmp_path, monkeypatch):
    device = FakeDevice(banner=False)
    calls = []

    def factory():
        calls.append(1)
        return device

    report = _run(tmp_path, monkeypatch, factory)
    assert report["failure"] == "prompt_failed"
    assert report["transport_factory_attempts"] == len(calls) == 1
    assert device.closed
    assert report["commands_attempted"] == 0


def test_noisy_reply_hits_receive_limit_without_retry_or_later_commands(tmp_path, monkeypatch):
    class NoisyDevice(FakeDevice):
        def __init__(self):
            super().__init__(responses={"ver": "version", "appstat": "X" * (_MAX_RECEIVE_BYTES * 2)})
            self.read_bytes = 0

        def recv(self, size=8192):
            chunk = super().recv(size)
            self.read_bytes += len(chunk)
            return chunk

    device = NoisyDevice()
    calls = []

    def factory():
        calls.append(1)
        return device

    report = _run(tmp_path, monkeypatch, factory)
    assert report["failure"] == "output_limit"
    assert report["status"] == "incomplete"
    assert report["transport_factory_attempts"] == len(calls) == 1
    assert report["commands_attempted"] == 2
    assert device.sent == ["ver", "appstat"]
    assert device.closed
    assert device.read_bytes <= _MAX_RECEIVE_BYTES + 1
    assert report["observations"][0]["output"] == "version"
    assert len(report["observations"][1]["output"]) <= 2048
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "processor-diagnostics-v1.schema.json").read_text())
    jsonschema.validate(report, schema)


_SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "processor-diagnostics-v1.schema.json").read_text())
_READS = {"ver": "version", "appstat": "running", "proginfo:1": "slot 1", "who": "operator", "taskstat": "tasks",
          "progcomments:1": "Program File: Example.dll"}
_LOG = "\r\n".join([
    "Error Log:",
    "  1. Notice: SHELL # 2026-01-01 00:00:01  # SSH connection opened",
    "  2. Notice: SimplSharpPro[App01] # 2026-01-01 00:00:02  # EXAMPLE started secret-value",
    "  3. Error: SimplSharpPro[App10] # 2026-01-01 00:00:03  # another slot",
    "  4. Error: CustomAppManager_1 # 2026-01-01 00:00:04  # exited",
    "     at Example.Run()",
    "  5. Notice: SimplSharpPro[App 1] # 2026-01-01 00:00:05  # heartbeat " + "X" * 2000,
])


def test_error_log_is_filtered_to_the_slot_paged_newest_first_and_redacted(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": _LOG}))
    report = _run(tmp_path, monkeypatch, factory, error_log=True, log_limit=2)
    log = report["error_log"]
    assert report["status"] == "complete" and factory.calls == 1
    assert factory.devices[0].sent == [*report["commands_planned"], "progcomments:1", "err all"]
    assert report["program"] == {"command": "progcomments:1", "status": "ok", "output": "Program File: Example.dll",
                                 "truncated": False}
    assert (log["status"], log["entries_read"], log["total_matching"], log["next_offset"]) == ("ok", 5, 3, 2)
    assert [entry["index"] for entry in log["entries"]] == [4, 5]
    assert log["entries"][0]["text"].endswith("exited\nat Example.Run()")
    assert log["entries"][1]["truncated"] and len(log["entries"][1]["text"]) == 1024
    jsonschema.validate(report, _SCHEMA)

    older = _run(tmp_path, monkeypatch, RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": _LOG})),
                 error_log=True, log_limit=2, log_offset=2)["error_log"]
    assert [entry["index"] for entry in older["entries"]] == [2] and older["next_offset"] is None
    assert "secret-value" not in str(older) and "[REDACTED]" in older["entries"][0]["text"]

    named = _run(tmp_path, monkeypatch, RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": _LOG})),
                 error_log=True, contains="HEARTBEAT")["error_log"]
    assert [entry["index"] for entry in named["entries"]] == [5]


def test_a_log_is_whole_only_when_the_reply_ends_with_the_count_line(tmp_path, monkeypatch):
    whole = _LOG + "\r\nTotal Errors Logged = 5\r\n\r\n"
    factory = RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": whole}))
    report = _run(tmp_path, monkeypatch, factory, error_log=True)
    assert (report["error_log"]["whole"], report["error_log"]["entries_read"]) == (True, 5)
    assert report["error_log"]["entries"][-1]["text"].endswith("X" * 20) and report["error_log"]["entries"][-1]["truncated"]
    assert error_log_entries("  1. Error: App # 2026-01-01 00:00:01  # exited\r\nTotal Errors Logged = 1\r\n") == [
        {"index": 1, "severity": "Error", "text": "App # 2026-01-01 00:00:01  # exited"}]
    jsonschema.validate(report, _SCHEMA)

    cut = "\r\n".join(_LOG.split("\r\n")[:6])
    factory = RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": cut}))
    report = _run(tmp_path, monkeypatch, factory, error_log=True)
    assert (report["error_log"]["whole"], report["error_log"]["entries_read"]) == (False, 4)
    jsonschema.validate(report, _SCHEMA)

    assert error_log_is_whole("  1. Notice: TLDM # 2026-01-01 00:00:01  # started\nTotal Msgs Logged = 1\n")
    assert not error_log_is_whole("Total Errors Logged = 2\n  1. Notice: TLDM # 2026-01-01 00:00:01  # started")
    assert not error_log_is_whole("  1. Error: App # 2026-01-01 00:00:01  # Total Errors Logged = 1 was printed")


def test_error_log_falls_back_to_the_plain_command_and_reports_an_unavailable_log(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": "Bad or Incomplete Command", "err": _LOG}))
    log = _run(tmp_path, monkeypatch, factory, error_log=True)["error_log"]
    assert (log["status"], log["command"], log["total_matching"]) == ("ok", "err", 3)

    factory = RecordingFactory(lambda: FakeDevice(responses={**_READS, "err all": "Bad Command", "err": "Bad Command"}))
    report = _run(tmp_path, monkeypatch, factory, error_log=True)
    assert report["status"] == "complete" and report["error_log"] == {"status": "unavailable", "command": "err"}
    jsonschema.validate(report, _SCHEMA)


def test_console_watch_reports_unprompted_lines_only(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses=dict(_READS)))

    def speak():
        while not factory.devices or len(factory.devices[0].sent) < 6:
            time.sleep(0.01)
        time.sleep(0.2)
        factory.devices[0].inject("\x01EXAMPLE heartbeat 1\x03")
        factory.devices[0].inject("another program")
        factory.devices[0].inject("EXAMPLE heartbeat 2 secret-value")

    thread = threading.Thread(target=speak, daemon=True)
    thread.start()
    report = _run(tmp_path, monkeypatch, factory, console_seconds=1, contains="example")
    thread.join(timeout=5)
    console = report["console"]
    assert report["status"] == "complete" and factory.devices[0].sent == [*report["commands_planned"], "progcomments:1"]
    assert console["lines_seen"] == 3 and console["lines_dropped"] == 0
    assert [line["text"] for line in console["lines"]] == ["EXAMPLE heartbeat 1", "EXAMPLE heartbeat 2 [REDACTED]"]
    jsonschema.validate(report, _SCHEMA)


@pytest.mark.parametrize("change", [
    {"log_limit": 0}, {"log_limit": 101}, {"log_offset": -1}, {"console_seconds": 31}, {"contains": "a\nb"},
    {"credential_file": "/nonexistent", "credential_ref": "env-dev:DIAGNOSTICS_TEST_SECRET"},
])
def test_log_options_are_bounded_before_any_connection(tmp_path, monkeypatch, change):
    factory = RecordingFactory(lambda: pytest.fail("connected"))
    with pytest.raises(ValueError):
        _run(tmp_path, monkeypatch, factory, **change)
    assert factory.calls == 0


def test_a_credential_file_supplies_the_user_and_password(tmp_path, monkeypatch):
    secret = tmp_path / "console.env"
    write_atomic(secret, b"CRESTRON_USER=bench\nCRESTRON_PASS=file-secret\n")
    factory = RecordingFactory(lambda: FakeDevice(responses={**_READS, "ver": "file-secret"}))
    report = _run(tmp_path, monkeypatch, factory, credential_ref=None, credential_file=secret)
    assert report["status"] == "complete" and "file-secret" not in str(report)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_a_credential_file_others_can_read_is_refused(tmp_path, monkeypatch):
    secret = tmp_path / "console.env"
    secret.write_text("CRESTRON_USER=bench\nCRESTRON_PASS=file-secret\n")
    secret.chmod(0o644)
    factory = RecordingFactory(lambda: FakeDevice(responses=_READS))
    with pytest.raises(ValueError, match="mode 0600"):
        _run(tmp_path, monkeypatch, factory, credential_ref=None, credential_file=secret)
    assert not factory.devices


def test_a_simplsharp_slot_without_proginfo_still_gives_its_program_and_log(tmp_path, monkeypatch):
    factory = RecordingFactory(lambda: FakeDevice(responses={
        **_READS, "proginfo:1": "ERROR: Bad or Incomplete Command", "err all": _LOG}))
    report = _run(tmp_path, monkeypatch, factory, error_log=True)
    assert (report["status"], report["failure"]) == ("incomplete", "command_unavailable")
    assert factory.devices[0].sent == ["ver", "appstat", "proginfo:1", "progcomments:1", "err all"]
    assert report["program"]["status"] == "ok" and report["error_log"]["total_matching"] == 3
    jsonschema.validate(report, _SCHEMA)
