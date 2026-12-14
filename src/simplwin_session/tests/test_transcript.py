from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_session import transcript as tr

TARGET = tr.TargetKey("192.0.2.100", 22)


def build(**kwargs) -> tr.Transcript:
    kwargs.setdefault("operation", "checkpoint")
    kwargs.setdefault("session_id", "0123456789abcdef")
    return tr.Transcript(TARGET, **kwargs)


def test_a_transcript_declares_its_schema_and_binds_target_and_operation(tmp_path: Path):
    transcript = build(purpose="slot-1 verify")
    transcript.record_command(command="ver", response="MC4", status="ok", duration_ms=12)
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")
    assert path.read_bytes() == transcript.canonical_bytes()
    assert path.with_suffix(".jsonl.sha256").read_bytes() == (
        transcript.content_sha256() + "\n"
    ).encode("ascii")

    verified = tr.replay(path)
    assert verified.header["schema"] == tr.SCHEMA == "simplwin.session-transcript/v1"
    assert verified.target == TARGET
    assert verified.operation == "checkpoint"
    assert verified.header["session_id"] == "0123456789abcdef"
    assert verified.header["purpose"] == "slot-1 verify"
    assert [c["command"] for c in verified.commands()] == ["ver"]


def test_replay_verifies_the_content_digest_before_trusting_a_field(tmp_path: Path):
    transcript = build()
    transcript.record_command(command="ver", response="MC4", status="ok", duration_ms=1)
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    assert tr.replay(path).content_sha256 == transcript.content_sha256()

    path.write_text(
        path.read_text().replace('"response": "MC4"', '"response": "MC5"')
    )
    with pytest.raises(tr.TranscriptError, match="digest mismatch"):
        tr.replay(path)


def test_replay_refuses_a_transcript_with_no_digest_sidecar(tmp_path: Path):
    path = tmp_path / "orphan.jsonl"
    path.write_text('{"seq": 0, "kind": "session_open"}\n')
    with pytest.raises(tr.TranscriptError, match="digest sidecar"):
        tr.replay(path)


def test_replay_refuses_an_unknown_schema_version(tmp_path: Path):
    transcript = build()
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")
    events = [json.loads(line) for line in path.read_text().splitlines()]
    events[0]["schema"] = "simplwin.session-transcript/v99"
    _rewrite(path, events)
    with pytest.raises(tr.TranscriptError, match="declares schema"):
        tr.replay(path)


def test_replay_refuses_a_transcript_whose_order_was_rearranged(tmp_path: Path):
    transcript = build()
    for index in range(3):
        transcript.record_command(
            command=f"c{index}", response="", status="ok", duration_ms=1
        )
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    events = [json.loads(line) for line in path.read_text().splitlines()]
    events[1], events[2] = events[2], events[1]
    _rewrite(path, events)
    with pytest.raises(tr.TranscriptError, match="not dense and ordered"):
        tr.replay(path)


def test_replay_refuses_a_transcript_whose_clock_goes_backwards(tmp_path: Path):
    transcript = build()
    transcript.record_command(command="ver", response="", status="ok", duration_ms=1)
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    events = [json.loads(line) for line in path.read_text().splitlines()]
    events[0]["elapsed_ms"] = 500
    events[1]["elapsed_ms"] = 10
    _rewrite(path, events)
    with pytest.raises(tr.TranscriptError, match="backwards in time"):
        tr.replay(path)


def test_a_secret_is_redacted_before_it_can_reach_the_event_list(tmp_path: Path):
    redactor = tr.Redactor()
    redactor.add("NDPLY_PASSWORD", "hunter2-not-in-transcript")
    transcript = build(redactor=redactor)
    transcript.record_command(
        command="login hunter2-not-in-transcript",
        response="welcome hunter2-not-in-transcript",
        status="ok",
        duration_ms=3,
    )
    transcript.record_close(lease_released=True)

    raw = json.dumps(transcript.events)
    assert "hunter2-not-in-transcript" not in raw
    assert "<<redacted:NDPLY_PASSWORD>>" in raw

    path = transcript.write(tmp_path / "session.jsonl")
    assert "hunter2-not-in-transcript" not in path.read_text()
    assert tr.replay(path).header["redacted_names"] == ["NDPLY_PASSWORD"]


def test_redacting_a_too_short_value_is_refused_rather_than_corrupting_evidence():
    redactor = tr.Redactor()
    with pytest.raises(tr.TranscriptError, match="under four characters"):
        redactor.add("PIN", "ab")
    redactor.add("EMPTY", None)
    assert redactor.names == []


def test_an_over_long_payload_is_truncated_explicitly(tmp_path: Path):
    transcript = build(payload_limit=128)
    transcript.record_command(
        command="help all", response="x" * 5000, status="ok", duration_ms=9
    )
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    command = tr.replay(path).commands()[0]
    assert len(command["response"]) == 128
    assert command["response_truncated"] == {"kept_bytes": 128, "dropped_bytes": 4872}


def test_exhausting_the_event_cap_is_reported_not_silently_swallowed(tmp_path: Path):
    transcript = build(event_limit=5)
    for index in range(20):
        transcript.record_event(f"line-{index}")
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    verified = tr.replay(path)
    assert len(verified.events()) == 4
    truncation = verified.of_kind("truncation")
    assert truncation and truncation[0]["dropped_events"] == 16
    assert truncation[0]["event_limit"] == 5


def test_replay_grades_expected_responses_offline_and_in_order(tmp_path: Path):
    transcript = build()
    transcript.record_command(
        command="progreset -p:1", response="Program 01 stopped", status="ok", duration_ms=40
    )
    transcript.record_command(
        command="proginfo", response="Program File: Main.lpz", status="ok", duration_ms=30
    )
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")
    verified = tr.replay(path)

    assert verified.verify_expected(
        [
            tr.Expectation("progreset -p:1", contains="stopped"),
            tr.Expectation("proginfo", contains="Main.lpz"),
        ]
    ) == []

    out_of_order = verified.verify_expected(
        [tr.Expectation("proginfo"), tr.Expectation("progreset -p:1")]
    )
    assert out_of_order == ["command 'progreset -p:1' not found in order"]

    wrong_content = verified.verify_expected(
        [tr.Expectation("proginfo", contains="Other.lpz")]
    )
    assert wrong_content == ["command 'proginfo' response does not contain 'Other.lpz'"]


def test_replay_grades_a_status_a_report_field_would_have_hidden(tmp_path: Path):
    transcript = build()
    transcript.record_command(
        command="progreset -p:1", response="", status="timeout", duration_ms=8000
    )
    transcript.record_close(lease_released=True)
    verified = tr.replay(transcript.write(tmp_path / "session.jsonl"))
    assert verified.verify_expected([tr.Expectation("progreset -p:1")]) == [
        "command 'progreset -p:1' status 'timeout' != expected 'ok'"
    ]


def test_replay_is_deterministic_across_repeated_reads(tmp_path: Path):
    transcript = build()
    transcript.record_command(command="ver", response="MC4", status="ok", duration_ms=1)
    transcript.record_event("0000000B:1=1", channel="signal")
    transcript.record_reconnect(generation=1, reason="dropped")
    transcript.record_close(lease_released=True)
    path = transcript.write(tmp_path / "session.jsonl")

    first, second = tr.replay(path), tr.replay(path)
    assert first == second
    assert [r["kind"] for r in first.records] == [
        "command",
        "event",
        "reconnect",
        "session_close",
    ]


def _rewrite(path: Path, events: list[dict]) -> None:
    import hashlib

    body = ("\n".join(json.dumps(e, sort_keys=True, ensure_ascii=False) for e in events) + "\n")
    path.write_bytes(body.encode("utf-8"))
    path.with_name(path.name + ".sha256").write_text(
        hashlib.sha256(body.encode("utf-8")).hexdigest() + "\n"
    )
