from __future__ import annotations

import json
import stat
from types import SimpleNamespace

import pytest

from simplwin_home import cli, log_watch, logs
from simplwin_home.log_fetch import fetch_logs
from simplwin_home.logs import HomeLogError, build_query, read_saved
from simplwin_home.tests.test_logs import DAY, NOW, SECRET, FakeSftp, Transport, body, fetch, line
from simplwin_home.tests.test_trace import ATTEMPT, CONDITION, EXECUTED, PROMPT, STATE
from simplwin_session import transports

NAME = "2026-01-02.log"


def events(*messages):
    return body(*(line("15:00:01", message) for message in messages))


def simulate(monkeypatch, sftp, changes):
    ticks = iter(changes)
    now = 0.0

    def advance(expired, seconds):
        nonlocal now
        assert 0 < seconds <= 1 and not expired.is_set()
        now += seconds
        action = next(ticks)
        if callable(action):
            action(sftp)
        else:
            sftp.files[NAME] += action

    monkeypatch.setattr(log_watch, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(log_watch, "_pause", advance)


def test_watch_stream_and_retained_capture_agree_on_split_and_repeated_events(tmp_path, monkeypatch):
    before = body(*DAY)
    first = events(STATE.replace("Study", "Café"))
    split = first.index(b"\xc3") + 1
    tail = events(ATTEMPT + PROMPT, EXECUTED)
    sftp = FakeSftp({NAME: before, "Log-2026-01-01.bac": before})
    simulate(monkeypatch, sftp, [first[:split], first[split:] + first, b"", tail])
    emitted = []
    capture = tmp_path / "watch"
    query = build_query(trace_details=True)
    report = fetch(tmp_path, sftp, query=query, capture=capture, watch_seconds=4, emit=emitted.append)
    assert report["complete_read"] and report["total_matches"] == 4
    assert emitted[0] == {"type": "ready", "file": NAME, "start_byte": len(before), "seconds": 4}
    assert [item["record"] for item in emitted[1:]] == report["records"]
    assert [r["line"] for r in report["records"]] == [1, 2, 3, 4]
    assert [r["observed_after_ms"] for r in report["records"]] == [2000, 2000, 4000, 4000]
    assert report["records"][0]["fields"]["room"] == "Café"
    assert report["records"][2]["fields"]["source_argument"] == "4711"
    assert "source_argument" not in report["records"][3]["fields"]
    assert report["watch"]["end_byte"] == len(before + first + first + tail)
    assert report["watch"]["complete_lines"] == 4 and report["watch"]["batches"] == 2
    assert report["watch"]["first_lines_after_ms"] == 2000 and report["watch"]["last_lines_after_ms"] == 4000
    assert sftp.opened == [NAME] * 5 and sftp.listed == 2
    assert "Sunset" not in (capture / NAME).read_text()
    replay = read_saved([capture], query, now=NOW)
    assert replay["records"] == report["records"] and replay["watch"] == report["watch"]
    plain = read_saved([capture], build_query(kinds=["trace"]), now=NOW)
    assert "Café" not in str(plain) and "4711" not in str(plain)
    assert read_saved([capture], build_query(), list_only=True, now=NOW)["watch"] == report["watch"]
    page = read_saved([capture], build_query(offset=1, limit=1), now=NOW, file_name=NAME)
    assert page["watch"] == report["watch"] and len(page["lines"]) == 1 and "Café" in page["lines"][0]


def test_old_fragments_and_partial_end_never_enter_the_capture(tmp_path, monkeypatch):
    existing = events(STATE).rstrip()
    sftp = FakeSftp({NAME: existing})
    simulate(monkeypatch, sftp, [b"stale", b"\r\n" + events(CONDITION) + events(EXECUTED).rstrip()])
    query = build_query(kinds=["trace"])
    capture = tmp_path / "watch"
    report = fetch(tmp_path, sftp, query=query, capture=capture, watch_seconds=2)
    assert report["watch"]["partial_start"] and not report["complete_read"]
    assert report["files"][0]["partial_final_line"]
    assert report["matched_by_kind"] == {"condition": 1}
    assert all(word not in (capture / NAME).read_text() for word in ("Study", "stale", "Executed"))
    replay = read_saved([capture], query, now=NOW)
    assert not replay["complete_read"] and replay["records"] == report["records"]


def test_empty_file_and_quiet_watch_have_no_history(tmp_path, monkeypatch):
    for prior in (b"", events(CONDITION)):
        sftp = FakeSftp({NAME: prior})
        simulate(monkeypatch, sftp, [b"", b""])
        report = fetch(tmp_path, sftp, watch_seconds=2, query=build_query(trace_details=True))
        assert report["total_matches"] == 0 and report["watch"]["polls"] == 2
        assert report["watch"]["start_byte"] == report["watch"]["end_byte"] == len(prior)
        assert report["watch"]["batches"] == 0 and report["watch"]["first_lines_after_ms"] is None
        assert report["watch"]["appended_bytes"] == 0 and report["watch"]["complete_lines"] == 0
        assert "quiet file" in report["watch"]["time_basis"]
        assert report["last_event"] is None


@pytest.mark.parametrize("bad", [
    "shrink", "replace", "rotate", "symlink", "directory", "short", "lost", "oversize", "timeout",
])
def test_an_uncertain_watch_stops_on_the_first_fault_and_never_reconnects(tmp_path, monkeypatch, bad):
    def fault(sftp):
        if bad == "shrink":
            sftp.files[NAME] = b""
        if bad == "replace":
            sftp.files[NAME] = sftp.files[NAME].replace(b"Study", b"Other")
        if bad == "rotate":
            sftp.files["Log-2026-01-02.bac"] = sftp.files.pop(NAME)
        if bad == "symlink":
            sftp.modes[NAME] = stat.S_IFLNK
        if bad == "directory":
            sftp.directory_mode = stat.S_IFLNK
        if bad == "timeout":
            sftp.failure = TimeoutError(SECRET)
        if bad == "short":
            sftp.short = True
        if bad == "lost":
            sftp.failure = RuntimeError(SECRET)
        if bad == "oversize":
            sftp.files[NAME] += b"x" * (logs.MAX_WATCH_BYTES + 1)

    sftp = FakeSftp({NAME: events(STATE)})
    simulate(monkeypatch, sftp, [fault])
    client = Transport(sftp)
    attempts = []
    capture = tmp_path / "watch"
    code = {
        "lost": "LOG-TRANSPORT-FAILED", "oversize": "LOG-RANGE-TOO-LARGE", "symlink": "LOG-FILE-UNSAFE",
        "directory": "LOG-DIRECTORY-UNSAFE", "timeout": "LOG-READ-TIMEOUT",
    }.get(bad, "LOG-WATCH-GAP")
    with pytest.raises(HomeLogError, match=code) as exc:
        fetch_logs(host="192.0.2.10", port=22, factory=lambda: attempts.append(1) or client, query=build_query(),
                   lease_dir=tmp_path / "lease", watch_seconds=4, capture=capture)
    assert attempts == [1] and client.closed and not capture.exists() and SECRET not in str(exc.value)


@pytest.mark.parametrize("seconds", [0, -1, True, 1.0, 61, "2"])
def test_watch_limit_is_checked_before_login(tmp_path, seconds):
    with pytest.raises(HomeLogError, match="LOG-QUERY-INVALID"):
        fetch_logs(host="192.0.2.10", port=22, factory=lambda: pytest.fail("logged in"),
                   query=build_query(), lease_dir=tmp_path, watch_seconds=seconds)


def test_query_incompatible_with_a_watch_never_logs_in(tmp_path):
    for query in ({"dates": ["2026-01-02"]}, {"since": "10:00"}, {"newest_first": True}, {"offset": 1},
                  {"console": True}):
        with pytest.raises(HomeLogError, match="LOG-QUERY-INVALID"):
            fetch_logs(host="192.0.2.10", port=22, factory=lambda: pytest.fail("logged in"),
                       query=build_query(**query), lease_dir=tmp_path, watch_seconds=4)
    for options in ({"watch_seconds": 1, "list_only": True}, {"watch_seconds": 3, "deadline_seconds": 3},
                    {"emit": print}):
        with pytest.raises(HomeLogError, match="LOG-QUERY-INVALID"):
            fetch_logs(host="192.0.2.10", port=22, factory=lambda: pytest.fail("logged in"),
                       query=build_query(), lease_dir=tmp_path, **options)


def test_cli_stream_respects_the_page_limit_and_keeps_redacted_followup(tmp_path, monkeypatch, capsys):
    sftp = FakeSftp({NAME: body(*DAY)})
    simulate(monkeypatch, sftp, [events(CONDITION), events(STATE, STATE.replace("Study", SECRET))])
    known = tmp_path / "known_hosts"
    known.write_text("synthetic pin\n")
    monkeypatch.setattr(transports, "validated_sftp_factory", lambda *a, **kw: lambda: Transport(sftp))
    monkeypatch.setenv("SYNTHETIC_HOME_PASS", SECRET)
    capture = tmp_path / "watch"
    assert cli.main([
        "log-fetch", "--host", "192.0.2.10", "--known-hosts", str(known), "--username", "operator",
        "--credential-ref", "env-dev:SYNTHETIC_HOME_PASS", "--watch-seconds", "2", "--stream", "--trace-details",
        "--limit", "1", "--output", str(capture), "--lease-dir", str(tmp_path / "leases"),
    ]) == 0
    raw = capsys.readouterr().out
    ready, record, summary = map(json.loads, raw.splitlines())
    assert [part["type"] for part in (ready, record, summary)] == ["ready", "record", "summary"]
    assert record["record"]["kind"] == "condition"
    result = summary["report"]
    assert result["total_matches"] == 2 and result["next_offset"] == 1 and "records" not in result
    assert result["trace"]["unclassified_matches"] == 1
    assert SECRET not in raw + (capture / NAME).read_text()
    page = read_saved([capture], build_query(offset=1, kinds=["trace"]), now=NOW)
    assert page["records"][0]["kind"] == "room-dnd"


def test_watch_metadata_cannot_claim_invented_line_times(tmp_path, monkeypatch):
    sftp = FakeSftp({NAME: b""})
    simulate(monkeypatch, sftp, [events(STATE), events(CONDITION)])
    capture = tmp_path / "watch"
    fetch(tmp_path, sftp, watch_seconds=2, capture=capture)
    path = capture / logs.CAPTURE_FILE
    original = json.loads(path.read_text())
    for samples in ([[1, 9999], [2, 2000]], [[3, 2000]], [["bad", 2000]], [[1, 2000]], [],
                    [[1, 2000], [2, 2001]], [[2, 600001]], [[2, 2000, 7]], [[True, 2000]]):
        original["watch"]["samples"] = samples
        path.write_text(json.dumps(original))
        with pytest.raises(HomeLogError, match="LOG-CAPTURE-INVALID"):
            read_saved([capture], build_query(), now=NOW)


def test_watch_pages_match_stream_through_a_large_multi_batch_append(tmp_path, monkeypatch):
    capture = tmp_path / "burst"
    wide = STATE.replace("Study", "Ä" * 99)
    burst = events(*[wide] * 100)
    sftp = FakeSftp({NAME: events(STATE)})
    simulate(monkeypatch, sftp, [events(STATE, CONDITION), burst, burst])
    sent = []
    query = build_query(trace_details=True, limit=200)
    report = fetch(tmp_path, sftp, query=query, watch_seconds=3, emit=sent.append, capture=capture)
    assert report["total_matches"] == 202 and 2 < report["returned"] < 100
    assert [packet["record"] for packet in sent[1:]] == report["records"]
    assert len(json.dumps(report["records"])) <= logs.MAX_PAGE_BYTES
    rows = report["records"].copy()
    while report["next_offset"] is not None:
        report = read_saved([capture], build_query(trace_details=True, offset=report["next_offset"]), now=NOW)
        rows.extend(report["records"])
    assert [row["line"] for row in rows] == list(range(1, 203))
    assert [row["observed_after_ms"] for row in rows] == [1000] * 2 + [2000] * 100 + [3000] * 100


def test_watch_protects_credentials_split_across_reads_before_stream_or_storage(tmp_path, monkeypatch):
    sftp = FakeSftp({NAME: b""})
    capture = tmp_path / "redacted"
    raw = events(STATE.replace("Study", SECRET[:4] + "\0" + SECRET[4:]))
    split = raw.index(SECRET[:4].encode()) + 3
    simulate(monkeypatch, sftp, [raw[:split], raw[split:]])
    sent = []
    report = fetch(tmp_path, sftp, query=build_query(trace_details=True), watch_seconds=2,
                   emit=sent.append, capture=capture)
    assert report["total_matches"] == 0 and len(sent) == 1
    assert SECRET not in str(report) + str(sent) + (capture / NAME).read_text()
    assert report["redacted_unclassified_lines"] == 1
