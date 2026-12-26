from __future__ import annotations

import errno
import json
import os
import secrets
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from simplwin_home import cli, logs
from simplwin_home.log_fetch import fetch_logs
from simplwin_home.logs import HomeLogError, build_query, read_saved
from simplwin_session import transports
from simplwin_session.connection import SessionAuthenticationRefused, SessionConnectionFailed
from simplwin_session.transports import HostKeyRequired

NOW = 1_800_000_000.0
SECRET = secrets.token_hex(12)


def line(time: str, message: str, level: str = "Information") -> str:
    return f"L:01 [{time}]: Visible|{level}| {message}"


DAY = [
    line("18:03:22", "ScheduledEvents: SubscribeToTime timeInMinutes=1100 eventId=7"),
    line("18:20:00", "ScheduledEvent|7|Sunset|Unassigned|EventTriggered"),
    line("18:20:01", "Keypad|Device|ButtonChangedEvent|4|Entry|Hall|2|Pressed"),
    line("18:20:02", "Keypad|Device|ButtonChangedEvent|4|Entry|Hall|2|Tapped"),
    line("18:20:03", "Keypad|Device|ButtonChangedEvent|4|Entry|Hall|2|Released"),
    line("18:20:04", "Starting to execute macro  'Evening' with 2 step(s)"),
    line("18:20:05", "Executing sequence step operation - 'Recall' on 'Hall - Warm'"),
    line("18:20:06", "Lights|Scene|SceneChangedEvent|3|Warm|Hall|SceneRecalled"),
    line("18:20:07", "Load did not answer", "Error"),
    line("18:20:08", "Unrelated housekeeping"),
]


def body(*lines: str) -> bytes:
    return "".join(item + "\r\n" for item in lines).encode()


def folder(tmp_path: Path, **files: bytes) -> Path:
    root = tmp_path / "saved"
    root.mkdir()
    for name, data in files.items():
        (root / name).write_bytes(data)
    return root


def saved(tmp_path: Path, files: dict[str, bytes], **query):
    return read_saved([folder(tmp_path, **files)], build_query(**query), now=NOW)


def code(expected: str, call) -> HomeLogError:
    with pytest.raises(HomeLogError) as refused:
        call()
    assert refused.value.code == expected
    return refused.value


def test_each_record_kind_keeps_registration_apart_from_firing(tmp_path):
    report = saved(tmp_path, {"2026-12-21.log": body(*DAY)})
    assert [item["kind"] for item in report["records"]] == [
        "schedule-registered", "schedule-fired", "button", "button", "button",
        "macro", "macro-step", "scene-recall", "error",
    ]
    fields = [item["fields"] for item in report["records"]]
    assert fields[0] == {"time_in_minutes": 1100, "event_id": 7}
    assert fields[1] == {"event_id": 7, "name": "Sunset", "detail": "Unassigned", "state": "EventTriggered"}
    assert [item["action"] for item in fields[2:5]] == ["Pressed", "Tapped", "Released"]
    assert fields[5] == {"name": "Evening", "steps": 2}
    assert fields[6] == {"operation": "Recall", "target": "Hall - Warm"}
    assert fields[7] == {"scene_id": "3", "scene": "Warm", "room": "Hall"}
    assert report["device_motion"] == "not-observed"
    assert report["total_matches"] == 9 and not report["truncated"] and report["complete_read"]
    assert report["last_event"] == "2026-12-21T18:20:08"
    assert report["files"][0]["age_seconds"] is not None


def test_kind_text_limit_offset_and_order(tmp_path):
    root = folder(tmp_path, **{"2026-12-21.log": body(*DAY)})

    def read(**query):
        return read_saved([root], build_query(**query), now=NOW)

    page = read(kinds=["button"], limit=2)
    assert (page["total_matches"], page["returned"], page["truncated"], page["next_offset"]) == (3, 2, True, 2)
    rest = read(kinds=["button"], limit=2, offset=page["next_offset"])
    assert [item["fields"]["action"] for item in rest["records"]] == ["Released"]
    assert rest["next_offset"] is None
    latest = read(newest_first=True, limit=2, offset=1)
    assert [item["kind"] for item in latest["records"]] == ["scene-recall", "macro-step"]
    assert read(contains="SUNSET")["total_matches"] == 1
    assert read(kinds=["other"])["records"][0]["text"] == "Unrelated housekeeping"
    nothing = read(contains="no such text")
    assert (nothing["total_matches"], nothing["records"], nothing["truncated"]) == (0, [], False)


def test_general_messages_and_like_named_scenes_preserve_distinct_evidence(tmp_path):
    prefix = "System|NA|GeneralMessage|"
    events = [
        prefix + "ScheduledEvents: SubscribeToTime timeInMinutes=1080 eventId=29",
        prefix + "Starting to execute macro 'Evening' with 1 step(s)",
        prefix + "Executing sequence step operation - 'Recall' on 'Hall - Evening'",
        "Lights|Scene|SceneChangedEvent|45|Evening|Hall|SceneRecalled",
        "Lights|Scene|SceneChangedEvent|46|Evening|Kitchen|SceneRecalled",
        "Other|Device|Message|" + prefix + "Starting to execute macro 'Wrong' with 1 step(s)",
    ]
    payload = body(*(f"L:01 [18:00:00]: NotUserVisible|Information|{event}" for event in events))
    report = saved(tmp_path, {"Log-2026-12-21.bac": payload})
    assert report["matched_by_kind"] == {"schedule-registered": 1, "macro": 1, "macro-step": 1, "scene-recall": 2}
    assert [record["fields"]["scene_id"] for record in report["records"][-2:]] == ["45", "46"]
    assert report["records"][2]["fields"]["target"] == "Hall - Evening"


def test_runtime_envelopes_keep_trigger_start_step_and_finish_separate(tmp_path):
    runtime = "System|RuntimeSubsystem|GeneralMessage|"
    messages = [
        "System|Event|ScheduledEvent|17|Dusk|Unassigned|EventTriggered",
        runtime + "Starting to execute macro 'Evening' with 1 step(s).",
        runtime + "Executing sequence step operation - 'Recall' on 'Evening'",
        "Shades|Scene|SceneChangedEvent|8|Evening|Study|SceneRecalled",
        runtime + "Finished executing macro 'Evening' with 1 step(s).",
        runtime + "Starting to execute macro   with 0 step(s).",
        runtime + "Finished executing macro   with 0 step(s).",
    ]
    data = body(*(line("18:00:00", msg) for msg in messages))
    report = saved(tmp_path, {"2026-01-02.log": data})
    records = report["records"]
    assert [r["kind"] for r in records] == [
        "schedule-fired", "macro", "macro-step", "scene-recall", "macro-finished", "macro", "macro-finished",
    ]
    assert records[0]["fields"]["event_id"] == 17
    assert records[1]["fields"] == records[4]["fields"] == {"name": "Evening", "steps": 1}
    assert records[2]["fields"] == {"operation": "Recall", "target": "Evening"}
    assert records[3]["fields"] == {"scene_id": "8", "scene": "Evening", "room": "Study", "subsystem": "Shades"}
    assert records[5]["fields"] == records[6]["fields"] == {"name": None, "steps": 0}


def test_runtime_envelopes_reject_unrelated_embedded_records(tmp_path):
    runtime = "System|RuntimeSubsystem|GeneralMessage|"
    event = "ScheduledEvent|17|Dusk|Unassigned|EventTriggered"
    messages = [
        "System|Event|Message|" + event, runtime + event, "Other|" + runtime + "Starting to execute macro   with 1 step(s).",
        "System|Event|Keypad|Device|ButtonChangedEvent|4|Entry|Hall|2|Pressed",
        runtime + "Finished executing macro 'Evening' with 1 step(s). extra",
        "Blinds|Scene|SceneChangedEvent|8|Evening|Study|SceneRecalled",
    ]
    data = body(*(line("18:00:00", msg) for msg in messages))
    report = saved(tmp_path, {"2026-01-02.log": data}, kinds=logs.KINDS)
    assert report["matched_by_kind"] == {"other": len(messages)}


def test_system_info_prefix_and_signed_registrations_preserve_line_evidence(tmp_path):
    system = "System|NA|GeneralMessage|"
    clock = "[ 17] [Clock       ] [INFO]    "
    worker = "[12345] [Worker ~Test] [INFO]    "
    registration = "ScheduledEvents: SubscribeToTime timeInMinutes=1020 eventId="
    messages = [
        system + clock + registration + "73",
        system + worker + registration + "-7",
        registration + "-8",
        system + clock + "Starting to execute macro  'Dusk' with 1 step(s)",
        system + worker + "Executing sequence step operation - 'Recall' on 'Den - Warm'",
        "ScheduledEvent|73|Dusk|Unassigned|EventTriggered",
    ]
    payload = body(*(line("17:00:00", message) for message in messages))
    report = saved(tmp_path, {"2026-12-21.log": payload})
    records = report["records"]
    assert [r["kind"] for r in records] == [
        "schedule-registered", "schedule-registered", "schedule-registered",
        "macro", "macro-step", "schedule-fired",
    ]
    assert [r["fields"] for r in records[:3]] == [
        {"time_in_minutes": 1020, "event_id": event_id} for event_id in (73, -7, -8)
    ]
    assert records[1]["line"] == 2 and records[1]["text"] == messages[1]
    assert records[3]["fields"]["name"] == "Dusk"
    assert records[4]["fields"]["target"] == "Den - Warm"


def test_diagnostic_prefix_cannot_turn_embedded_text_into_an_event(tmp_path):
    system = "System|NA|GeneralMessage|"
    prefix = "[ 17] [Clock       ] [INFO]    "
    event = "ScheduledEvents: SubscribeToTime timeInMinutes=1020 eventId=73"
    messages = [
        "Other|Device|Message|" + prefix + event,
        system + "reported: " + prefix + event,
        system + prefix + "ignored " + event,
        system + prefix.replace("Clock", "Clock|Device") + event,
        system + prefix.replace("INFO", "UNKNOWN") + event,
        system + prefix + event + " extra",
    ]
    data = body(*(line("17:00:00", m) for m in messages), line("17:00:00", system + prefix + event, "Error"))
    report = saved(tmp_path, {"2026-12-21.log": data}, kinds=logs.KINDS)
    assert report["matched_by_kind"] == {"other": len(messages), "error": 1}


def test_large_records_fit_byte_bounded_pages_without_skipping_matches(tmp_path):
    payload = body(*(line("18:00:00", str(i) + "界" * 700, "Error") for i in range(80)))
    root = folder(tmp_path, **{"2026-12-21.log": payload})
    offset, numbers = 0, []
    while offset is not None:
        report = read_saved([root], build_query(limit=200, newest_first=True, offset=offset), now=NOW)
        assert len(json.dumps(report["records"])) <= logs.MAX_PAGE_BYTES
        assert report["total_matches"] == 80 and report["returned"] > 0
        numbers.extend(record["line"] for record in report["records"])
        offset = report["next_offset"]
    assert numbers == list(range(80, 0, -1))


def test_missing_day_and_midnight_windows(tmp_path):
    root = folder(tmp_path, **{
        "Log-2026-12-20.bac": body(line("23:59:50", "a late failure", "Error")),
        "2026-12-22.log": body(line("00:00:10", "an early failure", "Error")),
    })

    def read(**query):
        return read_saved([root], build_query(**query), now=NOW)

    report = read(from_date="2026-12-20", to_date="2026-12-22")
    assert report["missing_dates"] == ["2026-12-21"] and report["total_matches"] == 2
    assert not report["complete_read"]
    assert read(newest_first=True, limit=1)["records"] == report["records"][-1:]
    assert read(newest_first=True, offset=1)["records"] == report["records"][:1]
    window = read(since="2026-12-20T23:59", until="2026-12-22T00:00:10")
    assert [item["date"] for item in window["records"]] == ["2026-12-20", "2026-12-22"]
    assert read(dates=["2026-12-19"])["missing_dates"] == ["2026-12-19"]
    assert read(today=True)["selected_dates"] == ["2026-12-22"]
    code("LOG-TIME-AMBIGUOUS", lambda: build_query(since="23:00", until="01:00"))


def test_clock_running_backwards_refuses_a_time_window(tmp_path):
    root = folder(tmp_path, **{"2026-11-01.log": body(line("01:59:00", "one", "Error"), line("01:00:00", "two", "Error"))})
    report = read_saved([root], build_query(), now=NOW)
    assert report["clock_steps"] == [{"file": "2026-11-01.log", "line": 2, "from": "01:59:00", "to": "01:00:00"}]
    reverse = read_saved([root], build_query(newest_first=True), now=NOW)
    assert reverse["clock_steps"] == report["clock_steps"]
    assert reverse["last_event"] == report["last_event"] == "2026-11-01T01:00:00"
    code("LOG-TIME-AMBIGUOUS", lambda: read_saved([root], build_query(since="01:30"), now=NOW))


def test_archive_rollover_dates_the_tail_without_moving_its_source_lines(tmp_path):
    archive = "Log-2026-12-31.bac"
    live = "2027-01-01.log"
    capture = tmp_path / "capture"
    sftp = FakeSftp({
        archive: body(
            line("00:00:08", "early", "Error"),
            line("17:42:16", "Keypad|Device|ButtonChangedEvent|4|Entry|Hall|2|Pressed"),
            line("23:59:35", "late", "Error"), "continuation",
            line("00:00:01", "one", "Error"), line("00:00:04", "two", "Error"),
        ),
        live: body(line("00:00:05", "three", "Error")),
    })
    window = {"since": "2026-12-31T23:59", "until": "2027-01-01T00:00:05"}
    report = fetch(tmp_path, sftp, query=build_query(**window), capture=capture)

    def replay(**query):
        return read_saved([capture], build_query(**query), now=NOW)

    assert sftp.opened == [archive, live]
    assert not report["clock_steps"]
    assert report["archive_rollovers"] == [{"file": archive, "line": 5, "date": "2027-01-01"}]
    assert [(r["date"], r["file"], r["line"]) for r in report["records"]] == [
        ("2026-12-31", archive, 3), ("2027-01-01", archive, 5),
        ("2027-01-01", archive, 6), ("2027-01-01", live, 1),
    ]
    reverse = replay(**window, newest_first=True, limit=2, offset=1)
    assert reverse["records"] == report["records"][2:0:-1]
    assert reverse["archive_rollovers"] == report["archive_rollovers"]
    assert reverse["last_event"] == "2027-01-01T00:00:05"
    first = {"dates": ["2026-12-31"]}
    assert replay(**first, since="17:42", until="17:44")["matched_by_kind"] == {"button": 1}
    assert replay(**first, since="00:00", until="00:00")["total_matches"] == 1
    assert replay(since="00:00", until="00:00")["total_matches"] == 4
    assert replay(until="2026-12-31T23:59")["total_matches"] == 3
    page = read_saved([capture], build_query(offset=4), now=NOW, file_name=archive)
    assert page["total_lines"] == 6 and len(page["lines"]) == 2


def test_archive_can_rotate_after_two_quiet_minutes(tmp_path):
    name = "Log-2026-12-22.bac"
    root = folder(tmp_path, **{name: body(
        line("23:58:07", "late", "Error"),
        line("00:00:07", "one", "Error"),
        line("00:00:08", "two", "Error"),
    )})
    report = read_saved([root], build_query(since="23:00", until="23:59"), now=NOW)
    assert [r["line"] for r in report["records"]] == [1]
    assert report["archive_rollovers"] == [{"file": name, "line": 2, "date": "2026-12-23"}]
    assert not report["clock_steps"]
    reverse = read_saved([root], build_query(since="00:00", until="00:00", newest_first=True), now=NOW)
    assert [(r["line"], r["date"]) for r in reverse["records"]] == [(3, "2026-12-23"), (2, "2026-12-23")]


@pytest.mark.parametrize(("name", "times"), [
    ("Log-2026-12-21.bac", ["23:58:06", "00:00:07"]),
    ("Log-2026-12-21.bac", ["23:57:00", "23:60:00", "00:00:07"]),
    ("2026-12-21.log", ["23:59:40", "00:00:05"]),
    ("Log-2026-12-21.bac", ["23:59:40", "00:00:05", "00:04:00"]),
    ("Log-2026-12-21.bac", ["23:59:40", "00:00:05", "00:00:01"]),
    ("Log-2026-12-21.bac", ["23:17:00", "00:00:05"]),
    ("Log-2026-12-21.bac", ["01:59:00", "01:00:00", "23:59:55", "00:00:04"]),
    ("Log-9999-12-31.bac", ["23:59:40", "00:00:05"]),
])
def test_a_midnight_like_clock_step_still_refuses_ambiguous_windows(tmp_path, name, times):
    path = folder(tmp_path, **{name: body(*(line(t, "message", "Error") for t in times))})
    assert read_saved([path], build_query(), now=NOW)["clock_steps"]
    for newest in (True, False):
        query = build_query(since="17:42", newest_first=newest)
        code("LOG-TIME-AMBIGUOUS", lambda: read_saved([path], query, now=NOW))


def test_today_needs_an_unambiguous_current_log(tmp_path):
    archived = folder(tmp_path, **{"Log-2026-12-21.bac": body(DAY[0])})
    code("LOG-TODAY-UNAVAILABLE", lambda: read_saved([archived], build_query(today=True), now=NOW))
    (archived / "2026-12-20.log").write_bytes(body(DAY[0]))
    code("LOG-TIME-AMBIGUOUS", lambda: read_saved([archived], build_query(today=True), now=NOW))


def test_partial_and_truncated_lines_are_reported_not_parsed(tmp_path, monkeypatch):
    data = body(DAY[0], DAY[1]) + DAY[2].encode()
    report = saved(tmp_path, {"2026-12-21.log": data})
    assert report["total_matches"] == 2 and not report["complete_read"]
    assert report["files"][0]["partial_final_line"]
    monkeypatch.setattr(logs, "MAX_FILE_BYTES", len(data) - 10)
    tail = read_saved([tmp_path / "saved"], build_query(), now=NOW)
    assert tail["files"][0]["head_truncated"] and tail["total_matches"] == 1


SECRET_LINES = [
    line("10:00:00", f"login password={SECRET} rejected", "Error"),
    line("10:00:01", f"the password {SECRET}", "Error"),
    line("10:00:02", "Authorization: Bearer abcdef123", "Error"),
    line("10:00:03", "fetch https://admin:Hidden-Value-5@host.invalid/x failed", "Error"),
    line("10:00:04", "key 0123456789abcdef0123456789abcdef01234567", "Error"),
    line("10:00:05", "CRESTRON_PASS=Other-Value-3", "Error"),
    line("10:00:06", "door lock code: 482913", "Error"),
    f"    at Vendor.Call(token={SECRET})",
]


def test_secrets_are_removed_before_filtering_and_continuations_never_return(tmp_path):
    root = folder(tmp_path, **{"2026-12-21.log": body(*SECRET_LINES)})
    report = read_saved([root], build_query(), now=NOW)
    shown = json.dumps(report)
    for secret in (SECRET, "abcdef123", "Hidden-Value-5", "0123456789abcdef0123", "Other-Value-3", "482913"):
        assert secret not in shown
        filtered = read_saved([root], build_query(contains=secret), now=NOW)
        assert filtered["records"] == [] and secret not in json.dumps(filtered)
    assert report["total_matches"] == 7 and "[REDACTED]" in shown


@pytest.mark.parametrize("message", [
    "password\tSynthetic-Tab-7", "the pwd\t\tSynthetic-Tab-7", "UserPin=Synthetic-Tab-7",
    "DoorCode: Synthetic-Tab-7", "pins=Synthetic-Tab-7", "pinNumber=Synthetic-Tab-7",
    "user code Synthetic-Tab-7", "PIN\tSynthetic-Tab-7", "token Synthetic-Tab-7", "api key Synthetic-Tab-7",
])
def test_tabbed_and_compound_keywords_are_redacted(tmp_path, message):
    report = saved(tmp_path, {"2026-12-21.log": body(line("10:00:00", message, "Error"))})
    assert "Synthetic-Tab-7" not in json.dumps(report) and report["total_matches"] == 1


def test_names_resembling_keywords_keep_their_events_and_hidden_ones_are_counted(tmp_path):
    report = saved(tmp_path, {"2026-12-21.log": body(
        line("10:00:00", "Lights|Scene|SceneChangedEvent|3|Pine|Hall|SceneRecalled"),
        line("10:00:01", "Keypad|Device|ButtonChangedEvent|4|Passage|Hall|2|Pressed"),
        line("10:00:02", "Keypad|Device|ButtonChangedEvent|4|Door Code|Hall|2|Pressed"),
    )})
    assert [item["kind"] for item in report["records"]] == ["scene-recall", "button"]
    assert report["redacted_unclassified_lines"] == 1


@pytest.mark.parametrize("query", [
    {"from_date": "2026-12-01"}, {"from_date": "2026-01-01", "to_date": "2026-12-01"}, {"dates": ["2026-13-01"]},
    {"dates": ["../etc"]}, {"since": "25:00"}, {"since": "10:00Z"}, {"limit": 0}, {"limit": 201}, {"offset": -1},
    {"kinds": ["motion"]}, {"contains": "a\nb"}, {"today": True, "dates": ["2026-12-01"]},
])
def test_unbounded_or_malformed_queries_are_refused(query):
    code("LOG-QUERY-INVALID", lambda: build_query(**query))


def test_saved_sources_that_cannot_be_dated_or_trusted_are_refused(tmp_path):
    renamed = tmp_path / "site.log"
    renamed.write_bytes(body(DAY[0]))
    code("LOG-NAME-UNRECOGNIZED", lambda: read_saved([renamed], build_query(), now=NOW))
    link = tmp_path / "2026-12-21.log"
    link.symlink_to(renamed)
    code("LOG-FILE-UNSAFE", lambda: read_saved([link], build_query(), now=NOW))
    (tmp_path / "empty").mkdir()
    code("LOG-SOURCE-EMPTY", lambda: read_saved([tmp_path / "empty"], build_query(), now=NOW))


class Stream:
    def __init__(self, data: bytes, info, short: bool) -> None:
        self.data, self.info, self.short, self.position = data, info, short, 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def stat(self):
        return self.info

    def seek(self, position):
        self.position = position

    def read(self, size):
        chunk = self.data[self.position:self.position + size]
        self.position += len(chunk)
        return b"" if self.short else chunk


class FakeSftp:
    """Read operations only: any write, rename or delete is an AttributeError."""

    def __init__(self, files, *, modes=None, directory_mode=stat.S_IFDIR | 0o755, short=False):
        self.files, self.modes, self.directory_mode, self.short = dict(files), modes or {}, directory_mode, short
        self.opened: list[str] = []
        self.listed = 0
        self.rotate = None
        self.failure = None

    def _info(self, name):
        if name not in self.files:
            raise OSError(errno.ENOENT, "missing")
        return SimpleNamespace(
            filename=name, st_mode=self.modes.get(name, stat.S_IFREG | 0o644),
            st_size=len(self.files[name]), st_mtime=NOW - 60,
        )

    def lstat(self, path):
        if self.failure:
            raise self.failure
        if path == logs.LOG_DIRECTORY:
            return SimpleNamespace(st_mode=self.directory_mode)
        assert path.startswith(logs.LOG_DIRECTORY + "/")
        return self._info(path.rsplit("/", 1)[1])

    def listdir_iter(self, path, *, read_aheads):
        assert path == logs.LOG_DIRECTORY and read_aheads == 1
        self.listed += 1
        return [self._info(name) for name in self.files]

    def open(self, path, mode):
        assert mode == "rb"
        if self.rotate:
            rotate, self.rotate = self.rotate, None
            rotate(self)
        name = path.rsplit("/", 1)[1]
        self.opened.append(name)
        return Stream(self.files.get(name, b""), self._info(name), self.short)

    def close(self):
        return None


class Transport:
    def __init__(self, sftp):
        self.sftp, self.closed = sftp, False

    def open_sftp(self, timeout=None):
        assert timeout
        return self.sftp

    def close(self):
        self.closed = True


def fetch(tmp_path, sftp, **options):
    transport = Transport(sftp)
    options.setdefault("query", build_query())
    report = fetch_logs(
        host="192.0.2.10", port=22, factory=lambda: transport, lease_dir=tmp_path / "leases",
        secrets=(SECRET,), clock=lambda: NOW, **options,
    )
    assert transport.closed
    return report


def processor():
    return FakeSftp({
        "2026-12-22.log": body(*DAY, line("19:00:00", f"echo {SECRET}", "Error")),
        "Log-2026-12-21.bac": body(DAY[1]),
        "notes.txt": b"x", "2026-13-01.log": b"x", "2026-12-22.log.bak": b"x",
    })


def test_fetch_reads_only_selected_fixed_names_and_keeps_a_private_capture(tmp_path):
    sftp = processor()
    capture = tmp_path / "capture"
    report = fetch(tmp_path, sftp, capture=capture)
    assert sftp.opened == ["2026-12-22.log"]
    assert report["source"]["kind"] == "processor" and report["selected_dates"] == ["2026-12-22"]
    assert report["files"][0]["age_seconds"] == 60 and report["total_matches"] == 10
    assert SECRET not in json.dumps(report)
    assert all(SECRET.encode() not in item.read_bytes() for item in capture.iterdir())
    if os.name != "nt":
        assert stat.S_IMODE(capture.stat().st_mode) == 0o700
        assert {stat.S_IMODE(item.stat().st_mode) for item in capture.iterdir()} == {0o600}
    again = read_saved([capture], build_query(kinds=["schedule-fired"]), now=NOW + 100)
    assert again["source"] == {"kind": "capture", "target": {"host": "192.0.2.10", "port": 22}}
    assert again["total_matches"] == 1 and again["age_seconds"] == 100
    other = read_saved([capture], build_query(dates=["2026-12-21"]), now=NOW)
    assert other["not_captured_dates"] == ["2026-12-21"] and other["missing_dates"] == []
    assert not other["complete_read"]


def test_missing_and_unrecognized_lines_survive_capture_paging(tmp_path):
    capture = tmp_path / "capture"
    dates = ["2026-12-20", "2026-12-22"]
    report = fetch(tmp_path, processor(), capture=capture, query=build_query(dates=dates))
    again = read_saved([capture], build_query(), now=NOW)
    assert report["selected_dates"] == again["selected_dates"] == dates
    assert report["missing_dates"] == again["missing_dates"] == dates[:1]
    assert not report["complete_read"] and not again["complete_read"]
    name = "2026-12-22.log"
    page = read_saved([capture], build_query(offset=9, limit=1), now=NOW, file_name=name)
    assert page["lines"] == [DAY[-1]] and page["next_offset"] == 10
    tail = read_saved([capture], build_query(offset=10), now=NOW, file_name=name)
    assert SECRET not in json.dumps(tail) and tail["next_offset"] is None and tail["total_lines"] == 11
    code("LOG-QUERY-INVALID", lambda: read_saved([capture], build_query(), now=NOW, file_name="../" + name))
    (capture / name).write_bytes(body(DAY[0]))
    code("LOG-CAPTURE-INVALID", lambda: read_saved([capture], build_query(), now=NOW))


@pytest.mark.parametrize("field,value", [("read_at", float("nan")), ("read_at", 10**80), ("covered_dates", "bad")])
def test_capture_metadata_must_be_well_formed(tmp_path, field, value):
    capture = tmp_path / "capture"
    fetch(tmp_path, processor(), capture=capture)
    path = capture / logs.CAPTURE_FILE
    meta = json.loads(path.read_text())
    path.write_text(json.dumps({**meta, field: value}))
    code("LOG-CAPTURE-INVALID", lambda: read_saved([capture], build_query(), now=NOW))


def test_directory_size_is_not_a_substitute_for_the_open_file_limit(tmp_path, monkeypatch):
    name = "2026-12-22.log"
    sftp = FakeSftp({name: body(DAY[1])})
    sftp.rotate = lambda fake: fake.files.update({name: body(*DAY)})
    monkeypatch.setattr(logs, "MAX_TOTAL_BYTES", len(body(DAY[1])))
    code("LOG-RANGE-TOO-LARGE", lambda: fetch(tmp_path, sftp))
    assert sftp.opened == [name]


def test_fetch_lists_without_reading_and_covers_archives_in_a_range(tmp_path):
    sftp = processor()
    listing = fetch(tmp_path, sftp, list_only=True, capture=tmp_path / "unused")
    assert [(item["name"], item["state"]) for item in listing["files"]] == [
        ("Log-2026-12-21.bac", "archived"), ("2026-12-22.log", "current"),
    ]
    assert sftp.opened == [] and not (tmp_path / "unused").exists()
    report = fetch(tmp_path, sftp, query=build_query(from_date="2026-12-20", to_date="2026-12-22"))
    assert report["missing_dates"] == ["2026-12-20"]
    assert sftp.opened == ["Log-2026-12-21.bac", "2026-12-22.log"]


def test_midnight_rotation_is_listed_again_once(tmp_path):
    sftp = processor()

    def rotate(fake):
        fake.files["Log-2026-12-22.bac"] = fake.files.pop("2026-12-22.log")
        fake.files["2026-12-23.log"] = body(line("00:00:01", "new day", "Error"))

    sftp.rotate = rotate
    report = fetch(tmp_path, sftp)
    assert sftp.listed == 2 and report["selected_dates"] == ["2026-12-23"]


@pytest.mark.parametrize(("change", "expected"), [
    ({"directory_mode": stat.S_IFLNK | 0o777}, "LOG-DIRECTORY-UNSAFE"),
    ({"modes": {"2026-12-22.log": stat.S_IFLNK | 0o777}}, "LOG-FILE-UNSAFE"),
    ({"short": True}, "LOG-FILE-CHANGED"),
])
def test_unsafe_or_changing_files_are_refused(tmp_path, change, expected):
    sftp = FakeSftp({"2026-12-22.log": body(*DAY)}, **change)
    code(expected, lambda: fetch(tmp_path, sftp, capture=tmp_path / "capture"))
    assert not (tmp_path / "capture").exists()


@pytest.mark.parametrize(("failure", "expected"), [
    (OSError(errno.ENOENT, SECRET), "LOG-DIRECTORY-ABSENT"),
    (OSError(errno.EACCES, SECRET), "LOG-PERMISSION-DENIED"),
    (RuntimeError(SECRET), "LOG-TRANSPORT-FAILED"),
])
def test_remote_failures_do_not_echo_the_server(tmp_path, failure, expected):
    sftp = processor()
    sftp.failure = failure
    assert SECRET not in str(code(expected, lambda: fetch(tmp_path, sftp)))


@pytest.mark.parametrize(("failure", "expected"), [
    (SessionAuthenticationRefused("refused"), "LOG-AUTH-REFUSED"),
    (SessionConnectionFailed("SSH connection failed (OSError)"), "LOG-TRANSPORT-FAILED"),
])
def test_a_failed_login_is_attempted_once(tmp_path, failure, expected):
    attempts = []

    def connect():
        attempts.append(1)
        raise failure

    code(expected, lambda: fetch_logs(
        host="192.0.2.10", port=22, query=build_query(), factory=connect, lease_dir=tmp_path / "leases",
    ))
    assert attempts == [1]


def test_host_key_refusal_passes_through_and_an_unusable_capture_stops_before_login(tmp_path):
    def unknown():
        raise HostKeyRequired("FIELD-HOST-KEY-REQUIRED: SHA256:synthetic")

    with pytest.raises(HostKeyRequired):
        fetch_logs(host="192.0.2.10", port=22, query=build_query(), factory=unknown, lease_dir=tmp_path / "leases")
    code("LOG-OUTPUT-UNAVAILABLE", lambda: fetch_logs(
        host="192.0.2.10", port=22, query=build_query(), capture=tmp_path,
        factory=lambda: pytest.fail("logged in"), lease_dir=tmp_path / "leases",
    ))


def test_cli_reads_saved_logs_and_refuses_by_code(tmp_path, capsys):
    root = folder(tmp_path, **{"2026-12-21.log": body(*DAY)})
    assert cli.main(["log-read", str(root), "--kind", "button", "--limit", "1", "--since", "18:20"]) == 0
    assert json.loads(capsys.readouterr().out)["total_matches"] == 3
    assert cli.main(["log-read", str(root), "--since", "23:00", "--until", "01:00"]) == 2
    assert "refused (LOG-TIME-AMBIGUOUS)" in capsys.readouterr().err


def test_cli_fetch_takes_a_credential_reference_and_a_pinned_file(tmp_path, monkeypatch, capsys):
    known = tmp_path / "known_hosts"
    known.write_bytes(b"synthetic pin\n")
    seen = {}

    def factory(host, port, **options):
        seen.update(options, host=host, port=port)
        return lambda: Transport(processor())

    monkeypatch.setattr(transports, "validated_sftp_factory", factory)
    monkeypatch.setenv("SYNTHETIC_HOME_PASS", SECRET)
    argv = [
        "log-fetch", "--host", "192.0.2.10", "--known-hosts", str(known), "--username", "operator",
        "--credential-ref", "env-dev:SYNTHETIC_HOME_PASS", "--output", str(tmp_path / "capture"),
        "--lease-dir", str(tmp_path / "leases"),
    ]
    assert cli.main(argv) == 0
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err and json.loads(out.out)["total_matches"] == 10
    assert seen["known_hosts_snapshot"] == b"synthetic pin\n" and seen["username"] == "operator"
    assert cli.main(argv) == 2
    assert "LOG-OUTPUT-UNAVAILABLE" in capsys.readouterr().err
