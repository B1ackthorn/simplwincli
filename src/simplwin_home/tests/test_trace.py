from __future__ import annotations

import json

import pytest

from simplwin_home import cli, logs

NAME = "2026-01-02.log"
PREFIX = "System|NA|GeneralMessage|[ 21] [Worker] [INFO]    "
ENGINE = PREFIX + "Programming\\Engine:   "
STATE = PREFIX + r'Locations\101|Study: Do Not Disturb changed to True on Location "Study" (ID #101).'
ROOM_EVENT = (
    PREFIX + r"RPC\InterProcessor\Manager\Keypads\Bridge: SystemManager_SystemManagerEvents "
    "event: RoomStateChanged data: Crestron.Seawolf.Room"
)
CALLBACK = ENGINE + "2026-01-02 14:00:02.1234567 : Signal from CH demo subscribe command fired:"
EVENT = ENGINE + "   Operation = native:eventDoNotDisturbChanged"
FEEDBACK = ENGINE + "   Operation = native:fbDoNotDisturb"
BUTTON = "Keypad|Device|ButtonChangedEvent|4|Entry|Hall|2|Pressed"
RUNTIME = "System|RuntimeSubsystem|GeneralMessage|"
CONDITION = RUNTIME + "Condition is False for IF ('Source' with current value 'Input7' Equal 'Input1')"
MEDIA = "None|Event|GeneralMessage|Triggering event logic for 'Media Zone Off' on target 'Owner's Study'."
VIDEO = PREFIX + r"Programming\Manager: Triggering event logic for 'native:eventCurrentVideoSourceChanged' on target 'Study'."
ATTEMPT = ENGINE + "Attempting to execute operation 'native:Route' on target 'Demo.Player'"
PROMPT = " with the following prompt values:Key = 'Source', Value='4711'"
EXECUTED = ENGINE + "Executed operation 'native:PowerOff' on target 'Demo.Player'"


def line(message, time="14:00:02", level="Information"):
    return f"L:01 [{time}]: Visible|{level}| {message}\r\n".encode()


def read(path, *kinds, **options):
    return logs.read_saved([path], logs.build_query(kinds=kinds, **options), now=1_800_000_000)


def console(message, stamp="2026-01-02 14:00:02.003"):
    return f"{stamp} {message.removeprefix('System|NA|GeneralMessage|')}\r\n".encode()


def listing(message):
    text = message.removeprefix(PREFIX).replace("|", "")
    return f"2026-01-02 14:00:02.000 [app] [INFO] [2] [Worker]   {text}\r\n".encode()


def test_application_listing_recovers_the_room_and_preserves_only_whole_seconds(tmp_path):
    path = tmp_path / NAME
    state = STATE.replace("Study", "202 Studio")
    path.write_bytes(console(ROOM_EVENT) + listing(ATTEMPT) + listing(state) + listing(ROOM_EVENT) + listing(EXECUTED))
    report = read(path, trace_details=True, console=True)
    assert [row["time"] for row in report["records"]] == ["14:00:02.003"] + ["14:00:02"] * 4
    assert report["last_event"] == "2026-01-02T14:00:02"
    assert all(row["console_format"] == "application-list" for row in report["records"][1:])
    assert report["records"][2]["fields"] == {"room": "202 Studio", "room_id": 101, "value": True}
    assert report["matched_by_kind"] == {
        "operation-attempt": 1, "operation-executed": 1, "room-dnd": 1, "room-state-event": 2,
    }
    assert report["trace"]["caller"] is None
    assert "202 Studio" not in str(read(path, console=True))
    assert read(path, "trace")["records"] == []


def test_application_listing_does_not_accept_near_matches_or_commands(tmp_path):
    path = tmp_path / NAME
    listed = listing(STATE)
    path.write_bytes(b"".join([
        listed.replace(b"[app]", b"[sys]"), listed.replace(b"[INFO]", b"[WARN]"),
        listed.replace(b".000", b".009"), listed.replace(b"101Study", b"101|Study"),
        listed.replace(b"#101", b"#10"), listed.replace(b"Study", b"Den", 1),
        listed.replace(b"Study", b"PIN 4567"), b"command> " + listed, console(STATE.replace("|Study", "Study")),
        b"Include=Study\r\n", b"Program returned a value.\r\n",
    ]))
    result = read(path, console=True, trace_details=True)
    assert result["total_matches"] == 0 and result["unparsed_lines"] == 11
    assert "4567" not in json.dumps(result)
    path.write_bytes(listed.replace(b"2026-01-02", b"2026-01-01"))
    with pytest.raises(logs.HomeLogError, match="LOG-TIME-AMBIGUOUS"):
        read(path, console=True)


def test_console_matches_the_daily_log_with_extra_time_precision(tmp_path, capsys):
    path = tmp_path / NAME
    attempt = ATTEMPT.replace("Route", "SetDoNotDisturbTrue")
    messages = [attempt, STATE, ROOM_EVENT, attempt.replace("Attempting to execute", "Executed")]
    path.write_bytes(b"".join(line(m) for m in messages))
    expected = read(path, trace_details=True)["records"]
    assert [r["kind"] for r in expected] == [
        "operation-attempt", "room-dnd", "room-state-event", "operation-executed",
    ]
    assert expected[2]["fields"] == {"event": "RoomStateChanged"}
    path.write_bytes(b"".join(console(m, f"2026-01-02 14:00:02.{i:03d}") for i, m in enumerate(messages)))
    assert read(path, "trace")["records"] == []
    assert cli.main(["log-read", str(path), "--console", "--trace-details"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["source"]["kind"] == "console" and result["last_event"] == "2026-01-02T14:00:02.003"
    assert result["records"] == [dict(r, time=f"14:00:02.{i:03d}") for i, r in enumerate(expected)]
    assert result["trace"]["caller"] is None and result["device_motion"] == "not-observed"
    page = read(path, console=True, newest_first=True, limit=1, offset=2, since="14:00:02", until="14:00:02")
    assert page["records"][0]["line"] == 2 and "Study" not in str(page)
    assert read(path, "room-state-event", console=True)["total_matches"] == 1


def test_console_ignores_unrecognized_output_and_refuses_wrong_dates(tmp_path):
    path = tmp_path / NAME
    other = [
        console(STATE, "2026-02-30 10:15:02.123"), console(STATE.replace("[INFO]", "[WARN]")),
        console(ROOM_EVENT.replace("Bridge", "Other")), console(ROOM_EVENT + " extra"),
        console(STATE.replace("Study", "[REDACTED]")), console(STATE.replace("Study", "PIN 9372")),
        b"operator> private-reply\n", b"operator> " + console(STATE), line(STATE),
    ]
    path.write_bytes(b"".join(other + [console(STATE), console(STATE).rstrip()]))
    result = read(path, console=True)
    assert [row["line"] for row in result["records"]] == [len(other) + 1]
    assert result["unparsed_lines"] == len(other) and not result["complete_read"]
    for text in ("private-reply", "9372", "Other"):
        assert text not in str(result) and read(path, console=True, contains=text)["total_matches"] == 0
    for kind in ("other", "error", "button"):
        with pytest.raises(logs.HomeLogError, match="LOG-QUERY-INVALID"):
            read(path, kind, console=True)
    path.write_bytes(console(STATE, "2026-01-03 00:00:00.111"))
    with pytest.raises(logs.HomeLogError, match="LOG-TIME-AMBIGUOUS"):
        read(path, console=True)
    with pytest.raises(logs.HomeLogError, match="LOG-QUERY-INVALID"):
        read(tmp_path, console=True)


def test_one_transition_can_notify_two_listeners_and_another_none(tmp_path):
    path = tmp_path / NAME
    messages = [BUTTON, STATE, CALLBACK, EVENT, CALLBACK, FEEDBACK, STATE.replace("101", "202").replace("True", "False")]
    path.write_bytes(b"".join(line(m) for m in messages))
    report = read(path, "trace", "button", "callback")
    assert report["matched_by_kind"] == {
        "button": 1, "room-dnd": 2, "callback": 2, "event-ref": 1, "feedback-ref": 1,
    }
    assert report["trace"]["caller"] is None and report["device_motion"] == "not-observed"
    assert report["trace"]["unclassified_matches"] == 0
    assert report["total_matches"] == 7 and report["complete_read"]
    button, *trace = report["records"]
    assert button["text"] == BUTTON
    assert [r["fields"] for r in trace] == [
        {"room_id": 101, "value": True},
        {"local_stamp": "2026-01-02 14:00:02.1234567"},
        {"operation_id": "native:eventDoNotDisturbChanged"},
        {"local_stamp": "2026-01-02 14:00:02.1234567"},
        {"operation_id": "native:fbDoNotDisturb"},
        {"room_id": 202, "value": False},
    ]
    assert [r["line"] for r in trace] == list(range(2, 8))
    assert all(r["file"] == NAME and r["time"] == "14:00:02" for r in trace)
    for term in ("Study", "Worker", "demo"):
        assert term not in json.dumps(report)
    assert read(path, "room-dnd", contains="study")["records"] == [trace[0], trace[-1]]
    assert read(path, "feedback-ref")["records"] == [trace[4]]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("passed", [False, True])
def test_timeline_keeps_competing_inputs_without_attributing_the_action(tmp_path, capsys, reverse, passed):
    path = tmp_path / NAME
    triggers = [BUTTON, "ScheduledEvent|42|Evening|Unassigned|EventTriggered"]
    comparison = CONDITION.replace("False", "True").replace("Input7", "Input1") if passed else CONDITION
    if reverse:
        triggers.reverse()
    messages = [
        "ScheduledEvents: SubscribeToTime timeInMinutes=840 eventId=42", *triggers, comparison, ATTEMPT, EXECUTED,
        "Lights|Scene|SceneChangedEvent|7|Warm|Hall|SceneRecalled", "Unrelated",
    ]
    path.write_bytes(b"".join(line(m) for m in messages))
    assert cli.main(["log-read", str(path), "--kind", "timeline", "--kind", "button", "--limit", "3"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["total_matches"] == 7 and report["trace"]["caller"] is None
    registration, first, second = report["records"]
    fired, pressed = (first, second) if reverse else (second, first)
    assert registration["kind"] == "schedule-registered" and fired["kind"] == "schedule-fired"
    assert registration["fields"]["event_id"] == fired["fields"]["event_id"] == 42
    assert pressed["kind"] == "button" and pressed["fields"]["action"] == "Pressed"
    page = read(path, "timeline", offset=report["next_offset"])
    assert page["records"][0]["fields"]["result"] is passed
    assert page["records"][-1]["fields"]["scene_id"] == "7"
    assert page["trace"]["caller"] is None and page["device_motion"] == "not-observed"
    assert report["records"] + page["records"] == read(path, *logs.DEFAULT_KINDS, "trace")["records"]


def test_trace_is_opt_in_and_legacy_other_still_searches_raw_messages(tmp_path):
    path = tmp_path / NAME
    path.write_bytes(line(STATE) + line(BUTTON) + line(EVENT) + line("Unrelated"))
    default = read(path)
    assert default["matched_by_kind"] == {"button": 1} and "trace" not in default
    other = read(path, "other")
    assert [r["text"] for r in other["records"]] == [STATE, EVENT, "Unrelated"]
    mixed = read(path, "trace", "other")
    assert [r["kind"] for r in mixed["records"]] == ["room-dnd", "event-ref", "other"]


def test_events_conditions_and_unpaired_operations_keep_only_explicit_facts(tmp_path):
    path = tmp_path / NAME
    messages = [MEDIA, VIDEO, CONDITION, CONDITION.replace("False", "True"), ATTEMPT + PROMPT, EXECUTED]
    path.write_bytes(b"".join(line(m) for m in messages))
    assert read(path)["total_matches"] == 0
    assert read(path, "other")["total_matches"] == len(messages)
    report = read(path, "trace")
    assert report["matched_by_kind"] == {"event-logic": 2, "condition": 2, "operation-attempt": 1, "operation-executed": 1}
    assert report["trace"]["caller"] is None and report["trace"]["unclassified_matches"] == 0
    assert [row["fields"] for row in report["records"]] == [
        {"event": "Media Zone Off"}, {"operation_id": "native:eventCurrentVideoSourceChanged"},
        {"operator": "Equal", "result": False}, {"operator": "Equal", "result": True},
        {"operation_id": "native:Route"}, {"operation_id": "native:PowerOff"},
    ]
    for name in ("Owner", "Study", "Input7", "Input1", "Demo", "4711"):
        assert name not in json.dumps(report)
    assert read(path, "operation-attempt", contains="4711")["records"] == [report["records"][4]]
    assert read(path, "condition", newest_first=True)["records"] == report["records"][3:1:-1]


def test_operation_ids_and_media_events_are_bounded(tmp_path):
    path = tmp_path / NAME
    ids = ["fbDoNotDisturb", "SetDoNotDisturbTrue", "SetDoNotDisturbFalse", "fbSource", "fbVideoSource", "PowerOff", "Route"]
    events = ["Media Zone On", "Media Zone Off", "Video Endpoint On", "Video Endpoint Off"]
    path.write_bytes(b"".join(line(EXECUTED.replace("PowerOff", op)) for op in ids)
                     + b"".join(line(MEDIA.replace("Media Zone Off", event)) for event in events))
    report = read(path, "trace")
    assert [row["fields"] for row in report["records"]] == (
        [{"operation_id": "native:" + op} for op in ids] + [{"event": event} for event in events]
    )


def test_two_lookalike_failures_have_different_private_evidence(tmp_path, capsys):
    path = tmp_path / NAME
    first = [MEDIA, VIDEO, CONDITION, ATTEMPT + PROMPT, EXECUTED, STATE, CALLBACK]
    path.write_bytes(b"".join(line(msg) for msg in first))
    summary = read(path, "trace")["records"]
    detailed = read(path, trace_details=True)
    assert detailed["query"]["trace_details"] and detailed["trace"]["caller"] is None
    assert [r["fields"] for r in detailed["records"]] == [
        {"event": "Media Zone Off", "target": "Owner's Study"},
        {"operation_id": "native:eventCurrentVideoSourceChanged", "target": "Study"},
        {"operator": "Equal", "result": False, "name": "Source", "current_value": "Input7", "expected_value": "Input1"},
        {"operation_id": "native:Route", "target_type": "Demo.Player", "source_argument": "4711"},
        {"operation_id": "native:PowerOff", "target_type": "Demo.Player"},
        {"room_id": 101, "value": True, "room": "Study"},
        {"local_stamp": "2026-01-02 14:00:02.1234567", "callback_kind": "Signal", "target_type": "demo"},
    ]
    assert all("text" not in r for r in detailed["records"])
    second = [m.replace("Study", "Den").replace("Input7", "Input8").replace("Player", "Tuner")
              .replace("4711", "003").replace("CH demo", "CH demo2") for m in first]
    path.write_bytes(b"".join(line(msg) for msg in second))
    assert read(path, "trace")["records"] == summary
    assert cli.main(["log-read", str(path), "--trace-details"]) == 0
    rows = json.loads(capsys.readouterr().out)["records"]
    assert len(rows) == len(first)
    assert all(a != b for a, b in zip(rows, detailed["records"], strict=True))
    assert rows[2]["fields"]["current_value"] == "Input8"
    assert rows[3]["fields"]["source_argument"] == "003"
    assert read(path, "condition", trace_details=True)["records"] == [rows[2]]


@pytest.mark.parametrize("label", [
    "Door PIN", "Password", "UserCode", "API Key", "Secret", "Alarm Code", "SecurityCode", "Owner's PIN",
    "PIN #2", "Garage code", "Wi-Fi Key",
])
def test_private_trace_redacts_sensitive_if_and_prompt_values_before_search(label):
    messages = [CONDITION.replace("'Source'", f"'{label}'"), ATTEMPT + PROMPT.replace("'Source'", f"'{label}'")]
    raw = b"".join(line(m) for m in messages)
    data = logs.sanitize(logs.log_entry(NAME, len(raw), None), raw)
    for needle in ("Input7", "Input1", "4711"):
        assert needle not in str(data.lines)
        query = logs.build_query(kinds=["trace", "other"], trace_details=True, contains=needle)
        assert logs.query_logs([data], query, selected=[data.entry.date], missing=[], read_at=0, now=0)["total_matches"] == 0


def test_detail_mode_rejects_invalid_arguments_and_redacted_fields(tmp_path):
    for opts in ({"trace_details": 1}, {"trace_details": "true"}, {"trace_details": True, "kinds": ["other"]}):
        with pytest.raises(logs.HomeLogError, match="LOG-QUERY-INVALID"):
            logs.build_query(**opts)
    path = tmp_path / NAME
    path.write_bytes(line(CONDITION.replace("Input7", "[REDACTED]")) + line(ATTEMPT.replace("Player", "Unknown|")))
    report = read(path, "trace", trace_details=True)
    assert report["total_matches"] == 0 and report["trace"]["unclassified_matches"] == 2


def test_long_target_types_are_visibly_clipped(tmp_path):
    path = tmp_path / NAME
    path.write_bytes(line(ATTEMPT.replace("Demo.Player", ".".join(["Namespace" * 5] * 7))))
    record, = read(path, trace_details=True)["records"]
    assert record["truncated_fields"] == ["target_type"]
    assert len(record["fields"]["target_type"]) == logs.MAX_FIELD_CHARS


def test_unknown_or_embedded_messages_supply_no_operation_or_result(tmp_path):
    cases = [
        EXECUTED.replace("PowerOff", "UserChoice"), EXECUTED + PROMPT, EXECUTED + " extra",
        ATTEMPT + PROMPT.replace("4711", "text"), ATTEMPT + PROMPT.replace("Source", "Name"),
        ATTEMPT.replace("Route", "PowerOff") + PROMPT, EXECUTED.replace("Demo.Player", "not a type"),
        EXECUTED.replace("Demo.Player", "Demo.[REDACTED]"), "Message|Device|" + ATTEMPT,
        CONDITION.replace("Equal", "NotEqual"), CONDITION.replace("False", "Unknown"),
        CONDITION.replace("Input7", "[REDACTED]"), CONDITION.removeprefix(RUNTIME), PREFIX + CONDITION,
        MEDIA.replace("Media Zone Off", "Custom"), MEDIA.replace("None|Event", "Other|Event"),
        VIDEO.replace("native:eventCurrentVideoSourceChanged", "private-id"), VIDEO + " extra",
        VIDEO.replace("Manager:", "Engine:"), VIDEO.replace("Study", "[REDACTED]"),
    ]
    path = tmp_path / NAME
    path.write_bytes(b"".join(line(m) for m in cases))
    report = read(path, "trace")
    assert report["total_matches"] == 0 and report["trace"]["unclassified_matches"] == len(cases)
    assert "private-id" not in json.dumps(report)


def test_trace_rejects_lookalikes_corruption_and_inconsistent_fields(tmp_path):
    path = tmp_path / NAME
    messages = [
        STATE.removeprefix(PREFIX), "Unrelated|" + STATE, STATE.replace("INFO", "WARN"),
        STATE.replace("Worker", "X|Y"), STATE.replace("Worker", "[REDACTED]"),
        STATE.replace("Study", "Stud\ufffdy"), STATE.replace("Study", "Den", 1),
        STATE.replace("#101", "#201"), STATE.replace("True", "1"), STATE + " more",
        STATE.replace("101", "1" * 11), STATE.replace("101", "１２３"),
        CALLBACK.replace("01-02", "02-30"), CALLBACK.replace("14:00", "24:00"),
        CALLBACK.replace(".1234567", ""), CALLBACK.replace(".1234567", ".12345678"),
        CALLBACK + " extra", EVENT + "Again", FEEDBACK + "()", ENGINE + "Operation = native:setValue",
        ENGINE + "Executed operation 'native:fbDoNotDisturb' on target 'Location'",
    ]
    path.write_bytes(b"".join(line(m) for m in messages) + line(STATE, level="Error") + line(EVENT, level="Warning"))
    report = read(path, *logs.KINDS)
    assert report["matched_by_kind"] == {"error": 1, "other": len(messages) + 1}


def test_unknown_operation_is_counted_once_within_filters_and_never_typed(tmp_path):
    path = tmp_path / NAME
    unknown = ENGINE + "Operation = native:unrecognized"
    path.write_bytes(line(unknown, "12:30:00") + line(unknown) + line(EVENT))
    report = read(path, "trace", since="13:00")
    assert report["trace"]["unclassified_matches"] == 1
    assert report["matched_by_kind"] == {"event-ref": 1}
    assert "unrecognized" not in json.dumps(report)
    assert read(path, "trace", contains="eventDoNot")["trace"]["unclassified_matches"] == 0


def test_redaction_precedes_classification_and_filters():
    raw = line(STATE) + line(CALLBACK) + line(FEEDBACK)
    item = logs.sanitize(logs.log_entry(NAME, len(raw), None), raw, secrets=("Study", "demo", "fbDoNotDisturb"))
    for needle in (None, "Study", "demo", "fbDoNotDisturb"):
        query = logs.build_query(kinds=["trace"], contains=needle)
        report = logs.query_logs([item], query, selected=[item.entry.date], missing=[], read_at=0, now=0)
        assert report["total_matches"] == 0 and report["redacted_unclassified_lines"] == 3


def test_cli_trace_uses_header_time_and_pages_back_across_same_second(tmp_path, capsys):
    path = tmp_path / "Log-2026-01-02.bac"
    path.write_bytes(line(STATE, "14:00:01") + line(CALLBACK.replace("14:00", "13:59")) + line(EVENT))
    args = ["log-read", str(path), "--kind", "trace", "--newest-first", "--since", "14:00:02", "--limit", "1"]
    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["total_matches"] == 2 and first["records"][0]["line"] == 3
    assert cli.main([*args, "--offset", str(first["next_offset"])]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["next_offset"] is None
    [callback] = second["records"]
    assert callback["time"] == "14:00:02" and callback["fields"]["local_stamp"] == "2026-01-02 13:59:02.1234567"


def test_trace_preserves_gap_and_clock_warnings_and_ignores_unfinished_lines(tmp_path):
    path = tmp_path / NAME
    path.write_bytes(line(STATE) + line(EVENT, "12:00:00") + line(FEEDBACK).rstrip())
    report = read(path, "trace", dates=["2026-01-02", "2026-01-03"])
    assert not report["complete_read"] and report["files"][0]["partial_final_line"]
    assert report["missing_dates"] == ["2026-01-03"] and report["clock_steps"][0]["line"] == 2
    assert report["matched_by_kind"] == {"room-dnd": 1, "event-ref": 1}
    with pytest.raises(logs.HomeLogError, match="LOG-TIME-AMBIGUOUS"):
        read(path, "trace", since="12:00")
