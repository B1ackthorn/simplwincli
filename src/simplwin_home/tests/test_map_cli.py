"""The map commands on synthetic maps, from the documented calls to files that are no map."""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import shlex

import pytest

from simplwin_home import cli, setup_map
from simplwin_home.setup_map import KINDS, MAX_MAP_BYTES

ROOT = Path(__file__).resolve().parents[3]
DATA = Path(__file__).parent / "data"
EVENING, AFTER, GAPS = (DATA / f"home-setup-map-{name}.json" for name in ("evening", "evening-after", "gaps"))
SECRET = "k" + secrets.token_hex(12)


@pytest.fixture
def home(capsys):
    def run(*argv, code=0):
        returned = cli.main([str(value) for value in argv])
        out, err = capsys.readouterr()
        assert returned == code, err
        if code:
            assert out == ""
            return err
        assert err == ""
        return json.loads(out)

    return run


def edited(change) -> bytes:
    document = json.loads(EVENING.read_text(encoding="utf-8"))
    change(document)
    return json.dumps(document).encode()


def documented() -> dict[str, list[str]]:
    lines = (ROOT / "docs" / "COMMON-TASKS.md").read_text(encoding="utf-8").splitlines()
    calls = [shlex.split(line, comments=True)[2:] for line in lines if line.startswith("simplwin home map-")]
    return {argv[0]: argv for argv in calls}


def test_the_documented_commands_answer_the_programmers_questions(home, monkeypatch):
    monkeypatch.chdir(ROOT)
    calls = documented()
    assert set(calls) == {"map-items", "map-callers", "map-actions", "map-gaps", "map-diff"}

    callers = home(*calls["map-callers"])
    ways = {row["path"][0]["item"]["id"]: row["path"] for row in callers["callers"] if row["trigger"]}
    assert set(ways) == {"schedule-sunset", "button-kitchen-2"}
    assert ways["schedule-sunset"][0]["when"][0]["condition"] == "Dusk sensor is Dark"
    assert [hop["item"]["id"] for hop in ways["button-kitchen-2"]] == ["button-kitchen-2", "qa-evening"]
    assert ways["button-kitchen-2"][1]["after_delay_seconds"] == 5
    assert callers["actual_caller"] is None
    assert callers["exhaustive"] is False and callers["gaps"]
    assert callers["gaps"] == [{key: row[key] for key in ("reason", "kind", "coverage")} for row in home(*calls["map-gaps"])["gaps"]]

    actions = home(*calls["map-actions"])
    assert [(row["op"], row["target"]["id"]) for row in actions["steps"] if "target" in row] == [
        ("run", "qa-evening"), ("recall", "scene-kitchen-evening"), ("set", "kitchen-pendants"),
        ("set", "kitchen-shade"), ("operate", "porch-light"),
    ]

    change, = home(*calls["map-diff"])["changes"]
    assert change["item"]["id"] == "button-kitchen-2" and change["established"] is True
    assert [change[side]["target"]["id"] for side in ("before", "after")] == ["qa-evening", "qa-goodnight"]
    assert set(change["evidence"]) == {"before", "after"}

    assert [row["id"] for row in home(*calls["map-items"])["items"]] == ["scene-kitchen-evening"]


@pytest.mark.parametrize("command", ["map-callers", "map-actions"])
def test_an_id_and_a_label_narrowed_by_room_or_kind_give_the_same_answer(home, command):
    by_id = home(command, EVENING, "scene-kitchen-evening")
    assert home(command, EVENING, "--label", "EVENING", "--room", "kitchen") == by_id
    assert home(command, EVENING, "--label", "Evening", "--kind", "scene", "--room", "Kitchen") == by_id


def test_a_repeated_label_is_refused_with_the_ids_to_choose_from(home):
    refusal = home("map-callers", EVENING, "--label", "Evening", code=2)
    assert "MAP-LABEL-AMBIGUOUS" in refusal
    assert all(item in refusal for item in ("qa-evening", "scene-kitchen-evening", "scene-den-evening"))
    listed = home("map-items", EVENING, "--label", "Evening")
    assert listed["total"] == 3 and all(row["label_repeated"] for row in listed["items"])


def test_one_item_by_id_is_its_row_in_the_whole_list(home):
    listed = home("map-items", GAPS)
    assert listed["exhaustive"] is False and listed["source"]["coverage"]["event"] == "not-observed"
    for row in listed["items"]:
        single = home("map-items", GAPS, row["id"])
        assert single["items"] == [row] and single["exhaustive"] is True
        assert {**single, **{key: listed[key] for key in ("items", "total", "returned", "evidence", "exhaustive")}} == listed
        assert (single["total"], single["returned"]) == (1, 1)


@pytest.mark.parametrize("native_id, expected", [
    ("45", ["scene-kitchen-evening"]), ("-7", ["schedule-sunset"]), ("9999", []),
])
def test_an_id_from_a_log_finds_its_item(home, native_id, expected):
    report = home("map-items", EVENING, "--native-id", native_id)
    assert [row["id"] for row in report["items"]] == expected and report["total"] == len(expected)


def test_open_questions_stay_in_every_answer(home):
    every = home("map-gaps", GAPS)
    assert every["total"] == len(every["gaps"]) > 0
    for command, *item in (["map-callers", "scene-kitchen-evening"], ["map-actions", "button-hall-1"],
                           ["map-actions", "button-hall-2"], ["map-actions", "schedule-leave"]):
        report = home(command, GAPS, *item)
        assert report["exhaustive"] is False, (command, item)
        assert report["gap_count"] >= len(report["gaps"]) > 0, (command, item)
    absent = home("map-items", GAPS, "--native-id", "77")
    assert absent["total"] == 0 and absent["exhaustive"] is False and absent["unrecorded_count"] > 0
    step, = home("map-actions", GAPS, "button-hall-1")["steps"]
    assert step["target"]["label"] == "evening" and "id" not in step["target"]


UNUSABLE = {
    "a syntax error": (b'{"note": "' + SECRET.encode() + b'",\n oops}', "MAP-INVALID", "line 2"),
    "a repeated key": (f'{{"{SECRET}": 1, "{SECRET}": 2}}'.encode(), "MAP-INVALID", "repeats a key"),
    "another encoding": (f'{{"note": "{SECRET}"}}'.encode("utf-16"), "MAP-INVALID", "UTF-8"),
    "a bare string": (json.dumps(SECRET).encode(), "MAP-INVALID", "home-setup-map-v1.schema.json"),
    "a list": (json.dumps([SECRET]).encode(), "MAP-INVALID", "home-setup-map-v1.schema.json"),
    "another JSON file": (json.dumps({"password": SECRET, SECRET: 1}).encode(), "MAP-INVALID", "schema.json"),
    "a bad value": (edited(lambda m: m["scenes"].update(coverage=SECRET)), "MAP-INVALID", "scenes/coverage"),
    "an unknown field": (edited(lambda m: m["buttons"]["items"][0].update({SECRET: 1})), "MAP-INVALID", "buttons/items"),
    "an oversized file": (json.dumps({"note": SECRET}).encode().ljust(MAX_MAP_BYTES + 1), "MAP-TOO-LARGE", "bytes"),
}


@pytest.mark.parametrize("payload, code, hint", UNUSABLE.values(), ids=UNUSABLE)
def test_an_unusable_file_is_refused_without_quoting_it(home, tmp_path, payload, code, hint):
    path = tmp_path / "notes.json"
    path.write_bytes(payload)
    for argv, side in ((["map-items", path], ""), (["map-callers", path, "qa-evening"], ""),
                       (["map-diff", path, AFTER], "the before map"), (["map-diff", EVENING, path], "the after map")):
        refusal = home(*argv, code=2)
        assert refusal.startswith(f"home {argv[0]} refused ({code}): ") and hint in refusal and side in refusal
        assert SECRET not in refusal


def test_only_a_regular_file_is_read(home, tmp_path, monkeypatch):
    link = tmp_path / "link.json"
    link.symlink_to(EVENING)
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "absent.json")
    for path, code in ((link, "MAP-FILE-UNSAFE"), (dangling, "MAP-FILE-UNSAFE"), (tmp_path, "MAP-FILE-UNSAFE"),
                       (tmp_path / "absent.json", "MAP-FILE-ABSENT")):
        assert f"({code})" in home("map-items", path, code=2)
        assert f"({code})" in home("map-diff", EVENING, path, code=2)

    def unreadable(path, root):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(setup_map, "_open", unreadable)
    refusal = home("map-items", EVENING, code=2)
    assert "(MAP-FILE-UNSAFE)" in refusal and str(DATA) not in refusal


@pytest.mark.parametrize("argv, code", [
    (["map-callers", EVENING], "MAP-QUERY-INVALID"),
    (["map-actions", EVENING, "--room", "Kitchen"], "MAP-QUERY-INVALID"),
    (["map-gaps", EVENING, "--limit", "0"], "MAP-QUERY-INVALID"),
    (["map-callers", EVENING, "qa-evening", "--label", "Evening"], "MAP-QUERY-INVALID"),
    (["map-items", EVENING, "qa-evening", "--native-id", "45"], "MAP-QUERY-INVALID"),
    (["map-items", EVENING, "--kind", "macro"], "MAP-QUERY-INVALID"),
    (["map-items", EVENING, "--limit", "0"], "MAP-QUERY-INVALID"),
    (["map-callers", EVENING, "qa-evening", "--limit", "201"], "MAP-QUERY-INVALID"),
    (["map-diff", EVENING, AFTER, "--offset", "-1"], "MAP-QUERY-INVALID"),
    (["map-items", EVENING, "absent-item"], "MAP-ITEM-ABSENT"),
    (["map-actions", EVENING, "absent-item"], "MAP-ITEM-ABSENT"),
    (["map-callers", EVENING, "--label", "Absent"], "MAP-ITEM-ABSENT"),
    (["map-diff", AFTER, EVENING], "MAP-DIFF-MISMATCH"),
    (["map-diff", EVENING, GAPS], "MAP-DIFF-MISMATCH"),
])
def test_a_request_the_map_cannot_answer_is_refused_by_name(home, argv, code):
    assert f"({code})" in home(*argv, code=2)


@pytest.mark.parametrize("argv, rows", [
    (["map-items", EVENING], "items"),
    (["map-callers", EVENING, "scene-kitchen-evening"], "callers"),
    (["map-actions", EVENING, "button-kitchen-2"], "steps"),
    (["map-gaps", GAPS], "gaps"),
])
def test_pages_join_into_the_whole_answer(home, argv, rows):
    whole = home(*argv)
    assert whole["truncated"] is False and whole["total"] > 2
    joined, offset = [], 0
    while offset is not None:
        page = home(*argv, "--limit", 2, "--offset", offset)
        assert page["returned"] == len(page[rows]) <= 2 and page["total"] == whole["total"]
        assert page["truncated"] is (page["next_offset"] is not None)
        assert rows == "gaps" or page.get("gaps") == whole.get("gaps")
        joined += page[rows]
        offset = page["next_offset"]
    assert joined == whole[rows]


def test_help_names_every_kind(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    with pytest.raises(SystemExit) as done:
        cli.main(["map-callers", "--help"])
    assert done.value.code == 0
    shown = capsys.readouterr().out
    assert all(kind in shown for kind in KINDS)
