from __future__ import annotations

from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import time

from jsonschema import Draft202012Validator
import pytest

from simplwin_home import setup_map, setup_references
from simplwin_home.logs import MAX_PAGE_BYTES
from simplwin_home.setup_map import SECTIONS, HomeMapError, SetupMap, load_setup_map, parse_setup_map
from simplwin_home.setup_references import (
    MAX_LISTED, MAX_PATH, configured_actions, configured_callers, configured_changes, find_item, list_gaps, list_items,
)

DATA = Path(__file__).parent / "data"


def fixture(name: str) -> dict:
    return json.loads((DATA / f"home-setup-map-{name}.json").read_text(encoding="utf-8"))


def saved(name: str) -> SetupMap:
    return load_setup_map(DATA / f"home-setup-map-{name}.json")


def parsed(document: dict) -> SetupMap:
    return parse_setup_map(json.dumps(document).encode())


def item(name: str, **fields) -> dict:
    return {"id": name, "label": name, "evidence": ["notes"], **fields}


def holds(name: str, *steps: dict, **fields) -> dict:
    return item(name, coverage="complete", steps=list(steps), **fields)


def made(**sections) -> SetupMap:
    """A synthetic map that is complete unless a section is given as (coverage, items)."""

    document = {
        "schema_version": "simplwin.home-setup-map/v1", "map_id": "made", "origin": "synthetic", "system": "made",
        "firmware": "synthetic-1", "observed_at": "2026-01-01T00:00:00Z",
        "evidence": [{"id": "notes", "description": "Made for this test"}],
    }
    for name in SECTIONS:
        given = sections.get(name, [])
        coverage, items = given if isinstance(given, tuple) else ("complete", given)
        document[name] = {"coverage": coverage, "items": items}
    return parsed(document)


def run(target: str) -> dict:
    return {"run": {"target": target}}


def recall(target: str) -> dict:
    return {"recall": {"target": target}}


def delay(seconds: float) -> dict:
    return {"delay": {"seconds": seconds}}


def when(condition: str, then: list, otherwise: list = (), tests: list | None = ()) -> dict:
    return {"if": {"condition": condition, "tests": tests if tests is None else list(tests), "then": then,
                   "else": list(otherwise)}}


def routes(report: dict) -> list[list[str]]:
    return [[f"{hop['item']['id']} {hop['step']}" for hop in row["path"]] for row in report["callers"]]


def outline(report: dict) -> list[tuple]:
    return [
        (row["depth"], f"{row['item']} {row['step']}", row["op"], (row.get("target") or {}).get("id"))
        for row in report["steps"]
    ]


def refused(code: str, call) -> str:
    with pytest.raises(HomeMapError) as error:
        call()
    assert error.value.code == code
    return error.value.message


@pytest.mark.parametrize("name", ["evening", "evening-after", "gaps"])
def test_saved_maps_are_marked_synthetic_and_tied_to_their_bytes(name):
    source = saved(name).source
    assert source["origin"] == "synthetic" and source["firmware"] == "synthetic-1"
    assert source["map_sha256"] == sha256((DATA / f"home-setup-map-{name}.json").read_bytes()).hexdigest()


def test_a_shared_scene_lists_each_independent_trigger_and_no_actual_caller():
    report = configured_callers(saved("evening"), "scene-kitchen-evening")
    assert routes(report) == [["schedule-sunset 1.then.2"], ["button-kitchen-2 1", "qa-evening 2"], ["qa-evening 2"]]
    assert [row["trigger"] for row in report["callers"]] == [True, True, False]
    assert report["trigger_count"] == 2 and report["exhaustive"] and report["gaps"] == []
    assert report["actual_caller"] is None and "do not show what ran it" in report["note"]
    schedule, button, _ = report["callers"]
    assert schedule["path"][0]["when"] == [{"step": "1", "condition": "Dusk sensor is Dark", "branch": "then"}]
    assert schedule["path"][0]["after_delay_seconds"] == 30 and button["path"][1]["after_delay_seconds"] == 5
    assert button["evidence"] == ["keypads", "actions"]
    assert report["item"]["native_ids"] == {"scene_id": "45"}


def test_every_answer_carries_its_map_firmware_snapshot_time_and_cited_evidence():
    before, after = saved("evening"), saved("evening-after")
    for report in (
        configured_callers(before, "scene-kitchen-evening"), configured_actions(before, "button-kitchen-2"),
        list_items(before), list_gaps(before),
    ):
        assert report["source"] == before.source and report["source"]["observed_at"] == "2026-01-10T18:00:00Z"
        rows = next(report[key] for key in ("callers", "steps", "items", "gaps") if isinstance(report.get(key), list))
        known = {record["id"]: record for record in report["evidence"]}
        assert all(name in known for row in rows for name in row["evidence"])
    assert known == {}
    actions = {record["id"]: record for record in configured_actions(before, "qa-evening")["evidence"]}["actions"]
    assert actions["observed_at"] == "2026-01-10T17:30:00Z" and actions["description"]
    change = configured_changes(before, after)
    assert [change[side]["map_id"] for side in ("before", "after")] == ["example-evening-1", "example-evening-2"]
    assert {(record["map"], record["id"], record["observed_at"]) for record in change["evidence"]} == {
        ("before", "keypads", "2026-01-10T18:00:00Z"), ("after", "keypads", "2026-01-17T18:00:00Z"),
    }


def test_what_a_schedule_and_a_button_run_is_an_ordered_outline():
    setup = saved("evening")
    schedule = configured_actions(setup, "schedule-sunset")
    assert outline(schedule) == [
        (0, "schedule-sunset 1", "if", None),
        (0, "schedule-sunset 1.then.1", "delay", None),
        (0, "schedule-sunset 1.then.2", "recall", "scene-kitchen-evening"),
        (1, "scene-kitchen-evening 1", "set", "kitchen-pendants"),
        (1, "scene-kitchen-evening 2", "set", "kitchen-shade"),
        (0, "schedule-sunset 1.else.1", "operate", "porch-light"),
    ]
    assert schedule["steps"][0]["tests"] == [{"id": "dusk-sensor", "kind": "device", "label": "Dusk sensor"}]
    assert schedule["steps"][5]["when"][0]["branch"] == "else" and schedule["exhaustive"]
    button = configured_actions(setup, "button-kitchen-2")
    assert [row["op"] for row in button["steps"]] == [
        "run", "delay", "recall", "set", "set", "run", "operate", "delay", "operate",
    ]
    assert [row["depth"] for row in button["steps"]] == [0, 1, 1, 2, 2, 1, 2, 2, 2]
    assert button["steps"][8]["operation"] == "Level 30%" and button["steps"][7]["seconds"] == 600


def test_one_reassigned_button_is_the_only_change_and_drops_only_its_route():
    before, after = saved("evening"), saved("evening-after")
    report = configured_changes(before, after)
    assert report["total"] == 1 and report["exhaustive"] and not report["firmware_changed"]
    change, = report["changes"]
    assert (change["change"], change["item"]["id"], change["established"]) == ("step-changed", "button-kitchen-2", True)
    assert [change[side]["target"]["id"] for side in ("before", "after")] == ["qa-evening", "qa-goodnight"]
    assert routes(configured_callers(after, "scene-kitchen-evening")) == [["schedule-sunset 1.then.2"], ["qa-evening 2"]]
    assert configured_changes(before, before)["changes"] == []


def test_a_repeated_label_is_never_resolved_by_guessing():
    setup = saved("evening")
    message = refused("MAP-LABEL-AMBIGUOUS", lambda: find_item(setup, "Evening"))
    assert all(name in message for name in ("qa-evening", "scene-kitchen-evening (scene, Kitchen)", "scene-den-evening"))
    refused("MAP-LABEL-AMBIGUOUS", lambda: find_item(setup, "Evening", kind="scene"))
    assert find_item(setup, " evening", kind="scene", room="DEN") == "scene-den-evening"
    refused("MAP-ITEM-ABSENT", lambda: find_item(setup, "Evening", room="Porch"))
    refused("MAP-ITEM-ABSENT", lambda: configured_callers(setup, "Evening"))
    den = configured_callers(setup, "scene-den-evening")
    assert routes(den) == [["button-den-1 1"]]
    assert den["item"]["same_label"] == ["qa-evening", "scene-kitchen-evening"] and den["item"]["label_repeated"]


def test_labels_that_look_the_same_are_repeated_however_they_were_saved():
    setup = made(scenes=[
        item(name, label=label, coverage="complete", devices=[]) for name, label in (("one", "Caf\u00e9"), ("two", "CAFE\u0301"))
    ])
    refused("MAP-LABEL-AMBIGUOUS", lambda: find_item(setup, "Cafe\u0301"))
    assert all(row["label_repeated"] for row in list_items(setup)["items"])


def test_an_id_from_the_log_picks_between_like_named_scenes():
    setup = saved("evening")
    assert [row["id"] for row in list_items(setup, native_id="46")["items"]] == ["scene-den-evening"]
    assert [row["id"] for row in list_items(setup, native_id=-7)["items"]] == ["schedule-sunset"]
    assert [row["id"] for row in list_items(setup, label="evening", kind="scene")["items"]] == [
        "scene-kitchen-evening", "scene-den-evening",
    ]
    refused("MAP-QUERY-INVALID", lambda: list_items(setup, kind="macro"))
    shared = made(
        scenes=[item("scene", coverage="complete", devices=[], native_ids={"id": "9"})],
        devices=[item("lamp", native_ids={"id": "9"})],
    )
    assert [row["kind"] for row in list_items(shared, native_id=9)["items"]] == ["scene", "device"]


def test_a_step_that_shows_only_a_name_is_reported_against_every_match_and_linked_to_none():
    setup = saved("gaps")
    for scene in ("scene-kitchen-evening", "scene-den-evening"):
        report = configured_callers(setup, scene)
        assert not any("button-hall-1 1" in route for route in routes(report))
        gap = report["gaps"][0]
        assert gap["may_be_this_item"] and gap["item"]["id"] == "button-hall-1" and not report["exhaustive"]
    step, = configured_actions(setup, "button-hall-1")["steps"]
    assert step["target"] == {
        "label": "evening", "unresolved": "label-only", "candidate_count": 2,
        "candidates": ["scene-kitchen-evening", "scene-den-evening"],
    }
    document = fixture("evening")
    steps_of(document).append({"run": {"target_label": "Evening"}})
    quick, scene = (configured_callers(parsed(document), name)["gaps"] for name in ("qa-evening", "scene-den-evening"))
    assert quick[0]["may_be_this_item"] and quick[0]["target"]["candidates"] == ["qa-evening"]
    assert len(scene) == 1 and "may_be_this_item" not in scene[0]


def test_a_target_missing_from_the_map_stays_visible():
    report = configured_actions(saved("gaps"), "button-hall-2")
    assert report["steps"][0]["target"] == {"id": "qa-retired", "unresolved": "not-in-map"}
    assert [gap["reason"] for gap in report["gaps"]] == ["unresolved-target"] and not report["exhaustive"]


def test_a_cycle_is_flagged_once_in_each_direction():
    setup = saved("gaps")
    forward = configured_actions(setup, "button-hall-1-hold")
    assert outline(forward)[:4] == [
        (0, "button-hall-1-hold 1", "run", "qa-movie"), (1, "qa-movie 1", "run", "sequence-dim"),
        (2, "sequence-dim 1", "operate", "den-lamp"), (2, "sequence-dim 2", "run", "qa-movie"),
    ]
    assert [bool(row.get("cycle")) for row in forward["steps"]] == [False, False, False, True, False, False]
    reverse = configured_callers(setup, "scene-den-evening")
    assert {" > ".join(route): bool(row.get("cycle")) for route, row in zip(routes(reverse), reverse["callers"])} == {
        "button-hall-1-hold 1 > qa-movie 2": False, "qa-movie 2": False, "sequence-dim 2 > qa-movie 2": False,
        "qa-movie 1 > sequence-dim 2 > qa-movie 2": True,
    }
    loop = made(sequences=[holds("again", run("again"))])
    assert configured_actions(loop, "again")["steps"][0]["cycle"] and configured_callers(loop, "again")["callers"][0]["cycle"]


def test_an_unknown_step_is_reported_but_never_followed_or_counted():
    setup = saved("gaps")
    report = configured_callers(setup, "scene-kitchen-evening")
    row, = report["callers"]
    assert row["unclassified"] and row["path"][0]["text"] == "Stop" and report["trigger_count"] == 0
    leave = configured_actions(setup, "schedule-leave")
    assert [row["op"] for row in leave["steps"]] == ["unknown", "if", "run", "unknown"]
    assert {gap["reason"] for gap in leave["gaps"]} == {"unknown-operation", "item-coverage"}
    fade = {"unknown": {"text": "Fade", "target": "scene"}}
    behind = made(
        buttons=[holds("button", run("qa")), holds("fader", fade)], quick_actions=[holds("qa", fade)],
        sequences=[holds("sequence", recall("scene"))], scenes=[item("scene", coverage="complete", devices=[])],
    )
    callers = configured_callers(behind, "scene")
    assert routes(callers) == [["sequence 1"], ["fader 1"], ["qa 1"]] and callers["trigger_count"] == 0
    assert len(configured_actions(behind, "button")["steps"]) == 2


@pytest.mark.parametrize("section", ["buttons", "schedules", "events", "quick_actions", "sequences"])
def test_callers_are_exhaustive_only_if_every_kind_that_holds_steps_was_covered(section):
    document = fixture("evening")
    document[section]["coverage"] = "partial"
    report = configured_callers(parsed(document), "scene-kitchen-evening")
    assert report["trigger_count"] == 2 and not report["exhaustive"]
    assert report["gaps"] == [{"reason": "kind-coverage", "kind": SECTIONS[section], "coverage": "partial"}]


def test_only_gaps_that_could_hide_a_route_count_against_it():
    document = fixture("evening")
    document["scenes"]["coverage"] = document["devices"]["coverage"] = "partial"
    document["quick_actions"]["items"][1]["steps"] = [{"operate": {"target_label": "Fan", "operation": "On"}}]
    setup = parsed(document)
    assert configured_callers(setup, "scene-kitchen-evening")["exhaustive"]
    assert [gap["reason"] for gap in configured_callers(setup, "porch-light")["gaps"]] == ["kind-coverage", "unresolved-target"]
    document["quick_actions"]["items"][1]["steps"] = [{"run": {"target_label": "Fan"}}]
    assert not configured_callers(parsed(document), "scene-kitchen-evening")["exhaustive"]


def test_a_device_is_traced_through_scenes_and_apart_from_the_conditions_that_read_it():
    setup = saved("evening")
    pendants = configured_callers(setup, "kitchen-pendants")
    assert ["button-kitchen-2 1", "qa-evening 2", "scene-kitchen-evening 1"] in routes(pendants)
    assert pendants["trigger_count"] == 2
    sensor = configured_callers(setup, "dusk-sensor")
    assert sensor["callers"] == [] and sensor["tested_by_count"] == 1 and sensor["untraced_conditions"] == 0
    assert sensor["tested_by"][0]["item"]["id"] == "schedule-sunset"
    assert "schedules" in {record["id"] for record in sensor["evidence"]}
    assert configured_callers(saved("gaps"), "den-lamp")["untraced_conditions"] == 1


def test_questions_the_map_cannot_answer_are_refused_instead_of_answered_with_nothing():
    setup = saved("evening")
    assert "which events it raises" in refused("MAP-QUERY-INVALID", lambda: configured_actions(setup, "dusk-sensor"))
    assert "only as text" in refused("MAP-QUERY-INVALID", lambda: configured_callers(setup, "schedule-sunset"))
    unassigned = configured_actions(made(buttons=[holds("spare")]), "spare")
    assert unassigned["steps"] == [] and unassigned["exhaustive"]


def test_nested_branches_keep_position_guards_and_only_certain_delays():
    setup = made(
        sequences=[holds(
            "sequence", delay(2),
            when("A", [delay(3), when("B", [recall("scene")], [delay(9)]), recall("scene")]),
            recall("scene"),
        )],
        scenes=[item("scene", coverage="complete", devices=[])],
    )
    hops = [row["path"][0] for row in configured_callers(setup, "scene")["callers"]]
    assert [(hop["step"], hop["after_delay_seconds"]) for hop in hops] == [("2.then.2.then.1", 5), ("2.then.3", 5), ("3", 2)]
    assert [guard["condition"] for guard in hops[0]["when"]] == ["A", "B"] and "when" not in hops[2]


def test_a_conditional_route_says_when_it_is_not_the_only_one():
    def callers(*more):
        return configured_callers(made(
            buttons=[holds("button", run("qa"))], quick_actions=[holds("qa", when("Dark", [recall("a")]), *more)],
            sequences=[holds("seq", recall("a"))], scenes=SCENES,
        ), "a")

    report = callers(run("seq"))
    assert routes(report) == [["button 1", "qa 1.then.1"], ["qa 1.then.1"], ["seq 1"], ["qa 2", "seq 1"]]
    assert [row.get("other_routes") for row in report["callers"]] == [True, None, None, None]
    assert not any("other_routes" in row for row in callers()["callers"])


def test_a_loop_is_not_taken_for_another_route():
    def flagged(key, *loop):
        report = configured_callers(made(
            buttons=[holds("button", run("qa"))], quick_actions=[holds("qa", run("loop"), recall("a"))],
            sequences=[holds("loop", *loop), holds("far", recall("a"))], scenes=SCENES,
        ), "a")
        return {route[0] for route, row in zip(routes(report), report["callers"]) if row.get(key)}

    assert flagged("cycle", run("qa")) == {"qa 1"} and flagged("other_routes", run("qa")) == set()
    # The loop now also reaches the scene without going back through the Quick Action.
    assert flagged("cycle", run("qa"), run("far")) == {"qa 1"}
    assert flagged("other_routes", run("qa"), run("far")) == {"button 1", "loop 1", "qa 1"}


def test_a_search_that_is_cut_short_never_calls_a_path_the_only_one(monkeypatch):
    setup = saved("gaps")
    assert not any("other_routes" in row for row in configured_callers(setup, "scene-den-evening")["callers"])
    monkeypatch.setattr(setup_references, "MAX_SEARCH", 0)
    assert configured_callers(setup, "scene-den-evening")["callers"][0]["other_routes"]


def test_a_list_says_when_an_item_it_leaves_out_could_match():
    lamp, spare = item("lamp", room="Hall", native_ids={"id": "4"}), item("spare")
    setup = made(devices=[lamp, spare])
    for query, count in (({}, 0), ({"room": "Hall"}, 1), ({"native_id": 4}, 1), ({"native_id": 5, "room": "Hall"}, 1),
                         ({"native_id": 5, "label": "lamp"}, 0), ({"room": "Den", "kind": "scene"}, 0)):
        page = list_items(setup, **query)
        assert (page["unrecorded_count"], page["exhaustive"]) == (count, not count), query
    partial = made(devices=("partial", [lamp]))
    assert not list_items(partial)["exhaustive"] and list_items(partial, kind="scene")["exhaustive"]


def test_the_longest_facts_leave_a_whole_answer_bounded_and_its_counts_true():
    text, names = "\u00e9" * 256, [f"d{n}" for n in range(8)]
    step = {"unknown": {"text": text, "target_label": text}}
    for _ in range(setup_map.MAX_NESTING):
        step = when(text, [step], tests=names)
    setup = made(
        quick_actions=[holds(f"q{n}", step, label=text, room=text) for n in range(40)],
        devices=[item(name, label=text, room=text) for name in names],
    )
    report = configured_callers(setup, "d0")
    assert report["gap_count"] == 40 and report["tested_by_count"] == 40 * setup_map.MAX_NESTING
    assert 0 < len(report["gaps"]) < MAX_LISTED and 0 < len(report["tested_by"]) < MAX_LISTED
    assert len(json.dumps(report)) < 2 * MAX_PAGE_BYTES


def test_many_routes_through_shared_items_stay_bounded_and_page_without_loss():
    layers, width = 12, 6
    setup = made(
        quick_actions=[
            holds(f"q{a}-{b}", *([run(f"q{a + 1}-{c}") for c in range(width)] if a + 1 < layers else [recall("scene")]))
            for a in range(layers) for b in range(width)
        ],
        scenes=[item("scene", coverage="complete", devices=[])],
    )

    def pages(answer, start, key):
        rows, offset = [], 0
        while offset is not None:
            report = answer(setup, start, limit=200, offset=offset)
            assert len(json.dumps(report[key])) <= MAX_PAGE_BYTES
            assert report["truncated"] == (report["next_offset"] is not None)
            rows += report[key]
            offset = report["next_offset"]
        assert len(rows) == report["total"]
        return rows

    callers = pages(configured_callers, "scene", "callers")
    first = {(row["path"][0]["item"]["id"], row["path"][0]["step"]) for row in callers}
    assert len(first) == len(callers) == (layers - 1) * width * width + width
    assert callers[-1]["distance"] == layers and callers[-1]["path_truncated"] and len(callers[-1]["path"]) == MAX_PATH
    steps = pages(configured_actions, "q0-0", "steps")
    assert len(steps) == width + (layers - 2) * width * width + width
    assert sum(not row.get("listed_above") for row in steps if row["op"] == "run") == (layers - 1) * width
    for query in ({"limit": 0}, {"limit": 201}, {"limit": True}, {"offset": -1}):
        refused("MAP-QUERY-INVALID", lambda: configured_callers(setup, "scene", **query))


def test_long_gap_lists_are_cut_in_answers_and_paged_in_full():
    setup = made(sequences=[holds("sequence", *({"unknown": {"text": f"Step {n}"}} for n in range(30)))])
    report = configured_actions(setup, "sequence", limit=1)
    assert report["gap_count"] == 30 and len(report["gaps"]) == MAX_LISTED and report["next_offset"] == 1
    page = list_gaps(setup, limit=20, offset=20)
    assert page["total"] == 30 and [row["text"] for row in page["gaps"]] == [f"Step {n}" for n in range(20, 30)]
    reasons = {row["reason"] for row in list_gaps(saved("gaps"))["gaps"]}
    assert reasons == {"kind-coverage", "item-coverage", "unresolved-target", "unknown-operation", "condition-subject"}


SCENES = [item(name, coverage="complete", devices=[]) for name in ("a", "b")]


@pytest.mark.parametrize("before, after, expected", [
    ([recall("a")], [delay(1), recall("a")], [("step-added", None, "1")]),
    ([delay(1), recall("a")], [recall("a")], [("step-removed", "1", None)]),
    ([recall("a"), recall("b")], [recall("b"), recall("a")], [("step-moved", "1", "2")]),
    ([delay(5), delay(10)], [delay(10), delay(10)], [("step-changed", "1", "1")]),
    ([delay(5)], [delay(5), delay(5)], [("step-added", None, "2")]),
    ([recall("a"), delay(1)], [delay(2), recall("b"), delay(1)], [("step-added", None, "1"), ("step-changed", "1", "2")]),
    ([when("X", [recall("a")])], [when("Y", [recall("a")])], [("step-changed", "1", "1")]),
    ([when("X", [recall("a")])], [when("X", [], [recall("a")])], [("step-moved", "1.then.1", "1.else.1")]),
    ([when("X", [recall("a")]), when("Y", [])], [when("X", []), when("Y", [recall("a")])],
     [("step-moved", "1.then.1", "2.then.1")]),
    ([when("X", [recall("a")])], [when("X", []), when("Z", [recall("a")])],
     [("step-added", None, "2"), ("step-moved", "1.then.1", "2.then.1")]),
    ([when("X", []), when("Z", [recall("a")])], [when("X", [recall("a")])],
     [("step-moved", "2.then.1", "1.then.1"), ("step-removed", "2", None)]),
    ([when("X", [when("Y", [recall("a")])])], [when("X", [when("Y", []), when("Z", [recall("a")])])],
     [("step-added", None, "1.then.2"), ("step-moved", "1.then.1.then.1", "1.then.2.then.1")]),
    ([when("X", [recall("a")]), when("Y", [recall("a")])], [when("Y", [recall("a")])],
     [("step-removed", "1", None), ("step-removed", "1.then.1", None)]),
    ([when("X", [], tests=["a", "b"])], [when("X", [], tests=["b", "a"])], []),
])
def test_step_edits_are_reported_where_they_happened(before, after, expected):
    report = configured_changes(*(made(sequences=[holds("s", *steps)], scenes=SCENES) for steps in (before, after)))
    assert [
        (row["change"], *((row[side] or {}).get("step") for side in ("before", "after"))) for row in report["changes"]
    ] == expected
    assert all(row["established"] for row in report["changes"])


def test_scene_devices_are_compared_without_order():
    def scene(*devices):
        return made(
            scenes=[item("scene", coverage="complete", devices=[{"target": t, "setting": s} for t, s in devices])],
            devices=[item("x"), item("y"), item("z")],
        )

    before = scene(("x", "1"), ("y", "2"))
    assert configured_changes(before, scene(("y", "2"), ("x", "1")))["changes"] == []
    changed, = configured_changes(before, scene(("y", "2"), ("x", "9")))["changes"]
    assert (changed["change"], changed["before"]["setting"], changed["after"]["setting"]) == ("step-changed", "1", "9")
    swapped = configured_changes(before, scene(("x", "1"), ("z", "2")))["changes"]
    assert sorted(row["change"] for row in swapped) == ["step-added", "step-removed"]


@pytest.mark.parametrize("before, after", [
    ([{"recall": {"target_label": "a"}}], [recall("a")]),
    ([{"unknown": {"text": "Recall a"}}], [recall("a")]),
    ([when("X", [], tests=None)], [when("X", [], tests=["a"])]),
    ([when("X", [], tests=["a"]), delay(1)], [delay(1), when("X", [], tests=None)]),
])
def test_a_step_written_down_in_more_detail_is_not_an_established_change(before, after):
    report = configured_changes(*(made(sequences=[holds("s", *steps)], scenes=SCENES) for steps in (before, after)))
    assert report["changes"] and not any(row["established"] for row in report["changes"]) and not report["exhaustive"]


def test_a_setting_that_was_not_seen_is_a_gap_and_not_a_change():
    document = fixture("evening")
    devices = document["scenes"]["items"][0]["devices"]
    devices[0]["setting"], devices[1]["setting"] = None, "Open"
    devices.append({"target": "den-lamp", "setting": None})
    seen, unseen = saved("evening"), parsed(document)
    for maps, whole in (((seen, unseen), "step-added"), ((unseen, seen), "step-removed")):
        report = configured_changes(*maps)
        assert {
            (row["after"] or row["before"])["target"]["id"]: (row["change"], row["established"]) for row in report["changes"]
        } == {"kitchen-pendants": ("step-changed", False), "kitchen-shade": ("step-changed", True), "den-lamp": (whole, True)}
        assert not report["exhaustive"]
    actions = configured_actions(unseen, "schedule-sunset")
    assert [gap["reason"] for gap in actions["gaps"]] == ["setting-not-seen"] * 2 and not actions["exhaustive"]
    assert list_gaps(unseen)["total"] == 2 and configured_callers(unseen, "kitchen-pendants")["exhaustive"]


def test_partial_evidence_never_establishes_an_addition_removal_or_edit():
    scene = item("scene", coverage="complete", devices=[])
    known = made(buttons=[holds("one", recall("scene"))], scenes=[scene])
    fewer = made(buttons=("partial", []), scenes=[scene])
    for old, new, change in ((known, fewer, "item-removed"), (fewer, known, "item-added")):
        row, = configured_changes(old, new)["changes"]
        assert row["change"] == change and not row["established"]
    assert configured_changes(known, made(scenes=[scene]))["changes"][0]["established"]
    seen_part = made(buttons=[item("one", coverage="partial", steps=[])], scenes=[scene])
    assert not configured_changes(known, seen_part)["changes"][0]["established"]
    unseen = configured_changes(known, made(buttons=[item("one", coverage="not-observed")], scenes=[scene]))
    assert unseen["changes"] == [] and unseen["gaps"][0]["map"] == "after" and not unseen["exhaustive"]
    vague = made(buttons=[holds("one", {"recall": {"target_label": "scene"}})], scenes=[scene])
    same = configured_changes(vague, vague)
    assert same["changes"] == [] and not same["exhaustive"]


@pytest.mark.parametrize("step", [run("qa"), {"run": {"target_label": "party"}}, when("X", [], tests=["qa"])])
def test_an_item_the_other_map_names_in_a_step_is_not_established_as_added_or_removed(step):
    listed, unlisted = (
        made(buttons=[holds("button", step)], quick_actions=found) for found in ([holds("qa", label="Party")], [])
    )
    for maps, change in (((unlisted, listed), "item-added"), ((listed, unlisted), "item-removed")):
        row, = configured_changes(*maps)["changes"]
        assert row["change"] == change and not row["established"]


def one_scene(name: str, label: str = "Evening", target: str | None = None, **fields) -> SetupMap:
    return made(
        buttons=[holds("button", recall(target or name))],
        scenes=[item(name, label=label, coverage="complete", devices=[], **fields)],
    )


@pytest.mark.parametrize("before, after, established", [
    (one_scene("s-1"), one_scene("s-2"), False),
    (one_scene("s-1"), one_scene("s-2", room="Den"), False),
    (one_scene("s-1", native_ids={"scene_id": "4"}), one_scene("s-2", "Party", native_ids={"scene_id": "4"}), False),
    (one_scene("s-1", room="Kitchen"), one_scene("s-2", room="Den"), True),
    (one_scene("s-1"), one_scene("s-2", "Party"), True),
])
def test_a_new_id_alone_does_not_establish_a_new_item_or_a_reassigned_step(before, after, established):
    rows = configured_changes(before, after)["changes"]
    assert {row["change"]: row["established"] for row in rows} == dict.fromkeys(
        ("step-changed", "item-removed", "item-added"), established,
    )


def test_a_step_whose_target_neither_map_lists_leaves_only_a_changed_target_open():
    def established(before, after):
        row, = configured_changes(before, after)["changes"]
        assert row["change"] == "step-changed"
        return row["established"]

    assert not established(one_scene("s", target="gone"), one_scene("s", target="lost"))
    assert established(one_scene("s", target="gone"), one_scene("s"))
    lamp = [made(buttons=[holds("button", {"operate": {"target": "lamp", "operation": how}})]) for how in ("On", "Off")]
    assert established(*lamp)


def test_details_are_compared_by_id_and_a_rename_is_not_a_reassignment():
    before = made(
        buttons=[holds("one", run("qa"), room="Hall", fires="Press", native_ids={"device_id": "4"})],
        quick_actions=[holds("qa", label="Old")],
    )
    after = made(
        buttons=[holds("one", run("qa"), fires="Hold", native_ids={"device_id": "5"})],
        quick_actions=[holds("qa", label=None, native_ids={"id": "9"})],
    )
    rows = {(row["item"]["id"], row["change"]): row for row in configured_changes(before, after)["changes"]}
    assert {key: row["established"] for key, row in rows.items()} == {
        ("one", "room-changed"): False, ("one", "fires-changed"): True, ("one", "native-ids-changed"): False,
        ("qa", "label-changed"): True,
    }
    assert [rows["qa", "label-changed"][side] for side in ("before", "after")] == ["Old", None]


@pytest.mark.parametrize("change, message", [
    ({"system": "another-home"}, "different system"), ({"origin": "setup-observation"}, "different origin"),
    ({"observed_at": "2026-02-01T00:00:00Z"}, "older map first"),
])
def test_maps_that_cannot_be_compared_are_refused(change, message):
    before = parsed({**fixture("evening"), **change})
    assert message in refused("MAP-DIFF-MISMATCH", lambda: configured_changes(before, saved("evening-after")))


def test_an_id_reused_for_another_kind_and_a_new_firmware_are_called_out():
    message = refused("MAP-DIFF-MISMATCH", lambda: configured_changes(
        made(quick_actions=[holds("one")]), made(sequences=[holds("one")]),
    ))
    assert message == "one is a quick-action in one map and a sequence in the other"
    updated = parsed({**fixture("evening-after"), "firmware": "synthetic-2"})
    report = configured_changes(saved("evening"), updated)
    assert report["firmware_changed"] and report["after"]["firmware"] == "synthetic-2"


def steps_of(document: dict) -> list:
    return document["buttons"]["items"][0]["steps"]


def nested(depth: int) -> dict:
    step = delay(1)
    for _ in range(depth):
        step = when("X", [step])
    return step


@pytest.mark.parametrize("change, message", [
    (lambda d: d.update(schema_version="other/v1"), "schema_version: "),
    (lambda d: d.pop("events"), "map: has no events"),
    (lambda d: d.pop("firmware"), "map: has no firmware"),
    (lambda d: d.update(extra=1), "map: has a field the schema does not allow"),
    (lambda d: steps_of(d).append({"toggle": {"target": "qa-evening"}}), "steps/1: has a field the schema does not allow"),
    (lambda d: steps_of(d).append({**run("qa-evening"), **delay(1)}), "buttons/items/0/steps/1: "),
    (lambda d: steps_of(d).append({"recall": {"target": "scene-den-evening", "target_label": "Evening"}}), "steps/1/recall: "),
    (lambda d: steps_of(d).append({"operate": {"operation": "On"}}), "steps/1/operate: "),
    (lambda d: steps_of(d).append(delay(True)), "steps/1/delay/seconds: "),
    (lambda d: steps_of(d).append({"if": {"condition": "X", "then": []}}), "steps/1/if: has no tests"),
    (lambda d: steps_of(d).append(recall("qa-evening")), "uses recall on qa-evening, a quick-action"),
    (lambda d: steps_of(d).append(nested(setup_map.MAX_NESTING + 1)), "nests more than 8 conditions"),
    (lambda d: steps_of(d).append(nested(300)), "nested too deeply"),
    (lambda d: d["devices"]["items"][0].update(label="Line\n"), "devices/items/0/label: "),
    (lambda d: d["devices"]["items"][0].update(id="lamp\n"), "devices/items/0/id: "),
    (lambda d: d["devices"]["items"].append(d["devices"]["items"][0]), "names two items"),
    (lambda d: d["devices"]["items"][0].update(evidence=["nowhere"]), "cites evidence nowhere"),
    (lambda d: d["scenes"]["items"][0].update(native_ids={"scene_id": "46"}), "have the same native_ids"),
    (lambda d: d["evidence"].append(d["evidence"][0]), "appears twice"),
    (lambda d: d["evidence"][0].update(observed_at="2026-01-10T18:00:01Z"), "newer than the map"),
    (lambda d: d.update(observed_at="2026-02-30T00:00:00Z"), "not on the calendar"),
    (lambda d: d.update(observed_at="2026-01-10T18:00:00"), "observed_at: "),
    (lambda d: d["buttons"].update(coverage="not-observed"), "its coverage is partial or complete"),
    (lambda d: d["buttons"]["items"][0].pop("steps"), "needs its steps or devices listed"),
    (lambda d: d["buttons"]["items"][0].update(coverage="not-observed"), "needs its steps or devices listed"),
])
def test_contradictory_or_unsupported_maps_are_refused_by_place(change, message):
    document = fixture("evening")
    change(document)
    assert message in refused("MAP-INVALID", lambda: parsed(document))


@pytest.mark.parametrize("payload", [b"", b"\xff", b"[]", b"{}", pytest.param(b"[" * 100_000, id="deeply-nested")])
def test_bytes_that_are_not_a_map_are_refused(payload):
    refused("MAP-INVALID", lambda: parse_setup_map(payload))


@pytest.mark.parametrize("old, new, message", [
    ('"firmware": "synthetic-1"', '"firmware": "synthetic-1", "firmware": "synthetic-2"', "repeats a key"),
    ('"seconds": 30', '"seconds": NaN', "NaN is not a JSON number"),
    ('"label": "Shade"', '"label": "\\ud800"', "surrogates not allowed"),
])
def test_a_map_the_schema_would_accept_is_still_refused_for_loose_json(old, new, message):
    text = json.dumps(fixture("evening"))
    assert text.count(old) == 1 and parse_setup_map(text.encode()).items
    assert message in refused("MAP-INVALID", lambda: parse_setup_map(text.replace(old, new).encode()))


def test_times_are_reported_in_utc():
    assert parsed({**fixture("evening"), "observed_at": "2026-01-10T13:00:00-05:00"}).source["observed_at"] == "2026-01-10T18:00:00Z"


def places(node, path=()):
    yield path
    for key, child in node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ():
        yield from places(child, (*path, key))


def test_the_quick_check_agrees_with_jsonschema_about_every_value():
    schema = json.loads(setup_map.SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    document = {**fixture("evening"), **{name: {"coverage": "complete", "items": []} for name in SECTIONS}}
    document["evidence"] = [{"id": "notes", "description": "Made", "observed_at": "2026-01-01T00:00:00Z", "sha256": "0" * 64}]
    document["buttons"]["items"] = [holds(
        "button", when("X", [run("qa")], [{"operate": {"target": "lamp", "operation": "On"}}], tests=["lamp"]), delay(1),
        {"unknown": {"text": "X", "target_label": "Y"}}, room="Hall", fires="Press", native_ids={"id": "1"},
    )]
    document["scenes"]["items"] = [item("scene", coverage="complete", devices=[{"target": "lamp", "setting": None}])]
    verdicts = Counter()
    for path in places(document):
        for value in (None, True, -1, 86401, "", "a", "a b\n", "a" * 257, [], ["a", "a"], ["b"] * 9, {}, {"a": "b"}):
            changed = [deepcopy(document)]
            *holders, key = (0, *path)
            parent = changed
            for name in holders:
                parent = parent[name]
            parent[key] = value
            problem = setup_map._CHECK(changed[0])
            assert (problem is None) == validator.is_valid(changed[0]), (path, value, problem)
            verdicts[problem is None] += 1
    assert setup_map._CHECK(document) is None and min(verdicts.values()) > 20


def test_a_schema_keyword_the_quick_check_does_not_cover_is_refused():
    with pytest.raises(ValueError, match="multipleOf"):
        setup_map._compiled({"type": "number", "multipleOf": 5}, {})


def largest(day: int, **sections) -> dict:
    """As many steps as a map holds, each of them different on another day."""

    document = {**fixture("evening"), "observed_at": f"2026-02-0{day}T00:00:00Z", "evidence": [{"id": "notes", "description": "x"}]}
    document |= {name: {"coverage": "complete", "items": sections.get(name, [])} for name in SECTIONS}
    count = setup_map.MAX_ITEM_STEPS
    document["sequences"]["items"] = [
        holds(f"s{n}", *(delay(step if step % 2 else step + day * 1000) for step in range(count)))
        for n in range(setup_map.MAX_STEPS // count)
    ]
    return document


def cost(call) -> float:
    start = time.process_time()
    call()
    return time.process_time() - start


def test_the_largest_maps_are_cheap_to_check_refuse_and_compare():
    # Well above what these take, and well below a check through jsonschema or a table with a cell for each pair of steps.
    facts = {"native_ids": {f"n{n}": "9" for n in range(7)}, "evidence": ["notes"], "label": "Lamp", "room": "Hall"}
    devices = [{"id": f"d{n}", **facts, "native_ids": {**facts["native_ids"], "id": str(n)}} for n in range(4900)]
    full = largest(1, devices=devices)
    assert cost(lambda: parsed(full)) < 5
    full["devices"]["items"][-1] = {}
    assert cost(lambda: refused("MAP-INVALID", lambda: parsed(full))) < 5
    before, after = (parsed(largest(day)) for day in (1, 2))
    report = {}
    assert cost(lambda: report.update(configured_changes(before, after))) < 2
    assert report["total"] == setup_map.MAX_STEPS // 2


def test_shared_steps_are_those_of_the_plain_table():
    def plain(a, b):
        best = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
        for i in reversed(range(len(a))):
            for j in reversed(range(len(b))):
                best[i][j] = best[i + 1][j + 1] + 1 if a[i] == b[j] else max(best[i + 1][j], best[i][j + 1])
        i = j = 0
        while i < len(a) and j < len(b):
            if a[i] == b[j]:
                yield i, j
                i, j = i + 1, j + 1
            elif best[i + 1][j] >= best[i][j + 1]:
                i += 1
            else:
                j += 1

    chance = random.Random(1)
    for _ in range(400):
        a, b = ([chance.randrange(1, 5) for _ in range(chance.randrange(14))] for _ in range(2))
        assert list(setup_references._shared(a, b)) == list(plain(a, b)), (a, b)


def test_only_a_bounded_regular_file_is_read(tmp_path):
    link, pipe = tmp_path / "link.json", tmp_path / "pipe.json"
    link.symlink_to(DATA / "home-setup-map-evening.json")
    if hasattr(os, "mkfifo"):
        os.mkfifo(pipe)
        refused("MAP-FILE-UNSAFE", lambda: load_setup_map(pipe))
    for path in (tmp_path, link):
        refused("MAP-FILE-UNSAFE", lambda: load_setup_map(path))
    refused("MAP-FILE-ABSENT", lambda: load_setup_map(tmp_path / "absent.json"))
    large = tmp_path / "large.json"
    large.write_bytes(b" " * (setup_map.MAX_MAP_BYTES + 1))
    refused("MAP-TOO-LARGE", lambda: load_setup_map(large))
    refused("MAP-TOO-LARGE", lambda: parse_setup_map(large.read_bytes()))


@pytest.mark.parametrize("feature", ["supports_dir_fd", "O_DIRECTORY", "O_NOFOLLOW"])
def test_posix_server_requires_safe_relative_opens_but_local_maps_remain_readable(monkeypatch, feature):
    path = DATA / "home-setup-map-evening.json"
    monkeypatch.setattr(setup_map, "_open", setup_map._open_posix)
    if feature == "supports_dir_fd":
        monkeypatch.setattr(os, feature, set())
    else:
        monkeypatch.delattr(os, feature, raising=False)
    refused("MAP-SERVER-UNSUPPORTED", lambda: load_setup_map(path, DATA))
    assert load_setup_map(path).items


def test_a_link_at_the_programs_root_is_refused(tmp_path):
    link = tmp_path / "programs"
    link.symlink_to(DATA, target_is_directory=True)
    refused("MAP-FILE-UNSAFE", lambda: load_setup_map(link / "home-setup-map-evening.json", link))


def test_server_open_cannot_walk_up_from_the_programs_root(tmp_path):
    root = tmp_path / "programs"
    root.mkdir()
    (tmp_path / "outside.json").write_bytes((DATA / "home-setup-map-evening.json").read_bytes())
    refused("MAP-FILE-UNSAFE", lambda: load_setup_map(root / ".." / "outside.json", root))


@pytest.mark.skipif(os.name != "nt", reason="Windows directory sharing")
def test_windows_keeps_the_checked_folder_until_the_file_is_open(tmp_path, monkeypatch):
    from simplwin_home import _windows_map

    root = tmp_path / "programs"
    folder = root / "home"
    folder.mkdir(parents=True)
    path = folder / "map.json"
    path.write_bytes((DATA / "home-setup-map-evening.json").read_bytes())
    real = _windows_map._open
    checked = []

    def open_component(part, *, directory):
        if not directory:
            with pytest.raises(PermissionError):
                folder.rename(root / "moved")
            checked.append(part)
        return real(part, directory=directory)

    monkeypatch.setattr(_windows_map, "_open", open_component)
    assert load_setup_map(path, root).items
    assert checked == [path]
    folder.rename(root / "moved")


def test_a_file_that_becomes_a_link_as_it_is_opened_is_refused(tmp_path, monkeypatch):
    path, other = tmp_path / "map.json", DATA / "home-setup-map-evening.json"
    path.write_bytes(other.read_bytes())
    assert load_setup_map(path).items and load_setup_map(path, tmp_path).items
    real = setup_map._open

    def swapped(name, root):
        path.unlink(missing_ok=True)
        path.symlink_to(other)
        return real(name, root)

    monkeypatch.setattr(setup_map, "_open", swapped)
    for root in (None, tmp_path):
        path.unlink()
        path.write_bytes(other.read_bytes())
        refused("MAP-FILE-UNSAFE", lambda: load_setup_map(path, root))


def test_more_steps_than_a_map_can_hold_are_refused_before_the_schema_check(monkeypatch):
    document = fixture("evening")
    steps_of(document).extend([delay(1)] * (setup_map.MAX_OBJECTS // 2))
    monkeypatch.setattr(setup_map, "_CHECK", None)
    refused("MAP-TOO-LARGE", lambda: parsed(document))


def test_item_and_step_limits_are_refused(monkeypatch):
    for name, limit, code in (("MAX_ITEMS", 3, "MAP-TOO-LARGE"), ("MAX_STEPS", 5, "MAP-TOO-LARGE"),
                              ("MAX_ITEM_STEPS", 2, "MAP-INVALID")):
        with monkeypatch.context() as patch:
            patch.setattr(setup_map, name, limit)
            refused(code, lambda: saved("evening"))
