"""The two Setup map tools through a client, with the grants and paths that bound them."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
import socket
import threading
from unittest.mock import patch

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client

from mcp_server import access
from mcp_server.access import context, errors
from mcp_server.access.tokens import Principal
import mcp_server.simpl_mcp as server
from simplwin_home import cli, setup_queries
from simplwin_home.setup_map import KINDS

TOOLS = {"home_map_read", "home_map_diff"}
DATA = Path(setup_queries.__file__).parent / "tests" / "data"
EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "home-setup-map"
SECRET = "k" + secrets.token_hex(12)


def principal(*, operations=("read",), corpus=("home",), namespace="map-reader"):
    grant = access.build_grant(
        subject=namespace, audience="simplwin-mcp", operations=operations, targets=[], corpus=list(corpus),
        output_namespace=namespace,
    )
    return Principal(token_id="1" * 32, grant=grant, expires_utc="2030-01-01T00:00:00Z")


@pytest.fixture(autouse=True)
def quiet():
    """FastMCP renders a traceback for each refused call, which takes far longer than the call itself."""

    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.fixture
def as_caller():
    tokens = []

    def bind(**options):
        tokens.append(context.bind(principal(**options))[1])

    yield bind
    for token in reversed(tokens):
        context.unbind(token)


@pytest.fixture
def programs(tmp_path, monkeypatch):
    root = tmp_path / "programs"
    for corpus in ("home", "other"):
        (root / corpus).mkdir(parents=True)
        for name in ("evening", "evening-after", "gaps"):
            shutil.copyfile(DATA / f"home-setup-map-{name}.json", root / corpus / f"{name}.json")
    (tmp_path / "output").mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", root.resolve())
    monkeypatch.setattr(server, "OUTPUT_ROOT", (tmp_path / "output").resolve())
    return root


def offline(task):
    with asyncio.Runner() as runner:
        # The Windows event loop creates its own socket pair before the client starts.
        runner.get_loop()
        with patch.object(socket.socket, "connect", lambda *_: pytest.fail("opened a connection")):
            return runner.run(task)


def ask(name, **arguments):
    async def call():
        async with Client(server.mcp) as client:
            return await client.call_tool(name, arguments, raise_on_error=False)

    result = offline(call())
    return result.is_error, result.content[0].text


def answer(name, **arguments):
    failed, text = ask(name, **arguments)
    assert not failed, text
    return json.loads(text)


def refusal(name, **arguments):
    failed, text = ask(name, **arguments)
    assert failed, text[:500]
    return text


def each_input(path):
    """The calls that read `path`, in each place a caller can name it."""

    return [("home_map_read", {"path": path}), ("home_map_diff", {"before": path, "after": "home/evening-after.json"}),
            ("home_map_diff", {"before": "home/evening.json", "after": path})]


def chain(count, label="Step"):
    """Quick Actions that each run the next one."""

    document = json.loads((DATA / "home-setup-map-evening.json").read_text(encoding="utf-8"))
    for part in document.values():
        if isinstance(part, dict):
            part["items"] = []
    document["quick_actions"]["items"] = [
        {"id": f"qa-{number}", "label": f"{label} {number} " + "x" * 60, "coverage": "complete",
         "steps": [{"run": {"target": f"qa-{number + 1}"}}] if number + 1 < count else [],
         "evidence": [document["evidence"][0]["id"]]}
        for number in range(count)
    ]
    return json.dumps(document)


def pages(name, rows, **arguments):
    offset, found = 0, []
    while offset is not None:
        failed, text = ask(name, offset=offset, **arguments)
        assert not failed, text
        page = json.loads(text)
        assert len(text.encode()) < 64 * 1024 and 0 < page["returned"] == len(page[rows]) <= arguments["limit"]
        assert page["truncated"] is (page["next_offset"] is not None)
        found.append(page)
        offset = page["next_offset"]
    return found


def test_the_tools_need_only_read_access_and_stay_in_the_field_profile():
    assert TOOLS <= server.FIELD_ONLY_TOOLS
    reader = principal()
    assert set(access.visible_tools(reader, sorted(TOOLS))) == TOOLS
    for name in TOOLS:
        assert access.decide(reader, name, {}, default_slot=1).allowed
        tool = access.classify(name)
        assert tool.operation == "read" and not (tool.home_logs or tool.takes_slot or tool.local_only)


def test_the_descriptions_and_the_guide_tell_an_agent_what_to_ask(programs):
    async def listed():
        async with Client(server.mcp) as client:
            return {tool.name: tool for tool in await client.list_tools()}

    tools = offline(listed())
    assert TOOLS <= set(tools)
    assert all(kind in tools["home_map_read"].description for kind in KINDS)
    assert all(name in server._start_guide() for name in TOOLS)


def test_a_client_can_trace_a_scene_a_button_and_a_change(programs):
    for name in ("first-visit.json", "second-visit.json"):
        shutil.copyfile(EXAMPLES / name, programs / "home" / name)
    first = "home/first-visit.json"
    callers = answer("home_map_read", path=first, view="callers", label="Evening", room="Kitchen")
    assert {row["path"][0]["item"]["id"] for row in callers["callers"] if row["trigger"]} == {
        "schedule-sunset", "button-kitchen-2"}
    assert callers["actual_caller"] is None and callers["exhaustive"] is False and callers["gaps"]
    steps = answer("home_map_read", path=first, view="actions", item_id="button-kitchen-2")["steps"]
    assert "scene-kitchen-evening" in {row["target"]["id"] for row in steps if "target" in row}
    change, = answer("home_map_diff", before=first, after="home/second-visit.json")["changes"]
    assert [change[side]["target"]["id"] for side in ("before", "after")] == ["qa-evening", "qa-goodnight"]


@pytest.mark.parametrize("arguments, argv", [
    ({}, ["map-items"]),
    ({"item_id": "qa-evening"}, ["map-items", "qa-evening"]),
    ({"native_id": -7}, ["map-items", "--native-id", "-7"]),
    ({"label": "Evening", "kind": "scene", "limit": 1},
     ["map-items", "--label", "Evening", "--kind", "scene", "--limit", "1"]),
    ({"view": "callers", "item_id": "scene-kitchen-evening"}, ["map-callers", "scene-kitchen-evening"]),
    ({"view": "actions", "label": "Sunset"}, ["map-actions", "--label", "Sunset"]),
    ({"view": "gaps"}, ["map-gaps"]),
])
def test_the_tool_and_the_command_give_the_same_answer(programs, capsys, arguments, argv):
    replied = answer("home_map_read", path="home/evening.json", **arguments)
    capsys.readouterr()
    assert cli.main([argv[0], str(programs / "home" / "evening.json"), *argv[1:]]) == 0
    assert json.loads(capsys.readouterr().out) == replied


def test_an_ambiguous_label_is_refused_with_the_ids_to_choose_from(programs):
    text = refusal("home_map_read", path="home/evening.json", view="callers", label="Evening")
    assert "MAP-LABEL-AMBIGUOUS" in text
    assert all(item in text for item in ("qa-evening", "scene-kitchen-evening", "scene-den-evening"))


def test_a_grant_reads_its_own_corpus_and_nothing_else(programs, as_caller):
    as_caller(corpus=["home"])
    assert answer("home_map_read", path="home/evening.json")["total"]
    assert answer("home_map_diff", before="home/evening.json", after="home/evening-after.json")["total"] == 1
    for name, arguments in each_input("other/evening.json"):
        assert errors.CORPUS_NOT_GRANTED in refusal(name, **arguments)


@pytest.mark.parametrize("before, after", [
    ("home/evening.json", "other/evening-after.json"), ("other/evening.json", "home/evening-after.json"),
])
def test_a_comparison_checks_both_grants_before_it_reads_either_map(programs, as_caller, monkeypatch, before, after):
    monkeypatch.setattr(setup_queries, "load_setup_map", lambda *_: pytest.fail("read a map"))
    as_caller(corpus=["home"])
    with pytest.raises(access.AccessDenied) as refused:
        server.home_map_diff(before, after)
    assert refused.value.reason == errors.CORPUS_NOT_GRANTED


def test_a_refusal_does_not_reveal_which_files_exist_outside_the_grant(programs, as_caller):
    (programs / "other" / "folder.json").mkdir()
    (programs / "other" / "notes.txt").write_text(SECRET)
    as_caller(corpus=["home"])
    refusals = {refusal("home_map_read", path=f"other/{name}")
                for name in ("evening.json", "absent.json", "folder.json", "notes.txt", "absent/deeper.json")}
    assert len(refusals) == 1 and errors.CORPUS_NOT_GRANTED in refusals.pop()


@pytest.mark.parametrize("corpus", [["home"], ["*"]])
def test_no_path_or_link_leaves_the_programs_root_or_the_grant(programs, as_caller, tmp_path, corpus):
    outside = tmp_path / "outside.json"
    shutil.copyfile(DATA / "home-setup-map-evening.json", outside)
    own, foreign = (server.OUTPUT_ROOT / name / "saved.json" for name in ("map-reader", "another-operator"))
    for saved in (own, foreign):
        saved.parent.mkdir()
        shutil.copyfile(outside, saved)
    (programs / "home" / "linked.json").symlink_to(outside)
    (programs / "home" / "folder").symlink_to(tmp_path, target_is_directory=True)
    (programs / "home" / "sibling.json").symlink_to(programs / "other" / "evening.json")
    as_caller(corpus=corpus)
    escapes = ["home/linked.json", "home/folder/outside.json", "home/../../outside.json"]
    escapes += [form for path in (outside, own, foreign) for form in (str(path), os.path.relpath(path, programs))]
    for path in escapes:
        for name, arguments in each_input(path):
            assert "escapes programs root" in refusal(name, **arguments), path
    if corpus == ["home"]:
        for name, arguments in each_input("home/sibling.json"):
            assert errors.CORPUS_NOT_GRANTED in refusal(name, **arguments)


@pytest.mark.parametrize("payload", [
    f'{{"note": "{SECRET}",\n oops}}', json.dumps(SECRET), json.dumps({"password": SECRET, SECRET: 1}),
    json.dumps({"schema_version": SECRET}), " " * (2 * 1024 * 1024) + json.dumps(SECRET),
], ids=["syntax", "string", "another file", "bad value", "oversized"])
def test_a_refusal_quotes_neither_the_file_nor_a_server_path(programs, tmp_path, payload):
    (programs / "home" / "notes.json").write_text(payload)
    for name, arguments in each_input("home/notes.json"):
        text = refusal(name, **arguments)
        assert "MAP-INVALID" in text or "MAP-TOO-LARGE" in text
        assert SECRET not in text and str(tmp_path) not in text


@pytest.mark.parametrize("place", range(3), ids=["read", "before", "after"])
@pytest.mark.parametrize("swapped", ["home/job/map.json", "home/job"], ids=["file", "folder"])
def test_a_link_made_after_the_path_check_is_refused(programs, monkeypatch, as_caller, tmp_path, swapped, place):
    outside, target = tmp_path / "job", programs / swapped
    for folder in (outside, programs / "home" / "job"):
        folder.mkdir()
        shutil.copyfile(DATA / "home-setup-map-evening.json", folder / "map.json")
    real = setup_queries.load_setup_map

    def load(path, root):
        if not target.is_symlink():
            target.rename(programs / "home" / "moved")
            target.symlink_to(outside / target.relative_to(programs / "home" / "job"))
        return real(path, root)

    monkeypatch.setattr(setup_queries, "load_setup_map", load)
    as_caller(corpus=["home"])
    name, arguments = each_input("home/job/map.json")[place]
    text = refusal(name, **arguments)
    assert "MAP-FILE-UNSAFE" in text and str(tmp_path) not in text and target.is_symlink()


def test_a_slow_comparison_does_not_hold_up_another_caller(programs, monkeypatch):
    real, release = setup_queries.load_setup_map, threading.Event()

    def load(path, root):
        assert path.name != "evening-after.json" or release.wait(10)
        return real(path, root)

    monkeypatch.setattr(setup_queries, "load_setup_map", load)

    async def both():
        async with Client(server.mcp) as client:
            slow = asyncio.create_task(client.call_tool(
                "home_map_diff", {"before": "home/evening.json", "after": "home/evening-after.json"},
            ))
            quick = await client.call_tool("home_map_read", {"path": "home/gaps.json", "view": "gaps"})
            waiting = not slow.done()
            release.set()
            return json.loads(quick.content[0].text), waiting, json.loads((await slow).content[0].text)

    quick, waiting, slow = offline(both())
    assert waiting and quick["gaps"] and slow["total"] == 1


def test_an_absent_or_unreadable_name_is_refused_without_a_server_path(programs, tmp_path):
    (programs / "home" / "folder.json").mkdir()
    (programs / "home" / "notes.txt").write_text(SECRET)
    loop = programs / "home" / "loop.json"
    loop.symlink_to(loop)
    for path, code in (("home/absent.json", "MAP-FILE-ABSENT"), ("home/loop.json", "MAP-FILE-ABSENT"),
                       ("home/" + "x" * 300 + ".json", "MAP-FILE-ABSENT"), ("home/folder.json", "MAP-FILE-UNSAFE"),
                       ("home/notes.txt", ".json"), ("home", ".json"), ("", ".json")):
        for name, arguments in each_input(path):
            text = refusal(name, **arguments)
            assert code in text and SECRET not in text and str(tmp_path) not in text, path


def test_long_answers_come_in_bounded_pages_that_join(programs):
    count = 120
    names = [f"qa-{number}" for number in range(count)]
    (programs / "home" / "chain.json").write_text(chain(count))
    (programs / "home" / "renamed.json").write_text(chain(count, "Renamed"))
    traced = pages("home_map_read", "callers", path="home/chain.json", view="callers", item_id=names[-1], limit=200)
    assert len(traced) > 1 and {page["total"] for page in traced} == {count - 1}
    assert sorted(row["distance"] for page in traced for row in page["callers"]) == list(range(1, count))
    changed = pages("home_map_diff", "changes", before="home/chain.json", after="home/renamed.json", limit=50)
    assert {row["item"]["id"] for page in changed for row in page["changes"]} == set(names)
    assert sum(page["returned"] for page in changed) == changed[0]["total"] == count


@pytest.mark.parametrize("arguments", [
    {"limit": 0}, {"limit": 201}, {"offset": -1}, {"limit": True}, {"offset": "1"}, {"view": "everything"},
    {"item_id": "qa-evening", "label": "Evening"}, {"view": "callers"}, {"view": "actions", "native_id": "45"},
    {"view": "gaps", "item_id": "qa-evening"}, {"view": "gaps", "kind": "scene"},
])
def test_a_malformed_request_is_refused(programs, arguments):
    refusal("home_map_read", path="home/evening.json", **arguments)
    if set(arguments) <= {"limit", "offset"}:
        refusal("home_map_diff", before="home/evening.json", after="home/evening-after.json", **arguments)
