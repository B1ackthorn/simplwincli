"""Answer from a saved Setup map what can run an item, what an item runs and what changed.

Every answer describes configuration. A map cannot show what ran, what started it or whether a device moved.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import cache
import json
from typing import Any

from .logs import DEFAULT_LIMIT, MAX_LIMIT, MAX_PAGE_BYTES
from .setup_map import KINDS, STEP_KINDS, TARGET_KINDS, TRIGGER_KINDS, HomeMapError, Item, SetupMap, Step, label_key

MAX_PATH = 8
MAX_LISTED = 20
MAX_NAMED = 10
# Steps followed in one answer to look for ways round a path. Past this a path is not called the only one.
MAX_SEARCH = 200_000
# The gaps and the conditions beside a page each get this much.
MAX_SIDE_BYTES = MAX_PAGE_BYTES // 4

_BASIS = "Read from a saved map of Setup facts. No Home backup or processor was read. "
_ITEMS_NOTE = _BASIS + "Labels can repeat. Use the ID."
_GAPS_NOTE = _BASIS + "Each row is a fact the map leaves open. An answer that depends on one is not exhaustive."
_CALLERS_NOTE = _BASIS + (
    "These steps are configured to lead to the item. They do not show what ran it, and something outside the map can run it too."
)
_ACTIONS_NOTE = _BASIS + (
    "Steps are in configured order. They do not show that anything ran, which branch an IF took or what a device did. "
    "A device can also raise an event that starts other steps, and the map does not link the two."
)
_CHANGES_NOTE = _BASIS + (
    "The maps cannot show who made a change or when. established is false if either map leaves the fact open, "
    "such as when an item may only have a new ID."
)

# The kinds an unresolved step could still lead to, counting what its unseen target might run or set.
_REACHES = {"run": KINDS, "unknown": KINDS, "recall": ("scene", "device"), "operate": ("device",), "set": ("device",)}

Cite = tuple[str | None, str]
Gap = tuple[str, Item | str, Step | None]


def _invalid(message: str) -> HomeMapError:
    return HomeMapError("MAP-QUERY-INVALID", message)


def _brief(setup: SetupMap, item_id: str) -> dict[str, Any]:
    item = setup.items.get(item_id)
    if item is None:
        return {"id": item_id, "unresolved": "not-in-map"}
    brief = {"id": item.id, "kind": item.kind, "label": item.label}
    brief.update({key: value for key, value in (("room", item.room), ("fires", item.fires)) if value is not None})
    if len(setup.labelled(item.label)) > 1:
        brief["label_repeated"] = True
    return brief


def _detail(setup: SetupMap, item: Item) -> dict[str, Any]:
    same = [name for name in setup.labelled(item.label) if name != item.id]
    return {
        **_brief(setup, item.id),
        **({"same_label": same[:MAX_NAMED], "same_label_count": len(same)} if same else {}),
        **({"native_ids": dict(item.native_ids)} if item.native_ids else {}),
        **({"coverage": item.coverage, "step_count": len(item.steps)} if item.coverage else {}),
        "evidence": list(item.evidence),
    }


def _candidates(setup: SetupMap, step: Step) -> list[str]:
    """Items a label-only step might mean. None of them is linked."""

    return [name for name in setup.labelled(step.target_label) if setup.items[name].kind in TARGET_KINDS[step.op]]


def _view(setup: SetupMap, step: Step, *, target: bool = True) -> dict[str, Any]:
    view = {"step": step.position, "op": step.op, **step.facts}
    if view.get("tests") is not None:
        view["tests"] = [_brief(setup, name) for name in view["tests"]]
    if target and step.target is not None:
        view["target"] = _brief(setup, step.target)
    elif target and step.target_label is not None:
        candidates = _candidates(setup, step)
        view["target"] = {
            "label": step.target_label, "unresolved": "label-only", "candidates": candidates[:MAX_NAMED],
            "candidate_count": len(candidates),
        }
    if step.when:
        view["when"] = [dict(guard) for guard in step.when]
    return view


def _unresolved(setup: SetupMap, step: Step) -> bool:
    return step.target_label is not None or (step.target is not None and step.target not in setup.items)


def _untraced(setup: SetupMap, step: Step) -> bool:
    if step.op != "if":
        return False
    tests = step.facts["tests"]
    return tests is None or any(name not in setup.items for name in tests)


def _names(step: Step) -> tuple[str, ...]:
    return (*(step.facts.get("tests") or ()), *(() if step.target is None else (step.target,)))


def _may_mean(step: Step, item: Item) -> bool:
    return (
        step.target_label is not None and item.label is not None and item.kind in TARGET_KINDS[step.op]
        and label_key(step.target_label) == label_key(item.label)
    )


def _open_ends(
    setup: SetupMap, items: Iterable[Item], kinds: Iterable[str], *, toward: Item | None = None, conditions: bool = False,
) -> list[Gap]:
    """What the map leaves open. With `toward`, only what could hide a route to that item, its own label first."""

    gaps: list[Gap] = [("kind-coverage", kind, None) for kind in kinds if setup.coverage[kind] != "complete"]
    nearest: list[Gap] = []
    for item in items:
        if item.coverage not in (None, "complete"):
            gaps.append(("item-coverage", item, None))
        for step in item.steps:
            if step.op == "unknown":
                reason = "unknown-operation"
            elif _unresolved(setup, step):
                reason = "unresolved-target"
            elif conditions and _untraced(setup, step):
                reason = "condition-subject"
            elif toward is None and step.op == "set" and step.facts["setting"] is None:
                reason = "setting-not-seen"
            else:
                continue
            if toward is None or toward.kind in _REACHES[step.op]:
                (nearest if toward and _may_mean(step, toward) else gaps).append((reason, item, step))
    return nearest + gaps


def _gap(setup: SetupMap, gap: Gap, toward: Item | None = None) -> dict[str, Any]:
    reason, subject, step = gap
    if isinstance(subject, str):
        return {"reason": reason, "kind": subject, "coverage": setup.coverage[subject]}
    row = {"reason": reason, "item": _brief(setup, subject.id)}
    if step is None:
        return {**row, "coverage": subject.coverage}
    return {**row, **_view(setup, step), **({"may_be_this_item": True} if toward and _may_mean(step, toward) else {})}


def _fit(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The first rows that fit beside a page, and at least one."""

    kept: list[dict[str, Any]] = []
    room = MAX_SIDE_BYTES
    for row in rows:
        room -= len(json.dumps(row))
        if kept and room < 0:
            break
        kept.append(row)
    return kept


def _completeness(gaps: Sequence[Any], render: Callable[[Any], dict[str, Any]]) -> dict[str, Any]:
    return {"exhaustive": not gaps, "gap_count": len(gaps), "gaps": _fit(render(gap) for gap in gaps[:MAX_LISTED])}


def _page(
    name: str, entries: Sequence[Any], render: Callable[[Any], tuple[dict[str, Any], Iterable[Cite]]],
    maps: Mapping[str | None, SetupMap], limit: int, offset: int, cites: Iterable[Cite] = (),
) -> dict[str, Any]:
    """One page of rows and the evidence they cite, within the log reader's page size."""

    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise _invalid(f"limit is from 1 through {MAX_LIMIT}")
    if type(offset) is not int or offset < 0:
        raise _invalid("offset is zero or more")

    def records(wanted: Iterable[Cite]) -> dict[Cite, dict[str, str]]:
        return {(side, key): {**({"map": side} if side else {}), **maps[side].evidence[key]} for side, key in wanted}

    cited = records(cites)
    rows: list[dict[str, Any]] = []
    room = MAX_PAGE_BYTES - len(json.dumps([*cited.values()]))
    for entry in entries[offset:offset + limit]:
        row, wanted = render(entry)
        new = records(cite for cite in wanted if cite not in cited)
        room -= len(json.dumps([row, *new.values()]))
        if rows and room < 0:
            break
        rows.append(row)
        cited.update(new)
    after = offset + len(rows)
    return {
        "total": len(entries), "offset": offset, "returned": len(rows),
        "next_offset": after if after < len(entries) else None, "truncated": after < len(entries),
        name: rows, "evidence": list(cited.values()),
    }


def _cite(item: Item, side: str | None = None) -> list[Cite]:
    return [(side, name) for name in item.evidence]


def _get(setup: SetupMap, item_id: str) -> Item:
    if item_id not in setup.items:
        raise HomeMapError("MAP-ITEM-ABSENT", f"the map has no item {item_id!r:.80}")
    return setup.items[item_id]


def _matching(
    setup: SetupMap, *, label: str | None = None, kind: str | None = None, room: str | None = None,
    native_id: str | int | None = None, unrecorded: bool = False,
) -> list[Item]:
    """Items that match. `unrecorded` also gives those that might, because their room or IDs were not recorded."""

    if kind is not None and kind not in KINDS:
        raise _invalid("kind is one of " + ", ".join(KINDS))
    items = setup.items.values() if label is None else [setup.items[name] for name in setup.labelled(label)]
    return [
        item for item in items
        if kind in (None, item.kind)
        and (room is None or (unrecorded if item.room is None else label_key(item.room) == label_key(room)))
        and (native_id is None or (str(native_id) in item.native_ids.values() if item.native_ids else unrecorded))
    ]


def list_items(
    setup: SetupMap, *, label: str | None = None, kind: str | None = None, room: str | None = None,
    native_id: str | int | None = None, limit: int = DEFAULT_LIMIT, offset: int = 0,
) -> dict[str, Any]:
    """Find items by label, kind, room or an ID Home logged, such as a scene_id or event_id.

    `exhaustive` is about this list. It is false if Setup can hold an item of these kinds that the map leaves out, or if
    a listed item might match but its room or IDs were not recorded. `unrecorded_count` says how many of those there are.
    """

    query = {"label": label, "kind": kind, "room": room, "native_id": native_id}
    found = _matching(setup, **query)
    unrecorded = len(_matching(setup, **query, unrecorded=True)) - len(found)
    covered = all(setup.coverage[name] == "complete" for name in KINDS if kind in (None, name))
    return {
        "schema_version": "simplwin.home-setup-items/v1", "note": _ITEMS_NOTE, "source": dict(setup.source),
        "exhaustive": covered and not unrecorded, "unrecorded_count": unrecorded,
        **_page("items", found, lambda item: (_detail(setup, item), _cite(item)), {None: setup}, limit, offset),
    }


def list_gaps(setup: SetupMap, *, limit: int = DEFAULT_LIMIT, offset: int = 0) -> dict[str, Any]:
    """Items, steps, targets, settings and condition subjects the map leaves open.

    The other answers carry only the first gaps that bear on them.
    """

    def render(gap: Gap) -> tuple[dict[str, Any], list[Cite]]:
        cites = _cite(gap[1]) if isinstance(gap[1], Item) else []
        return {**_gap(setup, gap), "evidence": [name for _, name in cites]}, cites

    return {
        "schema_version": "simplwin.home-setup-gaps/v1", "note": _GAPS_NOTE, "source": dict(setup.source),
        **_page(
            "gaps", _open_ends(setup, setup.items.values(), KINDS, conditions=True), render, {None: setup}, limit, offset,
        ),
    }


def find_item(setup: SetupMap, label: str, *, kind: str | None = None, room: str | None = None) -> str:
    """The ID of the only item with this label. Several matches are refused.

    Where the map covers a kind only in part, an item it does not list can have the same label.
    """

    found = _matching(setup, label=label, kind=kind, room=room)
    if not found:
        raise HomeMapError("MAP-ITEM-ABSENT", "the map has no such item. List its items and check its coverage")
    if len(found) > 1:
        names = ", ".join(f"{item.id} ({item.kind}{f', {item.room}' if item.room else ''})" for item in found[:MAX_NAMED])
        raise HomeMapError("MAP-LABEL-AMBIGUOUS", f"{len(found)} items match: {names}. Give an ID, kind or room")
    return found[0].id


def configured_callers(
    setup: SetupMap, item_id: str, *, limit: int = DEFAULT_LIMIT, offset: int = 0,
) -> dict[str, Any]:
    """What is configured to run an item, directly or through other items.

    Each row is one step that leads to the item, with the shortest route from there. A path names the item holding each
    step, and the next hop is that step's target. `other_routes` means the path may not be the only one from its first
    step, so other conditions and delays can apply. The steps of the others have their own rows. A loop back to an item on
    the path is no other route, because it still ends with the steps shown. `cycle` means the path comes back to its
    first item. `after_delay_seconds` adds up the delay steps listed ahead of a hop and leaves out those
    inside an earlier IF or run. Triggers come first. A step that names a listed item without a known operation comes
    last as `unclassified` and is left out of `trigger_count`. IFs that only read the item are in `tested_by`.
    `exhaustive` is about what can run it, so check `untraced_conditions` before ruling out an IF.
    """

    item = _get(setup, item_id)
    if item.kind in TRIGGER_KINDS:
        raise _invalid(f"{item.id} is a {item.kind}, which starts steps. The map records what fires it only as text")
    naming: dict[str, list[Step]] = defaultdict(list)
    testers = []
    for holder in setup.items.values():
        for step in holder.steps:
            if step.target is not None:
                naming[step.target].append(step)
            elif step.op == "if" and item.id in (step.facts["tests"] or ()):
                testers.append(step)
    onward: dict[str, Step | None] = {item.id: None}
    queue = deque(onward)
    found = []
    while queue:
        for step in naming[queue.popleft()]:
            found.append(step)
            # It is not known whether an unclassified step runs its target, so nothing is traced through one.
            if step.op != "unknown" and step.item not in onward:
                onward[step.item] = step
                queue.append(step.item)
    found.sort(key=lambda step: (step.op == "unknown", setup.items[step.item].kind not in TRIGGER_KINDS))
    leading: dict[str, list[Step]] = defaultdict(list)
    for step in found:
        if step.op != "unknown":
            leading[step.item].append(step)
    searched = 0

    @cache
    def bypassed(holder: str) -> bool:
        """Whether another step of `holder` also leads to the item without coming back to `holder` first."""

        nonlocal searched
        seen = {holder}
        ahead = [step.target for step in leading[holder] if step is not onward[holder]]
        while ahead and searched < MAX_SEARCH:
            name = ahead.pop()
            if name == item.id:
                return True
            if name not in seen:
                seen.add(name)
                ahead += [step.target for step in leading[name]]
                searched += len(leading[name])
        return bool(ahead)

    def hop(step: Step) -> dict[str, Any]:
        return {
            "item": _brief(setup, step.item), **_view(setup, step, target=False),
            **({"after_delay_seconds": step.delay} if step.delay else {}),
        }

    def render(step: Step) -> tuple[dict[str, Any], list[Cite]]:
        route = [step]
        while route[-1].target != item.id:
            route.append(onward[route[-1].target])
        shown = route[:MAX_PATH]
        evidence = list(dict.fromkeys(name for each in shown for name in setup.items[each.item].evidence))
        return {
            "trigger": setup.items[step.item].kind in TRIGGER_KINDS, "distance": len(route),
            "path": [hop(each) for each in shown],
            **({"path_truncated": True} if len(route) > MAX_PATH else {}),
            **({"other_routes": True} if any(bypassed(each.item) for each in route[1:]) else {}),
            **({"unclassified": True} if step.op == "unknown" else {}),
            **({"cycle": True} if step.item in {item.id, *(each.item for each in route[1:])} else {}),
            "evidence": evidence,
        }, [(None, name) for name in evidence]

    # Only a scene's contents are limited to devices. Anything else unseen could hold any step.
    hiding = [kind for kind in KINDS if kind in STEP_KINDS or (kind == "scene" and item.kind == "device")]
    tested_by = _fit(
        {**hop(step), "evidence": list(setup.items[step.item].evidence)} for step in testers[:MAX_LISTED]
    )
    return {
        "schema_version": "simplwin.home-configured-callers/v1", "note": _CALLERS_NOTE, "actual_caller": None,
        "source": dict(setup.source), "item": _detail(setup, item),
        "trigger_count": sum(setup.items[name].kind in TRIGGER_KINDS for name in onward if name != item.id),
        **_completeness(
            _open_ends(setup, (each for each in setup.items.values() if each.kind in hiding), hiding, toward=item),
            lambda gap: _gap(setup, gap, item),
        ),
        "tested_by": tested_by,
        "tested_by_count": len(testers),
        "untraced_conditions": sum(_untraced(setup, step) for each in setup.items.values() for step in each.steps),
        **_page(
            "callers", found, render, {None: setup}, limit, offset,
            [*_cite(item), *((None, name) for row in tested_by for name in row["evidence"])],
        ),
    }


def configured_actions(
    setup: SetupMap, item_id: str, *, limit: int = DEFAULT_LIMIT, offset: int = 0,
) -> dict[str, Any]:
    """What an item is configured to run, as an outline that opens each Quick Action, sequence and scene once.

    `depth` counts the runs and recalls above a row and `item` holds the step. A scene's devices have no order.
    """

    start = _get(setup, item_id)
    if start.kind == "device":
        raise _invalid(f"{start.id} is a device, which holds no steps. The map does not record which events it raises")
    opened = {start.id: start}
    active = [(start, iter(start.steps))]
    running = {start.id}
    found = []
    while active:
        holder, steps = active[-1]
        step = next(steps, None)
        if step is None:
            active.pop()
            running.remove(holder.id)
            continue
        depth = len(active) - 1
        target = setup.items.get(step.target)
        flag = {}
        if target is not None and target.kind != "device" and step.op != "unknown":
            if target.id in running:
                flag = {"cycle": True}
            elif target.id in opened:
                flag = {"listed_above": True}
            else:
                opened[target.id] = target
                running.add(target.id)
                active.append((target, iter(target.steps)))
        found.append((depth, step, flag))

    def render(entry: tuple[int, Step, dict[str, bool]]) -> tuple[dict[str, Any], list[Cite]]:
        depth, step, flag = entry
        holder = setup.items[step.item]
        row = {"depth": depth, "item": holder.id, **_view(setup, step), **flag, "evidence": list(holder.evidence)}
        return row, _cite(holder)

    return {
        "schema_version": "simplwin.home-configured-actions/v1", "note": _ACTIONS_NOTE, "source": dict(setup.source),
        "item": _detail(setup, start),
        **_completeness(_open_ends(setup, opened.values(), ()), lambda gap: _gap(setup, gap)),
        **_page("steps", found, render, {None: setup}, limit, offset, _cite(start)),
    }


def _content(step: Step) -> tuple[Any, ...]:
    facts = tuple((key, tuple(sorted(value)) if isinstance(value, list) else value) for key, value in step.facts.items())
    return tuple(guard["branch"] for guard in step.when), step.op, step.target, step.target_label, facts


def _role(step: Step) -> tuple[Any, ...]:
    return (step.target, step.target_label) if step.op == "set" else (tuple(guard["branch"] for guard in step.when), step.op)


def _comparable(item: Item) -> list[Step]:
    if item.kind != "scene":
        return list(item.steps)
    return sorted(item.steps, key=lambda step: (step.target or "", step.target_label or "", step.facts["setting"] or ""))


def _place(step: Step) -> tuple[int, ...]:
    return tuple(("then", "else").index(part) if part.isalpha() else int(part) for part in step.position.split("."))


def _shared(left: Sequence[Any], right: Sequence[Any]) -> Iterator[tuple[int, int]]:
    """Index pairs of a longest common subsequence.

    difflib slows badly on long lists of repeated steps, and so does a table with a cell for each pair. Here one integer
    is a whole row of that table. Its bit n is set where the last n + 1 entries of `right` share one more with the rest
    of `left` than the last n do, so the bits below n add up to the length shared with the last n.
    """

    codes: dict[Any, int] = {}
    a, b = ([codes.setdefault(entry, len(codes)) for entry in side] for side in (left, right))
    places: dict[int, int] = defaultdict(int)
    for n, code in enumerate(reversed(b)):
        places[code] |= 1 << n
    every = (1 << len(b)) - 1
    rows = [0]
    for code in reversed(a):
        same = ~rows[-1] & every
        hits = same & places[code]
        rows.append(~((same + hits) | (same - hits)) & every)
    rows.reverse()

    def best(i: int, j: int) -> int:
        return (rows[i] & ((1 << (len(b) - j)) - 1)).bit_count()

    i = j = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            yield i, j
            i, j = i + 1, j + 1
        elif best(i + 1, j) >= best(i, j + 1):
            i += 1
        else:
            j += 1


def _step_changes(old: Item, new: Item) -> list[tuple[str, Step | None, Step | None]]:
    was, now = _comparable(old), _comparable(new)
    # Drop the shared ends first. Otherwise an edit beside an identical step can read as a removal and an addition.
    start = 0
    while start < min(len(was), len(now)) and _content(was[start]) == _content(now[start]):
        start += 1
    kept = [*zip(was[:start], now[:start])]
    was, now = was[start:], now[start:]
    while was and now and _content(was[-1]) == _content(now[-1]):
        kept.append((was.pop(), now.pop()))
    rows: list[tuple[str, Step | None, Step | None]] = []
    gone: list[Step] = []
    come: dict[tuple[Any, ...], deque[Step]] = defaultdict(deque)
    a = b = 0
    for i, j in [*_shared([_content(step) for step in was], [_content(step) for step in now]), (len(was), len(now))]:
        # These runs differ between two shared steps. A step in the same role on both sides reads as one edit.
        left, right = was[a:i], now[b:j]
        edited = dict(_shared([_role(step) for step in left], [_role(step) for step in right]))
        rows += [("step-changed", left[x], right[y]) for x, y in edited.items()]
        gone += [step for x, step in enumerate(left) if x not in edited]
        taken = set(edited.values())
        for y, step in enumerate(right):
            if y not in taken:
                come[_content(step)[1:]].append(step)
        kept += zip(was[i:i + 1], now[j:j + 1])
        a, b = i + 1, j + 1
    for step in gone:
        twins = come[_content(step)[1:]]
        rows.append(("step-moved", step, twins.popleft()) if twins else ("step-removed", step, None))
    rows += [("step-added", None, step) for steps in come.values() for step in steps]
    # A step can keep its content and order while an IF added or removed ahead of it changes the condition it is under.
    became = {x.position: y.position for x, y in (*kept, *((x, y) for _, x, y in rows if x and y))}
    rows += [("step-moved", x, y) for x, y in kept if x.when and became.get(x.when[-1]["step"]) != y.when[-1]["step"]]
    return sorted(rows, key=lambda row: _place(row[2] or row[1]))


def _item_changes(
    old: Item, new: Item, same_item: Callable[[set[str], set[str]], bool],
) -> Iterator[tuple[str, Any, Any, bool]]:
    # A missing room or fires was not recorded. A null label was: Setup showed no name.
    for field, certain in (("label", True), ("room", old.room and new.room), ("fires", old.fires and new.fires)):
        if getattr(old, field) != getattr(new, field):
            yield f"{field}-changed", getattr(old, field), getattr(new, field), bool(certain)
    # Nothing shows that the IDs Home assigns are stable, so a new one does not establish a change in Setup.
    if old.native_ids and new.native_ids and old.native_ids != new.native_ids:
        yield "native-ids-changed", dict(old.native_ids), dict(new.native_ids), False
    if "not-observed" in (old.coverage, new.coverage):
        return
    rows = _step_changes(old, new)
    # A step recorded only by name, not classified or with its condition subject unseen may be the same step in less
    # detail, so it leaves every step change of the item open. So does an item the steps may name by a new ID.
    left, right = ({name for row in rows if row[side] for name in _names(row[side])} for side in (1, 2))
    vague = same_item(left, right) or any(
        step.op == "unknown" or step.target_label is not None or step.facts.get("tests", ()) is None
        for row in rows for step in row[1:] if step
    )
    for change, was, now in rows:
        # Scene devices are matched by ID, so a setting that was not seen leaves only its own change open.
        unseen = change == "step-changed" and None in (was.facts.get("setting", ""), now.facts.get("setting", ""))
        yield change, was, now, old.coverage == new.coverage == "complete" and not vague and not unseen


def _known(setup: SetupMap) -> set[str]:
    """The IDs a map lists or names in a step."""

    return {*setup.items, *(name for item in setup.items.values() for step in item.steps for name in _names(step))}


def _could_be(setup: SetupMap, other: SetupMap, there: set[str]) -> Callable[[str], bool]:
    """Whether an ID that only the other map knows can mean something this map shows in another way.

    The IDs are the author's, so a new one does not by itself show a new item. `there` holds the IDs the other map knows.
    """

    def key(text: str | None) -> str | None:
        return None if text is None else label_key(text)

    listed = {(item.kind, key(item.label)) for item in setup.items.values()}
    named: set[tuple[str, str | None]] = set()
    native: set[tuple[Any, ...]] = set()
    rooms: dict[tuple[str, str | None], set[str | None]] = defaultdict(set)
    undescribed: set[str] = set()
    for item in setup.items.values():
        for step in item.steps:
            if step.target_label is not None:
                meant = {(kind, key(step.target_label)) for kind in TARGET_KINDS[step.op]}
                if listed.isdisjoint(meant):
                    named |= meant
            if any(name not in setup.items and name not in there for name in _names(step)):
                undescribed.update(TARGET_KINDS.get(step.op, KINDS))
        if item.id not in there:
            rooms[item.kind, key(item.label)].add(key(item.room))
            if item.native_ids:
                native.add((item.kind, *sorted(item.native_ids.items())))

    def possible(name: str) -> bool:
        item = other.items.get(name)
        if item is None:
            return True
        label, room = (item.kind, key(item.label)), key(item.room)
        alike = rooms.get(label, set())
        return (
            item.kind in undescribed or label in named or (item.kind, *sorted(item.native_ids.items())) in native
            or bool(alike) and (room is None or None in alike or room in alike)
        )

    return possible


def configured_changes(
    before: SetupMap, after: SetupMap, *, limit: int = DEFAULT_LIMIT, offset: int = 0,
) -> dict[str, Any]:
    """What differs between two maps of one system, with items matched only by ID."""

    for key in ("system", "origin"):
        if before.source[key] != after.source[key]:
            raise HomeMapError("MAP-DIFF-MISMATCH", f"the maps have different {key} values")
    if before.source["observed_at"] > after.source["observed_at"]:
        raise HomeMapError("MAP-DIFF-MISMATCH", "the first map is newer. Give the older map first")
    maps = {"before": before, "after": after}
    knew, knows = _known(before), _known(after)
    earlier, later = _could_be(before, after, knows), _could_be(after, before, knew)

    def same_item(left: set[str], right: set[str]) -> bool:
        return any(map(later, left - knows)) and any(map(earlier, right - knew))

    changes: list[tuple[str, str, Any, Any, bool]] = []
    for name in dict.fromkeys([*before.items, *after.items]):
        old, new = before.items.get(name), after.items.get(name)
        if old is None:
            certain = before.coverage[new.kind] == "complete" and name not in knew and not earlier(name)
            changes.append((name, "item-added", None, new, certain))
        elif new is None:
            certain = after.coverage[old.kind] == "complete" and name not in knows and not later(name)
            changes.append((name, "item-removed", old, None, certain))
        elif old.kind != new.kind:
            raise HomeMapError("MAP-DIFF-MISMATCH", f"{name} is a {old.kind} in one map and a {new.kind} in the other")
        else:
            changes += [(name, *change) for change in _item_changes(old, new, same_item)]

    def show(side: str, value: Any) -> Any:
        if isinstance(value, Step):
            return _view(maps[side], value)
        return _detail(maps[side], value) if isinstance(value, Item) else value

    def render(entry: tuple[str, str, Any, Any, bool]) -> tuple[dict[str, Any], list[Cite]]:
        name, change, was, now, established = entry
        cites = [cite for side, setup in maps.items() if name in setup.items for cite in _cite(setup.items[name], side)]
        return {
            "change": change, "item": _brief(after if name in after.items else before, name),
            "before": show("before", was), "after": show("after", now), "established": established,
            "evidence": {side: [key for where, key in cites if where == side] for side in maps},
        }, cites

    gaps = [
        (side, gap) for side, setup in maps.items()
        for gap in _open_ends(setup, setup.items.values(), KINDS, conditions=True)
    ]
    return {
        "schema_version": "simplwin.home-configured-changes/v1", "note": _CHANGES_NOTE,
        "before": dict(before.source), "after": dict(after.source),
        "firmware_changed": before.source["firmware"] != after.source["firmware"],
        **_completeness(gaps, lambda entry: {"map": entry[0], **_gap(maps[entry[0]], entry[1])}),
        **_page("changes", changes, render, maps, limit, offset),
    }
