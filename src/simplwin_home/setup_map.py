"""Load a saved map of what Crestron Home Setup showed.

schemas/home-setup-map-v1.schema.json describes the format. It is SimplWinCLI's own. Nothing here reads a Home
backup or export, and a map holds only what its author recorded.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
import datetime as dt
from hashlib import sha256
from itertools import count
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any
import unicodedata

MAX_MAP_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 5000
MAX_STEPS = 10_000
MAX_ITEM_STEPS = 500
MAX_NESTING = 8
# An item or a step is at most two JSON objects. The others are the evidence, the sections and the map itself.
MAX_OBJECTS = 2 * (MAX_ITEMS + MAX_STEPS) + 208

SECTIONS = {
    "buttons": "button", "schedules": "schedule", "events": "event", "quick_actions": "quick-action",
    "sequences": "sequence", "scenes": "scene", "devices": "device",
}
KINDS = tuple(SECTIONS.values())
TRIGGER_KINDS = ("button", "schedule", "event")
STEP_KINDS = (*TRIGGER_KINDS, "quick-action", "sequence")
# "set" is what a scene does to a device. An unclassified operation can name anything.
TARGET_KINDS = {
    "run": ("quick-action", "sequence"), "recall": ("scene",), "operate": ("device",), "set": ("device",),
    "unknown": KINDS,
}
_FACTS = ("operation", "setting", "seconds", "condition", "tests", "text")
SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "home-setup-map-v1.schema.json"
_NOTES = frozenset({"$schema", "$id", "$defs", "title", "description"})
_LOWEST = ("minimum", "minItems", "minProperties")
_HIGHEST = ("maximum", "maxLength", "maxItems", "maxProperties")
_KEYWORDS = frozenset({
    "type", "const", "enum", "pattern", "required", "properties", "propertyNames", "additionalProperties", "items",
    "uniqueItems", *_LOWEST, *_HIGHEST,
})
_TYPES = {"object": (dict,), "array": (list,), "string": (str,), "number": (int, float), "null": (type(None),)}

# Returns None, or what is wrong followed by the path to it from the inside out.
Check = Callable[[Any], list[str] | None]


class HomeMapError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _compiled(schema: Mapping[str, Any], named: Mapping[str, Check]) -> Check:
    """Turn a schema into one function, because jsonschema is too slow on a large map for a server people share.

    What it returns never quotes the document. A caller can name a private JSON file that is no map at all.
    """

    rules = {key: value for key, value in schema.items() if key not in _NOTES}
    if rules.keys() == {"$ref"}:
        target = rules["$ref"].removeprefix("#/$defs/")
        # Steps hold steps, so a definition can be named before it is compiled.
        return named.get(target) or (lambda value: named[target](value))
    if rules.keys() == {"anyOf"}:
        options = [_compiled(option, named) for option in rules["anyOf"]]

        def either(value: Any) -> list[str] | None:
            problems = [option(value) for option in options]
            return None if None in problems else problems[0]

        return either
    if unsupported := rules.keys() - _KEYWORDS:
        raise ValueError(f"the map schema uses {sorted(unsupported)}, which this check does not cover")
    types = rules.get("type", ())
    types = (types,) if isinstance(types, str) else types
    kinds = {kind for name in types for kind in _TYPES[name]}
    allowed = [rules["const"]] if "const" in rules else rules.get("enum")
    least = next((rules[key] for key in _LOWEST if key in rules), -math.inf)
    most = next((rules[key] for key in _HIGHEST if key in rules), math.inf)
    limits = ", ".join(f"{key} {rules[key]}" for key in (*_LOWEST, *_HIGHEST) if key in rules)
    matches = re.compile(rules.get("pattern", "")).search
    required = rules.get("required", ())
    fields = {name: _compiled(field, named) for name, field in rules.get("properties", {}).items()}
    others = _compiled(rules["additionalProperties"], named) if rules.get("additionalProperties") else None
    names = _compiled(rules.get("propertyNames", {}), named) if rules.get("propertyNames") else None
    entry = _compiled(rules["items"], named) if "items" in rules else None

    def check(value: Any) -> list[str] | None:
        kind = type(value)
        if kinds and kind not in kinds:
            return [f"is not of type {' or '.join(types)}"]
        if allowed is not None and value not in allowed:
            return ["is not a value the schema allows"]
        if value is not None and not least <= (value if kind in (int, float) else len(value)) <= most:
            return [f"is outside {limits}"]
        if kind is str and not matches(value):
            return ["is empty or has characters the schema does not allow"]
        if kind is list and entry:
            for number, each in enumerate(value):
                if problem := entry(each):
                    return [*problem, str(number)]
            if rules.get("uniqueItems") and len(set(value)) < len(value):
                return ["repeats an entry"]
        if kind is dict:
            for name in required:
                if name not in value:
                    return [f"has no {name}"]
            for name, each in value.items():
                field = fields.get(name, others)
                if field is None or (names and names(name)):
                    return ["has a field the schema does not allow"]
                if problem := field(each):
                    return [*problem, name if name in fields else "*"]
        return None

    return check


def _schema_check() -> Check:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    named: dict[str, Check] = {}
    for name, definition in schema["$defs"].items():
        named[name] = _compiled(definition, named)
    return _compiled(schema, named)


_CHECK = _schema_check()


@dataclass(frozen=True)
class Step:
    """One configured step or scene device. Steps inside an IF follow it, with its branch in `when`."""

    item: str
    position: str
    op: str
    target: str | None
    target_label: str | None
    facts: Mapping[str, Any]
    when: tuple[Mapping[str, str], ...] = ()
    # Delay steps ahead of this one in its own list and the lists around it. A delay inside an earlier IF or a
    # nested run is not counted, because the map cannot show whether it applies.
    delay: float = 0


@dataclass(frozen=True)
class Item:
    id: str
    kind: str
    label: str | None
    room: str | None
    fires: str | None
    native_ids: Mapping[str, str]
    coverage: str | None
    steps: tuple[Step, ...]
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class SetupMap:
    source: Mapping[str, Any]
    evidence: Mapping[str, Mapping[str, str]]
    items: Mapping[str, Item]
    labels: Mapping[str, tuple[str, ...]]

    @property
    def coverage(self) -> Mapping[str, str]:
        return self.source["coverage"]

    def labelled(self, label: str | None) -> tuple[str, ...]:
        """Every item with this label. A shared label is never treated as a link."""

        return () if label is None else self.labels.get(label_key(label), ())


def label_key(label: str) -> str:
    # An accented name can be saved as different characters that look the same.
    return unicodedata.normalize("NFC", " ".join(label.split()).casefold())


def _invalid(message: str) -> HomeMapError:
    return HomeMapError("MAP-INVALID", message)


def _too_many() -> HomeMapError:
    return HomeMapError("MAP-TOO-LARGE", f"a map holds at most {MAX_ITEMS} items and {MAX_STEPS} steps")


def _unique() -> Callable[[list[tuple[str, Any]]], dict[str, Any]]:
    """An object hook that also stops at more objects than a map can hold."""

    seen = count(1)

    def build(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if next(seen) > MAX_OBJECTS:
            raise _too_many()
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("a JSON object repeats a key")
        return result

    return build


def _constant(name: str) -> None:
    raise ValueError(f"{name} is not a JSON number")


def _utc(text: str) -> str:
    try:
        stamp = dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)
    except (ValueError, OverflowError):
        raise _invalid("a time is not on the calendar") from None
    return stamp.isoformat().replace("+00:00", "Z")


def _flatten(
    item: str, steps: Iterable[Mapping[str, Any]], when: tuple[Mapping[str, str], ...] = (), prefix: str = "",
    delay: float = 0,
) -> Iterator[Step]:
    for number, raw in enumerate(steps, 1):
        (op, body), = raw.items()
        position = f"{prefix}{number}"
        facts = {key: body[key] for key in _FACTS if key in body}
        yield Step(item, position, op, body.get("target"), body.get("target_label"), facts, when, delay)
        if op == "delay":
            delay = round(delay + body["seconds"], 3)
        elif op == "if":
            if len(when) == MAX_NESTING:
                raise _invalid(f"{item} nests more than {MAX_NESTING} conditions")
            for branch in ("then", "else"):
                guard = {"step": position, "condition": body["condition"], "branch": branch}
                yield from _flatten(item, body.get(branch, ()), (*when, guard), f"{position}.{branch}.", delay)


def _item(kind: str, raw: Mapping[str, Any]) -> Item:
    contents = raw.get("devices" if kind == "scene" else "steps")
    coverage = raw.get("coverage")
    if (contents is None) != (coverage in (None, "not-observed")):
        raise _invalid(f"{raw['id']} needs its steps or devices listed, or coverage not-observed and no list")
    if kind == "scene":
        contents = [{"set": device} for device in contents or ()]
    steps = tuple(_flatten(raw["id"], contents or ()))
    if len(steps) > MAX_ITEM_STEPS:
        raise _invalid(f"{raw['id']} has more than {MAX_ITEM_STEPS} steps")
    return Item(
        raw["id"], kind, raw["label"], raw.get("room"), raw.get("fires"), raw.get("native_ids", {}), coverage,
        steps, tuple(raw["evidence"]),
    )


def _evidence(document: Mapping[str, Any], observed_at: str) -> dict[str, dict[str, str]]:
    records: dict[str, dict[str, str]] = {}
    for raw in document["evidence"]:
        record = {**raw, "observed_at": _utc(raw["observed_at"]) if "observed_at" in raw else observed_at}
        if record["id"] in records:
            raise _invalid(f"evidence {record['id']} appears twice")
        if record["observed_at"] > observed_at:
            raise _invalid(f"evidence {record['id']} is newer than the map")
        records[record["id"]] = record
    return records


def _items(document: Mapping[str, Any], evidence: Mapping[str, Any]) -> dict[str, Item]:
    items: dict[str, Item] = {}
    native: dict[tuple[Any, ...], str] = {}
    for section, kind in SECTIONS.items():
        part = document[section]
        if part["coverage"] == "not-observed" and part["items"]:
            raise _invalid(f"{section} lists items, so its coverage is partial or complete")
        for raw in part["items"]:
            item = _item(kind, raw)
            if item.id in items:
                raise _invalid(f"{item.id} names two items")
            if missing := [name for name in item.evidence if name not in evidence]:
                raise _invalid(f"{item.id} cites evidence {missing[0]}, which the map does not list")
            identity = (kind, *sorted(item.native_ids.items()))
            if item.native_ids and native.setdefault(identity, item.id) != item.id:
                raise _invalid(f"{native[identity]} and {item.id} have the same native_ids")
            items[item.id] = item
    if len(items) > MAX_ITEMS or sum(len(item.steps) for item in items.values()) > MAX_STEPS:
        raise _too_many()
    for item in items.values():
        for step in item.steps:
            target = items.get(step.target)
            if target and target.kind not in TARGET_KINDS[step.op]:
                raise _invalid(f"{item.id} step {step.position} uses {step.op} on {target.id}, a {target.kind}")
    return items


def parse_setup_map(payload: bytes) -> SetupMap:
    if len(payload) > MAX_MAP_BYTES:
        raise HomeMapError("MAP-TOO-LARGE", f"a map holds at most {MAX_MAP_BYTES} bytes")
    try:
        document = json.loads(payload.decode("utf-8-sig"), object_pairs_hook=_unique(), parse_constant=_constant)
        # A lone surrogate escape is valid JSON but cannot be written back out as UTF-8.
        json.dumps(document, ensure_ascii=False).encode("utf-8")
        problem = _CHECK(document)
    except ValueError as exc:
        raise _invalid(f"not strict UTF-8 JSON: {exc}") from None
    except RecursionError:
        raise _invalid("the JSON is nested too deeply") from None
    if problem:
        what, *path = problem
        raise _invalid(f"{'/'.join(reversed(path)) or 'map'}: {what}. See {SCHEMA_PATH.name}")
    observed_at = _utc(document["observed_at"])
    evidence = _evidence(document, observed_at)
    items = _items(document, evidence)
    labels: dict[str, tuple[str, ...]] = {}
    for item in items.values():
        if item.label is not None:
            key = label_key(item.label)
            labels[key] = (*labels.get(key, ()), item.id)
    source = {
        "map_id": document["map_id"], "map_sha256": sha256(payload).hexdigest(), "origin": document["origin"],
        "system": document["system"], "firmware": document["firmware"], "observed_at": observed_at,
        "coverage": {kind: document[section]["coverage"] for section, kind in SECTIONS.items()},
    }
    return SetupMap(source, evidence, items, labels)


def _open(path: Path, root: Path | None) -> int:
    """Open a file to read without following a link. Below `root` no folder on the way may be a link either."""

    if os.name == "nt":
        from ._windows_map import open_map

        return open_map(path, root)
    return _open_posix(path, root)


def _open_posix(path: Path, root: Path | None) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if root is None:
        return os.open(path, flags)
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise HomeMapError("MAP-SERVER-UNSUPPORTED", "this server cannot safely open maps under the programs root. "
                           "Use simplwin home map-items locally or a Linux MCP server")
    *folders, name = path.relative_to(root).parts
    if ".." in folders:
        raise OSError("invalid map path")
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    folder = os.open(root, directory)
    try:
        for inner in folders:
            outer, folder = folder, os.open(inner, directory, dir_fd=folder)
            os.close(outer)
        return os.open(name, flags, dir_fd=folder)
    finally:
        os.close(folder)


def load_setup_map(path: str | Path, root: Path | None = None) -> SetupMap:
    """Read a map from a regular file.

    A server gives the `root` it resolved and checked `path` against, so a link made after that check is refused.
    """

    path = Path(path)
    unsafe = HomeMapError("MAP-FILE-UNSAFE", f"{path.name} is not a regular file that can be read")
    if path.is_symlink():
        raise unsafe
    try:
        with os.fdopen(_open(path, root), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise unsafe
            payload = stream.read(MAX_MAP_BYTES + 1)
    except FileNotFoundError:
        raise HomeMapError("MAP-FILE-ABSENT", f"{path.name} does not exist") from None
    except OSError:
        raise unsafe from None
    return parse_setup_map(payload)
