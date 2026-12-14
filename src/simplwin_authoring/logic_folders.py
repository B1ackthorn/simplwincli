"""Group Logic in place, label instances and mark explicitly selected spare signals."""

from __future__ import annotations

from collections import Counter
import re
from typing import Any

from simpl_compiler.splus_expectation import RESERVED_ROOT_HANDLES
from smw_parser.dead_logic_lint import signal_pins
from smw_parser.module_inline import RESERVED_SIGNAL_NAMES, reserved_signal_role
from smw_parser.parse_smw import RawBlock, RawDocument, display_text as _display

from .engine import AuthoringError

PAGE_SIZE = 80
FOLDER_CLASS = "156"
TEMPLATES: dict[str, tuple[tuple[str, ...], ...]] = {
    "standard": (("System",), ("Components",), ("Sources",), ("Locations",), ("Interfaces",)),
}
_LAYOUT_KEYS = ("groups", "labels", "folders", "template", "spare_signals")
_MAX_GROUPS = 256
_MAX_LABELS = 256
_MAX_FOLDERS = 64
_MAX_DEPTH = 8
# Reserve two bytes of the single-line comment budget for its terminator.
_MAX_LABEL = 126
_TERMINATOR = "\\\\"
_MAX_HANDLE = 2**31 - 1
_HANDLE = re.compile(r"[1-9][0-9]{0,9}")
_COUNT = re.compile(r"0|[1-9][0-9]{0,9}")
_DIGITS = re.compile(r"[0-9]{1,10}")
_CHILD_KEY = re.compile(r"C[0-9]+")
_COMMENT_KEY = re.compile(r"Cmn[0-9]+")


def list_logic(doc: RawDocument, parent_handle: int | None = None, offset: int = 0) -> dict[str, Any]:
    if parent_handle is not None:
        _positive_int(parent_handle, "parent_handle")
    if type(offset) is not int or offset < 0:
        raise AuthoringError("offset must be a non-negative integer")
    tree = _Tree(doc)
    parent = tree.root if parent_handle is None else parent_handle
    tree.require_folder(parent, "parent_handle")
    kids = tree.children[parent]
    if offset > len(kids):
        raise AuthoringError(f"offset {offset} is past the {len(kids)} children of H={parent}")
    page = kids[offset:offset + PAGE_SIZE]
    end = offset + len(page)
    return {
        "logic_root": tree.root,
        "parent_handle": parent,
        "total": len(kids),
        "children": [tree.describe(kid) for kid in page],
        "next_offset": end if end < len(kids) else None,
    }


def organize_logic(doc: RawDocument, layout: dict) -> dict[str, Any]:
    groups, labels, paths, spares = _parse_layout(layout)
    if doc.lossy:
        raise AuthoringError("document was parsed tolerantly and lost source. Reparse it strictly.")
    edits = _spare_edits(doc, spares) if spares else []
    plan = _Plan(_Tree(doc))
    plan.group(groups)
    plan.relabel(labels)
    requested = [plan.resolve(path, where) for where, path in paths]
    plan.check()
    moved = plan.apply(doc)
    for block, _ in edits:
        block.set("Nm", "//" + block.get("Nm"))
    shown = dict.fromkeys([*plan.created, *(h for found in requested for h in found)])
    return {
        "logic_root": plan.tree.root,
        "folders": [
            {"handle": h, "parent_handle": plan.parent[h], "label": _display(plan.label(h)),
             "created": h not in plan.tree.blocks}
            for h in shown
        ],
        "group_handles": [plan.parent[first] for _, first, _, _ in groups],
        "folder_handles": [found[-1] for (where, _), found in zip(paths, requested) if where.startswith("folders[")],
        "moved": moved,
        "renamed": len(plan.renamed),
        "commented": len(plan.commented),
        **({"spare_signals": [detail for _, detail in edits]} if edits else {}),
    }


class _Tree:
    """Strict view of the Logic subtree: every listed child exists once, names its lister in PrH and is listed."""

    def __init__(self, doc: RawDocument) -> None:
        self.blocks: dict[int, RawBlock] = {}
        for block in doc.blocks:
            if block.obj_type != "Sm":
                continue
            values = block.get_all("H")
            if len(values) != 1 or not _HANDLE.fullmatch(values[0]) or int(values[0]) > _MAX_HANDLE:
                raise AuthoringError("an Sm block lacks a single positive decimal H")
            handle = int(values[0])
            if handle in self.blocks:
                raise AuthoringError(f"duplicate Sm handle H={handle}")
            self.blocks[handle] = block
        roots = [
            h for h, b in self.blocks.items()
            if b.get_all("SmC") == [FOLDER_CLASS] and [n.casefold() for n in b.get_all("Nm")] == ["logic"]
            and not b.get_all("PrH")
        ]
        if len(roots) != 1:
            raise AuthoringError(f"expected exactly one Logic root (SmC=156 Nm=Logic without PrH), found {len(roots)}")
        self.root = roots[0]
        self.versions = self.blocks[self.root].get_all("SmVr")
        if not self.versions:
            self.versions = [v for header in doc.of_type("Hd") for v in header.get_all("SmVr")]
        self.children: dict[int, list[int]] = {}
        self.parent: dict[int, int] = {}
        self.order: list[int] = []
        stack = [self.root]
        while stack:
            handle = stack.pop()
            self.order.append(handle)
            kids = _declared_children(self.blocks[handle], handle, len(self.blocks))
            for kid in kids:
                if kid == self.root or kid in self.parent:
                    raise AuthoringError(f"Sm H={kid} is listed twice in the Logic tree (cycle or shared child)")
                if kid not in self.blocks:
                    raise AuthoringError(f"Sm H={handle} lists missing child H={kid}")
                if self.blocks[kid].get_all("PrH") != [str(handle)]:
                    raise AuthoringError(f"Sm H={kid} PrH does not name its listing parent H={handle}")
                self.parent[kid] = handle
            self.children[handle] = kids
            stack.extend(reversed(kids))
        positions = {h: i for i, h in enumerate(self.blocks)}
        for handle, kids in self.children.items():
            block = self.blocks[handle]
            if len(block.get_all("SmC")) != 1 or block.get("SmC") == "157" or block.get_all("DvH"):
                raise AuthoringError(f"Sm H={handle} is not an unambiguous logic symbol")
            if kids and not self.is_folder(handle):
                raise AuthoringError(f"Sm H={handle} has children but is not a subsystem")
            if any(positions[a] >= positions[b] for a, b in zip(kids, kids[1:])):
                raise AuthoringError(f"Sm H={handle} child list disagrees with sibling block order")
        for handle, block in self.blocks.items():
            if handle not in self.children and any(
                _DIGITS.fullmatch(v) and int(v) in self.children for v in block.get_all("PrH")
            ):
                raise AuthoringError(f"Sm H={handle} names a Logic-tree parent in PrH but no C list includes it")

    def is_folder(self, handle: int) -> bool:
        return self.blocks[handle].get_all("SmC") == [FOLDER_CLASS]

    def describe(self, handle: int) -> dict[str, Any]:
        item = {
            "handle": handle, "kind": "folder" if self.is_folder(handle) else "symbol",
            "child_count": len(self.children[handle]),
        }
        for field, value in (("name", self.blocks[handle].get("Nm")), ("label", self.label(handle))):
            if value is not None and len(value) > _MAX_LABEL:
                value = value[:_MAX_LABEL]
                item["truncated"] = True
            item[field] = _display(value)
        return item

    def require_folder(self, handle: int, where: str) -> None:
        if handle not in self.children or not self.is_folder(handle):
            raise AuthoringError(f"{where}: H={handle} is not a folder in the Logic tree")

    def comment(self, handle: int) -> str | None:
        values = self.blocks[handle].get_all("Cmn1")
        return values[0] if len(values) == 1 else None

    def label(self, handle: int) -> str | None:
        value = self.comment(handle)
        return None if value is None else _split(value)[0]

    def single_line(self, handle: int) -> str:
        lines = [(k, v) for k, v in self.blocks[handle].pairs if _COMMENT_KEY.fullmatch(k)]
        if not lines:
            return ""
        key, value = lines[0]
        body, tail = _split(value)
        if len(lines) != 1 or key != "Cmn1" or "\\" in body or len(tail) > 2:
            raise AuthoringError(f"H={handle} has no single-line label to edit")
        return value


class _Plan:
    """Defer document edits until every check has passed."""

    def __init__(self, tree: _Tree) -> None:
        self.tree = tree
        self.children = {h: list(kids) for h, kids in tree.children.items()}
        self.parent = dict(tree.parent)
        self.labels: dict[int, str] = {}
        self.created: list[int] = []
        self.anchor: dict[int, int] = {}
        self.renamed: set[int] = set()
        self.commented: set[int] = set()
        self.next_handle = max(max(tree.blocks), max(RESERVED_ROOT_HANDLES)) + 1

    def is_folder(self, handle: int) -> bool:
        return handle not in self.tree.blocks or self.tree.is_folder(handle)

    def label(self, handle: int) -> str | None:
        return self.labels[handle] if handle in self.labels else self.tree.label(handle)

    def key(self, handle: int) -> str | None:
        value = self.label(handle)
        return None if value is None else _key(value)

    def group(self, groups: list[tuple[str, int, int, tuple[str, ...]]]) -> None:
        by_parent: dict[int, list[tuple[str, int, int, tuple[str, ...]]]] = {}
        for where, first, last, path in groups:
            parent = self.tree.parent.get(first)
            if parent is None:
                raise AuthoringError(f"{where}: first H={first} is not a child in the Logic tree")
            if self.tree.parent.get(last) != parent:
                raise AuthoringError(f"{where}: last H={last} is not a sibling of first H={first}")
            self.tree.require_folder(parent, f"{where} parent")
            by_parent.setdefault(parent, []).append((where, first, last, path))
        for parent in self.tree.order:
            if parent not in by_parent:
                continue
            kids = self.tree.children[parent]
            position = {kid: index for index, kid in enumerate(kids)}
            spans = sorted(
                (position[first], position[last], where, path) for where, first, last, path in by_parent[parent]
            )
            tagged: list[tuple[tuple[str, ...], int]] = [((), kid) for kid in kids]
            previous = (-1, "")
            for start, end, where, path in spans:
                if end < start:
                    raise AuthoringError(f"{where}: last comes before first in sibling order")
                if start <= previous[0]:
                    raise AuthoringError(f"{where} overlaps {previous[1]}")
                tagged[start:end + 1] = [(path, kid) for kid in kids[start:end + 1]]
                previous = (end, where)
            self.children[parent] = self._nest(parent, tagged)

    def _nest(self, parent: int, tagged: list[tuple[tuple[str, ...], int]]) -> list[int]:
        """Adjacent runs that share a leading path segment become one folder. A later run of the same name cannot."""
        result: list[int] = []
        used: set[str] = set()
        index = 0
        while index < len(tagged):
            path, kid = tagged[index]
            if not path:
                result.append(kid)
                index += 1
                continue
            name = _key(path[0])
            stop = index + 1
            while stop < len(tagged) and tagged[stop][0] and _key(tagged[stop][0][0]) == name:
                stop += 1
            if name in used:
                raise AuthoringError(
                    f"folder {_display(path[0])!r} would wrap non-contiguous siblings. Give each run its own name."
                )
            used.add(name)
            folder = self._new_folder(parent, path[0], anchor=kid)
            self.children[folder] = self._nest(folder, [(p[1:], k) for p, k in tagged[index:stop]])
            for child in self.children[folder]:
                self.parent[child] = folder
            result.append(folder)
            index = stop
        return result

    def _new_folder(self, parent: int, label: str, anchor: int | None = None) -> int:
        handle = self.next_handle
        if handle > _MAX_HANDLE:
            raise AuthoringError("no Sm handle is left for a new folder")
        self.next_handle += 1
        self.parent[handle] = parent
        self.children[handle] = []
        self.labels[handle] = label
        self.created.append(handle)
        if anchor is not None:
            self.anchor[handle] = anchor
        return handle

    def relabel(self, labels: list[tuple[str, int, str]]) -> None:
        seen: set[int] = set()
        for where, handle, text in labels:
            if handle in seen:
                raise AuthoringError(f"{where}: H={handle} is relabelled twice")
            seen.add(handle)
            if handle == self.tree.root:
                raise AuthoringError(f"{where}: the Logic root label is not editable")
            if handle not in self.tree.parent:
                raise AuthoringError(f"{where}: H={handle} is outside Logic")
            current = self.tree.single_line(handle)
            body = _split(current)[0]
            if body == text:
                continue
            if self.is_folder(handle):
                self.renamed.add(handle)
            elif body.strip():
                raise AuthoringError(f"{where}: H={handle} already has a symbol comment")
            else:
                self.commented.add(handle)
            self.labels[handle] = text

    def resolve(self, path: tuple[str, ...], where: str) -> list[int]:
        current, found = self.tree.root, []
        for segment in path:
            name = _key(segment)
            matches = [k for k in self.children[current] if self.is_folder(k) and self.key(k) == name]
            if len(matches) > 1:
                raise AuthoringError(
                    f"{where}: {_display(segment)!r} matches folders {matches} under H={current}. Relabel one first."
                )
            if matches:
                current = matches[0]
            else:
                parent, current = current, self._new_folder(current, segment)
                self.children[parent].append(current)
            found.append(current)
        return found

    def check(self) -> None:
        versions = self.tree.versions
        if self.created and (len(versions) != 1 or not _HANDLE.fullmatch(versions[0])):
            raise AuthoringError("new folders require one SmVr on the Logic root or program header")
        for parent in sorted({self.parent[h] for h in self.labels if self.is_folder(h)}):
            owners: dict[str, list[int]] = {}
            for kid in self.children[parent]:
                name = self.key(kid) if self.is_folder(kid) else None
                if name is not None:
                    owners.setdefault(name, []).append(kid)
            for kid in self.children[parent]:
                if kid not in self.labels or not self.is_folder(kid):
                    continue
                clash = [h for h in owners.get(_key(self.labels[kid]), ()) if h != kid]
                if clash:
                    others = ", ".join(f"H={h}" if h in self.tree.blocks else "a new folder" for h in clash)
                    raise AuthoringError(
                        f"folder {_display(self.labels[kid])!r} under H={parent} collides with sibling {others}. "
                        "Choose another name."
                    )
        order, stack = [], [self.tree.root]
        while stack:
            handle = stack.pop()
            if handle in self.tree.blocks:
                order.append(handle)
            stack.extend(reversed(self.children[handle]))
        if order != self.tree.order:
            raise AuthoringError("refusing a plan that would reorder existing Logic handles")

    def apply(self, doc: RawDocument) -> int:
        version = self.tree.versions[0] if self.created else ""
        before: dict[int, list[RawBlock]] = {}
        tail: list[RawBlock] = []
        for handle in self.created:
            block = RawBlock([
                ("ObjTp", "Sm"), ("H", str(handle)), ("SmC", FOLDER_CLASS), ("Nm", "SUBSYSTEM"), ("ObjVer", "1"),
                ("SmVr", version), ("PrH", str(self.parent[handle])), ("CF", "2"),
                ("Cmn1", self.labels[handle] + _TERMINATOR),
            ])
            _write_children(block, self.children[handle])
            # A group folder precedes its first member so raw sibling order keeps agreeing with C order.
            (before.setdefault(self.anchor[handle], []) if handle in self.anchor else tail).append(block)
        moved = 0
        for handle in self.tree.order:
            block = self.tree.blocks[handle]
            if self.children[handle] != self.tree.children[handle]:
                _write_children(block, self.children[handle])
            if handle != self.tree.root and self.parent[handle] != self.tree.parent[handle]:
                block.set("PrH", str(self.parent[handle]))
                moved += 1
            if handle in self.labels:
                current = self.tree.comment(handle)
                if current is None:
                    slot = next((i for i, (k, _) in enumerate(block.pairs) if k in ("mC", "mI", "mO", "mP")), len(block.pairs))
                    block.pairs.insert(slot, ("Cmn1", self.labels[handle] + _TERMINATOR))
                else:
                    block.set("Cmn1", self.labels[handle] + _split(current)[1])
        last = max(i for i, block in enumerate(doc.blocks) if block.obj_type == "Sm")
        blocks: list[RawBlock] = []
        for index, block in enumerate(doc.blocks):
            if block.obj_type == "Sm":
                blocks.extend(before.get(int(block.get("H") or 0), ()))
            blocks.append(block)
            if index == last:
                blocks.extend(tail)
        doc.blocks[:] = blocks
        return moved


def _declared_children(block: RawBlock, handle: int, limit: int) -> list[int]:
    counts = block.get_all("mC")
    positions = [i for i, (key, _) in enumerate(block.pairs) if _CHILD_KEY.fullmatch(key)]
    if not counts:
        if positions:
            raise AuthoringError(f"Sm H={handle} lists children without mC")
        return []
    if len(counts) != 1 or not _COUNT.fullmatch(counts[0]) or int(counts[0]) > limit:
        raise AuthoringError(f"Sm H={handle} mC is not a single plausible count")
    count = int(counts[0])
    start = [key for key, _ in block.pairs].index("mC") + 1
    if positions != list(range(start, start + len(positions))) or [block.pairs[i][0] for i in positions] != [
        f"C{n}" for n in range(1, count + 1)
    ]:
        raise AuthoringError(f"Sm H={handle} child fields must be C1..C{count} directly after mC")
    values = [block.pairs[i][1] for i in positions]
    if not all(_HANDLE.fullmatch(value) for value in values):
        raise AuthoringError(f"Sm H={handle} lists a child that is not a positive decimal handle")
    return [int(value) for value in values]


def _write_children(block: RawBlock, kids: list[int]) -> None:
    """Vendor-saved programs write an empty subsystem with no mC field at all."""
    fields = [("mC", str(len(kids))), *((f"C{n}", str(kid)) for n, kid in enumerate(kids, 1))] if kids else []
    keys = [key for key, _ in block.pairs]
    if "mC" not in keys:
        block.pairs.extend(fields)
        return
    start = keys.index("mC")
    block.pairs[start:start + 1 + int(block.pairs[start][1])] = fields


def _spare_edits(doc: RawDocument, items: list) -> list[tuple[RawBlock, dict]]:
    """Only one pin may use a spare. Prefixing a shared name would affect every use."""
    selected: dict[int, str] = {}
    for i, item in enumerate(items):
        where = f"spare_signals[{i}]"
        _fields(item, where, required={"handle", "name"}, optional=set())
        handle = _positive_int(item["handle"], f"{where}.handle")
        name = item["name"]
        if not isinstance(name, str) or not name or name != name.strip() or not name.isprintable() or len(name) > 253:
            raise AuthoringError(f"{where}.name must be the current name, 1-253 printable characters")
        if handle in selected:
            raise AuthoringError(f"duplicate spare signal H={handle}")
        selected[handle] = name

    signals = {}
    names = Counter()
    for block in doc.of_type("Sg"):
        handle = block.get_int("H")
        for name in block.get_all("Nm"):
            names[_signal_key(name)] += 1
        if handle in selected:
            if handle in signals or block.get_all("H") != [str(handle)]:
                raise AuthoringError(f"ambiguous Sg handle H={handle}")
            signals[handle] = block
    pins = {}
    for _, owner, pin, value in signal_pins(doc):
        try:
            handle = int(value)
        except ValueError:
            continue
        if handle in selected:
            if (handle in pins or value != str(handle) or len(owner.get_all(pin)) != 1
                    or pin[1] == "0" or len(owner.get_all("H")) != 1 or owner.get_int("H") is None):
                raise AuthoringError(f"Sg H={handle} must have exactly one unambiguous pin")
            pins[handle] = (owner, pin)

    edits = []
    reserved = {v for hd in doc.of_type("Hd") for k, v in hd.pairs if k in RESERVED_SIGNAL_NAMES}
    for handle, name in selected.items():
        block = signals.get(handle)
        if block is None or [_display(v) for v in block.get_all("Nm")] != [name]:
            raise AuthoringError(f"Sg H={handle} is missing or its current name does not match")
        if (name.startswith(("//", "[~")) or "_reserved__" in name.casefold() or reserved_signal_role(name)
                or str(handle) in reserved or block.get_all("SgTp") not in ([], [""], ["2"], ["4"])):
            raise AuthoringError(f"Sg H={handle} is reserved, unsupported or already prefixed")
        if names[_signal_key(block.get("Nm"))] != 1:
            raise AuthoringError(f"Sg H={handle} has a name collision with or without //")
        if handle not in pins:
            raise AuthoringError(f"Sg H={handle} has no pin")
        owner, pin = pins[handle]
        edits.append((block, {
            "handle": handle, "before": name, "after": "//" + name,
            "owner": owner.obj_type, "owner_handle": owner.get("H"), "pin": pin,
            "missing": "driver" if pin.startswith("I") else "destination",
        }))
    return edits


def _parse_layout(layout: object) -> tuple[list, list, list, list]:
    if not isinstance(layout, dict):
        raise AuthoringError("layout must be a JSON object")
    unknown = sorted(str(key) for key in layout if key not in _LAYOUT_KEYS)
    if unknown:
        raise AuthoringError(f"layout has unknown field(s) {unknown}. Allowed keys are {list(_LAYOUT_KEYS)}")
    groups = []
    for index, item in enumerate(_items(layout, "groups", _MAX_GROUPS)):
        where = f"groups[{index}]"
        _fields(item, where, required={"first", "path"}, optional={"last"})
        first = _positive_int(item["first"], f"{where}.first")
        last = _positive_int(item.get("last", first), f"{where}.last")
        groups.append((where, first, last, _path(item["path"], f"{where}.path")))
    labels = []
    for index, item in enumerate(_items(layout, "labels", _MAX_LABELS)):
        where = f"labels[{index}]"
        _fields(item, where, required={"handle", "text"}, optional=set())
        labels.append((where, _positive_int(item["handle"], f"{where}.handle"), _label(item["text"], f"{where}.text")))
    paths = []
    if "template" in layout:
        template = layout["template"]
        if not isinstance(template, str) or template not in TEMPLATES:
            raise AuthoringError(f"template must be one of {sorted(TEMPLATES)}")
        paths.extend((f"template {template}", path) for path in TEMPLATES[template])
    for index, item in enumerate(_items(layout, "folders", _MAX_FOLDERS)):
        paths.append((f"folders[{index}]", _path(item, f"folders[{index}]")))
    spares = _items(layout, "spare_signals", 256)
    if not (groups or labels or paths or spares):
        raise AuthoringError("layout requests no action. Give groups, labels, folders, template or spare_signals.")
    return groups, labels, paths, spares


def _items(layout: dict, key: str, maximum: int) -> list:
    value = layout.get(key, [])
    if not isinstance(value, list) or len(value) > maximum:
        raise AuthoringError(f"{key} must be a list of at most {maximum} entries")
    return value


def _fields(item: object, where: str, *, required: set[str], optional: set[str]) -> None:
    if not isinstance(item, dict):
        raise AuthoringError(f"{where} must be an object")
    missing = sorted(required - set(item))
    unknown = sorted(str(key) for key in item if key not in required | optional)
    if missing or unknown:
        raise AuthoringError(f"{where}: missing {missing}, unknown {unknown}. Allowed fields are {sorted(required | optional)}")


def _positive_int(value: object, where: str) -> int:
    if type(value) is not int or not 1 <= value <= _MAX_HANDLE:
        raise AuthoringError(f"{where} must be a positive integer handle")
    return value


def _path(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= _MAX_DEPTH:
        raise AuthoringError(f"{where} must be a list of 1-{_MAX_DEPTH} folder labels")
    return tuple(_label(segment, f"{where}[{index}]") for index, segment in enumerate(value))


def _label(value: object, where: str) -> str:
    """Returns the label as stored: the document holds Windows-1252 bytes decoded one byte per character."""
    if not isinstance(value, str) or not 1 <= len(value) <= _MAX_LABEL or value != value.strip():
        raise AuthoringError(f"{where} must be 1-{_MAX_LABEL} characters without surrounding spaces")
    if "\\" in value or not value.isprintable():
        raise AuthoringError(f"{where} must be printable single-line text without backslashes")
    try:
        return value.encode("cp1252").decode("latin-1")
    except UnicodeEncodeError:
        raise AuthoringError(f"{where} must be representable in Windows-1252") from None


def _split(value: str) -> tuple[str, str]:
    body = value.rstrip("\\")
    return body, value[len(body):]


def _key(stored: str) -> str:
    return " ".join(_display(stored).casefold().split())


def _signal_key(stored: str) -> str:
    return _key(stored).removeprefix("//").lstrip()
