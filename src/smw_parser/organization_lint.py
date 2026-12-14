from __future__ import annotations

import operator
import re
from bisect import insort
from collections import Counter
from dataclasses import dataclass

from .lint_findings import Finding
from .parse_smw import RawDocument, display_text

__all__ = [
    "DUPLICATE_SUBSYSTEM_LABEL_RULE",
    "LARGE_JOB_MIN_SYMBOLS",
    "LONG_FLAT_LIST_RULE",
    "MAX_FINDINGS_PER_RULE",
    "MAX_FLAT_LIST",
    "ORGANIZATION_RULES",
    "REPEATED_MODULE_COMMENT_RULE",
    "ROOT_CLUTTER_MIN",
    "ROOT_CLUTTER_RULE",
    "TRUNCATED_RULE",
    "UNNAMED_SUBSYSTEM_RULE",
    "lint_organization",
]

ROOT_CLUTTER_RULE = "organization.root_clutter"
LONG_FLAT_LIST_RULE = "organization.long_flat_list"
UNNAMED_SUBSYSTEM_RULE = "organization.unnamed_subsystem"
DUPLICATE_SUBSYSTEM_LABEL_RULE = "organization.duplicate_subsystem_label"
REPEATED_MODULE_COMMENT_RULE = "organization.repeated_module_comment"
TRUNCATED_RULE = "organization.truncated"

_RULE_ORDER = (
    ROOT_CLUTTER_RULE,
    LONG_FLAT_LIST_RULE,
    UNNAMED_SUBSYSTEM_RULE,
    DUPLICATE_SUBSYSTEM_LABEL_RULE,
    REPEATED_MODULE_COMMENT_RULE,
)
ORGANIZATION_RULES = frozenset((*_RULE_ORDER, TRUNCATED_RULE))

MAX_FLAT_LIST = 24
ROOT_CLUTTER_MIN = 8
# A root holding a handful of loose symbols is ordinary until the job is big enough to need structure.
LARGE_JOB_MIN_SYMBOLS = 30
MAX_FINDINGS_PER_RULE = 20

_MAX_LISTED_HANDLES = 8
_MAX_LABEL_CHARS = 40
_MAX_TEXT_CHARS = 256

# SmC 156 covers Logic and its subsystems. Codes 155 and 103 identify macros and SIMPL+ instances.
_CONTAINER_SMC = 156
_DEVICE_ROOT_SMC = 157
_MODULE_SMC = frozenset({155, 103})
_MODULE_SUFFIXES = (".umc", ".usp", ".clz")
# Container Nm is the template name. Cmn1 holds the label shown in the IDE.
_TEMPLATE_NAMES = frozenset({"subsystem", "logic"})

_NUMBER = re.compile(r"[0-9]{1,9}")
_SLOT_KEY = re.compile(r"C[1-9][0-9]{0,8}")
_NON_ALNUM = re.compile(r"[\W_]+")
# A trailing version such as " v1.2", "_2" or "3.0"; a "v" belongs to it only at the start of a word.
_VERSION = re.compile(r"(?:(?<![^ _-])[vV])?[.]*[0-9][0-9.]*\Z")
_FIELDS = frozenset({"H", "SmC", "Nm", "Cmn1", "PrH", "DvH"})
_by_index = operator.attrgetter("index")
_first = operator.itemgetter(0)


@dataclass(slots=True)
class _Symbol:
    index: int
    handle: int
    smc: int | None
    name: str
    comment: str
    parent: int | None
    listed: tuple[int, ...]
    device_bound: bool


@dataclass(slots=True)
class _Folder:
    symbol: _Symbol
    loose: list[_Symbol]
    folders: list[_Symbol]


def _int(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return int(text) if _NUMBER.fullmatch(text) else None


def _text(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = display_text(value)
    return text.strip().rstrip("\\").strip()[:_MAX_TEXT_CHARS]


def _read(index: int, block) -> _Symbol | None:
    if block.obj_type != "Sm":
        return None
    first: dict[str, object] = {}
    listed: list[int] = []
    for key, value in block.pairs:
        if key in _FIELDS:
            first.setdefault(key, value)
        elif _SLOT_KEY.fullmatch(key):
            slot = _int(value)
            if slot is not None:
                listed.append(slot)
    handle = _int(first.get("H"))
    if handle is None:
        return None
    return _Symbol(
        index, handle, _int(first.get("SmC")),
        _text(first.get("Nm")), _text(first.get("Cmn1")),
        _int(first.get("PrH")), tuple(listed), bool(first.get("DvH")),
    )


def _symbols(doc: RawDocument) -> dict[int, _Symbol]:
    """The last block for a handle wins, as in Program."""
    found: dict[int, _Symbol] = {}
    for index, block in enumerate(getattr(doc, "blocks", None) or ()):
        try:
            symbol = _read(index, block)
        except (AttributeError, TypeError, ValueError):
            continue
        if symbol is not None:
            found[symbol.handle] = symbol
    return found


def _has_parent(symbol: _Symbol, symbols: dict[int, _Symbol]) -> bool:
    return (
        symbol.parent is not None
        and symbol.parent != symbol.handle
        and symbol.parent in symbols
    )


def _logic_root(symbols: dict[int, _Symbol], ordered: list[_Symbol]) -> _Symbol | None:
    for symbol in ordered:
        if (
            symbol.smc == _CONTAINER_SMC
            and symbol.name.casefold() == "logic"
            and not _has_parent(symbol, symbols)
        ):
            return symbol
    return None


def _children(
    symbols: dict[int, _Symbol], ordered: list[_Symbol], root: _Symbol
) -> dict[int, list[_Symbol]]:
    """A child slot supplies a parent only when PrH is absent or dangling."""
    claimed_by: dict[int, int] = {}
    for symbol in ordered:
        for child in symbol.listed:
            if child != symbol.handle and child in symbols:
                claimed_by.setdefault(child, symbol.handle)
    children: dict[int, list[_Symbol]] = {}
    for symbol in ordered:
        owner = symbol.parent if _has_parent(symbol, symbols) else claimed_by.get(symbol.handle)
        if owner is not None and symbol is not root:
            children.setdefault(owner, []).append(symbol)
    return children


def _walk(root: _Symbol, children: dict[int, list[_Symbol]]) -> list[_Folder]:
    """Visit Logic and descend only through its subsystems.

    Every symbol has at most one parent and Logic has none, so each is reached once even in a cyclic file.
    """
    pending = [root]
    folders: list[_Folder] = []
    while pending:
        folder = pending.pop()
        loose: list[_Symbol] = []
        subsystems: list[_Symbol] = []
        for child in children.get(folder.handle, ()):
            if child.device_bound or child.smc == _DEVICE_ROOT_SMC:
                continue
            (subsystems if child.smc == _CONTAINER_SMC else loose).append(child)
        folders.append(_Folder(folder, loose, subsystems))
        pending.extend(subsystems)
    return folders


def _label(symbol: _Symbol) -> str:
    for text in (symbol.comment, symbol.name):
        if text and text.casefold() not in _TEMPLATE_NAMES:
            return text
    return ""


def _label_key(label: str) -> str:
    return "".join(label.split()).casefold()


def _fold(text: str) -> str:
    return _NON_ALNUM.sub("", text.casefold())


def _clip(text: str) -> str:
    if len(text) <= _MAX_LABEL_CHARS:
        return text
    return text[: _MAX_LABEL_CHARS - 3] + "..."


def _handles(symbols: list[_Symbol]) -> str:
    shown = ", ".join(str(symbol.handle) for symbol in symbols[:_MAX_LISTED_HANDLES])
    hidden = len(symbols) - _MAX_LISTED_HANDLES
    return f"{shown} (+{hidden} more)" if hidden > 0 else shown


def _where(symbol: _Symbol, is_root: bool) -> str:
    if is_root:
        return f"Logic root H={symbol.handle}"
    label = _label(symbol)
    return f"subsystem H={symbol.handle}" + (f" {_clip(label)!r}" if label else "")


def _is_module(symbol: _Symbol) -> bool:
    return symbol.smc in _MODULE_SMC or symbol.name.casefold().endswith(_MODULE_SUFFIXES)


def _basename(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1].strip()


def _module_aliases(base: str) -> set[str]:
    """The spellings of a module's own filename that a comment merely repeats."""
    stem = base[: base.rfind(".")] if base.casefold().endswith(_MODULE_SUFFIXES) else base
    return {_fold(base), _fold(stem), _fold(_VERSION.sub("", stem))}


class _Report:
    """Keeps only the best-ranked findings of each rule as they arrive, so a huge job never holds them all."""

    def __init__(self) -> None:
        self._kept: dict[str, list[tuple[tuple[int, int], Finding]]] = {rule: [] for rule in _RULE_ORDER}
        self._counts = dict.fromkeys(_RULE_ORDER, 0)

    def add(self, rule: str, rank: int, anchor: _Symbol, message: str) -> None:
        self._counts[rule] += 1
        kept = self._kept[rule]
        finding = Finding("WARN", rule, message, anchor.index, "Sm", str(anchor.handle))
        insort(kept, ((rank, anchor.index), finding), key=_first)
        del kept[MAX_FINDINGS_PER_RULE:]

    def findings(self, root: _Symbol) -> list[Finding]:
        out: list[Finding] = []
        omitted: list[str] = []
        for rule in _RULE_ORDER:
            kept = self._kept[rule]
            out.extend(finding for _, finding in kept)
            if self._counts[rule] > len(kept):
                omitted.append(f"{rule}={self._counts[rule] - len(kept)}")
        if omitted:
            out.append(Finding(
                "INFO", TRUNCATED_RULE,
                f"Showing up to {MAX_FINDINGS_PER_RULE} findings per rule. Omitted counts by rule are "
                + ", ".join(omitted),
                root.index, "Sm", str(root.handle),
            ))
        return out


def _check_labels(report: _Report, folder: _Folder, where: str) -> None:
    unnamed: list[_Symbol] = []
    groups: dict[str, list[_Symbol]] = {}
    for symbol in folder.folders:
        label = _label(symbol)
        if label:
            groups.setdefault(_label_key(label), []).append(symbol)
        else:
            unnamed.append(symbol)
    if unnamed:
        noun = "subsystem has" if len(unnamed) == 1 else "subsystems have"
        report.add(
            UNNAMED_SUBSYSTEM_RULE, 0, unnamed[0],
            f"{len(unnamed)} {noun} no label under {where} (H={_handles(unnamed)})",
        )
    for group in groups.values():
        if len(group) > 1:
            report.add(
                DUPLICATE_SUBSYSTEM_LABEL_RULE, 0, group[0],
                f"{len(group)} sibling subsystems under {where} share the label "
                f"{_clip(_label(group[0]))!r} (H={_handles(group)})",
            )


def _check_modules(report: _Report, folder: _Folder, where: str) -> None:
    groups: dict[str, list[_Symbol]] = {}
    for symbol in folder.loose:
        base = _basename(symbol.name)
        if base and _is_module(symbol):
            groups.setdefault(base.casefold(), []).append(symbol)
    for group in groups.values():
        if len(group) < 2:
            continue
        base = _basename(group[0].name)
        aliases = _module_aliases(base)
        comments = [_fold(symbol.comment) for symbol in group]
        counts = Counter(comments)
        weak: list[_Symbol] = []
        shared: list[_Symbol] = []
        for symbol, comment in zip(group, comments):
            if not comment or comment in aliases or not any(char.isalpha() for char in comment):
                weak.append(symbol)
            elif counts[comment] > 1:
                shared.append(symbol)
        if not weak and not shared:
            continue
        parts = []
        if weak:
            parts.append(f"{len(weak)} without a descriptive comment (H={_handles(weak)})")
        if shared:
            parts.append(f"{len(shared)} sharing a comment (H={_handles(shared)})")
        report.add(
            REPEATED_MODULE_COMMENT_RULE, -len(group), min(weak[:1] + shared[:1], key=_by_index),
            f"{len(group)} instances of module {_clip(base)!r} under {where} need distinct "
            "purpose comments. Found " + " and ".join(parts),
        )


def lint_organization(doc: RawDocument) -> list[Finding]:
    """Report advisory findings for Logic and its subsystems."""
    symbols = _symbols(doc)
    ordered = sorted(symbols.values(), key=_by_index)
    root = _logic_root(symbols, ordered)
    if root is None:
        return []
    folders = _walk(root, _children(symbols, ordered, root))
    report = _Report()
    total = sum(len(folder.loose) for folder in folders)
    top = folders[0]
    if len(top.loose) >= ROOT_CLUTTER_MIN and total >= LARGE_JOB_MIN_SYMBOLS:
        report.add(
            ROOT_CLUTTER_RULE, 0, root,
            f"Logic root H={root.handle} holds {len(top.loose)} loose symbols directly "
            f"({total} symbols in {len(folders) - 1} subsystems and at the root). "
            "Group related logic into labeled subsystems.",
        )
    for position, folder in enumerate(folders):
        where = _where(folder.symbol, position == 0)
        if position and len(folder.loose) > MAX_FLAT_LIST:
            report.add(
                LONG_FLAT_LIST_RULE, -len(folder.loose), folder.symbol,
                f"{where} lists {len(folder.loose)} symbols directly "
                f"(more than {MAX_FLAT_LIST}). Consider splitting it into labeled subsystems.",
            )
        _check_labels(report, folder, where)
        _check_modules(report, folder, where)
    return report.findings(root)
