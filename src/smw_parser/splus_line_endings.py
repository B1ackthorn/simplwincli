"""SIMPL+ source line endings as SIMPL Windows reads them.

Crestron's SIMPL+ compiler reads a source's lines only up to a carriage return. A source whose lines end in a bare line
feed is one line to it: a ``//`` comment runs on to the next carriage return and the compiler leaves that code out of
the module without an error, and a ``#HELP_BEGIN`` block never finds its ``#HELP_END``. See
``docs/vendor-1247/simplplus.md``, "Line endings".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
from pathlib import PureWindowsPath
import re

__all__ = [
    "SOURCE_SUFFIXES",
    "LINE_ENDING_RULE",
    "SwallowedComment",
    "LineEndingFaults",
    "is_source_name",
    "plain_text",
    "with_crlf",
    "swallowed_comments",
    "line_ending_faults",
    "line_ending_warning",
    "source_warnings",
    "line_ending_findings",
]

SOURCE_SUFFIXES = frozenset({".usp", ".usl"})
LINE_ENDING_RULE = "sm.splus_line_end"

_SHIFTED_MARKER = b"FeSchVr="
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
_LINE_END = re.compile(rb"\r\n|\r|\n")
_TEXT_LINE_END = re.compile(r"\r\n|\r|\n")
_TOKEN = re.compile(r"""//|/\*|"(?:\\[^\r\n]|[^"\\\r\n])*"?|'(?:\\[^\r\n]|[^'\\\r\n])*'""")
_TERMINATOR = re.compile(r"[\r\n]")
_BARE_LF = re.compile(rb"(?<!\r)\n")


def is_source_name(name: str) -> bool:
    return PureWindowsPath(name).suffix.casefold() in SOURCE_SUFFIXES


def plain_text(data: bytes) -> bool:
    """False for the shifted (``FeSchVr=``) form and UTF-16, whose line-end bytes are not line ends."""
    return not (data.startswith(_UTF16_BOMS) or b"\x00" in data or _SHIFTED_MARKER in data)


def with_crlf(data: bytes) -> bytes:
    if not plain_text(data):
        return data
    converted = _LINE_END.sub(b"\r\n", data)
    return data if converted == data else converted


@dataclass(frozen=True)
class SwallowedComment:
    line: int
    through_line: int | None


def _lost(text: str) -> bool:
    return any(line.strip() and not line.lstrip().startswith("//") for line in text.split("\n"))


def swallowed_comments(data: bytes) -> list[SwallowedComment]:
    """Each ``//`` comment that SIMPL Windows would extend over code, with lines numbered as an editor shows them."""
    if not plain_text(data):
        return []
    text = data.decode("latin-1")
    breaks = [hit.start() for hit in _TEXT_LINE_END.finditer(text)]
    found = []
    position = 0
    while hit := _TOKEN.search(text, position):
        token = hit.group()
        position = hit.end()
        if token == "/*":
            end = text.find("*/", position)
            position = len(text) if end < 0 else end + 2
        elif token == "//":
            terminator = _TERMINATOR.search(text, position)
            if terminator is None:
                break
            position = terminator.start()
            if text[position] != "\n":
                continue
            end = text.find("\r", position)
            if _lost(text[position + 1: len(text) if end < 0 else end]):
                through = None if end < 0 else _line(breaks, end)
                found.append(SwallowedComment(_line(breaks, hit.start()), through))
                position = len(text) if end < 0 else end
    return found


def _line(breaks: list[int], offset: int) -> int:
    low, high = 0, len(breaks)
    while low < high:
        middle = (low + high) // 2
        if breaks[middle] < offset:
            low = middle + 1
        else:
            high = middle
    return low + 1


@dataclass(frozen=True)
class LineEndingFaults:
    first_bare_lf: int
    comments: tuple[SwallowedComment, ...]


def line_ending_faults(data: bytes) -> LineEndingFaults | None:
    if not plain_text(data) or (lf := _BARE_LF.search(data)) is None:
        return None
    line = len(_LINE_END.findall(data, 0, lf.start())) + 1
    return LineEndingFaults(line, tuple(swallowed_comments(data)))


def _loss(comments: tuple[SwallowedComment, ...]) -> str:
    first = comments[0]
    extent = "every line after it" if first.through_line is None else f"the lines after it up to line {first.through_line}"
    more = len(comments) - 1
    others = f" ({more} more // comment{'s in the file do' if more > 1 else ' in the file does'} the same)" if more else ""
    return f"the // comment on line {first.line} ends in a bare LF, so SIMPL Windows drops {extent}{others}."


def line_ending_warning(name: str, data: bytes) -> str | None:
    faults = line_ending_faults(data)
    if faults is None:
        return None
    advice = ("Save the file with CRLF line endings; in Git, the .gitattributes line `*.usp text eol=crlf` (and "
              "`*.usl text eol=crlf`) keeps them.")
    message = (f"{name}: line {faults.first_bare_lf} ends in a bare line feed (LF). SIMPL Windows ends a SIMPL+ line "
               "only at a carriage return (CR), so it reads such lines as one: everything after a // comment, up to the "
               "next CR, is left out of the module without an error or warning, a #HELP_BEGIN block fails the "
               "compile with \"End of file reached\", and error and trace line numbers stop matching the file.")
    if faults.comments:
        message += f" This file has that silent loss: {_loss(faults.comments)}"
    return f"{message} {advice} The archives this tool writes already carry the file with CRLF."


def source_warnings(sources: Iterable[tuple[str, bytes]]) -> list[str]:
    """One warning per SIMPL+ source name, in the order given; other files are ignored."""
    seen, warnings = set(), []
    for name, data in sources:
        if not is_source_name(name) or name.casefold() in seen:
            continue
        seen.add(name.casefold())
        if warning := line_ending_warning(name, data):
            warnings.append(warning)
    return warnings


def line_ending_findings(document, sources: Iterable[tuple[str, bytes]]) -> list:
    """A WARN per affected source, on its first top-level SIMPL+ instance when the program has one."""
    from .lint_findings import Finding

    instances: dict[str, tuple[int, str | None]] = {}
    for index, block in enumerate(document.blocks):
        if block.obj_type == "Sm" and block.get("SmC") == "103" and block.get("Nm"):
            stem = PureWindowsPath(block.get("Nm")).stem.casefold()
            instances.setdefault(stem, (index, block.get("H")))
    findings, seen = [], set()
    for name, data in sources:
        if not is_source_name(name) or name.casefold() in seen:
            continue
        seen.add(name.casefold())
        if warning := line_ending_warning(name, data):
            index, handle = instances.get(PureWindowsPath(name).stem.casefold(), (None, None))
            findings.append(Finding("WARN", LINE_ENDING_RULE, warning, index, "Sm" if index is not None else None, handle))
    return findings
