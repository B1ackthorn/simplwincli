"""Preserve ordered fields across bare program brackets and BEGIN/END table records."""

from __future__ import annotations

from bisect import bisect_right
from functools import cached_property
from pathlib import Path
import re

from smw_parser.module_inline import decode_shifted_module_body
from smw_parser.parse_smw import RawDocument

_OPEN = frozenset({"[", "[BEGIN]"})
_CLOSE = frozenset({"]", "[END]"})
_EXTRA_LINE_BREAK = re.compile(rb"[\x0b\x0c\x1c-\x1e\x85]")
_TABLE_INDEX = re.compile(
    r"^[^\S\n]*(?:(\[BEGIN\]|\[END\]|\[|\])[^\S\n]*$|(ObjTp|RelVrs|Code|RackCode|Name|Tag)[^\S\n]*=(.*))",
    re.MULTILINE,
)


def _first_values(pairs: list[tuple[str, str]]) -> dict[str, str]:
    index = {}
    for key, value in pairs:
        index.setdefault(key, value)
    return index


class Block:
    """One block: ordered pairs with first-value lookup."""

    __slots__ = ("pairs", "_index", "_numbered", "_pins")

    def __init__(self, pairs: list[tuple[str, str]]):
        self.pairs = pairs
        self._index = _first_values(pairs)
        self._numbered = None
        self._pins = None

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._index.get(key, default)

    def number(self, key: str, default: int = 0) -> int:
        value = self._index.get(key)
        if value is None:
            return default
        try:
            return int(value)
        except ValueError:
            return default

    def __contains__(self, key: str) -> bool:
        return key in self._index

    def keys(self):
        return self._index.keys()

    def pin_numbers(self, prefix: str) -> tuple[int, list[int]]:
        """A zero-padded pin key extends the band but cannot be addressed by pin number."""
        highest, present, _ = self._pin_band(prefix)
        return highest, present

    def pin_values(self, prefix: str) -> dict[int, str]:
        """The value of each pin key ``pin_numbers`` lists, by its number."""
        return self._pin_band(prefix)[2]

    def _pin_band(self, prefix: str) -> tuple[int, list[int], dict[int, str]]:
        if self._pins is None:
            self._pins = {}
        if prefix not in self._pins:
            highest = 0
            values = {}
            for key, value in self._index.items():
                if key.startswith(prefix) and (suffix := key[1:]).isdigit():
                    number = int(suffix)
                    highest = max(highest, number)
                    if number > 0 and str(number) == suffix:
                        values[number] = value
            present = sorted(values)
            self._pins[prefix] = highest, present, {number: values[number] for number in present}
        return self._pins[prefix]

    def preceding(self, stem: str, index: int) -> str | None:
        """The last positive numbered declaration at or before a position."""
        if self._numbered is None:
            self._numbered = {}
        if stem not in self._numbered:
            entries = []
            for key, value in self._index.items():
                if key.startswith(stem):
                    suffix = key[len(stem):]
                    if suffix.isascii() and suffix.isdecimal() and suffix[0] != "0":
                        try:
                            entries.append((int(suffix), value))
                        except ValueError:
                            continue
            entries.sort()
            self._numbered[stem] = ([number for number, _ in entries], [value for _, value in entries])
        numbers, values = self._numbered[stem]
        stop = bisect_right(numbers, index)
        return values[stop - 1] if stop else None


class _TableBlock(Block):
    def __init__(self, body: str):
        self._body = body
        self._numbered = self._pins = None

    @cached_property
    def pairs(self):
        body = self._body
        del self._body
        pairs = []
        for line in body.splitlines():
            key, sep, value = line.partition("=")
            if sep and key and not key.lstrip().startswith(";"):
                pairs.append((key.strip(), value))
        return pairs

    @cached_property
    def _index(self):
        return _first_values(self.pairs)


def indexed_table_blocks(data: bytes):
    text = "\n".join(decode_shifted_module_body(data).decode("latin-1").splitlines())
    start = None
    fields = {}
    for match in _TABLE_INDEX.finditer(text):
        marker, key, value = match.groups()
        if marker in _OPEN:
            start = match.end()
            fields = {}
        elif start is not None:
            if marker in _CLOSE:
                yield fields, _TableBlock(text[start:match.start()])
                start = None
            else:
                fields.setdefault(key, value)


def blocks_from_bytes(data: bytes) -> list[Block]:
    """Blocks of a file's bytes; a module body in the shifted form is decoded in memory only."""

    return parse_blocks(decode_shifted_module_body(data).decode("latin-1"))


def blocks_from_document(document: RawDocument, data: bytes) -> list[Block]:
    # The table reader also splits on Latin-1 record separators and decodes shifted macro bodies.
    decoded = decode_shifted_module_body(data)
    if decoded is not data or _EXTRA_LINE_BREAK.search(data):
        return parse_blocks(decoded.decode("latin-1"))
    return [Block([(key.strip(), value) for key, value in block.pairs if key and not key.lstrip().startswith(";")])
            for block in document.blocks]


def read_blocks(path: str | Path) -> list[Block]:
    return blocks_from_bytes(Path(path).read_bytes())


def parse_blocks(text: str) -> list[Block]:
    blocks: list[Block] = []
    current: list[tuple[str, str]] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if line in _OPEN:
            current = []
            continue
        if line in _CLOSE:
            if current is not None:
                blocks.append(Block(current))
            current = None
            continue
        if current is None or not line or line.startswith(";"):
            continue
        cut = raw.find("=")
        if cut <= 0:
            continue
        # Keys are trimmed; values keep interior and trailing text but lose the indentation before the key.
        current.append((raw[:cut].strip(), raw[cut + 1 :].rstrip("\r\n")))
    return blocks
