"""Use the newest generation each symbol definition declares in the locked table."""

from __future__ import annotations

from dataclasses import dataclass

from .blocks import Block, indexed_table_blocks

# Newest generation first; the unsuffixed key is the oldest.
GENERATIONS = ("6", "5", "")


@dataclass(frozen=True)
class TreeEntry:
    """A top-level entry of the program tree: its handle, its name and the tag that heads its descendants' names."""

    code: int
    name: str
    tag: str


class SymbolLibrary:
    def __init__(self, release: str, symbols: dict[int, Block], tree: dict[int, TreeEntry] | None = None):
        self.release = release
        self.symbols = symbols
        self.tree = tree or {}

    def get(self, code: int) -> Block | None:
        return self.symbols.get(code)

    @staticmethod
    def generation_value(definition: Block, key: str) -> str | None:
        for generation in GENERATIONS:
            value = definition.get(key + generation)
            if value is not None:
                return value
        return None


def parse_library(data: bytes) -> SymbolLibrary:
    release = ""
    symbols: dict[int, Block] = {}
    tree: dict[int, TreeEntry] = {}
    for fields, block in indexed_table_blocks(data):
        kind = fields.get("ObjTp")
        if kind == "FSgntr":
            release = fields.get("RelVrs", "")
        elif kind == "Symbol":
            code = fields.get("Code")
            if code is not None and code.lstrip("-").isdigit():
                symbols.setdefault(int(code), block)
        elif kind == "ProgramTree":
            code, name, tag = fields.get("Code"), fields.get("Name"), fields.get("Tag")
            if code is not None and code.isdigit() and name and tag:
                tree.setdefault(int(code), TreeEntry(int(code), name, tag))
    return SymbolLibrary(release, symbols, tree)
