"""Read the source, map and library identities in a release-1247 SIMPL+ debug map."""

from __future__ import annotations

from dataclasses import dataclass
from struct import Struct

_U16 = Struct("<H")
_U32 = Struct("<I")
_TIME = Struct("<Iq")
MAX_BYTES = 16 << 20


class MapError(ValueError):
    """A map outside the supported serialization."""


@dataclass(frozen=True)
class ModuleMap:
    compiler: str
    include: str
    filename: str
    sources: frozenset[str]
    library_files: tuple[tuple[str, int], ...]
    stock_libraries: bool


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.classes: dict[int, tuple[int, str]] = {}
        self.next_tag = 1
        self.sources: set[str] = set()

    def take(self, count: int) -> bytes:
        end = self.pos + count
        if end > len(self.data):
            raise MapError("truncated map")
        value = self.data[self.pos:end]
        self.pos = end
        return value

    def word(self) -> int:
        return _U16.unpack(self.take(2))[0]

    def integer(self) -> int:
        return _U32.unpack(self.take(4))[0]

    def version(self, expected: int) -> None:
        if self.integer() != expected:
            raise MapError("unknown record version")

    def string(self) -> str:
        length = self.take(1)[0]
        if length == 255:
            length = self.word()
            if length >= 0xfffe:
                raise MapError("unsupported string length or encoding")
        try:
            return self.take(length).decode("cp1252")
        except UnicodeDecodeError:
            raise MapError("unknown map string encoding") from None

    def time(self) -> int:
        marker, seconds = _TIME.unpack(self.take(_TIME.size))
        if marker != 0x8000000a:
            raise MapError("unknown file time")
        return seconds

    def object_type(self) -> tuple[int, str]:
        tag = self.word()
        if tag == 0xffff:
            schema = self.word()
            try:
                name = self.take(self.word()).decode("ascii")
            except UnicodeDecodeError:
                raise MapError("unknown map class") from None
            result = schema, name
            self.classes[self.next_tag] = result
            self.next_tag += 1
        elif tag & 0x8000 and (tag & 0x7fff) in self.classes:
            result = self.classes[tag & 0x7fff]
        else:
            raise MapError("unsupported object reference")
        self.next_tag += 1
        return result

    def symbols(self, depth: int = 0) -> None:
        if depth > 32:
            raise MapError("map types nested too deeply")
        for _ in range(self.word()):
            schema, name = self.object_type()
            kind = name.removeprefix("CS3_MapFileObj")
            if schema != 1 or kind not in {"", "_Arr", "_Int", "_Str", "_Struct", "_TypeDefStruct", "_Fn"} or not name.startswith("CS3_MapFileObj"):
                raise MapError("unknown symbol class")
            self.version(1)
            self.string()
            self.take(4)
            source = self.string()
            if source:
                self.sources.add(source)
            for _ in range(3):
                self.string()
            self.take(12)
            if kind in {"_Arr", "_Int", "_Str", "_Struct"}:
                self.version(1)
                self.take(8)
            if kind in {"_Struct", "_TypeDefStruct"}:
                self.version(1)
            if kind == "_TypeDefStruct":
                self.symbols(depth + 1)

    def library(self) -> tuple[str, str, str, str]:
        if self.object_type() != (2, "CS2_FileObj"):
            raise MapError("unknown library record")
        self.version(5)
        first, second, target = self.string(), self.string(), self.string()
        self.string()
        self.string()
        self.take(4)
        container = self.string()
        self.take(4)
        return first, second, target, container


def read(data: bytes) -> ModuleMap:
    if len(data) > MAX_BYTES:
        raise MapError("oversize map")
    reader = _Reader(data)
    reader.version(6)
    compiler, include = reader.string(), reader.string()
    reader.take(4)
    reader.symbols()
    user = [reader.library() for _ in range(reader.word())]
    stock = reader.word()
    for _ in range(stock):
        reader.library()
    reader.take(4)
    filename = reader.string()
    if reader.word() != len(user):
        raise MapError("library time count differs")
    files = []
    for paths in user:
        if reader.object_type() != (1, "CS2_FileObj_Time"):
            raise MapError("unknown library time record")
        files.extend((path, reader.time()) for path in paths)
    reader.time()
    if reader.pos != len(data):
        raise MapError("trailing map data")
    return ModuleMap(compiler, include, filename, frozenset(reader.sources), tuple(files), bool(stock))
