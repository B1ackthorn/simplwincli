from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from simpl_compiler import splus_source
from simpl_compiler.splus_translate import SPlusTranslateError, active_source, decode_module_source, header_encoding
from smw_parser.bounded_io import BoundedReadError, read_bounded
from smw_parser.module_inline import ModuleDecodeLimitError

from .blocks import Block, blocks_from_bytes, read_blocks
from . import splus_slots, splus_storage
from . import vocabulary as vocab
from .library import SymbolLibrary

CLASS_KEY = "Smpl-C"
FOLDER_CLASS = "7"
MODULE_CALL_CLASS = "13"
SELF_DESCRIBING_CLASS = "16"
INTERFACE_SUFFIX = ".ush"
HEADER_SUFFIXES = {".csp": ".csh"}
MODULE_ENCODING_KEY = "SIMPLPlusModuleEncoding"
DOCUMENT_ENCODING_KEY = "EnType"
ENCODING_ASCII = 0
ENCODING_UTF16 = 1
ENCODING_OF_PROGRAM = 2
# A program's header states one of the first two encodings; a module's may also inherit.
PROGRAM_ENCODINGS = 2
MODULE_ENCODINGS = 4
ENCODING_DIRECTIVE = re.compile(r"^[ \t]*#ENCODING_(\w*)", re.IGNORECASE | re.MULTILINE)
ASCII_DIRECTIVE = "ascii"
ARGUMENTS_CODE_NAME = "DEFARGS"
INTERFACE_OBJECT = "Symbol"
DISABLED_KEY = "OpF"
DISABLED_VALUE = "0"
MAX_DEPTH = 32
NUMBERED_HEAD = "S-"

SIGNAL_DIGITAL = 0
SIGNAL_ANALOG = 1
SIGNAL_SERIAL = 2
# A marker is a label the editor draws between pins; it is not a wire.
SIGNAL_MARKER = 31
_SIGNAL_TYPES = {None: SIGNAL_DIGITAL, "2": SIGNAL_ANALOG, "4": SIGNAL_SERIAL, "31": SIGNAL_MARKER}

# A name opening this way labels a group or a spacer.
MARKER_PREFIX = "[~"

CUE_KEYS = {
    ("I", 1): "InputCue",
    ("I", 2): "InputList2Cue",
    ("I", 3): "InputList3Cue",
    ("O", 1): "OutputCue",
    ("O", 2): "OutputList2Cue",
    ("O", 3): "OutputList3Cue",
}

PLACEHOLDER_SIGNAL_NAMES = frozenset(
    {"//__digital_reserved__", "//__analog_reserved__", "//__serial_reserved__"}
)

# Source objects that hold a device's settings: network address, port settings, database model, cloud listing.
DEVICE_SETTING_OBJECTS = frozenset({"Et", "Cm", "Db", "Cs"})
# The vendor reads its own copy of a panel's smart-graphics file beside the program: its stem plus ``.sgd_``.
PANEL_OBJECT = "VTP"
PANEL_DEFINITION_KEY = "SGDFile"
PANEL_FILE_KEY = "VTPFile"
PANEL_FILE_EXTENSIONS = (".vtp", ".sgd")
PANEL_DEFINITION_COPY = ".sgd_"
# A panel's extender type (only smart graphics are read), and the header key that makes the vendor reread the stated files.
PANEL_TYPE_KEY = "GuiExtType"
PANEL_TYPE_SMART_GRAPHICS = 1
PANEL_REFRESH_KEY = "SgRefresh"
# An object tying symbols to a smart-graphics definition by GUID, and the symbol key that names that object.
EXTENDER_OBJECT = "CED"
EXTENDER_KEY = "CedH"
EXTENDER_GUID_KEY = "GUID"

# Variable pin-list bounds by side; the vendor reads an absent bound as none allowed, this word or -1 as unbounded.
LIST_MAXIMUM_KEYS = {
    "I": ("MaxVariableInputs", "MaxVariableInputsList2", "MaxVariableInputsList3"),
    "O": ("MaxVariableOutputs", "MaxVariableOutputsList2", "MaxVariableOutputsList3"),
}
LIST_MINIMUM_KEYS = {
    "I": ("MinVariableInputs", "MinVariableInputsList2", "MinVariableInputsList3"),
    "O": ("MinVariableOutputs", "MinVariableOutputsList2", "MinVariableOutputsList3"),
}
FIXED_PIN_KEYS = {"I": "NumFixedInputs", "O": "NumFixedOutputs"}
UNBOUNDED_WORD = "infinite"
UNBOUNDED = -1

CONST_LOW = ("const", 0)
CONST_HIGH = ("const", 1)
_EMBEDDED_REFERENCE = re.compile(r"\\\[#([^\]\\]+)\\\]")
_LEADING_NUMBER = re.compile(r"\s*([+-]?\d+)")


class FlattenError(ValueError):
    pass


class HierarchyError(FlattenError):
    def __init__(self, code: str, handle: int):
        super().__init__(f"{code}: {handle}")
        self.code = code
        self.handle = handle


@dataclass
class Document:
    path: Path
    header: Block | None
    symbols: dict[int, Block]
    order: list[int]
    signals: dict[int, tuple[str, int]]
    devices: list[Block]
    # Top-level signals that share a name are separate signals; this is a handle's place among its namesakes.
    namesake: dict[int, int]
    low: int
    high: int
    local: int
    device_settings: dict[str, list[Block]] = field(default_factory=dict)
    # The module's own interface, the symbol block that heads its file; ``None`` for a program.
    interface: Block | None = None
    extenders: dict[str, str] = field(default_factory=dict)
    # Smart-graphics definitions by GUID, from the copies the panel objects name; the first copy to state one wins.
    panel_definitions: dict[str, Block] = field(default_factory=dict)
    panel_refusal: str = ""
    _parent_children: dict[int, list[int]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._parent_children = {}
        for child in sorted(self.symbols):
            parent = self.symbols[child].number("PrH", -1)
            if parent in self.symbols:
                self._parent_children.setdefault(parent, []).append(child)

    def children(self, handle: int) -> list[int]:
        block = self.symbols[handle]
        try:
            count = int(block.get("mC", "0"))
        except ValueError:
            raise HierarchyError("hierarchy-child-count-invalid", handle) from None
        if count < 0:
            raise HierarchyError("hierarchy-child-count-invalid", handle)
        slots = [key for key, _ in block.pairs if key.startswith("C") and key[1:].isdigit() and 1 <= int(key[1:]) <= count]
        if len(slots) != len(set(slots)):
            raise HierarchyError("hierarchy-child-slot-duplicate", handle)
        listed = [block.number(f"C{i}", -1) for i in range(1, count + 1)]
        listed = [child for child in listed if child in self.symbols]
        # Integrity repair appends parent-linked children in handle order after the bounded list.
        seen = set(listed)
        return listed + [h for h in self._parent_children.get(handle, ()) if h not in seen]

    def roots(self) -> list[int]:
        return [h for h in self.order if "PrH" not in self.symbols[h]]

    def extender_definition(self, symbol: Block) -> Block | None:
        guid = self.extenders.get(symbol.get(EXTENDER_KEY) or "")
        return self.panel_definitions.get(guid) if guid else None


def read_document(path: str | Path) -> Document:
    return document_from_bytes(path, Path(path).read_bytes())


def document_from_bytes(path: str | Path, data: bytes) -> Document:
    return document_from_blocks(path, blocks_from_bytes(data))


def document_from_blocks(path: str | Path, parsed: list[Block]) -> Document:
    path = Path(path)
    header = None
    symbols: dict[int, Block] = {}
    order: list[int] = []
    signals: dict[int, tuple[str, int]] = {}
    devices: list[Block] = []
    settings: dict[str, list[Block]] = {}
    interface = None
    namesake: dict[int, int] = {}
    seen: dict[str, int] = {}
    extenders: dict[str, str] = {}
    for block in parsed:
        kind = block.get("ObjTp")
        if kind == "Sm":
            handle = block.number("H", -1)
            if handle in symbols:
                raise HierarchyError("hierarchy-symbol-duplicate", handle)
            symbols[handle] = block
            order.append(handle)
        elif kind == "Sg":
            name = block.get("Nm", "") or ""
            handle = block.number("H", -1)
            if handle not in signals and name:
                namesake[handle] = seen.get(name, 0)
                seen[name] = namesake[handle] + 1
            signals[handle] = (
                name,
                SIGNAL_MARKER if name.startswith(MARKER_PREFIX) else _SIGNAL_TYPES.get(block.get("SgTp"), SIGNAL_DIGITAL),
            )
        elif kind == "Dv":
            devices.append(block)
        elif kind == "Hd" and header is None:
            header = block
        elif kind in DEVICE_SETTING_OBJECTS:
            settings.setdefault(kind, []).append(block)
        elif kind == INTERFACE_OBJECT and interface is None:
            interface = block
        elif kind == EXTENDER_OBJECT and block.get(EXTENDER_GUID_KEY):
            extenders.setdefault(block.get("H") or "", block.get(EXTENDER_GUID_KEY))
    low = header.number("S0Nd", 1) if header else 1
    high = header.number("S1Nd", 2) if header else 2
    local = header.number("SLNd", 3) if header else 3
    definitions, refusal = panel_definitions(path.parent, parsed)
    return Document(
        path,
        header,
        symbols,
        order,
        signals,
        devices,
        namesake,
        low,
        high,
        local,
        settings,
        interface,
        extenders,
        definitions,
        refusal,
    )


def panel_definitions(folder: Path, blocks: list[Block]) -> tuple[dict[str, Block], str]:
    names, refusal = panel_definition_copies(blocks)
    found: dict[str, Block] = {}
    for path in panel_definition_files(folder, names):
        for block in read_blocks(path):
            guid = block.get(EXTENDER_GUID_KEY)
            if block.get("ObjTp") == INTERFACE_OBJECT and guid:
                found.setdefault(guid, block)
    return found, refusal


def panel_definition_copies(blocks: list[Block]) -> tuple[tuple[str, ...], str]:
    references, reason = panel_definition_references(blocks)
    return tuple(name for _, name in references), reason


def panel_definition_references(blocks: list[Block], *, for_archive: bool = False) -> tuple[list[tuple[Block, str]], str]:
    """The converter needs extenders; an archive also carries explicitly declared panel definitions."""
    has_extender = any(b.get("ObjTp") == EXTENDER_OBJECT and b.get(EXTENDER_GUID_KEY) for b in blocks)
    panels = [b for b in blocks if b.get("ObjTp") == PANEL_OBJECT and (
        has_extender or (for_archive and (b.get(PANEL_DEFINITION_KEY) or b.number(PANEL_TYPE_KEY) == PANEL_TYPE_SMART_GRAPHICS))
    )]
    header = next((b for b in blocks if b.get("ObjTp") == "Hd"), None)
    if (has_extender or panels) and header is not None and header.number(PANEL_REFRESH_KEY):
        return [], f"{PANEL_REFRESH_KEY}={header.get(PANEL_REFRESH_KEY)}"
    references = []
    for panel in panels:
        if panel.number(PANEL_TYPE_KEY, PANEL_TYPE_SMART_GRAPHICS) != PANEL_TYPE_SMART_GRAPHICS:
            return [], f"{PANEL_TYPE_KEY}={panel.get(PANEL_TYPE_KEY)}"
        stated = panel.get(PANEL_DEFINITION_KEY) or _definition_from_panel_file(panel.get(PANEL_FILE_KEY) or "")
        if for_archive and (not stated or not stated.casefold().endswith(".sgd")):
            return [], "smart-graphics panel requires an SGD definition filename"
        if stated:
            name = stated.rsplit("\\", 1)[-1][:-4] + PANEL_DEFINITION_COPY
            references.append((panel, name))
    return references, ""


def panel_definition_files(folder: Path, names: tuple[str, ...]) -> list[Path]:
    """Each named copy in ``folder`` once, in order: the file whose name is the copy's in any case."""

    if not names or not folder.is_dir():
        return []
    listing = {entry.name.lower(): entry for entry in folder.iterdir()}
    found: list[Path] = []
    seen: set[tuple[int, int]] = set()
    for name in names:
        path = listing.get(name.lower())
        if path is None or not path.is_file():
            continue
        info = path.stat()
        identity = info.st_dev, info.st_ino
        if identity not in seen:
            seen.add(identity)
            found.append(path)
    return found


def _definition_from_panel_file(text: str) -> str:
    drawn, definition = PANEL_FILE_EXTENSIONS
    return text.replace(drawn, definition) if text.count(drawn) == 1 else ""


SOURCE_MISSING = "source-missing"
SOURCE_UNREADABLE = "source-unreadable"
SOURCE_REGION_UNRESOLVED = "source-region-unresolved"
STORAGE_UNSUPPORTED = "storage-unsupported"


class SourceFacts(NamedTuple):
    """An unknown storage size carries the declaration or cause that prevented sizing."""

    stored: int | None = None
    libraries: tuple[str, ...] = ()
    cause: str = ""
    case: str = ""


class ModuleFinder:
    def __init__(self, directories: list[Path], *, series: int | None = None):
        self.series = series
        self._index: dict[str, Path] = {}
        self._documents: dict[Path, Document] = {}
        self._interfaces: dict[Path, Block | None] = {}
        self._declared: dict[tuple[Path, int], Block | None] = {}
        self._source_facts: dict[Path, SourceFacts] = {}
        self._ambiguous_libraries: set[str] = set()
        self._source_inputs: dict[str, tuple[str, bytes]] = {}
        self._directive_encodings: dict[Path, int | None] = {}
        for directory in directories:
            if not directory.is_dir():
                continue
            for entry in directory.iterdir():
                key = entry.name.lower()
                previous = self._index.setdefault(key, entry)
                if key.endswith(".usl") and previous != entry:
                    self._ambiguous_libraries.add(key)

    def find(self, name: str) -> Path | None:
        return self._index.get(name.lower())

    def source_library(self, name: str) -> tuple[str, bytes] | None:
        key = name.lower()
        if key in self._ambiguous_libraries:
            raise SPlusTranslateError(f"ambiguous SIMPL+ source library {name!r}")
        if not key.endswith(".usl") or (path := self.find(name)) is None:
            return None
        if key not in self._source_inputs:
            if path.is_symlink() or not path.is_file():
                raise SPlusTranslateError(f"expected a regular SIMPL+ source library {name!r}")
            try:
                self._source_inputs[key] = (path.name, read_bounded(path, maximum=splus_source.MAX_SOURCE_BYTES))
            except (OSError, BoundedReadError) as exc:
                raise SPlusTranslateError(f"cannot read SIMPL+ source library {name!r}") from exc
        return self._source_inputs[key]

    def overlay(self, files: dict[str, Path]) -> ModuleFinder:
        """A finder over the same files in which ``files`` stand in for the names they list; what was read is shared."""

        other = copy.copy(self)
        other._index = {**self._index, **{name.lower(): path for name, path in files.items()}}
        other._source_inputs = {}
        other._source_facts = {}
        other._declared = {}
        other._directive_encodings = {}
        return other

    def interface(self, name: str) -> Block | None:
        stem = name.rsplit(".", 1)[0] if "." in name else name
        found = self.find(stem + INTERFACE_SUFFIX)
        if found is None:
            return None
        if found not in self._interfaces:
            self._interfaces[found] = next(
                (block for block in read_blocks(found) if block.get("ObjTp") == "Symbol"), None
            )
        return self._interfaces[found]

    def stated_encoding(self, name: str) -> int | None:
        """A user module missing its header inherits the encoding its source directive would put there."""

        stem, dot, suffix = name.rpartition(".")
        header_suffix = HEADER_SUFFIXES.get(f".{suffix}".lower(), INTERFACE_SUFFIX)
        found = self.find((stem if dot else name) + header_suffix)
        if found is None:
            return self._directive_encoding(name) if header_suffix == INTERFACE_SUFFIX else ENCODING_ASCII
        if found not in self._interfaces:
            self._interfaces[found] = next((block for block in read_blocks(found) if block.get("ObjTp") == INTERFACE_OBJECT), None)
        header = self._interfaces[found]
        if header is None or MODULE_ENCODING_KEY not in header:
            return ENCODING_ASCII
        stated = header.number(MODULE_ENCODING_KEY, -1)
        return stated if stated >= ENCODING_ASCII else None

    def _directive_encoding(self, name: str) -> int | None:
        found = self.find(name)
        if found is None:
            return ENCODING_ASCII
        if found not in self._directive_encodings:
            self._directive_encodings[found] = directive_encoding(found, series=self.series, lookup=self.source_library)
        return self._directive_encodings[found]

    def declared_interface(self, name: str, shell: Block | None) -> Block | None:
        found = self.find(name)
        if found is None or shell is None:
            return None
        key = (found, id(shell))
        if key not in self._declared:
            try:
                pairs = splus_slots.declared_slots(found.read_bytes(), series=self.series, lookup=self.source_library)
            except OSError:
                pairs = None
            self._declared[key] = None if pairs is None else Block([*shell.pairs, *pairs])
        return self._declared[key]

    def source_facts(self, name: str) -> SourceFacts:
        found = self.find(name)
        if found is None:
            return SourceFacts(cause=SOURCE_MISSING)
        if found not in self._source_facts:
            try:
                text = decode_module_source(found.read_bytes())
                sources = splus_source.resolve(text, self.source_library, series=self.series)
                if sources is not None:
                    text = sources.module.declarations
                elif self.series is not None:
                    text = active_source(text, series=self.series)
            except (OSError, ModuleDecodeLimitError):
                facts = SourceFacts(cause=SOURCE_UNREADABLE)
            except SPlusTranslateError as error:
                facts = SourceFacts(cause=SOURCE_REGION_UNRESOLVED, case=str(error))
            else:
                libraries = splus_storage.libraries(text)
                if sources is not None:
                    libraries = tuple(dict.fromkeys((*libraries, *(key for unit in sources.libraries
                                                                  for key in splus_storage.libraries(unit.text)))))
                try:
                    facts = SourceFacts(splus_storage.claim(text), libraries)
                except splus_storage.StorageError as error:
                    facts = SourceFacts(None, libraries, STORAGE_UNSUPPORTED, error.case)
            self._source_facts[found] = facts
        return self._source_facts[found]

    def document(self, name: str) -> Document | None:
        found = self.find(name)
        if found is None:
            return None
        if found not in self._documents:
            self._documents[found] = read_document(found)
        return self._documents[found]


@dataclass
class Scope:
    document: Document
    instance: str
    bindings: dict[int, tuple] = field(default_factory=dict)
    parameters: dict[str, str] = field(default_factory=dict)
    # Arguments the caller passes on from its own arguments instead of stating them.
    handed_on: set[str] = field(default_factory=set)
    # Where each unwired argument signal sits among the module's argument pins, inputs before outputs.
    argument_position: dict[tuple, int] = field(default_factory=dict)
    argument_handle: dict[int, int] = field(default_factory=dict)
    # The encoding the program's header states, then each enclosing module's, outermost first; ``None`` for one not read.
    encodings: tuple[int | None, ...] = (ENCODING_ASCII,)
    rack_class: int = 0

    def signal(self, handle: int) -> tuple | None:
        bound = self.bindings.get(handle)
        if bound is not None:
            return bound
        document = self.document
        if handle == document.low:
            return CONST_LOW
        if handle == document.high:
            return CONST_HIGH
        entry = document.signals.get(handle)
        if entry is None:
            return ("unnamed", self.instance, handle) if handle else None
        if entry[1] == SIGNAL_MARKER and entry[0].lower() not in PLACEHOLDER_SIGNAL_NAMES:
            return None
        if self.instance:
            return ("local", self.instance, entry[0])
        place = document.namesake.get(handle, 0)
        return ("top", entry[0]) if place == 0 else ("top", entry[0], place)

    def parameter(self, text: str) -> str:
        if not self.parameters or "#" not in text:
            return text
        text = _EMBEDDED_REFERENCE.sub(lambda m: self.parameters.get(m.group(1), m.group(0)), text)
        if text.startswith("#") and text[1:] in self.parameters:
            return self.parameters[text[1:]]
        return text


@dataclass
class Instance:
    path: str
    code: int
    block: Block
    definition: Block | None
    scope: Scope
    self_described: bool = False
    device: object = None
    # Bytes of stored memory a compiled module claims; ``None`` when neither its source nor its output has given them.
    stored: int | None = None
    storage_cause: str = ""
    storage_case: str = ""
    stored_from: str = ""
    # Libraries the module's source links; they decide what the module links whenever the source is at hand.
    libraries: tuple[str, ...] = ()
    compiled: bool = False
    header_refusal: str = ""
    # The encoding a compiled module's record states; ``None`` where the vendor settles none.
    encoding: int | None = ENCODING_ASCII

    argument_labels: Block | None = None
    _pins: dict = field(default_factory=dict, init=False, repr=False, compare=False)

    @property
    def key(self) -> str:
        """What tells this instance's own signals from another's; device names repeat."""

        return self.path if self.device is None else f"{self.path}@{self.block.number('H')}"

    @property
    def in_module(self) -> bool:
        return bool(self.scope.instance)

    @property
    def labels(self) -> Block | None:
        """The definition the pins take their cues from: the smart-graphics one the symbol names, else its own."""

        return self.argument_labels or self.scope.document.extender_definition(self.block) or self.definition

    @property
    def extender_refusal(self) -> str:
        document = self.scope.document
        return document.panel_refusal if (self.block.get(EXTENDER_KEY) or "") in document.extenders else ""

    def pin(self, prefix: str, index: int) -> tuple | None:
        return _pin(self, prefix, index)

    def wired(self, prefix: str, index: int) -> bool:
        signal = self.pin(prefix, index)
        return signal is not None and not _is_placeholder(signal)

    def parameter(self, index: int) -> str | None:
        value = self.block.get(f"P{index}")
        return None if value is None else self.scope.parameter(value)

    def stated_by_caller(self, index: int) -> bool:
        value = self.block.get(f"P{index}")
        if value is None or "#" not in value or self.scope.parameter(value) == value:
            return False
        names = _EMBEDDED_REFERENCE.findall(value) or [value[1:]]
        return not any(name in self.scope.handed_on for name in names)


@dataclass
class SignalPins:
    """An instance whose pins receive signal numbers without an image record."""

    compiled = False
    path: str
    block: Block
    scope: Scope
    _pins: dict = field(default_factory=dict, init=False, repr=False, compare=False)

    def pin(self, prefix: str, index: int) -> tuple | None:
        return _pin(self, prefix, index)


_UNPARSED = object()


def _read_pin(block: Block, scope: Scope, prefix: str, index: int) -> tuple | None:
    value = block.get(f"{prefix}{index}")
    if value is None or not value.lstrip("-").isdigit():
        return None
    return scope.signal(int(value))


def _pin(owner, prefix: str, index: int) -> tuple | None:
    """The signal at a pin; an owner's pins are read once, together, from its block's pin keys."""

    signals = owner._pins.get(prefix)
    if signals is None:
        signals = owner._pins[prefix] = {}
        for number, value in owner.block.pin_values(prefix).items():
            if value is None or not value.lstrip("-").isdigit():
                signals[number] = None
                continue
            try:
                handle = int(value)
            except ValueError:
                signals[number] = _UNPARSED
                continue
            signals[number] = owner.scope.signal(handle)
    found = signals.get(index, _UNPARSED)
    if found is _UNPARSED:
        # A pin number no key spells has no signal; anything else is read as the key states it.
        return None if index >= 1 and index not in signals else _read_pin(owner.block, owner.scope, prefix, index)
    return found


class Call(SignalPins):
    """A module call opens a new signal scope."""


@dataclass
class Flattened:
    instances: list[Instance]
    sequence: list = field(default_factory=list)
    missing_modules: dict[str, int] = field(default_factory=dict)
    # Module files found that hold no symbol block: protected or binary bodies this route cannot read.
    unusable_modules: dict[str, int] = field(default_factory=dict)
    missing_paths: list[str] = field(default_factory=list)
    missing_calls: list = field(default_factory=list)
    # Compiled modules whose published interface was not found, so only the library's shell describes them.
    unpublished: dict[str, int] = field(default_factory=dict)
    # Module scopes in the order their bodies finish, innermost first.
    scopes: list = field(default_factory=list)
    tree_handles: list[str] = field(default_factory=list)
    tree_names: set[str] = field(default_factory=set)


def pin_bands(block: Block, prefix: str) -> tuple[int, int, int]:
    """A symbol's first-list and second-list pin counts on one side, and its pin total."""

    first = block.number(f"n1{prefix}")
    if prefix == "I":
        total, second = block.number("mI"), block.number("n2I")
    else:
        total = max(block.number("tO"), block.number("mO"))
        second = block.number("n2O") if "n2O" in block else max(block.number("mO") - first, 0)
    highest, _ = block.pin_numbers(prefix)
    return first, second, max(total, highest, first + second)


def cue_labels(definition: Block, stem: str) -> list[tuple[int, str]]:
    """Pin labels in pin order; a label holds until the next one listed."""

    return sorted(
        (int(key[len(stem) :]), definition.get(key) or "")
        for key in definition.keys()
        if key.startswith(stem) and key[len(stem) :].isdigit()
    )


def cue_at(labels: list[tuple[int, str]], offset: int) -> str:
    """The label a pin carries, in capitals: its own, else the last one listed before it."""

    current = ""
    for index, label in labels:
        if index > offset:
            break
        current = label
    return current.strip().upper()


def leading_number(text: str | None) -> int:
    """The number ``text`` starts with, read as C's ``atoi`` reads it: 0 when there is none."""

    match = _LEADING_NUMBER.match(text or "")
    return int(match.group(1)) if match else 0


def header_bounds(header: Block, prefix: str) -> tuple[int, list[int]]:
    """A module header's fixed pin count on one side and the most each variable list may hold, -1 for no bound."""

    fixed = leading_number(header.get(FIXED_PIN_KEYS[prefix]))
    maxima = []
    for key in LIST_MAXIMUM_KEYS[prefix]:
        value = header.get(key)
        maxima.append(UNBOUNDED if value is not None and value.lower() == UNBOUNDED_WORD else leading_number(value))
    # The vendor keeps a fixed input count only when it is positive.
    return (max(fixed, 0) if prefix == "I" else fixed), maxima


def header_refusal(block: Block, header: Block, in_program: bool = True) -> str:
    """The vendor pads short program lists to the header minimum but compiles short macro lists as saved."""

    for prefix in ("I", "O"):
        fixed, maxima = header_bounds(header, prefix)
        if fixed < 0 or min(maxima) < UNBOUNDED:
            return f"{prefix} bounds {maxima} with {fixed} fixed"
        if not in_program:
            continue
        first, second, total = pin_bands(block, prefix)
        counts = (first - fixed, second, total - first - second)
        for place, (most, count) in enumerate(zip(maxima, counts)):
            stated = header.get(LIST_MINIMUM_KEYS[prefix][place])
            # A stated maximum other than none makes the least one pin, unless the header states a minimum.
            implied = int(LIST_MAXIMUM_KEYS[prefix][place] in header and most != 0)
            least = implied if stated is None else leading_number(stated)
            if count < least:
                return f"{prefix} list {place + 1} holds {count} of at least {least}"
    return ""


def bounded_by_header(block: Block, header: Block) -> Block:
    """Cut list tails last-list-first so later pins move into the gaps left by truncation."""

    replaced: dict[str, str] = {}
    renumbered: dict[str, str | None] = {}
    for prefix in ("I", "O"):
        fixed, maxima = header_bounds(header, prefix)
        first, second, total = pin_bands(block, prefix)
        counts = (first - fixed, second, total - first - second)
        starts = (fixed, first, first + second)
        cut: set[int] = set()
        for place in (2, 1, 0):
            most = maxima[place]
            if most != UNBOUNDED and most < counts[place]:
                cut.update(range(starts[place] + most + 1, starts[place] + counts[place] + 1))
        if not cut:
            continue
        kept = [index for index in range(1, total + 1) if index not in cut]
        for index in range(1, total + 1):
            renumbered[f"{prefix}{index}"] = None
        for position, index in enumerate(kept, 1):
            value = block.get(f"{prefix}{index}")
            if value is not None:
                renumbered[f"{prefix}{index}"] = f"{prefix}{position}"
        new_first = first - sum(1 for index in cut if index <= first)
        new_second = second - sum(1 for index in cut if first < index <= first + second)
        replaced[f"n1{prefix}"] = str(new_first)
        if prefix == "I":
            replaced["n2I"] = str(new_second)
            replaced["mI"] = str(len(kept))
        else:
            if "n2O" in block:
                replaced["n2O"] = str(new_second)
            replaced["mO"] = str(new_first + new_second)
            if "tO" in block or len(kept) > new_first + new_second:
                replaced["tO"] = str(len(kept))
    if not renumbered:
        return block
    pairs = []
    for key, value in block.pairs:
        if key in renumbered:
            if renumbered[key] is not None:
                pairs.append((renumbered[key], value))
        elif key in replaced:
            pairs.append((key, replaced.pop(key)))
        else:
            pairs.append((key, value))
    pairs.extend(replaced.items())
    return Block(pairs)


def directive_encoding(path: Path, *, series: int | None = None, lookup=None) -> int | None:
    """The number a module source's encoding directive states, the first without one; ``None`` unreadable."""

    try:
        text = decode_module_source(path.read_bytes())
    except (OSError, ModuleDecodeLimitError):
        return None
    if all(word.lower() == ASCII_DIRECTIVE for word in ENCODING_DIRECTIVE.findall(text)):
        return ENCODING_ASCII
    try:
        sources = splus_source.resolve(text, lookup, series=series)
        if sources is not None:
            return header_encoding(sources.module.text, series=series, imported_constants=sources.module.constants)
        return header_encoding(text, series=series)
    except ValueError:
        return None


def document_encoding(document: Document, limit: int) -> int | None:
    """The encoding a program's or a module's header states: the first when it states none, ``None`` unless below ``limit``."""

    header = document.header
    if header is None or DOCUMENT_ENCODING_KEY not in header:
        return ENCODING_ASCII
    stated = header.number(DOCUMENT_ENCODING_KEY, -1)
    return stated if ENCODING_ASCII <= stated < limit else None


def module_encoding(stated: int | None, encodings: tuple[int | None, ...]) -> int | None:
    """Resolve inherited encodings from the innermost enclosing header through to the program."""

    value: int | None = stated
    if value == ENCODING_OF_PROGRAM:
        value = encodings[0]
    else:
        level = len(encodings) - 1
        while value is not None and value not in (ENCODING_ASCII, ENCODING_UTF16) and level >= 0:
            value = encodings[level]
            level -= 1
    return value if value in (ENCODING_ASCII, ENCODING_UTF16) else None


def flatten(document: Document, library: SymbolLibrary, finder: ModuleFinder, *, rack_class: int = 0) -> Flattened:
    result = Flattened([])
    scope = Scope(document, "", encodings=(document_encoding(document, PROGRAM_ENCODINGS),), rack_class=rack_class)
    _expand(document, scope, "", library, finder, result, 0, ())
    return result


# Stock exclusions for these rack classes use representative rack IDs even on a different model.
_EXCLUDED_RACK_IDS = {6: {"1766", "3181"}, 7: {"6114"}}


def excluded_stock_logic(definition: Block | None, rack_class: int) -> bool:
    exclusions = definition.get("Exclusions") if definition is not None else None
    # Logic of any class without a device of its own is tested, as the vendor tests the driver and crosspoint classes.
    if (not exclusions or definition.get("Exclusions_CDS")
            or definition.get("DeviceCode", "0") != "0"
            or definition.get("ProgramTree") != "Logic"):
        return False
    representatives = _EXCLUDED_RACK_IDS.get(rack_class)
    return representatives is not None and not representatives.isdisjoint(exclusions.split(","))


def _logic_roots(document: Document, library: SymbolLibrary) -> list[int]:
    roots = []
    for handle in document.roots():
        block = document.symbols[handle]
        definition = library.get(block.number("SmC", -1))
        if definition is not None and definition.get("AllowChild") is not None:
            roots.append(handle)
    return roots


def _expand(document, scope, prefix, library, finder, result, depth, stack) -> None:
    if depth > MAX_DEPTH:
        raise FlattenError("module nesting too deep")
    reserved = library.tree.keys()
    if depth == 0 and document.header:
        reserved = {document.header.number(f"TpN{code}", code) for code in library.tree}
    for root in _logic_roots(document, library):
        roles = _declared_nodes(document, library, root) if depth == 0 else ()
        if len(roles) > 1:
            result.tree_handles.append(str(root))
            continue
        device_tree = roles == (1,)
        for position, child in enumerate(document.children(root), 1):
            name = tree_name(document, library, root, child, roles) if depth == 0 else None
            head = name if name is not None else f"{NUMBERED_HEAD}{position}"
            _walk(document, child, (head,), scope, prefix, library, finder, result, depth, stack,
                  reserved=reserved, named=name is not None, device_tree=device_tree)


def _declared_nodes(document: Document, library: SymbolLibrary, handle: int) -> tuple[int, ...]:
    if document.header is None:
        return ()
    return tuple(code for code in library.tree if document.header.number(f"TpN{code}", -1) == handle)


def tree_name(document: Document, library: SymbolLibrary, root: int, child: int, roles: tuple[int, ...] | None = None) -> str | None:
    entry, home = library.tree.get(child), library.tree.get(root)
    definition = library.get(document.symbols[child].number("SmC", -1))
    if definition is None or definition.get(CLASS_KEY) != FOLDER_CLASS:
        return None
    if roles is None:
        roles = _declared_nodes(document, library, root)
    if roles in ((1,), (4,)):
        declared = _declared_nodes(document, library, child)
        if len(declared) == 1 and document.symbols[child].number("PrH", -1) == root:
            return library.tree[declared[0]].name
        if declared or entry is not None and f"TpN{child}" in document.header:
            return None
    return entry.name if entry is not None and home is not None and entry.tag == home.tag else None


def tree_scoped(path: str, names: set[str]) -> bool:
    return path.partition(":")[0].partition(".")[0] in names


def _walk(document, handle, trail, scope, prefix, library, finder, result, depth, stack, *, reserved, named=False, ancestry=frozenset(), device_tree=False) -> None:
    if handle in ancestry:
        raise HierarchyError("hierarchy-cycle", handle)
    ancestry = ancestry | {handle}
    block = document.symbols[handle]
    code = block.number("SmC", -1)
    definition = library.get(code)
    local = ".".join(trail)
    path = f"{prefix}:{local}" if prefix else local
    symbol_class = definition.get(CLASS_KEY) if definition is not None else None
    if block.get(DISABLED_KEY) == DISABLED_VALUE or ("DvH" not in block and excluded_stock_logic(definition, scope.rack_class)):
        # A commented-out symbol keeps its place in the numbering but is not compiled, nor is anything beneath it.
        return
    if named:
        result.tree_names.add(trail[0])
    elif handle in reserved:
        result.tree_handles.append(path)
    if symbol_class == FOLDER_CLASS:
        for position, child in enumerate(document.children(handle), 1):
            _walk(document, child, trail + (str(position),), scope, prefix, library, finder, result, depth, stack,
                  ancestry=ancestry, device_tree=device_tree, reserved=reserved)
        return
    if (depth == 0 and symbol_class == "1" and definition.get("DeviceCode") == "0" and definition.get("ProgramTree") == "Logic"
            and definition.get("IsDvcExt") == "True" and "DvH" not in block and not document.children(handle)):
        parent = document.symbols.get(block.number("PrH", -1))
        parent_definition = library.get(parent.number("SmC", -1)) if parent is not None else None
        if (parent_definition is not None and parent_definition.get(CLASS_KEY) == FOLDER_CLASS
                and not any(device.number("SmH", -1) == handle for device in document.devices)):
            result.sequence.append(SignalPins(path, block, scope))
            return
    argument_labels = None
    if symbol_class == MODULE_CALL_CLASS:
        name = block.get("Nm", "") or ""
        module = finder.document(name)
        if module is None or name.lower() in stack:
            result.missing_modules[name] = result.missing_modules.get(name, 0) + 1
            result.missing_paths.append(path)
            result.missing_calls.append(Call(path, block, scope))
            return
        if not module.symbols:
            result.unusable_modules[name] = result.unusable_modules.get(name, 0) + 1
        if not device_tree:
            result.sequence.append(Call(path, block, scope))
            inner = Scope(module, path, encodings=scope.encodings + (document_encoding(module, MODULE_ENCODINGS),))
            _bind(block, scope, module, inner, library)
            _expand(module, inner, path, library, finder, result, depth + 1, stack + (name.lower(),))
            result.scopes.append(inner)
            return
        argument_labels = _macro_labels(block, module, library)
        if module.interface is not None:
            parameter_types = [(k, v) for k, v in module.interface.pairs if k.startswith("ParamSigType")]
            definition = Block([*parameter_types, *definition.pairs])
    published = declared = None
    if symbol_class == SELF_DESCRIBING_CLASS:
        # A compiled module carries its own definition; the library entry is only its shell.
        published = finder.interface(block.get("Nm", "") or "")
        if published is None:
            name = block.get("Nm", "") or ""
            result.unpublished[name] = result.unpublished.get(name, 0) + 1
            declared = finder.declared_interface(name, definition)
    compiled = symbol_class == SELF_DESCRIBING_CLASS
    facts = finder.source_facts(block.get("Nm", "") or "") if compiled else SourceFacts()
    refusal = ""
    if published is not None:
        # A header-bound instance is fitted to it: in the program as it loads, in a macro as the converter compiles it.
        refusal = header_refusal(block, published, in_program=depth == 0)
        block = block if refusal else bounded_by_header(block, published)
    instance = Instance(
        path,
        code,
        block,
        published or declared or definition,
        scope,
        published is not None,
        compiled=compiled,
        stored=facts.stored,
        libraries=facts.libraries,
        storage_cause=facts.cause,
        storage_case=facts.case,
        header_refusal=refusal,
        argument_labels=argument_labels,
        encoding=module_encoding(finder.stated_encoding(block.get("Nm", "") or ""), scope.encodings) if compiled else ENCODING_ASCII,
    )
    result.instances.append(instance)
    result.sequence.append(instance)
    # Whatever the symbol is, the symbols listed beneath it are compiled after it.
    for position, child in enumerate(document.children(handle), 1):
        _walk(document, child, trail + (str(position),), scope, prefix, library, finder, result, depth, stack,
              ancestry=ancestry, device_tree=device_tree, reserved=reserved)


def signal_name(identity: tuple) -> str:
    return identity[2] if identity[0] == "local" else identity[1]


def _is_placeholder(identity: tuple) -> bool:
    kind = identity[0]
    if kind == "top":
        name = identity[1]
    elif kind == "local":
        name = identity[2]
    else:
        return False
    # Every placeholder name opens with two slashes, which no other character lowers to.
    return name[:2] == "//" and name.lower() in PLACEHOLDER_SIGNAL_NAMES


def _arguments(module: Document, library: SymbolLibrary) -> Block | None:
    for handle in module.order:
        block = module.symbols[handle]
        definition = library.get(block.number("SmC", -1))
        if definition is not None and definition.get("SmplCName") == ARGUMENTS_CODE_NAME:
            return block
    return None


def _macro_labels(call: Block, module: Document, library: SymbolLibrary) -> Block | None:
    arguments = _arguments(module, library)
    if arguments is None:
        return None
    labels = []
    for side in ("I", "O"):
        first, second, total = pin_bands(call, side)
        start = 0
        for band, size in enumerate((first, second, total - first - second), 1):
            for offset in range(1, size + 1):
                signal = arguments.number(f"{side}{start + offset}", -1)
                name = module.signals.get(signal, ("", 0))[0]
                labels.append((f"{CUE_KEYS[side, band]}{offset}", name))
            start += size
    return Block(labels)


def _unused_inputs(interface: Block | None, arguments: Block) -> set[int]:
    """Input pins, numbered across the lists, that the module's own interface labels as unused."""

    if interface is None:
        return set()
    first, second = arguments.number("n1I"), arguments.number("n2I")
    sizes = (first, second, arguments.number("mI") - first - second)
    unused: set[int] = set()
    start = 0
    for band, size in enumerate(sizes, 1):
        stem = CUE_KEYS[("I", band)]
        unused.update(start + offset for offset in range(1, size + 1) if (interface.get(f"{stem}{offset}") or "").strip().upper() == vocab.SPACER_CUE)
        start += max(size, 0)
    return unused


def _bind(call: Block, outer: Scope, module: Document, inner: Scope, library: SymbolLibrary) -> None:
    arguments = _arguments(module, library)
    if arguments is None:
        return
    unused = _unused_inputs(module.interface, arguments)
    # The argument definition stores its pins in the caller's orientation.
    start = 0
    for prefix, count in (("I", arguments.number("mI")), ("O", max(arguments.number("tO"), arguments.number("mO")))):
        stated = arguments.pin_values(prefix)
        for index in stated:
            if index > count:
                break
            position = start + index
            inside = stated[index]
            if inside is None:
                continue
            inner.argument_handle[position] = int(inside)
            outside = call.get(f"{prefix}{index}")
            # An input the module leaves unused and the caller leaves out is tied low.
            tied = outside is None and prefix == "I" and index in unused
            identity = CONST_LOW if tied else (outer.signal(int(outside)) if outside is not None else None)
            if identity is None or _is_placeholder(identity):
                identity = ("anonymous", inner.instance, int(inside))
            unwired = tied or identity[0] == "anonymous"
            known = inner.bindings.get(int(inside))
            if known is None or known[0] == "anonymous" or not unwired:
                inner.bindings[int(inside)] = identity
                if identity[0] == "anonymous" and module.signals.get(int(inside), ("", 0))[1] != SIGNAL_MARKER:
                    earlier = inner.argument_position.get(identity)
                    if earlier is not None:
                        # Each pin takes a number; the signal keeps the last pin's and the earlier one goes unused.
                        inner.argument_position[("anonymous", inner.instance, -earlier)] = earlier
                    inner.argument_position[identity] = position
        start += max(count, 0)
    for index in range(1, arguments.number("mP") + 1):
        name = arguments.get(f"P{index}")
        value = call.get(f"P{index}")
        if name and value is not None:
            inner.parameters[name] = outer.parameter(value)
            if inner.parameters[name] != value:
                inner.handed_on.add(name)
