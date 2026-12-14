"""Compile the device tree ahead of logic, taking slot classes and inherited labels from the device library."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import relocation
from .blocks import Block
from .flatten import CLASS_KEY, CUE_KEYS, DISABLED_KEY, DISABLED_VALUE, FOLDER_CLASS, Document, Instance, Scope, cue_at, cue_labels, leading_number, pin_bands
from .io_library import IoLibrary
from . import vocabulary as vocab
from .library import GENERATIONS, SymbolLibrary
from .methods import MethodError, evaluate
from .vocabulary import field_digest

DEVICE_HANDLE_KEY = "DvH"
SYMBOL_HANDLE_KEY = "SmH"
PARENT_KEY = "PrH"
ADDRESS_KEY = "Ad"
SLOT_CLASS_KEY = "SlC"
DEVICE_CODE_KEY = "DvC"
LABEL_KEY = "Label"
FORMAT_KEY = "AddressFormat"
DEFAULT_DEVICE_KEY = "DefDev"
NAME_KEY = "Name"
LIBRARY_DEVICE_KEY = "DeviceCode"
EXPAND_KEY = "Expand"
DEFAULT_LABEL = "Slot"
SLOT_FLAG_KEY = "DvF"
SLOT_FLAG = "Sl"
OCCUPIED_KEY = "Occupy"
TREE_KEY = "ProgramTree"
HDBT_KEY = "IsHDBT"
SLOT_COUNT_KEY = "MaxSlots"
TAKES_LABEL_KEY = "RequiresOverrides"
GIVES_LABEL_KEY = "StreamParent"
GIVEN_LABEL_KEY = "OverrideLabel"
GIVEN_FIRST_KEY = "OverrideStart"
GIVEN_LAST_KEY = "OverrideEnd"
# The label of a slot class that states none, and the tag of every HDBT device.
UNLABELLED = "Port"
HDBT_TAG = "Slot"
# The character that ends a label for several, which the label of one of them drops.
PLURAL_END = 0x73
# A symbol listed beneath one without a name is numbered as a logic symbol is.
UNNAMED_PREFIX = "S-"
# The source's second device block is the control system itself.
CONTROL_SYSTEM_DEVICE = "2"
# The compiler's settings: its section, and the switch that names devices by the labels given from above.
SETTINGS_SECTION = "LGCMCVTBIN"
GIVEN_NAMES_SETTING = "WriteSymbolNameUsingOverride"
NAME_UNDERIVED = "device-name-underived"
# The address formats a slot states: how the address is read, and what the compiled number adds to it.
ADDRESS_FORMATS = {
    "": (10, 0),
    "HEX": (16, 0),
    "HEXM1": (16, 0),
    "DECIMALCOMPM1": (10, -1),
    "HEXCOMPM1": (16, -1),
}
# Formats that count the address's first letter, from the letter given.
LETTER_FORMATS = {"ALPHA": "A", "ALPHACOMPP1": "@"}
NO_ADDRESS_FORMAT = "NONE"
PORT_OBJECT = "Cm"
# The source's first symbol holds the control system's own cards.
CONTROL_SYSTEM_SYMBOL = 1
EXTENDER_KEY = "IsDvcExt"
CONVERTIBLE_KEY = "Convertable"
WIDE_ID_KEY = "SixteenBitIPID"
WIDENED_ID_KEY = "ConvertIdTo16Bit"
CAGE_KEY = "CardCageSupport3Series"
WIDE_ID_SHIFT = 8
NETWORK_TYPE_KEY = "NetworkType"
UNCONVERTED_PARENT = "device-parent-not-converted"
# The converter's selector 14 filters direct children by this compiler record kind.
CONTRACT_COMPONENT_KIND = 268


@dataclass
class DeviceContext:
    # Position among the device records, from one; the header record is zero.
    index: int
    # Position of the parent record, zero for a top-level device.
    parent: int
    address: int | None
    entry: Block | None
    slot: Block | None
    above: object = None
    below: list = field(default_factory=list)
    child_ids: tuple = ()
    helpers: int = 0
    received: tuple = ()
    # The ID the device registers under: its address, widened as the library states.
    identity: int | None = None
    early: bool = False
    port: Block | None = None
    # Whether the source's device block names the device code; one taken from the symbol registers no node.
    coded: bool = True
    # Depth beneath the device tree's root, from one; a moved device counts from the network device it registers with.
    level: int = 1
    slave_type: int = 0
    # A record without pins that stands where a moved device sits.
    stub: bool = False
    # A device compiled after the logic, under the control system's network device.
    moved: bool = False
    late: bool = False
    relocated: list = field(default_factory=list)
    label: str | None = None
    own: str = ""
    labelled: str = ""
    problems: list = field(default_factory=list)
    default_serial_settings: bool = False
    # A top-level device moved from where it sits: the in-place records before it and what moved with it, whose
    # named signals are met there.
    anchor: tuple | None = None
    # A replayed device whose ID carries the address of the network device above it.
    through_network: bool = False


def _flag(definition: Block, key: str) -> bool:
    return (definition.get(key) or "").lower() == "true"


def is_serial_port(definition: Block | None) -> bool:
    return definition is not None and leading_number(definition.get("Is2WayComPortToCompiler")) != 0


# A one-way port's own serial input follows its enable; a port without one lays out its pins otherwise.
ONE_WAY_SERIAL_INPUT = 2


def sends_strings(definition: Block | None) -> bool:
    """A one-way port that sends its parameters' strings, with no driver file and its own serial input."""

    return (definition is not None and leading_number(definition.get("IsIrPortToCompiler")) == 1
            and (SymbolLibrary.generation_value(definition, DRIVER_SYMBOL_KEY) or "").lower() != "true"
            and definition.number("NumFixedInputs") == ONE_WAY_SERIAL_INPUT
            and (definition.get(f"InputSigType{ONE_WAY_SERIAL_INPUT}") or "").lower() == "serial")


def _number(definition: Block, key: str) -> int:
    text = definition.get(key) or ""
    return int(text) if text.lstrip("-").isdigit() else 0


def _address_value(text: str | None, slot: Block | None) -> int | None:
    if text is None or "," in text or "." in text:
        return None
    layout = ((slot.get(FORMAT_KEY) if slot is not None else None) or "").upper()
    if layout == NO_ADDRESS_FORMAT:
        return 0
    if layout in LETTER_FORMATS:
        return ord(text[0]) - ord(LETTER_FORMATS[layout]) if text else None
    # A format the compiler does not name reads as decimal.
    base, added = ADDRESS_FORMATS.get(layout, ADDRESS_FORMATS[""])
    try:
        return int(text, base) + added
    except ValueError:
        return None


def given_names(settings: bytes) -> bool:
    """Whether the compiler's settings name devices by the labels given from above; they do unless switched off."""

    inside = False
    for line in settings.decode("latin-1").splitlines():
        line = line.strip()
        if line.startswith("["):
            if inside:
                break
            inside = line[1:].partition("]")[0].strip().upper() == SETTINGS_SECTION
        elif inside and not line.startswith(";"):
            key, stated, value = line.partition("=")
            if stated and key.strip().upper() == GIVEN_NAMES_SETTING.upper():
                return value.strip().strip("\"'").upper() == "TRUE"
    return True


def given_label(depth: int, place: int, above: int, label: str, first: int, last: int) -> str:
    """Use the device's slot position or its parent's according to the depth of the inherited label."""

    single = label[:-1] if label[-1:] == chr(PLURAL_END) else label
    half = int((last - first + 1) / 2)
    if depth == 1:
        return f"{label} {first}" if first == last else f"{label} {first} - {last}"
    if depth == 2:
        if first == last:
            return f"{label} {first}"
        if last == first + 1:
            return {1: f"{single} {first}", 2: f"{single} {last}"}.get(place, "")
        return {1: f"{label} {first} - {first + 1}", 2: f"{label} {first + half} - {last}"}.get(place, "")
    if depth == 3:
        if first == last:
            return f"{single} {first}"
        return {1: f"{single} {first + place - 1}", 2: f"{single} {first + half + place - 1}"}.get(above, "")
    return ""


def listed_name(above: str, position: int) -> str:
    """The name of a symbol listed beneath a named one: that name, cut as the compiler cuts it, and the position."""

    if "/" in above:
        above = above[3:]
    if "*" in above:
        above = above[4:]
    space = above.find(" ")
    if space > 0:
        above = above[:space]
    return f"{above}.{position}" if above else f"{UNNAMED_PREFIX}{position}"


def _gives_label(entry: Block | None, position: int) -> bool:
    return entry is not None and 0 < position <= leading_number(entry.get(SLOT_COUNT_KEY)) and _flag(entry, f"{GIVES_LABEL_KEY}{position}")


def _takes_label(entry: Block | None) -> bool:
    if entry is None or not _flag(entry, TAKES_LABEL_KEY):
        return False
    return not any(_gives_label(entry, position) for position in range(1, leading_number(entry.get(SLOT_COUNT_KEY)) + 1))


class _Tree:
    def __init__(self, document: Document, library: SymbolLibrary, io: IoLibrary, given: bool = True):
        self.document = document
        self.library = library
        self.io = io or IoLibrary()
        self.given = given
        self.blocks = {block.get("H"): block for block in document.devices}
        self.ports = {block.get(DEVICE_HANDLE_KEY): block for block in document.device_settings.get(PORT_OBJECT, ())}
        self.instances: list[Instance] = []
        self.late: list[Instance] = []
        self.last_at_level: dict[int, int] = {}
        self.scope = Scope(document, "")
        self.roles = any(relocation.roles(entry) for entry in self.io.devices.values())

    def _chain(self, symbol: Block):
        device = self.blocks.get(symbol.get(DEVICE_HANDLE_KEY))
        slot = self.blocks.get(device.get(PARENT_KEY)) if device is not None else None
        return device, slot

    def _slot_entry(self, device: Block, slot: Block | None, parent: Instance | None) -> Block | None:
        return self._slot_class(device, slot, parent.device.entry if parent is not None else None)

    def _slot_class(self, device: Block, slot: Block | None, above: Block | None) -> Block | None:
        if slot is not None and slot.get(SLOT_CLASS_KEY) is not None:
            return self.io.slots.get(slot.number(SLOT_CLASS_KEY, -1))
        address = device.get(ADDRESS_KEY)
        if above is None or address is None or not address.isdigit():
            return None
        stated = above.get(f"{EXPAND_KEY}{int(address)}")
        return self.io.slots_by_name.get(stated) if stated is not None else None

    def _code(self, device: Block, definition: Block | None = None) -> int:
        code = device.number(DEVICE_CODE_KEY, -1)
        if code >= 0:
            return code
        if definition is None:
            symbol = self.document.symbols.get(device.number(SYMBOL_HANDLE_KEY, -1))
            definition = self.library.get(symbol.number("SmC", -1)) if symbol is not None else None
        return definition.number(LIBRARY_DEVICE_KEY, -1) if definition is not None else -1

    def _tag(self, code: int, definition: Block, slot_entry: Block | None) -> str:
        """A symbol without its own device inherits the tag of its program-tree entry."""

        if code < 1:
            home = definition.get(TREE_KEY)
            tag = next((entry.tag for entry in self.library.tree.values() if entry.name == home), None)
        else:
            entry = self.io.devices.get(code)
            if entry is not None and _flag(entry, HDBT_KEY):
                return HDBT_TAG
            if entry is not None and not entry.get(f"{OCCUPIED_KEY}1"):
                return UNLABELLED
            first = self.io.slots_by_name.get(entry.get(f"{OCCUPIED_KEY}1") or "") if entry is not None else None
            tag = (first.get(LABEL_KEY) or UNLABELLED) if first is not None else None
        if tag is not None:
            return tag
        # A symbol outside the program tree and an entry whose first class is unknown keep the label of the slot they sit in.
        return (slot_entry.get(LABEL_KEY) if slot_entry is not None else None) or DEFAULT_LABEL

    def _position(self, block: Block | None) -> int:
        """A device block's place among the blocks its parent lists, from one; zero when it is not listed."""

        above = self.blocks.get(block.get(PARENT_KEY)) if block is not None else None
        if above is None:
            return 0
        handle = block.get("H")
        return next((index for index in range(1, above.number("mC") + 1) if above.get(f"C{index}") == handle), 0)

    def _given(self, device: Block) -> tuple[str, str | None]:
        current = self.blocks.get(device.get(PARENT_KEY))
        place = self._position(current)
        above = depth = 0
        while current is not None:
            depth += 1
            if current.get(PARENT_KEY) == CONTROL_SYSTEM_DEVICE:
                return "", None
            position = self._position(current)
            if depth == 2:
                above = position
            holder = self.blocks.get(current.get(PARENT_KEY))
            if holder is None:
                break
            entry = None if holder.get(SLOT_FLAG_KEY) == SLOT_FLAG else self.io.devices.get(self._code(holder))
            if _gives_label(entry, position):
                label = entry.get(f"{GIVEN_LABEL_KEY}{position}") or ""
                first = leading_number(entry.get(f"{GIVEN_FIRST_KEY}{position}")) & 0xFFFF
                last = leading_number(entry.get(f"{GIVEN_LAST_KEY}{position}")) & 0xFFFF
                return (given_label(depth, place, above, label, first, last) if label and first and last else ""), None
            current = self.blocks.get(holder.get(PARENT_KEY))
        return "", f"{NAME_UNDERIVED}: no control system above device {device.get('H')}"

    def _named(self, device: Block, definition: Block, slot_entry: Block | None) -> tuple[str, str, str, str | None] | None:
        """A device's name as its record carries it, the same with the labels given from above, its tag, and a problem."""

        address = device.get(ADDRESS_KEY)
        if address is None:
            return None
        code = self._code(device, definition)
        tag = self._tag(code, definition, slot_entry)
        plain = f"{tag}-{address}"
        if not _takes_label(self.io.devices.get(code)):
            return plain, plain, tag, None
        labelled, problem = self._given(device)
        return (labelled if self.given else plain), labelled, tag, problem

    def _identity(self, symbol: Block, definition: Block, above: Block | None) -> int | None:
        """A symbol's ID: the address of its device, widened as the library states, or zero when it has no device."""

        device, slot = self._chain(symbol)
        base = 0
        if device is not None:
            base = _address_value(device.get(ADDRESS_KEY), self._slot_class(device, slot, above))
            if base is None:
                return None
        if _flag(definition, WIDENED_ID_KEY):
            return base << WIDE_ID_SHIFT
        if not _number(definition, WIDE_ID_KEY):
            return base
        if _number(definition, CAGE_KEY) >= 1:
            return base << WIDE_ID_SHIFT
        if symbol.number(PARENT_KEY, -1) == CONTROL_SYSTEM_SYMBOL:
            return base | 1 << WIDE_ID_SHIFT
        parent = self.document.symbols.get(symbol.number(PARENT_KEY, -1))
        cage = self.library.get(parent.number("SmC", -1)) if parent is not None else None
        if cage is None or _number(cage, CAGE_KEY) < 1:
            return None
        device, slot = self._chain(parent)
        held = _address_value(device.get(ADDRESS_KEY), self._slot_class(device, slot, None)) if device is not None else 0
        return None if held is None else base & 0xFF | (held & 0xFF) << WIDE_ID_SHIFT

    def _counted(self, handle: int) -> tuple[Block, Block] | None:
        symbol = self.document.symbols.get(handle)
        definition = self.library.get(symbol.number("SmC", -1)) if symbol is not None else None
        if definition is None or symbol.get(DISABLED_KEY) == DISABLED_VALUE:
            return None
        return symbol, definition

    def _beneath(self, handle: int, entry: Block | None) -> tuple[tuple, int]:
        """The IDs a device's child array spans and the number of its helpers, from the symbols listed beneath it."""

        ids: list = []
        helpers = 0
        for child in self.document.children(handle):
            counted = self._counted(child)
            if counted is None:
                continue
            symbol, definition = counted
            converted = self._convertible(definition)
            helpers += converted and _flag(definition, EXTENDER_KEY)
            if not _number(definition, WIDE_ID_KEY):
                if converted:
                    ids.append(self._identity(symbol, definition, entry))
                continue
            if _number(definition, CAGE_KEY) > 1:
                ids.append(self._identity(symbol, definition, entry))
            _, held = self._entry_of(symbol)
            for grandchild in self.document.children(child):
                counted = self._counted(grandchild)
                if counted is not None and self._convertible(counted[1]) and not _flag(counted[1], EXTENDER_KEY):
                    ids.append(self._identity(*counted, held))
        return tuple(ids), helpers

    def _convertible(self, definition: Block) -> bool:
        return (self.library.generation_value(definition, CONVERTIBLE_KEY) or "").lower() != "false"

    def _beneath_unconverted(self, symbol: Block) -> bool:
        above = self.document.symbols.get(symbol.number(PARENT_KEY, -1))
        definition = self.library.get(above.number("SmC", -1)) if above is not None else None
        return definition is not None and above.number("H", -1) > CONTROL_SYSTEM_SYMBOL and not self._convertible(definition)

    def _default_unused(self, symbol: Block, device: Block, parent: Instance | None) -> bool:
        """An unwired device a top-level card holds by default is left out."""

        if parent is None or parent.device.above is not None:
            return False
        if any(key[:1] in "IO" and key[1:].isdigit() for key in symbol.keys()):
            return False
        card = parent.device.entry
        position = device.get(ADDRESS_KEY)
        return card is not None and position is not None and card.get(f"{DEFAULT_DEVICE_KEY}{position.lstrip('0') or '0'}") is not None

    def _entry_of(self, symbol: Block | None) -> tuple[Block | None, Block | None]:
        device = self.blocks.get(symbol.get(DEVICE_HANDLE_KEY)) if symbol is not None else None
        code = device.number(DEVICE_CODE_KEY, -1) if device is not None else -1
        return device, self.io.devices.get(code)

    def _relocation(self, symbol: Block, definition: Block, device: Block, entry: Block | None) -> tuple[str, str | None]:
        """What the tables do with a device where it sits, and why the route cannot follow them if it cannot."""

        above = self.document.symbols.get(symbol.number(PARENT_KEY, -1))
        if above is None:
            return relocation.IN_PLACE, None
        _, above_entry = self._entry_of(above)
        if not self.roles:
            # Without roles in the device library the symbol library's older keys decide; the route has no rule for them.
            definitions = (definition, self.library.get(above.number("SmC", -1)))
            stated = any(item is not None and item.get(key) is not None for item in definitions for key in relocation.ROLELESS_KEYS)
            return relocation.IN_PLACE, "library without roles" if stated else None
        own = relocation.roles(entry)
        found = relocation.category(
            own,
            relocation.roles(above_entry),
            relocation.word(definition),
            relocation.word(self.library.get(above.number("SmC", -1))),
            relocation.holds_address(entry, device),
            symbol.number(PARENT_KEY, -1) == CONTROL_SYSTEM_SYMBOL,
        )
        what = relocation.action(found)
        if found == relocation.ENDPOINT_STUB_CATEGORY and relocation.DM_16BIT_ENDPOINT in own and _flag(definition, WIDENED_ID_KEY):
            what = relocation.STUB
        if what is None:
            return relocation.IN_PLACE, f"category {found}"
        if what == relocation.IN_PLACE and found is not None and self._controls_a_display(device):
            return relocation.IN_PLACE, "control channel in use"
        return what, None

    def _controls_a_display(self, device: Block) -> bool:
        for index in range(1, device.number("mC") + 1):
            slot = self.blocks.get(device.get(f"C{index}"))
            entry = self.io.slots.get(slot.number(SLOT_CLASS_KEY, -1)) if slot is not None else None
            if entry is None or entry.get(LABEL_KEY) != relocation.CONTROL_SLOT_LABEL:
                continue
            held = self.blocks.get(slot.get("C1")) if slot.number("mC") > 0 else None
            symbol = self.document.symbols.get(held.number(SYMBOL_HANDLE_KEY, -1)) if held is not None else None
            if symbol is not None and symbol.get(DISABLED_KEY) != DISABLED_VALUE:
                return True
        return False

    def walk(self, handle: int, parent: Instance | None, position: int, level: int = 1, late: bool = False,
             folder: tuple[str, str] | None = None) -> None:
        symbol = self.document.symbols[handle]
        definition = self.library.get(symbol.number("SmC", -1))
        if (parent is not None and definition is not None and definition.get(CLASS_KEY) == FOLDER_CLASS
                and symbol.get(DISABLED_KEY) != DISABLED_VALUE):
            own, labelled = folder or (parent.device.own, parent.device.labelled)
            names = listed_name(own, position), listed_name(labelled, position)
            for index, child in enumerate(self.document.children(handle), 1):
                self.walk(child, parent, index, level + 1, late, names)
            return
        if definition is None or definition.get(CLASS_KEY) == FOLDER_CLASS or symbol.get(DISABLED_KEY) == DISABLED_VALUE:
            for child in self.document.children(handle):
                self.walk(child, parent, position, level + 1, late)
            return
        device, slot = self._chain(symbol)
        slot_entry = self._slot_entry(device, slot, parent) if device is not None else None
        if device is not None:
            named = self._named(device, definition, slot_entry)
        elif parent is not None:
            own, labelled = folder or (parent.device.own, parent.device.labelled)
            named = listed_name(own, position), listed_name(labelled, position), None, None
        else:
            named = None
        if named is None or (device is not None and self._default_unused(symbol, device, parent)):
            return
        name, labelled, tag, unnamed = named
        code = self._code(device, definition) if device is not None else definition.number(LIBRARY_DEVICE_KEY, -1)
        entry = self.io.devices.get(code)
        what, problem = (relocation.IN_PLACE, None) if device is None or late else self._relocation(symbol, definition, device, entry)

        child_ids, helpers = self._beneath(handle, entry)
        if device is not None and relocation.holds_address(entry, device):
            # Such a master can register under the address of a device it holds; the route has no rule for when.
            identity = None
        else:
            identity = self._identity(symbol, definition, parent.device.entry if parent is not None else None)

        def context(**more) -> DeviceContext:
            problems = [UNCONVERTED_PARENT] if device is not None and self._beneath_unconverted(symbol) else []
            if folder is not None and _flag(definition, EXTENDER_KEY):
                problems.append("device-extender-in-folder-unproven")
            if folder is not None and (late or what != relocation.IN_PLACE):
                problems.append("device-parent-index-underived")
            if unnamed is not None:
                problems.append(unnamed)
            return DeviceContext(
                0,
                0,
                _address_value(device.get(ADDRESS_KEY), slot_entry) if device is not None else None,
                entry,
                slot_entry,
                parent,
                child_ids=child_ids,
                helpers=helpers,
                identity=identity,
                port=self.ports.get(device.get("H")) if device is not None else None,
                default_serial_settings=device is not None and not device.get("CmH") and (is_serial_port(definition) or sends_strings(definition)),
                coded=device is not None and device.number(DEVICE_CODE_KEY, -1) >= 0,
                level=level,
                late=late,
                label=tag,
                own=name,
                labelled=labelled,
                problems=problems,
                **more,
            )

        if what == relocation.IN_PLACE:
            instance = Instance(name, symbol.number("SmC"), symbol, definition, self.scope, False, context())
            if problem is not None:
                instance.device.problems.append(f"{relocation.PROBLEM}: {problem}")
            self._place(instance, parent, late, folder is not None)
            for index, child in enumerate(self.document.children(handle), 1):
                self.walk(child, instance, index, level + 1, late)
            return
        # The device and what hangs beneath it are compiled after the logic, named by the way down to them.
        moved = Instance(self._qualified(labelled, parent), symbol.number("SmC"), symbol, definition, self.scope, False, context())
        moved.device.moved = moved.device.late = True
        moved.device.early = self._network() is None
        first = len(self.late)
        self._place(moved, None, True)
        for index, child in enumerate(self.document.children(handle), 1):
            self.walk(child, moved, index, level + 1, True)
        if what == relocation.STUB and relocation.DM_16BIT_ENDPOINT in relocation.roles(entry) and _flag(definition, WIDENED_ID_KEY):
            # Replayed, a 16-bit endpoint takes the address of the network device above it as its high byte; its stub
            # keeps the bare address.
            network = self._network_ancestor(parent)
            address = moved.device.address
            moved.device.identity = (None if network is None or network.device.address is None or address is None
                                     else network.device.address << WIDE_ID_SHIFT | address)
            moved.device.through_network = True
            identity = address
        if what == relocation.STUB:
            stub = Instance(name, symbol.number("SmC"), symbol, definition, self.scope, False, context(stub=True))
            stub.device.below = moved.device.below
            stub.device.relocated = self.late[first:]
            self._place(stub, parent, late)
        elif parent is not None:
            # Nothing stands where the device sat; its named signals are still met there.
            parent.device.relocated.extend(self.late[first:])
        else:
            moved.device.anchor = (len(self.instances), self.late[first:])

    @staticmethod
    def _network_ancestor(parent: Instance | None) -> Instance | None:
        while parent is not None and (parent.device.slot is None or parent.device.slot.get(NETWORK_TYPE_KEY) is None):
            parent = parent.device.above
        return parent

    def _place(self, instance: Instance, parent: Instance | None, late: bool, in_folder: bool = False) -> None:
        records = self.late if late else self.instances
        instance.device.index = len(records) + 1
        instance.device.parent = parent.device.index if parent is not None else 0
        if not late:
            if in_folder:
                instance.device.parent = self.last_at_level.get(instance.device.level, 0)
            self.last_at_level[instance.device.level] = instance.device.index
        records.append(instance)
        if parent is not None and not in_folder:
            parent.device.below.append(instance)

    def finish(self) -> list[Instance]:
        """Every device record in order: those in place, then the moved devices under the network device."""

        network = self._network()
        if network is not None:
            network.device.received = tuple(item.device.identity for item in self.late if item.device.early)
        shift = 0
        for instance in self.late:
            context = instance.device
            if context.moved:
                context.above = network
                if network is None:
                    context.problems.append(f"{relocation.PROBLEM}: no network device")
                shift = (network.device.level + 1 if network is not None else 1) - context.level
            context.level += shift
        devices = self.instances + self.late
        for instance in devices:
            context = instance.device
            declared = instance.definition.number("SlaveType")
            if declared > 0:
                context.slave_type = declared
            elif context.above is not None:
                context.slave_type = context.above.device.slave_type
        number_late(devices, 0)
        return devices

    def _network(self) -> Instance | None:
        return next((item for item in self.instances if item.device.above is None and relocation.is_ethernet_device(item.device.entry)), None)

    @staticmethod
    def _qualified(name: str, parent: Instance | None) -> str:
        """Relocated names always use the labels given from above, regardless of in-place name settings."""

        names = [name]
        above = parent
        while above is not None and above.device.above is not None:
            names.append(above.device.labelled)
            above = above.device.above
        return ".".join(reversed(names))


DATABASE_OBJECT = "Db"
DRIVER_FILE_KEY = "DrF"
DRIVER_SYMBOL_KEY = "IsIrDriver"
DRIVER_MISSING = "device-driver-file-missing"
DRIVER_UNREADABLE = "device-driver-file-unreadable"
DRIVER_UNEXPECTED = "device-driver-on-a-symbol-without-function-pins"


def driver_names(document: Document, instances: list[Instance]) -> dict[int, str]:
    named = {
        block.get(DEVICE_HANDLE_KEY): block.get(DRIVER_FILE_KEY)
        for block in document.device_settings.get(DATABASE_OBJECT, ())
        if block.get(DRIVER_FILE_KEY)
    }
    return {id(instance): named[instance.block.get(DEVICE_HANDLE_KEY)] for instance in instances if instance.block.get(DEVICE_HANDLE_KEY) in named}


def resolve_drivers(document: Document, instances: list[Instance], library: SymbolLibrary, find) -> tuple[dict, list[tuple[str, str]]]:
    """Return resolved drivers by instance identity and a cause for each unresolved driver."""

    from .ir_drivers import DriverError, parse_driver

    names = driver_names(document, instances)
    by_identity = {id(instance): instance for instance in instances}
    found: dict[int, tuple] = {}
    causes: list[tuple[str, str]] = []
    parsed: dict[str, object] = {}
    for identity, name in names.items():
        instance = by_identity[identity]
        if (library.generation_value(instance.definition, DRIVER_SYMBOL_KEY) or "").lower() != "true":
            causes.append((DRIVER_UNEXPECTED, instance.path))
            continue
        key = name.casefold()
        if key not in parsed:
            data = find(name)
            try:
                parsed[key] = parse_driver(data) if data is not None else None
            except DriverError:
                parsed[key] = DRIVER_UNREADABLE
        driver = parsed[key]
        if driver is None:
            causes.append((DRIVER_MISSING, instance.path))
        elif driver == DRIVER_UNREADABLE:
            causes.append((DRIVER_UNREADABLE, instance.path))
        else:
            found[identity] = (key, driver)
    return found, causes


def device_instances(document: Document, library: SymbolLibrary, io: IoLibrary | None, logic_roots: set[int], given: bool = True) -> list[Instance]:
    tree = _Tree(document, library, io, given)
    for root in document.roots():
        if root in logic_roots:
            continue
        for index, child in enumerate(document.children(root), 1):
            tree.walk(child, None, index)
    return tree.finish()


def number_late(instances: list[Instance], between: int) -> None:
    """Number the records compiled after the logic: they follow the records in place and ``between`` logic records."""

    early = sum(1 for instance in instances if not instance.device.late)
    position = early + between
    for instance in instances:
        if instance.device.late:
            position += 1
            instance.device.index = position
    for instance in instances:
        if instance.device.late:
            above = instance.device.above
            instance.device.parent = above.device.index if above is not None else 0


OPERATION_TAGS = {
    "slot-or-network-id": 6,
    "parent-index": 7,
    "helper-count": 16,
    "child-array-size": 17,
    "capabilities-1": 22,
    "capabilities-2": 23,
    "capabilities-3": 24,
    "offset-input-1": 27,
    "offset-input-2": 28,
    "offset-input-3": 29,
    "offset-output-1": 30,
    "offset-output-2": 31,
    "offset-output-3": 32,
    "permanent-string-size": 33,
    "parent-type": 36,
    "registration-flags": 37,
    "exclusive-bits": 38,
    "gateway-exclusive-bits": 0x8027,
    "complex-object-id": 44,
    "extension-children": 45,
    "fixed-parameter-count": 34,
    "variable-parameter-count": 35,
    "card-number": 46,
    "card-name": 47,
    "id-with-device-name": 0x8033,
}
# The registration bits a 16-bit-ID card adds when it sits in the control system's own card cage.
CONTROL_SYSTEM_CAGE_FLAGS = 0x34
# Operations that write a port value under the tag of the width the statement declares.
PORT_OPERATIONS = frozenset({"port-settings", "port-interval"})
BYTE_VALUE_TAG = 0
PORT_WIDTHS = {0: 1, 1: 2, 2: 4}
ARGUMENT_OPERATIONS = frozenset(
    {
        "offset-input-1",
        "offset-input-2",
        "offset-input-3",
        "offset-output-1",
        "offset-output-2",
        "offset-output-3",
        "permanent-string-size",
        "complex-object-id",
        "extension-children",
        "fixed-parameter-count",
        "variable-parameter-count",
    }
)
PORT_KEYS = frozenset({"Ptl", "BRt", "Pty", "SBt", "DBt", "hHs", "sHs", "ObjTp", "H", DEVICE_HANDLE_KEY, "Tis"})
BAUD_BITS = {600: 1, 1200: 2, 2400: 3, 4800: 4, 9600: 5, 19200: 6, 38400: 7,
             1800: 0x80, 3600: 0x81, 7200: 0x82, 14400: 0x83, 28800: 0x84, 57600: 0x85, 115200: 0x86}
SPECIAL_PORT_WORDS = {"MIDI": 0xFFFE, "SMPTE": 0xFFFD, "HMWORK": 0xFFFC, "GRAFIK": 0xFFFB,
                      "POLLACC": 0xFFFA, "POLLACCELERATOR": 0xFFFA}
PARITY_BITS = {name[0]: bits for name, bits in (("Even", 0x08), ("Odd", 0x18), ("Zero", 0x10))}
# A port without an interval setting has none; no source states one.
PORT_INTERVAL = 0
EIGHT_DATA_BITS = 0x20
DEFAULT_SERIAL_WORD = BAUD_BITS[9600] | EIGHT_DATA_BITS
# A slot or network ID written as a byte is preceded by this flag field.
TAG_BYTE_SLOT_FLAG = 18
BYTE_SLOT_FLAG = 1

# Operations the compiler leaves out of the record when their value is zero.
OPTIONAL_OPERATIONS = frozenset({"helper-count", "child-array-size", "extension-children"})
CAPABILITY_KEYS = {
    "capabilities-1": "ParamBitField1Compiler",
    "capabilities-2": "ParamBitField2Compiler",
    "capabilities-3": "ParamBitField3Compiler",
}
# Bit the first capability word carries once something is registered beneath the device.
REGISTERED_BELOW = 0x800000
# The low bits of the first capability word say at which depth of the device tree the device registers.
REGISTRATION_MASK = 0x7
REGISTERS_AT_LEVEL = {1: 1, 2: 2}
ETHERNET_TYPE_KEY = "EthernetType"
ETHERNET_TYPE_SHIFT = 2
# A child array leaves two entries beyond the highest ID.
CHILD_ARRAY_MARGIN = 2
REGISTRATION_METHOD_KEY = "RegistrationMethod"
# Registration methods whose exclusive bits mark wired pins, and the one whose bits mark the IDs of the devices beneath.
PIN_REGISTRATION = frozenset({1, 2})
CHILD_REGISTRATION = 3
GATEWAY_REGISTRATION = 4
# Without this bit in the first capability word the exclusive bits count from bit one rather than bit zero.
ZERO_BASED_EXCLUSIVE = 1 << 26
EXCLUSIVE_WIDTH = 32
EXCLUSIVE_MASK = (1 << EXCLUSIVE_WIDTH) - 1
CHILD_ID_LIMIT = 256
REGISTER_OFFSET_KEYS = {"I": "InputList1RegOffset", "O": "OutputList1RegOffset"}
PARTITION_KEYS = {"I": "InputList1Partition", "O": "OutputList1Partition"}
FIXED_PIN_KEYS = {"I": "NumFixedInputs", "O": "NumFixedOutputs"}
CONTIGUOUS_SLOTS_KEY = "ContigSlots"
IGNORE_BLOCKED_KEY = "IgnoreBlockedAddresses"
PROBLEM_EXCLUSIVE_METHOD = "exclusive-bits-method-refused"
PROBLEM_EXCLUSIVE_LAYOUT = "exclusive-bits-layout-refused"
PROBLEM_EXCLUSIVE_CHILD = "exclusive-bits-child-id-unresolved"


def _stated(entry: Block | None, key: str, library: SymbolLibrary) -> int | None:
    value = library.generation_value(entry, key) if entry is not None else None
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


_TOKEN_DIGESTS = {operation: digest for digest, operation in vocab.DEVICE_OPERATIONS.items()}


def _named_by_operation(entry: Block | None, operation: str) -> int | None:
    """A number an entry states under the name the operation's token spells, newest generation first."""

    if entry is None:
        return None
    wanted = _TOKEN_DIGESTS[operation]
    for generation in GENERATIONS:
        for key, value in entry.pairs:
            if key.endswith(generation) and field_digest(key[: len(key) - len(generation)]) == wanted:
                try:
                    return int(value, 0)
                except ValueError:
                    return None
    return None


def exclusive_bits(instance: Instance, library: SymbolLibrary, *, gateway: bool = False) -> tuple[int | None, str | None]:
    """Relay and versiport masks count wired pins; child masks cover the slots each device spans."""

    entry = instance.device.entry
    method = _stated(entry, REGISTRATION_METHOD_KEY, library) or 0
    if gateway:
        if method != GATEWAY_REGISTRATION:
            return None, f"{PROBLEM_EXCLUSIVE_METHOD}: {method}"
        return _child_id_map(instance)
    zero_based = bool((_stated(entry, CAPABILITY_KEYS["capabilities-1"], library) or 0) & ZERO_BASED_EXCLUSIVE)
    if method in PIN_REGISTRATION:
        bits = 0
        for prefix in ("I", "O"):
            marked, problem = _marked_pins(instance, library, prefix, zero_based)
            if problem is not None:
                return None, problem
            bits |= marked
        return bits, None
    if method == CHILD_REGISTRATION:
        bits, problem = _child_id_map(instance)
        if problem:
            return None, problem
        return (bits if zero_based else bits << 1) & EXCLUSIVE_MASK, None
    return None, f"{PROBLEM_EXCLUSIVE_METHOD}: {method}"


def _child_id_map(instance: Instance) -> tuple[int | None, str | None]:
    bits = 0
    for child in instance.device.below:
        start = child.device.identity
        if start is None or start < 0:
            return None, f"{PROBLEM_EXCLUSIVE_CHILD}: {child.path}"
        slots = leading_number(child.device.entry.get(CONTIGUOUS_SLOTS_KEY)) if child.device.entry is not None else 1
        if slots < 1 or (child.definition is not None and _flag(child.definition, IGNORE_BLOCKED_KEY)):
            slots = 1
        for identity in range(start, min(start + slots, CHILD_ID_LIMIT)):
            bits |= 1 << identity
    return bits, None


def _marked_pins(instance: Instance, library: SymbolLibrary, prefix: str, zero_based: bool) -> tuple[int, str | None]:
    """A spacer or group cue consumes no exclusive bit."""

    definition = instance.definition
    if leading_number(definition.get(FIXED_PIN_KEYS[prefix])) > 0:
        return 0, f"{PROBLEM_EXCLUSIVE_LAYOUT}: {FIXED_PIN_KEYS[prefix]}"
    offset = definition.get(REGISTER_OFFSET_KEYS[prefix])
    first = leading_number(offset) if offset is not None else 1
    last = leading_number(library.generation_value(definition, PARTITION_KEYS[prefix]))
    if first < 0 or last < 0:
        return 0, f"{PROBLEM_EXCLUSIVE_LAYOUT}: {REGISTER_OFFSET_KEYS[prefix] if first < 0 else PARTITION_KEYS[prefix]}"
    labels = cue_labels(instance.labels, CUE_KEYS[(prefix, 1)])
    bits, position = 0, (0 if zero_based else 1)
    for index in range(max(first, 1), min(last, pin_bands(instance.block, prefix)[0]) + 1):
        cue = cue_at(labels, index)
        if cue == vocab.SPACER_CUE or cue.startswith(vocab.GROUP_MARKERS + vocab.FIXED_GROUP_MARKERS):
            continue
        if leading_number(instance.block.get(f"{prefix}{index}")) > 0:
            bits |= 1 << position
        position += 1
        if position == EXCLUSIVE_WIDTH:
            break
    return bits, None


def extension_children(instance: Instance, library: SymbolLibrary) -> int | None:
    """The child-count selector uses the highest extension object ID."""

    from .emit import parse_number

    highest = 0
    document = instance.scope.document
    for handle in document.children(instance.block.number("H")):
        child = document.symbols[handle]
        definition = library.get(child.number("SmC", -1))
        if (definition is None or child.get(DISABLED_KEY) == DISABLED_VALUE
                or (library.generation_value(definition, CONVERTIBLE_KEY) or "").casefold() == "false"
                or library.generation_value(definition, "CompilerCode") != str(CONTRACT_COMPONENT_KIND)):
            continue
        text = child.get("P1")
        value = parse_number(instance.scope.parameter(text)) if text is not None else None
        if value is None:
            return None
        highest = max(highest, value)
    return highest


def device_value(operation: str, instance: Instance, library: SymbolLibrary, operations: tuple) -> int | None:
    context = instance.device
    if operation == "slot-or-network-id":
        return context.identity
    if operation == "parent-index":
        return context.parent
    if operation == "helper-count":
        return context.helpers
    if operation == "child-array-size":
        spanned = context.child_ids + context.received
        if None in spanned:
            return None
        # A child whose ID falls below zero spans no entry.
        spanned = [identity for identity in spanned if identity >= 0]
        return max(spanned) + CHILD_ARRAY_MARGIN if spanned else 0
    if operation in CAPABILITY_KEYS:
        key = CAPABILITY_KEYS[operation]
        if context.entry is None:
            return None
        word = _stated(context.entry, key, library) if library.generation_value(context.entry, key) is not None else 0
        if word is None:
            return None
        if operation == "capabilities-1":
            word = word & ~REGISTERED_BELOW if _nothing_exclusive(instance, library, operations) else word | REGISTERED_BELOW
        if operation == "capabilities-1" and context.stub and relocation.is_endpoint(instance.definition):
            # The stub of a moved endpoint registers nothing itself.
            word &= ~REGISTRATION_MASK
        return word
    if operation == "parent-type":
        if context.moved:
            return relocation.ETHERNET_PARENT_TYPE
        above = instance
        while above is not None:
            value = _named_by_operation(above.device.entry, "parent-type")
            if value:
                return value
            above = above.device.above
        return None
    if operation == "registration-flags":
        flags = _named_by_operation(context.entry, "registration-flags") or 0
        ethernet = _stated(context.entry, ETHERNET_TYPE_KEY, library) or 0
        if _number(instance.definition, WIDE_ID_KEY):
            # A 16-bit ID takes cage bits by where its card sits; only the control system's own cage is settled.
            if ethernet or instance.block.number(PARENT_KEY, -1) != CONTROL_SYSTEM_SYMBOL:
                return None
            return flags | CONTROL_SYSTEM_CAGE_FLAGS
        return flags | (ethernet << ETHERNET_TYPE_SHIFT)
    if operation == "card-number":
        # The symbol states its card number under the token's own name.
        return _named_by_operation(instance.definition, operation)
    if operation == "exclusive-bits":
        return exclusive_bits(instance, library)[0]
    if operation in PORT_OPERATIONS and context.port is None and context.default_serial_settings:
        return DEFAULT_SERIAL_WORD if operation == "port-settings" else PORT_INTERVAL
    if operation == "port-settings":
        cts = None
        if (library.generation_value(instance.definition, "UsesNVRAMByte") or "").lower() == "true":
            fixed = instance.definition.number("NumFixedOutputs")
            cts = next((pin for pin, cue in cue_labels(instance.definition, "SmplCOutputCue")
                        if pin <= fixed and cue.upper().startswith("CTS")), None)
        return port_word(context.port, cts is not None and instance.block.number(f"O{cts}") > 0)
    if operation == "port-interval":
        port = context.port
        return PORT_INTERVAL if port is not None and set(port.keys()) <= PORT_KEYS else None
    return None


def _nothing_exclusive(instance: Instance, library: SymbolLibrary, operations: tuple) -> bool:
    for operation in operations:
        if operation == "capabilities-1":
            break
        if operation in ("exclusive-bits", "gateway-exclusive-bits"):
            return exclusive_bits(instance, library, gateway=operation == "gateway-exclusive-bits")[0] == 0
    return False


def registration_level(instance: Instance, library: SymbolLibrary, operations: tuple) -> int | None:
    """A device block naming no device contributes no registration even when its capability word matches."""

    if "capabilities-1" not in operations or not _names_device(instance) or _nothing_exclusive(instance, library, operations):
        return None
    word = _stated(instance.device.entry, CAPABILITY_KEYS["capabilities-1"], library)
    return REGISTERS_AT_LEVEL.get(word & REGISTRATION_MASK) if word is not None else None


def registers(instance: Instance, library: SymbolLibrary, operations: tuple) -> bool:
    return registration_level(instance, library, operations) == instance.device.level


def registers_node(instance: Instance, operations: tuple) -> bool:
    return "parent-type" in operations and _names_device(instance)


def _names_device(instance: Instance) -> bool:
    return instance.block.get(DEVICE_HANDLE_KEY) is None or instance.device.coded


def port_word(port: Block | None, wired_cts: bool = False) -> int | None:
    """The port block's protocol, baud, framing and handshake packed into its settings word."""

    if port is None or not set(port.keys()) <= PORT_KEYS:
        return None
    baud = (port.get("BRt") or "").upper()
    if baud in SPECIAL_PORT_WORDS:
        return SPECIAL_PORT_WORDS[baud]
    return (BAUD_BITS.get(leading_number(baud), 0)
            | (0x4000 if wired_cts else 0)
            | {"RS422": 0x100, "RS485": 0x2100}.get((port.get("Ptl") or "").upper(), 0)
            | PARITY_BITS.get((port.get("Pty") or "")[:1].upper(), 0)
            | (EIGHT_DATA_BITS if (port.get("DBt") or "").startswith("8") else 0)
            | (0x40 if (port.get("SBt") or "").startswith("2") else 0)
            | {"XON": 0x1800, "XONT": 0x800, "XONR": 0x1000}.get((port.get("sHs") or "").upper(), 0)
            | {"RTS": 0x400, "CTS": 0x200, "RTS/CTS": 0x600}.get((port.get("hHs") or "").upper(), 0))


ID_WIDTH = 2


def _id_with_device_name(instance: Instance, tag: int) -> list | None:
    """A stub names the device moved from its place: that device's ID, then the name its library entry gives."""

    moved = instance.device.relocated[0] if instance.device.stub and instance.device.relocated else None
    # Settled only for an endpoint replayed through the network device above it.
    identity = moved.device.identity if moved is not None and moved.device.through_network else None
    name = instance.device.entry.get("Name") if instance.device.entry is not None else None
    if identity is None or not 0 <= identity < 1 << (8 * ID_WIDTH) or not name:
        return None
    return [(tag, identity.to_bytes(ID_WIDTH, "little") + name.encode("utf-16le"))]


def device_fields(
    operation: str, statement, instance: Instance, library: SymbolLibrary, functions, operations: tuple, width_tag: int | None = None
) -> list | None:
    """Byte-width slot and network IDs carry an extra flag field."""

    from .emit import Unresolved

    if operation in PORT_OPERATIONS:
        value = device_value(operation, instance, library, operations)
        if value is None or width_tag is None:
            return None
        width = PORT_WIDTHS[width_tag]
        return [(width_tag, (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little"))]
    tag = OPERATION_TAGS[operation]
    if operation == "card-name":
        name = instance.device.entry.get("Name") if instance.device.entry is not None else None
        return [(tag, name.encode("utf-16le"))] if name else None
    if operation == "id-with-device-name":
        return _id_with_device_name(instance, tag)
    if operation in ARGUMENT_OPERATIONS:
        if statement.call is None:
            return None
        try:
            value = evaluate(statement.call[1], functions)
        except MethodError:
            return None
    elif operation in ("exclusive-bits", "gateway-exclusive-bits"):
        gateway = operation == "gateway-exclusive-bits"
        value, problem = exclusive_bits(instance, library, gateway=gateway)
        if problem is not None:
            return [Unresolved(problem)]
        if gateway:
            return [(tag, value.to_bytes(CHILD_ID_LIMIT // 8, "little"))]
    else:
        value = device_value(operation, instance, library, operations)
    if value is None:
        return None
    if value == 0 and operation in OPTIONAL_OPERATIONS:
        return []
    found = [(tag, (value & 0xFFFFFFFF).to_bytes(4, "little"))]
    if operation == "slot-or-network-id" and width_tag == BYTE_VALUE_TAG:
        found.insert(0, (TAG_BYTE_SLOT_FLAG, BYTE_SLOT_FLAG.to_bytes(1, "little")))
    return found
