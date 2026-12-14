from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Callable, Mapping, Sequence

from .module_inline import _RESERVED_NODE_FIELDS, RESERVED_SIGNAL_NAMES, reserved_signal_role
from .parse_smw import PIN_RE, RawBlock, RawDocument
from .pin_safety import PinShapeError, input_pin_hole, require_pin_within_shape
from .roundtrip_lint import SEGMENT_ORDER


class DeviceTreeError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


C_RE = re.compile(r"C([1-9][0-9]*)")
_RANGE_PART = re.compile(r"([0-9]{1,9})(?:\.([0-9]{1,9}))?")
_IP_ID = re.compile(r"[0-9A-F]{2}")
_MAX_EXPANDED = 1_000_000

#: Slot block name -> (family, slot class code) a device may be placed in.
SLOT_FAMILIES = {
    "P4Ethernet": ("ethernet", "565"),
    "P3Ethernet": ("ethernet", "234"),
    "P4Cresnet": ("cresnet", "566"),
    "P3Cresnet": ("cresnet", "228"),
    "CP3IR_Port": ("ir", "350"),
    "PRO3IR_Port": ("ir", "386"),
}

#: Device-local IR ports hold the same IR-controlled device a card's port does.
DONOR_SLOT_FAMILIES = {
    **{(name, code): family for name, (family, code) in SLOT_FAMILIES.items()},
    ("DMTXRX100STRIR_Port", "535"): "ir",
    ("DMPS3IR_Port", "439"): "ir",
    ("DMRMCIR_Port", "220"): "ir",
    ("INETIOEXIR Port", "428"): "ir",
    ("MPCIR_Port", "203"): "ir",
}

RESERVED_SLOT_NAMES = frozenset({"Not_Used", "NotUsed"})

SIGNAL_TYPE_CODES = {"digital": "", "analog": "2", "serial": "4"}

#: The reserved node a pin may name: ``1``, on a digital input.
BINDABLE_RESERVED_ROLES = frozenset({"S1Nd"})

#: Record fields that name a file beside the donor program (IR driver, logo).
FILE_DEPENDENCY_FIELDS = frozenset({"DrF", "LgF"})

RECORD_FIELDS = {"DbH": "Db", "EtH": "Et", "CsH": "Cs", "CmH": "Cm", "VtpH": "VTP"}

#: IDE window state (an open symbol view); never copied, never a program link.
VIEW_STATE_RECORDS = frozenset({"Bw"})

#: Every field a carried VTP (panel project) record may hold.
VTP_FIELDS = frozenset(
    {"ObjTp", "H", "DvH", "GuiExtType", "VtpGuid", "VTPFile", "SGDFile", "VtpVer", "TSAddr"}
)
VTP_FILE_FIELDS = ("VTPFile", "SGDFile")

#: Every field a carried CED (smart-object control) record may hold.
CED_FIELDS = frozenset(
    {"ObjTp", "H", "SmH", "CedVer", "CedMod", "GUID", "Hint", "SGControlType", "SGControlName"}
)

_SM_FIELDS = re.compile(
    r"ObjTp|H|SmC|Nm|ObjVer|SmVr|DvH|PrH|CF|mC|mI|mO|tO|mP|NGrpStI|NGrpStO"
    r"|HandF|OpF|PropF|SysF|CedH|n[0-9]+[IO]|(?:C|I|O|P|Cmn|GrpStI|GrpStO|Plb)[1-9][0-9]*"
)
_DV_FIELDS = re.compile(
    r"ObjTp|Nm|H|PrH|DvC|ObjVer|DvVr|Ad|SmH|RelStat|ProdLine|DbH|EtH|CsH|CmH"
    r"|mC|SlC|DvF|SlF|SbObjRev|VtpH|C[1-9][0-9]*"
)
_SG_FIELDS = frozenset({"ObjTp", "H", "Nm", "SgTp"})
_RECORD_HANDLE_FIELDS = frozenset({"H", "DvH"})

_SEGMENT_ORDER = SEGMENT_ORDER

_HOSTNAME_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def expand_handles(text: str | None) -> list[int]:
    """Expand ``"7.9,12"`` to ``[7, 8, 9, 12]``; refuse anything malformed."""

    if not text:
        raise DeviceTreeError("DT-HANDLE-MALFORMED", "empty handle")
    out: list[int] = []
    for part in text.split(","):
        match = _RANGE_PART.fullmatch(part)
        if match is None:
            raise DeviceTreeError("DT-HANDLE-MALFORMED", f"handle {text!r}")
        low = int(match.group(1))
        high = int(match.group(2) or match.group(1))
        if high < low or len(out) + high - low >= _MAX_EXPANDED:
            raise DeviceTreeError("DT-HANDLE-MALFORMED", f"handle {text!r}")
        out.extend(range(low, high + 1))
    if len(set(out)) != len(out):
        raise DeviceTreeError("DT-HANDLE-MALFORMED", f"handle {text!r} repeats")
    return out


def encode_handles(handles: Sequence[int]) -> str:
    parts: list[str] = []
    index = 0
    while index < len(handles):
        start = index
        while index + 1 < len(handles) and handles[index + 1] == handles[index] + 1:
            index += 1
        low, high = handles[start], handles[index]
        parts.append(str(low) if low == high else f"{low}.{high}")
        index += 1
    return ",".join(parts)


def normalize_ip_id(value: object) -> str:
    """Two uppercase hex digits in 03..FE, the assignable Ethernet IP-IDs."""

    if not isinstance(value, str) or _IP_ID.fullmatch(value.upper()) is None:
        raise DeviceTreeError("DT-IP-ID-INVALID", f"IP-ID {value!r} is not two hex digits")
    normalized = value.upper()
    if not 0x03 <= int(normalized, 16) <= 0xFE:
        raise DeviceTreeError("DT-IP-ID-INVALID", f"IP-ID {normalized} is outside 03..FE")
    return normalized


def validate_address(value: object) -> str:
    """A dotted IPv4 address or an RFC 1123 hostname."""

    if not isinstance(value, str) or not value or len(value) > 253:
        raise DeviceTreeError("DT-ADDRESS-INVALID", "address must be 1..253 characters")
    octets = value.split(".")
    if all(item.isdigit() for item in octets):
        if len(octets) != 4 or any(
            len(item) > 3 or int(item) > 255 or (len(item) > 1 and item[0] == "0")
            for item in octets
        ):
            raise DeviceTreeError("DT-ADDRESS-INVALID", f"{value!r} is not a dotted IPv4 address")
        return value
    if not all(_HOSTNAME_LABEL.fullmatch(label) for label in octets):
        raise DeviceTreeError("DT-ADDRESS-INVALID", f"{value!r} is not a hostname")
    return value


class _Index:
    """Handle lookups over one document, rebuilt after every mutation."""

    def __init__(self, doc: RawDocument) -> None:
        self.doc = doc
        self.sm: dict[int, RawBlock] = {}
        self.dv: dict[int, RawBlock] = {}
        self.records: dict[str, dict[int, RawBlock]] = {kind: {} for kind in RECORD_FIELDS.values()}
        self.sg: dict[int, RawBlock] = {}
        self.ced: dict[int, RawBlock] = {}
        self.header: RawBlock | None = None
        for block in doc.blocks:
            kind = block.obj_type
            if kind == "Sm":
                self.sm[_int_handle(block)] = block
            elif kind == "Dv":
                for handle in expand_handles(block.get("H")):
                    self.dv[handle] = block
            elif kind in self.records:
                self.records[kind][_int_handle(block)] = block
            elif kind == "Sg":
                self.sg[_int_handle(block)] = block
            elif kind == "CED":
                self.ced[_int_handle(block)] = block
            elif kind == "Hd":
                self.header = block

    def reserved_nodes(self) -> dict[int, str]:
        roles: dict[int, str] = {}
        if self.header is not None:
            for role in _RESERVED_NODE_FIELDS:
                raw = self.header.get(role)
                if raw is not None and raw.isdigit():
                    roles[int(raw)] = role
        return roles

    def max_handle(self, kind: str) -> int:
        table = {"Sm": self.sm, "Dv": self.dv, "Sg": self.sg, "CED": self.ced}.get(kind)
        if table is None:
            table = self.records[kind]
        return max(table, default=0)


def refuse_reserved_signal_name(name: str, label: str = "signal") -> None:
    if reserved_signal_role(name) is not None:
        raise DeviceTreeError(
            "DT-SIGNAL-RESERVED",
            f"{label}: {name!r} is a SIMPL reserved signal name ({', '.join(RESERVED_SIGNAL_NAMES.values())}); "
            "a new signal may not take it",
        )


def _int_handle(block: RawBlock) -> int:
    value = block.get("H") or ""
    if not value.isdigit():
        raise DeviceTreeError(
            "DT-HANDLE-MALFORMED", f"{block.obj_type} handle {value!r} is not an integer"
        )
    return int(value)


def _ref(block: RawBlock, key: str) -> int | None:
    value = block.get(key)
    if value is None:
        return None
    if not value.isdigit():
        raise DeviceTreeError(
            "DT-HANDLE-MALFORMED", f"{block.obj_type} H={block.get('H')} {key}={value!r}"
        )
    return int(value)


def _children(block: RawBlock) -> list[int]:
    keys = [key for key, _ in block.pairs if C_RE.fullmatch(key)]
    if keys != [f"C{index}" for index in range(1, len(keys) + 1)]:
        raise DeviceTreeError(
            "DT-CHILD-LIST", f"{block.obj_type} H={block.get('H')} child keys are not C1..Cn"
        )
    declared = block.get("mC")
    if (declared is not None or keys) and declared != str(len(keys)):
        raise DeviceTreeError(
            "DT-CHILD-LIST", f"{block.obj_type} H={block.get('H')} mC disagrees with its C list"
        )
    return [_ref(block, key) for key in keys]  # type: ignore[misc]


def _set_children(block: RawBlock, handles: Sequence[int]) -> None:
    """Rewrite C1..Cn and mC in place, keeping every other field's position."""

    _children(block)
    positions = [index for index, (key, _) in enumerate(block.pairs) if C_RE.fullmatch(key)]
    pairs = [pair for pair in block.pairs if not C_RE.fullmatch(pair[0])]
    if not handles:
        block.pairs = [pair for pair in pairs if pair[0] != "mC"]
        return
    entries = [(f"C{index}", str(handle)) for index, handle in enumerate(handles, 1)]
    if positions:
        insert_at = positions[0]
    else:
        mc_positions = [index for index, (key, _) in enumerate(pairs) if key == "mC"]
        insert_at = mc_positions[0] + 1 if mc_positions else len(pairs)
    pairs[insert_at:insert_at] = entries
    if not any(key == "mC" for key, _ in pairs):
        pairs.insert(insert_at, ("mC", str(len(handles))))
    else:
        pairs = [("mC", str(len(handles))) if key == "mC" else (key, value) for key, value in pairs]
    block.pairs = pairs


def _append_to_segment(doc: RawDocument, obj_type: str, blocks: Sequence[RawBlock]) -> None:
    if not blocks:
        return
    positions = [index for index, block in enumerate(doc.blocks) if block.obj_type == obj_type]
    if positions:
        insert_at = positions[-1] + 1
    else:
        if obj_type not in _SEGMENT_ORDER:
            raise DeviceTreeError("DT-UNSUPPORTED-RECORD", f"no segment order for {obj_type}")
        rank = _SEGMENT_ORDER.index(obj_type)
        insert_at = 0
        for index, block in enumerate(doc.blocks):
            other = block.obj_type
            if other in _SEGMENT_ORDER and _SEGMENT_ORDER.index(other) < rank:
                insert_at = index + 1
    doc.blocks[insert_at:insert_at] = list(blocks)


def slot_family(block: RawBlock) -> str | None:
    entry = SLOT_FAMILIES.get(block.get("Nm") or "")
    if (
        block.obj_type == "Dv"
        and entry is not None
        and block.get("SlC") == entry[1]
        and block.get("DvF") == "Sl"
    ):
        return entry[0]
    return None


def is_device_slot(block: RawBlock) -> bool:
    return slot_family(block) is not None


@dataclass
class SlotCard:
    device: RawBlock
    symbol: RawBlock
    slots: list[RawBlock]
    family: str = "ethernet"
    reserved: list[RawBlock] = field(default_factory=list)

    @property
    def label(self) -> str:
        return "IP-ID" if self.family == "ethernet" else f"{self.family} address"


EthernetCard = SlotCard

_CARD_ERRORS = {"ethernet": ("DT-NO-ETHERNET-CARD", "DT-ETHERNET-CARD-AMBIGUOUS")}


def slot_card(doc: RawDocument, family: str) -> SlotCard:
    missing, ambiguous = _CARD_ERRORS.get(family, ("DT-NO-SLOT-CARD", "DT-SLOT-CARD-AMBIGUOUS"))
    names = sorted(name for name, (kind, _) in SLOT_FAMILIES.items() if kind == family)
    if not names:
        raise DeviceTreeError("DT-SLOT-UNSUPPORTED", f"unknown slot family {family!r}")
    slots = [block for block in doc.blocks if slot_family(block) == family]
    if not slots:
        raise DeviceTreeError(missing, f"no {'/'.join(names)} slot blocks")
    parents = {block.get("PrH") for block in slots}
    if len(parents) != 1:
        raise DeviceTreeError(
            ambiguous, f"{family} slots hang under {sorted(map(str, parents))}"
        )
    parent = parents.pop()
    devices = [b for b in doc.blocks if b.obj_type == "Dv" and b.get("H") == parent]
    if len(devices) != 1:
        raise DeviceTreeError(ambiguous, f"card Dv H={parent} is not unique")
    device = devices[0]
    symbols = [b for b in doc.blocks if b.obj_type == "Sm" and b.get("H") == device.get("SmH")]
    if len(symbols) != 1 or symbols[0].get("DvH") != parent:
        raise DeviceTreeError(ambiguous, f"card Dv H={parent} has no unique card symbol")
    listed = set(_children(device))
    for slot in slots:
        if not set(expand_handles(slot.get("H"))) <= listed:
            raise DeviceTreeError(
                "DT-CHILD-LIST", f"card Dv H={parent} does not list slot {slot.get('H')}"
            )
    reserved = [
        block
        for block in doc.blocks
        if block.obj_type == "Dv"
        and block.get("PrH") == parent
        and block.get("DvF") == "Sl"
        and (block.get("Nm") or "") in RESERVED_SLOT_NAMES
    ]
    return SlotCard(device, symbols[0], slots, family, reserved)


def ethernet_card(doc: RawDocument) -> EthernetCard:
    return slot_card(doc, "ethernet")


def normalize_slot_address(family: str, value: object) -> str:
    if family == "ethernet":
        return normalize_ip_id(value)
    if not isinstance(value, str) or _IP_ID.fullmatch(value.upper()) is None:
        raise DeviceTreeError("DT-SLOT-ADDRESS-INVALID", f"{family} address {value!r} is not two hex digits")
    return value.upper()


def _slot_entries(slot: RawBlock) -> list[tuple[int, str]]:
    handles = expand_handles(slot.get("H"))
    addresses = (slot.get("Ad") or "").split(",")
    if len(handles) != len(addresses):
        raise DeviceTreeError(
            "DT-SLOT-MALFORMED", f"slot {slot.get('H')} has {len(handles)} handles and "
            f"{len(addresses)} addresses"
        )
    return [(handle, address.upper()) for handle, address in zip(handles, addresses)]


def _find_slot(card: SlotCard, ip_id: str) -> tuple[RawBlock, int]:
    found = [
        (slot, handle)
        for slot in card.slots
        for handle, address in _slot_entries(slot)
        if address == ip_id
    ]
    if not found:
        reserved = [
            block
            for block in card.reserved
            if ip_id in [address.upper() for address in (block.get("Ad") or "").split(",")]
        ]
        if reserved:
            raise DeviceTreeError(
                "DT-SLOT-RESERVED", f"{card.label} {ip_id} is a reserved {reserved[0].get('Nm')} slot"
            )
        if card.family == "ethernet":
            raise DeviceTreeError("DT-IP-ID-UNAVAILABLE", f"no Ethernet slot for IP-ID {ip_id}")
        raise DeviceTreeError("DT-SLOT-UNAVAILABLE", f"no {card.family} slot for {card.label} {ip_id}")
    if len(found) > 1:
        raise DeviceTreeError("DT-SLOT-MALFORMED", f"{card.label} {ip_id} appears in {len(found)} slots")
    return found[0]


def _slot_occupant(slot: RawBlock) -> int | None:
    children = _children(slot)
    if len(expand_handles(slot.get("H"))) > 1:
        if children:
            raise DeviceTreeError("DT-SLOT-MALFORMED", f"range slot {slot.get('H')} has children")
        return None
    if len(children) > 1:
        raise DeviceTreeError("DT-SLOT-MALFORMED", f"slot {slot.get('H')} has {len(children)} devices")
    return children[0] if children else None


def _require_free_slot(card: SlotCard, ip_id: str) -> tuple[RawBlock, int]:
    slot, handle = _find_slot(card, ip_id)
    if _slot_occupant(slot) is not None:
        if card.family == "ethernet":
            raise DeviceTreeError("DT-IP-ID-OCCUPIED", f"IP-ID {ip_id} is already in use")
        raise DeviceTreeError("DT-SLOT-OCCUPIED", f"{card.label} {ip_id} is already in use")
    return slot, handle


def _materialise_slot(doc: RawDocument, card: SlotCard, ip_id: str) -> tuple[RawBlock, bool]:
    slot, handle = _require_free_slot(card, ip_id)
    entries = _slot_entries(slot)
    if len(entries) == 1:
        return slot, False
    remaining = [(h, a) for h, a in entries if h != handle]
    # A collapsed slot range can have nonconsecutive addresses. Preserve the corresponding Ad entry verbatim.
    raw_address = (slot.get("Ad") or "").split(",")[[h for h, _ in entries].index(handle)]
    single = RawBlock(
        [
            (key, str(handle) if key == "H" else raw_address if key == "Ad" else value)
            for key, value in slot.pairs
        ]
    )
    raw_remaining = [
        address for (h, _), address in zip(entries, (slot.get("Ad") or "").split(",")) if h != handle
    ]
    slot.set("H", encode_handles([h for h, _ in remaining]))
    slot.set("Ad", ",".join(raw_remaining))
    parent = card.device.get("H")
    siblings = [
        index
        for index, block in enumerate(doc.blocks)
        if block.obj_type == "Dv" and block.get("PrH") == parent
    ]
    before = [index for index in siblings if min(expand_handles(doc.blocks[index].get("H"))) < handle]
    insert_at = before[-1] + 1 if before else siblings[0]
    doc.blocks.insert(insert_at, single)
    card.slots.append(single)
    return single, True


def _slot_ip_id(slot: RawBlock) -> str:
    entries = _slot_entries(slot)
    if len(entries) != 1:
        raise DeviceTreeError("DT-SLOT-MALFORMED", f"slot {slot.get('H')} is a range")
    return entries[0][1]


def _device_at(index: _Index, card: SlotCard, ip_id: str) -> tuple[RawBlock, RawBlock, RawBlock]:
    """(slot, root Dv, root Sm) of the device at ``ip_id``."""

    slot, _ = _find_slot(card, ip_id)
    occupant = _slot_occupant(slot)
    label = card.label
    if occupant is None:
        raise DeviceTreeError(
            "DT-IP-ID-VACANT" if card.family == "ethernet" else "DT-SLOT-VACANT", f"no device at {label} {ip_id}"
        )
    root = index.dv.get(occupant)
    if root is None or root.get("PrH") != slot.get("H"):
        raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"device at {label} {ip_id} is unresolved")
    symbol = index.sm.get(_ref(root, "SmH") or -1)
    if symbol is None or _ref(symbol, "DvH") != occupant:
        raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"device at {label} {ip_id} has no symbol")
    if (root.get("Ad") or "").upper() != ip_id:
        raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"device at {label} {ip_id} carries Ad={root.get('Ad')}")
    return slot, root, symbol


def donor_slot_device(index: _Index, symbol_handle: int, model: str) -> tuple[RawBlock, RawBlock, RawBlock]:
    """Require reciprocal links between the device, its symbol and the containing slot."""

    symbol = index.sm.get(symbol_handle)
    device = index.dv.get(_ref(symbol, "DvH") or -1) if symbol is not None else None
    if symbol is None or device is None or _ref(device, "SmH") != symbol_handle:
        raise DeviceTreeError("DT-DONOR-DEVICE-MISMATCH", f"donor Sm H={symbol_handle} is not a device root")
    if symbol.get("Nm") != model:
        raise DeviceTreeError(
            "DT-DONOR-DEVICE-MISMATCH", f"donor Sm H={symbol_handle} is a {symbol.get('Nm')!r}, not {model!r}"
        )
    slot = index.dv.get(_ref(device, "PrH") or -1)
    if (
        slot is None
        or slot.get("DvF") != "Sl"
        or len(expand_handles(slot.get("H"))) != 1
        or _children(slot) != [_int_handle(device)]
    ):
        raise DeviceTreeError("DT-DONOR-DEVICE-MISMATCH", f"donor Sm H={symbol_handle} does not sit alone in a slot")
    card = index.dv.get(_ref(slot, "PrH") or -1)
    if card is None or card.get("SmH") is None or card.get("SmH") != symbol.get("PrH"):
        raise DeviceTreeError(
            "DT-DONOR-DEVICE-MISMATCH", f"donor Sm H={symbol_handle} does not register under its slot's card"
        )
    return symbol, device, slot


def _card_ip_order(index: _Index, card: SlotCard, children: Sequence[int]) -> list[str] | None:
    """Each card child's address, or None when any child is not a slot device of the card."""

    out: list[str] = []
    for handle in children:
        symbol = index.sm.get(handle)
        device = index.dv.get(_ref(symbol, "DvH") or -1) if symbol is not None else None
        slot = index.dv.get(_ref(device, "PrH") or -1) if device is not None else None
        if slot is None or slot not in card.slots:
            return None
        out.append(_slot_ip_id(slot))
    return out


def _place_card_child(index: _Index, card: SlotCard, handle: int, ip_id: str) -> None:
    """Insert a card child in address order when the list already is in that order."""

    children = [child for child in _children(card.symbol) if child != handle]
    order = _card_ip_order(index, card, children)
    position = len(children)
    if order is not None and order == sorted(order):
        position = next((i for i, other in enumerate(order) if other > ip_id), len(children))
    children.insert(position, handle)
    _set_children(card.symbol, children)


@dataclass(frozen=True)
class EthernetDeviceRoot:
    donor_symbol_handle: int
    donor_ip_id: str
    model: str
    ip_id: str
    name: str


@dataclass(frozen=True)
class SlotDeviceRoot:
    """A donor device in any slot, placed at ``address`` of the target's ``family`` card."""

    donor_symbol_handle: int
    model: str
    family: str
    address: str
    name: str


@dataclass
class _Placement:
    donor_symbol_handle: int
    symbol: RawBlock
    device: RawBlock
    family: str
    address: str
    name: str
    model: str
    card: SlotCard | None = None


@dataclass(frozen=True)
class LogicRoot:
    donor_symbol_handle: int
    parent_handle: int


@dataclass(frozen=True)
class PinBinding:
    donor_symbol_handle: int
    pin: str
    signal: str
    signal_type: str


def _sm_closure(index: _Index, root: int) -> list[int]:
    out: list[int] = []
    stack = [root]
    seen: set[int] = set()
    while stack:
        handle = stack.pop()
        if handle in seen:
            raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"Sm H={handle} is reached twice")
        seen.add(handle)
        block = index.sm.get(handle)
        if block is None:
            raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"Sm H={handle} is missing")
        out.append(handle)
        for child in _children(block):
            child_block = index.sm.get(child)
            if child_block is None or _ref(child_block, "PrH") != handle:
                raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"Sm H={handle} child {child} disagrees")
            stack.append(child)
    stray = [h for h, b in index.sm.items() if h not in seen and _ref(b, "PrH") in seen]
    if stray:
        raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"Sm {sorted(stray)} name a parent that does not list them")
    return sorted(out)


def _dv_closure(index: _Index, root: int) -> list[RawBlock]:
    """Every Dv block under ``root`` by C* lists and by PrH ancestry, to fixpoint."""

    keep: set[int] = set()
    stack = [root]
    while stack:
        handle = stack.pop()
        if handle in keep:
            continue
        block = index.dv.get(handle)
        if block is None:
            raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"Dv H={handle} is missing")
        keep.add(handle)
        stack.extend(_children(block))
    changed = True
    while changed:
        changed = False
        for block in {id(b): b for b in index.dv.values()}.values():
            handles = set(expand_handles(block.get("H")))
            if handles <= keep:
                continue
            if _ref(block, "PrH") in keep:
                keep |= handles
                changed = True
    blocks = {id(b): b for h, b in index.dv.items() if h in keep}
    for block in blocks.values():
        if not set(expand_handles(block.get("H"))) <= keep:
            raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"Dv {block.get('H')} straddles the subtree")
    return sorted(blocks.values(), key=lambda b: expand_handles(b.get("H"))[0])


def _check_fields(block: RawBlock, pattern: re.Pattern[str]) -> None:
    keys = [key for key, _ in block.pairs]
    if len(keys) != len(set(keys)):
        raise DeviceTreeError("DT-UNSUPPORTED-FIELD", f"{block.obj_type} H={block.get('H')} repeats a field")
    for key in keys:
        if pattern.fullmatch(key) is None:
            raise DeviceTreeError(
                "DT-UNSUPPORTED-FIELD",
                f"{block.obj_type} H={block.get('H')} carries {key}, which this import does not remap",
            )


#: Handle fields with a known namespace; any other ...H field may name a symbol or device. PrH names a parent of its own kind.
_REFERENCE_NAMESPACES = {
    "DvH": "Dv", "SmH": "Sm", "DspSymH": "Sm", "LSymH": "Sm", "CedH": "CED", "VtpH": "VTP",
    **{field: kind for field, kind in RECORD_FIELDS.items()},
}
_REFERENCE_FIELD = re.compile(r"([A-Za-z]+H)[0-9]*")


def _refuse_outside_links(
    donor: RawDocument,
    sm_set: set[int],
    dv_set: set[int],
    records: Mapping[str, Sequence[RawBlock]],
) -> None:
    """Remapping copied blocks alone would silently drop incoming links from the donor."""

    imported = {id(record) for items in records.values() for record in items}
    handles: dict[str, set[int]] = {"Sm": sm_set, "Dv": dv_set}
    handles.update({kind: {_int_handle(r) for r in items} for kind, items in records.items()})
    for block in donor.blocks:
        kind = block.obj_type
        if kind in {"Sg", "Hd"} | VIEW_STATE_RECORDS or id(block) in imported:
            continue
        if kind == "Sm" and _int_handle(block) in sm_set:
            continue
        if kind == "Dv" and set(expand_handles(block.get("H"))) <= dv_set:
            continue
        for key, value in block.pairs:
            match = _REFERENCE_FIELD.fullmatch(key)
            if key == "H" or match is None or not value.isdigit():
                continue
            if key == "PrH" and kind in {"Sm", "Dv"}:
                namespace = kind
            else:
                namespace = _REFERENCE_NAMESPACES.get(match.group(1))
            targets = handles.get(namespace, set()) if namespace else sm_set | dv_set
            if int(value) in targets:
                raise DeviceTreeError(
                    "DT-UNSUPPORTED-RECORD",
                    f"donor {kind or 'block'} H={block.get('H')} links into the import through "
                    f"{key}={value}, which the remap does not carry",
                )


MODULE_SYMBOL_CODES = frozenset({155, 103})
_MODULE_SUFFIXES = (".umc", ".usp", ".clz")


def is_module_symbol(block: RawBlock) -> bool:
    """True for a symbol whose implementation is a user module, SIMPL+ or SIMPL#."""

    code = block.get("SmC") or ""
    name = (block.get("Nm") or "").casefold()
    return (code.isdigit() and int(code) in MODULE_SYMBOL_CODES) or name.endswith(_MODULE_SUFFIXES)


def import_subtrees(
    target: RawDocument,
    donor: RawDocument,
    *,
    devices: Sequence[EthernetDeviceRoot] = (),
    logic: Sequence[LogicRoot] = (),
    signal_bindings: Mapping[str, str | None] | None = None,
    unmapped: str = "refuse",
    pin_bindings: Sequence[PinBinding] = (),
    device_cues=None,
    dependency_check: Callable[[RawBlock], Mapping[str, Any]] | None = None,
    reuse_existing_signals: bool = False,
    keep_donor_addresses: bool = False,
    readdressed_ip_ids: frozenset[str] = frozenset(),
    symbol_comments: Mapping[int, str] | None = None,
    parameter_values: Mapping[tuple[int, int], str] | None = None,
    device_parameter_values: Mapping[tuple[int, int], str] | None = None,
    panel_projects: Mapping[int, Mapping[str, str | None]] | None = None,
    keep_panel_projects: bool = False,
    slot_devices: Sequence[SlotDeviceRoot] = (),
    keep_driver_files: bool = False,
    handle_floors: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Remap donor handles across namespaces and require explicit authority to reuse a same-name target signal."""

    if not devices and not logic and not slot_devices:
        raise DeviceTreeError("DT-EMPTY", "nothing to import")
    if unmapped not in {"refuse", "unbind", "same-name"}:
        raise DeviceTreeError("DT-SIGNAL-POLICY", f"unknown unmapped-signal policy {unmapped!r}")
    bindings = dict(signal_bindings or {})
    src = _Index(donor)
    dst = _Index(target)

    sm_handles: list[int] = []
    dv_blocks: list[RawBlock] = []
    device_roots: list[tuple[EthernetDeviceRoot, RawBlock, RawBlock]] = []
    if devices:
        donor_card = ethernet_card(donor)
    for root in devices:
        symbol = src.sm.get(root.donor_symbol_handle)
        if symbol is None or _ref(symbol, "PrH") != _int_handle(donor_card.symbol):
            raise DeviceTreeError(
                "DT-DONOR-DEVICE-MISMATCH",
                f"donor Sm H={root.donor_symbol_handle} is not an Ethernet device",
            )
        _, device, _ = _device_at(src, donor_card, normalize_ip_id(root.donor_ip_id))
        if _ref(symbol, "DvH") != _int_handle(device) or symbol.get("Nm") != root.model:
            raise DeviceTreeError(
                "DT-DONOR-DEVICE-MISMATCH",
                f"donor IP-ID {root.donor_ip_id} does not carry a {root.model} at Sm H={root.donor_symbol_handle}",
            )
        sm_handles.extend(_sm_closure(src, root.donor_symbol_handle))
        dv_blocks.extend(_dv_closure(src, _int_handle(device)))
        device_roots.append((root, symbol, device))
    placements: list[_Placement] = [
        _Placement(root.donor_symbol_handle, symbol, device, "ethernet", root.ip_id, root.name, root.model)
        for root, symbol, device in device_roots
    ]
    for item in slot_devices:
        if item.family not in {"cresnet", "ir"}:
            raise DeviceTreeError(
                "DT-SLOT-UNSUPPORTED", f"slot device family {item.family!r} is not cresnet or ir"
            )
        symbol, device, slot = donor_slot_device(src, item.donor_symbol_handle, item.model)
        donor_family = DONOR_SLOT_FAMILIES.get((slot.get("Nm") or "", slot.get("SlC") or ""))
        if donor_family is None:
            raise DeviceTreeError(
                "DT-SLOT-FAMILY-UNKNOWN",
                f"donor Sm H={item.donor_symbol_handle} sits in a {slot.get('Nm')!r} SlC={slot.get('SlC')} slot "
                "of no known family",
            )
        if donor_family != item.family:
            raise DeviceTreeError(
                "DT-SLOT-FAMILY-MISMATCH",
                f"donor Sm H={item.donor_symbol_handle} sits in a {donor_family} slot, not a {item.family} one",
            )
        sm_handles.extend(_sm_closure(src, item.donor_symbol_handle))
        dv_blocks.extend(_dv_closure(src, _int_handle(device)))
        placements.append(
            _Placement(item.donor_symbol_handle, symbol, device, item.family, item.address, item.name, item.model)
        )
    for root in logic:
        if root.donor_symbol_handle not in src.sm:
            raise DeviceTreeError("DT-DONOR-LOGIC-MISSING", f"donor Sm H={root.donor_symbol_handle}")
        sm_handles.extend(_sm_closure(src, root.donor_symbol_handle))
    if len(set(sm_handles)) != len(sm_handles) or len({id(b) for b in dv_blocks}) != len(dv_blocks):
        raise DeviceTreeError("DT-SUBTREE-OVERLAP", "import roots overlap")
    sm_handles.sort()
    dv_handles = sorted(h for b in dv_blocks for h in expand_handles(b.get("H")))
    dv_set = set(dv_handles)
    sm_set = set(sm_handles)

    for handle in sm_handles:
        block = src.sm[handle]
        _check_fields(block, _SM_FIELDS)
        device_ref = _ref(block, "DvH")
        if device_ref is not None and device_ref not in dv_set:
            raise DeviceTreeError(
                "DT-DEVICE-OUTSIDE-IMPORT",
                f"donor Sm H={handle} is carried by Dv H={device_ref}, which this import does not copy",
            )
    dependencies: list[dict[str, Any]] = []
    for handle in sm_handles:
        block = src.sm[handle]
        if is_module_symbol(block):
            if dependency_check is None:
                raise DeviceTreeError(
                    "DT-MODULE-DEPENDENCY",
                    f"donor Sm H={handle} needs a module that must resolve from the locked catalog",
                )
            dependencies.append({"donor_symbol_handle": handle, **dependency_check(block)})

    records: dict[str, list[RawBlock]] = {kind: [] for kind in RECORD_FIELDS.values()}
    for block in dv_blocks:
        _check_fields(block, _DV_FIELDS)
        symbol_ref = _ref(block, "SmH")
        if symbol_ref is not None and symbol_ref not in sm_set:
            raise DeviceTreeError(
                "DT-SUBTREE-INCONSISTENT", f"donor Dv H={block.get('H')} names Sm H={symbol_ref} outside the import"
            )
        for field_name, kind in RECORD_FIELDS.items():
            record_handle = _ref(block, field_name)
            if record_handle is None:
                continue
            record = src.records[kind].get(record_handle)
            if record is None or record.get("DvH") != block.get("H"):
                raise DeviceTreeError(
                    "DT-SUBTREE-INCONSISTENT", f"donor Dv H={block.get('H')} {field_name}={record_handle} is unresolved"
                )
            records[kind].append(record)
    records["CED"] = _owned_controls(src, sm_handles)
    _refuse_outside_links(donor, sm_set, dv_set, records)
    for kind, items in records.items():
        for record in items:
            if kind == "CED":
                continue
            extra = {key for key, _ in record.pairs} - {"ObjTp"} - _RECORD_HANDLE_FIELDS
            if any(key.endswith("H") for key in extra):
                raise DeviceTreeError("DT-UNSUPPORTED-FIELD", f"donor {kind} H={record.get('H')} carries a handle field")
            keys = [key for key, _ in record.pairs]
            if kind == "VTP" and len(keys) != len(set(keys)):
                raise DeviceTreeError(
                    "DT-UNSUPPORTED-FIELD", f"donor VTP H={record.get('H')} carries a repeated field"
                )
            if kind == "VTP" and set(extra) - VTP_FIELDS:
                raise DeviceTreeError(
                    "DT-UNSUPPORTED-FIELD",
                    f"donor VTP H={record.get('H')} carries {sorted(set(extra) - VTP_FIELDS)}, "
                    "which this import does not remap",
                )
            files = sorted(extra & FILE_DEPENDENCY_FIELDS)
            if files and not keep_driver_files:
                raise DeviceTreeError(
                    "DT-FILE-DEPENDENCY",
                    f"donor {kind} H={record.get('H')} names a driver file ({', '.join(files)}); "
                    "driver files are not importable from a donor",
                )
        items.sort(key=_int_handle)

    comments = _checked_comments(src, sm_set, {p.donor_symbol_handle for p in placements}, symbol_comments)
    parameters = _checked_parameters(src, sm_set, parameter_values)
    device_parameters = _checked_parameters(src, sm_set, device_parameter_values, devices=True)
    if set(parameters) & set(device_parameters):
        raise DeviceTreeError("DT-PARAMETER-INVALID", "a parameter is named twice")

    cards: dict[str, SlotCard] = {}
    claimed: set[tuple[str, str]] = set()
    for item in placements:
        if item.family not in cards:
            cards[item.family] = slot_card(target, item.family)
        item.card = cards[item.family]
        item.address = normalize_slot_address(item.family, item.address)
        if (item.family, item.address) in claimed:
            code = "DT-IP-ID-OCCUPIED" if item.family == "ethernet" else "DT-SLOT-OCCUPIED"
            raise DeviceTreeError(code, f"{item.card.label} {item.address} is requested twice")
        _require_free_slot(item.card, item.address)
        claimed.add((item.family, item.address))
        _bounded_label(item.name, "device name")
    card = cards.get("ethernet")
    donor_addresses: dict[int, str | None] = {}
    for item in placements:
        device = item.device
        record = src.records["Et"].get(_ref(device, "EtH") or -1)
        address = record.get("IPA") if record is not None else None
        donor_addresses[_int_handle(device)] = address
        if (
            address is not None
            and not address.startswith("127.")
            and not (item.family == "ethernet" and item.address in readdressed_ip_ids)
            and not keep_donor_addresses
        ):
            where = (
                f"IP-ID {(src.dv[_int_handle(device)].get('Ad') or '').upper()}"
                if item.family == "ethernet"
                else f"Sm H={item.donor_symbol_handle}"
            )
            raise DeviceTreeError(
                "DT-DONOR-ADDRESS",
                f"donor device at {where} carries address {address!r}; "
                "set the address in the same plan or opt in to keeping it",
            )
    root_ip_ids = {
        _int_handle(p.device): p.address for p in placements if p.family == "ethernet"
    }
    for record in records["VTP"]:
        owner = int(record.get("DvH") or "0")
        address = record.get("TSAddr")
        if address is not None and (
            owner not in root_ip_ids or address.upper() != (src.dv[owner].get("Ad") or "").upper()
        ):
            raise DeviceTreeError(
                "DT-UNSUPPORTED-RECORD",
                f"donor VTP H={record.get('H')} TSAddr={address!r} is not its Ethernet device's IP-ID",
            )
    root_symbols_by_device = {_int_handle(p.device): p.donor_symbol_handle for p in placements}
    panel_files = _panel_project_files(
        records["VTP"], root_symbols_by_device, panel_projects, keep_panel_projects
    )
    for root in logic:
        parent = dst.sm.get(root.parent_handle)
        if parent is None or parent.get("SmC") != "156":
            raise DeviceTreeError("DT-PARENT-INVALID", f"target Sm H={root.parent_handle} is not a SmC=156 folder")
        _children(parent)

    # Allocate in rank order to preserve donor ranges. Floors protect handles freed earlier in the same transaction.
    floors = dict(handle_floors or {})

    def base(kind: str) -> int:
        return max(dst.max_handle(kind), floors.get(kind, 0))

    sm_map = {old: base("Sm") + rank for rank, old in enumerate(sm_handles, 1)}
    dv_map = {old: base("Dv") + rank for rank, old in enumerate(dv_handles, 1)}
    record_maps = {
        kind: {_int_handle(r): base(kind) + rank for rank, r in enumerate(items, 1)}
        for kind, items in records.items()
    }

    donor_reserved = src.reserved_nodes()
    target_roles = {role: handle for handle, role in dst.reserved_nodes().items()}
    overridden = {(b.donor_symbol_handle, b.pin) for b in pin_bindings}
    referenced: dict[int, list[tuple[int, str]]] = {}
    for handle in sm_handles:
        for key, value in src.sm[handle].pairs:
            if PIN_RE.fullmatch(key):
                if not value.isdigit():
                    raise DeviceTreeError("DT-HANDLE-MALFORMED", f"donor Sm H={handle} {key}={value!r}")
                if (handle, key) not in overridden:
                    referenced.setdefault(int(value), []).append((handle, key))
    donor_names: dict[str, list[int]] = {}
    for signal in referenced:
        if signal in src.sg:
            donor_names.setdefault((src.sg[signal].get("Nm") or "").casefold(), []).append(signal)
    unused = [name for name in bindings if name.casefold() not in donor_names]
    if unused:
        raise DeviceTreeError("DT-SIGNAL-BINDING-UNUSED", f"no copied pin references {sorted(unused)}")
    for name in bindings:
        if len(donor_names[name.casefold()]) > 1:
            raise DeviceTreeError("DT-SIGNAL-AMBIGUOUS", f"donor signal name {name!r} is not unique")

    target_drivers = _driver_counts(target)
    target_by_name: dict[str, list[int]] = {}
    for handle, block in dst.sg.items():
        target_by_name.setdefault((block.get("Nm") or "").casefold(), []).append(handle)
    next_sg = base("Sg")
    target_reserved = set(dst.reserved_nodes())
    created: dict[str, dict[str, Any]] = {}
    reused: dict[int, dict[str, Any]] = {}

    def resolve(name: str, type_code: str, donor_signal: int | None, *, implicit: bool = False) -> int:
        nonlocal next_sg
        _bounded_label(name, "signal name")
        refuse_reserved_signal_name(name)
        if type_code not in SIGNAL_TYPE_CODES.values():
            raise DeviceTreeError("DT-SIGNAL-TYPE", f"signal {name!r} has unsupported SgTp {type_code!r}")
        key = name.casefold()
        if key in created:
            entry = created[key]
            if entry["type_code"] != type_code:
                raise DeviceTreeError("DT-SIGNAL-TYPE", f"signal {name!r} is bound with two types")
            return entry["handle"]
        existing = target_by_name.get(key, [])
        if len(existing) > 1:
            raise DeviceTreeError("DT-SIGNAL-AMBIGUOUS", f"target signal name {name!r} is not unique")
        if existing:
            handle = existing[0]
            if implicit and not reuse_existing_signals:
                raise DeviceTreeError(
                    "DT-SIGNAL-EXISTS",
                    f"donor signal {name!r} matches an existing target signal; bind it "
                    "explicitly or opt in to reusing existing signals",
                )
            if (dst.sg[handle].get("SgTp") or "") != type_code:
                raise DeviceTreeError("DT-SIGNAL-TYPE", f"target signal {name!r} has a different type")
            reused[handle] = {"handle": handle, "name": dst.sg[handle].get("Nm"), "type_code": type_code}
            return handle
        next_sg += 1
        while next_sg in target_reserved:
            next_sg += 1
        created[key] = {"handle": next_sg, "name": name, "type_code": type_code, "donor_handle": donor_signal}
        return next_sg

    signal_map: dict[int, int | None] = {}
    reserved_map: list[dict[str, Any]] = []
    for signal in sorted(referenced):
        if signal in donor_reserved:
            role = donor_reserved[signal]
            if signal in src.sg or role not in target_roles:
                raise DeviceTreeError("DT-RESERVED-NODE", f"donor reserved node {role} has no target counterpart")
            signal_map[signal] = target_roles[role]
            reserved_map.append({"role": role, "donor_handle": signal, "handle": target_roles[role]})
            continue
        block = src.sg.get(signal)
        if block is None:
            raise DeviceTreeError("DT-SIGNAL-DANGLING", f"donor signal handle {signal} is undeclared")
        extra = {key for key, _ in block.pairs} - _SG_FIELDS
        if extra:
            raise DeviceTreeError("DT-UNSUPPORTED-FIELD", f"donor Sg H={signal} carries {sorted(extra)}")
        name = block.get("Nm") or ""
        bound = next((v for k, v in bindings.items() if k.casefold() == name.casefold()), ...)
        implicit = bound is ...
        if implicit:
            if unmapped == "refuse":
                raise DeviceTreeError("DT-SIGNAL-UNMAPPED", f"donor signal {name!r} has no binding")
            bound = None if unmapped == "unbind" else name
        signal_map[signal] = (
            None if bound is None else resolve(bound, block.get("SgTp") or "", signal, implicit=implicit)
        )

    root_symbols = {p.donor_symbol_handle: p for p in placements}
    root_devices = {_int_handle(p.device): p for p in placements}
    logic_parents = {r.donor_symbol_handle: r.parent_handle for r in logic}
    new_sm: list[RawBlock] = []
    unbound: list[dict[str, Any]] = []
    for handle in sm_handles:
        original = src.sm[handle]
        pairs: list[tuple[str, str]] = []
        for key, value in original.pairs:
            if key == "H" or C_RE.fullmatch(key):
                value = str(sm_map[int(value)])
            elif key == "PrH":
                if handle in root_symbols:
                    value = str(_int_handle(root_symbols[handle].card.symbol))  # type: ignore[union-attr]
                elif handle in logic_parents:
                    value = str(logic_parents[handle])
                else:
                    value = str(sm_map[int(value)])
            elif key == "DvH":
                value = str(dv_map[int(value)])
            elif key == "CedH":
                value = str(record_maps["CED"][int(value)])
            elif PIN_RE.fullmatch(key) and (handle, key) in overridden:
                pass
            elif PIN_RE.fullmatch(key):
                mapped = signal_map[int(value)]
                if mapped is None:
                    unbound.append({"symbol_handle": sm_map[handle], "pin": key, "donor_signal": int(value)})
                    continue
                value = str(mapped)
            pairs.append((key, value))
        clone = RawBlock(pairs)
        if handle in root_symbols:
            clone.set("Cmn1", root_symbols[handle].name)
        if handle in comments:
            clone.set("Cmn1", comments[handle])
        for (owner, number), literal in (*parameters.items(), *device_parameters.items()):
            if owner == handle:
                clone.set(f"P{number}", literal)
        new_sm.append(clone)
    by_new_sm = {_int_handle(block): block for block in new_sm}

    applied_bindings: list[dict[str, Any]] = []
    seen_pins: set[tuple[int, str]] = set()
    bound_pins = seen_pins
    for binding in pin_bindings:
        if binding.donor_symbol_handle not in sm_set:
            raise DeviceTreeError("DT-PIN-BINDING", f"donor Sm H={binding.donor_symbol_handle} is not imported")
        target_handle = sm_map[binding.donor_symbol_handle]
        if (target_handle, binding.pin) in seen_pins:
            raise DeviceTreeError("DT-PIN-BINDING", f"pin {binding.pin} of Sm H={target_handle} is bound twice")
        seen_pins.add((target_handle, binding.pin))
        block = by_new_sm[target_handle]
        try:
            require_pin_within_shape(block.pairs, binding.pin)
        except PinShapeError as exc:
            raise DeviceTreeError("DT-PIN-SHAPE", str(exc)) from exc
        if binding.signal_type not in SIGNAL_TYPE_CODES:
            raise DeviceTreeError("DT-SIGNAL-TYPE", f"unknown signal type {binding.signal_type!r}")
        pin_type = pin_signal_type(src, src.sm[binding.donor_symbol_handle], binding.pin, cues=device_cues)
        if pin_type != SIGNAL_TYPE_CODES[binding.signal_type]:
            raise DeviceTreeError(
                "DT-PIN-TYPE",
                f"pin {binding.pin} of donor Sm H={binding.donor_symbol_handle} is "
                f"{_type_name(pin_type)}, not {binding.signal_type}",
            )
        signal = resolve(binding.signal, SIGNAL_TYPE_CODES[binding.signal_type], None)
        donor_value = src.sm[binding.donor_symbol_handle].get(binding.pin)
        block.set(binding.pin, str(signal))
        applied_bindings.append(
            {"symbol_handle": target_handle, "pin": binding.pin, "signal_handle": signal,
             "replaced_donor_signal": int(donor_value) if donor_value is not None else None}
        )
        unbound = [u for u in unbound if (u["symbol_handle"], u["pin"]) != (target_handle, binding.pin)]

    for item in unbound:
        block = by_new_sm[item["symbol_handle"]]
        if block.get("DvH") is None:
            raise DeviceTreeError(
                "DT-PIN-REQUIRED",
                f"unwiring {item['pin']} of logic symbol {block.get('Nm')!r} (donor signal "
                f"{item['donor_signal']}) would leave it incomplete; bind it instead",
            )
    for block in new_sm:
        for key, _ in block.pairs:
            if PIN_RE.fullmatch(key):
                try:
                    require_pin_within_shape(block.pairs, key)
                except PinShapeError as exc:
                    raise DeviceTreeError("DT-PIN-SHAPE", str(exc)) from exc
        hole = input_pin_hole(block.pairs)
        if hole is not None:
            raise DeviceTreeError(
                "DT-PIN-HOLE", f"Sm H={block.get('H')} would leave required input I{hole} empty"
            )

    new_dv: list[RawBlock] = []
    for block in dv_blocks:
        handles = expand_handles(block.get("H"))
        pairs = []
        for key, value in block.pairs:
            if key == "H":
                value = encode_handles([dv_map[h] for h in handles])
            elif key == "PrH":
                value = "" if handles[0] in root_devices else str(dv_map[int(value)])
            elif C_RE.fullmatch(key):
                value = str(dv_map[int(value)])
            elif key == "SmH":
                value = str(sm_map[int(value)])
            elif key in RECORD_FIELDS:
                value = str(record_maps[RECORD_FIELDS[key]][int(value)])
            pairs.append((key, value))
        clone = RawBlock(pairs)
        if handles[0] in root_devices:
            placement = root_devices[handles[0]]
            clone.set("Nm", placement.name)
            clone.set("Ad", placement.address)
        new_dv.append(clone)
    new_records: dict[str, list[RawBlock]] = {}
    for kind, items in records.items():
        new_records[kind] = []
        for record in items:
            clone = RawBlock(list(record.pairs))
            clone.set("H", str(record_maps[kind][_int_handle(record)]))
            if kind == "CED":
                clone.set("SmH", str(sm_map[int(record.get("SmH") or "0")]))
            else:
                owner = int(record.get("DvH") or "0")
                clone.set("DvH", str(dv_map[owner]))
                if kind == "VTP" and record.get("TSAddr") is not None:
                    clone.set("TSAddr", root_ip_ids[owner])
                if kind == "VTP":
                    for field, value in panel_files.get(_int_handle(record), {}).items():
                        clone.set(field, value)
            new_records[kind].append(clone)
    new_sg = []
    for entry in sorted(created.values(), key=lambda item: item["handle"]):
        pairs = [("ObjTp", "Sg"), ("H", str(entry["handle"])), ("Nm", entry["name"])]
        if entry["type_code"]:
            pairs.append(("SgTp", entry["type_code"]))
        new_sg.append(RawBlock(pairs))

    report_devices: list[dict[str, Any]] = []
    report_slot_devices: list[dict[str, Any]] = []
    for item in placements:
        symbol, device = item.symbol, item.device
        assert item.card is not None
        slot, materialised = _materialise_slot(target, item.card, item.address)
        new_root_dv = next(b for b in new_dv if b.get("H") == str(dv_map[_int_handle(device)]))
        new_root_dv.set("PrH", slot.get("H") or "")
        _set_children(slot, [dv_map[_int_handle(device)]])
        entry = {
            "name": item.name,
            "model": item.model,
            "symbol_handle": sm_map[_int_handle(symbol)],
            "device_handle": dv_map[_int_handle(device)],
            "slot_handle": int(slot.get("H") or "0"),
            "slot_materialised": materialised,
            "donor_symbol_handle": _int_handle(symbol),
            "donor_device_handle": _int_handle(device),
            "donor_address": donor_addresses[_int_handle(device)],
        }
        if item.family == "ethernet":
            report_devices.append({"ip_id": item.address, **entry})
        else:
            report_slot_devices.append(
                {"family": item.family, "address": item.address,
                 "card_symbol_handle": _int_handle(item.card.symbol), **entry}
            )
    _append_to_segment(target, "Dv", new_dv)
    for kind, items in new_records.items():
        _append_to_segment(target, kind, items)
    _append_to_segment(target, "Sm", new_sm)
    _append_to_segment(target, "Sg", new_sg)
    index = _Index(target)
    for entry in report_devices:
        assert card is not None
        _place_card_child(index, card, entry["symbol_handle"], entry["ip_id"])
    for entry in report_slot_devices:
        _place_card_child(index, cards[entry["family"]], entry["symbol_handle"], entry["address"])
    report_logic = []
    for root in logic:
        parent = index.sm[root.parent_handle]
        _set_children(parent, [*_children(parent), sm_map[root.donor_symbol_handle]])
        report_logic.append(
            {"donor_symbol_handle": root.donor_symbol_handle,
             "symbol_handle": sm_map[root.donor_symbol_handle],
             "parent_handle": root.parent_handle}
        )

    # A signal may keep drivers it already shares; it may not gain one from another donor signal, a pin binding or the target's own driver.
    sources: dict[int, set[tuple]] = {}
    for handle, block in zip(sm_handles, new_sm):
        donor_pins = dict(src.sm[handle].pairs)
        for key, value in block.pairs:
            if key.startswith("O") and PIN_RE.fullmatch(key):
                origin = (
                    ("pin", _int_handle(block), key)
                    if (_int_handle(block), key) in bound_pins
                    else ("donor", donor_pins[key])
                )
                sources.setdefault(int(value), set()).add(origin)
    names = {e["handle"]: e["name"] for e in created.values()}
    names.update({h: e["name"] for h, e in reused.items()})
    crowded = sorted(
        handle
        for handle, origins in sources.items()
        if handle in names
        and len(origins | ({("target",)} if target_drivers.get(handle, 0) else set())) > 1
        and not names[handle].startswith("//")
    )
    if crowded:
        raise DeviceTreeError("DT-SIGNAL-DRIVERS", f"signal(s) {crowded} would gain a second driver")

    report: dict[str, Any] = {
        "devices": report_devices,
        "logic": report_logic,
        "handle_maps": {
            "Sm": [[old, new] for old, new in sorted(sm_map.items())],
            "Dv": [[old, new] for old, new in sorted(dv_map.items())],
            **{
                kind: [[old, new] for old, new in sorted(m.items())]
                for kind, m in record_maps.items()
                if m or kind not in {"CED", "VTP"}
            },
        },
        "signals": {
            "created": [
                {"handle": e["handle"], "name": e["name"], "signal_type": _type_name(e["type_code"]),
                 "donor_handle": e["donor_handle"]}
                for e in sorted(created.values(), key=lambda item: item["handle"])
            ],
            "reused": [
                {"handle": e["handle"], "name": e["name"], "signal_type": _type_name(e["type_code"])}
                for _, e in sorted(reused.items())
            ],
            "reserved": reserved_map,
            "unbound_pins": sorted(unbound, key=lambda u: (u["symbol_handle"], u["pin"])),
        },
        "pin_bindings": applied_bindings,
        "dependencies": dependencies,
        "parents": {
            "card_symbol_handle": _int_handle(card.symbol) if card is not None else None,
            "logic_parent_handles": sorted({r.parent_handle for r in logic}),
        },
    }
    if slot_devices:
        report["slot_devices"] = report_slot_devices
        report["parents"]["slot_card_symbol_handles"] = sorted(
            {_int_handle(c.symbol) for f, c in cards.items() if f != "ethernet"}
        )
    if keep_driver_files:
        report["driver_files"] = sorted(
            {
                (kind, field, value)
                for kind, items in records.items()
                for record in items
                for field, value in record.pairs
                if field in FILE_DEPENDENCY_FIELDS
            }
        )
        report["driver_files"] = [
            {"record": kind, "field": field, "file": value} for kind, field, value in report["driver_files"]
        ]
    if symbol_comments is not None:
        report["symbol_comments"] = [
            {"donor_symbol_handle": handle, "symbol_handle": sm_map[handle],
             "before": src.sm[handle].get("Cmn1"), "after": comment}
            for handle, comment in sorted(comments.items())
        ]
    if panel_projects is not None:
        report["panel_projects"] = [
            {"vtp_handle": record_maps["VTP"][handle], "fields": dict(sorted(fields.items()))}
            for handle, fields in sorted(panel_files.items())
        ]
    if parameter_values is not None:
        report["module_parameters"] = [
            {"donor_symbol_handle": handle, "symbol_handle": sm_map[handle], "parameter": number,
             "before": src.sm[handle].get(f"P{number}"), "after": literal}
            for (handle, number), literal in sorted(parameters.items())
        ]
    if device_parameter_values is not None:
        report["device_parameters"] = [
            {"donor_symbol_handle": handle, "symbol_handle": sm_map[handle], "parameter": number,
             "before": src.sm[handle].get(f"P{number}"), "after": literal}
            for (handle, number), literal in sorted(device_parameters.items())
        ]
    return report


def _panel_project_files(
    records: Sequence[RawBlock],
    roots: Mapping[int, int],
    projects: Mapping[int, Mapping[str, str | None]] | None,
    keep: bool,
) -> dict[int, dict[str, str]]:
    """New file-field values per carried VTP, or a refusal for an unmapped donor path."""

    projects = dict(projects or {})
    owners = {roots.get(int(record.get("DvH") or "0")): record for record in records}
    unused = sorted(set(projects) - set(owners))
    if unused:
        raise DeviceTreeError("DT-PANEL-PROJECT-UNUSED", f"donor Sm H={unused[0]} carries no imported VTP record")
    out: dict[int, dict[str, str]] = {}
    for owner, record in owners.items():
        named = [field for field in VTP_FILE_FIELDS if record.get(field)]
        if owner in projects:
            mapping = projects[owner]
            if set(mapping) != set(VTP_FILE_FIELDS):
                raise DeviceTreeError("DT-PANEL-PROJECT", f"panel project for donor Sm H={owner} must give {VTP_FILE_FIELDS}")
            fields = {}
            for field in VTP_FILE_FIELDS:
                value = mapping[field]
                fields[field] = "" if value is None else _bounded_label(value, f"{field} path")
            out[_int_handle(record)] = fields
        elif named and not keep:
            raise DeviceTreeError(
                "DT-FILE-DEPENDENCY",
                f"donor VTP H={record.get('H')} names panel-project files ({', '.join(named)}) beside "
                "the donor; map them to target project paths (Smart Graphics requires an SGD file)",
            )
        fields = out.get(_int_handle(record), {})
        sgd_file = fields.get("SGDFile", record.get("SGDFile") or "")
        # Clearing the panel project leaves Smart Graphics dependent on its separate SGD file.
        if record.get("GuiExtType") == "1" and not sgd_file.strip():
            raise DeviceTreeError(
                "DT-PANEL-GRAPHICS-REQUIRED",
                f"donor Sm H={owner} retains Smart Graphics VTP H={record.get('H')}; "
                "map SGDFile to a target project .sgd file before importing; VTPFile may be cleared",
            )
    return out


def _owned_controls(src: "_Index", sm_handles: Sequence[int]) -> list[RawBlock]:
    imported = set(sm_handles)
    owned: list[RawBlock] = []
    for handle in sm_handles:
        ced = _ref(src.sm[handle], "CedH")
        if ced is None:
            continue
        record = src.ced.get(ced)
        if record is None or _ref(record, "SmH") != handle:
            raise DeviceTreeError("DT-SUBTREE-INCONSISTENT", f"donor Sm H={handle} CedH={ced} is unresolved")
        keys = [key for key, _ in record.pairs]
        unknown = sorted(set(keys) - CED_FIELDS)
        if unknown or len(keys) != len(set(keys)):
            raise DeviceTreeError(
                "DT-UNSUPPORTED-FIELD",
                f"donor CED H={ced} carries {unknown or 'a repeated field'}, which this import does not remap",
            )
        owned.append(record)
    for ced, record in src.ced.items():
        owner = _ref(record, "SmH")
        if owner in imported and _ref(src.sm[owner], "CedH") != ced:
            raise DeviceTreeError(
                "DT-SUBTREE-INCONSISTENT", f"donor CED H={ced} names Sm H={owner}, which does not name it back"
            )
    return sorted(owned, key=_int_handle)


def _checked_comments(
    src: "_Index", sm_set: set[int], device_roots: set[int], comments: Mapping[int, str] | None
) -> dict[int, str]:
    out: dict[int, str] = {}
    for handle, comment in (comments or {}).items():
        if handle not in sm_set:
            raise DeviceTreeError("DT-LABEL-OUTSIDE", f"donor Sm H={handle} is not imported")
        if handle in device_roots:
            raise DeviceTreeError("DT-LABEL-ROOT", f"donor Sm H={handle} is a device root; its comment is its name")
        if src.sm[handle].get("Cmn1") is None:
            raise DeviceTreeError("DT-LABEL-ABSENT", f"donor Sm H={handle} carries no comment to replace")
        out[handle] = _bounded_label(comment, "symbol comment")
    return out


def _checked_parameters(
    src: "_Index", sm_set: set[int], values: Mapping[tuple[int, int], str] | None, *, devices: bool = False
) -> dict[tuple[int, int], str]:
    out: dict[tuple[int, int], str] = {}
    for (handle, number), literal in (values or {}).items():
        if handle not in sm_set:
            raise DeviceTreeError("DT-PARAMETER-OUTSIDE", f"donor Sm H={handle} is not imported")
        block = src.sm[handle]
        if devices and block.get("DvH") is None:
            raise DeviceTreeError("DT-PARAMETER-UNSUPPORTED", f"donor Sm H={handle} is not a device symbol")
        if not devices and (block.get("SmC") not in {"155", "103"} or block.get("DvH") is not None):
            raise DeviceTreeError(
                "DT-PARAMETER-UNSUPPORTED",
                f"donor Sm H={handle} is not a logic SmC=155 module or SmC=103 SIMPL+ instance",
            )
        declared = block.get_int("mP")
        if not isinstance(number, int) or declared is None or not 1 <= number <= declared or block.get(f"P{number}") is None:
            raise DeviceTreeError("DT-PARAMETER-ABSENT", f"donor Sm H={handle} has no parameter P{number}")
        if (
            not isinstance(literal, str)
            or not literal
            or len(literal) > 512
            or any(character in literal for character in "\r\n\x00")
        ):
            raise DeviceTreeError("DT-PARAMETER-INVALID", f"P{number} of donor Sm H={handle} must be one bounded line")
        out[(handle, number)] = literal
    return out


def subtree_footprint(doc: RawDocument, roots: Sequence[int]) -> dict[str, Any]:
    """Count drivers and consumers on either side of the subtree boundary."""

    index = _Index(doc)
    symbols: list[int] = []
    for root in roots:
        if root not in index.sm:
            raise DeviceTreeError("DT-DONOR-LOGIC-MISSING", f"donor Sm H={root}")
        symbols.extend(_sm_closure(index, root))
    if len(set(symbols)) != len(symbols):
        raise DeviceTreeError("DT-SUBTREE-OVERLAP", "template roots overlap")
    # Reserved nodes map across programs by header role because their numeric handles can differ.
    reserved_roles = index.reserved_nodes()
    signals: dict[int, dict[str, Any]] = {}
    reserved: set[str] = set()
    inside = set(symbols)
    usage: dict[int, dict[str, int]] = {}
    for handle, block in index.sm.items():
        side = "inside" if handle in inside else "outside"
        for key, value in block.pairs:
            if PIN_RE.fullmatch(key) and value.isdigit():
                role = "drivers" if key[0] == "O" else "consumers"
                counts = usage.setdefault(int(value), {})
                counts[f"{role}_{side}"] = counts.get(f"{role}_{side}", 0) + 1
    for handle in sorted(symbols):
        for key, value in index.sm[handle].pairs:
            if not PIN_RE.fullmatch(key) or not value.isdigit():
                continue
            signal = int(value)
            if signal in reserved_roles and signal not in index.sg:
                reserved.add(reserved_roles[signal])
                continue
            block = index.sg.get(signal)
            if block is None:
                raise DeviceTreeError("DT-SIGNAL-DANGLING", f"donor signal handle {signal} is undeclared")
            code = block.get("SgTp") or ""
            if code not in SIGNAL_TYPE_CODES.values():
                raise DeviceTreeError("DT-SIGNAL-TYPE", f"donor Sg H={signal} has unsupported SgTp {code!r}")
            counts = usage.get(signal, {})
            signals[signal] = {
                "handle": signal,
                "name": block.get("Nm") or "",
                "signal_type": _type_name(code),
                **{
                    f"{role}_{side}": counts.get(f"{role}_{side}", 0)
                    for role in ("drivers", "consumers")
                    for side in ("inside", "outside")
                },
            }
    return {
        "symbols": sorted(symbols),
        "signals": [signals[h] for h in sorted(signals)],
        "reserved_roles": sorted(reserved),
    }


def _driver_counts(doc: RawDocument) -> dict[int, int]:
    counts: dict[int, int] = {}
    for block in doc.blocks:
        if block.obj_type == "Sm":
            for key, value in block.pairs:
                if key.startswith("O") and PIN_RE.fullmatch(key) and value.isdigit():
                    counts[int(value)] = counts.get(int(value), 0) + 1
    return counts


def _list_extents(block: RawBlock, direction: str) -> tuple[int, int, int] | None:
    """(digital, analog, serial) list sizes a symbol block declares for a direction."""

    get = block.get_int
    if direction == "I":
        first, second, total = get("n1I"), get("n2I") or 0, get("mI")
    else:
        first, total = get("n1O"), get("tO")
        second = get("n2O")
        if second is None:
            middle = get("mO")
            second = middle - first if middle is not None and first is not None else 0
    if first is None or total is None or second < 0 or first + second > total:
        return None
    return first, second, total - first - second


def pin_signal_type(index: "_Index", block: RawBlock, pin: str, *, cues=None) -> str:
    """Use the donor's wired type or the device list extents corroborated by the cue table."""

    evidence: set[str] = set()
    wired = block.get(pin)
    if wired is not None and wired.isdigit() and int(wired) in index.sg:
        evidence.add(index.sg[int(wired)].get("SgTp") or "")
    if block.get("DvH") is not None:
        extents = _list_extents(block, pin[0])
        from simplwin_catalog.device_cues import DeviceCueError, DeviceCues

        try:
            cue = (cues or DeviceCues()).get(block.get("SmC")) if extents is not None else None
        except DeviceCueError as exc:
            raise DeviceTreeError("DT-DEVICE-CUES", str(exc)) from exc
        if extents is not None and cue is not None:
            declared = (cue.get("nDigital", 0), cue.get("nAnalog", 0), cue.get("nSerial", 0))
            if all((ours == 0) == (theirs == 0) and ours <= theirs for ours, theirs in zip(extents, declared)):
                position = int(pin[1:])
                evidence.add(
                    "" if position <= extents[0] else "2" if position <= extents[0] + extents[1] else "4"
                )
    if len(evidence) != 1:
        raise DeviceTreeError(
            "DT-PIN-TYPE-UNKNOWN" if not evidence else "DT-PIN-TYPE-AMBIGUOUS",
            f"Sm H={block.get('H')} pin {pin} has no single established signal type",
        )
    return evidence.pop()


def _type_name(code: str) -> str:
    return next(name for name, value in SIGNAL_TYPE_CODES.items() if value == code)


def _bounded_label(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or any(character in value for character in "\r\n\x00")
    ):
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label} must be one bounded line")
    try:
        value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label} must be latin-1") from exc
    return value


def set_ethernet_ip_id(doc: RawDocument, current_ip_id: str, new_ip_id: str) -> dict[str, Any]:
    current = normalize_ip_id(current_ip_id)
    new = normalize_ip_id(new_ip_id)
    if current == new:
        raise DeviceTreeError("DT-IP-ID-UNCHANGED", f"device is already at IP-ID {new}")
    card = ethernet_card(doc)
    index = _Index(doc)
    old_slot, device, symbol = _device_at(index, card, current)
    _require_free_slot(card, new)
    panel = index.records["VTP"].get(_ref(device, "VtpH") or -1)
    if panel is not None and (panel.get("TSAddr") or current).upper() != current:
        raise DeviceTreeError(
            "DT-SUBTREE-INCONSISTENT", f"VTP H={panel.get('H')} TSAddr disagrees with IP-ID {current}"
        )
    slot, materialised = _materialise_slot(doc, card, new)
    _set_children(old_slot, [])
    _set_children(slot, [_int_handle(device)])
    device.set("PrH", slot.get("H") or "")
    device.set("Ad", new)
    if panel is not None and panel.get("TSAddr") is not None:
        panel.set("TSAddr", new)
    _place_card_child(_Index(doc), card, _int_handle(symbol), new)
    return {
        "device_handle": _int_handle(device),
        "symbol_handle": _int_handle(symbol),
        "card_symbol_handle": _int_handle(card.symbol),
        "model": symbol.get("Nm"),
        "name": device.get("Nm"),
        "from": {"ip_id": current, "slot_handle": _int_handle(old_slot)},
        "to": {"ip_id": new, "slot_handle": _int_handle(slot), "slot_materialised": materialised},
        **(
            {"panel_record_handle": _int_handle(panel)}
            if panel is not None and panel.get("TSAddr") is not None
            else {}
        ),
    }


def set_ethernet_address(doc: RawDocument, ip_id: str, current: str, address: str) -> dict[str, Any]:
    """Replace the ``IPA`` of the Et record owned by the device at ``ip_id``."""

    normalized = normalize_ip_id(ip_id)
    new = validate_address(address)
    card = ethernet_card(doc)
    index = _Index(doc)
    _, device, symbol = _device_at(index, card, normalized)
    record_handle = _ref(device, "EtH")
    record = index.records["Et"].get(record_handle) if record_handle is not None else None
    if record is None or record.get("DvH") != device.get("H"):
        raise DeviceTreeError("DT-ADDRESS-RECORD", f"device at IP-ID {normalized} owns no Et record")
    if record.get("IPA") is None:
        raise DeviceTreeError("DT-ADDRESS-RECORD", f"Et H={record_handle} carries no IPA field")
    if record.get("IPA") != current:
        raise DeviceTreeError("DT-ADDRESS-STALE", f"Et H={record_handle} address is not {current!r}")
    if current == new:
        raise DeviceTreeError("DT-ADDRESS-UNCHANGED", f"device at IP-ID {normalized} already uses {new!r}")
    record.set("IPA", new)
    return {
        "ip_id": normalized,
        "device_handle": _int_handle(device),
        "symbol_handle": _int_handle(symbol),
        "record_handle": record_handle,
        "from": current,
        "to": new,
    }


def ethernet_device_model(doc: RawDocument, ip_id: str) -> str:
    _, _, symbol = _device_at(_Index(doc), ethernet_card(doc), normalize_ip_id(ip_id))
    return symbol.get("Nm") or ""


def ethernet_devices(doc: RawDocument) -> list[dict[str, Any]]:
    card = ethernet_card(doc)
    index = _Index(doc)
    out = []
    for slot in card.slots:
        for _, address in _slot_entries(slot):
            if _slot_occupant(slot) is None:
                continue
            _, device, symbol = _device_at(index, card, address)
            record = index.records["Et"].get(_ref(device, "EtH") or -1)
            out.append(
                {
                    "ip_id": address,
                    "device_handle": _int_handle(device),
                    "symbol_handle": _int_handle(symbol),
                    "model": symbol.get("Nm"),
                    "name": device.get("Nm"),
                    "address": record.get("IPA") if record is not None else None,
                }
            )
    return sorted(out, key=lambda item: item["ip_id"])
