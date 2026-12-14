"""Network listings include relocated devices at their record positions and omit their stand-ins."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from .blocks import Block
from .flatten import Document, Instance
from .image import ImageBuildError
from .io_library import IoLibrary

NETWORK_TYPE_KEY = "NetworkType"
PARENT_KEY = "PrH"
# A device record's name is its slot label and address joined by this.
NAME_SEPARATOR = "-"
NAME_KEY = "Name"
FIRMWARE_KEY = "FirmwareName"
TREE_KEY = "DeviceTree"
CATEGORY_KEY = "Category"
DEVICE_HANDLE_KEY = "DvH"
HANDLE_KEY = "H"
ADDRESS_KEY = "Ad"
COMMENT_KEY = "Nm"
LOCATION_KEY = "Loc"
NETWORK_ADDRESS_OBJECT = "Et"
NETWORK_ADDRESS_KEY = "IPA"
# The network type whose devices take a network address, and the types the description lists.
ADDRESSED_TYPE = "1"
DESCRIBED_TYPES = frozenset({"1", "2"})
# The address a device without one of its own is listed with.
LOOPBACK = "127.0.0.1"
REPLAYED_NAME_UNDERIVED = "replayed-device-discovery-name-underived"
CONTROL_SYSTEM_DEVICE = "2"
ETHERNET_NETWORK = "1"
SLOT_CLASS_KEY = "SlC"
DEVICE_CODE_KEY = "DvC"
SHARED_ID_KEY = "SharedID"
FORMAT_KEY = "AddressFormat"
OCCUPIED_KEY = "Occupy"
LABEL_KEY = "Label"
# The label of a slot class that states none.
UNLABELLED = "Port"
# Device entries whose step the vendor writes by branches the route has not followed.
UNREAD_STEP_KEYS = ("IsHDBT", "RequiresOverrides")
UNREAD_STEP_MASTER = ("HDBTMaster", "1")

ADDRESS_SUFFIX = ".dip"
DESCRIPTION_SUFFIX = ".dsc"
CLOUD_SUFFIX = ".cloud"
DESCRIPTION_HEADER = "[DSC0003]"
ADDRESS_HEADER = "[IPTable]"
CLOUD_HEADER = "[LG_CLOUD_INFORMATION]"
NEWLINE = "\r\n"
# The cloud listing keeps this many characters of a device's library name.
CLOUD_TEXT_LENGTH = 48


@dataclass(frozen=True)
class NetworkDevice:
    record: int
    network: str
    # The address of the network slot the device's parent record holds.
    bus: int | None
    label: str
    address: str
    # The address of the slot block that holds the device; two devices may share one slot.
    slot_address: str
    category: str
    firmware: str
    location: str
    name: str
    comment: str
    kind: int
    network_address: str
    identity: int | None
    # Whether the network is one a top-level slot carries; only such devices have address-table and description rows.
    top: bool = True
    on_remote_processor: bool = False
    # A replayed device that sat in a hexadecimal bus slot.
    replayed_from_bus: bool = False
    # Such a device's path to its original place as the vendor's symbol listing writes it; None when a step is unread.
    path: str | None = None


def network_devices(document: Document, io: IoLibrary, devices: list[Instance], kinds: list[int]) -> list[NetworkDevice]:
    """The devices in network slots, in record order; ``kinds`` are their records' operation codes."""

    blocks = {block.get(HANDLE_KEY): block for block in document.devices}

    @cache
    def slot_positions(parent: Block) -> dict[str, int]:
        return {parent.get(f"C{index}"): index for index in parent.pin_numbers("C")[1] if index <= parent.number("mC")}

    def slot_position(device: Block | None) -> int | None:
        holder = blocks.get(device.get(PARENT_KEY)) if device is not None else None
        parent = blocks.get(holder.get(PARENT_KEY)) if holder is not None else None
        return slot_positions(parent).get(holder.get(HANDLE_KEY)) if parent is not None else None

    addresses = {
        block.get(DEVICE_HANDLE_KEY): block.get(NETWORK_ADDRESS_KEY)
        for block in document.device_settings.get(NETWORK_ADDRESS_OBJECT, ())
    }
    found = []
    for instance, kind in zip(devices, kinds):
        slot = instance.device.slot
        network = slot.get(NETWORK_TYPE_KEY) if slot is not None else None
        device = blocks.get(instance.block.get(DEVICE_HANDLE_KEY))
        above = instance.device.above
        holder = blocks.get(device.get(PARENT_KEY)) if device is not None else None
        # A device moved out of a slot with no network registers on the Ethernet it is replayed under.
        rehomed = (network is None and instance.device.moved and holder is not None
                   and holder.get(PARENT_KEY) != CONTROL_SYSTEM_DEVICE)
        if rehomed:
            network = ETHERNET_NETWORK
        if network is None or device is None or above is None or instance.device.stub:
            continue
        entry: Block | None = instance.device.entry
        tree = io.trees.get(_tree_code(entry.get(TREE_KEY))) if entry is not None else None
        hex_bus = slot.get("Transport") in {"Ethernet", "Cresnet"} and slot.get("AddressFormat") == "HEX"
        bus_position = slot_position(blocks.get(above.block.get(DEVICE_HANDLE_KEY))) if hex_bus else None
        position = slot_position(device) if hex_bus else None
        found.append(
            NetworkDevice(
                record=instance.device.index,
                network=network,
                bus=bus_position if bus_position is not None else above.device.address,
                top=above.device.parent == 0,
                on_remote_processor=above.device.slave_type > 0,
                label=instance.device.label if instance.device.label is not None else instance.path.rpartition(NAME_SEPARATOR)[0],
                address=device.get(ADDRESS_KEY) or "",
                slot_address=f"{position:02X}" if position is not None else ((holder and holder.get(ADDRESS_KEY)) or device.get(ADDRESS_KEY) or ""),
                category=(tree.get(CATEGORY_KEY) if tree is not None else None) or "",
                firmware=(entry.get(FIRMWARE_KEY) or entry.get("ProductInfoName") or "") if entry is not None else "",
                location=device.get(LOCATION_KEY) or "",
                name=(entry.get(NAME_KEY) if entry is not None else None) or "",
                comment=device.get(COMMENT_KEY) or "",
                kind=kind,
                network_address=addresses.get(device.get(HANDLE_KEY)) or LOOPBACK,
                identity=instance.device.identity,
                replayed_from_bus=instance.device.moved and (hex_bus or rehomed),
                path=listed_path(blocks, io, device) if instance.device.moved and (hex_bus or rehomed) else None,
            )
        )
    return sorted(found, key=lambda item: item.record)


def listed_path(blocks: dict, io: IoLibrary, device: Block) -> str | None:
    """The dot-joined steps from the device in the control system's slot down to ``device``, as the listing writes them."""

    steps = []
    current = device
    while True:
        holder = blocks.get(current.get(PARENT_KEY))
        owner = blocks.get(holder.get(PARENT_KEY)) if holder is not None else None
        entry = io.devices.get(current.number(DEVICE_CODE_KEY, -1))
        tag = _listed_label(io, entry) if entry is not None else None
        if owner is None or tag is None or len(steps) > 32:
            return None
        if any((entry.get(key) or "").lower() == "true" for key in UNREAD_STEP_KEYS) or entry.get(UNREAD_STEP_MASTER[0]) == UNREAD_STEP_MASTER[1]:
            return None
        slot = io.slots.get(holder.number(SLOT_CLASS_KEY, -1))
        if slot is None:
            return None
        if (slot.get(SHARED_ID_KEY) or "").lower() == "true":
            # A slot that shares its holder's ID is written with its own address and no colon.
            steps.append(f"{tag} {holder.get(ADDRESS_KEY) or ''}")
        else:
            place = next((index for index in owner.pin_numbers("C")[1] if index <= owner.number("mC") and owner.get(f"C{index}") == holder.get(HANDLE_KEY)), 0)
            steps.append(f"{tag} : {_place(place, (slot.get(FORMAT_KEY) or '').upper())}")
        if owner.get(HANDLE_KEY) == CONTROL_SYSTEM_DEVICE:
            return ".".join(reversed(steps))
        current = owner


def _listed_label(io: IoLibrary, entry: Block) -> str | None:
    """The label of the first slot class a device's entry lists: empty when it lists none."""

    first = entry.get(f"{OCCUPIED_KEY}1")
    if not first:
        return ""
    slot = io.slots_by_name.get(first)
    return (slot.get(LABEL_KEY) or UNLABELLED) if slot is not None else None


def _place(position: int, layout: str) -> str:
    """A slot's position among its holder's, in the notation its class's address format selects."""

    if layout == "ALPHA":
        return chr(position + 0x40)
    if layout == "HEX":
        return f"{position:02X}"
    if layout == "HEXM1":
        return f"{position - 1:02X}"
    return str(position)


def _tree_code(text: str | None) -> int | None:
    return abs(int(text)) if text is not None and text.removeprefix("-").isdigit() else None


def address_table(found: list[NetworkDevice]) -> bytes | None:
    lines = [ADDRESS_HEADER]
    position = 0
    for device in found:
        if device.network != ADDRESSED_TYPE or device.on_remote_processor or not device.top:
            continue
        if device.identity is None:
            raise ImageBuildError(f"IP-table registration ID unresolved at device record {device.record}")
        if 0 <= device.identity < 0x100:
            lines += [f"id{position}={device.address}", f"addr{position}={device.network_address}"]
            position += 1
    return _text(lines) if position else None


def caged_cards(document: Document, io: IoLibrary, devices: list[Instance], kinds: list[int]) -> list[tuple[int, str]]:
    """Description rows of cards replayed from a slot of the control system itself, named by their listed path."""

    blocks = {block.get(HANDLE_KEY): block for block in document.devices}
    rows = []
    for instance, kind in zip(devices, kinds):
        device = blocks.get(instance.block.get(DEVICE_HANDLE_KEY))
        holder = blocks.get(device.get(PARENT_KEY)) if device is not None else None
        slot = instance.device.slot
        if (not instance.device.moved or instance.device.stub or holder is None or holder.get(PARENT_KEY) != CONTROL_SYSTEM_DEVICE
                or (slot is not None and slot.get(NETWORK_TYPE_KEY) is not None)):
            continue
        entry = instance.device.entry
        path = listed_path(blocks, io, device)
        if path is None or entry is None:
            raise ImageBuildError(f"{REPLAYED_NAME_UNDERIVED}: device record {instance.device.index}")
        tree = io.trees.get(_tree_code(entry.get(TREE_KEY)))
        fields = ((tree.get(CATEGORY_KEY) if tree is not None else None) or "", entry.get(FIRMWARE_KEY) or entry.get("ProductInfoName") or "",
                  device.get(LOCATION_KEY) or "", entry.get(NAME_KEY) or "", str(kind))
        rows.append((instance.device.index, f"{path};{instance.device.index};" + ";".join(fields)))
    return rows


def description(found: list[NetworkDevice], caged: list[tuple[int, str]] = ()) -> bytes | None:
    rows = list(caged)
    for device in found:
        if device.top and device.network in DESCRIBED_TYPES:
            fields = (device.category, device.firmware, device.location, device.name, str(device.kind))
            if device.replayed_from_bus:
                # The vendor names such a row by the path to the device's original place.
                if device.path is None:
                    raise ImageBuildError(f"{REPLAYED_NAME_UNDERIVED}: device record {device.record}")
                rows.append((device.record, f"{device.path};{device.record};" + ";".join(fields)))
                continue
            rows.append((device.record, f"Slot : {device.bus}.{device.label} : {device.slot_address};{device.record};" + ";".join(fields)))
    rows.sort(key=lambda row: row[0])
    return _text([DESCRIPTION_HEADER] + [line for _, line in rows]) if rows else None


def cloud_listing(found: list[NetworkDevice]) -> bytes:
    lines = [CLOUD_HEADER, f"NumDevices={len(found)}"]
    for position, device in enumerate(found, 1):
        lines += [
            f"DeviceIndex{position}={device.record}",
            f"DeviceType{position}={device.network}",
            f"DeviceName{position}={device.name[:CLOUD_TEXT_LENGTH]}",
            f"DeviceComment{position}={device.comment[:CLOUD_TEXT_LENGTH]}",
        ]
    return _text(lines)


def _text(lines: list[str]) -> bytes:
    return (NEWLINE.join(lines) + NEWLINE).encode("latin-1", "replace")
