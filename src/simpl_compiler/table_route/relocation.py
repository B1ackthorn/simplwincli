"""Use device and symbol library roles to move device subtrees behind the logic records."""

from __future__ import annotations

from .blocks import Block

ROLE_KEY = "RelocationRole"
NETWORK_DEVICE_KEY = "NetDevice"
ETHERNET_DEVICE = "ethernet"
HDBT_MASTER_KEY = "HDBTMaster"
HDBT_MASTER = "1"
CHILDREN_KEY = "RelocateChildrenEx"
ENDPOINT_KEY = "IsDMEndPoint"
ROLELESS_KEYS = ("RelocateChildren", ENDPOINT_KEY)
HDBT_COUNT_KEY = "MaxHDBTDvcs"
HDBT_CHILD_KEY = "HdbtChild"

HDMI_MASTER = "hdmimaster"
HDMI_ENDPOINT = "hdmiendpoint"
HDBT_MASTER_ROLE = "hdbtmaster"
DM_INPUT_MASTER = "dminputmaster"
DM_OUTPUT_MASTER = "dmoutputmaster"
DM_ENDPOINT = "dmendpoint"
CARD_CAGE = "3seriescardcage"
CARD_SLAVE = "3seriescardslave"
DM_IO_MASTER = "dmiomaster"
DM_16BIT_ENDPOINT = "dm16bitendpoint"

# The relocation word holds what to do with the device in the four bits above its low six.
CATEGORY_SHIFT = 6
CATEGORY_MASK = 0xF

STUB = "stub"
ABSENT = "absent"
IN_PLACE = "in-place"
# Categories by what they do: a pin-less record in place, nothing in place, or the device as it is.
_ACTIONS = {0: STUB, 1: ABSENT, 3: ABSENT, 6: ABSENT, 5: IN_PLACE}
# A category that leaves a stub only for a 16-bit endpoint whose ID the library widens; otherwise it has no rule.
ENDPOINT_STUB_CATEGORY = 7
# A moved device is compiled as a device of the network device it registers with, whose parent type this is.
ETHERNET_PARENT_TYPE = 3
# The label of the slot classes that carry a display's control channel beneath an HDMI master.
CONTROL_SLOT_LABEL = "HDMI"

PROBLEM = "device-relocation-unqualified"


def roles(entry: Block | None) -> frozenset[str]:
    stated = entry.get(ROLE_KEY) if entry is not None else None
    return frozenset(item.strip().lower() for item in (stated or "").split(",") if item.strip())


def word(definition: Block | None) -> int:
    stated = definition.get(CHILDREN_KEY) if definition is not None else None
    try:
        return int(stated) if stated is not None else 0
    except ValueError:
        return 0


def is_endpoint(definition: Block | None) -> bool:
    stated = definition.get(ENDPOINT_KEY) if definition is not None else None
    return stated is not None and stated.strip() not in ("", "0")


def holds_address(entry: Block | None, device: Block | None) -> bool:
    if entry is None or device is None or (entry.get(HDBT_MASTER_KEY) or "").strip() != HDBT_MASTER:
        return False
    return any(device.number(f"{HDBT_CHILD_KEY}{place}", 0) > 0 for place in range(1, device.number(HDBT_COUNT_KEY, 0) + 1))


# The category of a card that sits in the control system itself when no relocation word decides.
CARD_IN_CONTROL_SYSTEM = 1


def category(own: frozenset[str], parent: frozenset[str], own_word: int, parent_word: int, holding: bool, top: bool = False) -> int | None:
    fallback = CARD_IN_CONTROL_SYSTEM if CARD_SLAVE in own and top else None
    found = parent_word if CARD_CAGE in parent else 0
    if not found and ((HDMI_MASTER in parent and HDMI_ENDPOINT in own) or HDMI_MASTER in own):
        found = own_word
    if not found and HDBT_MASTER_ROLE in own and holding:
        found = own_word
    if not found and DM_ENDPOINT in own and (DM_INPUT_MASTER in parent or DM_OUTPUT_MASTER in parent):
        found = own_word
    if not found and DM_16BIT_ENDPOINT in own and DM_IO_MASTER in parent:
        found = own_word
    if found <= 0:
        return fallback
    return (found >> CATEGORY_SHIFT) & CATEGORY_MASK


def action(found: int | None) -> str | None:
    """What a category does where the device sits; ``None`` for a category the route has no rule for."""

    return IN_PLACE if found is None else _ACTIONS.get(found)


def is_ethernet_device(entry: Block | None) -> bool:
    return entry is not None and (entry.get(NETWORK_DEVICE_KEY) or "").strip().lower() == ETHERNET_DEVICE
