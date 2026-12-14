"""The IDE auto-update device tree, emitted before the program converter runs."""

from collections import defaultdict
from xml.sax.saxutils import escape

from .flatten import Document
from .io_library import IoLibrary

NETWORKS = {"cresnet": "Cresnet", "ethernet": "Ethernet", "rf": "RF"}


def _node(tag, attributes, children, depth):
    indent = "   " * depth
    opening = indent + "<" + tag
    for name, value in attributes:
        if value:
            if not value.isascii() or not value.isprintable():
                raise ValueError("unqualified auto-update XML attribute encoding")
            encoded = escape(value, {chr(34): "&quot;"})
            opening += f' {name}="{encoded}"'
    if not children:
        return [opening + "/>"]
    return [opening + ">", *children, f"{indent}</{tag}>"]


def manifest(document: Document, io: IoLibrary) -> bytes:
    devices = {d.get("H"): d for d in document.devices}
    under = defaultdict(list)
    for device in devices.values():
        under[device.get("PrH")].append(device)
    rack = devices.get("2")
    if rack is None:
        raise ValueError("auto-update manifest lacks a control system")
    active = set()

    def render(device, depth, *, root=False):
        handle = device.get("H")
        if handle in active or depth > 64:
            raise ValueError("auto-update device hierarchy is cyclic or too deep")
        symbol = document.symbols.get(device.number("SmH"))
        if symbol is not None and symbol.get("OpF") == "0":
            return []
        entry = io.devices.get(device.number("DvC"))
        model = entry.get("FirmwareName") if entry is not None else None
        if not model:
            if root:
                raise ValueError("auto-update manifest lacks installed control-system firmware identity")
            return []
        active.add(handle)
        children = []
        transports = {}
        for holder in under[handle]:
            slot = io.slots.get(holder.number("SlC"))
            transport = slot.get("Transport", "") if slot else ""
            if not root and transport.casefold() in NETWORKS:
                label = NETWORKS[transport.casefold()]
                group = transports.setdefault(label, [])
                for child in under[holder.get("H")]:
                    group.extend(render(child, depth + 2))
                continue
            for child in under[holder.get("H")]:
                subentry = io.devices.get(child.number("DvC"))
                subnet = subentry.get("SubNetType", "").casefold() if subentry else ""
                if subnet in NETWORKS:
                    contents = []
                    for slot in under[child.get("H")]:
                        for member in under[slot.get("H")]:
                            contents.extend(render(member, depth + 2))
                    children.extend(_node("Network", [("Type", NETWORKS[subnet]), ("Id", holder.get("Ad"))],
                                          contents, depth + 1))
                elif subnet:
                    raise ValueError("unsupported auto-update subnet type")
        for label, lines in transports.items():
            children.extend(_node("Network", [("Type", label)], lines, depth + 1))
        active.remove(handle)
        name = device.get("Nm")
        attributes = [("Model", model)]
        if not root:
            attributes.append(("DeviceId", device.get("Ad")))
        attributes.append(("Name", name if name != model else ""))
        return _node("Device", attributes, children, depth)

    return ("\r\n".join(render(rack, 0, root=True)) + "\r\n").encode("ascii")
