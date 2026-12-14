from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PureWindowsPath
import re

if __package__:
    from .lint_findings import Finding
    from .parse_smw import RawDocument, SmwResourceLimitError, _MAX_BLOCKS
    from .roundtrip_lint import _ranges
else:
    from lint_findings import Finding
    from parse_smw import RawDocument, SmwResourceLimitError, _MAX_BLOCKS
    from roundtrip_lint import _ranges


@dataclass
class IntegrityFinding(Finding):
    ide_severity: int = 3


@dataclass(frozen=True)
class IntegrityLibrary:
    symbols: Mapping
    devices: Mapping
    slots: Mapping


_DEVICE_LINKS = (
    ("SmH", "Sm", "Device Symbol", "symbol handle"),
    ("CmH", "Cm", "COM Port Info", "COM Port Info"),
    ("DbH", "Db", "Database Info", "Database Info"),
    ("UiH", "Ui", "VTPro lnked project info", "VTPro linked project info"),
    ("CsH", "Cs", "Connection Sheet", "Connection Sheet"),
    ("EtH", "Et", "Ethernet info", "Ethernet info handle"),
)
_UPLOAD_LINKS = (
    ("SerUpl", "SrU", "Serial Upload info"),
    ("EthUpl", "EtU", "Ethernet Upload info"),
    ("NetUpl", "CrU", "Cresnet Upload info"),
)
_DEVICE_OWNERS = {
    "Ui": "A User Interface object", "Db": "A Database object",
    "Cm": "Communication port object", "Cs": "connection sheet",
    "SrU": "Serial Upload Info", "CrU": "Cresnet Upload Info", "EtU": "Ethernet Upload Info",
}
_CHILD = re.compile(r"C([1-9][0-9]{0,9})\Z")
_PIN = re.compile(r"([IO])([1-9][0-9]{0,9})\Z")


def _finding(row, rule, text, severity=3):
    handle, index, block = row
    level = {1: "INFO", 2: "WARN", 3: "ERROR", 4: "ERROR"}[severity]
    return IntegrityFinding(level, "integrity." + rule,
                            text, index, block.obj_type, str(handle), severity)


def _records(doc):
    records = defaultdict(dict)
    count = 0
    for index, block in enumerate(doc.blocks):
        kind = block.obj_type
        if kind == "Dv":
            ranges = _ranges(block.get("H") or "") or []
        else:
            handle = block.get_int("H")
            if handle is None or handle <= 0:
                continue
            ranges = [(handle, handle)]
        for low, high in ranges:
            count += high - low + 1
            if count > _MAX_BLOCKS:
                raise SmwResourceLimitError("integrity check exceeds the logical record limit")
            for handle in range(low, high + 1):
                records[kind][handle] = (handle, index, block)
    return records


def _children(block):
    """The loader appends positive child handles in numbered-key order."""
    bound = block.get_int("mC") or 0
    children = {}
    for key, value in block.pairs:
        match = _CHILD.fullmatch(key)
        if match and int(match[1]) <= bound and value.isascii() and value.isdecimal() and len(value) <= 10:
            children.setdefault(int(match[1]), int(value))
    return [children[index] for index in sorted(children) if children[index] > 0]


def _source(block):
    name = block.get("TioFile")
    return f" Original data source is: [{name} : {block.get('DvVr') or ''}]." if name else ""


def _devices(records, library):
    devices = records["Dv"]
    maximum = max(devices, default=0)
    child_lists = {}
    for _, index, block in devices.values():
        if index not in child_lists:
            child_lists[index] = _children(block)
    children = {index: set(handles) for index, handles in child_lists.items()}
    for h, index, b in sorted(devices.values()):
        row = (h, index, b)
        name = b.get("Nm") or "Unknown"
        prefix = f"Program data integrity: Device [{name}] at handle [{h}]"
        code = b.get_int("DvC") or 0
        slot = b.get("DvF") == "Sl"
        parent = b.get_int("PrH") or 0
        # The loader discards these retired device classes if their parent link is broken.
        retired = code in (424, 1580, 4838, 5949)
        if parent > 1 and parent not in devices and not retired:
            parent_prefix = prefix if parent > maximum else f"Program data integrity: Device [{b.get('Nm') or ''}] at handle [{h}]"
            yield _finding(row, "device_parent", f"{parent_prefix} is linked to a slot at handle [{parent}] that does not exist."
                           " Try to replace this device with itself or,  Contact Crestron.")
        elif parent in devices and h not in children.get(devices[parent][1], ()) and not retired and code != 356:
            source = _source(devices[parent][2])
            yield _finding(row, "device_backlink", f"{prefix} is not linked its slot at handle [{parent}].{source} Contact Crestron.")
        for child in child_lists[index]:
            if child not in devices:
                yield _finding(row, "device_child", f"{prefix} is linked to child at handle [{child}] that does not exist."
                               " Try to replace this device with itself or, Contact Crestron.")
        if library is not None and code > 0 and code not in (library.slots if slot else library.devices):
            yield _finding(row, "device_code", f"{prefix} is linked to device library code [{code}] that does not exist."
                           f"{_source(b)} Try to reinstall the latest Device Database or Contact Crestron.")
        for key, kind, label, slot_label in _DEVICE_LINKS:
            target = b.get_int(key) or 0
            if target <= 0:
                continue
            if slot:
                linked = records[kind].get(target)
                origin = _source(linked[2]) if key == "SmH" and linked else ""
                yield _missing_data(row, slot_label, target, origin)
            elif target not in records[kind]:
                if key == "EtH":
                    if library is None:
                        continue
                    entry = library.devices.get(code)
                    if entry and (entry.get("IsHDBT") or "").lower() == "true":
                        continue
                yield _finding(row, "device_item", f"{prefix} is linked to a [{label}] item at handle [{target}]"
                               " that does not exist. Contact Crestron.")
        for key, label in (("SbH", "subsystem handle"), ("Sb2H", "subsystem2 handle")):
            target = b.get_int(key) or 0
            if slot and target > 0:
                yield _missing_data(row, label, target)
        for key, kind, label in _UPLOAD_LINKS:
            target = b.get_int(key) or 0
            if target <= 0:
                continue
            if slot:
                yield _finding(row, "slot_upload", f"Program data integrity: slot {h} is linked to {label} handle {target}."
                               " If you re-save the program this data will be lost but the program will still function", 2)
            elif target not in records[kind]:
                yield _finding(row, "device_upload", f"Program data integrity: device {h} is linked to {label} {target}"
                               " that does not exist. If you re-save the program this data will be lost but the function will still function.", 2)


def _missing_data(row, field, target, origin=""):
    h, _, block = row
    kind = "Device" if block.obj_type == "Dv" else "Symbol"
    return _finding(row, kind.lower() + "_data", f"Program data integrity: {kind} instance at handle [{h}]"
                    f" is missing data [{field} : {target}].{origin} Contact Crestron.")


def _logic_name(handle, symbols, orders):
    parts = []
    seen = set()
    while handle in symbols and handle not in seen:
        seen.add(handle)
        block = symbols[handle][2]
        parent = block.get_int("PrH") or 0
        if parent not in symbols:
            if not parts:
                parts.append("0")
            break
        position = orders[parent].get(handle, -1)
        parts.append(str(position))
        if position <= 0:
            break
        handle = parent
    return "S-" + ".".join(reversed(parts))


def _symbols(records, library):
    symbols = records["Sm"]
    child_lists = {h: _children(b) for h, _, b in symbols.values()}
    orders = {}
    for handle, children in child_lists.items():
        order = {}
        for index, child in enumerate(children, 1):
            order.setdefault(child, index)
        orders[handle] = order
    for row in sorted(symbols.values()):
        h, _, b = row
        name = b.get("Nm") or "Unknown"
        parent = b.get_int("PrH") or 0
        if parent > 0 and parent not in symbols:
            yield _finding(row, "symbol_parent", f"Program data integrity: Symbol instance at handle [{h}]"
                           f" is linked to a parent with a handle [{parent}] that does not exist. Contact Crestron.")
        elif parent > 0 and h not in orders[parent]:
            child_lists[parent].append(h)
            orders[parent][h] = len(child_lists[parent])
            parent_name = _logic_name(parent, symbols, orders)
            child_name = _logic_name(h, symbols, orders)
            yield _finding(row, "symbol_backlink", f"Link from symbol [{parent_name}] to symbol [{child_name}] was missing."
                           "  An attempt to re-connect was made.  Please verify the validity of this attempt.", 2)
        for child in child_lists[h]:
            if child not in symbols:
                yield _finding(row, "symbol_child", f"Program data integrity: Symbol [{name}] at handle [{h}]"
                               f" is linked to child at handle [{child}] that does not exist. Contact Crestron.")
        code = b.get_int("SmC")
        if library is not None and code is not None and code not in library.symbols:
            yield _finding(row, "symbol_code", f"Program data integrity: Symbol [{name}] at handle [{h}]"
                           f" is linked to symbol library code {code} that does not exist.{_source(b)}"
                           " Try to reinstall the latest Device and Crestron Databases or Contact Crestron.")
        device = b.get_int("DvH") or 0
        if device > 0 and device not in records["Dv"]:
            yield _missing_data(row, "device", device)


def _signals(records, doc):
    reserved = {b.get_int(key) for b in doc.of_type("Hd") for key in ("S0Nd", "S1Nd", "SLNd")}
    known = set(records["Sg"]) | {v for v in reserved if v is not None}
    maximum = max(known, default=0)
    holes = {}
    for row in sorted(records["Sm"].values()):
        b = row[2]
        bounds = {"I": b.get_int("mI") or 0, "O": b.get_int("tO") or b.get_int("mO") or 0}
        for key, value in b.pairs:
            match = _PIN.fullmatch(key)
            if not match or int(match[2]) > bounds[match[1]]:
                continue
            if not value.isascii() or not value.isdecimal() or len(value) > 10:
                continue
            signal = int(value)
            if signal > maximum:
                yield _missing_data(row, "signal", signal)
            elif signal > 0 and signal not in known:
                holes.setdefault(signal, row)
    for signal, row in sorted(holes.items()):
        if signal in (1, 2, 3):
            yield _finding(row, "undefined_signal", f"Program data integrity: An undefined signal [handle {signal}]"
                           " is connected to a symbol. Contact Crestron.")
            continue
        yield _finding(row, "signal_recreated", f"Program had a data integrity because it could not find signal [{signal}]."
                       f"  SIMPL created a signal in  it's place and name it [SIMPL_ADDED_SIG_{signal}]"
                       " but was not able to give this signal a type.", 2)


def _fusion_guids(records, doc, library):
    header = next(doc.of_type("Hd"), None)
    target = header.get_int("TargetFusionProcessor") if header else None
    if not target or library is None:
        return
    system = next((b for b in doc.of_type("FusionGUID") if b.get_int("Code") == target), None)
    if system is None:
        return
    stored = {}
    for key, value in system.pairs:
        if re.fullmatch(r"SH[1-9][0-9]{0,9}", key):
            stored.setdefault(value, system.get("GUID" + key[2:]) or "")
    for row in sorted(records["Sm"].values()):
        handle, _, block = row
        definition = library.symbols.get(block.get_int("SmC"))
        if definition is None:
            continue
        slots = [int(key[11:]) for key, value in definition.pairs
                 if re.fullmatch(r"ParamIsGuid[1-9][0-9]{0,9}", key) and value.lower() == "true"]
        if slots:
            value = block.get(f"P{min(slots)}") or ""
            if str(handle) not in stored or stored[str(handle)].lower() != value.lower():
                yield _finding(row, "fusion_guid", f"Program should be ReSynced and saved. Program data integrity: symbol [{handle}]"
                               f" has a GUID parameter which is different from the stored in the Target Fusion Processor [{target}].", 2)


def _dsp_resync(records):
    empty = {b.get_int("DsjH") for _, _, b in records["Resync"].values()
             if not any(
                 b.get(key) is not None for key in ("SmplCInputCue1", "SmplCOutputCue1"))}
    for row in sorted(records["DSJ"].values()):
        if row[0] in empty:
            name = PureWindowsPath(row[2].get("DsjFile") or "").stem
            yield _finding(row, "dsp_resync", f"Extra DSP Extender data was found for DSP Extener [{name}]."
                           "  Thi data has been cleaned up and no action is required. ", 1)


def lint_integrity(doc: RawDocument, library: IntegrityLibrary | None = None) -> list[IntegrityFinding]:
    records = _records(doc)
    findings = list(_devices(records, library))
    findings.extend(_symbols(records, library))
    findings.extend(_signals(records, doc))
    for kind, label in _DEVICE_OWNERS.items():
        for row in sorted(records[kind].values()):
            target = row[2].get_int("DvH")
            if target is not None and target not in records["Dv"]:
                findings.append(_finding(row, "object_device", f"Program data integrity: {label} [{row[0]}]"
                                         f" is linked to Device instance at handle [{target}] that does not exist. Contact Crestron."))
    for row in sorted(records["CED"].values()):
        target = row[2].get_int("SmH")
        if target not in (None, -1) and target not in records["Sm"]:
            findings.append(_finding(row, "smart_object_symbol", f"Program data integrity: Smart Object {row[0]}"
                                     f" is linked to symbol {target} that does not exist. Contact Crestron.", 4))
    findings.extend(_fusion_guids(records, doc, library))
    findings.extend(_dsp_resync(records))
    return findings


def require_integrity(source: bytes | RawDocument, *, allow_integrity_errors: bool = False,
                      library: IntegrityLibrary | None = None) -> None:
    if type(allow_integrity_errors) is not bool:
        raise ValueError("allow_integrity_errors must be a boolean")
    doc = source if isinstance(source, RawDocument) else RawDocument.parse_bytes(source)
    if library is None:
        ethernet = {b.get_int("H") for b in doc.of_type("Et")}
        for device in doc.of_type("Dv"):
            link = device.get_int("EtH") or 0
            if device.get("DvF") != "Sl" and link > 0 and link not in ethernet:
                raise ValueError("checking a missing Ethernet record requires the locked device table for its HDBT status")
    for item in lint_integrity(doc, library):
        if item.ide_severity >= 4 or (item.ide_severity == 3 and not allow_integrity_errors):
            remedy = " To build with this finding, use --allow-integrity-errors." if item.ide_severity == 3 else ""
            raise ValueError(f"{item.rule} (IDE severity {item.ide_severity}): {item.message}{remedy}")


class IntegrityGate:
    """Keep the last checked immutable source when a build publishes several copies."""

    def __init__(self, library: IntegrityLibrary | None = None, *, allow_integrity_errors: bool = False):
        self._library = library
        self._allow = allow_integrity_errors
        self._checked: bytes | None = None

    def check(self, source: bytes) -> None:
        if source != self._checked:
            self.parse_checked(source)

    def parse_checked(self, source: bytes) -> RawDocument:
        document = RawDocument.parse_bytes(source)
        require_integrity(document, library=self._library, allow_integrity_errors=self._allow)
        self._checked = source
        return document
