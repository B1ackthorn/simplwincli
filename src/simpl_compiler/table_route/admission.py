"""Aggregate structural refusals by cause without publishing source names."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from .flatten import CLASS_KEY, DISABLED_KEY, DISABLED_VALUE, FOLDER_CLASS, Document, _declared_nodes, _logic_roots
from .library import SymbolLibrary

DEVICE_SYMBOL_KEY = "SmH"
DEVICE_CODE_KEY = "DvC"
CHILD_COUNT_KEY = "mC"

NO_PROCESSOR = "no-processor"
DEVICE_TREE = "device-records-needed"
DEVICE_OUTSIDE_LOGIC = "device-symbol-outside-logic"
LOGIC_ROOT_NOT_FOLDER = "logic-root-not-a-folder"
NOT_AT_ALL = "not-the-bare-processor"
# The vendor names records by program-tree number; only a first-level folder of the logic tree is shown named that way.
TREE_HANDLE_SHAPE = "program-tree-handle-shape"
# A module's own signal belongs to a scope the program tree names; no archive shows how the signal table spells it.
TREE_NAME_IN_SIGNALS = "program-tree-name-in-signal-table"
SYMBOL_SUBJECT = "symbol "


@dataclass(frozen=True)
class Refusal:
    code: str
    count: int
    subject_sha256: str
    # What the cause is, in words that name no module, symbol or path; empty when the code says it all.
    cause: str = ""
    # Private oracle attribution. Product reports serialize only the digest and classified cause.
    details: tuple[str, ...] = ()
    missing_compile_references: tuple[str, ...] = ()
    incompatible_library: tuple[str, str] | None = None

    def to_dict(self) -> dict:
        found = {"code": self.code, "count": self.count, "subject_sha256": self.subject_sha256}
        if self.code == "module-missing" and self.details:
            found["missing_modules"] = list(self.details)
        if self.cause:
            found["cause"] = self.cause
        if self.incompatible_library:
            container, assembly = self.incompatible_library
            found["incompatible_library"] = {"container": container, "assembly": assembly}
        if self.missing_compile_references:
            found["missing_compile_references"] = list(self.missing_compile_references)
            found["remedy"] = ("Rerun simplwin setup with your original inputs and --extraction pointing to a "
                               "matching SPlsWork folder containing the named files, then adopt again with --installed.")
        return found


def refusal(code: str, subjects: list[str], cause: str = "", *, details: tuple[str, ...] = ()) -> Refusal:
    """One refusal for a cause: the subjects are digested sorted, so order never matters."""

    digest = sha256(b"simplwin.table-route-refusal/v1\x00" + code.encode("ascii"))
    for subject in sorted(subjects):
        digest.update(b"\x00" + subject.encode("utf-8"))
    return Refusal(code, len(subjects), digest.hexdigest(), cause, details)


def device_record_cause(code: str, subject: str) -> bool:
    """Whether a cause only says the program has device records, which a build that writes them does not refuse on."""

    return code == DEVICE_TREE or (code == DEVICE_OUTSIDE_LOGIC and subject.startswith(SYMBOL_SUBJECT))


def device_causes(document: Document, library: SymbolLibrary) -> list[tuple[str, str]]:
    """The vendor writes no device record for a bare processor."""

    causes: list[tuple[str, str]] = []
    if not document.devices:
        causes.append((NO_PROCESSOR, "none"))
    if len(document.devices) > 1:
        causes.append((DEVICE_TREE, f"blocks {len(document.devices)}"))
    for block in document.devices:
        if block.get(DEVICE_SYMBOL_KEY) is not None or block.number(CHILD_COUNT_KEY) > 0:
            causes.append((DEVICE_TREE, f"device {block.number('H', -1)}"))
        elif block.get(DEVICE_CODE_KEY) is None:
            causes.append((NOT_AT_ALL, f"device {block.number('H', -1)}"))
    logic = set(_logic_roots(document, library))

    def walk(handle: int) -> None:
        symbol = document.symbols[handle]
        definition = library.get(symbol.number("SmC", -1))
        if symbol.get(DISABLED_KEY) != DISABLED_VALUE and (
            definition is None or definition.get(CLASS_KEY) != FOLDER_CLASS
        ):
            causes.append((DEVICE_OUTSIDE_LOGIC, f"{SYMBOL_SUBJECT}{handle}"))
        for child in document.children(handle):
            walk(child)

    def is_folder(handle: int) -> bool:
        definition = library.get(document.symbols[handle].number("SmC", -1))
        return definition is not None and definition.get(CLASS_KEY) == FOLDER_CLASS

    for root in document.roots():
        if root in logic:
            # Every measured logic root is a folder; any other kind is outside what the route was proven on.
            if not is_folder(root):
                causes.append((LOGIC_ROOT_NOT_FOLDER, f"root {root}"))
            continue
        children = document.children(root)
        for child in children:
            walk(child)
        if not is_folder(root):
            block = document.symbols[root]
            definition = library.get(block.number("SmC", -1))
            # The converter omits an unattached logic leaf and its pins.
            if (not children and definition is not None and definition.get("ProgramTree") == "Logic"
                    and definition.get("DeviceCode") == "0" and library.generation_value(definition, "CompilerCode") is not None
                    and "DvH" not in block
                    and not _declared_nodes(document, library, root)
                    and not any(root in document.children(handle) for handle in document.symbols if handle != root)
                    and not any(device.number(DEVICE_SYMBOL_KEY, -1) == root for device in document.devices)):
                continue
            causes.append((DEVICE_OUTSIDE_LOGIC, f"root {root}"))
    return causes
