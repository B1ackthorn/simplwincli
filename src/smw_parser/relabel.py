from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from simplwin_fsio import windows_cannot_store

from .device_tree import RESERVED_SLOT_NAMES, DeviceTreeError, _bounded_label, expand_handles, is_module_symbol
from .parse_smw import RawBlock, RawDocument

#: Header fields a relabel may replace: program file name, programmer, dealer, customer.
HEADER_FIELDS = ("PrNm", "PgmNm", "DlrNm", "CltNm")
SMART_OBJECT_CODE = "2942"
LABEL_FIELDS = {"Sm": ("Cmn1", "Nm"), "Dv": ("Nm",), "Hd": HEADER_FIELDS}

LABEL_BOUNDS = {
    ("Sm", "Cmn1"): 128,
    ("Dv", "Nm"): 80,
    **{("Hd", field): 64 for field in HEADER_FIELDS},
}
PROJECT_NAME_BOUND = 64

_FILE_NAME_FORBIDDEN = frozenset('\\/:*?"<>|')


@dataclass(frozen=True)
class LabelEdit:
    """``handle`` is None for the header."""

    kind: str
    handle: int | None
    field: str
    current: str
    new: str


@dataclass(frozen=True)
class SmartObjectProjectRename:
    symbol_handles: tuple[int, ...]
    current: str
    new: str


def set_labels(
    doc: RawDocument,
    labels: Sequence[LabelEdit],
    smart_object_projects: Sequence[SmartObjectProjectRename] = (),
) -> dict[str, Any]:
    if not labels and not smart_object_projects:
        raise DeviceTreeError("DT-EMPTY", "no labels")
    trial = copy.deepcopy(doc)
    _apply(trial, labels, smart_object_projects)
    return _apply(doc, labels, smart_object_projects)


def printable_label(value: object, label: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(not " " <= character <= "~" for character in value)
    ):
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label} must be 1-{maximum} printable ASCII characters")
    return value


def _apply(
    doc: RawDocument, labels: Sequence[LabelEdit], projects: Sequence[SmartObjectProjectRename]
) -> dict[str, Any]:
    index = _Blocks(doc)
    # A device whose symbol mirrors its name must keep both labels equal across a rename.
    mirrors_before = _mirrors(index)
    changed: list[dict[str, Any]] = []
    for edit in labels:
        block, label = _target(index, edit)
        value = _single(block, edit.field, label)
        if value != edit.current:
            raise DeviceTreeError("DT-LABEL-STALE", f"{label} is {value!r}, not {edit.current!r}")
        new = _checked_value(edit, value, label)
        block.set(edit.field, new)
        changed.append({"kind": edit.kind, "handle": edit.handle, "field": edit.field, "before": value, "after": new})
    renamed = [_rename_project(index, item) for item in projects]
    for item in renamed:
        changed.extend(
            {"kind": "Sm", "handle": entry["handle"], "field": "Nm", "before": entry["before"], "after": entry["after"]}
            for entry in item["symbols"]
        )
    _check_mirrors(index, mirrors_before)
    return {"labels": changed, "smart_object_projects": renamed}


class _Blocks:
    def __init__(self, doc: RawDocument) -> None:
        self.sm: dict[str, RawBlock] = {}
        self.dv: dict[str, RawBlock] = {}
        self.dv_handles: dict[str, RawBlock] = {}
        self.header: list[RawBlock] = []
        for block in doc.blocks:
            if block.obj_type == "Sm":
                self.sm.setdefault(block.get("H") or "", block)
            elif block.obj_type == "Dv":
                self.dv.setdefault(block.get("H") or "", block)
                try:
                    handles = expand_handles(block.get("H"))
                except DeviceTreeError:
                    handles = []
                for handle in handles:
                    self.dv_handles.setdefault(str(handle), block)
            elif block.obj_type == "Hd":
                self.header.append(block)
        self.ced = {block.get("H"): block for block in doc.blocks if block.obj_type == "CED"}
        self.vtp = {block.get("H"): block for block in doc.blocks if block.obj_type == "VTP"}
        self.db = {block.get("H"): block for block in doc.blocks if block.obj_type == "Db"}


def _target(index: _Blocks, edit: LabelEdit) -> tuple[RawBlock, str]:
    if edit.field not in LABEL_FIELDS.get(edit.kind, ()):
        raise DeviceTreeError("DT-LABEL-FIELD", f"{edit.kind}.{edit.field} is not a label field")
    if edit.kind == "Hd":
        if len(index.header) != 1:
            raise DeviceTreeError("DT-LABEL-HEADER", "the program does not carry exactly one Hd block")
        return index.header[0], f"Hd {edit.field}"
    label = f"{edit.kind} H={edit.handle} {edit.field}"
    table = index.sm if edit.kind == "Sm" else index.dv
    block = table.get(str(edit.handle))
    if block is None:
        raise DeviceTreeError("DT-LABEL-ABSENT", f"{edit.kind} H={edit.handle} does not exist")
    if edit.kind == "Sm" and edit.field == "Nm":
        if block.get("SmC") == SMART_OBJECT_CODE:
            raise DeviceTreeError(
                "DT-LABEL-SMART-OBJECT",
                f"{label}: a smart-object symbol's name changes only through a smart-object project rename",
            )
        kind = "module" if is_module_symbol(block) else "device" if block.get("DvH") is not None else "stock"
        raise DeviceTreeError("DT-LABEL-IMPLEMENTATION", f"{label}: Nm names the {kind} symbol's implementation")
    if edit.kind == "Dv":
        _require_user_device(index, block, label)
    return block, label


def _require_user_device(index: _Blocks, block: RawBlock, label: str) -> None:
    """Slot and processor names come from their family or model, even when they have name fields."""

    if block.get("DvF") == "Sl":
        raise DeviceTreeError("DT-LABEL-SLOT", f"{label}: a slot's name is its slot family")
    parent = index.dv_handles.get(block.get("PrH") or "")
    if parent is None:
        raise DeviceTreeError("DT-LABEL-DEVICE", f"{label}: a device with no parent device is the processor")
    if parent.get("DvF") != "Sl":
        raise DeviceTreeError("DT-LABEL-DEVICE", f"{label}: the device does not occupy a slot")
    if (parent.get("Nm") or "") in RESERVED_SLOT_NAMES:
        raise DeviceTreeError(
            "DT-LABEL-DEVICE", f"{label}: a device in a reserved {parent.get('Nm')} slot is built into its parent"
        )
    if block.get("SlC") is not None:
        raise DeviceTreeError(
            "DT-LABEL-DEVICE", f"{label}: a device with slot class {block.get('SlC')} is built into its parent"
        )
    record = index.db.get(block.get("DbH")) if block.get("DbH") is not None else None
    if block.get("CmH") is not None or (record is not None and record.get("DrF") is not None):
        raise DeviceTreeError("DT-LABEL-DEVICE", f"{label}: a port driver is named after its driver")


def _single(block: RawBlock, field: str, label: str) -> str:
    values = block.get_all(field)
    if len(values) != 1:
        raise DeviceTreeError("DT-LABEL-ABSENT", f"{label} is {'absent' if not values else 'repeated'}")
    return values[0]


def _checked_value(edit: LabelEdit, current: str, label: str) -> str:
    new = printable_label(edit.new, label, LABEL_BOUNDS[(edit.kind, edit.field)])
    if new == current:
        raise DeviceTreeError("DT-LABEL-UNCHANGED", f"{label} already is {new!r}")
    body, tail = _split_tail(new)
    if "\\" in body:
        raise DeviceTreeError("DT-LABEL-ESCAPE", f"{label}: backslash escaping inside a label is not supported")
    if tail != _split_tail(current)[1]:
        raise DeviceTreeError("DT-LABEL-ESCAPE", f"{label}: the trailing backslash run must stay as it is")
    if not body.strip():
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label} must not be blank")
    if edit.field == "PrNm":
        _require_program_file_name(body, label)
    return new


def _require_program_file_name(name: str, label: str) -> None:
    stem = name[:-4]
    if (
        not name.casefold().endswith(".smw")
        or any(character in _FILE_NAME_FORBIDDEN for character in name)
        or not stem.strip(". ")
        or name != name.strip()
        or stem.endswith((".", " "))
        or windows_cannot_store(name)
    ):
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label} must be a plain .smw file name")


def _split_tail(value: str) -> tuple[str, str]:
    body = value.rstrip("\\")
    return body, value[len(body):]


@dataclass(frozen=True)
class _SmartObject:
    handle: int
    block: RawBlock
    #: The owning panels' project identity (VTP project GUID and file), else None.
    project_key: tuple[str, str] | None
    #: ``<project>`` of ``<project>_<page>_<control>.ced``, else None.
    project: str | None


def _smart_objects(index: _Blocks) -> dict[int, _SmartObject]:
    out: dict[int, _SmartObject] = {}
    for handle, block in index.sm.items():
        if block.get("SmC") != SMART_OBJECT_CODE or not handle.isdigit():
            continue
        project = _parsed_project(index, block)
        out[int(handle)] = _SmartObject(int(handle), block, _owning_project(index, block), project)
    return out


def _owning_project(index: _Blocks, block: RawBlock) -> tuple[str, str] | None:
    owner = index.sm.get(block.get("PrH") or "")
    device = index.dv.get(owner.get("DvH") or "") if owner is not None else None
    if device is None or owner.get("H") != device.get("SmH"):
        return None
    record = index.vtp.get(device.get("VtpH")) if device.get("VtpH") is not None else None
    if record is None or record.get("DvH") != device.get("H"):
        return None
    guid, path = record.get("VtpGuid"), record.get("VTPFile")
    if not guid or not path:
        return None
    return guid.casefold(), path.casefold()


def _parsed_project(index: _Blocks, block: RawBlock) -> str | None:
    """Split ``Nm`` at its CED control name and an underscore-free page name."""

    record = _linked_control(index, block)
    control = record.get("SGControlName") if record is not None else None
    name = block.get("Nm") or ""
    suffix = f"_{control}.ced"
    if not control or not name.endswith(suffix):
        return None
    project, separator, page = name[: -len(suffix)].rpartition("_")
    return project if separator and project and page else None


def _linked_control(index: _Blocks, block: RawBlock) -> RawBlock | None:
    record = index.ced.get(block.get("CedH"))
    return record if record is not None and record.get("SmH") == block.get("H") else None


def _project_name(value: object, label: str) -> str:
    name = printable_label(value, label, PROJECT_NAME_BOUND)
    if not name.strip() or name != name.strip() or any(c in _FILE_NAME_FORBIDDEN for c in name):
        forbidden = "".join(sorted(_FILE_NAME_FORBIDDEN))
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label}: a project name is trimmed text without {forbidden}")
    return name


def _overlaps(name: str, item: _SmartObject) -> bool:
    a = name.casefold()
    if item.project is None:
        return (item.block.get("Nm") or "").casefold().startswith(a + "_")
    b = item.project.casefold()
    return a == b or b.startswith(a + "_") or a.startswith(b + "_")


def _rename_project(index: _Blocks, rename: SmartObjectProjectRename) -> dict[str, Any]:
    label = f"smart-object project {rename.current!r}"
    if not isinstance(rename.current, str) or not rename.current:
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label}: the current name must be given")
    new = _project_name(rename.new, f"{label} new name")
    if new == rename.current:
        raise DeviceTreeError("DT-LABEL-UNCHANGED", f"{label} is renamed to itself")
    if new.casefold() == rename.current.casefold():
        raise DeviceTreeError("DT-PANEL-COLLISION", f"{label}: {new!r} differs only in case")
    listed = set(rename.symbol_handles)
    if len(listed) != len(rename.symbol_handles):
        repeated = sorted(h for h in listed if rename.symbol_handles.count(h) > 1)
        raise DeviceTreeError("DT-LABEL-INVALID", f"{label}: Sm H={repeated[0]} is listed more than once")
    smart = _smart_objects(index)
    keys: set[tuple[str, str]] = set()
    for handle in rename.symbol_handles:
        item = smart.get(handle)
        if item is None:
            raise DeviceTreeError("DT-LABEL-SMART-OBJECT", f"{label}: Sm H={handle} is not a smart-object symbol")
        if _linked_control(index, item.block) is None:
            raise DeviceTreeError(
                "DT-SUBTREE-INCONSISTENT",
                f"{label}: smart-object Sm H={handle} CedH={item.block.get('CedH')} is not linked both ways",
            )
        if item.project_key is None:
            raise DeviceTreeError(
                "DT-PANEL-OWNER", f"{label}: Sm H={handle} is not owned by a panel with a panel-project record"
            )
        keys.add(item.project_key)
    members = {handle for handle, item in smart.items() if item.project_key in keys}
    for handle in sorted(members - listed):
        raise DeviceTreeError(
            "DT-PANEL-DANGLING",
            f"{label}: smart-object Sm H={handle} belongs to the same panel project and is not listed",
        )
    for handle in sorted(members):
        item = smart[handle]
        if item.project != rename.current:
            carries = (item.block.get("Nm") or "").startswith(rename.current + "_")
            code = "DT-PANEL-INCONSISTENT" if item.project is not None and carries else "DT-LABEL-STALE"
            raise DeviceTreeError(
                code, f"{label}: Sm H={handle} {item.block.get('Nm')!r} names project {item.project!r}"
            )
    for handle, item in sorted(smart.items()):
        if handle in members:
            continue
        for value, code, role in (
            (rename.current, "DT-PANEL-AMBIGUOUS", "the project name"),
            (new, "DT-PANEL-COLLISION", "the new name"),
        ):
            if _overlaps(value, item):
                raise DeviceTreeError(
                    code, f"{label}: Sm H={handle} {item.block.get('Nm')!r} of another project overlaps {role}"
                )
    symbols = []
    for handle in rename.symbol_handles:
        block = smart[handle].block
        before = _single(block, "Nm", f"{label} Sm H={handle} Nm")
        after = _bounded_label(new + before[len(rename.current):], f"{label} Sm H={handle} Nm")
        block.set("Nm", after)
        symbols.append({"handle": handle, "before": before, "after": after})
    return {"current": rename.current, "new": new, "symbols": symbols}


def _mirrors(index: _Blocks) -> dict[str, str]:
    """Device handle -> symbol handle, for every device whose symbol comment is its name."""

    out: dict[str, str] = {}
    for handle, device in index.dv.items():
        symbol = index.sm.get(device.get("SmH") or "")
        if symbol is None or symbol.get("DvH") != handle or len(symbol.get_all("Cmn1")) != 1:
            continue
        if _split_tail(symbol.get("Cmn1") or "")[0] == device.get("Nm"):
            out[handle] = symbol.get("H") or ""
    return out


def _check_mirrors(index: _Blocks, before: Mapping[str, str]) -> None:
    for device, symbol in sorted(before.items()):
        name = index.dv[device].get("Nm")
        comment = _split_tail(index.sm[symbol].get("Cmn1") or "")[0]
        if comment != name:
            raise DeviceTreeError(
                "DT-LABEL-MIRROR",
                f"Dv H={device} name {name!r} and its Sm H={symbol} comment {comment!r} would disagree",
            )
