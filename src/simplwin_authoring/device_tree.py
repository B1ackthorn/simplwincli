from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from hashlib import sha256
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from simpl_compiler.encoder_support import (
    ENCODER_PROFILE,
    validate_constant_literal,
    validate_duration_literal,
)
from simpl_compiler.splus_expectation import RESERVED_ROOT_HANDLES
from simpl_compiler.table_route import TABLE_SNAPSHOT_ROLE
from simpl_compiler.splus_ush import UshError, parse_ush
from simplwin_catalog.device_cues import DeviceCues
from simplwin_assets import canonical_json
from simplwin_catalog import CatalogResolver
from simplwin_catalog.construction import ConstructionError, LockedLibraryResolver
from simplwin_catalog.device_construction import DeviceConstructionError
from simplwin_catalog.device_symbols import (
    DeviceSymbolCatalogError,
    DeviceSymbolCatalogResolver,
    DeviceSymbolEntry,
    DeviceSymbolParameter,
)
from simplwin_catalog.stock_symbols import (
    StockSymbolCatalogError,
    StockSymbolCatalogResolver,
    StockSymbolEntryV2,
)
from simplwin_artifact.build_generation import (
    DATABASE_AXES,
    BuildGenerationError,
    block_release_declarations,
    malformed_block_versions,
    program_database_requirements,
    release_key,
)
from simplwin_catalog.catalog import authoritative_source_name
from simplwin_project import load_locked_project
from smw_parser.device_removal import RemovalRoot, remove_subtrees
from smw_parser.device_tree import (
    SIGNAL_TYPE_CODES,
    SLOT_FAMILIES,
    DeviceTreeError,
    EthernetDeviceRoot,
    LogicRoot,
    PinBinding,
    RECORD_FIELDS,
    SlotDeviceRoot,
    _Index,
    ethernet_device_model,
    import_subtrees,
    is_device_slot,
    is_module_symbol,
    pin_signal_type,
    set_ethernet_address,
    set_ethernet_ip_id,
)
from smw_parser.pin_edit import PinEdit, add_signal, edit_pins, refuse_second_driver, resolve_signal
from smw_parser.relabel import LabelEdit, SmartObjectProjectRename, set_labels
from smw_parser.lint_smw import lint
from smw_parser.parse_smw import PIN_RE, Program, RawBlock, RawDocument
from smw_parser.roundtrip_lint import RoundtripError, require_splus_filenames
from smw_parser.semantic_ir import SemanticIRError, SemanticProgramIR

from .contracts import (
    EDIT_PLAN_SCHEMA_V14,
    EDIT_PLAN_SCHEMA_V15,
    EDIT_PLAN_SCHEMA_V16,
    EDIT_PLAN_SCHEMA_V17,
    EDIT_PLAN_SCHEMA_V18,
    EDIT_PLAN_SCHEMA_V19,
    EDIT_PLAN_SCHEMA_V20,
    EDIT_RESULT_SCHEMA_V14,
    EDIT_RESULT_SCHEMA_V15,
    EDIT_RESULT_SCHEMA_V16,
    EDIT_RESULT_SCHEMA_V17,
    EDIT_RESULT_SCHEMA_V18,
    EDIT_RESULT_SCHEMA_V19,
    EDIT_RESULT_SCHEMA_V20,
    AuthoringContractError,
    DeviceParameterChangeV17,
    EditDeviceParameterOperationV17,
    EditPinsOperationV16,
    EditPlanV14,
    EditPlanV15,
    EditPlanV16,
    EditPlanV17,
    EditPlanV18,
    EditPlanV19,
    EditPlanV20,
    InsertDeviceOperationV20,
    InsertLibraryComponentOperationV19,
    NormalizeIrOperationV19,
    InsertStockSymbolOperationV17,
    RemoveSubtreesOperationV16,
    ImportedModuleParameterV15,
    ImportSubtreesOperationV14,
    SetEthernetAddressOperationV14,
    SetEthernetIpIdOperationV14,
    SetLabelsOperationV18,
    _load_edit_plan_document,
)
from .engine import (
    AuthoringError,
    EditOutcome,
    _append_parent_child,
    _insert_after_type,
    _load_locked_source,
    _stock_symbol_block_v3,
    _PreparedCandidate,
    _analyze_candidate,
    _publish_new_file,
    _raw_block_identity,
    _semantic_report,
    _validate_editable_document,
)
from .module_pin import (
    ModulePinContractError,
    module_query_identity,
    resolve_locked_module_interface,
    select_module_pin,
    validate_module_instance_carriage,
)
from .parameter_domains import (
    RESERVED_MODULE_PARAMETER_REFERENCE_CUE,
    ParameterDomainError,
    decode_domain_literal,
    encode_byte_sequence,
    parse_new_byte_sequence,
)
from .semantic import compute_semantic_delta

MAX_DONOR_PROGRAMS = 16
MAX_DONOR_BYTES = 64 * 1024 * 1024
_COPYING_OPERATIONS = frozenset({"import-subtrees", "insert-device"})
PROVIDERS = ("native", "ide")
_C_KEY = re.compile(r"C[1-9][0-9]*")


@dataclass(frozen=True)
class _Donor:
    sha256: str
    size: int
    document: RawDocument


@dataclass(frozen=True)
class _DeviceTreeTransaction:
    prepared: _PreparedCandidate
    donors: tuple[dict[str, Any], ...]
    raw_ledger: Mapping[str, Any]
    lint: Mapping[str, Any]
    warnings: tuple[dict[str, Any], ...] = ()
    deferred: str | None = None


def load_donor_programs(paths: Sequence[str | Path]) -> dict[str, _Donor]:
    """Read each named donor once, keyed by content digest."""

    if len(paths) > MAX_DONOR_PROGRAMS:
        raise AuthoringError(f"at most {MAX_DONOR_PROGRAMS} donor programs")
    donors: dict[str, _Donor] = {}
    for raw in paths:
        path = Path(raw).expanduser().absolute()
        if path.is_symlink() or not path.is_file() or path.suffix.casefold() != ".smw":
            raise AuthoringError("donor program must be a regular non-symlink .smw file")
        if path.stat().st_size > MAX_DONOR_BYTES:
            raise AuthoringError("donor program exceeds the size bound")
        data = path.read_bytes()
        try:
            document = RawDocument.parse_bytes(data, label=path.name)
        except ValueError as exc:
            raise AuthoringError(f"donor program is not a strict SMW: {exc}") from exc
        if document.lossy or document.to_bytes() != data:
            raise AuthoringError("donor program does not pass byte-faithful round trip")
        digest = sha256(data).hexdigest()
        donors.setdefault(digest, _Donor(digest, len(data), document))
    return donors


def _lint_profile(document: RawDocument) -> dict[str, dict[str, int]]:
    profile: dict[str, Counter[str]] = {"ERROR": Counter(), "WARN": Counter()}
    for finding in lint(document):
        if finding.severity in profile:
            profile[finding.severity][finding.rule] += 1
    return {severity: dict(sorted(counts.items())) for severity, counts in profile.items()}


def _pairs_diff(before: Sequence[tuple[str, str]], after: Sequence[tuple[str, str]]) -> list[str]:
    old, new = dict(before), dict(after)
    return sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))


def _allowed_raw_change(block: RawBlock, changed: Sequence[str], roles: Mapping[str, set]) -> bool:
    kind = block.obj_type
    child_only = all(key == "mC" or _C_KEY.fullmatch(key) for key in changed)
    if kind == "Hd":
        return all(("Hd", None, key) in roles["labels"] for key in changed)
    if kind == "Db":
        return block.get("H") in roles["ir_declarations"] and set(changed) <= {"DrF", "CID", "Whc", "Mnf", "Mdl", "Tpe"}
    if kind == "Sm":
        handle = block.get("H")
        if handle in roles["ir_symbols"] and all(k in {"mI", "mP", "n1I"} or re.fullmatch(r"[PI][1-9][0-9]*", k) for k in changed):
            return True
        return all(
            ((key == "mC" or _C_KEY.fullmatch(key)) and handle in roles["parents"])
            or ((PIN_RE.fullmatch(key) or key in {"n1I", "mI"}) and handle in roles["pinned"])
            or (handle, key) in roles["parameterized"]
            or ("Sm", handle, key) in roles["labels"]
            for key in changed
        )
    if kind == "Dv":
        changed = [key for key in changed if ("Dv", block.get("H"), key) not in roles["labels"]]
        if not changed:
            return True
        if is_device_slot(block):
            return child_only or set(changed) <= {"H", "Ad"}
        return set(changed) <= {"PrH", "Ad"} and block.get("H") in roles["moved"]
    if kind == "Et":
        return list(changed) == ["IPA"] and block.get("H") in roles["addressed"]
    if kind == "VTP":
        return list(changed) == ["TSAddr"] and block.get("H") in roles["panels"]
    return False


def _expected_roles(evidence: Sequence[Mapping[str, Any]], planned: "_PlannedLabels") -> dict[str, set]:
    roles: dict[str, set] = {
        "parents": set(), "moved": set(), "addressed": set(), "panels": set(), "pinned": set(),
        "parameterized": set(), "labels": set(planned.fields), "ir_symbols": set(), "ir_declarations": set(),
    }
    for item in evidence:
        if item["op"] in _COPYING_OPERATIONS:
            card = item["parents"]["card_symbol_handle"]
            if card is not None:
                roles["parents"].add(str(card))
            roles["parents"].update(str(h) for h in item["parents"]["logic_parent_handles"])
            roles["parents"].update(str(h) for h in item["parents"].get("slot_card_symbol_handles", []))
        elif item["op"] == "remove-subtrees":
            roles["parents"].update(str(parent["symbol_handle"]) for parent in item["parents"])
        elif item["op"] == "edit-pins":
            roles["pinned"].update(str(edit["symbol_handle"]) for edit in item["edits"])
        elif item["op"] in {"insert-stock-symbol", "insert-library-component"}:
            roles["parents"].add(str(item["parent_handle"]))
        elif item["op"] == "normalize-ir":
            roles["ir_symbols"].add(str(item["symbol_handle"]))
            roles["ir_declarations"].add(item["db_handle"])
        elif item["op"] == "edit-device-parameter":
            roles["parameterized"].add((str(item["symbol_handle"]), f"P{item['parameter']}"))
        elif item["op"] == "set-ethernet-ip-id":
            roles["moved"].add(str(item["device_handle"]))
            roles["parents"].add(str(item["card_symbol_handle"]))
            if "panel_record_handle" in item:
                roles["panels"].add(str(item["panel_record_handle"]))
        elif item["op"] == "set-ethernet-address":
            roles["addressed"].add(str(item["record_handle"]))
    return roles


@dataclass(frozen=True)
class _PlannedLabels:
    """Derive expected field changes from the plan independently of the writer's own report."""

    fields: frozenset[tuple[str, str | None, str]] = frozenset()
    values: Mapping[tuple[str, Any], Mapping[str, str]] = field(default_factory=dict)
    prefixes: Mapping[int, tuple[tuple[str, str], ...]] = field(default_factory=dict)


def _planned_labels(plan: EditPlanV14) -> _PlannedLabels:
    fields: set[tuple[str, str | None, str]] = set()
    values: dict[tuple[str, Any], dict[str, str]] = {}
    prefixes: dict[int, list[tuple[str, str]]] = {}
    for op in plan.operations:
        if not isinstance(op, SetLabelsOperationV18):
            continue
        for label in op.labels:
            raw = None if label.handle is None else str(label.handle)
            fields.add((label.kind, raw, label.field))
            key = label.handle if label.kind == "Sm" else raw
            values.setdefault((label.kind, key), {})[label.field] = label.new
        for project in op.smart_object_projects:
            for handle in project.symbol_handles:
                fields.add(("Sm", str(handle), "Nm"))
                prefixes.setdefault(handle, []).append((project.current, project.new))
    return _PlannedLabels(
        frozenset(fields), values, {handle: tuple(renames) for handle, renames in prefixes.items()}
    )


def _expected_removed(evidence: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"handles": {}, "views": []}
    for item in evidence:
        if item["op"] == "remove-subtrees":
            for kind, value in item["removed"].items():
                if kind in {"Dv_count"}:
                    continue
                if kind == "Dv":
                    handles = {h for part in value.split(",") if part for h in _span(part)}
                elif kind == "Sg":
                    handles = {entry["handle"] for entry in value}
                else:
                    handles = set(value)
                out["handles"].setdefault(kind, set()).update(handles)
            out["views"].extend(item["views_closed"])
        elif item["op"] == "edit-pins":
            out["handles"].setdefault("Sg", set()).update(s["handle"] for s in item["deleted_signals"])
    return out


def _removal_accounted(block: RawBlock, pairs: Sequence[tuple[str, str]], expected: Mapping[str, Any]) -> bool:
    if block.obj_type == "Bw":
        return dict(pairs) in expected["views"]
    handles = expected["handles"].get(block.obj_type)
    value = dict(pairs).get("H") or ""
    if not handles or not value:
        return False
    return {h for part in value.split(",") for h in _span(part)} <= handles


def _validate_semantic_delta(
    delta: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
    roles: Mapping[str, set],
    device_names: Mapping[str, str],
    header_changes: Mapping[str, str] | None = None,
    planned: _PlannedLabels = _PlannedLabels(),
) -> None:
    def refuse(message: str) -> None:
        raise AuthoringError(f"semantic device-tree delta rejected: {message}")

    if delta["signature_changed"]:
        refuse("signature changed")
    if delta["header_changed"] != bool(header_changes) or dict(header_changes or {}) != dict(
        planned.values.get(("Hd", None), {})
    ):
        refuse("header changed outside a planned header label")
    relabelled: set[tuple[str, Any]] = set()
    imports = [item for item in evidence if item["op"] in _COPYING_OPERATIONS]
    removals = [item for item in evidence if item["op"] == "remove-subtrees"]
    pin_ops = [item for item in evidence if item["op"] == "edit-pins"]
    inserts = [item for item in evidence if item["op"] in {"insert-stock-symbol", "insert-library-component"}]
    parameterized = {item["symbol_handle"] for item in evidence if item["op"] == "edit-device-parameter"}
    new_symbols = {new for item in imports for _, new in item["handle_maps"]["Sm"]}
    new_symbols |= {item["symbol_handle"] for item in inserts}
    new_controls = {new for item in imports for _, new in item["handle_maps"].get("CED", [])}
    gone_symbols = {h for item in removals for h in item["removed"]["Sm"]}
    gone_controls = {h for item in removals for h in item["removed"]["CED"]}
    gone_devices = {h for item in removals for part in item["removed"]["Dv"].split(",") if part for h in _span(part)}
    gone_signals = {s["handle"] for item in removals for s in item["removed"]["Sg"]}
    gone_signals |= {s["handle"] for item in pin_ops for s in item["deleted_signals"]}
    touched = {h for item in removals for h in item["signals_touched"]}
    touched.update(h for item in evidence if item["op"] == "normalize-ir" for h in item["signals"])
    for item in pin_ops:
        for edit in item["edits"]:
            touched.update(side["handle"] for side in (edit["before"], edit.get("after")) if side)
    for item in inserts:
        touched.update(pin["signal_handle"] for pin in (*item["inputs"], *item["outputs"]))
    if delta["controls"]["changed"]:
        refuse("controls changed")
    if {item["handle"] for item in delta["controls"]["removed"]} != gone_controls:
        refuse("removed controls differ from the removed set")
    added_controls = delta["controls"]["added"]
    if {item["handle"] for item in added_controls} != new_controls or any(
        item["symbol_handle"] not in new_symbols for item in added_controls
    ):
        refuse("added controls differ from the imported set")
    created = {s["handle"] for item in imports for s in item["signals"]["created"]}
    created |= {s["handle"] for item in pin_ops for s in item["created_signals"]}
    created |= {s["handle"] for item in inserts for s in item["created_signals"]}
    reused = {s["handle"] for item in imports for s in item["signals"]["reused"]}
    symbols = delta["symbols"]
    if {item["handle"] for item in symbols["removed"]} != gone_symbols:
        refuse("removed symbols differ from the removed set")
    if {item["handle"] for item in symbols["added"]} != new_symbols:
        refuse("added symbols differ from the imported set")
    for item in symbols["changed"]:
        fields = set(item["changed_fields"]) - _label_fields(item, "Sm", planned, relabelled, refuse)
        if not fields:
            continue
        handle = str(item["handle"])
        child = fields <= {"actual_children", "declared_children", "opaque_fields"} and _child_fields_only(item)
        pins = handle in roles["pinned"] and fields <= _PIN_EDIT_FIELDS
        parameter = item["handle"] in parameterized and fields == {"parameters"}
        ir = handle in roles["ir_symbols"] and fields <= {"inputs", "pins", "opaque_fields", "parameters", "declared_inputs"}
        if not (handle in roles["parents"] and child) and not pins and not parameter and not ir:
            refuse(f"symbol {item['handle']} changed {item['changed_fields']}")
    signals = delta["signals"]
    if {item["handle"] for item in signals["removed"]} != gone_signals:
        refuse("removed signals differ from the removed set")
    if {item["handle"] for item in signals["added"]} != created:
        refuse("added signals differ from the created set")
    for item in signals["changed"]:
        if item["handle"] not in reused | touched or not set(item["changed_fields"]) <= {"drivers", "consumers"}:
            refuse(f"signal {item['handle']} changed {item['changed_fields']}")
    new_devices = {
        int(handle)
        for item in imports
        for handle in (str(new) for _, new in item["handle_maps"]["Dv"])
    }
    covered: set[int] = set()
    for family in ("added", "removed"):
        for item in delta["devices"][family]:
            handles = {int(h) for part in item["handle"].split(",") for h in _span(part)}
            is_slot = item["name"] in SLOT_FAMILIES
            if family == "removed" and handles <= gone_devices:
                covered |= handles
                continue
            if not is_slot and not (family == "added" and handles <= new_devices):
                refuse(f"device {item['handle']} was {family}")
    if covered != gone_devices:
        refuse("removed devices differ from the removed set")
    for item in delta["devices"]["changed"]:
        fields = set(item["changed_fields"]) - _label_fields(item, "Dv", planned, relabelled, refuse)
        if not fields:
            continue
        is_slot = device_names.get(item["handle"]) in SLOT_FAMILIES
        if (
            (not is_slot and item["handle"] not in roles["moved"])
            or not fields <= {"declared_children", "parent_handle", "address", "opaque_fields"}
            or not _child_fields_only(item)
        ):
            refuse(f"device {item['handle']} changed {sorted(fields)}")
    wanted = {key for key in planned.values if key[0] != "Hd"} | {("Sm", handle) for handle in planned.prefixes}
    for kind, handle in sorted(wanted - relabelled, key=str):
        refuse(f"planned {kind} {handle} label did not change")


_LABEL_IR_FIELDS = {"Cmn1": "comment", "Nm": "name"}


def _label_fields(
    item: Mapping[str, Any], kind: str, planned: _PlannedLabels, relabelled: set[tuple[str, Any]], refuse: Any
) -> set[str]:
    handle = item["handle"]
    expected = dict(planned.values.get((kind, handle), {}))
    if kind == "Sm" and handle in planned.prefixes:
        name = (item["before"].get("name") if "name" in item["changed_fields"] else None) or ""
        for current, new in planned.prefixes[handle]:
            if not name.startswith(current + "_"):
                refuse(f"symbol {handle} name {name!r} does not carry project {current!r}")
            name = new + name[len(current):]
        expected["Nm"] = name
    accounted: set[str] = set()
    for raw_field, value in expected.items():
        ir_field = _LABEL_IR_FIELDS[raw_field]
        if ir_field not in item["changed_fields"] or item["after"][ir_field] != value:
            refuse(f"{kind} {handle} {ir_field} is not the planned label")
        accounted.add(ir_field)
    if expected:
        relabelled.add((kind, handle))
    return accounted


def _validate_inserted_links(inserted: Sequence[RawBlock]) -> None:
    def refuse(message: str) -> None:
        raise AuthoringError(f"inserted record links rejected: {message}")

    by_kind: dict[str, dict[str, RawBlock]] = {}
    for block in inserted:
        if block.obj_type == "Dv":
            for part in (block.get("H") or "").split(","):
                for handle in _span(part):
                    by_kind.setdefault("Dv", {})[str(handle)] = block
        else:
            by_kind.setdefault(block.obj_type, {})[block.get("H") or ""] = block
    links = [("Sm", "CedH", "CED", "SmH"), *(("Dv", f, k, "DvH") for f, k in RECORD_FIELDS.items())]
    for owner_kind, field_name, record_kind, back in links:
        records = by_kind.get(record_kind, {})
        named: set[str] = set()
        for owner in {id(b): b for b in by_kind.get(owner_kind, {}).values()}.values():
            target = owner.get(field_name)
            if target is None:
                continue
            record = records.get(target)
            if record is None or record.get(back) not in (owner.get("H") or "").split(","):
                refuse(f"{owner_kind} H={owner.get('H')} {field_name}={target} has no inserted {record_kind} naming it back")
            named.add(target)
        for handle, record in records.items():
            if handle not in named:
                refuse(f"inserted {record_kind} H={handle} is not named by its owner")


_PIN_EDIT_FIELDS = frozenset({"inputs", "outputs", "opaque_fields", "declared_inputs", "pins"})


def _child_fields_only(item: Mapping[str, Any]) -> bool:
    if "opaque_fields" not in item["changed_fields"]:
        return True
    moved = set(item["before"]["opaque_fields"]) ^ set(item["after"]["opaque_fields"])
    return all(key == "mC" or _C_KEY.fullmatch(key) for key in moved)


def _span(part: str) -> range:
    low, _, high = part.partition(".")
    return range(int(low), int(high or low) + 1)


@dataclass(frozen=True)
class _ModuleParameter:
    item: ImportedModuleParameterV15
    new_literal: str
    group_state: Any
    interface: Any
    evidence: Mapping[str, Any]


def _module_parameters(
    op: ImportSubtreesOperationV14, donor: RawDocument, resolver: CatalogResolver
) -> list[_ModuleParameter]:
    symbols = {block.get("H"): block for block in donor.blocks if block.obj_type == "Sm"}
    out: list[_ModuleParameter] = []
    for item in op.module_parameters:
        label = f"module parameter P{item.parameter} of donor Sm H={item.donor_symbol_handle}"
        block = symbols.get(str(item.donor_symbol_handle))
        if block is None or block.get("SmC") != "155" or block.get("DvH") is not None:
            raise AuthoringError(f"{label}: not a logic SmC=155 module instance")
        selector = item.module
        if selector.query != block.get("Nm"):
            raise AuthoringError(f"{label}: module selector does not name the instance's own module")
        subject = f"module {module_query_identity(selector.query)}"
        try:
            resolution, interface = resolve_locked_module_interface(
                resolver,
                query=selector.query,
                version=selector.version,
                expected_asset_id=selector.expected_asset_id,
                expected_sha256=selector.expected_sha256,
                expected_interface_sha256=selector.expected_interface_sha256,
            )
            group_state = validate_module_instance_carriage(block, interface, subject=subject)
        except ModulePinContractError as exc:
            raise AuthoringError(f"{label}: {exc}") from exc
        if not 1 <= item.parameter <= len(interface.parameters):
            raise AuthoringError(f"{label}: parameter is not declared by the locked interface")
        cue = interface.parameters[item.parameter - 1]
        if cue != item.cue:
            raise AuthoringError(f"{label}: parameter cue disagrees with the locked interface")
        if cue == RESERVED_MODULE_PARAMETER_REFERENCE_CUE:
            raise AuthoringError(f"{label}: parameter is the module's reserved reference-name slot")
        if block.get(f"P{item.parameter}") != item.current_literal:
            raise AuthoringError(f"{label}: current parameter value disagrees")
        try:
            current = decode_domain_literal(item.domain, item.current_literal)
        except ParameterDomainError as exc:
            raise AuthoringError(
                f"{label}: current literal does not decode under domain {item.domain!r}: {exc}"
            ) from exc
        if item.new_value.mode == "bytes":
            try:
                new_literal = encode_byte_sequence(parse_new_byte_sequence(item.new_value.bytes_hex))
            except ParameterDomainError as exc:
                raise AuthoringError(f"{label}: {exc}") from exc
        else:
            new_literal = item.new_value.literal or ""
        if new_literal == item.current_literal:
            raise AuthoringError(f"{label}: new parameter value equals the current value")
        try:
            replacement = decode_domain_literal(item.domain, new_literal)
        except ParameterDomainError as exc:
            raise AuthoringError(
                f"{label}: new literal does not decode under domain {item.domain!r}: {exc}"
            ) from exc
        out.append(
            _ModuleParameter(
                item,
                new_literal,
                group_state,
                interface,
                {
                    "donor_symbol_handle": item.donor_symbol_handle,
                    "parameter": item.parameter,
                    "cue": cue,
                    "domain": item.domain,
                    "current": current,
                    "replacement": replacement,
                    "module": {
                        "role": resolution.role,
                        "asset_id": resolution.descriptor.asset_id,
                        "version": resolution.descriptor.version,
                        "sha256": resolution.descriptor.sha256,
                        "interface_sha256": interface.interface_sha256,
                    },
                },
            )
        )
    return out


@dataclass(frozen=True)
class SimplPlusInterface:
    usp: Any
    ush: Any
    interface: Any

    def parameter(self, number: int) -> tuple[str, str]:
        """(cue, signal type) of SMW parameter ``P<number>``; P1 is the reference name."""

        slots = self.interface.slots("Param")
        if number < 2 or number - 2 >= len(slots):
            raise AuthoringError(f"P{number} is not a declared SIMPL+ parameter")
        slot = slots[number - 2]
        return slot.cue, slot.signal_type


def resolve_locked_simplplus_interface(store: Any, lock: Any, query: str) -> SimplPlusInterface:
    try:
        usp = CatalogResolver(store, lock).resolve_module(query).descriptor
    except (RuntimeError, ValueError) as exc:
        raise AuthoringError(f"SIMPL+ module {query!r} does not resolve from the locked catalog") from exc
    name = authoritative_source_name(usp)
    if name.casefold() != query.casefold() or Path(name).suffix.casefold() != ".usp":
        raise AuthoringError(f"SIMPL+ module {query!r} resolves to {name!r}, not the queried .usp")
    wanted = (Path(name).stem + ".ush").casefold()
    found = []
    for ref in lock.assets:
        descriptor = store.get_asset(ref.asset_id, ref.version)
        if authoritative_source_name(descriptor).casefold() == wanted:
            if descriptor.sha256 != ref.sha256:
                raise AuthoringError(f"locked interface for {query!r} disagrees with its lock entry")
            found.append(descriptor)
    if len(found) != 1:
        raise AuthoringError(
            f"SIMPL+ module {query!r} has {len(found)} locked .ush interfaces; its parameter types "
            "cannot be resolved"
        )
    data = store.blob_path(found[0].sha256).read_bytes()
    if sha256(data).hexdigest() != found[0].sha256:
        raise AuthoringError(f"locked interface bytes for {query!r} drifted")
    try:
        interface = parse_ush(data)
        require_splus_filenames(name, interface.source_filename, interface.header_filename)
    except (UshError, RoundtripError) as exc:
        raise AuthoringError(f"locked interface for {query!r} is unreadable: {exc}") from exc
    return SimplPlusInterface(usp, found[0], interface)


def _simplplus_parameters(
    op: ImportSubtreesOperationV14, donor: RawDocument, store: Any, lock: Any
) -> list[_ModuleParameter]:
    symbols = {block.get("H"): block for block in donor.blocks if block.obj_type == "Sm"}
    out: list[_ModuleParameter] = []
    for item in op.simplplus_parameters:
        label = f"SIMPL+ parameter P{item.parameter} of donor Sm H={item.donor_symbol_handle}"
        block = symbols.get(str(item.donor_symbol_handle))
        if block is None or block.get("SmC") != "103" or block.get("DvH") is not None:
            raise AuthoringError(f"{label}: not a logic SmC=103 SIMPL+ instance")
        selector = item.module
        if selector.query != block.get("Nm"):
            raise AuthoringError(f"{label}: SIMPL+ selector does not name the instance's own module")
        resolved = resolve_locked_simplplus_interface(store, lock, selector.query)
        if (
            resolved.usp.asset_id != selector.expected_asset_id
            or resolved.usp.version != selector.version
            or resolved.usp.sha256 != selector.expected_usp_sha256
            or resolved.ush.asset_id != selector.expected_ush_asset_id
            or resolved.ush.sha256 != selector.expected_ush_sha256
        ):
            raise AuthoringError(f"{label}: locked SIMPL+ module or interface identity disagrees")
        declared = len(resolved.interface.slots("Param")) + 1
        if block.get_int("mP") != declared:
            raise AuthoringError(
                f"{label}: instance declares mP={block.get('mP')}, but the locked interface has {declared} "
                "parameter slots"
            )
        try:
            cue, signal_type = resolved.parameter(item.parameter)
        except AuthoringError as exc:
            raise AuthoringError(f"{label}: {exc}") from exc
        if cue != item.cue:
            raise AuthoringError(f"{label}: parameter cue disagrees with the locked interface")
        if signal_type != "String":
            raise AuthoringError(
                f"{label}: {cue!r} is declared {signal_type or 'untyped'}, not a STRING_PARAMETER"
            )
        if block.get(f"P{item.parameter}") != item.current_literal:
            raise AuthoringError(f"{label}: current parameter value disagrees")
        try:
            current = decode_domain_literal(item.domain, item.current_literal)
        except ParameterDomainError as exc:
            raise AuthoringError(
                f"{label}: current literal does not decode under domain {item.domain!r}: {exc}"
            ) from exc
        new_literal = item.new_value.literal or ""
        if new_literal == item.current_literal:
            raise AuthoringError(f"{label}: new parameter value equals the current value")
        try:
            replacement = decode_domain_literal(item.domain, new_literal)
        except ParameterDomainError as exc:
            raise AuthoringError(
                f"{label}: new literal does not decode under domain {item.domain!r}: {exc}"
            ) from exc
        out.append(
            _ModuleParameter(
                item,
                new_literal,
                None,
                None,
                {
                    "donor_symbol_handle": item.donor_symbol_handle,
                    "parameter": item.parameter,
                    "cue": cue,
                    "signal_type": signal_type,
                    "domain": item.domain,
                    "current": current,
                    "replacement": replacement,
                    "module": {
                        "asset_id": resolved.usp.asset_id,
                        "version": resolved.usp.version,
                        "sha256": resolved.usp.sha256,
                        "interface_asset_id": resolved.ush.asset_id,
                        "interface_sha256": resolved.ush.sha256,
                    },
                },
            )
        )
    return out


def _recheck_module_parameters(
    document: RawDocument, report: Mapping[str, Any], parameters: Sequence[_ModuleParameter]
) -> list[dict[str, Any]]:
    handles = dict(report["handle_maps"]["Sm"])
    symbols = {block.get("H"): block for block in document.blocks if block.obj_type == "Sm"}
    evidence = []
    for entry in parameters:
        item = entry.item
        handle = handles[item.donor_symbol_handle]
        block = symbols[str(handle)]
        if entry.interface is None:
            if block.get(f"P{item.parameter}") != entry.new_literal:
                raise AuthoringError(f"copied SIMPL+ instance Sm H={handle}: P{item.parameter} was not replaced")
            evidence.append({**entry.evidence, "symbol_handle": handle})
            continue
        subject = f"module {module_query_identity(item.module.query)}"
        try:
            state = validate_module_instance_carriage(block, entry.interface, subject=subject)
        except ModulePinContractError as exc:
            raise AuthoringError(f"copied module instance Sm H={handle}: {exc}") from exc
        if state != entry.group_state or block.get(f"P{item.parameter}") != entry.new_literal:
            raise AuthoringError(
                f"copied module instance Sm H={handle}: parameter carriage changed beyond P{item.parameter}"
            )
        evidence.append({**entry.evidence, "symbol_handle": handle, "group_state_rederived": True})
    return evidence


IDE_STOCK_PROFILE = "simpl-vendor-local/logic-v1"
STOCK_INSERT_PROFILES = frozenset({ENCODER_PROFILE, IDE_STOCK_PROFILE})
_LITERAL_VALIDATORS = {
    "duration-literal": lambda literal: validate_duration_literal(literal)["ticks"],
    "constant-literal": lambda literal: validate_constant_literal(literal)["value"],
}


def decode_parameter_literal(domain: str, literal: str, label: str) -> int:
    validator = _LITERAL_VALIDATORS.get(domain)
    if validator is None:
        raise DeviceTreeError("DT-PARAMETER-DOMAIN", f"{label}: domain {domain!r} is not modeled")
    try:
        return validator(literal)
    except ValueError as exc:
        raise DeviceTreeError("DT-PARAMETER-DOMAIN", f"{label}: {literal!r} is not a {domain}: {exc}") from exc


def _insert_stock_symbol(
    document: RawDocument,
    op: InsertStockSymbolOperationV17,
    resolver: StockSymbolCatalogResolver,
    floors: Mapping[str, int],
) -> dict[str, Any]:
    """Insertion requires a binding for every required pin and preserves single-driver outputs."""

    label = f"insert {op.operation_id}"
    selector = op.stock_symbol
    try:
        resolution = resolver.resolve(selector.query)
    except (StockSymbolCatalogError, RuntimeError) as exc:
        raise DeviceTreeError("DT-STOCK-UNRESOLVED", f"{label}: {exc}") from exc
    descriptor, entry = resolution.descriptor, resolution.entry
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_sha256
        or entry.entry_digest != selector.expected_entry_digest
        or entry.shape_digest != selector.expected_shape_digest
        or entry.code != selector.code
        or entry.encoder_profile != selector.encoder_profile
    ):
        raise DeviceTreeError("DT-STOCK-IDENTITY", f"{label}: resolved catalog entry disagrees with the plan's pin")
    if entry.encoder_profile not in STOCK_INSERT_PROFILES:
        raise DeviceTreeError("DT-STOCK-PROFILE", f"{label}: encoder profile {entry.encoder_profile!r} is not carried")
    if isinstance(entry, StockSymbolEntryV2):
        pins = {
            "input": [(pin.index, pin.cue, pin.signal_type, pin.binding_policy) for pin in entry.input_pins],
            "output": [(pin.index, pin.cue, pin.signal_type, pin.binding_policy) for pin in entry.output_pins],
        }
        parameters = list(entry.parameters)
    else:
        pins = {
            "input": [(pin.index, pin.cue, pin.signal_type, "required") for pin in entry.input_pins],
            "output": [(pin.index, pin.cue, pin.signal_type, "required") for pin in entry.output_pins],
        }
        if entry.parameters:
            raise DeviceTreeError("DT-STOCK-PARAMETER-UNTYPED", f"{label}: a v1 catalog entry declares no parameter domain")
        parameters = []
    for direction, declared in pins.items():
        if any(policy not in {"required", "absent"} for *_, policy in declared):
            raise DeviceTreeError(
                "DT-STOCK-POLICY", f"{label}: {direction} pins other than required/absent are not carried"
            )
    for parameter in parameters:
        if parameter.policy != "required" or parameter.domain not in _LITERAL_VALIDATORS:
            raise DeviceTreeError(
                "DT-STOCK-PARAMETER-UNTYPED",
                f"{label}: parameter {parameter.cue!r} is not a required duration or constant literal",
            )
    if set(op.parameters) != {parameter.cue for parameter in parameters}:
        raise DeviceTreeError(
            "DT-STOCK-PARAMETER-CUES",
            f"{label}: parameters must give exactly {sorted(p.cue for p in parameters)}",
        )
    values = {
        parameter.index: (
            op.parameters[parameter.cue],
            decode_parameter_literal(parameter.domain, op.parameters[parameter.cue], f"{label} {parameter.cue}"),
        )
        for parameter in parameters
    }
    bindings = {"input": op.inputs, "output": op.outputs}
    for direction, declared in pins.items():
        required = {cue for _, cue, _, policy in declared if policy == "required"}
        if set(bindings[direction]) != required:
            raise DeviceTreeError(
                "DT-STOCK-PIN-SET",
                f"{label}: {direction}s must bind exactly {sorted(required)}; absent pins stay unbound",
            )

    index = _Index(document)
    parent = index.sm.get(op.parent_handle)
    if parent is None or parent.get("SmC") != "156":
        raise DeviceTreeError("DT-STOCK-PARENT", f"{label}: parent Sm H={op.parent_handle} is not a logic folder")
    children = [key for key, _ in parent.pairs if _C_KEY.fullmatch(key)]
    if children != [f"C{n}" for n in range(1, int(parent.get("mC") or "0") + 1)]:
        raise DeviceTreeError("DT-STOCK-PARENT", f"{label}: parent Sm H={op.parent_handle} child list is not dense")
    smvr = index.header.get("SmVr") if index.header is not None else None
    if not smvr:
        raise DeviceTreeError("DT-STOCK-HEADER", "program header carries no SmVr")
    handle = max(max(index.sm, default=0), max(RESERVED_ROOT_HANDLES), floors["Sm"]) + 1

    wired: dict[str, dict[int, int]] = {"input": {}, "output": {}}
    evidence: dict[str, list[dict[str, Any]]] = {"input": [], "output": []}
    created: list[dict[str, Any]] = []
    output_names: set[str] = set()
    for direction, declared in pins.items():
        for pin_index, cue, signal_type, policy in declared:
            if policy != "required":
                continue
            binding = bindings[direction][cue]
            if binding.signal_type != signal_type:
                raise DeviceTreeError(
                    "DT-PIN-TYPE", f"{label}: {direction} {cue} is {signal_type}, not {binding.signal_type}"
                )
            code = SIGNAL_TYPE_CODES[signal_type]
            signal, is_new = resolve_signal(document, _Index(document), binding.signal, code, signal_floor=floors["Sg"])
            if direction == "output":
                if binding.signal.casefold() in output_names and not binding.signal.startswith("//"):
                    raise DeviceTreeError("DT-SIGNAL-DRIVERS", f"{label}: two outputs drive {binding.signal!r}")
                output_names.add(binding.signal.casefold())
                refuse_second_driver(document, signal, binding.signal)
            if is_new:
                add_signal(document, signal, binding.signal, code)
                created.append({"handle": signal, "name": binding.signal, "signal_type": signal_type})
            wired[direction][pin_index] = signal
            evidence[direction].append(
                {"pin": f"{direction[0].upper()}{pin_index}", "cue": cue, "signal_handle": signal,
                 "signal": binding.signal, "signal_type": signal_type, "created": is_new}
            )

    block = _stock_symbol_block_v3(
        handle,
        entry.code,
        entry.display_name,
        smvr,
        op.parent_handle,
        op.comment,
        len(pins["input"]),
        len(pins["output"]),
        wired["input"],
        wired["output"],
        {number: literal for number, (literal, _) in values.items()},
    )
    _insert_after_type(document, "Sm", [block])
    _append_parent_child(parent, handle)
    return {
        "symbol_handle": handle,
        "parent_handle": op.parent_handle,
        "stock_symbol": {
            "role": resolution.role,
            "asset_id": descriptor.asset_id,
            "version": descriptor.version,
            "sha256": descriptor.sha256,
            "canonical_name": entry.canonical_name,
            "code": entry.code,
            "entry_digest": entry.entry_digest,
            "encoder_profile": entry.encoder_profile,
        },
        "inputs": evidence["input"],
        "outputs": evidence["output"],
        "parameters": [
            {"index": parameter.index, "cue": parameter.cue, "domain": parameter.domain,
             "cardinality": parameter.cardinality, "literal": values[parameter.index][0],
             "decoded": values[parameter.index][1]}
            for parameter in parameters
        ],
        "created_signals": created,
    }


def _device_entry(
    resolver: DeviceSymbolCatalogResolver, change: DeviceParameterChangeV17, label: str
) -> tuple[Any, DeviceSymbolEntry]:
    selector = change.device_symbol
    try:
        resolution = resolver.resolve(selector.query)
    except (DeviceSymbolCatalogError, RuntimeError) as exc:
        raise DeviceTreeError("DT-DEVICE-UNRESOLVED", f"{label}: {exc}") from exc
    descriptor, entry = resolution.descriptor, resolution.entry
    if (
        descriptor.asset_id != selector.expected_asset_id
        or descriptor.version != selector.version
        or descriptor.sha256 != selector.expected_sha256
        or entry.entry_digest != selector.expected_entry_digest
        or entry.code != selector.code
    ):
        raise DeviceTreeError("DT-DEVICE-IDENTITY", f"{label}: resolved device-symbol entry disagrees with the plan's pin")
    return resolution, entry


def device_parameter_profile(
    block: RawBlock, entry: DeviceSymbolEntry, number: int, label: str
) -> DeviceSymbolParameter:
    if block.get("DvH") is None:
        raise DeviceTreeError("DT-DEVICE-NOT-DEVICE", f"{label}: Sm H={block.get('H')} is not a device symbol")
    if block.get("SmC") != str(entry.code):
        raise DeviceTreeError("DT-DEVICE-IDENTITY", f"{label}: Sm H={block.get('H')} is SmC={block.get('SmC')}, not {entry.code}")
    if entry.profile != "fixed":
        raise DeviceTreeError(
            "DT-DEVICE-PROFILE-UNMODELED",
            f"{label}: {entry.model} has an {entry.profile} parameter list; no parameter of it is editable",
        )
    declared = len(entry.parameters)
    keys = [key for key, _ in block.pairs if re.fullmatch(r"P[1-9][0-9]*", key)]
    if block.get("mP") != str(declared) or keys != [f"P{n}" for n in range(1, declared + 1)]:
        raise DeviceTreeError(
            "DT-DEVICE-PROFILE-MISMATCH",
            f"{label}: Sm H={block.get('H')} carries mP={block.get('mP')} {keys}, not the catalog's {declared} fixed parameters",
        )
    lists = {item.count_key: item for item in entry.join_lists}
    for key, value in block.pairs:
        if re.fullmatch(r"n[1-9][0-9]*[IO]", key):
            join = lists.get(key)
            if join is None or not value.isdigit() or int(value) > join.maximum:
                raise DeviceTreeError(
                    "DT-DEVICE-JOIN-SHAPE",
                    f"{label}: Sm H={block.get('H')} {key}={value} is not a join list the catalog declares",
                )
    if not 1 <= number <= declared:
        raise DeviceTreeError("DT-DEVICE-PARAMETER-ABSENT", f"{label}: {entry.model} declares no parameter {number}")
    parameter = entry.parameters[number - 1]
    if parameter.domain is None:
        raise DeviceTreeError(
            "DT-DEVICE-PARAMETER-UNMODELED", f"{label}: {parameter.cue!r} ({parameter.signal_type}) has no modeled domain"
        )
    return parameter


def _typed_device_change(
    block: RawBlock, change: DeviceParameterChangeV17, resolution: Any, entry: DeviceSymbolEntry, label: str
) -> dict[str, Any]:
    parameter = device_parameter_profile(block, entry, change.parameter, label)
    if parameter.cue != change.cue:
        raise DeviceTreeError("DT-DEVICE-PARAMETER-CUE", f"{label}: P{change.parameter} is {parameter.cue!r}, not {change.cue!r}")
    if parameter.domain != change.domain:
        raise DeviceTreeError("DT-PARAMETER-DOMAIN", f"{label}: {parameter.cue!r} is {parameter.domain}, not {change.domain}")
    if block.get(f"P{change.parameter}") != change.current_literal:
        raise DeviceTreeError("DT-DEVICE-PARAMETER-STALE", f"{label}: P{change.parameter} is not {change.current_literal!r}")
    before = decode_parameter_literal(parameter.domain, change.current_literal, f"{label} current")
    after = decode_parameter_literal(parameter.domain, change.new_literal, f"{label} new")
    descriptor = resolution.descriptor
    return {
        "parameter": change.parameter,
        "cue": parameter.cue,
        "domain": parameter.domain,
        "before": {"literal": change.current_literal, "decoded": before},
        "after": {"literal": change.new_literal, "decoded": after},
        "device_symbol": {
            "role": resolution.role,
            "asset_id": descriptor.asset_id,
            "version": descriptor.version,
            "sha256": descriptor.sha256,
            "entry_digest": entry.entry_digest,
            "code": entry.code,
            "model": entry.model,
            "profile": entry.profile,
            "library_release": entry.library_release,
        },
    }


def _edit_device_parameter(
    document: RawDocument, op: EditDeviceParameterOperationV17, resolver: DeviceSymbolCatalogResolver
) -> dict[str, Any]:
    label = f"edit {op.operation_id}"
    block = _Index(document).sm.get(op.symbol_handle)
    if block is None:
        raise DeviceTreeError("DT-PIN-EDIT-MISSING", f"{label}: Sm H={op.symbol_handle} does not exist")
    if block.get("Nm") != op.symbol_name:
        raise DeviceTreeError(
            "DT-PIN-EDIT-MISMATCH", f"{label}: Sm H={op.symbol_handle} is a {block.get('Nm')!r}, not {op.symbol_name!r}"
        )
    resolution, entry = _device_entry(resolver, op.change, label)
    evidence = _typed_device_change(block, op.change, resolution, entry, label)
    block.set(f"P{op.change.parameter}", op.change.new_literal)
    return {"symbol_handle": op.symbol_handle, "symbol_name": op.symbol_name, **evidence}


def _imported_device_parameters(
    op: ImportSubtreesOperationV14, donor: RawDocument, resolver: DeviceSymbolCatalogResolver
) -> list[dict[str, Any]]:
    symbols = {block.get("H"): block for block in donor.blocks if block.obj_type == "Sm"}
    out = []
    for item in op.device_parameters:
        label = f"device parameter P{item.change.parameter} of donor Sm H={item.donor_symbol_handle}"
        block = symbols.get(str(item.donor_symbol_handle))
        if block is None:
            raise DeviceTreeError("DT-PARAMETER-OUTSIDE", f"{label}: no such donor symbol")
        resolution, entry = _device_entry(resolver, item.change, label)
        out.append(
            {"donor_symbol_handle": item.donor_symbol_handle,
             **_typed_device_change(block, item.change, resolution, entry, label)}
        )
    return out


def _prepare_v14(
    context: Any,
    store: Any,
    plan: EditPlanV14,
    source_bytes: bytes,
    document: RawDocument,
    before_ir: SemanticProgramIR,
    *,
    donor_programs: Sequence[str | Path],
    native_build: bool = False,
    defer_unbuildable_original: bool = False,
) -> _DeviceTreeTransaction:
    donors = load_donor_programs(donor_programs)
    needed = set(plan.donor_digests)
    if needed - set(donors):
        raise AuthoringError("a donor program pinned by the plan was not supplied")
    if set(donors) - needed:
        raise AuthoringError("a supplied donor program is not pinned by the plan")
    labels = {
        op.donor.sha256: op.donor.label
        for op in plan.operations
        if isinstance(op, ImportSubtreesOperationV14)
    }

    lint_before = _lint_profile(document)
    target_generation = _requirements(source_bytes)
    snapshot = [(block, list(block.pairs), _raw_block_identity(block)) for block in document.blocks]
    resolver = CatalogResolver(store, context.lock)

    def dependency_check(block: RawBlock) -> Mapping[str, Any]:
        try:
            resolution = resolver.resolve_module(block.get("Nm") or "")
        except (RuntimeError, ValueError) as exc:
            raise DeviceTreeError(
                "DT-MODULE-DEPENDENCY",
                f"donor Sm H={block.get('H')} module does not resolve from the locked catalog",
            ) from exc
        descriptor = resolution.descriptor
        return {
            "asset_id": descriptor.asset_id,
            "version": descriptor.version,
            "sha256": descriptor.sha256,
        }

    source_index = _Index(document)
    floors = {kind: source_index.max_handle(kind) for kind in ("Sm", "Dv", "Sg", "CED", *RECORD_FIELDS.values())}
    stock_resolver = StockSymbolCatalogResolver(store, context.lock)
    device_resolver = DeviceSymbolCatalogResolver(store, context.lock)
    try:
        library_resolver = LockedLibraryResolver(store, context.lock) if any(
            isinstance(op, InsertLibraryComponentOperationV19) for op in plan.operations
        ) else None
    except ConstructionError as exc:
        raise AuthoringError(str(exc)) from exc
    ir_files = None
    if any(isinstance(op, NormalizeIrOperationV19) for op in plan.operations):
        from .ir_edit import LockedIrFiles
        try:
            ir_files = LockedIrFiles(context, source_bytes)
        except ValueError as exc:
            raise AuthoringError(str(exc)) from exc
    evidence: list[dict[str, Any]] = []
    definitions = None
    for position, op in enumerate(plan.operations):
        try:
            if isinstance(op, ImportSubtreesOperationV14):
                parameters = _module_parameters(op, donors[op.donor.sha256].document, resolver)
                splus = _simplplus_parameters(op, donors[op.donor.sha256].document, store, context.lock)
                device_parameters = _imported_device_parameters(op, donors[op.donor.sha256].document, device_resolver)
                report = import_subtrees(
                    document,
                    donors[op.donor.sha256].document,
                    devices=[
                        EthernetDeviceRoot(
                            item.donor_symbol_handle, item.donor_ip_id, item.model, item.ip_id, item.name
                        )
                        for item in op.ethernet_devices
                    ],
                    logic=[
                        LogicRoot(item.donor_symbol_handle, item.parent_handle)
                        for item in op.logic_subtrees
                    ],
                    signal_bindings={b.donor_signal: b.target_signal for b in op.signal_bindings},
                    unmapped=op.unmapped_signals,
                    pin_bindings=[
                        PinBinding(b.donor_symbol_handle, b.pin, b.signal, b.signal_type)
                        for b in op.pin_bindings
                    ],
                    device_cues=DeviceCues(store=store, lock=context.lock),
                    dependency_check=dependency_check,
                    reuse_existing_signals=op.reuse_existing_signals,
                    keep_donor_addresses=op.keep_donor_addresses,
                    readdressed_ip_ids=_readdressed_later(op, plan.operations[position + 1 :]),
                    symbol_comments=(
                        {c.donor_symbol_handle: c.comment for c in op.symbol_comments}
                        if op.extended
                        else None
                    ),
                    parameter_values=(
                        {(p.item.donor_symbol_handle, p.item.parameter): p.new_literal for p in (*parameters, *splus)}
                        if op.extended
                        else None
                    ),
                    device_parameter_values=(
                        {(p.donor_symbol_handle, p.change.parameter): p.change.new_literal for p in op.device_parameters}
                        if op.device_typed
                        else None
                    ),
                    panel_projects=(
                        {
                            item.donor_symbol_handle: {"VTPFile": item.vtp_file, "SGDFile": item.sgd_file}
                            for item in op.panel_projects
                        }
                        if op.extended
                        else None
                    ),
                    keep_panel_projects=op.donor.sha256 == plan.expected_source_sha256,
                    slot_devices=[
                        SlotDeviceRoot(item.donor_symbol_handle, item.model, item.family, item.address, item.name)
                        for item in op.slot_devices
                    ],
                    keep_driver_files=op.slotted and op.donor.sha256 == plan.expected_source_sha256,
                    handle_floors=floors if isinstance(plan, EditPlanV16) else None,
                )
                if op.extended:
                    report["module_parameters"] = _recheck_module_parameters(
                        document, report, parameters
                    )
                    report["simplplus_parameters"] = _recheck_module_parameters(document, report, splus)
                if op.device_typed:
                    handles = dict(report["handle_maps"]["Sm"])
                    report["device_parameters"] = [
                        {**item, "symbol_handle": handles[item["donor_symbol_handle"]]} for item in device_parameters
                    ]
                report = {"donor_sha256": op.donor.sha256, **report}
            elif isinstance(op, RemoveSubtreesOperationV16):
                report = _remove(document, op, resolver)
            elif isinstance(op, EditPinsOperationV16):
                report = edit_pins(
                    document,
                    [
                        PinEdit(e.symbol_handle, e.symbol_name, e.pin, e.current_signal, e.signal, e.signal_type)
                        for e in op.edits
                    ],
                    pin_type_of=lambda doc, block, pin: _pin_type(resolver, doc, block, pin),
                    signal_floor=floors["Sg"],
                )
            elif isinstance(op, InsertStockSymbolOperationV17):
                report = _insert_stock_symbol(document, op, stock_resolver, floors)
            elif isinstance(op, InsertLibraryComponentOperationV19):
                from .library_insertion import insert_library_component

                assert library_resolver is not None
                report = insert_library_component(document, op, library_resolver, floors)
            elif isinstance(op, InsertDeviceOperationV20):
                from .device_insertion import insert_ethernet_device, locked_device_definitions

                definitions = definitions or locked_device_definitions(context, store)
                report = insert_ethernet_device(document, op, definitions, floors)
            elif isinstance(op, EditDeviceParameterOperationV17):
                report = _edit_device_parameter(document, op, device_resolver)
            elif isinstance(op, NormalizeIrOperationV19):
                try:
                    report = ir_files.apply(document, op)
                except ValueError as exc:
                    raise AuthoringError(f"operation {op.operation_id}: {exc}") from exc
            elif isinstance(op, SetLabelsOperationV18):
                report = set_labels(
                    document,
                    [LabelEdit(e.kind, e.handle, e.field, e.current, e.new) for e in op.labels],
                    [SmartObjectProjectRename(p.symbol_handles, p.current, p.new) for p in op.smart_object_projects],
                )
            elif isinstance(op, SetEthernetIpIdOperationV14):
                _require_model(document, op.current_ip_id, op.model)
                report = set_ethernet_ip_id(document, op.current_ip_id, op.new_ip_id)
            else:
                assert isinstance(op, SetEthernetAddressOperationV14)
                _require_model(document, op.ip_id, op.model)
                report = set_ethernet_address(document, op.ip_id, op.current_address, op.new_address)
        except (DeviceTreeError, ConstructionError, DeviceConstructionError) as exc:
            raise AuthoringError(f"operation {op.operation_id}: {exc}") from exc
        evidence.append({"operation_id": op.operation_id, "op": op.to_dict()["op"], **report})

    candidate = document.to_bytes()
    if candidate == source_bytes:
        raise AuthoringError("edit plan produced no source change")
    reparsed = RawDocument.parse_bytes(candidate, label=plan.entrypoint)
    if reparsed.lossy or reparsed.to_bytes() != candidate:
        raise AuthoringError("edited source failed byte-faithful strict reparse")
    after = Program.from_raw(reparsed, path=plan.entrypoint)
    _validate_editable_document(reparsed, after)
    try:
        after_ir = SemanticProgramIR.from_program(after)
    except SemanticIRError as exc:
        raise AuthoringError(f"candidate is not expressible as semantic-program/v1: {exc}") from exc

    planned = _planned_labels(plan)
    roles = _expected_roles(evidence, planned)
    current = {id(block): block for block in document.blocks}
    expected_removed = _expected_removed(evidence)
    modified: list[dict[str, Any]] = []
    untouched: list[str] = []
    removed_blocks: Counter[str] = Counter()
    for block, pairs, identity in snapshot:
        if id(block) not in current:
            if not _removal_accounted(block, pairs, expected_removed):
                raise AuthoringError(
                    f"raw ledger: {block.obj_type} H={dict(pairs).get('H')} was removed outside a reported removal"
                )
            removed_blocks[block.obj_type] += 1
            continue
        if _raw_block_identity(block) == identity:
            untouched.append(identity)
            continue
        changed = _pairs_diff(pairs, block.pairs)
        if not _allowed_raw_change(block, changed, roles):
            raise AuthoringError(
                f"raw ledger: unexpected change to {block.obj_type} H={dict(pairs).get('H')}: {changed}"
            )
        modified.append(
            {
                "obj_type": block.obj_type,
                "handle_before": dict(pairs).get("H"),
                "handle_after": block.get("H"),
                "changed_fields": changed,
            }
        )
    original = {id(block) for block, _, _ in snapshot}
    order = [_raw_block_identity(b) for b in document.blocks if id(b) in original]
    if [identity for identity in order if identity in set(untouched)] != untouched:
        raise AuthoringError("raw ledger: untouched blocks changed order")
    inserted = Counter(b.obj_type for b in document.blocks if id(b) not in original)

    delta = compute_semantic_delta(before_ir, after_ir)
    header_before, header_after = dict(before_ir.header), dict(after_ir.header)
    _validate_semantic_delta(
        delta,
        evidence,
        roles,
        {item.handle: item.name for item in after_ir.devices},
        {
            key: header_after.get(key, "")
            for key in set(header_before) | set(header_after)
            if header_before.get(key) != header_after.get(key)
        },
        planned,
    )
    _validate_inserted_links([b for b in document.blocks if id(b) not in original])

    lint_after = _lint_profile(reparsed)
    new_warnings = sorted(set(lint_after["WARN"]) - set(lint_before["WARN"]))
    worse_errors = sorted(
        rule
        for rule, count in lint_after["ERROR"].items()
        if count > lint_before["ERROR"].get(rule, 0)
    )
    if new_warnings or worse_errors:
        raise AuthoringError(
            f"lint regression: new warning classes {new_warnings}, new errors {worse_errors}"
        )

    if ir_files is not None:
        try:
            closure = ir_files.verify_candidate(candidate)
        except ValueError as exc:
            raise AuthoringError(f"candidate IR resolution: {exc}") from exc
        for item in evidence:
            if item["op"] == "normalize-ir":
                item["candidate_ir"] = closure
    proposed = sha256(candidate).hexdigest()
    build, deferred = None, None
    if native_build:
        try:
            build = _analyze_candidate(context, store, candidate, plan.entrypoint)
        except AuthoringError:
            deferred = _original_refusal(context, store, source_bytes, plan.entrypoint) if defer_unbuildable_original else None
            if deferred is None:
                raise
    if build is not None and build.report["semantic_ir"]["model_sha256"] != after_ir.model_sha256:
        raise AuthoringError(
            "candidate native build semantic_ir digest disagrees with the independently derived candidate IR digest"
        )
    raw_ledger = {
        "modified_blocks": modified,
        "inserted_blocks": dict(sorted(inserted.items())),
        **({"removed_blocks": dict(sorted(removed_blocks.items()))} if removed_blocks else {}),
        "untouched_blocks": len(untouched),
        "untouched_raw_block_ledger_sha256": sha256(canonical_json(untouched)).hexdigest(),
    }
    lint_report = {
        "before": lint_before,
        "after": lint_after,
        "new_warning_classes": new_warnings,
        "increased_error_rules": worse_errors,
    }
    donor_facts = tuple(
        {"sha256": digest, "label": labels[digest], "size": donors[digest].size}
        for digest in sorted(donors)
    )
    semantic_report = _semantic_report(
        plan, before_ir, after_ir, delta, candidate_ir_matches_native_build=True if build is not None else None
    )
    created = tuple(
        signal
        for item in evidence
        if item["op"] in _COPYING_OPERATIONS
        for signal in item["signals"]["created"]
    ) + tuple(signal for item in evidence if item["op"] == "insert-library-component" for signal in item["created_signals"])
    # Transaction ids pin the original provider spelling.
    transaction_core = {
        "project_id": context.lock.project_id,
        "lock_sha256": context.lock.sha256,
        "edit_plan_sha256": plan.sha256,
        "source_before_sha256": plan.expected_source_sha256,
        "source_after_sha256": proposed,
        "donors": list(donor_facts),
        "operations": [
            {**item, "provider": "vendor-local"} if item["op"] == "insert-library-component" else item
            for item in evidence
        ],
        "raw_ledger": raw_ledger,
        "semantic_delta_sha256": sha256(canonical_json(delta)).hexdigest(),
        "native_build_analysis": (
            build.report if build is not None else {"status": "deferred", "provider": "vendor-local"}
        ),
    }
    prepared = _PreparedCandidate(
        context=context,
        plan=plan,
        candidate_source=candidate,
        proposed_sha256=proposed,
        build=build,
        created_signals=created,
        deleted_signals=(),
        operation_evidence=tuple(evidence),
        semantic_report=semantic_report,
        transaction_id=sha256(canonical_json(transaction_core)).hexdigest(),
    )
    warnings = []
    for op, item in zip(plan.operations, evidence):
        if not isinstance(op, ImportSubtreesOperationV14):
            continue
        try:
            warning = _donor_generation_warning(target_generation, donors[op.donor.sha256], item)
        except DeviceTreeError as exc:
            raise AuthoringError(f"operation {op.operation_id}: {exc}") from exc
        if warning is not None:
            warnings.append(warning)
    return _DeviceTreeTransaction(prepared, donor_facts, raw_ledger, lint_report, tuple(warnings), deferred)


def _original_refusal(context: Any, store: Any, source: bytes, entrypoint: str) -> str | None:
    """A candidate cannot establish whether the edit caused a failure unless the original builds."""

    try:
        _analyze_candidate(context, store, source, entrypoint)
    except AuthoringError as exc:
        report = getattr(exc.__cause__, "report", None)
        findings = report.get("findings") if isinstance(report, Mapping) else None
        cause = (
            f"{report.get('code')}: {findings[0].get('code')}" if findings
            else f"{type(exc.__cause__).__name__}: {exc.__cause__}"[:240]
        )
        return f"the original program does not build natively ({cause})"
    return None


def _remove(document: RawDocument, op: RemoveSubtreesOperationV16, resolver: CatalogResolver) -> dict[str, Any]:
    symbols = {block.get("H"): block for block in document.blocks if block.obj_type == "Sm"}
    snapshot = {handle: (block.get("Nm") or "", block.get("SmC"), is_module_symbol(block)) for handle, block in symbols.items()}
    report = remove_subtrees(document, [RemovalRoot(r.symbol_handle, r.model) for r in op.roots])
    modules = []
    for handle in report["removed"]["Sm"]:
        name, code, module = snapshot[str(handle)]
        if not module:
            continue
        try:
            descriptor = resolver.resolve_module(name).descriptor
        except (RuntimeError, ValueError) as exc:
            raise DeviceTreeError(
                "DT-MODULE-DEPENDENCY", f"removed Sm H={handle} module does not resolve from the locked catalog"
            ) from exc
        modules.append(
            {"symbol_handle": handle, "smc": code, "asset_id": descriptor.asset_id,
             "version": descriptor.version, "sha256": descriptor.sha256}
        )
    report["modules"] = modules
    return report


def _pin_type(resolver: CatalogResolver, doc: RawDocument, block: RawBlock, pin: str) -> tuple[str, dict[str, Any]]:
    """The SgTp code a pin carries: locked module interface, device cue, or its current signal."""

    subject = f"Sm H={block.get('H')}"
    if block.get("SmC") == "155" and block.get("DvH") is None:
        try:
            resolution = resolver.resolve_module(block.get("Nm") or "")
        except (RuntimeError, ValueError) as exc:
            raise DeviceTreeError("DT-MODULE-DEPENDENCY", f"{subject} module does not resolve from the locked catalog") from exc
        interface = resolution.interface
        if interface is None:
            raise DeviceTreeError("DT-PIN-TYPE-UNKNOWN", f"{subject} module has no locked interface")
        direction = "input" if pin[0] == "I" else "output"
        pins = interface.input_pins if direction == "input" else interface.output_pins
        cue = next((item.cue for item in pins if item.index == int(pin[1:])), None)
        try:
            validate_module_instance_carriage(block, interface, subject=subject)
            if cue is None:
                raise ModulePinContractError(f"{subject}: {direction} pin {pin[1:]} is not declared by the interface")
            selected = select_module_pin(interface, direction=direction, pin=int(pin[1:]), cue=cue, subject=subject)
        except ModulePinContractError as exc:
            raise DeviceTreeError("DT-PIN-TYPE-UNKNOWN", str(exc)) from exc
        return SIGNAL_TYPE_CODES[selected.signal_type], {
            "source": "locked-module-interface",
            "cue": cue,
            "asset_id": resolution.descriptor.asset_id,
            "sha256": resolution.descriptor.sha256,
            "interface_sha256": interface.interface_sha256,
        }
    if block.get("DvH") is not None:
        cues = DeviceCues(store=resolver.store, lock=resolver.lock)
        return pin_signal_type(_Index(doc), block, pin, cues=cues), {"source": "device-cue"}
    wired = block.get(pin)
    signals = {b.get("H"): b for b in doc.blocks if b.obj_type == "Sg"}
    if wired is not None and wired in signals:
        return signals[wired].get("SgTp") or "", {"source": "current-signal"}
    raise DeviceTreeError("DT-PIN-TYPE-UNKNOWN", f"{subject} pin {pin} has no established signal type")


def _requirements(payload: bytes) -> dict[str, dict[str, Any]]:
    try:
        return program_database_requirements(payload)
    except BuildGenerationError:
        return {}


def _donor_generation_warning(
    target: Mapping[str, Mapping[str, Any]], donor: _Donor, evidence: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Imported blocks can require a newer database than the target's unchanged header declares."""

    donor_header = _requirements(donor.document.to_bytes())
    maps = evidence.get("handle_maps", {})
    imported = []
    for kind in ("Sm", "Dv"):
        handles = {str(source) for source, _target in maps.get(kind, ())}
        imported.extend(b for b in donor.document.blocks if b.obj_type == kind and b.get("H") in handles)
    blocks = block_release_declarations(imported)
    malformed = malformed_block_versions(blocks)
    if malformed:
        raise DeviceTreeError(
            "DT-DONOR-BLOCK-VERSION-MALFORMED",
            "the donor's imported blocks carry a library version that is not a release: "
            + ", ".join(
                f"{item['count']} {item['block_type']} {item['axis']} ({', '.join(item['examples'])})"
                for item in malformed
            ),
        )
    axes: dict[str, Any] = {}
    for axis in DATABASE_AXES:
        header = (donor_header.get(axis) or {}).get("header")
        carried = (blocks.get(axis) or {}).get("newest")
        known = [value for value in (header, carried) if release_key(value) is not None]
        donor_value = max(known, key=release_key, default=None)
        target_value = (target.get(axis) or {}).get("required")
        if donor_value is None or release_key(target_value) is None:
            continue
        if release_key(donor_value) > release_key(target_value):
            axes[axis] = {
                "donor": donor_value,
                "donor_header": header,
                "imported_blocks": carried,
                "target": target_value,
            }
    if not axes:
        return None
    return {
        "code": "DT-DONOR-GENERATION-NEWER",
        "severity": "warning",
        "operation_id": evidence["operation_id"],
        "donor_sha256": donor.sha256,
        "axes": axes,
        "target_header_changed": False,
        "message": (
            "the donor's database generation is newer than the target's ("
            + ", ".join(f"{axis} {item['donor']} > {item['target']}" for axis, item in axes.items())
            + "); the target header is unchanged, so compile the candidate on a prefix at the donor's generation"
        ),
    }


def _readdressed_later(op: ImportSubtreesOperationV14, later: Sequence[Any]) -> frozenset[str]:
    tracked = {item.ip_id.upper(): item.ip_id.upper() for item in op.ethernet_devices}
    readdressed: set[str] = set()
    for item in later:
        if isinstance(item, SetEthernetIpIdOperationV14):
            for origin, current in tracked.items():
                if current == item.current_ip_id.upper():
                    tracked[origin] = item.new_ip_id.upper()
        elif isinstance(item, SetEthernetAddressOperationV14):
            readdressed.update(o for o, c in tracked.items() if c == item.ip_id.upper())
    return frozenset(readdressed)


def _require_model(document: RawDocument, ip_id: str, model: str) -> None:
    observed = ethernet_device_model(document, ip_id)
    if observed != model:
        raise DeviceTreeError(
            "DT-MODEL-MISMATCH", f"IP-ID {ip_id.upper()} carries {observed!r}, not {model!r}"
        )


def prepare_device_tree_v14(
    context: Any,
    store: Any,
    plan: EditPlanV14,
    source_bytes: bytes,
    document: RawDocument,
    before_ir: SemanticProgramIR,
    *,
    native_build: bool,
    donor_programs: Sequence[str | Path] = (),
) -> _PreparedCandidate:
    if native_build:
        raise AuthoringError(
            "a device-tree plan (edit-plan/v14 to v20) is planned, built and applied by "
            "`simplwin author device-tree-plan` / `device-tree-apply`, whose native provider "
            "builds the candidate on the table route"
        )
    return _prepare_v14(
        context, store, plan, source_bytes, document, before_ir, donor_programs=donor_programs
    ).prepared


def _load_plan(edit_plan: EditPlanV14 | str | Path | Mapping[str, Any]) -> EditPlanV14:
    if isinstance(edit_plan, EditPlanV14):
        return edit_plan
    try:
        value = edit_plan if isinstance(edit_plan, Mapping) else _load_edit_plan_document(edit_plan)
        if value.get("schema_version") == EDIT_PLAN_SCHEMA_V20:
            return EditPlanV20.from_dict(value)
        if value.get("schema_version") == EDIT_PLAN_SCHEMA_V19:
            return EditPlanV19.from_dict(value)
        if value.get("schema_version") == EDIT_PLAN_SCHEMA_V18:
            return EditPlanV18.from_dict(value)
        if value.get("schema_version") == EDIT_PLAN_SCHEMA_V17:
            return EditPlanV17.from_dict(value)
        if value.get("schema_version") == EDIT_PLAN_SCHEMA_V16:
            return EditPlanV16.from_dict(value)
        if value.get("schema_version") == EDIT_PLAN_SCHEMA_V15:
            return EditPlanV15.from_dict(value)
        return EditPlanV14.from_dict(value)
    except (OSError, AuthoringContractError) as exc:
        raise AuthoringError(str(exc)) from exc


def _transaction(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlanV14 | str | Path | Mapping[str, Any],
    donor_programs: Sequence[str | Path],
    project_root: str | Path | None,
    provider: str | None = None,
) -> _DeviceTreeTransaction:
    if provider is not None and provider not in PROVIDERS:
        raise AuthoringError(f"device-tree provider must be one of {list(PROVIDERS)}")
    plan = _load_plan(edit_plan)
    loaded = _load_locked_source(
        manifest_path,
        lock_path,
        asset_store,
        project_id=plan.project_id,
        entrypoint=plan.entrypoint,
        expected_lock_sha256=plan.expected_lock_sha256,
        expected_source_sha256=plan.expected_source_sha256,
        expected_semantic_ir_sha256=plan.expected_semantic_ir_sha256,
        project_root=project_root,
    )
    missing = _missing_tables(loaded.context, loaded.store)
    if provider == "native" and missing:
        raise AuthoringError(
            f"the native device-tree provider needs a project lock that declares the installed tables: {missing}; "
            "adopt the program with its installation, or use provider ide"
        )
    transaction = _prepare_v14(
        loaded.context,
        loaded.store,
        plan,
        loaded.source_bytes,
        loaded.document,
        loaded.before_ir,
        donor_programs=donor_programs,
        native_build=not missing and provider != "ide",
        defer_unbuildable_original=provider is None,
    )
    if transaction.prepared.build is not None or transaction.deferred:
        return transaction
    return replace(transaction, deferred=missing or "provider ide was requested")


def _missing_tables(context: Any, store: Any) -> str | None:
    from simpl_compiler.data_errors import DatasetError
    from simpl_compiler.dataset.snapshot import DatasetSnapshot
    from simpl_compiler.table_route.tables import LIBRARY_ROLES, REQUIRED_ROLES

    if TABLE_SNAPSHOT_ROLE not in context.snapshots:
        return "the project lock declares no installed tables"
    resolved = next(item for item in context.lock.snapshots if item.role == TABLE_SNAPSHOT_ROLE)
    try:
        snapshot = DatasetSnapshot(store, context.snapshots[TABLE_SNAPSHOT_ROLE], expected_snapshot_sha256=resolved.sha256)
    except DatasetError as exc:
        return f"the locked table snapshot is unusable: {exc}"
    absent = [role for role in REQUIRED_ROLES if not snapshot.has_role(role)]
    if not any(snapshot.has_role(role) for role in LIBRARY_ROLES):
        absent.insert(0, LIBRARY_ROLES[0])
    return f"the locked tables lack {', '.join(absent)}" if absent else None


def _report(transaction: _DeviceTreeTransaction) -> dict[str, Any]:
    prepared = transaction.prepared
    context = prepared.context
    plan = prepared.plan
    return {
        "schema_version": (
            EDIT_RESULT_SCHEMA_V20
            if isinstance(plan, EditPlanV20)
            else EDIT_RESULT_SCHEMA_V19
            if isinstance(plan, EditPlanV19)
            else EDIT_RESULT_SCHEMA_V18
            if isinstance(plan, EditPlanV18)
            else EDIT_RESULT_SCHEMA_V17
            if isinstance(plan, EditPlanV17)
            else EDIT_RESULT_SCHEMA_V16
            if isinstance(plan, EditPlanV16)
            else EDIT_RESULT_SCHEMA_V15 if isinstance(plan, EditPlanV15) else EDIT_RESULT_SCHEMA_V14
        ),
        "success": True,
        "mode": "planned",
        "transaction_id": prepared.transaction_id,
        "project": {
            "project_id": context.lock.project_id,
            "project_sha256": context.lock.project_sha256,
            "lock_sha256": context.lock.sha256,
            "entrypoint": plan.entrypoint,
        },
        "edit_plan_sha256": plan.sha256,
        "source": {
            "before_sha256": plan.expected_source_sha256,
            "after_sha256": prepared.proposed_sha256,
            "size": len(prepared.candidate_source),
            "source_replaced": False,
        },
        "donors": list(transaction.donors),
        "warnings": list(transaction.warnings),
        "created_signals": list(prepared.created_signals),
        "operations": list(prepared.operation_evidence),
        "raw_ledger": dict(transaction.raw_ledger),
        "lint": dict(transaction.lint),
        "build_analysis": _build_analysis(prepared, transaction.deferred),
        "semantic": prepared.semantic_report,
        "validation": {
            "input_roundtrip": "passed",
            "donor_roundtrip": "passed",
            "strict_output_reparse": "passed",
            "handle_uniqueness": "passed",
            "pin_shape": "passed",
            "raw_ledger": "passed",
            "semantic_delta": "passed",
            "lint_profile": "passed",
            "native_build_analysis": "passed" if prepared.build is not None else "not-applicable",
        },
        "catalog_policy": {
            "donor_programs": "explicit content-pinned caller inputs",
            "donor_directory_searched": False,
            "module_dependencies": "locked-catalog-only",
            "source_directory_module_fallback": False,
        },
        "publication": {
            "performed": False,
            "output_filename": None,
            "existing_source_modified": False,
            "lock_status": "requires-resolve-after-adoption",
        },
        "remaining_gates": [
            *(() if prepared.build is not None else ("candidate-not-compiled",)),
            "runtime-behavior-not-checked",
        ],
    }


def _build_analysis(prepared: _PreparedCandidate, deferred: str | None) -> dict[str, Any]:
    """The candidate build in a size that does not grow with the program: records are counted, not listed."""

    if prepared.build is not None:
        built = prepared.build.report
        return {
            **{key: built[key] for key in ("status", "provider", "candidate_lock_sha256", "source_sha256",
                                           "semantic_ir", "artifacts") if key in built},
            "record_count": len(built.get("record_smcs", ())),
        }
    return {"status": "deferred", "provider": "ide", "reason": deferred or "no build was requested"}


def plan_device_tree_edit(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlanV14 | str | Path | Mapping[str, Any],
    *,
    donor_programs: Sequence[str | Path] = (),
    project_root: str | Path | None = None,
    provider: str | None = None,
) -> EditOutcome:
    """Prove the edit without writing. An unspecified provider builds when the lock supplies the native tables."""

    transaction = _transaction(
        manifest_path, lock_path, asset_store, edit_plan, donor_programs, project_root, provider
    )
    return EditOutcome(transaction.prepared.candidate_source, _report(transaction))


def apply_device_tree_edit(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    edit_plan: EditPlanV14 | str | Path | Mapping[str, Any],
    output: str | Path,
    *,
    donor_programs: Sequence[str | Path] = (),
    project_root: str | Path | None = None,
    provider: str | None = None,
) -> EditOutcome:
    """Publish the proven candidate to a new file; never replaces anything."""

    outcome = plan_device_tree_edit(
        manifest_path,
        lock_path,
        asset_store,
        edit_plan,
        donor_programs=donor_programs,
        project_root=project_root,
        provider=provider,
    )
    return publish_device_tree_outcome(outcome, output, project=(manifest_path, lock_path, asset_store, project_root))


def publish_device_tree_outcome(outcome: EditOutcome, output: str | Path, *, project=None) -> EditOutcome:
    if outcome.report.get("mode") != "planned":
        raise AuthoringError("only a planned device-tree outcome can be published")
    if project:
        from .ide_save import publish_save_as

        destination = publish_save_as(*project, output, outcome.source_bytes)
    else:
        destination = _publish_new_file(output, outcome.source_bytes, smw=True)
    report = dict(outcome.report)
    report["mode"] = "applied"
    report["publication"] = {
        **report["publication"],
        "performed": True,
        "output_filename": destination.name,
    }
    return EditOutcome(outcome.source_bytes, report)


@dataclass(frozen=True)
class LockedEntrypoint:
    context: Any
    store: Any
    entrypoint: str
    path: Path
    source: bytes


def locked_entrypoint(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    project_root: str | Path | None = None,
) -> LockedEntrypoint:
    from simplwin_assets import AssetStore

    manifest = Path(manifest_path).expanduser().absolute()
    root = Path(project_root).expanduser().absolute() if project_root else manifest.parent
    store = AssetStore(asset_store)
    try:
        context = load_locked_project(
            manifest,
            Path(lock_path).expanduser().absolute(),
            store,
            root,
            allowed_project_types={"smw", "mixed"},
            source_suffixes={".smw"},
        )
    except ValueError as exc:
        raise AuthoringError(str(exc)) from exc
    if len(context.manifest.entrypoints) != 1:
        raise AuthoringError("bounded authoring profile supports exactly one SMW entrypoint")
    entrypoint = context.manifest.entrypoints[0]
    path = context.sources[entrypoint]
    source = path.read_bytes()
    if sha256(source).hexdigest() != context.lock.source_digests.get(entrypoint):
        raise AuthoringError("entrypoint changed after locked-project validation")
    return LockedEntrypoint(context, store, entrypoint, Path(path), source)


def draft_device_tree_plan(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    operations: Sequence[Mapping[str, Any]],
    *,
    donor_programs: Sequence[str | Path] = (),
    project_root: str | Path | None = None,
    schema_version: str | None = None,
) -> dict[str, Any]:
    entry = locked_entrypoint(manifest_path, lock_path, asset_store, project_root)
    context, entrypoint, source = entry.context, entry.entrypoint, entry.source
    try:
        ir = SemanticProgramIR.from_program(
            Program.from_raw(RawDocument.parse_bytes(source, label=entrypoint), path=entrypoint)
        )
    except (ValueError, SemanticIRError) as exc:
        raise AuthoringError(f"entrypoint is not a strict editable SMW: {exc}") from exc

    by_name: dict[str, list[str]] = {}
    paths = list(donor_programs)
    donors = load_donor_programs(paths)
    for raw in paths:
        digest = sha256(Path(raw).expanduser().absolute().read_bytes()).hexdigest()
        by_name.setdefault(Path(raw).name, []).append(digest)
    pinned = []
    used: set[str] = set()
    for item in operations:
        op = dict(item)
        if op.get("op") == "import-subtrees":
            donor = dict(op.get("donor") or {})
            label = donor.get("label")
            matches = sorted(set(by_name.get(label, []))) if isinstance(label, str) else []
            if len(matches) != 1:
                raise AuthoringError("each import donor label must name exactly one supplied donor file")
            if donor.get("sha256") not in (None, matches[0]):
                raise AuthoringError("import donor sha256 disagrees with the supplied donor file")
            op["donor"] = {"sha256": matches[0], "label": label}
            used.add(matches[0])
        pinned.append(op)
    if set(donors) - used:
        raise AuthoringError("a supplied donor program is not named by any import")
    if schema_version is None and any(isinstance(op, Mapping) and op.get("op") == "insert-device" for op in operations):
        schema_version = EDIT_PLAN_SCHEMA_V20
    if schema_version is None and any(isinstance(op, Mapping) and op.get("op") in {"insert-library-component", "normalize-ir"} for op in operations):
        schema_version = EDIT_PLAN_SCHEMA_V19
    if schema_version is None and any(isinstance(op, Mapping) and op.get("op") == "set-labels" for op in operations):
        schema_version = EDIT_PLAN_SCHEMA_V18
    if schema_version is None and any(
        isinstance(op, Mapping)
        and (op.get("op") in {"insert-stock-symbol", "edit-device-parameter"} or "device_parameters" in op)
        for op in operations
    ):
        schema_version = EDIT_PLAN_SCHEMA_V17
    if schema_version is None and any(
        isinstance(op, Mapping)
        and (op.get("op") in {"remove-subtrees", "edit-pins"} or "slot_devices" in op)
        for op in operations
    ):
        schema_version = EDIT_PLAN_SCHEMA_V16
    if schema_version is None:
        schema_version = (
            EDIT_PLAN_SCHEMA_V15
            if any(
                isinstance(op, Mapping)
                and ({"symbol_comments", "module_parameters", "panel_projects", "simplplus_parameters"} & set(op))
                for op in operations
            )
            else EDIT_PLAN_SCHEMA_V14
        )
    contract = {
        EDIT_PLAN_SCHEMA_V14: EditPlanV14,
        EDIT_PLAN_SCHEMA_V15: EditPlanV15,
        EDIT_PLAN_SCHEMA_V16: EditPlanV16,
        EDIT_PLAN_SCHEMA_V17: EditPlanV17,
        EDIT_PLAN_SCHEMA_V18: EditPlanV18,
        EDIT_PLAN_SCHEMA_V19: EditPlanV19,
        EDIT_PLAN_SCHEMA_V20: EditPlanV20,
    }.get(schema_version)
    if contract is None:
        raise AuthoringError("device-tree plans are edit-plan/v14 through v20")
    plan = {
        "schema_version": schema_version,
        "project_id": context.lock.project_id,
        "expected_lock_sha256": context.lock.sha256,
        "entrypoint": entrypoint,
        "expected_source_sha256": sha256(source).hexdigest(),
        "expected_semantic_ir_sha256": ir.model_sha256,
        "operations": pinned,
    }
    try:
        return contract.from_dict(plan).to_dict()
    except AuthoringContractError as exc:
        raise AuthoringError(str(exc)) from exc
