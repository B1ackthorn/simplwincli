from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any

from simpl_compiler.confined_input import iter_confined_relative_paths, read_confined_regular_file
from simpl_compiler.splus_ush import parse_ush
from smw_parser.device_endpoints import _unquote
from smw_parser.parse_smw import Program, Symbol

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 2048
MAX_CATEGORIES = 128
MAX_CONSUMERS = 8192
MAX_TEXT = 4096
REDACTED = "[redacted]"
STRING_MODULE = "CCI Config Item String.usp"
PROCESSOR_MODULE = "CCI Config Processor.usp"
_TYPES = {
    "ConfigStringItem": "string", "ConfigBooleanItem": "boolean",
    "ConfigIntegerRangeItem": "integer", "ConfigDecimalRangeItem": "decimal",
    "ConfigIPAddressItem": "ip-address", "ConfigListItem": "list",
}


class CciConfigError(ValueError):
    """A snapshot or requested source binding is invalid or ambiguous."""


def _text(value: Any, label: str, *, empty: bool = True) -> str:
    if not isinstance(value, str) or len(value) > MAX_TEXT or (not empty and not value):
        raise CciConfigError(f"CCI {label} must be bounded text")
    return value


def _bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        raise CciConfigError(f"CCI {label} must be a boolean")
    return value


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CciConfigError("CCI snapshot contains a duplicate JSON key")
        result[key] = value
    return result


def _shape(value: Any) -> None:
    pending = [(value, 0)]
    nodes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if depth > 24 or nodes > 50_000:
            raise CciConfigError("CCI snapshot exceeds the structural limit")
        if isinstance(item, dict):
            for key, child in item.items():
                _text(key, "property name")
                pending.append((child, depth + 1))
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            _text(item, "string")
        elif isinstance(item, Decimal) and not item.is_finite():
            raise CciConfigError("CCI snapshot contains a non-finite number")


def _value(value: Any, kind: str) -> Any:
    if value is None:
        return None
    valid = False
    if kind == "string":
        return _text(value, "string value")
    if kind == "boolean":
        valid = type(value) is bool
    elif kind == "integer":
        valid = type(value) is int and -(2**31) <= value < 2**31
    elif kind == "decimal":
        if type(value) in (int, Decimal) and abs(value) < 10**29:
            return str(value)
    elif kind == "ip-address" and isinstance(value, dict):
        address = _text(value.get("IPAddress"), "IP address")
        port = value.get("IPPort")
        if type(port) is int and 0 <= port <= 65535:
            return {"IPAddress": address, "IPPort": port}
    elif kind == "list" and isinstance(value, dict):
        text = _text(value.get("Value"), "list value")
        index = value.get("Index")
        if type(index) is int and -(2**31) <= index < 2**31:
            return {"Value": text, "Index": index}
    if not valid:
        raise CciConfigError(f"CCI {kind} value has an invalid shape")
    return value


def parse_snapshot(data: bytes) -> dict[str, Any]:
    """Read inert JSON metadata; never instantiate the declared .NET types."""
    if not isinstance(data, bytes) or len(data) > MAX_SNAPSHOT_BYTES:
        raise CciConfigError("CCI snapshot exceeds the byte limit")
    try:
        document = json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=_pairs,
            parse_float=Decimal, parse_constant=Decimal,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CciConfigError("CCI snapshot is not valid bounded JSON") from exc
    _shape(document)
    if not isinstance(document, dict):
        raise CciConfigError("CCI snapshot must be an object")
    categories = document.get("CategoryList")
    if not isinstance(categories, list) or len(categories) > MAX_CATEGORIES:
        raise CciConfigError("CCI CategoryList must be a bounded array")
    entries = []
    seen = set()
    for category in categories:
        if not isinstance(category, dict) or not isinstance(category.get("ItemList"), list):
            raise CciConfigError("CCI category must contain ItemList")
        category_id = _text(category.get("Id"), "category Id", empty=False)
        for item in category["ItemList"]:
            if len(entries) >= MAX_ITEMS or not isinstance(item, dict):
                raise CciConfigError("CCI ItemList exceeds its bound or contains a non-object")
            identifier = _text(item.get("Id"), "item Id", empty=False)
            declared = _text(item.get("$type"), "item type", empty=False).split(",")
            if len(declared) < 2 or declared[1].strip() != "CCI_ConfigSupport":
                raise CciConfigError("CCI item type is not supported")
            type_name = declared[0].removeprefix("CCI_ConfigSupport.Data.")
            if declared[0] != f"CCI_ConfigSupport.Data.{type_name}" or type_name not in _TYPES:
                raise CciConfigError("CCI item type is not supported")
            kind = _TYPES[type_name]
            key = identifier, kind
            if key in seen:
                raise CciConfigError("CCI snapshot contains a duplicate item Id and type")
            seen.add(key)
            secret = _bool(item.get("IsPassword", False), "IsPassword")
            optional = _bool(item.get("IsValueOptional", False), "IsValueOptional")
            if "Value" not in item or "DefaultValue" not in item:
                raise CciConfigError("CCI item must declare Value and DefaultValue")
            saved = _value(item["Value"], kind)
            default = _value(item["DefaultValue"], kind)
            entries.append({
                "id": identifier, "kind": kind, "category_id": category_id,
                "description": _text(item.get("Description") or "", "description"),
                "is_optional": optional, "is_password": secret,
                "saved_value": REDACTED if secret else saved,
                "snapshot_default": REDACTED if secret else default,
                "value_redacted": secret,
                "value_encoding": "decimal-text" if kind == "decimal" else "json",
            })
    return {
        "sha256": sha256(data).hexdigest(), "bytes": len(data),
        "item_count": len(entries), "items": entries,
        "origin": "supplied-file", "runtime_verified": False,
    }


def load_snapshot(path: str | Path) -> dict[str, Any]:
    candidate = Path(path).expanduser().absolute()
    if len(str(candidate)) > 4096 or candidate.suffix.casefold() not in {".ccp", ".json"}:
        raise CciConfigError("CCI snapshot must be a .ccp or .json file")
    # The folder may be an alias, as macOS /tmp and /var are; the file itself may not be a link.
    try:
        folder = candidate.parent.resolve(strict=True)
    except (OSError, RuntimeError):
        folder = None
    try:
        opened = None if folder is None else read_confined_regular_file(folder, candidate.name, maximum=MAX_SNAPSHOT_BYTES)
    except OSError as exc:
        raise CciConfigError("CCI snapshot could not be read within its limits") from exc
    if opened is None:
        raise CciConfigError("CCI snapshot must be a regular non-symlink file")
    return parse_snapshot(opened.payload)


def _parameter(symbol: Symbol, index: int) -> str:
    return _unquote(symbol.params.get(index, ""))


def _number(symbol: Symbol, index: int) -> int | None:
    value = _parameter(symbol, index)
    if not re.fullmatch(r"[0-9]{1,5}d", value):
        return None
    result = int(value[:-1])
    return result if result <= 65535 else None


def _profile(program_dir: Path, *, processor: bool) -> dict[str, Any]:
    filename = PROCESSOR_MODULE if processor else STRING_MODULE
    expected_name = "CCI_ConfigProcessor v1.0.5" if processor else "CCI_ConfigItem_String v1.0.5"
    expected = {4: "ProcessorID", 5: "FilePath"} if processor else {
        3: "ProcessorID", 4: "UniqueID", 5: "Category", 6: "Description",
        7: "DefaultValue", 8: "IsOptional,0d,1d", 9: "IsPassword,0d,1d", 10: "MaxStringSize",
    }
    try:
        candidates = list(iter_confined_relative_paths(
            program_dir, str(Path(filename).with_suffix(".ush")), recursive=False,
        ))
        if len(candidates) != 1:
            return {"status": "missing-interface" if not candidates else "ambiguous-interface"}
        opened = read_confined_regular_file(program_dir, candidates[0], maximum=1024 * 1024)
        if opened is None:
            return {"status": "missing-interface"}
        interface = parse_ush(opened.payload)
        text = opened.payload.decode("latin-1").replace("\r\n", "\n")
        matches = (
            interface.symbol_name == expected_name
            and interface.source_filename.casefold() == filename.casefold()
            and all(re.findall(rf"^\s*ParamCue{index}=(.*)$", text, re.MULTILINE) == [cue]
                    for index, cue in expected.items())
        )
        if not processor:
            outputs = [(slot.cue, slot.signal_type) for slot in interface.slots("OutputList2")]
            matches = matches and outputs == [("Value", "Serial")]
            matches = matches and all(
                not interface.slots(family) for family in ("Input", "InputList2", "Output")
            )
            matches = matches and len(interface.slots("Param")) == 9
        return {
            "status": "matched" if matches else "unsupported-interface",
            "ush_sha256": sha256(opened.payload).hexdigest(),
        }
    except (OSError, ValueError):
        return {"status": "unreadable-interface"}


def inspect_cci(
    program: Program, program_dir: str | Path, *,
    snapshot: dict[str, Any] | None = None, processor_handle: int | None = None,
) -> dict[str, Any]:
    snapshot = deepcopy(snapshot)
    processors, items, unsupported = [], [], []
    consumer_count = 0
    profiles: dict[bool, dict[str, Any]] = {}

    def profile_for(symbol: Symbol, *, processor: bool) -> dict[str, Any]:
        if processor not in profiles:
            profiles[processor] = _profile(Path(program_dir), processor=processor)
        profile = dict(profiles[processor])
        valid = symbol.smc == 103
        if not processor:
            valid = valid and not symbol.inputs and set(symbol.outputs) <= {1}
            valid = valid and set(symbol.params) == set(range(1, 11))
            valid = valid and symbol.extras.get("n1O", "0") == "0"
            valid = valid and all(
                program.signals[handle].sig_type == "serial"
                for handle in symbol.outputs.values() if handle in program.signals
            )
        if not valid:
            profile["status"] = "unsupported-instance-layout"
        return profile

    for symbol in sorted(program.symbols.values(), key=lambda value: value.handle):
        name = symbol.name.casefold()
        if name == PROCESSOR_MODULE.casefold():
            if len(processors) >= MAX_CATEGORIES:
                raise CciConfigError("CCI source exceeds the processor count limit")
            processors.append({
                "handle": symbol.handle, "processor_id": _number(symbol, 4),
                "file_path_parameter": _parameter(symbol, 5),
                "interface": profile_for(symbol, processor=True),
            })
        elif name == STRING_MODULE.casefold():
            if len(items) >= MAX_ITEMS:
                raise CciConfigError("CCI source exceeds the item count limit")
            consumer_count += sum(
                len(program.signals[handle].consumers)
                for handle in symbol.outputs.values() if handle in program.signals
            )
            if consumer_count > MAX_CONSUMERS:
                raise CciConfigError("CCI source exceeds the connected-consumer limit")
            profile = profile_for(symbol, processor=False)
            optional, password = _number(symbol, 8), _number(symbol, 9)
            secret = profile["status"] != "matched" or password != 0
            identifier = _parameter(symbol, 4)
            items.append({
                "handle": symbol.handle, "kind": "string", "id": identifier,
                "processor_id": _number(symbol, 3), "default_parameter": 7,
                "source_default": REDACTED if secret else _parameter(symbol, 7),
                "is_optional": bool(optional) if optional in (0, 1) else None,
                "is_password": bool(password) if password in (0, 1) else None,
                "value_redacted": secret, "interface": profile,
                "comparison": "snapshot-not-supplied", "runtime_verified": False,
                "outputs": [
                    {"pin": pin, "signal_handle": handle,
                     "signal_name": program.signals[handle].name,
                     "consumers": [{"handle": consumer, "pin": input_pin}
                                   for consumer, input_pin in program.signals[handle].consumers]}
                    for pin, handle in sorted(symbol.outputs.items()) if handle in program.signals
                ],
            })
        elif name.startswith("cci config ") and name.endswith(".usp"):
            if len(unsupported) >= MAX_ITEMS:
                raise CciConfigError("CCI source exceeds the unsupported-module limit")
            unsupported.append({"handle": symbol.handle, "module": symbol.name})
    if (snapshot is None) != (processor_handle is None):
        raise CciConfigError("CCI snapshot and processor handle must be supplied together")
    if snapshot is not None:
        confidential_ids = {item["id"] for item in items if item["value_redacted"]}
        for entry in snapshot["items"]:
            if entry["kind"] == "string" and entry["id"] in confidential_ids:
                entry.update(saved_value=REDACTED, snapshot_default=REDACTED, value_redacted=True)
        matches = [processor for processor in processors if processor["handle"] == processor_handle]
        if type(processor_handle) is not int or len(matches) != 1:
            raise CciConfigError("CCI processor handle must select one declared processor")
        processor = matches[0]
        if processor["interface"]["status"] != "matched" or processor["processor_id"] is None:
            raise CciConfigError("CCI processor interface or ProcessorID is unverified")
        if sum(row["processor_id"] == processor["processor_id"] for row in processors) != 1:
            raise CciConfigError("CCI ProcessorID is ambiguous in the program")
        selected = [item for item in items if item["processor_id"] == processor["processor_id"]]
        ids = [item["id"] for item in selected]
        if len(ids) != len(set(ids)):
            raise CciConfigError("CCI source contains duplicate item identities")
        saved = {(entry["id"], entry["kind"]): entry for entry in snapshot["items"]}
        for item in items:
            item["comparison"] = "different-processor"
        for item in selected:
            entry = saved.get((item["id"], item["kind"]))
            if entry is None:
                item["comparison"] = "item-not-in-snapshot"
                continue
            secret = item["value_redacted"] or entry["value_redacted"]
            if secret:
                item.update(
                    source_default=REDACTED, saved_value=REDACTED,
                    value_redacted=True, comparison="redacted",
                )
                entry.update(saved_value=REDACTED, snapshot_default=REDACTED, value_redacted=True)
            elif (
                item["interface"]["status"] != "matched" or item["is_optional"] is None
                or not item["id"] or "\\" in item["id"]
            ):
                item["comparison"] = "unverified-source-binding"
            else:
                value = entry["saved_value"]
                item["saved_value"] = value
                if "\\" in item["source_default"]:
                    item["comparison"] = "encoded-source-default"
                elif not item["is_optional"] and value in (None, ""):
                    item["comparison"] = "source-default-fallback"
                else:
                    item["comparison"] = (
                        "same-text" if value == item["source_default"] else "saved-value-differs"
                    )
    return {
        "schema_version": "simplwin.cci-config/v1", "processors": processors,
        "items": items, "unsupported_modules": unsupported, "snapshot": snapshot,
        "selected_processor_handle": processor_handle, "processor_contacted": False,
        "coverage": "top-level declared modules; nested modules are not expanded",
        "snapshot_binding": "operator-selected; running program identity is not verified",
    }


def cci_source_summary(program: Program, program_dir: str | Path) -> dict[str, Any]:
    report = inspect_cci(program, program_dir)
    return {
        "processor_count": len(report["processors"]), "string_item_count": len(report["items"]),
        "unsupported_module_count": len(report["unsupported_modules"]),
        "coverage": report["coverage"], "runtime_values_read": False,
        "configuration_tool": "program_config_report",
    }
