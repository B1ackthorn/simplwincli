from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator

from simplwin_assets import canonical_json
from simplwin_catalog import CatalogResolver
from simplwin_catalog.device_symbols import DeviceSymbolCatalogError, DeviceSymbolCatalogResolver
from smw_parser.device_tree import DeviceTreeError, ethernet_devices, subtree_footprint
from smw_parser.parse_smw import PIN_RE, RawDocument

from .contracts import EDIT_PLAN_SCHEMA_V15, EDIT_PLAN_SCHEMA_V17
from .device_tree import (
    decode_parameter_literal,
    device_parameter_profile,
    draft_device_tree_plan,
    load_donor_programs,
    locked_entrypoint,
    plan_device_tree_edit,
    resolve_locked_simplplus_interface,
    publish_device_tree_outcome,
)
from .engine import AuthoringError, EditOutcome

ROOM_TEMPLATE_RESULT_SCHEMA = "simplwin.room-template-result/v1"
MAX_MAP_BYTES = 4 * 1024 * 1024
_PARAMETER_KEY = re.compile(r"P([1-9][0-9]*)")

_SCHEMA = json.loads(
    (Path(__file__).resolve().parent / "schemas" / "room-template-map-v1.schema.json").read_text(
        encoding="utf-8"
    )
)
_VALIDATOR = Draft202012Validator(_SCHEMA)

REFUSED_KEYS = {
    "cresnet_ports": (
        "RT-CRESNET-UNSUPPORTED",
        "Room templates do not assign Cresnet ports",
    ),
    "ir_ports": (
        "RT-IR-UNSUPPORTED",
        "Room templates do not assign IR ports",
    ),
    "eisc_offsets": (
        "RT-EISC-OUT-OF-SCOPE",
        "EISC join offsets are out of scope for room templates: instances live in one program",
    ),
}

_UNMAPPABLE = {
    "stock": "stock-symbol parameters are typed only through the stock-symbol catalog "
    "(edit-plan/v10), which room templates do not carry yet",
}
DEVICE_PARAMETER_DOMAIN = "constant-literal"


class RoomTemplateError(AuthoringError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def load_room_template_map(path: str | Path) -> dict[str, Any]:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > MAX_MAP_BYTES:
        raise RoomTemplateError("RT-MAP-INVALID", "map must be a bounded regular non-symlink file")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise RoomTemplateError("RT-MAP-INVALID", "map repeats a key")
        return dict(pairs)

    try:
        return json.loads(candidate.read_bytes(), object_pairs_hook=unique)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RoomTemplateError("RT-MAP-INVALID", f"map is invalid JSON: {exc}") from exc


def _refuse_named_keys(value: Any, path: str) -> None:
    if isinstance(value, Mapping):
        for key in sorted(value, key=str):
            if key in REFUSED_KEYS:
                code, reason = REFUSED_KEYS[key]
                raise RoomTemplateError(code, f"{path}.{key}: {reason}")
            _refuse_named_keys(value[key], f"{path}.{key}")
    elif isinstance(value, list):
        for position, item in enumerate(value):
            _refuse_named_keys(item, f"{path}[{position}]")


def validate_room_template_map(room_map: Any) -> dict[str, Any]:
    _refuse_named_keys(room_map, "map")
    errors = sorted(_VALIDATOR.iter_errors(room_map), key=lambda e: (list(map(str, e.absolute_path)), e.message))
    if errors:
        first = errors[0]
        where = "/".join(map(str, first.absolute_path)) or "<root>"
        raise RoomTemplateError("RT-MAP-INVALID", f"{where}: {first.message[:300]}")
    template = room_map["template"]
    if not template["logic_subtrees"] and not template["ethernet_devices"]:
        raise RoomTemplateError("RT-MAP-INVALID", "template names no logic subtree and no device")
    _unique([d["key"] for d in template["ethernet_devices"]], "template device key")
    _unique([d["donor_symbol_handle"] for d in template["ethernet_devices"]], "template device")
    _unique([p["key"] for p in template["module_parameters"]], "template parameter key")
    _unique(
        [(p["donor_symbol_handle"], p["parameter"]) for p in template["module_parameters"]],
        "template module parameter",
    )
    _unique([i["donor_symbol_handle"] for i in template["invariant_parameters"]], "invariant symbol")
    _unique([name.casefold() for name in template["placeholders"]], "placeholder")
    _unique([name.casefold() for name in template["shared_signals"]], "shared signal")
    _unique([i["instance_id"] for i in room_map["instances"]], "instance_id")
    _unique([i["room_name"].casefold() for i in room_map["instances"]], "room_name")
    device_keys = {d["key"] for d in template["ethernet_devices"]}
    domains = {p["key"]: p["domain"] for p in template["module_parameters"]}
    for instance in room_map["instances"]:
        label = f"instance {instance['instance_id']}"
        if set(instance["devices"]) != device_keys:
            raise RoomTemplateError(
                "RT-MAP-INVALID", f"{label}: devices must give exactly {sorted(device_keys)}"
            )
        if set(instance["parameters"]) != set(domains):
            raise RoomTemplateError(
                "RT-MAP-INVALID", f"{label}: parameters must give exactly {sorted(domains)}"
            )
        _unique([name.casefold() for name in instance["signal_bindings"]], f"{label} binding")
        for key, value in instance["parameters"].items():
            wants_bytes = domains[key] == "byte-sequence-literal"
            if wants_bytes != ("bytes_hex" in value):
                raise RoomTemplateError(
                    "RT-MAP-INVALID",
                    f"{label}: parameter {key} ({domains[key]}) needs "
                    f"{'bytes_hex' if wants_bytes else 'literal'}",
                )
    return room_map


def _unique(values: Sequence[Any], label: str) -> None:
    seen: set[Any] = set()
    for value in values:
        if value in seen:
            raise RoomTemplateError("RT-MAP-INVALID", f"{label} {value!r} repeats")
        seen.add(value)


def apply_rename_rules(name: str, rules: Sequence[Mapping[str, str]]) -> str | None:
    """The renamed text under the first matching rule, or None when none matches."""

    for rule in rules:
        source, replacement = rule["from"], rule["to"]
        if rule["kind"] == "prefix":
            marker = "//" if name.startswith("//") else ""
            body = name[len(marker):]
            if body.casefold().startswith(source.casefold()):
                return marker + replacement + body[len(source):]
        elif source.casefold() in name.casefold():
            return re.sub(re.escape(source), lambda _: replacement, name, flags=re.IGNORECASE)
    return None


def _relabel(comment: str, rules: Sequence[Mapping[str, str]], room_from: str, room_to: str) -> str:
    text = apply_rename_rules(comment, rules) or comment
    if room_from != room_to:
        token = re.compile(rf"(?<![0-9A-Za-z]){re.escape(room_from)}(?![0-9A-Za-z])", re.IGNORECASE)
        text = token.sub(lambda _: room_to, text)
    return text


def _is_loopback(address: str | None) -> bool:
    return address is None or address.startswith("127.")


def _is_comment_signal(name: str) -> bool:
    """The // prefix suppresses missing endpoint diagnostics, including at template boundaries."""

    return name.startswith("//")


def _parameter_kind(block: Any) -> str | None:
    """None for a logic SmC=155 module, "simpl+" for SmC=103, else why it is not mappable."""

    if block.get("DvH") is not None:
        return "device"
    code = block.get("SmC")
    if code == "155":
        return None
    if code == "103":
        return "simpl+"
    return "stock"


@dataclass(frozen=True)
class _Lowered:
    operations: list[dict[str, Any]]
    donor_path: Path
    donor_label: str
    instances: list[dict[str, Any]]
    template: dict[str, Any]
    placeholders: frozenset[str]


def _drivers_and_consumers(document: RawDocument) -> tuple[dict[str, int], dict[str, int]]:
    names = {block.get("H"): block.get("Nm") or "" for block in document.blocks if block.obj_type == "Sg"}
    drivers: dict[str, int] = {}
    consumers: dict[str, int] = {}
    for block in document.blocks:
        if block.obj_type != "Sm":
            continue
        for key, value in block.pairs:
            if PIN_RE.fullmatch(key) and value in names:
                table = drivers if key[0] == "O" else consumers
                name = names[value].casefold()
                table[name] = table.get(name, 0) + 1
    return drivers, consumers


def _lower(
    room_map: Mapping[str, Any],
    entry: Any,
    donor_programs: Sequence[str | Path],
) -> _Lowered:
    template = room_map["template"]
    source = template["source"]
    if source["kind"] == "target":
        if donor_programs:
            raise RoomTemplateError(
                "RT-DONOR-UNEXPECTED", "the template source is the target program; supply no donor"
            )
        donor_path = entry.path
        donor_bytes = entry.source
    else:
        named = [Path(p) for p in donor_programs if Path(p).name == source["label"]]
        if len(named) != 1 or len(donor_programs) != 1:
            raise RoomTemplateError(
                "RT-DONOR-MISSING",
                f"supply exactly one donor program, named {source['label']!r}",
            )
        donor_path = named[0].expanduser().absolute()
        loaded = load_donor_programs([donor_path])
        donor_bytes = donor_path.read_bytes()
        if sha256(donor_bytes).hexdigest() not in loaded:
            raise RoomTemplateError("RT-DONOR-MISSING", "donor program changed while loading")
    try:
        donor = RawDocument.parse_bytes(donor_bytes, label=donor_path.name)
        target = RawDocument.parse_bytes(entry.source, label=entry.entrypoint)
    except ValueError as exc:
        raise RoomTemplateError("RT-PROGRAM-INVALID", str(exc)) from exc

    symbols = {block.get("H"): block for block in donor.blocks if block.obj_type == "Sm"}
    try:
        donor_devices = {d["symbol_handle"]: d for d in ethernet_devices(donor)} if template["ethernet_devices"] else {}
        target_devices = ethernet_devices(target) if template["ethernet_devices"] else []
        footprint = subtree_footprint(
            donor,
            [item["donor_symbol_handle"] for item in template["logic_subtrees"]]
            + [item["donor_symbol_handle"] for item in template["ethernet_devices"]],
        )
    except DeviceTreeError as exc:
        raise RoomTemplateError("RT-TEMPLATE-INVALID", str(exc)) from exc

    signals = {s["name"].casefold(): s for s in footprint["signals"]}
    if len(signals) != len(footprint["signals"]):
        repeated = sorted(
            {s["name"] for s in footprint["signals"] if sum(t["name"].casefold() == s["name"].casefold()
                                                          for t in footprint["signals"]) > 1}
        )
        raise RoomTemplateError(
            "RT-TEMPLATE-INVALID", f"template signal name {repeated[0]!r} is not unique in the donor"
        )
    placeholders = frozenset(name.casefold() for name in template["placeholders"])
    declared_shared = frozenset(name.casefold() for name in template["shared_signals"])
    for name in template["shared_signals"]:
        signal = signals.get(name.casefold())
        if signal is None or signal["drivers_inside"]:
            raise RoomTemplateError(
                "RT-MAP-INVALID",
                f"shared signal {name!r} is not a signal the template only reads",
            )
    unknown = sorted(name for name in template["placeholders"] if name.casefold() not in signals)
    if unknown:
        raise RoomTemplateError("RT-MAP-INVALID", f"placeholder {unknown[0]!r} is not a template signal")

    template_devices = []
    for item in template["ethernet_devices"]:
        found = donor_devices.get(item["donor_symbol_handle"])
        if found is None or found["ip_id"] != item["donor_ip_id"].upper() or found["model"] != item["model"]:
            raise RoomTemplateError(
                "RT-TEMPLATE-INVALID",
                f"template device {item['key']}: donor Sm H={item['donor_symbol_handle']} is not a "
                f"{item['model']} at IP-ID {item['donor_ip_id'].upper()}",
            )
        template_devices.append({**item, "donor_ip_id": found["ip_id"], "donor_address": found["address"]})

    template_parameters, invariants = _template_parameters(template, footprint, symbols, entry)

    target_symbols = [block for block in target.blocks if block.obj_type == "Sm"]
    target_names = {
        (block.get("Nm") or "").casefold(): block.get("Nm") for block in target.blocks if block.obj_type == "Sg"
    }
    target_drivers, _ = _drivers_and_consumers(target)
    used_ip_ids = {d["ip_id"]: f"existing device {d['name']!r}" for d in target_devices}
    used_addresses = {
        d["address"]: f"existing device {d['name']!r}" for d in target_devices if not _is_loopback(d["address"])
    }
    domain_of = _uniqueness_domains(template, template_parameters)
    used_values: dict[str, dict[str, str]] = {}
    for item in template_parameters:
        if item["allow_duplicates"]:
            continue
        seen = used_values.setdefault(domain_of[item["key"]], {})
        if item["carriage"] == "device":
            code = str(item["device_symbol"]["code"])

            def same_family(block: Any) -> bool:
                return block.get("DvH") is not None and block.get("SmC") == code
        else:
            family = _module_family(item["module"]["query"])

            def same_family(block: Any) -> bool:
                return _module_family(block.get("Nm") or "") == family
        for block in target_symbols:
            literal = block.get(f"P{item['parameter']}")
            if literal is not None and same_family(block):
                origin = f"target Sm H={block.get('H')} {block.get('Nm')!r}"
                seen.setdefault(_normalised(literal, item["domain"], origin, existing=True), origin)

    device_roots = {item["donor_symbol_handle"] for item in template["ethernet_devices"]}
    commented = [
        (handle, symbols[str(handle)].get("Cmn1"))
        for handle in footprint["symbols"]
        if handle not in device_roots and symbols[str(handle)].get("Cmn1") is not None
    ]

    shared: set[str] = set()
    renamed_owner: dict[str, str] = {}
    operations: list[dict[str, Any]] = []
    instances: list[dict[str, Any]] = []
    for instance in room_map["instances"]:
        iid = instance["instance_id"]
        rules = instance["rename_rules"]
        explicit = {name.casefold(): (name, target_name) for name, target_name in instance["signal_bindings"].items()}
        stray = sorted(name for key, (name, _) in explicit.items() if key not in signals)
        if stray:
            raise RoomTemplateError("RT-BINDING-UNKNOWN", f"instance {iid}: {stray[0]!r} is not a template signal")
        bindings = []
        mapped: dict[str, str] = {}
        boundary = {"kept_shared": [], "bound": {}, "renamed": 0, "placeholders": {}}
        for signal in footprint["signals"]:
            name = signal["name"]
            key = name.casefold()
            room_drives = signal["drivers_inside"] > 0
            if key in explicit:
                renamed = explicit[key][1]
                existing = target_names.get(renamed.casefold())
                if existing is None:
                    if key not in placeholders:
                        raise RoomTemplateError(
                            "RT-BINDING-UNKNOWN",
                            f"instance {iid}: {name!r} is bound to {renamed!r}, which the target does not have; "
                            "a new signal can be bound only to a declared placeholder",
                        )
                    _claim_name(iid, name, renamed, target_names, renamed_owner)
                    boundary["bound"][name] = renamed
                    boundary["placeholders"][name] = renamed
                    mapped[name] = renamed
                    bindings.append({"donor_signal": name, "target_signal": renamed})
                    continue
                if (
                    signal["consumers_inside"]
                    and not room_drives
                    and not target_drivers.get(renamed.casefold())
                    and not _is_comment_signal(renamed)
                    and key not in placeholders
                ):
                    raise RoomTemplateError(
                        "RT-SIGNAL-UNDRIVEN",
                        f"instance {iid}: {name!r} is bound to {renamed!r}, which nothing drives; "
                        "declare it a placeholder or bind a driven signal",
                    )
                renamed = existing
                boundary["bound"][name] = renamed
            elif room_drives:
                renamed = apply_rename_rules(name, rules)
                if renamed is None:
                    if template["unmatched_signals"] == "refuse":
                        raise RoomTemplateError(
                            "RT-SIGNAL-UNMATCHED", f"instance {iid}: no rename rule matches signal {name!r}"
                        )
                    shared.add(key)
                    renamed = name
                    boundary["kept_shared"].append(name)
                else:
                    _claim_name(iid, name, renamed, target_names, renamed_owner)
                    boundary["renamed"] += 1
                    if (
                        not signal["consumers_inside"]
                        and not _is_comment_signal(renamed)
                    ):
                        if key not in placeholders:
                            where = "only outside the template" if signal["consumers_outside"] else "nowhere"
                            raise RoomTemplateError(
                                "RT-SIGNAL-UNDESTINED",
                                f"instance {iid}: {name!r} -> {renamed!r} would have no destination (the donor "
                                f"reads it {where}); bind it, or declare it a placeholder",
                            )
                        boundary["placeholders"][name] = renamed
            else:
                if not _is_comment_signal(name) and key not in declared_shared:
                    rule = apply_rename_rules(name, rules)
                    hint = f"; it matches this instance's rename rules ({name!r} -> {rule!r})" if rule else ""
                    raise RoomTemplateError(
                        "RT-SIGNAL-SHARED-UNDECLARED",
                        f"instance {iid}: the template only reads {name!r}, which is neither bound for this "
                        f"instance nor declared in shared_signals{hint}",
                    )
                renamed = name
                shared.add(key)
                boundary["kept_shared"].append(name)
                if (
                    signal["consumers_inside"]
                    and not target_drivers.get(key)
                    and not _is_comment_signal(name)
                ):
                    if key not in placeholders and key not in target_names:
                        raise RoomTemplateError(
                            "RT-SIGNAL-UNDRIVEN",
                            f"instance {iid}: {name!r} is read by the template and driven nowhere in the target; "
                            "bind it, or declare it a placeholder",
                        )
                    if key in placeholders:
                        boundary["placeholders"][name] = name
            mapped[name] = renamed
            bindings.append({"donor_signal": name, "target_signal": renamed})
        clash = sorted(n for n in renamed_owner if n in shared)
        if clash:
            raise RoomTemplateError(
                "RT-SIGNAL-COLLISION", f"renamed signal {clash[0]!r} equals a shared template signal"
            )

        devices, addresses = _instance_devices(iid, instance, template_devices, used_ip_ids, used_addresses)

        comments = []
        for handle, comment in commented:
            relabelled = _relabel(comment, rules, template["room_name"], instance["room_name"])
            if relabelled != comment:
                comments.append({"donor_symbol_handle": handle, "comment": relabelled})

        parameters = []
        splus = []
        device_parameters = []
        for item in template_parameters:
            value = instance["parameters"][item["key"]]
            literal = value["literal"] if "literal" in value else value["bytes_hex"].upper()
            if not item["allow_duplicates"]:
                domain = domain_of[item["key"]]
                seen = used_values[domain]
                comparable = _normalised(
                    literal if "literal" in value else _bytes_literal(literal),
                    item["domain"],
                    f"instance {iid} parameter {item['key']}",
                )
                if comparable in seen:
                    raise RoomTemplateError(
                        "RT-VALUE-DUPLICATE",
                        f"instance {iid} parameter {item['key']}: {comparable!r} is already used in "
                        f"uniqueness domain {domain!r} by {seen[comparable]}; values must differ unless "
                        "the map allows duplicates",
                    )
                seen[comparable] = f"instance {iid} parameter {item['key']}"
            if item["carriage"] == "device":
                _normalised(literal, item["domain"], f"instance {iid} parameter {item['key']}")
                device_parameters.append(
                    {
                        "donor_symbol_handle": item["donor_symbol_handle"],
                        "device_symbol": item["device_symbol"],
                        "parameter": item["parameter"],
                        "cue": item["cue"],
                        "domain": item["domain"],
                        "current_literal": item["current_literal"],
                        "new_literal": literal,
                    }
                )
                continue
            (splus if item["carriage"] == "simpl+" else parameters).append(
                {
                    "donor_symbol_handle": item["donor_symbol_handle"],
                    "module": item["module"],
                    "parameter": item["parameter"],
                    "cue": item["cue"],
                    "domain": item["domain"],
                    "current_literal": item["current_literal"],
                    "new_value": (
                        {"mode": "bytes", "literal": None, "bytes_hex": literal}
                        if "bytes_hex" in value
                        else {"mode": "literal", "literal": literal, "bytes_hex": None}
                    ),
                }
            )

        device_typed = {"slot_devices": [], "device_parameters": device_parameters} if any(
            item["carriage"] == "device" for item in template_parameters
        ) else {}
        operations.append(
            {
                **device_typed,
                "op": "import-subtrees",
                "operation_id": f"{iid}-import",
                "donor": {"label": donor_path.name},
                "ethernet_devices": devices,
                "logic_subtrees": [
                    {"donor_symbol_handle": i["donor_symbol_handle"], "parent_handle": i["parent_handle"]}
                    for i in template["logic_subtrees"]
                ],
                "signal_bindings": bindings,
                "unmapped_signals": "refuse",
                "pin_bindings": [],
                "reuse_existing_signals": False,
                "keep_donor_addresses": False,
                "symbol_comments": comments,
                "module_parameters": parameters,
                "simplplus_parameters": splus,
                "panel_projects": [
                    {
                        "donor_symbol_handle": item["donor_symbol_handle"],
                        "vtp_file": instance["devices"][item["key"]]["panel_project"]["vtp_file"],
                        "sgd_file": instance["devices"][item["key"]]["panel_project"]["sgd_file"],
                    }
                    for item in template_devices
                    if "panel_project" in instance["devices"][item["key"]]
                ],
            }
        )
        operations.extend(addresses)
        instances.append(
            {
                "instance_id": iid,
                "room_name": instance["room_name"],
                "signal_names": mapped,
                "boundary": boundary,
                "device_keys": [item["key"] for item in template_devices],
                "parameter_keys": [item["key"] for item in template_parameters if item["carriage"] == "module"],
                "simplplus_keys": [item["key"] for item in template_parameters if item["carriage"] == "simpl+"],
                "device_parameter_keys": [
                    item["key"] for item in template_parameters if item["carriage"] == "device"
                ],
                "operation_ids": [f"{iid}-import", *(op["operation_id"] for op in addresses)],
            }
        )

    summary = {
        "source": dict(source),
        "donor_sha256": sha256(donor_bytes).hexdigest(),
        "room_name": template["room_name"],
        "symbols": len(footprint["symbols"]),
        "signals": len(footprint["signals"]),
        "room_outputs": sum(1 for s in footprint["signals"] if s["drivers_inside"]),
        "room_inputs": sum(1 for s in footprint["signals"] if not s["drivers_inside"]),
        "shared_signals": sorted(
            (s["name"] for s in footprint["signals"] if s["name"].casefold() in shared), key=str.casefold
        ),
        "declared_shared": sorted(template["shared_signals"], key=str.casefold),
        "placeholders": sorted(template["placeholders"], key=str.casefold),
        "reserved_roles": footprint["reserved_roles"],
        "ethernet_devices": [
            {k: item[k] for k in ("key", "donor_symbol_handle", "donor_ip_id", "model", "donor_address")}
            for item in template_devices
        ],
        "module_parameters": [
            {k: item[k] for k in ("key", "donor_symbol_handle", "parameter", "cue", "domain",
                                  "current_literal", "allow_duplicates", "carriage")}
            for item in template_parameters
        ],
        "invariant_parameters": invariants,
    }
    return _Lowered(operations, donor_path, donor_path.name, instances, summary, placeholders)


def _normalised(
    value: str, domain: str = "text-literal", origin: str = "value", *, existing: bool = False
) -> str:
    """Normalize by the declared domain so equivalent parameter spellings collide."""

    text = value.strip()
    if text.startswith('"') or text.endswith('"'):
        if len(text) < 2 or not (text.startswith('"') and text.endswith('"')) or '"' in text[1:-1]:
            raise RoomTemplateError("RT-VALUE-AMBIGUOUS", f"{origin} {value!r} has ambiguous SIMPL quoting")
        text = text[1:-1]
    elif '"' in text:
        raise RoomTemplateError("RT-VALUE-AMBIGUOUS", f"{origin} {value!r} has ambiguous SIMPL quoting")
    text = " ".join(text.split()).casefold()
    if domain == "tcp-port-literal":
        match = re.fullmatch(r"([0-9]+)d?", text)
        if match is None and existing:
            return f"text:{text}"
        if match is None:
            raise RoomTemplateError("RT-VALUE-AMBIGUOUS", f"{origin} {value!r} is not a port number")
        return str(int(match.group(1)))
    if domain == "ipv4-address-literal" and re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", text):
        return ".".join(str(int(octet)) for octet in text.split("."))
    if domain == "text-literal" and re.fullmatch(r"[0-9a-f]+", text):
        return text.lstrip("0") or "0"
    if domain == DEVICE_PARAMETER_DOMAIN:
        try:
            return str(decode_parameter_literal(domain, value, origin))
        except DeviceTreeError as exc:
            if existing:
                return f"text:{text}"
            raise RoomTemplateError("RT-VALUE-AMBIGUOUS", str(exc)) from exc
    return text


def _module_family(name: str) -> str:
    """A module's name without its version, so v1.2.0, V1.2.1 and v4.0.X share an ID space."""

    return re.sub(r"\s*v\d+(?:\.[0-9a-z]+)*(?=\.[a-z]+$)", "", name, flags=re.IGNORECASE).casefold()


def _uniqueness_domains(template: Mapping[str, Any], parameters: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """Each mapped key's uniqueness domain: a declared domain spanning keys, else the key itself."""

    by_key = {item["key"]: item for item in parameters}
    domain_of = {key: f"key:{key}" for key in by_key}
    for domain in template["uniqueness_domains"]:
        for key in domain["keys"]:
            item = by_key.get(key)
            if item is None:
                raise RoomTemplateError(
                    "RT-MAP-INVALID", f"uniqueness domain {domain['name']!r} names {key!r}, which is not mapped"
                )
            if item["domain"] == "byte-sequence-literal" or item["allow_duplicates"]:
                raise RoomTemplateError(
                    "RT-MAP-INVALID",
                    f"uniqueness domain {domain['name']!r}: {key!r} is a byte sequence or allows duplicates",
                )
            if not domain_of[key].startswith("key:"):
                raise RoomTemplateError("RT-MAP-INVALID", f"{key!r} is in two uniqueness domains")
            domain_of[key] = domain["name"]
    return domain_of


def _bytes_literal(bytes_hex: str) -> str:
    return "".join(f"\\x{byte:02X}" for byte in bytes.fromhex(bytes_hex))


def _claim_name(
    iid: str, name: str, renamed: str, target_names: Mapping[str, Any], owners: dict[str, str]
) -> None:
    key = renamed.casefold()
    if key in target_names:
        raise RoomTemplateError(
            "RT-SIGNAL-COLLISION",
            f"instance {iid}: {name!r} renames to {renamed!r}, which the target already has",
        )
    owner = owners.get(key)
    if owner is not None:
        raise RoomTemplateError(
            "RT-SIGNAL-COLLISION",
            f"instance {iid}: {name!r} renames to {renamed!r}, which {owner} also creates",
        )
    owners[key] = f"instance {iid} ({name!r})"


def _simplplus_parameter(item: Mapping[str, Any], block: Any, current: str, entry: Any) -> dict[str, Any]:
    label = f"template parameter {item['key']}: Sm H={item['donor_symbol_handle']} {block.get('Nm')!r}"
    try:
        resolved = resolve_locked_simplplus_interface(entry.store, entry.context.lock, block.get("Nm") or "")
        cue, signal_type = resolved.parameter(item["parameter"])
    except AuthoringError as exc:
        raise RoomTemplateError("RT-PARAMETER-UNTYPED", f"{label} P{item['parameter']}: {exc}") from exc
    if signal_type != "String" or cue == "[~UNUSED~]":
        raise RoomTemplateError(
            "RT-PARAMETER-UNTYPED",
            f"{label} P{item['parameter']} {cue!r} is declared {signal_type or 'untyped'}; only a SIMPL+ "
            "STRING_PARAMETER has a typed domain; declare it invariant",
        )
    if item["domain"] not in {"text-literal", "ipv4-address-literal"}:
        raise RoomTemplateError(
            "RT-PARAMETER-UNTYPED", f"{label} P{item['parameter']}: a STRING_PARAMETER takes text or IPv4 domains"
        )
    return {
        **item,
        "carriage": "simpl+",
        "allow_duplicates": item.get("allow_duplicates", False),
        "module": {
            "query": block.get("Nm"),
            "version": resolved.usp.version,
            "expected_asset_id": resolved.usp.asset_id,
            "expected_usp_sha256": resolved.usp.sha256,
            "expected_ush_asset_id": resolved.ush.asset_id,
            "expected_ush_sha256": resolved.ush.sha256,
        },
        "cue": cue,
        "current_literal": current,
    }


def _device_parameter(item: Mapping[str, Any], block: Any, current: str, entry: Any) -> dict[str, Any]:
    label = f"template parameter {item['key']}: Sm H={item['donor_symbol_handle']} {block.get('Nm')!r}"
    code = block.get("SmC") or ""
    try:
        resolution = DeviceSymbolCatalogResolver(entry.store, entry.context.lock).resolve(code)
        parameter = device_parameter_profile(block, resolution.entry, item["parameter"], label)
        if item["domain"] != parameter.domain:
            raise DeviceTreeError(
                "DT-PARAMETER-DOMAIN",
                f"{label}: P{item['parameter']} {parameter.cue!r} is {parameter.domain}, not {item['domain']}",
            )
        decode_parameter_literal(parameter.domain, current, f"{label} current")
    except DeviceSymbolCatalogError as exc:
        raise RoomTemplateError(
            "RT-PARAMETER-UNTYPED", f"{label} P{item['parameter']}: {exc}; declare it invariant"
        ) from exc
    except DeviceTreeError as exc:
        raise RoomTemplateError("RT-PARAMETER-UNTYPED", f"{exc}; declare it invariant") from exc
    descriptor = resolution.descriptor
    return {
        **item,
        "carriage": "device",
        "allow_duplicates": item.get("allow_duplicates", False),
        "device_symbol": {
            "query": code,
            "version": descriptor.version,
            "expected_asset_id": descriptor.asset_id,
            "expected_sha256": descriptor.sha256,
            "expected_entry_digest": resolution.entry.entry_digest,
            "code": resolution.entry.code,
        },
        "cue": parameter.cue,
        "current_literal": current,
    }


def _template_parameters(
    template: Mapping[str, Any], footprint: Mapping[str, Any], symbols: Mapping[str, Any], entry: Any
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    resolver = CatalogResolver(entry.store, entry.context.lock)
    members = set(footprint["symbols"])
    mapped: dict[tuple[int, int], dict[str, Any]] = {}
    out = []
    for item in template["module_parameters"]:
        handle = item["donor_symbol_handle"]
        block = symbols.get(str(handle))
        if block is None or handle not in members:
            raise RoomTemplateError(
                "RT-TEMPLATE-INVALID",
                f"template parameter {item['key']}: donor Sm H={handle} is not in the template",
            )
        kind = _parameter_kind(block)
        if kind not in (None, "simpl+", "device"):
            raise RoomTemplateError(
                "RT-PARAMETER-UNMAPPABLE",
                f"template parameter {item['key']}: Sm H={handle} {block.get('Nm')!r} P{item['parameter']}: "
                f"{_UNMAPPABLE[kind]}; declare it invariant",
            )
        query = block.get("Nm") or ""
        current = block.get(f"P{item['parameter']}")
        if current is None:
            raise RoomTemplateError(
                "RT-TEMPLATE-INVALID",
                f"template parameter {item['key']}: Sm H={handle} carries no P{item['parameter']}",
            )
        if kind == "simpl+":
            resolved = _simplplus_parameter(item, block, current, entry)
        elif kind == "device":
            resolved = _device_parameter(item, block, current, entry)
        else:
            try:
                resolution = resolver.resolve_module(query)
            except (RuntimeError, ValueError) as exc:
                raise RoomTemplateError(
                    "RT-MODULE-UNRESOLVED",
                    f"template parameter {item['key']}: {query!r} does not resolve from the locked catalog",
                ) from exc
            interface = resolution.interface
            if interface is None or not 1 <= item["parameter"] <= len(interface.parameters):
                raise RoomTemplateError(
                    "RT-TEMPLATE-INVALID",
                    f"template parameter {item['key']}: {query!r} declares no parameter {item['parameter']}",
                )
            descriptor = resolution.descriptor
            resolved = {
                **item,
                "carriage": "module",
                "allow_duplicates": item.get("allow_duplicates", False),
                "module": {
                    "query": query,
                    "version": descriptor.version,
                    "expected_asset_id": descriptor.asset_id,
                    "expected_sha256": descriptor.sha256,
                    "expected_interface_sha256": interface.interface_sha256,
                },
                "cue": interface.parameters[item["parameter"] - 1],
                "current_literal": current,
            }
        mapped[(handle, item["parameter"])] = resolved
        out.append(resolved)

    declared = {item["donor_symbol_handle"]: item["parameters"] for item in template["invariant_parameters"]}
    invariants = []
    for handle in footprint["symbols"]:
        block = symbols[str(handle)]
        indices = sorted(int(m.group(1)) for k, _ in block.pairs if (m := _PARAMETER_KEY.fullmatch(k)))
        if not indices:
            if handle in declared:
                raise RoomTemplateError(
                    "RT-MAP-INVALID", f"invariant_parameters names Sm H={handle}, which carries no parameter"
                )
            continue
        unmapped = [n for n in indices if (handle, n) not in mapped]
        covered = set(declared.get(handle) or ())
        extra = sorted(covered - set(indices))
        if extra:
            raise RoomTemplateError(
                "RT-MAP-INVALID", f"invariant_parameters names P{extra[0]} of Sm H={handle}, which it lacks"
            )
        both = sorted(covered & {n for h, n in mapped if h == handle})
        if both:
            raise RoomTemplateError(
                "RT-MAP-INVALID", f"P{both[0]} of Sm H={handle} is both mapped and declared invariant"
            )
        missing = [n for n in unmapped if n not in covered]
        if missing:
            raise RoomTemplateError(
                "RT-PARAMETER-UNDECLARED",
                f"Sm H={handle} {block.get('Nm')!r} ({block.get('Cmn1') or 'no comment'}) parameter(s) "
                f"{', '.join(f'P{n}' for n in missing)} are neither mapped per instance nor declared invariant",
            )
        for number in sorted(covered):
            invariants.append(
                {
                    "donor_symbol_handle": handle,
                    "symbol": block.get("Nm"),
                    "parameter": number,
                    "value": block.get(f"P{number}"),
                    "kind": _parameter_kind(block) or "module",
                }
            )
    stray = sorted(set(declared) - set(footprint["symbols"]))
    if stray:
        raise RoomTemplateError("RT-MAP-INVALID", f"invariant_parameters names Sm H={stray[0]} outside the template")
    return out, invariants


def _instance_devices(
    iid: str,
    instance: Mapping[str, Any],
    template_devices: Sequence[Mapping[str, Any]],
    used_ip_ids: dict[str, str],
    used_addresses: dict[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    devices = []
    addresses = []
    for item in template_devices:
        given = instance["devices"][item["key"]]
        ip_id = given["ip_id"].upper()
        if ip_id in used_ip_ids:
            raise RoomTemplateError(
                "RT-IP-ID-COLLISION",
                f"instance {iid} device {item['key']}: IP-ID {ip_id} is already used by {used_ip_ids[ip_id]}",
            )
        used_ip_ids[ip_id] = f"instance {iid} device {item['key']}"
        address = given["address"]
        if not _is_loopback(address):
            if address in used_addresses:
                raise RoomTemplateError(
                    "RT-ADDRESS-COLLISION",
                    f"instance {iid} device {item['key']}: address {address} is already used by "
                    f"{used_addresses[address]}",
                )
            used_addresses[address] = f"instance {iid} device {item['key']}"
        devices.append(
            {
                "donor_symbol_handle": item["donor_symbol_handle"],
                "donor_ip_id": item["donor_ip_id"],
                "model": item["model"],
                "ip_id": ip_id,
                "name": given["name"],
            }
        )
        if address != item["donor_address"]:
            if item["donor_address"] is None:
                raise RoomTemplateError(
                    "RT-ADDRESS-UNSUPPORTED",
                    f"template device {item['key']} carries no IP address record to set",
                )
            addresses.append(
                {
                    "op": "set-ethernet-address",
                    "operation_id": f"{iid}-address-{item['key']}",
                    "model": item["model"],
                    "ip_id": ip_id,
                    "current_address": item["donor_address"],
                    "new_address": address,
                }
            )
    return devices, addresses


def _measure_boundary(
    document: RawDocument, symbol_handles: set[str], created: set[str], placeholders: Mapping[str, str]
) -> dict[str, Any]:
    """Undriven and undestined signals at one instance's edge, measured on the candidate."""

    names = {block.get("H"): block.get("Nm") or "" for block in document.blocks if block.obj_type == "Sg"}
    drivers, consumers = _drivers_and_consumers(document)
    reads: set[str] = set()
    writes: set[str] = set()
    for block in document.blocks:
        if block.obj_type == "Sm" and block.get("H") in symbol_handles:
            for key, value in block.pairs:
                if PIN_RE.fullmatch(key) and value in names and not _is_comment_signal(names[value]):
                    (writes if key[0] == "O" else reads).add(names[value])
    declared = {name.casefold() for name in placeholders.values()}
    undriven = sorted((n for n in reads if not drivers.get(n.casefold())), key=str.casefold)
    undestined = sorted((n for n in writes if not consumers.get(n.casefold())), key=str.casefold)
    new_undriven = [n for n in undriven if n.casefold() in created and n.casefold() not in declared]
    new_undestined = [n for n in undestined if n.casefold() in created and n.casefold() not in declared]
    return {
        "undriven": len(undriven),
        "undestined": len(undestined),
        "undriven_new_undeclared": new_undriven,
        "undestined_new_undeclared": new_undestined,
        "undriven_existing": sorted(n for n in undriven if n.casefold() not in created),
    }


def _instance_listing(
    lowered: _Lowered, report: Mapping[str, Any], candidate: bytes
) -> list[dict[str, Any]]:
    document = RawDocument.parse_bytes(candidate, label="candidate")
    symbols = {block.get("H"): block for block in document.blocks if block.obj_type == "Sm"}
    evidence = {item["operation_id"]: item for item in report["operations"]}
    out = []
    for instance in lowered.instances:
        iid = instance["instance_id"]
        imported = evidence[f"{iid}-import"]
        names = {donor: target for donor, target in instance["signal_names"].items()}
        created = {s["name"].casefold() for s in imported["signals"]["created"]}
        symbol_rows = []
        for donor_handle, handle in imported["handle_maps"]["Sm"]:
            block = symbols[str(handle)]
            symbol_rows.append(
                {
                    "handle": handle,
                    "donor_handle": donor_handle,
                    "name": block.get("Nm"),
                    "comment": block.get("Cmn1"),
                }
            )
        addresses = {
            evidence[op_id]["ip_id"]: evidence[op_id]["to"] for op_id in instance["operation_ids"][1:]
        }
        devices = []
        for key, device in zip(instance["device_keys"], imported["devices"]):
            devices.append(
                {
                    "key": key,
                    "ip_id": device["ip_id"],
                    "name": device["name"],
                    "model": device["model"],
                    "address": addresses.get(device["ip_id"], device["donor_address"]),
                    "symbol_handle": device["symbol_handle"],
                    "device_handle": device["device_handle"],
                }
            )
        boundary = instance["boundary"]
        measured = _measure_boundary(
            document,
            {str(handle) for _, handle in imported["handle_maps"]["Sm"]},
            created,
            boundary["placeholders"],
        )
        if measured["undriven_new_undeclared"] or measured["undestined_new_undeclared"]:
            raise RoomTemplateError(
                "RT-BOUNDARY",
                f"instance {iid}: the candidate leaves new signals undriven "
                f"{measured['undriven_new_undeclared'][:3]} or without destination "
                f"{measured['undestined_new_undeclared'][:3]} that the map does not declare",
            )
        out.append(
            {
                "instance_id": iid,
                "room_name": instance["room_name"],
                "operation_ids": list(instance["operation_ids"]),
                "symbols": symbol_rows,
                "signals": {
                    "created": [
                        {"handle": s["handle"], "name": s["name"], "signal_type": s["signal_type"]}
                        for s in imported["signals"]["created"]
                    ],
                    "shared": [
                        {"handle": s["handle"], "name": s["name"], "signal_type": s["signal_type"]}
                        for s in imported["signals"]["reused"]
                    ],
                    "reserved": imported["signals"]["reserved"],
                    "renamed_from": {
                        donor: target
                        for donor, target in sorted(names.items(), key=lambda kv: kv[0].casefold())
                        if target.casefold() in created and donor != target
                    },
                    "bound": dict(sorted(boundary["bound"].items(), key=lambda kv: kv[0].casefold())),
                    "kept_shared": sorted(boundary["kept_shared"], key=str.casefold),
                    "placeholders": dict(sorted(boundary["placeholders"].items(), key=lambda kv: kv[0].casefold())),
                },
                "boundary": {
                    "undriven": measured["undriven"],
                    "undestined": measured["undestined"],
                    "undriven_existing": measured["undriven_existing"],
                    "placeholders": len(boundary["placeholders"]),
                },
                "devices": devices,
                "module_parameters": [
                    {
                        "key": key,
                        "symbol_handle": item["symbol_handle"],
                        "parameter": item["parameter"],
                        "cue": item["cue"],
                        "domain": item["domain"],
                        "replacement": item["replacement"],
                    }
                    for key, item in zip(instance["parameter_keys"], imported["module_parameters"])
                ]
                + [
                    {
                        "key": key,
                        "symbol_handle": item["symbol_handle"],
                        "parameter": item["parameter"],
                        "cue": item["cue"],
                        "domain": item["domain"],
                        "replacement": item["replacement"],
                    }
                    for key, item in zip(instance["simplplus_keys"], imported["simplplus_parameters"])
                ],
                "device_parameters": [
                    {
                        "key": key,
                        "symbol_handle": item["symbol_handle"],
                        "parameter": item["parameter"],
                        "cue": item["cue"],
                        "domain": item["domain"],
                        "before": item["before"],
                        "after": item["after"],
                    }
                    for key, item in zip(instance["device_parameter_keys"], imported.get("device_parameters", []))
                ],
                "symbol_comments": len(imported["symbol_comments"]),
            }
        )
    return out


def _result(
    room_map: Mapping[str, Any], lowered: _Lowered, plan: Mapping[str, Any], outcome: EditOutcome
) -> dict[str, Any]:
    report = outcome.report
    instances = _instance_listing(lowered, report, outcome.source_bytes)
    return {
        "schema_version": ROOM_TEMPLATE_RESULT_SCHEMA,
        "success": True,
        "mode": report["mode"],
        "map_sha256": sha256(canonical_json(room_map)).hexdigest(),
        "template": lowered.template,
        "edit_plan": dict(plan),
        "edit_plan_sha256": report["edit_plan_sha256"],
        "transaction_id": report["transaction_id"],
        "source": report["source"],
        "totals": {
            "instances": len(instances),
            "symbols": sum(len(i["symbols"]) for i in instances),
            "signals_created": sum(len(i["signals"]["created"]) for i in instances),
            "devices": sum(len(i["devices"]) for i in instances),
            "module_parameters": sum(len(i["module_parameters"]) for i in instances),
            "invariant_parameters": len(lowered.template["invariant_parameters"]) * len(instances),
            "placeholders": sum(i["boundary"]["placeholders"] for i in instances),
            "undriven": sum(i["boundary"]["undriven"] for i in instances),
            "undestined": sum(i["boundary"]["undestined"] for i in instances),
        },
        "instances": instances,
        "lint": report["lint"],
        "validation": {
            **report["validation"],
            "map_schema": "passed",
            "collisions": "passed",
            "parameter_coverage": "passed",
            "room_boundary": "passed",
        },
        "publication": report["publication"],
        "device_tree_result": dict(report),
        "unsupported": {
            "cresnet_ports": REFUSED_KEYS["cresnet_ports"][1],
            "ir_ports": REFUSED_KEYS["ir_ports"][1],
            "eisc_offsets": REFUSED_KEYS["eisc_offsets"][1],
        },
        "remaining_gates": report["remaining_gates"],
    }


def _planned(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    room_map: Mapping[str, Any] | str | Path,
    donor_programs: Sequence[str | Path],
    project_root: str | Path | None,
) -> tuple[dict[str, Any], _Lowered, dict[str, Any], EditOutcome]:
    value = room_map if isinstance(room_map, Mapping) else load_room_template_map(room_map)
    validated = validate_room_template_map(json.loads(json.dumps(value)))
    entry = locked_entrypoint(manifest_path, lock_path, asset_store, project_root)
    lowered = _lower(validated, entry, list(donor_programs))
    plan = draft_device_tree_plan(
        manifest_path,
        lock_path,
        asset_store,
        lowered.operations,
        donor_programs=[lowered.donor_path],
        project_root=project_root,
        schema_version=(
            EDIT_PLAN_SCHEMA_V17
            if any("device_parameters" in op for op in lowered.operations)
            else EDIT_PLAN_SCHEMA_V15
        ),
    )
    outcome = plan_device_tree_edit(
        manifest_path, lock_path, asset_store, plan,
        donor_programs=[lowered.donor_path], project_root=project_root,
    )
    return validated, lowered, plan, outcome


def plan_room_template(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    room_map: Mapping[str, Any] | str | Path,
    *,
    donor_programs: Sequence[str | Path] = (),
    project_root: str | Path | None = None,
) -> EditOutcome:
    """Lower the map to one v15 (or, with device-symbol parameters, v17) plan and prove it; writes nothing."""

    validated, lowered, plan, outcome = _planned(
        manifest_path, lock_path, asset_store, room_map, donor_programs, project_root
    )
    return EditOutcome(outcome.source_bytes, _result(validated, lowered, plan, outcome))


def apply_room_template(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    room_map: Mapping[str, Any] | str | Path,
    output: str | Path,
    *,
    donor_programs: Sequence[str | Path] = (),
    project_root: str | Path | None = None,
) -> EditOutcome:
    """Prove the plan and the room boundary, then publish the candidate to a new file."""

    validated, lowered, plan, outcome = _planned(
        manifest_path, lock_path, asset_store, room_map, donor_programs, project_root
    )
    _result(validated, lowered, plan, outcome)
    published = publish_device_tree_outcome(outcome, output, project=(manifest_path, lock_path, asset_store, project_root))
    return EditOutcome(published.source_bytes, _result(validated, lowered, plan, published))
