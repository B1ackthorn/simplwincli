"""Source construction contracts derived from selected library definitions."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Any, Mapping

from simplwin_assets import AssetStore, canonical_json
from smw_parser.bounded_io import read_verified
from smw_parser.module_inline import decode_shifted_module_body, plaintext_region
from smw_parser.parse_smw import Program, RawDocument

SUPPORTED_STOCK_CODES = frozenset({1, 3, 9, 16, 20, 32, 56, 98, 101, 205})
MAX_PINS = 4096
PARAMETER_CONSTRAINT = re.compile(r"(?:\[[A-Za-z0-9\-]+\](?:\{[0-9]+(?:,[0-9]+)?\})?)+")
CONSTRUCTION_SCHEMA = "simplwin.library-construction/v1"


class ConstructionError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class ConstructionPin:
    index: int
    cue: str
    signal_types: tuple[str, ...]
    policy: str

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "cue": self.cue, "signal_types": list(self.signal_types), "policy": self.policy}


@dataclass(frozen=True)
class ConstructionParameter:
    index: int
    cue: str
    domains: tuple[str, ...]
    default: str | None = None
    pattern: str | None = None
    source_examples: tuple[tuple[int, int, str], ...] = ()
    choices: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        document = {"index": self.index, "cue": self.cue, "domains": list(self.domains),
                    "default": self.default, "pattern": self.pattern,
                    "source_examples": [{"symbol_code": code, "parameter": index, "expression": expression}
                                        for code, index, expression in self.source_examples]}
        # Present only for a list parameter, so every other construction keeps its identity.
        return {**document, "choices": list(self.choices)} if self.choices else document


@dataclass(frozen=True)
class ComponentConstruction:
    kind: str
    name: str
    code: int
    inputs: tuple[ConstructionPin, ...]
    outputs: tuple[ConstructionPin, ...]
    parameters: tuple[ConstructionParameter, ...]
    group_fields: tuple[tuple[str, str], ...] = ()
    match_variable_types: bool = False
    fixed_inputs: int = 0
    fixed_outputs: int = 0
    help: str | None = None

    def to_dict(self) -> dict[str, Any]:
        document = {
            "schema_version": CONSTRUCTION_SCHEMA, "kind": self.kind, "name": self.name, "code": self.code,
            "shape": {"inputs": len(self.inputs), "outputs": len(self.outputs), "parameters": len(self.parameters)},
            "inputs": [p.to_dict() for p in self.inputs], "outputs": [p.to_dict() for p in self.outputs],
            "parameters": [p.to_dict() for p in self.parameters], "group_fields": [list(p) for p in self.group_fields],
            "match_variable_types": self.match_variable_types,
            "fixed_inputs": self.fixed_inputs, "fixed_outputs": self.fixed_outputs,
            "provider": "ide", "native_support": "requires-project-analysis", "help": self.help,
        }
        identity = {**document, "provider": "vendor-local"}
        return {**document, "sha256": sha256(canonical_json(identity)).hexdigest()}


def _number(fields: Mapping[str, str], key: str, default: int = 0) -> int:
    value = fields.get(key, str(default))
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or not 0 <= int(value) <= MAX_PINS:
        raise ConstructionError("LIBRARY-SHAPE", f"{key} is not a supported cardinality")
    return int(value)


def _shape(value: Mapping[str, int] | None) -> dict[str, int]:
    if value is None:
        return {}
    if not isinstance(value, Mapping) or set(value) - {"inputs", "outputs", "parameters"}:
        raise ConstructionError("LIBRARY-SHAPE", "shape keys are inputs, outputs and parameters")
    if any(type(n) is not int or not 0 <= n <= MAX_PINS for n in value.values()):
        raise ConstructionError("LIBRARY-SHAPE", f"shape counts must be integers in 0..{MAX_PINS}")
    return dict(value)


def _at(fields: Mapping[str, str], prefix: str, position: int, default: str, *, cue: bool = False) -> str:
    found = [(int(key[len(prefix):]), value) for key, value in fields.items()
             if key.startswith(prefix) and key[len(prefix):].isdecimal() and int(key[len(prefix):]) <= position]
    if not found:
        return default.replace("#", str(position)) if cue else default
    start, value = max(found)
    if cue:
        if "#" in value:
            return value.replace("#", str(position - start + 1))
        if start != position:
            raise ConstructionError("LIBRARY-CUE-EXPANSION", f"{prefix}{position} has no declared cue or repeat template")
    return value


def _signal_types(value: str) -> tuple[str, ...]:
    values = set(value.split("|"))
    if not values or values - {"Digital", "Analog", "Serial", "String"}:
        raise ConstructionError("LIBRARY-PIN-TYPE", f"unsupported signal declaration {value!r}")
    return tuple(t for t, spellings in [("digital", {"Digital"}), ("analog", {"Analog"}), ("serial", {"Serial", "String"})]
                 if values & spellings)


# Alternatives no validator here reads. Leaving one out of a declaration only narrows what is accepted.
_UNREAD_PARAMETER_TYPES = frozenset({"FileName", "HexAddress", "Any"})


def _domains(value: str) -> tuple[str, ...]:
    mapping = {"Time": "duration", "Constant": "constant", "Percent": "constant", "String": "string"}
    values = value.split("|")
    read = [v for v in values if v in mapping]
    if not read or any(v not in mapping and v not in _UNREAD_PARAMETER_TYPES for v in values):
        raise ConstructionError("LIBRARY-PARAMETER-TYPE", f"unsupported parameter declaration {value!r}")
    return tuple(dict.fromkeys(mapping[v] for v in read))


def _list_parameter(cue: str) -> tuple[str, tuple[str, ...]]:
    name, *choices = cue.split(",")
    if not name or not choices or any(not c or c != c.strip() for c in choices) or len(set(choices)) != len(choices):
        raise ConstructionError("LIBRARY-PARAMETER-TYPE", f"list parameter {cue!r} does not name its values")
    return name, tuple(choices)


def _stock_counts(fields: Mapping[str, str], requested: Mapping[str, int]) -> tuple[int, int, int]:
    fixed = [_number(fields, "NumFixed" + label) for label in ["Inputs", "Outputs", "Params"]]
    maximum = [_number(fields, "MaxVariable" + label) for label in ["Inputs", "Outputs", "Params"]]
    mode = fields.get("Expand", "expand_separately")
    minimum = [_number(fields, "MinVariable" + label,
                       0 if n == 2 and mode == "expand_parameters_with_total_inputs_and_outputs" else (1 if maximum[n] else 0))
               for n, label in enumerate(["Inputs", "Outputs", "Params"])]
    keys = ["inputs", "outputs", "parameters"]
    variable = [requested.get(key, fixed[n] + minimum[n]) - fixed[n] for n, key in enumerate(keys)]

    def bind(target: int, count: int) -> None:
        if keys[target] in requested and variable[target] != count:
            raise ConstructionError("LIBRARY-SHAPE-COUPLING", f"{mode} requires {keys[target]}={fixed[target] + count}")
        variable[target] = count

    if mode == "expand_inputs_with_outputs":
        if "outputs" in requested and "inputs" not in requested:
            bind(0, variable[1])
        bind(1, variable[0])
    elif mode in {"expand_outputs_with_params", "expand_outputs_with_2_parameters"}:
        multiplier = 2 if mode.endswith("2_parameters") else 1
        bind(2, variable[1] * multiplier)
    elif mode == "expand_p_with_i_xor_o":
        if variable[0] != 1 and variable[1] != 1:
            raise ConstructionError("LIBRARY-SHAPE-COUPLING", "Analog Initialize requires one input or one output")
        bind(2, max(variable[0], variable[1]))
    elif mode == "expand_parameters_with_total_inputs_and_outputs":
        bind(2, variable[0] + variable[1])
    elif mode != "expand_separately":
        raise ConstructionError("LIBRARY-EXPANSION-UNSUPPORTED", f"expansion rule {mode!r} is not supported")
    for n, key in enumerate(keys):
        if not minimum[n] <= variable[n] <= maximum[n] or fixed[n] + variable[n] > MAX_PINS:
            raise ConstructionError("LIBRARY-SHAPE", f"{key} must be in {fixed[n] + minimum[n]}..{fixed[n] + maximum[n]}")
    return tuple(fixed[n] + variable[n] for n in range(3))


def _stock(entry: Mapping[str, Any], requested: Mapping[str, int]) -> ComponentConstruction:
    definition = entry["definition"]
    fields = definition["fields"]
    if definition.get("compact_fields") != fields:
        raise ConstructionError("LIBRARY-DEFINITION-VARIANTS", "full and compact symbol definitions do not agree")
    code = _number(fields, "Code")
    if code not in SUPPORTED_STOCK_CODES or fields.get("DeviceCode", "0") != "0":
        raise ConstructionError("LIBRARY-CONSTRUCTOR-UNSUPPORTED", "this stock family has no qualified source constructor")
    if any("List2" in key or "List3" in key for key in fields):
        raise ConstructionError("LIBRARY-EXPANSION-UNSUPPORTED", "multiple pin lists are not supported by this constructor")
    inputs, outputs, parameters = _stock_counts(fields, requested)

    def pins(direction: str, count: int) -> tuple[ConstructionPin, ...]:
        result = []
        for index in range(1, count + 1):
            cue = _at(fields, direction + "Cue", index, direction[0].lower() + "#", cue=True)
            types = _signal_types(_at(fields, direction + "SigType", index, "Digital"))
            policy = "optional" if cue.startswith("[") and cue.endswith("]") else "required"
            result.append(ConstructionPin(index, cue, types, policy))
        return tuple(result)

    params = tuple(ConstructionParameter(
        index, _at(fields, "ParamCue", index, "p#", cue=True),
        _domains(_at(fields, "ParamSigType", index, "Constant")),
    ) for index in range(1, parameters + 1))
    return ComponentConstruction("symbol", fields["Name"], code, pins("Input", inputs), pins("Output", outputs), params,
                                 match_variable_types=fields.get("MatchVL1Types") == "True",
                                 fixed_inputs=_number(fields, "NumFixedInputs"), fixed_outputs=_number(fields, "NumFixedOutputs"),
                                 help=fields.get("HelpID"))


def construct_macro(name: str, source: bytes, shape: Mapping[str, int] | None = None, *,
                    layout_by_cue: bool = False) -> ComponentConstruction:
    """Derive the macro contract from its header and public arguments, preserving non-wireable layout positions."""

    from simplwin_authoring.group_state import public_cue_group_marker
    from simplwin_authoring.module_insertion import ModuleInsertionError, _group_fields
    from .catalog import ModulePin

    requested = _shape(shape)
    try:
        document = RawDocument.parse_bytes(plaintext_region(decode_shifted_module_body(source)))
    except ValueError as exc:
        raise ConstructionError("LIBRARY-MODULE-SOURCE", "module source cannot be decoded") from exc
    headers = [b for b in document.blocks if b.obj_type == "Symbol"]
    arguments = [b for b in document.blocks if b.obj_type == "Sm" and b.get("SmC") == "55"]
    if len(headers) != 1 or len(arguments) != 1:
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "module requires one header and one argument definition")
    header, argument = headers[0], arguments[0]
    fields = dict(header.pairs)
    if any(fields[key] != value for key, value in header.pairs):
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "module header fields repeat with different values")
    if any(_number(fields, key) for key in fields if key.startswith(("MinVariable", "MaxVariable"))):
        raise ConstructionError("LIBRARY-MODULE-VARIABLE", "variable macro expansion requires an independently classified body contract")
    counts = {key: _number(fields, "NumFixed" + label)
              for key, label in [("inputs", "Inputs"), ("outputs", "Outputs"), ("parameters", "Params")]}
    if any(counts[key] != value for key, value in requested.items()):
        raise ConstructionError("LIBRARY-SHAPE", f"module has fixed shape {counts}")
    program = Program.from_raw(document)
    if argument.get_int("H") not in program.symbols:
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "public argument handle is not addressable")
    for kind in ["Sm", "Sg"]:
        entities = [b for b in document.blocks if b.obj_type == kind]
        if any(len(b.get_all(key)) > 1 for b in entities for key in ("ObjTp", "H", "SmC", "SgTp")):
            raise ConstructionError("LIBRARY-MODULE-INTERFACE", "module source identity or type fields repeat")
        handles = [b.get_int("H") for b in entities]
        if None in handles or len(handles) != len(set(handles)) or any(len(b.get_all("H")) != 1 for b in entities):
            raise ConstructionError("LIBRARY-MODULE-INTERFACE", "module source handles are ambiguous")
    keys = [key for key, _ in argument.pairs if re.fullmatch(r"[IOP][1-9][0-9]*", key)]
    if len(keys) != len(set(keys)):
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "module argument positions repeat")
    public = program.symbols[argument.get_int("H")]
    referenced = {h for s in program.symbols.values() if s.smc != 55 for h in (*s.inputs.values(), *s.outputs.values())}
    group_fields = []

    def pins(direction: str, count: int, bindings: Mapping[int, int]) -> tuple[ConstructionPin, ...]:
        if set(bindings) != set(range(1, count + 1)):
            raise ConstructionError("LIBRARY-MODULE-INTERFACE", f"{direction} source bindings disagree with declared cardinality")
        result, grouped, names = [], [], set()
        for index in range(1, count + 1):
            cue = _at(fields, direction + "Cue", index, direction[0].lower() + "#", cue=True)
            signal = program.signals.get(bindings[index])
            layout = cue.casefold() == "[~unused~]" or public_cue_group_marker(cue)
            if layout:
                proven = signal is not None and signal.sig_type == "group_marker" and bindings[index] not in referenced
                if not proven and not layout_by_cue:
                    raise ConstructionError("LIBRARY-MODULE-LAYOUT", f"{direction} {index} is not an unused source layout marker")
                types, policy = (), "absent"
            else:
                if signal is None or signal.sig_type not in {"digital", "analog", "serial"}:
                    raise ConstructionError("LIBRARY-PIN-TYPE", f"{direction} {index} lacks a source-proven type")
                declaration = _at(fields, direction + "SigType", index, "")
                if declaration and signal.sig_type not in _signal_types(declaration):
                    raise ConstructionError("LIBRARY-PIN-TYPE", f"{direction} {index} source and header types disagree")
                if cue.casefold() in names:
                    raise ConstructionError("LIBRARY-MODULE-INTERFACE", "wireable cues repeat")
                names.add(cue.casefold())
                types = (signal.sig_type,)
                policy = "optional" if cue.startswith("[") and cue.endswith("]") else "required"
            result.append(ConstructionPin(index, cue, types, policy))
            grouped.append(ModulePin(index, cue, signal.sig_type if signal else "digital"))
        try:
            group_fields.extend(_group_fields(tuple(grouped), direction[0]))
        except ModuleInsertionError as exc:
            raise ConstructionError("LIBRARY-MODULE-LAYOUT", str(exc)) from exc
        return tuple(result)

    inputs = pins("Input", counts["inputs"], public.inputs)
    outputs = pins("Output", counts["outputs"], public.outputs)
    params = []
    definitions = {b.get("H"): dict(b.pairs) for b in document.blocks if b.obj_type == "Dp"}
    for index in range(1, counts["parameters"] + 1):
        cue = _at(fields, "ParamCue", index, "p#", cue=True)
        declared = _at(fields, "ParamSigType", index, "Constant")
        choices: tuple[str, ...] = ()
        if declared == "List":
            cue, choices = _list_parameter(cue)
        if argument.get(f"P{index}") != cue:
            raise ConstructionError("LIBRARY-MODULE-INTERFACE", f"parameter {index} cue and argument definition disagree")
        domains = ("list",) if choices else _domains(declared)
        details = definitions.get(fields.get(f"Pp{index}"), {})
        examples = tuple((symbol.smc, position, expression[:512])
                         for symbol in program.symbols.values() if symbol.smc != 55
                         for position, expression in symbol.params.items()
                         if expression == "#" + cue or "\\[#" + cue + "\\]" in expression)[:8]
        # A definition's short description shares the field; only text in the constraint notation constrains.
        constraint = details.get("SD")
        if choices or (constraint is not None and PARAMETER_CONSTRAINT.fullmatch(constraint) is None):
            constraint = None
        params.append(ConstructionParameter(index, cue, domains, pattern=constraint, source_examples=examples, choices=choices))
    if len({p.cue.casefold() for p in params}) != len(params):
        raise ConstructionError("LIBRARY-MODULE-INTERFACE", "parameter cues repeat")
    return ComponentConstruction("module", name, 155, inputs, outputs, tuple(params), tuple(group_fields),
                                 fixed_inputs=counts["inputs"], fixed_outputs=counts["outputs"], help=fields.get("PdfHelp") or fields.get("HelpID"))


def construct_component(entry: Mapping[str, Any], shape: Mapping[str, int] | None = None, *, source: bytes | None = None) -> ComponentConstruction:
    requested = _shape(shape)
    kind = entry["summary"]["kind"]
    if kind == "symbol":
        return _stock(entry, requested)
    if kind == "module" and entry["definition"].get("format") in {"umc", "cmc"}:
        if source is None:
            raise ConstructionError("LIBRARY-MODULE-SOURCE", "module construction requires its exact source bytes")
        return construct_macro(entry["summary"]["name"], source, requested,
                               layout_by_cue=entry["definition"]["format"] == "cmc")
    raise ConstructionError("LIBRARY-CONSTRUCTOR-UNSUPPORTED", f"{kind} construction is not supported")


class LockedLibraryResolver:
    def __init__(self, store: AssetStore, lock: Any):
        from .library import _verify_blob

        self.store = store
        self.assets = {}
        self.definitions = []
        for selected in lock.snapshots:
            snapshot = store.get_snapshot(selected.snapshot_id, selected.version)
            for ref in snapshot.assets:
                descriptor = store.get_asset(ref.asset_id, ref.version)
                if descriptor.sha256 != ref.sha256:
                    raise ConstructionError("LIBRARY-LOCK-IDENTITY", "locked component asset identity disagrees")
                self.assets[(ref.asset_id, ref.version)] = descriptor
        for descriptor in self.assets.values():
            if descriptor.kind == "component-library-selection":
                blob = read_verified(store.blob_path(descriptor.sha256), expected_bytes=descriptor.size,
                                     expected_sha256=descriptor.sha256, maximum=16 * 1024 * 1024)
                proof = json.loads(blob)
                pinned = {asset.sha256: asset for asset in self.assets.values()}
                for ref in proof.get("required_assets", []):
                    if ref["sha256"] not in pinned:
                        raise ConstructionError("LIBRARY-DEPENDENCY-NOT-LOCKED", "selected component closure is missing a pinned dependency")
                    try:
                        _verify_blob(store, pinned[ref["sha256"]])
                    except (OSError, ValueError) as exc:
                        raise ConstructionError("LIBRARY-DEPENDENCY-IDENTITY", "selected dependency bytes are absent or changed") from exc
                self.definitions.extend(proof.get("definitions", []))

    def resolve(self, selection: Mapping[str, str]) -> tuple[dict[str, Any], bytes | None]:
        found = [d for d in self.definitions if d["selection"] == dict(selection)]
        if len(found) != 1:
            raise ConstructionError("LIBRARY-SELECTION-NOT-LOCKED", "select and adopt the exact component definition before insertion")
        entry = found[0]["entry"]
        if entry["summary"]["entry_id"] != selection["entry_id"]:
            raise ConstructionError("LIBRARY-LOCK-IDENTITY", "locked selection and definition disagree")
        if entry["summary"]["kind"] == "module" and len(entry["assets"]) != 1:
            raise ConstructionError("LIBRARY-MODULE-SOURCE", "module definition must select one source asset")
        source = None
        for ref in entry["assets"]:
            descriptor = self.assets.get((ref["asset_id"], ref["version"]))
            if descriptor is None:
                descriptor = next((d for d in self.assets.values() if d.sha256 == ref["sha256"]), None)
            if descriptor is None or descriptor.sha256 != ref["sha256"]:
                raise ConstructionError("LIBRARY-LOCK-IDENTITY", "component definition refers to an unpinned asset")
            if entry["summary"]["kind"] == "module":
                source = read_verified(self.store.blob_path(descriptor.sha256), expected_bytes=descriptor.size,
                                       expected_sha256=descriptor.sha256, maximum=4 * 1024 * 1024)
        return entry, source
