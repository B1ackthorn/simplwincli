from __future__ import annotations

from pathlib import PurePosixPath
import re
from typing import Any, Mapping

from simpl_compiler.encoder_support import validate_constant_literal, validate_duration_literal
from simpl_compiler.splus_expectation import RESERVED_ROOT_HANDLES
from simplwin_catalog.construction import (
    PARAMETER_CONSTRAINT, ConstructionError, ConstructionParameter, LockedLibraryResolver, construct_component,
)
from smw_parser.device_tree import SIGNAL_TYPE_CODES, DeviceTreeError, _Index
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.pin_edit import add_signal, refuse_second_driver, resolve_signal

from .contracts import InsertLibraryComponentOperationV19
from .engine import _append_parent_child, _insert_after_type, _module_block, _stock_symbol_block_v3, _validate_parent_children
from .parameter_domains import ParameterDomainError, decode_byte_sequence_literal, encode_byte_sequence, parse_new_byte_sequence


def parameter_literal(parameter: ConstructionParameter, value: Mapping[str, str]) -> str:
    label = f"P{parameter.index} ({parameter.cue})"
    try:
        if parameter.choices:
            if value.get("literal") not in parameter.choices:
                raise ValueError(f"literal must be one of {list(parameter.choices)}")
            return value["literal"]
        if "literal" in value:
            literal = value["literal"]
            validators = {"duration": validate_duration_literal, "constant": validate_constant_literal}
            failures, decoded = [], None
            for domain in parameter.domains:
                if domain not in validators:
                    continue
                try:
                    decoded = validators[domain](literal)
                    break
                except ValueError as exc:
                    failures.append(str(exc))
            if decoded is None:
                raise ValueError("; ".join(failures) or "this parameter requires text or bytes_hex")
            pattern_value = format(decoded["value"], "X") if "value" in decoded and literal.lower().endswith("h") else literal.removesuffix("d")
        elif "string" in parameter.domains:
            if "bytes_hex" in value:
                data = parse_new_byte_sequence(value["bytes_hex"])
                literal, pattern_value = encode_byte_sequence(data), data.decode("latin-1")
            else:
                literal = value["text"]
                if "\\" in literal or '"' in literal:
                    raise ValueError("text must not contain escape notation or quotes; use bytes_hex")
                pattern_value = literal
        else:
            raise ValueError("this parameter requires a typed numeric/time literal")
        if parameter.pattern:
            if not PARAMETER_CONSTRAINT.fullmatch(parameter.pattern):
                raise ValueError("the module's parameter constraint is not supported")
            if re.fullmatch(parameter.pattern, pattern_value) is None:
                raise ValueError(f"value does not match the module constraint {parameter.pattern!r}")
        return literal
    except (KeyError, ValueError) as exc:
        raise ConstructionError("LIBRARY-PARAMETER-VALUE", f"{label}: {exc}") from exc


def source_parameter_literal(parameter: ConstructionParameter, literal: str) -> str:
    """Accept a literal already in source notation when one declared domain reads it back unchanged."""

    attempts: list[Mapping[str, str]] = [{"literal": literal}]
    if "string" in parameter.domains:
        try:
            attempts.append({"bytes_hex": decode_byte_sequence_literal(literal)["bytes_hex"]})
        except ParameterDomainError:
            pass
        attempts.append({"text": literal})
    failure: ConstructionError | None = None
    for value in attempts:
        try:
            if parameter_literal(parameter, value) == literal:
                return literal
        except ConstructionError as exc:
            failure = failure or exc
    if failure is None:
        failure = ConstructionError("LIBRARY-PARAMETER-VALUE", f"P{parameter.index} ({parameter.cue}): literal is not in source notation")
    raise failure


def insert_library_component(
    document: RawDocument, op: InsertLibraryComponentOperationV19,
    resolver: LockedLibraryResolver, floors: Mapping[str, int],
) -> dict[str, Any]:
    entry, source = resolver.resolve(op.selection)
    shape = construct_component(entry, op.shape, source=source)
    supplied = {"input": op.inputs, "output": op.outputs}
    declared = {"input": shape.inputs, "output": shape.outputs}
    for direction, pins in declared.items():
        prefix = direction[0].upper()
        required = {f"{prefix}{p.index}" for p in pins if p.policy == "required"}
        allowed = {f"{prefix}{p.index}" for p in pins if p.policy != "absent"}
        if not required <= set(supplied[direction]) or set(supplied[direction]) - allowed:
            raise ConstructionError("LIBRARY-PIN-SET", f"{direction} bindings omit required pins or use undeclared/layout positions")
        for pin in pins:
            binding = supplied[direction].get(f"{prefix}{pin.index}")
            if binding and binding.signal_type not in pin.signal_types:
                raise ConstructionError("LIBRARY-PIN-TYPE", f"{prefix}{pin.index} ({pin.cue}) requires {list(pin.signal_types)}")
    if shape.match_variable_types:
        for lane in range(1, len(shape.outputs) - shape.fixed_outputs + 1):
            left = op.inputs[f"I{shape.fixed_inputs + lane}"].signal_type
            right = op.outputs[f"O{shape.fixed_outputs + lane}"].signal_type
            if left != right:
                raise ConstructionError("LIBRARY-PIN-TYPE", f"variable lane {lane} must use the same input/output type")
    if set(op.parameters) != {f"P{p.index}" for p in shape.parameters}:
        raise ConstructionError("LIBRARY-PARAMETER-SET", "parameter bindings must match the selected shape exactly")
    parameters = {p.index: parameter_literal(p, op.parameters[f"P{p.index}"]) for p in shape.parameters}
    if op.parent_handle in RESERVED_ROOT_HANDLES and op.parent_handle != 4:
        raise ConstructionError("LIBRARY-PARENT-RESERVED", "vendor logic requires its Logic root at handle 4 or a non-reserved folder")
    index = _Index(document)
    parent = index.sm.get(op.parent_handle)
    if parent is None or parent.get("SmC") != "156":
        raise ConstructionError("LIBRARY-PARENT", "parent_handle must name an existing logic folder")
    program = Program.from_raw(document)
    _validate_parent_children(parent, program)
    children = {s.handle for s in program.symbols.values() if s.parent == op.parent_handle}
    listed = [parent.get_int(f"C{i}") for i in range(1, (parent.get_int("mC") or 0) + 1)]
    if set(listed) != children or len(listed) != len(children):
        raise ConstructionError("LIBRARY-PARENT-CHILDREN", "parent child list must include each existing child exactly once")
    smvr = index.header.get("SmVr") if index.header else None
    if not smvr:
        raise ConstructionError("LIBRARY-HEADER", "program has no declared SIMPL source version")
    handle = max(max(index.sm, default=0), max(RESERVED_ROOT_HANDLES), floors["Sm"]) + 1
    wired: dict[str, dict[int, int]] = {"input": {}, "output": {}}
    evidence: dict[str, list[dict[str, Any]]] = {"input": [], "output": []}
    created, output_names = [], set()
    for direction, pins in declared.items():
        for pin in pins:
            key = f"{direction[0].upper()}{pin.index}"
            binding = supplied[direction].get(key)
            if binding is None:
                continue
            code = SIGNAL_TYPE_CODES[binding.signal_type]
            signal, is_new = resolve_signal(document, _Index(document), binding.signal, code, signal_floor=floors["Sg"])
            if direction == "output":
                if binding.signal.casefold() in output_names and not binding.signal.startswith("//"):
                    raise DeviceTreeError("DT-SIGNAL-DRIVERS", "two inserted outputs cannot drive the same signal")
                output_names.add(binding.signal.casefold())
                refuse_second_driver(document, signal, binding.signal)
            if is_new:
                add_signal(document, signal, binding.signal, code)
                created.append({"handle": signal, "name": binding.signal, "signal_type": binding.signal_type})
            wired[direction][pin.index] = signal
            evidence[direction].append({"pin": key, "cue": pin.cue, "signal_handle": signal,
                                        "signal": binding.signal, "signal_type": binding.signal_type, "created": is_new})
    if shape.kind == "module":
        name = PurePosixPath(entry["summary"]["source_path"]).name
        block = _module_block(handle, name, op.parent_handle, op.comment, wired["input"], wired["output"], parameters,
                              input_count=len(shape.inputs), output_count=len(shape.outputs), group_fields=shape.group_fields)
    else:
        block = _stock_symbol_block_v3(handle, shape.code, shape.name, smvr, op.parent_handle, op.comment,
                                       len(shape.inputs), len(shape.outputs), wired["input"], wired["output"], parameters)
    _insert_after_type(document, "Sm", [block])
    _append_parent_child(parent, handle)
    return {"symbol_handle": handle, "parent_handle": op.parent_handle, "selection": dict(op.selection),
            "construction_sha256": shape.to_dict()["sha256"], "shape": shape.to_dict()["shape"],
            "inputs": evidence["input"], "outputs": evidence["output"],
            "parameters": [{"index": p.index, "cue": p.cue, "domains": list(p.domains), "literal": parameters[p.index]}
                           for p in shape.parameters], "created_signals": created,
            "provider": "ide", "donor_program_consulted": False}
