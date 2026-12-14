"""Apply record rules that the installed tables delegate to the symbol's class."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from . import vocabulary as vocab
from .flatten import MODULE_CALL_CLASS, SOURCE_MISSING, SOURCE_UNREADABLE, STORAGE_UNSUPPORTED, Instance

CLASS_INFRARED_DEVICE = "4"
CLASS_TEXT_PORT = "6"
CLASS_STATE_TABLE = "10"
CLASS_COMPILED_MODULE = "16"

# Field descriptions a rule returns; any other first item is a field tag.
FIELD_TEXT = "text"
FIELD_RAW_TEXT = "raw-text"
FIELD_NUMBER = "number"
FIELD_PARAMETER = "parameter"
FIELD_UNRESOLVED = "unresolved"
FIELD_STORAGE = "storage"
FIELD_SPLUS_STORAGE = "splus-storage"

TAG_LIST_SIZES = 10
STORAGE_OWN = 0
TAG_COMPILED_MODULE_ENCODING = 43
COMPILED_MODULE_KIND = -48
COMPILED_MODULE_RESERVED_PARAMETERS = 8
_NOT_IDENTIFIER = re.compile(r"[^0-9A-Za-z]")
_STATE_CODES = {"L": "\\x01", "H": "\\x02", "X": "\\x04"}


@dataclass(frozen=True)
class Rule:
    pins: Callable | None = None
    fields: Callable | None = None
    # Whether an unused pin gets a signal of its own instead of the constant low.
    own_signals: bool = False
    # Operation code when the definition at hand states none.
    default_kind: int | None = None
    # Bytes of stored memory the instance claims in the class's own allocation.
    stored: Callable | None = None


def compiled_module_library(name: str) -> str:
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return _NOT_IDENTIFIER.sub("_", stem) + ".dll"


def _compiled_module_pins(instance: Instance, shape) -> tuple[list[int], list[int]]:
    """A compiled module trims unbound input tails and keeps every output."""

    return (
        [index for band in shape.inputs.trimmed() for index in band],
        [index for band in shape.outputs.kept() for index in band],
    )


# Why a compiled module has no stored-memory figure, for a build that settles none from the module's output.
_STORAGE_CAUSES = {
    SOURCE_MISSING: "module source missing",
    SOURCE_UNREADABLE: "module source unreadable",
    STORAGE_UNSUPPORTED: "module storage unsupported",
}


def _compiled_module_storage(instance: Instance) -> int | None:
    return instance.stored


def _compiled_module_fields(instance: Instance, shape) -> list[tuple]:
    """Own storage if it claims any, list sizes, reference name, library file, storage cursor, encoding, then the parameters after a reserved run."""

    claim = _compiled_module_storage(instance)
    if claim is None:
        return [(FIELD_UNRESOLVED, _STORAGE_CAUSES.get(instance.storage_cause, "module storage"))]
    kept_in, kept_out = shape.inputs.trimmed(), shape.outputs.kept()
    sizes = [
        len(kept_in[0]),
        len(kept_out[0]),
        len(kept_in[0]) + len(kept_in[1]),
        len(kept_out[0]) + len(kept_out[1]),
    ]
    fields: list[tuple] = [(FIELD_STORAGE, STORAGE_OWN)] if claim else []
    fields += [(TAG_LIST_SIZES + offset, value) for offset, value in enumerate(sizes)]
    fields += [
        (FIELD_TEXT, instance.parameter(1) or ""),
        (FIELD_RAW_TEXT, compiled_module_library(instance.block.get("Nm", "") or "")),
        (FIELD_SPLUS_STORAGE, 0),
        (TAG_COMPILED_MODULE_ENCODING, instance.encoding or 0),
    ]
    count = shape.parameter_count
    if count > 1:
        fields += [(FIELD_NUMBER, 0)] * COMPILED_MODULE_RESERVED_PARAMETERS
        # A parameter the module's interface labels as a spacer is not compiled.
        definition = instance.definition
        fields += [
            (FIELD_PARAMETER, index)
            for index in range(2, count + 1)
            if definition is None or (definition.get(f"ParamCue{index}") or "").strip().upper() != vocab.SPACER_CUE
        ]
    return fields


def _state_table_fields(instance: Instance, shape) -> list[tuple]:
    """Source parameters group states by pin, while the record groups them by condition."""

    rows = [(instance.parameter(index) or "").split(",") for index in range(1, shape.parameter_count + 1)]
    inputs = shape.inputs.total
    conditions = max((len(row) for row in rows), default=0)
    fields: list[tuple] = []
    for group in (rows[:inputs], rows[inputs:]):
        for condition in range(conditions):
            codes = []
            for row in group:
                state = row[condition].strip().upper() if condition < len(row) else ""
                if state not in _STATE_CODES:
                    return [(FIELD_UNRESOLVED, f"state {state or 'missing'}")]
                codes.append(_STATE_CODES[state])
            fields.append((FIELD_TEXT, "".join(codes)))
    return fields


def _infrared_pins(instance: Instance, shape) -> tuple[list[int], list[int]]:
    """An infrared device compiles its enable pin, a blank, then only the function pins in use."""

    inputs = [1, 0] + [i for i in range(2, shape.inputs.total + 1) if instance.wired("I", i)]
    return inputs, [index for band in shape.outputs.trimmed() for index in band]


def _text_port_pins(instance: Instance, shape) -> tuple[list[int], list[int]]:
    """A text port compiles its fixed pins and only the variable pins in use."""

    out = []
    for prefix, pins, fixed in (("I", shape.inputs, shape.fixed_inputs), ("O", shape.outputs, shape.fixed_outputs)):
        indices = [i for i in range(1, pins.total + 1) if i <= fixed or instance.wired(prefix, i)]
        while prefix == "I" and indices and indices[-1] <= fixed and pins.entry(indices[-1])[1]:
            indices.pop()
        out.append(indices)
    return out[0], out[1]


def _text_port_fields(instance: Instance, shape) -> list[tuple]:
    """One text per variable pin in use, outputs first, each ended by the delimiter."""

    inputs, outputs = _text_port_pins(instance, shape)
    delimiter = _unquoted(instance.parameter(1) or "")
    variable_inputs = shape.inputs.total - shape.fixed_inputs
    parameters = [1 + variable_inputs + o - shape.fixed_outputs for o in outputs if o > shape.fixed_outputs]
    parameters += [1 + i - shape.fixed_inputs for i in inputs if i > shape.fixed_inputs]
    return [(FIELD_TEXT, _unquoted(instance.parameter(index) or "") + delimiter) for index in parameters]


def _unquoted(text: str) -> str:
    return text[1:-1] if len(text) >= 2 and text[0] == '"' and text[-1] == '"' else text


RULES: dict[str, Rule] = {
    MODULE_CALL_CLASS: Rule(default_kind=0),
    CLASS_INFRARED_DEVICE: Rule(pins=_infrared_pins),
    CLASS_TEXT_PORT: Rule(pins=_text_port_pins, fields=_text_port_fields),
    CLASS_STATE_TABLE: Rule(fields=_state_table_fields),
    CLASS_COMPILED_MODULE: Rule(
        pins=_compiled_module_pins,
        fields=_compiled_module_fields,
        own_signals=True,
        default_kind=COMPILED_MODULE_KIND,
        stored=_compiled_module_storage,
    ),
}
