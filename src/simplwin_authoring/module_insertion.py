from __future__ import annotations

from dataclasses import dataclass, replace
import re
from typing import Iterable, Mapping

from simplwin_catalog import ModuleInterface, ModulePin, structural_interface_issues
from smw_parser.module_inline import plaintext_region
from smw_parser.parse_smw import Program, RawDocument

from .group_state import public_cue_group_marker


UNUSED_CUE = "[~UNUSED~]"


class ModuleInsertionError(ValueError):
    pass


@dataclass(frozen=True)
class ModuleInsertionShape:
    inputs: tuple[ModulePin, ...]
    outputs: tuple[ModulePin, ...]
    absent_inputs: tuple[int, ...]
    absent_outputs: tuple[int, ...]
    group_fields: tuple[tuple[str, str], ...]
    #: Positions per header list; set only for a library SIMPL+ instance.
    list_counts: Mapping[str, int] | None = None

    @property
    def requires_ide(self) -> bool:
        return bool(self.absent_inputs or self.absent_outputs)


@dataclass(frozen=True)
class OfficialMacroInsertion:
    """Take pin positions from the macro header and argument types from its public definition."""

    interface: ModuleInterface
    shape: ModuleInsertionShape
    parameters: tuple

    @property
    def list_counts(self) -> Mapping[str, int] | None:
        return self.shape.list_counts


def _positions(pins) -> tuple[ModulePin, ...]:
    return tuple(ModulePin(pin.index, pin.cue, pin.signal_types[0] if pin.signal_types else "digital") for pin in pins)


def _wireable(pins) -> tuple[ModulePin, ...]:
    return tuple(ModulePin(pin.index, pin.cue, pin.signal_types[0]) for pin in pins if pin.policy != "absent")


def _absent(pins) -> tuple[int, ...]:
    return tuple(pin.index for pin in pins if pin.policy == "absent")


def library_simplplus_insertion(name: str, interface: ModuleInterface, header: bytes, *, inputs: Iterable[str] = (),
                                outputs: Iterable[str] = (), parameters: Iterable[str] = ()) -> OfficialMacroInsertion:
    """Named cues determine the extent of a repeating trailing SIMPL+ position."""

    from simplwin_catalog.construction import ConstructionError
    from simplwin_catalog.simplplus_header import named_counts, read_simplplus_header, simplplus_instance_contract

    if interface.format != "csp":
        raise ModuleInsertionError("library SIMPL+ insertion takes a library SIMPL+ source")
    try:
        declared = read_simplplus_header(name, header)
        contract = simplplus_instance_contract(
            declared, named_counts(declared, inputs=inputs, outputs=outputs, parameters=parameters))
    except ConstructionError as exc:
        raise ModuleInsertionError(str(exc)) from exc
    shape = ModuleInsertionShape(_wireable(contract.inputs), _wireable(contract.outputs), _absent(contract.inputs),
                                 _absent(contract.outputs), (), dict(contract.list_counts))
    named = {parameter.index: parameter.cue for parameter in contract.parameters}
    carried = replace(interface, input_pins=_positions(contract.inputs), output_pins=_positions(contract.outputs),
                      parameters=tuple(named.get(index, UNUSED_CUE) for index in range(1, contract.list_counts["Param"] + 1)))
    return OfficialMacroInsertion(carried, shape, contract.parameters)


def official_macro_insertion(name: str, interface: ModuleInterface, source: bytes) -> OfficialMacroInsertion:
    from simplwin_catalog.construction import ConstructionError, construct_macro

    if interface.format != "cmc":
        raise ModuleInsertionError("official macro insertion takes a plaintext CMC definition")
    try:
        contract = construct_macro(name, source, layout_by_cue=True)
    except ConstructionError as exc:
        raise ModuleInsertionError(str(exc)) from exc

    shape = ModuleInsertionShape(_wireable(contract.inputs), _wireable(contract.outputs), _absent(contract.inputs),
                                 _absent(contract.outputs), contract.group_fields)
    carried = replace(interface, input_pins=_positions(contract.inputs), output_pins=_positions(contract.outputs),
                      parameters=tuple(parameter.cue for parameter in contract.parameters))
    return OfficialMacroInsertion(carried, shape, contract.parameters)


def _group_fields(pins: tuple[ModulePin, ...], direction: str) -> list[tuple[str, str]]:
    if not any(public_cue_group_marker(pin.cue) for pin in pins):
        return []
    fields = [(f"NGrpSt{direction}", str(len(pins)))]
    opened = False
    for pin in pins:
        marker = public_cue_group_marker(pin.cue)
        if marker == "begin":
            if opened:
                raise ModuleInsertionError("nested module pin groups are not supported")
            opened, value = True, "4"
        elif marker == "end":
            if not opened:
                raise ModuleInsertionError("module pin group closes without an opening marker")
            opened, value = False, "6"
        else:
            value = "2" if opened else "0"
        fields.append((f"GrpSt{direction}{pin.index}", value))
    if opened:
        raise ModuleInsertionError("module pin group is left open")
    return fields


def module_insertion_shape(interface: ModuleInterface, source: bytes | RawDocument) -> ModuleInsertionShape:
    """Keep every declared position; omit only unused source group-marker signals."""

    if interface.format != "umc" or (not interface.complete and not interface.issues):
        raise ModuleInsertionError("module interface is not a complete plaintext UMC")
    if not interface.fixed_shape:
        raise ModuleInsertionError("module insertion supports only fixed-shape UMC interfaces")
    structural = structural_interface_issues(interface)
    if structural:
        raise ModuleInsertionError("module interface is structurally incomplete; " + "; ".join(structural))
    parameters = [cue.strip().casefold() for cue in interface.parameters]
    if any(not cue for cue in parameters) or len(parameters) != len(set(parameters)):
        raise ModuleInsertionError("module parameter cues are blank or ambiguous")
    document = source if isinstance(source, RawDocument) else RawDocument.parse_bytes(plaintext_region(source))
    definitions = [b for b in document.blocks if b.obj_type == "Sm" and b.get("SmC") == "55"]
    if len(definitions) != 1:
        raise ModuleInsertionError("module must carry one public argument definition")
    program = Program.from_raw(document)
    definition = program.symbols.get(definitions[0].get_int("H"))
    if definition is None or definition.smc != 55:
        raise ModuleInsertionError("module public argument handle is ambiguous")
    entities = [b for b in document.blocks if b.obj_type in {"Sm", "Sg"}]
    if any(len(b.get_all(key)) > 1 for b in entities for key in ("ObjTp", "H", "SmC", "SgTp")):
        raise ModuleInsertionError("module source identity or type fields repeat")
    identities = [(b.obj_type, b.get_int("H")) for b in entities]
    if any(handle is None for _, handle in identities) or len(identities) != len(set(identities)):
        raise ModuleInsertionError("module source handles are absent or ambiguous")
    argument_pins = [(key[0], int(key[1:])) for key, _ in definitions[0].pairs if re.fullmatch(r"[IO][0-9]+", key)]
    if len(argument_pins) != len(set(argument_pins)):
        raise ModuleInsertionError("module public argument pin fields repeat")
    referenced = {
        handle for symbol in program.symbols.values() if symbol.smc != 55
        for handle in (*symbol.inputs.values(), *symbol.outputs.values())
    }

    def select(pins: tuple[ModulePin, ...], bindings: dict[int, int], direction: str):
        if [pin.index for pin in pins] != list(range(1, len(pins) + 1)):
            raise ModuleInsertionError(f"module {direction} pin positions are not contiguous")
        if set(bindings) != {pin.index for pin in pins}:
            raise ModuleInsertionError(f"module {direction} public argument positions disagree")
        selected, absent, cues = [], [], set()
        for pin in pins:
            handle = bindings[pin.index]
            signal = program.signals.get(handle)
            marker = public_cue_group_marker(pin.cue)
            unused = pin.cue.strip().casefold() == "[~unused~]"
            if marker or unused:
                if signal is None or signal.sig_type != "group_marker" or handle in referenced:
                    raise ModuleInsertionError(
                        f"module {direction} position {pin.index} is not an unused source group-marker signal"
                    )
                absent.append(pin.index)
                continue
            cue = pin.cue.strip().casefold()
            if not cue or cue in cues:
                raise ModuleInsertionError(f"module {direction} wireable cues are blank or ambiguous")
            cues.add(cue)
            if signal is None or signal.sig_type not in {"digital", "analog", "serial"}:
                raise ModuleInsertionError(f"module {direction} pin {pin.index} has no supported public signal type")
            if signal.sig_type != pin.signal_type:
                raise ModuleInsertionError(f"module {direction} pin {pin.index} type disagrees with its source")
            selected.append(pin)
        return tuple(selected), tuple(absent)

    inputs, absent_inputs = select(interface.input_pins, definition.inputs, "input")
    outputs, absent_outputs = select(interface.output_pins, definition.outputs, "output")
    groups = _group_fields(interface.input_pins, "I") + _group_fields(interface.output_pins, "O")
    return ModuleInsertionShape(inputs, outputs, absent_inputs, absent_outputs, tuple(groups))
