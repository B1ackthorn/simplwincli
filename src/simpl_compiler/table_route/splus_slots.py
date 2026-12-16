from __future__ import annotations

from simpl_compiler import splus_source
from simpl_compiler.splus_translate import decode_module_source, parse
from simpl_compiler.splus_ush import module_slots

PARAMETER_STRING = "String"
# A numeric parameter's unit is not in its declaration, so only that it is not a string is stated.
PARAMETER_NUMERIC = "Numeric"
# The first parameter slot is the symbol's reference name; the declared ones follow it.
FIRST_DECLARED_PARAMETER = 2


def declared_slots(data: bytes, *, series: int | None = None, lookup=None) -> list[tuple[str, str]] | None:
    """Interface keys for the slots a module's source declares, or ``None`` when the source cannot be read."""

    try:
        text = decode_module_source(data)
        sources = splus_source.resolve(text, lookup, series=series)
        module = sources.module.parse() if sources else parse(text, series=series)
        # The lists come as the interface names them, the parameters last.
        *pin_lists, (parameter_list, parameters) = module_slots(module).items()
    except Exception:  # noqa: BLE001 - an unreadable source is refused where the module is translated
        return None
    pairs: list[tuple[str, str]] = []
    for name, slots in pin_lists:
        for number, slot in enumerate(slots, 1):
            pairs += [(f"{name}Cue{number}", slot.cue), (f"{name}SigType{number}", slot.signal_type)]
    for number, slot in enumerate(parameters, FIRST_DECLARED_PARAMETER):
        unit = PARAMETER_STRING if slot.signal_type == PARAMETER_STRING else PARAMETER_NUMERIC
        pairs += [(f"{parameter_list}Cue{number}", slot.cue), (f"{parameter_list}SigType{number}", unit)]
    return pairs
