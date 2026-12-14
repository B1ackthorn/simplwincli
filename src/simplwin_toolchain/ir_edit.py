"""IR symbol edits; a wire follows its function name across a driver change."""

import re
from pathlib import Path

from smw_parser.parse_smw import RawDocument
from .ir_inputs import IrInputError, _fields, _flat_name


def symbol_driver(document, handle):
    symbols = [s for s in document.of_type("Sm") if s.get("H") == str(handle)]
    if len(symbols) != 1 or symbols[0].get("SmC") != "107":
        raise IrInputError(f"H{handle} is not a unique IR symbol")
    symbol = symbols[0]
    device = symbol.get("DvH")
    rows = [b for b in document.of_type("Db") if b.get("DvH") == device]
    if not device or len(rows) != 1 or len([s for s in document.of_type("Sm") if s.get("DvH") == device]) != 1:
        raise IrInputError(f"H{handle} does not uniquely own its driver declaration")
    _fields(rows[0])
    return symbol, rows[0]


def edit_symbol(document: RawDocument, handle: int, shape: str, driver=None, *, replacement=None, origin=None, stock_cid=None):
    symbol, declaration = symbol_driver(document, handle)
    fields = _fields(symbol)
    if any(not re.fullmatch("[1-9][0-9]{0,2}", fields.get(key, "")) for key in ("mI", "mP", "n1I")):
        raise IrInputError(f"H{handle} needs declared mI, mP and n1I")
    inputs, parameters = int(fields["mI"]), int(fields["mP"])
    if inputs != int(fields["n1I"]):
        raise IrInputError(f"H{handle} has ambiguous input counts")
    if shape == "vendor":
        if replacement:
            raise IrInputError("rebinding requires the driver shape")
        symbol.pairs = [(k, v) for k, v in symbol.pairs if not
                        (re.fullmatch(r"[PI][1-9][0-9]*", k) and int(k[1:]) > (inputs if k[0] == "I" else parameters))]
        return
    if shape != "driver" or driver is None:
        raise IrInputError("driver shape requires a resolved driver")
    names = [raw.partition(b"\0")[0].decode("latin-1") for raw in driver.names]
    if not 0 < len(names) <= 239 or any(not name for name in names):
        raise IrInputError("driver has no admissible function list")
    positions = {}
    for index, name in enumerate(names, 2):
        positions.setdefault(name.encode("latin-1").lower(), index)
    wires = {}
    for index in range(2, inputs + 1):
        signal = fields.get(f"I{index}")
        if signal is None:
            continue
        old_name = fields.get(f"P{index - 1}") if index - 1 <= parameters else None
        if not old_name or driver.code(old_name) is None:
            raise IrInputError(f"H{handle} I{index} has no usable replacement for {old_name!r}", code="IR-WIRED-FUNCTION-MISSING")
        target = positions[old_name.encode("latin-1").lower()]
        if target in wires:
            raise IrInputError(f"H{handle}: two wired pins would map to {old_name!r}")
        wires[target] = signal
    symbol.pairs = [(k, v) for k, v in symbol.pairs if k == "I1" or not re.fullmatch(r"[PI][1-9][0-9]*", k)]
    symbol.set("mP", str(len(names)))
    symbol.set("mI", str(len(names) + 1))
    symbol.set("n1I", str(len(names) + 1))
    for index, signal in sorted(wires.items()):
        symbol.set(f"I{index}", signal)
    for index, name in enumerate(names, 1):
        symbol.set(f"P{index}", name)
    if replacement:
        declaration.set("DrF", _flat_name(Path(replacement).name))
        if origin not in ("project", "user") and not (origin == "stock" and stock_cid and stock_cid.isdecimal()):
            raise IrInputError("replacing a stock declaration requires a proven catalog CID")
        declaration.set("Whc", {"stock": "1", "user": "2", "project": "4"}[origin])
        declaration.pairs = [(k, v) for k, v in declaration.pairs if k not in {"CID", "Mnf", "Mdl", "Tpe"}]
        if origin == "stock":
            declaration.set("CID", stock_cid)
        for key, tag in (("Mnf", 243), ("Mdl", 244), ("Tpe", 247)):
            if value := dict(driver.headers).get(tag):
                declaration.set(key, value.partition(b"\0")[0].decode("latin-1"))
