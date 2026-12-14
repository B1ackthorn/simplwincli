from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

if __package__:
    from .stock_class import label_contradiction
else:  # Preserve direct `python logic_decode.py` / `import logic_decode` use.
    sys.path.insert(0, str(Path(__file__).parent))
    from stock_class import label_contradiction


def _clean(name: str) -> str:
    return name[2:] if name.startswith("//") else name


# Truth table parameters are pin rows across case columns; an output is true for any matching column marking it H.
def _decode_truth_table(sym, in_sigs, out_sigs) -> list[str] | None:
    rows = [v for _, v in sorted(sym.params.items()) if "," in (v or "")]
    if len(rows) < len(in_sigs) + 1:
        return None
    grid = [[c.strip().upper() for c in r.split(",")] for r in rows]
    in_rows = grid[: len(in_sigs)]
    out_rows = grid[len(in_sigs): len(in_sigs) + len(out_sigs)]
    ncols = min((len(r) for r in grid), default=0)
    stmts = []
    for oi, out_sig in enumerate(out_sigs):
        if oi >= len(out_rows):
            break
        terms = []
        for c in range(ncols):
            if out_rows[oi][c] != "H":
                continue
            conds = []
            for ii in range(len(in_sigs)):
                v = in_rows[ii][c] if c < len(in_rows[ii]) else "X"
                # An X input is a don't-care even when it is the only condition in the case.
                if v == "H":
                    conds.append(_clean(in_sigs[ii]))
                elif v == "L":
                    conds.append("NOT " + _clean(in_sigs[ii]))
            terms.append("(" + " AND ".join(conds) + ")" if conds else "always")
        rhs = " OR ".join(terms) if terms else "FALSE"
        if len(terms) == 1 and rhs.startswith("(") and rhs.endswith(")"):
            rhs = rhs[1:-1]
        stmts.append(f"{_clean(out_sig)} = {rhs}")
    return stmts or None


def _join(op, sigs):
    return f" {op} ".join(_clean(s) for s in sigs)


def _gate(op, negate=False):
    def f(sym, ins, outs):
        if not ins or not outs:
            return None
        expr = _join(op, ins) if len(ins) > 1 else _clean(ins[0])
        if negate:
            expr = f"NOT ({expr})" if len(ins) > 1 else f"NOT {expr}"
        return [f"{_clean(outs[0])} = {expr}"]
    return f


def _not(sym, ins, outs):
    if not ins or not outs:
        return None
    return [f"{_clean(outs[0])} = NOT {_clean(ins[0])}"]


def _buffer(sym, ins, outs):
    if len(ins) >= 2 and outs:
        return [f"{_clean(outs[0])} = {_clean(ins[1])}  (while {_clean(ins[0])})"]
    if ins and outs:
        return [f"{_clean(outs[0])} = {_clean(ins[0])}"]
    return None


def _latch(sym, ins, outs):
    if len(ins) >= 2 and outs:
        return [f"{_clean(outs[0])} = SET by {_clean(ins[0])}, CLEARED by {_clean(ins[1])}"]
    return None


# A known stock identity does not establish behavior: Button Presser has no verified decoder.
_DECODERS: dict[int, Callable] = {
    1: _gate("AND"),
    3: _gate("OR"),
    4: _gate("OR", negate=True),
    12: _latch,
    13: _latch,
    20: _buffer,
    28: _decode_truth_table,
    205: _not,
}


def decode(sym, in_sigs: list[str], out_sigs: list[str]) -> list[str] | None:
    """Return None for a class without verified decoding semantics."""

    fn = _DECODERS.get(int(sym.smc or 0))
    if fn is None:
        return None
    try:
        return fn(sym, in_sigs, out_sigs)
    except Exception:
        return None


def label_note(sym) -> str | None:
    contradiction = label_contradiction(getattr(sym, "smc", None), getattr(sym, "name", None))
    if contradiction is None:
        return None
    label, canonical = contradiction
    return (
        f"label {label!r} contradicts class SmC={int(sym.smc)} ({canonical}); "
        "the class is what runs"
    )
