"""Compare public USH slot bindings, including the connected-pin map."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

try:
    from .bounded_io import read_bounded
except ImportError:  # direct-script compatibility
    from bounded_io import read_bounded

# Cue family -> parallel SigType prefix. Order is the canonical compare order.
_FAMILIES = [
    ("InputCue", "InputSigType"),
    ("InputList2Cue", "InputList2SigType"),
    ("OutputCue", "OutputSigType"),
    ("OutputList2Cue", "OutputList2SigType"),
    ("ParamCue", "ParamSigType"),
]

# Scalar count/bound fields and the connected-pin map in the binding signature; list-valued Exclusions*/Inclusions_CDS compare verbatim.
_BOUND_FIELDS = [
    "NumFixedInputs", "NumFixedOutputs", "NumFixedParams",
    "MinVariableInputs", "MaxVariableInputs",
    "MinVariableInputsList2", "MaxVariableInputsList2",
    "MinVariableOutputs", "MaxVariableOutputs",
    "MinVariableOutputsList2", "MaxVariableOutputsList2",
    "MinVariableParams", "MaxVariableParams",
    "Exclusions", "Exclusions_CDS", "Inclusions_CDS",
]

_KV = re.compile(r"^\s*([^=\s][^=]*?)\s*=(.*)$")


class UshParseError(ValueError):
    pass


def _read_blocks(path: str | Path) -> list[dict[str, str]]:
    """Accept both USH framing and bare brackets."""
    text = read_bounded(path).decode("latin-1")
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        s = raw.strip()
        if s in ("[BEGIN]", "["):
            cur = {}
            continue
        if s in ("[END]", "]"):
            if cur is not None:
                blocks.append(cur)
            cur = None
            continue
        if cur is None:
            continue
        m = _KV.match(raw)
        if m:
            cur[m.group(1).strip()] = m.group(2).rstrip()
    if not blocks:
        raise UshParseError(f"no [BEGIN]/[END] blocks parsed from {path!r}")
    return blocks


def _symbol_block(path: str | Path) -> dict[str, str]:
    for b in _read_blocks(path):
        if b.get("ObjTp") == "Symbol":
            return b
    raise UshParseError(f"no ObjTp=Symbol block in {path!r}")


def ush_signature(path: str | Path) -> dict:
    sym = _symbol_block(path)
    idx = re.compile(r"^(.*?)(\d+)$")

    families: dict[str, list] = {}
    for cue_p, sig_p in _FAMILIES:
        pins = []
        ns = sorted(
            int(m.group(2))
            for k in sym
            for m in [idx.match(k)]
            if m and m.group(1) == cue_p
        )
        for n in ns:
            pins.append([n, sym.get(f"{cue_p}{n}", ""),
                         sym.get(f"{sig_p}{n}", "")])
        families[cue_p] = pins

    bounds = {f: sym.get(f) for f in _BOUND_FIELDS if f in sym}
    return {"families": families, "bounds": bounds}


def canonical(sig: dict) -> str:
    return json.dumps(sig, sort_keys=True, separators=(",", ":"))


def sig_sha256(sig: dict) -> str:
    return hashlib.sha256(canonical(sig).encode()).hexdigest()


def compare(a: dict, b: dict) -> tuple[bool, str]:
    """Report the first divergent pin family, index or field."""
    for cue_p, _ in _FAMILIES:
        pa = a["families"].get(cue_p, [])
        pb = b["families"].get(cue_p, [])
        if len(pa) != len(pb):
            return False, (f"pin-count {cue_p}: {len(pa)} vs {len(pb)}")
        for (na, ca, ta), (nb, cb, tb) in zip(pa, pb):
            if na != nb:
                return False, f"{cue_p} index {na} vs {nb}"
            if ca != cb:
                return False, f'{cue_p}{na} "{ca}" -> "{cb}"'
            if ta != tb:
                return False, f"{cue_p[:-3]}SigType{na} {ta} -> {tb}"
    ka = a.get("bounds", {})
    kb = b.get("bounds", {})
    for f in _BOUND_FIELDS:
        if ka.get(f) != kb.get(f):
            return False, f"{f} {ka.get(f)} -> {kb.get(f)}"
    return True, "pin signature identical"


def _main(argv: list[str]) -> int:
    if len(argv) == 1:
        sig = ush_signature(argv[0])
        print(canonical(sig))
        print(f"sha256={sig_sha256(sig)}")
        return 0
    if len(argv) == 2:
        a = ush_signature(argv[0])
        b = ush_signature(argv[1])
        ok, msg = compare(a, b)
        if ok:
            print(f"PASS: {msg}")
            return 0
        print(f"DIFF: {msg}")
        return 3
    print("usage: ush_sig.py <a.ush> [<b.ush>]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
