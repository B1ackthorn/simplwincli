from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

if __package__:
    from . import logic_decode, parse_smw, pin_names
    from .bounded_io import BoundedReadError
else:  # Preserve direct `python render_smw.py` use.
    import logic_decode
    import parse_smw
    import pin_names
    from bounded_io import BoundedReadError

# The prefix meanings follow the naming-conventions MCP resource.

PREFIX_CLASS = {
    "Z": "system-cmd", "V": "config-cmd", "S": "source", "R": "room",
    "X": "AV-hw", "T": "touchpanel", "K": "keypad", "P": "partition",
    "A": "area/combine", "C": "camera", "L": "lighting", "W": "shades",
    "H": "handheld", "M": "security", "E": "HVAC", "O": "occupancy",
}

# `Pfx-NN_[Role]`  or  `Pfx-NN_Role_Fb`  or  `Pfx-N.N.N` etc.
_SIG_RE = re.compile(r"^(//)?([A-Z])-([0-9]+(?:\.[0-9]+)*)[_ ]?(.*)$")
_ROLE_BRACKET_RE = re.compile(r"^\[(.*)\]$")


@dataclass
class SigSemantics:
    raw: str
    commented: bool
    cls: str | None
    instance: str | None
    role: str
    is_feedback: bool

    def annotate(self) -> str:
        """Numeric subranges depend on the program, so only the prefix letter identifies a device class here."""
        bits = []
        if self.cls:
            bits.append(self.cls)
        if self.is_feedback:
            bits.append("fb")
        if self.is_placeholder:
            bits.append("unused")
        return " ".join(bits)

    @property
    def is_placeholder(self) -> bool:
        """`__digital_reserved__`-style names: module pins left unconnected."""
        core = self.raw[2:] if self.commented else self.raw
        return bool(re.fullmatch(r"__.*__", core))


def decode_signal(name: str) -> SigSemantics:
    commented = name.startswith("//")
    core = name[2:] if commented else name
    m = _SIG_RE.match(name)
    role = core
    cls = inst = None
    if m:
        cls = PREFIX_CLASS.get(m.group(2))
        inst = m.group(3)
        role = m.group(4)
    rb = _ROLE_BRACKET_RE.match(role)
    if rb:
        role = rb.group(1)
    is_fb = role.endswith("_Fb") or role.endswith(" Fb")
    return SigSemantics(name, commented, cls, inst, role.strip(), is_fb)


_VER_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?)\b")
_CARRIAGE_SUFFIX = {".umc": "user-macro", ".usp": "SIMPL+", ".clz": "SIMPL#"}


@dataclass
class ModuleId:
    raw_name: str
    clean_name: str
    version: str | None
    carriage: str

    def tag(self) -> str:
        return self.carriage


def classify_module(sym: parse_smw.Symbol, is_folder: bool) -> ModuleId:
    nm = sym.name or ""
    if is_folder:
        return ModuleId(nm, nm, None, "folder")
    low = nm.lower()
    carriage = "builtin"
    clean = nm
    for suf, kind in _CARRIAGE_SUFFIX.items():
        if low.endswith(suf):
            carriage = kind
            clean = nm[: -len(suf)]
            break
    else:
        if sym.device_handle is not None:
            carriage = "device"
    ver = None
    mv = _VER_RE.search(clean)
    if mv:
        ver = mv.group(1)
        clean = clean[: mv.start()].rstrip(" -v")
    return ModuleId(nm, clean.strip(), ver, carriage)


# `Nm` values that are pure structure noise — the real label is the comment.
_GENERIC_NM = {"SUBSYSTEM", "", "Logic"}

# Pin resolver: Symbol -> object with .inputs/.outputs/.params dicts, or None for positional names.
PinResolver = Callable[[parse_smw.Symbol], object]


class ProgramTree:
    def __init__(self, prog: parse_smw.Program):
        self.prog = prog
        self.children: dict[int | None, list[int]] = {}
        for h, s in prog.symbols.items():
            par = s.parent if s.parent in prog.symbols else None
            self.children.setdefault(par, []).append(h)
        for kids in self.children.values():
            kids.sort()
        self.roots = sorted(self.children.get(None, []))

    def is_folder(self, sym: parse_smw.Symbol) -> bool:
        return not sym.inputs and not sym.outputs

    def display_name(self, sym: parse_smw.Symbol) -> str:
        nm = (sym.name or "").strip()
        cm = clean_comment(sym.comment)
        if nm in _GENERIC_NM:
            return cm or nm or f"#{sym.handle}"
        return f"{nm} «{cm}»" if cm and cm != nm else nm or f"#{sym.handle}"

    def kids(self, h: int) -> list[int]:
        return self.children.get(h, [])

    def descendant_leaf_count(self, h: int) -> int:
        n = 0
        for c in self.kids(h):
            cs = self.prog.symbols[c]
            if not self.is_folder(cs):
                n += 1
            n += self.descendant_leaf_count(c)
        return n


def clean_comment(c: str | None) -> str:
    """Strip the trailing escaped-backslash noise (`\\\\`/`\\`) the IDE leaves."""
    if not c:
        return ""
    return c.rstrip("\\").strip()


@dataclass
class Glyphs:
    tee: str = "├─ "
    elbow: str = "└─ "
    pipe: str = "│  "
    space: str = "   "
    arrow_in: str = "◂"
    arrow_out: str = "▸"
    label_open: str = "«"
    label_close: str = "»"
    bar: str = "▍"
    is_ascii: bool = False

    @classmethod
    def ascii(cls) -> "Glyphs":
        return cls(tee="+- ", elbow="`- ", pipe="|  ", space="   ",
                   arrow_in="<-", arrow_out="->", label_open="<",
                   label_close=">", bar="|", is_ascii=True)


class Renderer:
    def __init__(self, prog: parse_smw.Program, *, ascii: bool = False,
                 pin_resolver: PinResolver | None = None,
                 max_pins: int = 24, show_handles: bool = True,
                 hide_empty: bool = True,
                 sig_namer: Callable[[str], str] | None = None,
                 expand: int = 0, module_dirs: list | None = None):
        self.prog = prog
        self.tree = ProgramTree(prog)
        self.g = Glyphs.ascii() if ascii else Glyphs()
        if ascii:
            self.tree.display_name = self._ascii_display_name  # type: ignore
        self.pin_resolver = pin_resolver
        self.max_pins = max_pins
        self.show_handles = show_handles
        self.hide_empty = hide_empty
        self.sig_namer = sig_namer    # remap a signal's display name (for module inlining)
        self.expand = expand
        self.module_dirs = ([Path(d) for d in module_dirs] if module_dirs
                            else ([Path(prog.path).parent] if prog.path else []))
        self._min_real_sig = min((s.handle for s in prog.signals.values()), default=0)

    def _visible_roots(self) -> list[int]:
        if not self.hide_empty:
            return self.tree.roots
        return [r for r in self.tree.roots
                if not (self.tree.is_folder(self.prog.symbols[r])
                        and self.tree.descendant_leaf_count(r) == 0)]

    def _visible_kids(self, h: int) -> list[int]:
        """Keep leaves even when hiding empty device-configuration folders."""
        kids = self.tree.kids(h)
        if not self.hide_empty:
            return kids
        out = []
        for c in kids:
            cs = self.prog.symbols[c]
            if self.tree.is_folder(cs) and self.tree.descendant_leaf_count(c) == 0:
                continue
            out.append(c)
        return out

    def _ascii_display_name(self, sym):
        nm = (sym.name or "").strip()
        cm = clean_comment(sym.comment)
        if nm in _GENERIC_NM:
            return cm or nm or f"#{sym.handle}"
        return f'{nm} <{cm}>' if cm and cm != nm else nm or f"#{sym.handle}"

    def _sig(self, handle: int) -> parse_smw.Signal | None:
        return self.prog.signals.get(handle)

    def _is_sentinel(self, handle: int) -> bool:
        return handle < self._min_real_sig

    def _h(self, handle: int) -> str:
        return f"h{handle} " if self.show_handles else ""

    def header(self) -> list[str]:
        hd = self.prog.header
        name = hd.get("CltNm") or hd.get("PrNm") or Path(self.prog.path).stem
        # OpVr carries model and firmware; fall back to the root device's name.
        proc = hd.get("OpVr", "")
        if not proc and self.prog.devices:
            root_dev = next(iter(self.prog.devices.values()), None)
            proc = root_dev.name if root_dev else "?"
        lines = [
            "=" * 80,
            f" PROGRAM  {name}",
            "=" * 80,
        ]
        lines.append(f" Processor : {proc}")
        meta = []
        if hd.get("CltNm"):
            meta.append(f"Client: {hd['CltNm']}")
        if hd.get("DlrNm"):
            meta.append(f"Dealer: {hd['DlrNm']}")
        if hd.get("PgmNm"):
            meta.append(f"Programmer: {hd['PgmNm']}")
        if meta:
            lines.append(" " + "   ".join(meta))
        src = f" Source    : {hd.get('PrNm', Path(self.prog.path).name)}"
        if hd.get("CmVr"):
            src += f"   SIMPL {hd['CmVr']}"
        lines.append(src)
        dot = ", " if self.g.is_ascii else " · "
        lines.append(
            f" Scale     : {len(self.prog.signals)} signals{dot}"
            f"{len(self.prog.symbols)} symbols{dot}{len(self.prog.devices)} devices"
        )
        lines.append("-" * 80)
        return lines

    def outline(self, root: int | None = None) -> list[str]:
        out: list[str] = []
        roots = [root] if root is not None else self._visible_roots()
        for r in roots:
            self._outline_node(r, "", True, out, top=True)
        return out

    def _outline_node(self, h: int, prefix: str, last: bool,
                      out: list[str], top: bool = False) -> None:
        sym = self.prog.symbols[h]
        g = self.g
        connector = "" if top else (g.elbow if last else g.tee)
        name = self.tree.display_name(sym)
        if self.tree.is_folder(sym):
            n = self.tree.descendant_leaf_count(h)
            out.append(f"{prefix}{connector}{name}  ({n} blocks)")
        else:
            mid = classify_module(sym, False)
            nin = len([p for p in sym.inputs if not self._is_sentinel(sym.inputs[p])])
            nout = len([p for p in sym.outputs if not self._is_sentinel(sym.outputs[p])])
            tag = f"[{mid.tag()}]"
            b = "" if g.is_ascii else "·"
            out.append(
                f"{prefix}{connector}{self._h(h)}{name}  {tag}  "
                f"{b}{nin} in {b}{nout} out"
            )
        kids = self._visible_kids(h)
        child_prefix = prefix + ("" if top else (g.space if last else g.pipe))
        for i, c in enumerate(kids):
            self._outline_node(c, child_prefix, i == len(kids) - 1, out)

    def block_detail(self, h: int, indent: str = "") -> list[str]:
        sym = self.prog.symbols[h]
        g = self.g
        mid = classify_module(sym, self.tree.is_folder(sym))
        title = mid.clean_name + (f" v{mid.version}" if mid.version else "")
        cm = clean_comment(sym.comment)
        head = f"{indent}{self._h(h)}{title}"
        if cm and cm != sym.name:
            head += f"  {g.label_open}{cm}{g.label_close}"
        head += f"   [{mid.tag()}]"
        lines = [head]
        names = self.pin_resolver(sym) if self.pin_resolver else None
        in_names = getattr(names, "inputs", {}) or {}
        out_names = getattr(names, "outputs", {}) or {}
        param_names = getattr(names, "params", {}) or {}
        # Modules pad empty parameter slots.
        def _empty(v: str) -> bool:
            return v.strip() in ("", '""', "''")
        params = [(k, v) for k, v in sorted(sym.params.items())
                  if self.hide_empty is False or not _empty(v)]
        if params:
            n_hidden = len(sym.params) - len(params)
            tail = f"   (+{n_hidden} empty)" if n_hidden else ""

            def _pval(v: str) -> str:
                # Raw value, not repr(): these are literal backslash byte-strings that repr would double.
                return f"'{v if len(v) <= 60 else v[:57] + '...'}'"
            pname = {k: param_names.get(k, f"P{k}") for k, _ in params}
            inline = "  ".join(f"{pname[k]}={_pval(v)}" for k, v in params)
            if len(params) <= 4 and len(inline) <= 76:
                lines.append(f"{indent}  params: {inline}{tail}")
            else:
                lines.append(f"{indent}  params:{tail}")
                pw = max(len(pname[k]) for k, _ in params)
                for k, v in params:
                    lines.append(f"{indent}     {pname[k]:<{pw}} = {_pval(v)}")
        lines += self._pin_lines(indent, "in ", g.arrow_in, sym.inputs, in_names)
        lines += self._pin_lines(indent, "out", g.arrow_out, sym.outputs, out_names)
        return lines

    def _pin_lines(self, indent: str, label: str, arrow: str,
                   pins: dict[int, int], pin_names: dict[int, str]) -> list[str]:
        wired_all = [(p, sh) for p, sh in sorted(pins.items())
                     if not self._is_sentinel(sh)]
        def _placeholder(sh: int) -> bool:
            sig = self._sig(sh)
            return bool(sig and decode_signal(sig.name).is_placeholder)
        reserved = [t for t in wired_all if _placeholder(t[1])]
        wired = wired_all if self.hide_empty is False else \
            [t for t in wired_all if not _placeholder(t[1])]
        if not wired and not reserved:
            return []
        suffix = f" (+{len(reserved)} unused)" if reserved and self.hide_empty else ""
        head = f"{indent}  {label} ({len(wired)} wired{suffix}):"
        if not wired:
            return [head]
        lines = [head]
        io = label[0].upper()                         # 'I' or 'O'
        shown = wired[: self.max_pins]
        have_names = any(p in pin_names for p, _ in shown)
        namew = max((len(pin_names.get(p, "")) for p, _ in shown), default=0)
        for p, sh in shown:
            sig = self._sig(sh)
            sname = sig.name if sig else f"?sig{sh}"
            stype = (sig.sig_type[:3] if sig else "?")
            pos = f"{io}{p}"
            name_col = f"{pin_names.get(p, ''):<{namew}}  " if have_names else ""
            sem = decode_signal(sname).annotate()
            sem_s = f"   {sem}" if sem and sem != sname else ""
            lines.append(
                f"{indent}     {pos:<4} {name_col}{arrow}  "
                f"{sname:<40} {stype:<4}{sem_s}"
            )
        if len(wired) > self.max_pins:
            ell = "..." if self.g.is_ascii else "…"
            lines.append(f"{indent}     {ell} +{len(wired) - self.max_pins} more "
                         f"(raise --max-pins to see all)")
        return lines

    def full(self, root: int | None = None) -> list[str]:
        out: list[str] = []
        roots = [root] if root is not None else self._visible_roots()
        for r in roots:
            self._full_node(r, 0, out)
        return out

    def _full_node(self, h: int, depth: int, out: list[str]) -> None:
        sym = self.prog.symbols[h]
        indent = "    " * depth
        if self.tree.is_folder(sym):
            name = self.tree.display_name(sym)
            n = self.tree.descendant_leaf_count(h)
            rule = "-" if self.g.is_ascii else "─"
            if depth == 0:
                out.append("")
                out.append(f"{name.upper()}   ({n} blocks)")
                out.append(rule * min(80, max(len(name) + 12, 20)))
            else:
                out.append("")
                out.append(f"{indent}{self.g.bar} {name}   ({n} blocks)")
        else:
            for ln in self.block_detail(h, indent):
                out.append(ln)
        for c in self._visible_kids(h):
            self._full_node(c, depth + 1, out)

    def _module_label(self, sym: parse_smw.Symbol) -> str:
        mid = classify_module(sym, self.tree.is_folder(sym))
        nm = mid.clean_name + (f" v{mid.version}" if mid.version else "")
        cm = clean_comment(sym.comment)
        if cm and cm != sym.name:
            nm += f" {self.g.label_open}{cm}{self.g.label_close}"
        return f"{nm} [h{sym.handle}]"

    def _sig_caption(self, sig: parse_smw.Signal) -> str:
        sem = decode_signal(sig.name).annotate()
        return f"{sig.name}  ({sig.sig_type[:3]}{'; ' + sem if sem else ''})"

    def find_signals(self, query: str) -> list[int]:
        """Prefer exact signal names over substring matches and numeric handle lookup."""
        exact = [h for h, s in self.prog.signals.items() if s.name == query]
        if exact:
            return exact
        ql = query.lower()
        subs = sorted(h for h, s in self.prog.signals.items() if ql in s.name.lower())
        if subs:
            return subs
        if query.lstrip("-").isdigit() and int(query) in self.prog.signals:
            return [int(query)]
        return []

    def trace(self, seed: int, direction: str = "forward",
              depth: int = 2, max_branch: int = 12) -> list[str]:
        """Trace possible effects across module boundaries, treating every module input as reaching all its outputs."""
        sig = self.prog.signals[seed]
        a = self.g.is_ascii
        arrow = "->" if a else "→"
        up, down = ("^", "v") if a else ("▲", "▼")
        lines = [self._sig_caption(sig),
                 f"  (module input{arrow}output propagation assumed complete)"]
        if direction in ("backward", "both"):
            lines.append(f"  {up} driven by:")
            self._trace(seed, "  ", depth, {seed}, set(), lines, max_branch, False)
        if direction in ("forward", "both"):
            lines.append(f"  {down} feeds:")
            self._trace(seed, "  ", depth, {seed}, set(), lines, max_branch, True)
        return lines

    # Subsystem labels carry the room as `<prefix>-NN [Room Name]`, shared by switcher, controller and panel.
    _ROOM_RE = re.compile(r"\[([^\]]+)\]")
    # Modules that own the source crosspoint a switcher/display reads by room.
    _COORDINATOR_RE = re.compile(r"rooms?-sources? controller|room combine|\brooms v\d", re.I)

    def _room_of(self, h: int) -> str | None:
        cur = self.prog.symbols.get(h)
        seen: set[int] = set()
        while cur is not None and cur.handle not in seen:
            seen.add(cur.handle)
            m = self._ROOM_RE.search(clean_comment(cur.comment))
            if m:
                return m.group(1).strip()
            cur = self.prog.symbols.get(cur.parent) if cur.parent else None
        return None

    def _coordinators_for_room(self, room: str) -> list[int]:
        out = []
        for h, s in self.prog.symbols.items():
            if self._COORDINATOR_RE.search(s.name or "") and self._room_of(h) == room:
                out.append(h)
        return out

    def _is_crosspoint_deadend(self, sym: parse_smw.Symbol) -> bool:
        """A device with outputs but no wired inputs may hide its routing inside a compiled crosspoint."""
        wired_in = [s for s in sym.inputs.values() if not self._is_sentinel(s)]
        return bool(sym.outputs) and not wired_in

    def _crosspoint_bridge(self, sym: parse_smw.Symbol, prefix: str,
                           lines: list[str]) -> None:
        """Use room labels to bridge the routing edge missing from the authored SMW graph."""
        g = self.g
        room = self._room_of(sym.handle)
        link = "<=>" if g.is_ascii else "⇄"
        dash = "-" if g.is_ascii else "—"
        lines.append(f"{prefix}{g.space}{link} crosspoint: no author-wired inputs {dash} "
                     f"routing is a compiled-internal crosspoint"
                     + (f", coordinated by room {g.label_open}{room}{g.label_close}"
                        if room else ""))
        if not room:
            lines.append(f"{prefix}{g.space}   (no room label found; trace the "
                         f"Rooms-Sources Controller manually)")
            return
        coords = self._coordinators_for_room(room)
        if not coords:
            lines.append(f"{prefix}{g.space}   (no Rooms-Sources Controller found "
                         f"for room {g.label_open}{room}{g.label_close})")
            return
        labels = ", ".join(self._module_label(self.prog.symbols[c]) for c in coords)
        lines.append(f"{prefix}{g.space}   via room controller(s): {labels}")
        # Panel command signals feeding those controllers, ranked so source/power triggers lead.
        panel_ins: set[str] = set()
        for ch in coords:
            for ish in self.prog.symbols[ch].inputs.values():
                sig = self.prog.signals.get(ish)
                # panel/keypad command: T-NN / K-NN, with an optional // scope prefix
                if sig and re.match(r"^/*[TK]-\d", sig.name):
                    panel_ins.add(sig.name)

        def _rank(name: str) -> int:
            n = name.lower()
            if re.search(r"source|select|watch|route", n):
                return 0
            if "power" in n:
                return 1
            if "vol" in n or "mute" in n:
                return 2
            return 3
        ranked = sorted(panel_ins, key=lambda n: (_rank(n), n))
        lines.append(f"{prefix}{g.space}   {g.arrow_in} driven by panel commands (triggers first):")
        for n in ranked[:8]:
            lines.append(f"{prefix}{g.space}      {g.arrow_in} {n}")
        if len(ranked) > 8:
            ell = "..." if g.is_ascii else "…"
            lines.append(f"{prefix}{g.space}      {ell} +{len(ranked)-8} more")

    def _trace(self, sh: int, prefix: str, depth: int, visited: set[int],
               vsyms: set[int], lines: list[str], mb: int, forward: bool) -> None:
        sig = self.prog.signals[sh]
        g = self.g
        edges = sig.consumers if forward else sig.drivers
        verb = "reads" if forward else "drives"
        for i, (symh, pin) in enumerate(edges[:mb]):
            sym = self.prog.symbols.get(symh)
            last = (i == len(edges[:mb]) - 1)
            conn = g.elbow if last else g.tee
            if sym is None:
                continue
            pin_lbl = (f"I{pin}" if forward else f"O{pin}")
            head = f"{prefix}{conn}{self._module_label(sym)} {verb} {pin_lbl}"
            cp = prefix + (g.space if last else g.pipe)
            if symh in vsyms:
                lines.append(head + "  (expanded above)")
                continue
            vsyms.add(symh)
            lines.append(head)
            other = sym.outputs if forward else sym.inputs
            nxt = [osh for _, osh in sorted(other.items())
                   if not self._is_sentinel(osh) and osh in self.prog.signals
                   and not decode_signal(self.prog.signals[osh].name).is_placeholder]
            if not nxt and not forward and self._is_crosspoint_deadend(sym):
                self._crosspoint_bridge(sym, cp, lines)
            shown = nxt[:mb]
            for j, osh in enumerate(shown):
                osig = self.prog.signals[osh]
                ld = (j == len(shown) - 1)
                c2 = g.elbow if ld else g.tee
                seen = osh in visited
                lines.append(f"{cp}{c2}{self._sig_caption(osig)}"
                             f"{'  (seen)' if seen else ''}")
                if not seen and depth > 1:
                    visited.add(osh)
                    self._trace(osh, cp + (g.space if ld else g.pipe),
                                depth - 1, visited, vsyms, lines, mb, forward)
            if len(nxt) > mb:
                ell = "..." if g.is_ascii else "…"
                lines.append(f"{cp}{g.elbow}{ell} +{len(nxt) - mb} more signals")

    def logic(self, root: int | None = None) -> list[str]:
        out: list[str] = []
        roots = [root] if root is not None else self._visible_roots()
        for r in roots:
            self._logic_node(r, 0, out)
        return out

    def _logic_node(self, h: int, depth: int, out: list[str]) -> None:
        sym = self.prog.symbols[h]
        indent = "    " * depth
        if self.tree.is_folder(sym):
            name = self.tree.display_name(sym)
            out.append("")
            out.append(f"{indent}# === {name} ===")
            for c in self._visible_kids(h):
                self._logic_node(c, depth + 1, out)
        else:
            out.extend(self._logic_lines(sym, indent))
            for c in self._visible_kids(h):
                self._logic_node(c, depth, out)

    def _ordered_sigs(self, pins: dict[int, int]) -> list[str]:
        out = []
        for _, sh in sorted(pins.items()):
            if self._is_sentinel(sh):
                continue
            sig = self.prog.signals.get(sh)
            if sig and not decode_signal(sig.name).is_placeholder:
                out.append(self.sig_namer(sig.name) if self.sig_namer else sig.name)
        return out

    def _logic_lines(self, sym: parse_smw.Symbol, indent: str) -> list[str]:
        ins = self._ordered_sigs(sym.inputs)
        outs = self._ordered_sigs(sym.outputs)
        mid = classify_module(sym, False)
        cm = clean_comment(sym.comment)
        note = f"{mid.clean_name}" + (f" v{mid.version}" if mid.version else "")
        if cm and cm != sym.name:
            note += f" {self.g.label_open}{cm}{self.g.label_close}"
        if self.show_handles:
            note += f" [h{sym.handle}]"
        stmts = logic_decode.decode(sym, ins, outs)
        is_module = stmts is None and mid.carriage in ("user-macro", "SIMPL+", "SIMPL#")
        if stmts is None:
            stmts = self._call_form(ins, outs, mid)
        if not stmts:
            return []
        # Show a label that contradicts its class rather than resolving to either field; showing only the label hides a wrong-gate defect.
        contradiction = logic_decode.label_note(sym)
        if contradiction:
            note += f" !! {contradiction}"
        lines = [f"{indent}{stmts[0]}    # {note}"]
        lines += [f"{indent}{s}" for s in stmts[1:]]
        if is_module and self.expand > 0:
            lines += self._expand_module(sym, indent + "    ")
        return lines

    def _expand_module(self, sym: parse_smw.Symbol, indent: str) -> list[str]:
        """Remap cue signals to parent bindings only for macros with readable logic."""
        import module_inline
        src = module_inline.find_plaintext_umc(sym.name, self.module_dirs)
        if src is None:
            return [f"{indent}# (not expanded: {module_inline.module_status(sym.name, self.module_dirs)})"]
        try:
            mp = parse_smw.Program.load(src, tolerant=True)
        except (parse_smw.SmwParseError, BoundedReadError):
            raise
        except (OSError, UnicodeError, ValueError) as e:
            return [f"{indent}# (could not parse module body: {str(e)[:80]})"]
        namer = module_inline.make_namer(module_inline.boundary_subst(sym, self.prog, mp))
        sub = Renderer(mp, ascii=self.g.is_ascii, sig_namer=namer,
                       expand=self.expand - 1, module_dirs=self.module_dirs,
                       show_handles=self.show_handles, hide_empty=True)
        body = sub.logic()
        open_b = "{"
        out = [f"{indent}{open_b}  # inlined body of {module_inline.module_stem(sym.name)}"
               f" (its pins shown as the parent's signals)"]
        out += [(f"{indent}    {ln}" if ln.strip() else "") for ln in body]
        out.append(f"{indent}}}")
        return out

    @staticmethod
    def _call_form(ins: list[str], outs: list[str], mid: "ModuleId") -> list[str]:
        def cl(n):
            return n[2:] if n.startswith("//") else n

        def uniq(seq):
            seen, out = set(), []
            for s in seq:
                c = cl(s)
                if c not in seen:
                    seen.add(c)
                    out.append(c)
            return out
        label = mid.clean_name + (f" v{mid.version}" if mid.version else "")
        ui, uo = uniq(ins), uniq(outs)
        args = ", ".join(ui[:6]) + (", …" if len(ui) > 6 else "")
        if len(uo) == 1:
            return [f"{uo[0]} = {label}({args})"]
        outl = ", ".join(uo[:6]) + (", …" if len(uo) > 6 else "")
        return [f"{label}({args}) -> ({outl})"]

    def find_subtree(self, query: str) -> int | None:
        q = query.strip().lower()
        if not q:
            return None
        best = None
        for h, s in self.prog.symbols.items():
            nm = self.tree.display_name(s).lower()
            if q == nm or q in nm:
                if self.tree.is_folder(s):
                    return h
                best = best or h
        return best


def main(argv: list[str] | None = None) -> int:
    from simplwin_catalog.device_cues import DeviceCueError

    try:
        return _render(argv)
    except DeviceCueError as exc:
        print(str(exc), file=sys.stderr)
        return 2


def _render(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(
        description="Render a SIMPL Windows .smw/.umc as readable source.")
    ap.add_argument("path", help=".smw or .umc file")
    ap.add_argument("--outline", action="store_true",
                    help="one line per block (navigable map)")
    ap.add_argument("--logic", action="store_true",
                    help="render as logic statements (signal = expression) — "
                         "the dataflow as near-plain-text pseudocode")
    ap.add_argument("--expand", type=int, default=0, metavar="N",
                    help="with --logic, inline module bodies N levels deep "
                         "(plaintext .umc only; boundary pins shown as the "
                         "parent's signals)")
    ap.add_argument("--module-dir", action="append", default=None, metavar="DIR",
                    help="extra dir(s) to find plaintext module sources "
                         "(default: the .smw's own folder)")
    ap.add_argument("--subtree", metavar="NAME",
                    help="render only the SUBSYSTEM matching NAME")
    ap.add_argument("--symbol", type=int, metavar="H",
                    help="full wiring detail for one symbol handle")
    ap.add_argument("--trace", metavar="SIGNAL",
                    help="trace dataflow from a signal (name/substring/handle)")
    ap.add_argument("--direction", choices=("forward", "backward", "both"),
                    default="forward", help="trace direction (default forward)")
    ap.add_argument("--depth", type=int, default=2,
                    help="trace depth in signal hops (default 2)")
    ap.add_argument("--max-branch", type=int, default=12,
                    help="cap symbols/signals shown per trace node (default 12)")
    ap.add_argument("--ascii", action="store_true",
                    help="portable ASCII (no box-drawing / guillemets)")
    ap.add_argument("--max-pins", type=int, default=24,
                    help="cap pins shown per block in detail view (default 24)")
    ap.add_argument("--no-handles", action="store_true",
                    help="hide hNNN handle annotations")
    ap.add_argument("--show-empty", action="store_true",
                    help="show device-config folders with no wired logic "
                         "(hidden by default as scaffolding noise)")
    ap.add_argument("--no-pin-names", action="store_true",
                    help="don't resolve pin names from sibling .ush files; "
                         "show positional I<n>/O<n>/P<n>")
    args = ap.parse_args(argv)
    args.max_pins = max(0, args.max_pins)
    args.max_branch = max(1, args.max_branch)

    try:
        prog = parse_smw.Program.load(args.path)
    except (ValueError, OSError) as e:
        # Corrupt or non-.smw input gives a concise diagnostic, not a traceback echoing the file.
        print(f"cannot parse {args.path}: {str(e)[:200]}", file=sys.stderr)
        return 1

    resolver = None
    if not args.no_pin_names:
        resolver = pin_names.PinNameResolver(Path(args.path).parent)

    r = Renderer(prog, ascii=args.ascii, max_pins=args.max_pins,
                 show_handles=not args.no_handles,
                 hide_empty=not args.show_empty, pin_resolver=resolver,
                 expand=args.expand, module_dirs=args.module_dir)

    out: list[str] = []
    if args.trace:
        hits = r.find_signals(args.trace)
        if not hits:
            print(f"no signal matching {args.trace!r}", file=sys.stderr)
            return 2
        if len(hits) > 1:
            out.append(f"# {len(hits)} signals match {args.trace!r}; "
                       f"tracing the first. Others:")
            for h in hits[1:11]:
                out.append(f"#   {prog.signals[h].name}  (h{h})")
            out.append("")
        out += r.trace(hits[0], direction=args.direction,
                       depth=args.depth, max_branch=args.max_branch)
    elif args.symbol is not None:
        if args.symbol not in prog.symbols:
            print(f"no symbol {args.symbol}", file=sys.stderr)
            return 2
        out = r.block_detail(args.symbol)
    else:
        root = None
        if args.subtree is not None:
            root = r.find_subtree(args.subtree)
            if root is None:
                print(f"no subsystem matching {args.subtree!r}", file=sys.stderr)
                return 2
        if args.logic:
            out = r.header() + [""] + r.logic(root)
        elif args.outline:
            out = r.header() + [""] + r.outline(root)
        else:
            out = r.header() + r.full(root)

    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
