from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

if __package__:
    from . import ush_sig
    from .bounded_io import BoundedReadError, read_bounded
else:  # Preserve direct imports when smw_parser/ is placed on sys.path.
    import ush_sig
    from bounded_io import BoundedReadError, read_bounded


# Cue names the IDE emits for declared-but-unconnected slots; not real names.
_UNUSED = ("[~UNUSED~]", "", "~UNUSED~", "[~unused~]")

_UMC_CUE_RE = re.compile(r"(InputCue|OutputCue|ParamCue)(\d+)")
# Collapsible-group markers occupy a Cue index but are not real pins.
_UMC_GROUP_RE = re.compile(r"^\[~(?:BEGIN|END)GROUP~\]")
# The device-cue dump spells the same markers in mixed case ('[~BeginGroup~]X').
_DEVICE_GROUP_RE = re.compile(r"^\[~(?:BEGIN|END)GROUP~\]", re.IGNORECASE)


def _is_unused(name: str) -> bool:
    return name.strip() in _UNUSED or "UNUSED" in name.upper()


def _clean_cue(name: str) -> str:
    name = name.strip()
    if len(name) >= 2 and name[0] == "[" and name[-1] == "]":
        name = name[1:-1]
    return name


@dataclass
class PinNames:
    inputs: dict[int, str] = field(default_factory=dict)
    outputs: dict[int, str] = field(default_factory=dict)
    params: dict[int, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.inputs or self.outputs or self.params)


# Built-in fallback cues repeat the last name with an index for variadic pins.
_BUILTIN: dict[str, dict[str, list[str]]] = {
    "OR":   {"in": ["in"], "out": ["out"]},
    "NOR":  {"in": ["in"], "out": ["out"]},
    "AND":  {"in": ["in"], "out": ["out"]},
    "NAND": {"in": ["in"], "out": ["out"]},
    "NOT":  {"in": ["in"], "out": ["out"]},
    "Toggle": {"in": ["set", "reset", "clock"], "out": ["out", "out*"]},
    "Buffer": {"in": ["enable", "in"], "out": ["out"]},
    "Interlock": {"in": ["set"], "out": ["out"]},
}


def _variadic(names: list[str], n: int) -> dict[int, str]:
    out: dict[int, str] = {}
    for i in range(1, n + 1):
        if i <= len(names):
            out[i] = names[i - 1]
        else:
            out[i] = f"{names[-1]}{i}"
    return out


class PinNameResolver:
    """Use the program's sibling interfaces to name its positional pins and parameters."""

    def __init__(self, smw_dir: str | Path, *, resolve_builtins: bool = False,
                 device_cue_path: str | Path | None = None):
        self.dir = Path(smw_dir)
        self._ush_cache: dict[str, dict | None] = {}
        self._umc_cache: dict[str, dict[str, str] | None] = {}
        from simplwin_catalog.device_cues import DeviceCues

        self._installed = DeviceCues(directory=self.dir)
        self.device_cue_path = Path(device_cue_path) if device_cue_path is not None else None
        self._device_db = None
        # Built-in gate pin names are off by default: they are variadic or contradicted by wired signal names.
        self.resolve_builtins = resolve_builtins

    def _ush_sig(self, module_name: str) -> dict | None:
        stem = module_name
        for suf in (".usp", ".ush"):
            if stem.lower().endswith(suf):
                stem = stem[: -len(suf)]
                break
        if stem in self._ush_cache:
            return self._ush_cache[stem]
        cand = self.dir / f"{stem}.ush"
        sig = None
        if cand.exists():
            try:
                sig = ush_sig.ush_signature(cand)
            except BoundedReadError:
                raise
            except (OSError, UnicodeError, ValueError, KeyError, TypeError):
                sig = None
        self._ush_cache[stem] = sig
        return sig

    @staticmethod
    def _map_family(sig: dict, fam1: str, fam2: str, split: int) -> dict[int, str]:
        """List1 cues occupy pins 1..split; List2 cues continue after split."""
        names: dict[int, str] = {}
        f1 = sig["families"].get(fam1, [])
        f2 = sig["families"].get(fam2, [])
        if split <= 0:
            split = len(f1)
        for n, name, _ in f1:
            if not _is_unused(name):
                names[n] = name
        # In USH files the second list combines analog and serial pins. Native device cues give each its own list.
        for n, name, _ in f2:
            if not _is_unused(name):
                names[split + n] = name
        return names

    def _resolve_usp(self, sym) -> PinNames | None:
        sig = self._ush_sig(sym.name)
        if sig is None:
            return None
        n1i = _to_int(sym.extras.get("n1I"))
        n1o = _to_int(sym.extras.get("n1O"))
        pn = PinNames(
            inputs=self._map_family(sig, "InputCue", "InputList2Cue", n1i),
            outputs=self._map_family(sig, "OutputCue", "OutputList2Cue", n1o),
            params={n: name for n, name, _ in sig["families"].get("ParamCue", [])
                    if not _is_unused(name)},
        )
        return pn or None

    def _umc_symbol_block(self, module_name: str) -> dict[str, str] | None:
        """Stop at the Symbol block because a FeSchVr binary body may follow it."""
        stem = module_name if module_name.lower().endswith(".umc") else module_name + ".umc"
        if stem in self._umc_cache:
            return self._umc_cache[stem]
        fields: dict[str, str] | None = None
        cand = self.dir / stem
        if cand.exists():
            try:
                data = read_bounded(cand)
            except OSError:
                data = b""
            if data:
                in_block = False
                fields = {}
                for raw in data.decode("latin-1").split("\n"):
                    line = raw.rstrip("\r")
                    if not in_block:
                        if line == "ObjTp=Symbol":
                            in_block = True
                        continue
                    if line in ("]", "["):
                        break
                    k, sep, v = line.partition("=")
                    if sep and k not in fields:
                        fields[k] = v
                if not in_block:
                    fields = None
        self._umc_cache[stem] = fields
        return fields

    def _resolve_umc(self, sym) -> PinNames | None:
        """Unused and group-marker cues consume positional indices without naming a usable pin."""
        fields = self._umc_symbol_block(sym.name)
        if fields is None:
            return None
        inputs: dict[int, str] = {}
        outputs: dict[int, str] = {}
        params: dict[int, str] = {}
        for key, val in fields.items():
            m = _UMC_CUE_RE.fullmatch(key)
            if not m:
                continue
            idx = int(m.group(2))
            name = val.strip()
            if not name or _is_unused(name):
                continue
            fam = m.group(1)
            if fam == "ParamCue":
                params[idx] = _clean_cue(name)
            else:
                if _UMC_GROUP_RE.match(name):
                    continue
                (inputs if fam == "InputCue" else outputs)[idx] = _clean_cue(name)
        return PinNames(inputs=inputs, outputs=outputs, params=params) or None

    @staticmethod
    def _global_pin_map(entry: dict, suffix: str = "") -> dict[int, str]:
        """Native digital, analog and serial lists concatenate into one pin space."""
        names: dict[int, str] = {}
        idx = 1
        for fam in ("digital", "analog", "serial"):
            for cue in entry.get(fam + suffix, []):
                if cue and not _is_unused(cue) and not _DEVICE_GROUP_RE.match(cue):
                    names[idx] = _clean_cue(cue)
                idx += 1
        return names

    def _resolve_device(self, sym) -> PinNames | None:
        if not sym.smc:
            return None
        if self.device_cue_path is None:
            entry = self._installed.get(sym.smc)
        else:
            if self._device_db is None:
                try:
                    self._device_db = json.loads(read_bounded(self.device_cue_path).decode("utf-8-sig"))["symbols"]
                except FileNotFoundError as exc:
                    from simplwin_catalog.device_cues import DeviceCueError, IMPORT_STEP
                    raise DeviceCueError(f"device cue file is missing; {IMPORT_STEP}") from exc
            entry = self._device_db.get(str(sym.smc))
        if entry is None:
            return None
        if "refusal" in entry:
            from simplwin_catalog.device_cues import DeviceCueError
            raise DeviceCueError(f"SmC {sym.smc}: {entry['refusal']}")
        in_map = self._global_pin_map(entry)
        has_out = any(fam + "_out" in entry for fam in ("digital", "analog", "serial"))
        out_map = self._global_pin_map(entry, "_out") if has_out else in_map
        params = {int(n): _clean_cue(v)
                  for n, v in entry.get("params", {}).items()
                  if v and not _is_unused(v)}
        return PinNames(inputs=dict(in_map), outputs=dict(out_map),
                        params=params) or None

    def _resolve_builtin(self, sym) -> PinNames | None:
        spec = _BUILTIN.get((sym.name or "").strip())
        if not spec:
            return None
        # Pure generic gates gain nothing from labels.
        if (set(spec["in"]) | set(spec["out"])) <= {"in", "out"}:
            return None
        max_in = max(sym.inputs, default=0)
        max_out = max(sym.outputs, default=0)
        return PinNames(
            inputs=_variadic(spec["in"], max_in),
            outputs=_variadic(spec["out"], max_out),
        ) or None

    def __call__(self, sym) -> PinNames | None:
        """Return None when the renderer must use positional labels."""
        return self.resolve_full(sym)

    @staticmethod
    def needed_smcs(prog) -> list[int]:
        """Collect classes that need device cues because no module interface names their pins."""
        out = set()
        for s in prog.symbols.values():
            if (s.name or "").lower().endswith((".usp", ".ush", ".umc")):
                continue
            if s.smc:
                out.add(s.smc)
        return sorted(out)

    def resolve_full(self, sym) -> PinNames | None:
        nm = (sym.name or "").lower()
        # .umc must precede the built-in branch: a macro instance has device_handle=None and would be misrouted.
        if nm.endswith(".umc"):
            return self._resolve_umc(sym)
        if nm.endswith(".usp") or nm.endswith(".ush"):
            return self._resolve_usp(sym)
        dev = self._resolve_device(sym)
        if dev is not None:
            return dev
        if self.resolve_builtins and sym.device_handle is None:
            return self._resolve_builtin(sym)
        return None


def _to_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0
