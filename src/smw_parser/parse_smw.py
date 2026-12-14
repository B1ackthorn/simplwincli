from __future__ import annotations
import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from hashlib import sha256
from pathlib import Path
from typing import Any, Iterator

try:
    from .bounded_io import BoundedReadError, MAX_SOURCE_BYTES, read_bounded
except ImportError:  # direct-script compatibility
    from bounded_io import BoundedReadError, MAX_SOURCE_BYTES, read_bounded


PIN_RE = re.compile(r"([IO])(\d+)")
_FRAMING_KEY = re.compile(r"[][=\r\n]")
DEFAULT_NEWLINE = b"\r\n"
_MAX_LOCAL_STRING_POOL = 65_536
_MAX_POOLED_STRING_CHARS = 1_024

_MAX_SOURCE_BYTES = MAX_SOURCE_BYTES
_MAX_PHYSICAL_LINES = 2_000_000
_MAX_LINE_BYTES = 65_536
_MAX_BLOCKS = 262_144
_MAX_TOTAL_FIELDS = 4_000_000
_MAX_FIELDS_PER_BLOCK = 65_536

_MAX_ERROR_TEXT_CHARS = 200


def display_text(stored: str | None) -> str | None:
    """Decode a byte-preserving RawDocument field for display in Windows-1252."""
    return None if stored is None else stored.encode("latin-1", "replace").decode("cp1252", "replace")


class SmwParseError(ValueError):
    """Base for deterministic, bounded .smw/.umc parse failures."""


class SmwFramingError(SmwParseError):
    """Malformed bracket/line framing rejected by a strict parse."""


class NestedBlockError(SmwFramingError):
    """A new block starts before the preceding block's closing delimiter."""


class SmwResourceLimitError(SmwParseError):
    """A fixed production ceiling (bytes/lines/blocks/fields) was exceeded."""


class LossyDocumentError(SmwParseError):
    """A tolerant parse lost source bytes and can no longer be published."""


def _bounded(text: str, limit: int = _MAX_ERROR_TEXT_CHARS) -> str:
    if len(text) <= limit:
        return repr(text)
    return f"{text[:limit]!r}...(+{len(text) - limit} more chars)"


def _read_bounded(path: Path) -> bytes:
    """Cap the read itself because the file can grow after a size check."""
    try:
        return read_bounded(path, maximum=_MAX_SOURCE_BYTES)
    except BoundedReadError as exc:
        raise SmwResourceLimitError(
            f"{_bounded(str(path))}: source exceeds max bytes "
            f"(> {_MAX_SOURCE_BYTES})"
        ) from exc


def _count_physical_lines(data: bytes, newline: bytes) -> tuple[int, bool]:
    """Count bare LF even in CRLF documents so mixed endings cannot bypass the line limit."""
    ends_with_newline = data == b"" or data.endswith(newline)
    line_count = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    if data and not data.endswith((b"\r", b"\n")):
        line_count += 1
    return line_count, ends_with_newline


def _validate_serialized_field(key: str, value: str) -> None:
    """Recheck at publication because callers can construct RawBlock.pairs directly."""

    if not isinstance(key, str) or not isinstance(value, str):
        raise SmwFramingError("serialized fields must contain string keys and values")
    if _FRAMING_KEY.search(key):
        raise SmwFramingError("serialized field key contains a framing character")
    if "\r" in value or "\n" in value:
        raise SmwFramingError("serialized field value contains a line delimiter")


class RawBlock:
    """An ordered list of (key, value) string pairs. Duplicate keys allowed."""

    __slots__ = ("pairs",)

    def __init__(self, pairs: list[tuple[str, str]] | None = None):
        self.pairs: list[tuple[str, str]] = list(pairs) if pairs else []

    @property
    def obj_type(self) -> str:
        for k, v in self.pairs:
            if k == "ObjTp":
                return v
        return ""

    def get(self, key: str, default: str | None = None) -> str | None:
        for k, v in self.pairs:
            if k == key:
                return v
        return default

    def get_all(self, key: str) -> list[str]:
        return [v for k, v in self.pairs if k == key]

    def get_int(self, key: str) -> int | None:
        v = self.get(key)
        if v is None:
            return None
        try:
            return int(v)
        except ValueError:
            return None

    def set(self, key: str, value: str) -> None:
        """Set first occurrence; append if absent."""
        _validate_serialized_field(key, value)
        for i, (k, _) in enumerate(self.pairs):
            if k == key:
                self.pairs[i] = (key, value)
                return
        self.pairs.append((key, value))

    def remove(self, key: str) -> int:
        """Remove a field; compact known dense input lists or refuse safely."""
        if (
            self.obj_type == "Sm" and self.get("SmC") == "6"
            and re.fullmatch(r"I[1-9][0-9]*", key)
        ):
            if not self.get_all(key):
                return 0
            if __package__:
                from .pin_safety import remove_input_pin
            else:
                from pin_safety import remove_input_pin
            self.pairs = remove_input_pin(self.pairs, int(key[1:]))
            return 1
        before = len(self.pairs)
        self.pairs = [(k, v) for k, v in self.pairs if k != key]
        return before - len(self.pairs)

    def to_dict(self) -> dict[str, Any]:
        """Lossy: collapses duplicate keys into lists. For inspection only."""
        out: dict[str, Any] = {}
        for k, v in self.pairs:
            if k in out:
                if not isinstance(out[k], list):
                    out[k] = [out[k]]
                out[k].append(v)
            else:
                out[k] = v
        return out

    def __repr__(self) -> str:
        return f"RawBlock(ObjTp={self.obj_type!r}, n={len(self.pairs)})"


@dataclass
class RawDocument:
    """Retain field order, duplicate keys and line endings for byte-exact publication."""
    blocks: list[RawBlock] = field(default_factory=list)
    newline: bytes = DEFAULT_NEWLINE
    encoding: str = "latin-1"
    lossy: bool = False

    @classmethod
    def parse(cls, path: str | Path, tolerant: bool = False) -> "RawDocument":
        path = Path(path)
        return cls.parse_bytes(
            _read_bounded(path), tolerant=tolerant, label=str(path)
        )

    @classmethod
    def parse_bytes(
        cls, data: bytes, *, tolerant: bool = False, label: str = "<bytes>"
    ) -> "RawDocument":
        """Tolerant mode recovers closed blocks from malformed or binary-tailed macros and marks any loss."""

        # SIMPL Windows writes CRLF; bare LF is accepted as a fallback.
        if b"\r\n" in data:
            newline = b"\r\n"
        else:
            newline = b"\n"

        physical_lines, ends_with_newline = _count_physical_lines(data, newline)
        if physical_lines > _MAX_PHYSICAL_LINES:
            raise SmwResourceLimitError(
                f"{_bounded(label)}: source exceeds max physical lines "
                f"({physical_lines} > {_MAX_PHYSICAL_LINES})"
            )

        text_lines = data.split(newline)
        if ends_with_newline:
            text_lines = text_lines[:-1]

        blocks: list[RawBlock] = []
        # Pool repeated field strings per document, bounded, to cut memory without sys.intern's process-lifetime retention.
        key_pool: dict[str, str] = {}
        value_pool: dict[str, str] = {}
        cur: list[tuple[str, str]] | None = None
        lossy = False
        block_count = 0
        total_fields = 0
        for raw in text_lines:
            if len(raw) > _MAX_LINE_BYTES:
                raise SmwResourceLimitError(
                    f"{_bounded(label)}: source line exceeds max bytes "
                    f"({len(raw)} > {_MAX_LINE_BYTES})"
                )
            if b"\r" in raw or b"\n" in raw:
                # A residual bare CR or LF here is a second line delimiter; reject it so strict success implies byte-exact to_bytes().
                if tolerant:
                    lossy = True
                    break
                raise SmwFramingError(
                    f"{_bounded(label)}: line contains an embedded bare "
                    "CR or LF not matching the document's line ending"
                )
            line = raw.decode("latin-1")

            if cur is None:
                if line == "":
                    # A blank line outside a block cannot be preserved byte-exact.
                    if tolerant:
                        lossy = True
                        continue
                    raise SmwFramingError(
                        f"{_bounded(label)}: blank line outside any block"
                    )
                if line == "[":
                    if block_count >= _MAX_BLOCKS:
                        raise SmwResourceLimitError(
                            f"{_bounded(label)}: source exceeds max blocks "
                            f"({_MAX_BLOCKS})"
                        )
                    block_count += 1
                    cur = []
                    continue
                if tolerant:
                    lossy = True
                    break
                if line == "]":
                    raise SmwFramingError(
                        f"{_bounded(label)}: unmatched close bracket"
                    )
                raise SmwFramingError(
                    f"{_bounded(label)}: line outside any block: {_bounded(line)}"
                )

            if line == "[":
                if tolerant:
                    lossy = True
                    cur = None
                    break
                raise NestedBlockError(
                    f"{_bounded(label)}: nested block open before close"
                )
            if line == "]":
                blocks.append(RawBlock(cur))
                cur = None
                continue
            if "=" not in line:
                if tolerant:
                    lossy = True
                    if line == "":
                        # Some generated plaintext UMCs have a blank line inside a valid signal block; keep parsing.
                        continue
                    cur = None
                    break
                raise SmwFramingError(
                    f"{_bounded(label)}: malformed line (no '='): {_bounded(line)}"
                )

            if total_fields >= _MAX_TOTAL_FIELDS:
                raise SmwResourceLimitError(
                    f"{_bounded(label)}: source exceeds max total fields "
                    f"({_MAX_TOTAL_FIELDS})"
                )
            if len(cur) >= _MAX_FIELDS_PER_BLOCK:
                raise SmwResourceLimitError(
                    f"{_bounded(label)}: block exceeds max fields "
                    f"({_MAX_FIELDS_PER_BLOCK})"
                )

            k, _, v = line.partition("=")
            # Partition and line framing already exclude equals in the key and delimiters in either field.
            if "[" in k or "]" in k:
                if tolerant:
                    lossy = True
                    break
                raise SmwFramingError(
                    f"{_bounded(label)}: malformed field line: "
                    f"{_bounded(line)} (serialized field key contains a framing character)"
                )
            if (
                len(k) <= _MAX_POOLED_STRING_CHARS
                and len(key_pool) < _MAX_LOCAL_STRING_POOL
            ):
                k = key_pool.setdefault(k, k)
            if (
                len(v) <= _MAX_POOLED_STRING_CHARS
                and len(value_pool) < _MAX_LOCAL_STRING_POOL
            ):
                v = value_pool.setdefault(v, v)
            cur.append((k, v))
            total_fields += 1

        if cur is not None:
            if tolerant:
                lossy = True
            else:
                raise SmwFramingError(
                    f"{_bounded(label)}: EOF with unclosed block"
                )

        doc = cls(blocks=blocks, newline=newline, lossy=lossy)
        doc._original_digest = sha256(data).digest()
        doc._ends_with_newline = ends_with_newline  # type: ignore[attr-defined]
        return doc

    def write(self, path: str | Path) -> None:
        """Publish only after checking evidenced required input-list density."""
        if __package__:
            from .pin_safety import require_no_input_hole
        else:
            from pin_safety import require_no_input_hole
        for block in self.blocks:
            require_no_input_hole(block.pairs)
        path = Path(path)
        payload = self.to_bytes()
        if path.suffix.casefold() == ".smw" and sha256(payload).digest() != getattr(self, "_original_digest", None):
            if __package__:
                from .roundtrip_lint import order_authored_sections
            else:
                from roundtrip_lint import order_authored_sections
            if order_authored_sections(self):
                payload = self.to_bytes()
        path.write_bytes(payload)

    def to_bytes(self) -> bytes:
        if self.lossy:
            raise LossyDocumentError(
                "RawDocument was parsed tolerantly and dropped or normalized "
                "source bytes; refusing to publish a non-byte-faithful document"
            )
        nl = self.newline
        parts: list[bytes] = []
        for b in self.blocks:
            parts.append(b"[" + nl)
            for k, v in b.pairs:
                _validate_serialized_field(k, v)
                parts.append(f"{k}={v}".encode("latin-1") + nl)
            parts.append(b"]" + nl)
        out = b"".join(parts)
        if not getattr(self, "_ends_with_newline", True):
            if out.endswith(nl):
                out = out[: -len(nl)]
        return out

    def of_type(self, objtp: str) -> Iterator[RawBlock]:
        for b in self.blocks:
            if b.obj_type == objtp:
                yield b


@dataclass
class Signal:
    handle: int
    name: str
    sig_type: str
    drivers: list[tuple[int, int]] = field(default_factory=list)
    consumers: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class Symbol:
    handle: int
    name: str
    smc: int
    parent: int | None
    comment: str = ""
    inputs: dict[int, int] = field(default_factory=dict)
    outputs: dict[int, int] = field(default_factory=dict)
    params: dict[int, str] = field(default_factory=dict)
    device_handle: int | None = None
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass
class Device:
    handle: str
    name: str
    parent: str | None
    dvc: str | None
    address: str | None
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass
class CedControl:
    handle: int
    symbol_handle: int
    sg_control_type: str
    sg_control_name: str
    hint: str
    guid: str


SIG_TYPE_MAP = {
    None: "digital",
    "": "digital",
    "2": "analog",
    "4": "serial",
    "31": "group_marker",   # [~BEGINGROUP~] / [~ENDGROUP~] / [~UNUSED~]
}


def _to_int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


@dataclass
class Program:
    path: str
    raw: RawDocument
    header: dict[str, Any] = field(default_factory=dict)
    signals: dict[int, Signal] = field(default_factory=dict)
    symbols: dict[int, Symbol] = field(default_factory=dict)
    devices: dict[str, Device] = field(default_factory=dict)
    ced_controls: list[CedControl] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path, tolerant: bool = False) -> "Program":
        raw = RawDocument.parse(path, tolerant=tolerant)
        return cls.from_raw(raw, path=str(path))

    @classmethod
    def from_raw(cls, raw: RawDocument, path: str = "") -> "Program":
        prog = cls(path=path, raw=raw)

        for block in raw.blocks:
            objtp = block.obj_type

            if objtp == "Hd":
                prog.header = {k: v for k, v in block.pairs if k != "ObjTp"}

            elif objtp == "Sg":
                h = block.get_int("H")
                if h is None:
                    continue
                prog.signals[h] = Signal(
                    handle=h,
                    name=block.get("Nm", "") or "",
                    sig_type=SIG_TYPE_MAP.get(block.get("SgTp"), block.get("SgTp", "?") or "?"),
                )

            elif objtp == "Sm":
                h = block.get_int("H")
                if h is None:
                    continue
                inputs, outputs, params = {}, {}, {}
                extras: dict[str, Any] = {}
                seen_pin_param = set()
                for k, v in block.pairs:
                    m = PIN_RE.fullmatch(k)
                    if m:
                        pin = int(m.group(2))
                        sh = _to_int(v)
                        if sh is None:
                            continue
                        (inputs if m.group(1) == "I" else outputs)[pin] = sh
                        seen_pin_param.add(k)
                    elif k.startswith("P") and k[1:].isdigit():
                        params[int(k[1:])] = v
                        seen_pin_param.add(k)
                    elif k in {"ObjTp", "H", "Nm", "SmC", "PrH", "Cmn1", "DvH"}:
                        pass
                    else:
                        extras[k] = v
                prog.symbols[h] = Symbol(
                    handle=h,
                    name=block.get("Nm", "") or "",
                    smc=block.get_int("SmC") or 0,
                    parent=block.get_int("PrH"),
                    comment=block.get("Cmn1", "") or "",
                    inputs=inputs,
                    outputs=outputs,
                    params=params,
                    device_handle=block.get_int("DvH"),
                    extras=extras,
                )

            elif objtp == "Dv":
                h = block.get("H")
                if not h:
                    continue
                prog.devices[h] = Device(
                    handle=h,
                    name=block.get("Nm", "") or "",
                    parent=block.get("PrH"),
                    dvc=block.get("DvC"),
                    address=block.get("Ad"),
                    extras={
                        k: v for k, v in block.pairs
                        if k not in {"ObjTp", "H", "Nm", "PrH", "DvC", "Ad"}
                    },
                )

            elif objtp == "CED":
                h = block.get_int("H")
                sm = block.get_int("SmH")
                if h is None or sm is None:
                    continue
                prog.ced_controls.append(CedControl(
                    handle=h,
                    symbol_handle=sm,
                    sg_control_type=block.get("SGControlType", "") or "",
                    sg_control_name=block.get("SGControlName", "") or "",
                    hint=block.get("Hint", "") or "",
                    guid=block.get("GUID", "") or "",
                ))

        for sym in prog.symbols.values():
            for pin, sh in sym.inputs.items():
                sig = prog.signals.get(sh)
                if sig is not None:
                    sig.consumers.append((sym.handle, pin))
            for pin, sh in sym.outputs.items():
                sig = prog.signals.get(sh)
                if sig is not None:
                    sig.drivers.append((sym.handle, pin))

        return prog

    def signal_summary(self, handle: int) -> dict[str, Any]:
        sig = self.signals.get(handle)
        if sig is None:
            return {"error": f"signal {handle} not found"}

        def sym_ref(h: int, pin: int) -> dict[str, Any]:
            s = self.symbols.get(h)
            return {"symbol_handle": h, "symbol_name": s.name if s else "?",
                    "smc": s.smc if s else None,
                    "comment": s.comment if s else "", "pin": pin}
        return {
            "handle": sig.handle, "name": sig.name, "type": sig.sig_type,
            "driven_by": [sym_ref(h, p) for h, p in sig.drivers],
            "consumed_by": [sym_ref(h, p) for h, p in sig.consumers],
        }

    def symbol_summary(self, handle: int) -> dict[str, Any]:
        sym = self.symbols.get(handle)
        if sym is None:
            return {"error": f"symbol {handle} not found"}

        def sig_ref(sh: int) -> dict[str, Any]:
            sg = self.signals.get(sh)
            return {"signal_handle": sh, "name": sg.name if sg else "?",
                    "type": sg.sig_type if sg else "?"}
        return {
            "handle": sym.handle, "name": sym.name, "smc": sym.smc,
            "parent": sym.parent, "comment": sym.comment,
            "inputs": {p: sig_ref(s) for p, s in sorted(sym.inputs.items())},
            "outputs": {p: sig_ref(s) for p, s in sorted(sym.outputs.items())},
            "params": sym.params,
        }

    def ced_bridge(self) -> list[dict[str, Any]]:
        out = []
        for c in self.ced_controls:
            sym = self.symbols.get(c.symbol_handle)
            if sym is None:
                continue
            inputs = [(p, self.signals.get(h)) for p, h in sorted(sym.inputs.items())]
            outputs = [(p, self.signals.get(h)) for p, h in sorted(sym.outputs.items())]
            out.append({
                "ced_handle": c.handle,
                "control_type": c.sg_control_type,
                "control_name": c.sg_control_name,
                "hint": c.hint,
                "symbol": {"handle": sym.handle, "name": sym.name,
                           "comment": sym.comment, "smc": sym.smc},
                "inputs": [{"pin": p, "signal": s.name if s else None,
                            "type": s.sig_type if s else None} for p, s in inputs],
                "outputs": [{"pin": p, "signal": s.name if s else None,
                             "type": s.sig_type if s else None} for p, s in outputs],
            })
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "header": self.header,
            "counts": {
                "signals": len(self.signals),
                "symbols": len(self.symbols),
                "devices": len(self.devices),
                "ced_controls": len(self.ced_controls),
                "raw_blocks": len(self.raw.blocks),
            },
            "devices": {h: asdict(d) for h, d in self.devices.items()},
            "symbols": {h: asdict(s) for h, s in self.symbols.items()},
            "signals": {h: asdict(s) for h, s in self.signals.items()},
            "ced_controls": [asdict(c) for c in self.ced_controls],
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Parse a SIMPL Windows .smw/.umc")
    ap.add_argument("path", help=".smw or .umc file")
    ap.add_argument("-o", "--out", help="write full JSON model to this path")
    ap.add_argument("--query", nargs="+",
                    help="'signal <H>' | 'symbol <H>' | 'ced' | 'stats'")
    ap.add_argument("--roundtrip", metavar="OUT",
                    help="parse the file and write it back to OUT byte-for-byte")
    args = ap.parse_args(argv)

    if args.roundtrip:
        raw = RawDocument.parse(args.path)
        raw.write(args.roundtrip)
        original = _read_bounded(Path(args.path))
        roundtripped = _read_bounded(Path(args.roundtrip))
        if original == roundtripped:
            print(f"[OK] {args.path} → {args.roundtrip}: byte-identical "
                  f"({len(original)} bytes, {len(raw.blocks)} blocks)")
            return 0
        print(f"[DIFF] {args.path} → {args.roundtrip}: "
              f"{len(original)} vs {len(roundtripped)} bytes",
              file=sys.stderr)
        return 1

    prog = Program.load(args.path)

    if args.out:
        Path(args.out).write_text(json.dumps(prog.to_dict(), indent=2))
        print(f"wrote {args.out}", file=sys.stderr)

    if args.query:
        kind = args.query[0]
        if kind in ("stats", "header"):
            print(json.dumps({"header": prog.header,
                              "counts": {"signals": len(prog.signals),
                                         "symbols": len(prog.symbols),
                                         "devices": len(prog.devices),
                                         "ced_controls": len(prog.ced_controls),
                                         "raw_blocks": len(prog.raw.blocks)}},
                             indent=2))
        elif kind == "signal":
            print(json.dumps(prog.signal_summary(int(args.query[1])), indent=2))
        elif kind == "symbol":
            print(json.dumps(prog.symbol_summary(int(args.query[1])), indent=2))
        elif kind == "ced":
            print(json.dumps(prog.ced_bridge(), indent=2))
        else:
            print(f"unknown query: {kind}", file=sys.stderr)
            return 2

    if not args.out and not args.query:
        print(json.dumps({"counts": {"signals": len(prog.signals),
                                     "symbols": len(prog.symbols),
                                     "devices": len(prog.devices),
                                     "ced_controls": len(prog.ced_controls),
                                     "raw_blocks": len(prog.raw.blocks)}},
                         indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
