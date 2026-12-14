from __future__ import annotations

import argparse
from collections import Counter
import json
import re
import sys
import tempfile
from dataclasses import dataclass, asdict, field
from pathlib import Path

try:
    from .bounded_io import read_bounded
except ImportError:  # direct-script compatibility
    from bounded_io import read_bounded

# The apparent backslash after the header is the first entry's length byte.
HEADER = b"[LOGOSSIG001.000]"
TYPE_LOW_BYTE = {0: "digital", 1: "analog", 2: "serial"}

#: Verified markers only; an unmapped marker has no direction and callers must treat it as read-only.
VENDOR_DIRECTION_PROFILE: dict[int, tuple[str, str]] = {
    0x0000: ("digital", "input"),
    0x0100: ("digital", "output"),
    0x0300: ("digital", "output"),
    0x0401: ("analog", "input"),
    0x0701: ("analog", "output"),
    0x0402: ("serial", "input"),
    0x0702: ("serial", "output"),
}


def classify_type_marker(type_marker: int) -> tuple[str, str] | None:
    return VENDOR_DIRECTION_PROFILE.get(type_marker)


# SIMPL+ symbol-internal name: a `::` prefix and an embedded `:S-typepath.NNNNNNNN`.
_SYM_RE = re.compile(r"^::(.+):(S-[\d\.]+)\.([0-9A-Fa-f]{8})$")


@dataclass
class SigEntry:
    name: str
    signum: int  # u32 LE from trailer (authoritative)
    type: str  # "digital" | "analog" | "serial" | "unknown"
    type_marker: int  # full u16 (high byte = scope, opaque)
    source: str  # "top" | "symbol"
    typepath: str = ""  # set for "symbol" entries
    inner_name: str = ""  # set for "symbol" entries (name minus :: and typepath)
    offset: int = 0  # byte offset of the entry's prefix (diagnostic)

    @property
    def signum_hex(self) -> str:
        return f"0x{self.signum:04X}"

    @property
    def direction(self) -> str:
        """`"input"`, `"output"`, or `"unknown"` for an unadmitted marker."""

        profile = classify_type_marker(self.type_marker)
        if profile is None or profile[0] != self.type:
            return "unknown"
        return profile[1]


@dataclass
class SigDocument:
    path: str
    entries: list[SigEntry] = field(default_factory=list)
    by_name: dict[str, SigEntry] = field(default_factory=dict)
    by_name_all: dict[str, list[SigEntry]] = field(default_factory=dict)
    by_signum: dict[int, SigEntry] = field(default_factory=dict)

    def unique_by_name(
        self, name: str, *, source: str | None = None
    ) -> SigEntry | None:
        """Restrict to top-level names when a module-internal signal shares the display name."""

        matches = self.by_name_all.get(name, [])
        if source is not None:
            matches = [entry for entry in matches if entry.source == source]
        if len(matches) > 1:
            signums = ", ".join(entry.signum_hex for entry in matches)
            raise ValueError(f"ambiguous signal name {name!r}: signums {signums}")
        return matches[0] if matches else None

    def unique_top_by_name(self, name: str) -> SigEntry | None:
        return self.unique_by_name(name, source="top")


def _u16_le(data: bytes, off: int) -> int:
    return data[off] | (data[off + 1] << 8)


def parse_sig(path: str | Path) -> SigDocument:
    p = Path(path)
    data = read_bounded(p)
    if data[: len(HEADER)] != HEADER:
        raise ValueError(
            f"{p}: missing or wrong header. Expected {HEADER!r}, "
            f"got {data[: len(HEADER)]!r}"
        )

    doc = SigDocument(path=str(p))
    i = len(HEADER)
    n = len(data)
    while i < n:
        if i + 2 > n:
            break  # ragged tail; ignore
        prefix = _u16_le(data, i)
        if prefix < 8:
            raise ValueError(
                f"{p}: bad length prefix {prefix} at byte offset {i} "
                f"(must be >= 8 for empty-name entry; entries always include "
                f"2-byte prefix + 6-byte trailer)"
            )
        if i + prefix > n:
            raise ValueError(
                f"{p}: entry at {i} claims {prefix} bytes but file ends at {n}"
            )
        name_byte_len = prefix - 8  # 2 prefix + 6 trailer = 8
        name_off = i + 2
        trailer_off = name_off + name_byte_len
        try:
            name = data[name_off:trailer_off].decode("utf-16-le")
        except UnicodeDecodeError as e:
            raise ValueError(f"{p}: name decode failed at offset {name_off}: {e}")
        signum = _u16_le(data, trailer_off) | (_u16_le(data, trailer_off + 2) << 16)
        type_marker = _u16_le(data, trailer_off + 4)
        sig_type = TYPE_LOW_BYTE.get(type_marker & 0xFF, "unknown")

        sym_match = _SYM_RE.match(name)
        if sym_match:
            inner_name = sym_match.group(1)
            typepath = sym_match.group(2)
            embedded_signum_hex = sym_match.group(3)
            embedded_signum = int(embedded_signum_hex, 16)
            if embedded_signum != signum:
                # The trailer is authoritative.
                pass
            entry = SigEntry(
                name=name,
                signum=signum,
                type=sig_type,
                type_marker=type_marker,
                source="symbol",
                typepath=typepath,
                inner_name=inner_name,
                offset=i,
            )
        else:
            entry = SigEntry(
                name=name,
                signum=signum,
                type=sig_type,
                type_marker=type_marker,
                source="top",
                offset=i,
            )

        doc.entries.append(entry)
        if entry.source == "top":
            doc.by_name.setdefault(entry.name, entry)
            doc.by_name_all.setdefault(entry.name, []).append(entry)
            if entry.name.startswith("//"):
                stripped = entry.name[2:]
                doc.by_name.setdefault(stripped, entry)
                doc.by_name_all.setdefault(stripped, []).append(entry)
        else:
            # Index symbol-internal entries under `inner@typepath`, and bare `inner` only if unclaimed (first wins).
            unique_key = f"{entry.inner_name}@{entry.typepath}"
            doc.by_name[unique_key] = entry
            doc.by_name.setdefault(entry.inner_name, entry)
            doc.by_name_all.setdefault(unique_key, []).append(entry)
            doc.by_name_all.setdefault(entry.inner_name, []).append(entry)

        # by_signum: last-wins is fine; signums are unique per program.
        doc.by_signum[entry.signum] = entry

        i = trailer_off + 6
    return doc


def to_json_dict(doc: SigDocument) -> dict:
    """Flat name→entry dict suitable for the runtime resolver."""
    out: dict[str, dict] = {}
    top_name_counts = Counter(
        entry.name for entry in doc.entries if entry.source == "top"
    )
    for entry in doc.entries:
        rec = {
            "signum": entry.signum,
            "signum_hex": entry.signum_hex,
            "type": entry.type,
            "source": entry.source,
        }
        if entry.source == "symbol":
            rec["typepath"] = entry.typepath
            rec["inner_name"] = entry.inner_name
        if entry.source == "top" and top_name_counts[entry.name] > 1:
            key = f"{entry.name}@{entry.signum_hex}"
            rec["ambiguous_name"] = True
        else:
            key = (
                entry.name
                if entry.source == "top"
                else f"{entry.inner_name}@{entry.typepath}"
            )
        out[key] = rec
        if entry.source == "symbol" and entry.inner_name not in out:
            out[entry.inner_name] = dict(rec)
        if (
            entry.source == "top"
            and entry.name.startswith("//")
            and top_name_counts[entry.name] == 1
        ):
            stripped = entry.name[2:]
            if stripped not in out:
                out[stripped] = dict(rec)
    return out


_SELF_TEST_ENTRIES = (
    ("R-01_[Power_On]", 0x0101, 0x0300),
    ("R-01_[Level_Out]", 0x0102, 0x0701),
    ("R-01_[Label_Text]", 0x0103, 0x0702),
    ("::_Sample_Out!:S-2.1.1.1.000001F4", 0x01F4, 0x0100),
)


def _synthetic_sig() -> bytes:
    body = bytearray(HEADER)
    for name, signum, marker in _SELF_TEST_ENTRIES:
        raw = name.encode("utf-16-le")
        body += (len(raw) + 8).to_bytes(2, "little") + raw
        body += signum.to_bytes(4, "little") + marker.to_bytes(2, "little")
    return bytes(body)


def _self_test() -> int:
    """Return 0 on PASS, 1 on FAIL: parse a table built here and check every entry."""
    expected = {
        name: (signum, {0: "digital", 1: "analog", 2: "serial"}[marker & 0xFF])
        for name, signum, marker in _SELF_TEST_ENTRIES
    }
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "self-test.sig"
        path.write_bytes(_synthetic_sig())
        doc = parse_sig(path)
    fails = 0
    for name, (sig_exp, type_exp) in expected.items():
        got = doc.by_signum.get(sig_exp)
        if got is None:
            print(f"  FAIL {name}: not found", file=sys.stderr)
            fails += 1
        elif type_exp != got.type:
            print(f"  FAIL {name}: type={got.type!r} expected {type_exp!r}", file=sys.stderr)
            fails += 1
        else:
            print(f"  PASS {name}: 0x{got.signum:04X} {got.type}")
    print(
        f"\n{len(expected) - fails}/{len(expected)} cases PASS, {fails} FAIL",
        file=sys.stderr if fails else sys.stdout,
    )
    return 0 if fails == 0 else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Parse a Crestron .sig file")
    ap.add_argument("path", nargs="?", help=".sig file (not needed with --self-test)")
    ap.add_argument("-q", "--query", help="look up one name; print its entry as JSON")
    ap.add_argument(
        "--signum",
        type=lambda text: int(text, 0),
        help="look up one runtime signum; accepts decimal or 0x-prefixed hex",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="parse a synthetic table built in memory and check its entries",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="dump full name→entry map as JSON (for piping)",
    )
    args = ap.parse_args(argv)

    if args.self_test:
        return _self_test()
    if args.path is None:
        ap.error("the following arguments are required: path")

    try:
        doc = parse_sig(args.path)
    except ValueError as e:
        print(f"parse error: {e}", file=sys.stderr)
        return 2

    if args.query:
        try:
            e = doc.unique_by_name(args.query)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if e is None:
            print(f"no entry for {args.query!r}", file=sys.stderr)
            return 1
        print(json.dumps(asdict(e), indent=2))
        return 0

    if args.signum is not None:
        e = doc.by_signum.get(args.signum)
        if e is None:
            print(f"no entry for signum {args.signum}", file=sys.stderr)
            return 1
        print(json.dumps(asdict(e), indent=2))
        return 0

    if args.json:
        print(json.dumps(to_json_dict(doc), indent=2))
        return 0

    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {"top": 0, "symbol": 0}
    for e in doc.entries:
        by_type[e.type] = by_type.get(e.type, 0) + 1
        by_source[e.source] = by_source.get(e.source, 0) + 1
    print(
        json.dumps(
            {
                "path": doc.path,
                "entries": len(doc.entries),
                "by_type": by_type,
                "by_source": by_source,
                "name_index_size": len(doc.by_name),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
