"""Static admission of vendor SMW structure."""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import PureWindowsPath
import re

try:
    from .lint_findings import Finding
    from .parse_smw import RawBlock, RawDocument, SmwParseError
except ImportError:  # Direct-script use.
    from lint_findings import Finding
    from parse_smw import RawBlock, RawDocument, SmwParseError


SEGMENT_ORDER = ("", "FSgntr", "Hd", "Dv", "Cm", "Db", "Cs", "FP", "Bk", "Bw",
                 "Et", "VTP", "EtU", "DSJ", "Resync", "Sm", "CED", "Sg", "Pref")
_ORDER = {kind: i for i, kind in enumerate(SEGMENT_ORDER)}
_LOGIC = frozenset({"Sm", "CED", "Sg"})
_SECTION_RANK = {kind: _ORDER["Sm"] if kind in _LOGIC else rank for kind, rank in _ORDER.items()}


def order_authored_sections(doc: RawDocument) -> bool:
    """Move misplaced sections without disturbing the relative order of logic records."""
    if [b.obj_type for b in doc.blocks[:3]] != ["", "FSgntr", "Hd"]:
        return False
    ranks = [_SECTION_RANK.get(b.obj_type) for b in doc.blocks]
    if None in ranks or all(a <= b for a, b in zip(ranks, ranks[1:])):
        return False
    doc.blocks.sort(key=lambda b: _SECTION_RANK[b.obj_type])
    return True


_UINT = re.compile(r"(?:0|[1-9][0-9]{0,9})\Z")
_MAX_HANDLE = 0x7fffffff
_RANGE = re.compile(r"([1-9][0-9]{0,9})(?:\.([1-9][0-9]{0,9}))?\Z")
_SLOT = re.compile(r"([CIOP])([1-9][0-9]{0,9})\Z")
_RECORDS = {"DbH": "Db", "CsH": "Cs", "EtH": "Et", "CmH": "Cm", "VtpH": "VTP", "EthUpl": "EtU"}
_REFERENCES = {
    "Hd": {"CnH": "Dv"},
    "Sm": {"PrH": "Sm", "DvH": "Dv", "CedH": "CED", **_RECORDS},
    "Dv": {"PrH": "Dv", "SmH": "Sm", **_RECORDS},
    "CED": {"SmH": "Sm"},
    "Resync": {"DsjH": "DSJ"},
    **{kind: {"DvH": "Dv"} for kind in _RECORDS.values()},
}
_FIELDS = {
    "FSgntr": "Sgntr RelVrs IntStrVrs MinSMWVrs MinTIOVrs SavedBy",
    "Hd": "PrNm CltNm DlrNm PgmNm CmVr CnC CnH SmVr DvVr DbVr DvcDbVr S0Nd S1Nd SLNd "
          "APg FltTmp FpCS EnType ZeroOnIoOk SGMethod PIT HdFx LabelOverrideStatus",
    "Dv": "Nm H PrH DvC ObjVer DvVr Ad SmH RelStat ProdLine DbH CsH EtH CmH VtpH EthUpl "
          "mC SlC DvF SlF SbObjRev LSymH PSymH Loc MpDt NmLogModSh Usd DvTg",
    "Cm": "H DvH Tis BRt DBt Ptl Pty SBt hHs sHs",
    "Db": "H DvH Whc CID DrF LgF Mdl Mnf Tpe VTPFile SGDFile",
    "Cs": "H DvH",
    "FP": "",
    "Bk": "",
    "Bw": "H Hi Ht Lx Ly Rx Ry SH Xm Ym Z P",
    "Et": "H DvH IPA IPM VTPFile SGDFile",
    "VTP": "H DvH GuiExtType VtpGuid VtpVer TSAddr VTPFile SGDFile",
    "EtU": "H DvH",
    "DSJ": "H NumDsp DsjFile DSPCresDbVrs",
    "Resync": "H DsjH Name ResyncLibId",
    "Sm": "H SmC Nm ObjVer SmVr DvH PrH CF mC mI mO tO mP NGrpStI NGrpStO HandF OpF "
          "PropF SysF CedH LogModDh ExclF SGDSubFolder",
    "CED": "H SmH GUID CedMod CedVer Hint LModH SGControlName SGControlType",
    "Sg": "H Nm SgTp Fx",
    "Pref": "GuiExtType",
}
_FIELDS = {kind: frozenset(fields.split()) | {"ObjTp"} for kind, fields in _FIELDS.items()}
_REQUIRED = {
    "FSgntr": "Sgntr RelVrs IntStrVrs MinSMWVrs MinTIOVrs SavedBy",
    "Hd": "PrNm", "Dv": "H Ad", "Cm": "H DvH Tis", "Db": "H DvH Whc", "Cs": "H DvH",
    "Et": "H DvH IPA IPM", "VTP": "H DvH SGDFile", "EtU": "H DvH", "Sm": "H SmC",
    "CED": "H SmH GUID", "Sg": "H Nm", "Bw": "H Hi Ht Lx Ly Rx Ry SH Xm Ym Z",
    "DSJ": "H NumDsp DsjFile DSPCresDbVrs", "Resync": "H DsjH Name ResyncLibId",
}
_REQUIRED = {kind: frozenset(fields.split()) for kind, fields in _REQUIRED.items()}
_NUMBER_FIELDS = {
    "FSgntr": "IntStrVrs MinTIOVrs",
    "Hd": "CnC CnH S0Nd S1Nd SLNd SmVr DvVr APg FltTmp FpCS EnType ZeroOnIoOk SGMethod LabelOverrideStatus",
    "Dv": "PrH DvC ObjVer DvVr mC SlC SmH DbH CsH EtH CmH VtpH EthUpl SbObjRev LSymH PSymH NmLogModSh Usd",
    "Cm": "DvH Tis BRt DBt SBt", "Db": "DvH Whc CID", "Cs": "DvH", "Et": "DvH",
    "VTP": "DvH GuiExtType VtpVer", "EtU": "DvH", "DSJ": "NumDsp", "Resync": "DsjH",
    "Sm": "SmC ObjVer SmVr CF mC mI mO tO mP DvH PrH NGrpStI NGrpStO CedH HandF OpF PropF SysF LogModDh ExclF",
    "Sg": "SgTp", "CED": "SmH", "Bw": "Lx Ly Rx Ry SH Z Ht Hi P", "Pref": "GuiExtType",
}
_NUMBER_FIELDS = {kind: frozenset(fields.split()) for kind, fields in _NUMBER_FIELDS.items()}
_FAMILY = {
    "Hd": re.compile(r"Cmn[1-9][0-9]{0,9}|TpN[0-9]{1,10}\Z"),
    "Dv": re.compile(r"C[1-9][0-9]{0,9}|LogModSh[1-9][0-9]{0,9}\Z"),
    "Bk": re.compile(r"(?:Mx|Nm|Sx|Sy)[0-9]{1,10}\Z"),
    "DSJ": re.compile(r"DspSymH[1-9][0-9]{0,9}\Z"),
    "Resync": re.compile(r"SmplC(?:Input|Output)Cue[1-9][0-9]{0,9}\Z"),
    "Sm": re.compile(r"(?:C|I|O|P|Cmn|GrpStI|GrpStO|Plb)[1-9][0-9]{0,9}|n[1-9][0-9]{0,9}[IO]\Z"),
    "Pref": re.compile(r"SGDFile[1-9][0-9]{0,9}\Z"),
}


class RoundtripError(ValueError):
    """An authored program cannot be admitted as vendor input."""

    def __init__(self, findings: list[Finding]):
        self.findings = tuple(findings)
        self.code = findings[0].rule
        first = findings[0]
        super().__init__(f"{self.code}: {first.message} ({len(findings)} finding(s))")


def _finding(rule: str, message: str, index: int | None = None, block: RawBlock | None = None) -> Finding:
    return Finding("ERROR", f"roundtrip.{rule}", message, index,
                   block.obj_type if block else None, block.get("H") if block else None)


def _ranges(value: str) -> list[tuple[int, int]] | None:
    out = []
    for part in value.split(","):
        match = _RANGE.fullmatch(part)
        if match is None:
            return None
        low, high = int(match[1]), int(match[2] or match[1])
        if high < low or high > _MAX_HANDLE:
            return None
        out.append((low, high))
    ordered = sorted(out)
    if any(a[1] >= b[0] for a, b in zip(ordered, ordered[1:])):
        return None
    return out


class _Handles:
    """Interval index: compressed device handles never allocate their full range."""

    def __init__(self):
        self.intervals: list[tuple[int, int, int]] = []
        self.starts: list[int] = []

    def finish(self) -> list[int]:
        self.intervals.sort()
        self.starts = [low for low, _, _ in self.intervals]
        overlaps = []
        end = -1
        for low, high, index in self.intervals:
            if low <= end:
                overlaps.append(index)
            end = max(end, high)
        return overlaps

    def owner(self, handle: int) -> int | None:
        pos = bisect_right(self.starts, handle) - 1
        if pos >= 0:
            low, high, index = self.intervals[pos]
            if low <= handle <= high:
                return index
        return None


def lint_roundtrip(source: bytes | RawDocument) -> list[Finding]:
    if isinstance(source, RawDocument):
        try:
            payload = source.to_bytes()
        except (SmwParseError, UnicodeError, TypeError, ValueError):
            return [_finding("serialization", "document cannot be serialized losslessly as Latin-1 SMW")]
    else:
        payload = source
    if b"\0" in payload or payload.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return [_finding("encoding", "SMW must be single-byte text without a BOM or NUL")]
    try:
        doc = RawDocument.parse_bytes(payload)
    except SmwParseError:
        return [_finding("framing", "source fails strict bracket/key=value framing or resource limits")]
    findings = []
    if doc.newline != b"\r\n" or not payload.endswith(b"\r\n"):
        finding = _finding("line_endings", "source differs from vendor save style: CRLF lines with a final CRLF")
        finding.severity = "WARN"
        findings.append(finding)
    if doc.to_bytes() != payload:
        findings.append(_finding("byte_fidelity", "strict parse/write changes source bytes"))
    findings.extend(_structure(doc))
    return findings


def require_roundtrip(source: bytes | RawDocument) -> None:
    findings = [f for f in lint_roundtrip(source) if f.severity == "ERROR"]
    if findings:
        raise RoundtripError(findings)


def require_splus_filenames(source_name: str, declared_source: str, declared_header: str) -> None:
    source = PureWindowsPath(source_name)
    extension = {".usp": ".ush", ".csp": ".csh"}.get(source.suffix.casefold())
    findings = []
    if extension is None:
        findings.append(_finding("module_filename", "SIMPL+ source must name a .usp or .csp file"))
    else:
        expected = {"SmplCName": source.name, "FileName": source.with_suffix(extension).name}
        for key, actual in (("SmplCName", declared_source), ("FileName", declared_header)):
            if actual.casefold() != expected[key].casefold():
                findings.append(_finding("interface_filename", f"{key} must carry the physical {expected[key]!r} filename"))
    if findings:
        raise RoundtripError(findings)


def _structure(doc: RawDocument) -> list[Finding]:
    findings: list[Finding] = []
    population = Counter(b.obj_type for b in doc.blocks)
    for kind in ("", "FSgntr", "Hd"):
        if population[kind] != 1:
            findings.append(_finding("section_count", f"expected one {kind or 'Version'} section"))
    if not population["Dv"]:
        findings.append(_finding("section_count", "expected a device section for the control system"))
    indices = defaultdict(_Handles)
    last_order = -1
    last_logic = -1
    logic_order_reported = False
    for index, block in enumerate(doc.blocks):
        kind = block.obj_type
        if kind not in _ORDER:
            findings.append(_finding("object_type", "unclassified ObjTp", index, block))
            continue
        order = _SECTION_RANK[kind]
        if order < last_order:
            findings.append(_finding("section_order", f"{kind or 'Version'} section is out of vendor order", index, block))
        last_order = max(last_order, order)
        if kind in _LOGIC:
            if _ORDER[kind] < last_logic and not logic_order_reported:
                finding = _finding("logic_order", "logic records differ from vendor save order Sm/CED/Sg", index, block)
                finding.severity = "WARN"
                findings.append(finding)
                logic_order_reported = True
            last_logic = max(last_logic, _ORDER[kind])
        if kind == "":
            if block.pairs != [("Version", "1")]:
                findings.append(_finding("version", "first section must contain only Version=1", index, block))
            continue
        if not block.pairs or block.pairs[0] != ("ObjTp", kind):
            findings.append(_finding("field_order", "ObjTp must be the first field", index, block))
        findings.extend(_fields(index, block))
        handle = block.get("H")
        if handle is not None:
            spans = _ranges(handle)
            if spans is None or (kind != "Dv" and not _UINT.fullmatch(handle)):
                findings.append(_finding("handle_form", "H must be a positive handle (ranges only on Dv)", index, block))
            elif kind != "Bw":
                indices[kind].intervals.extend((low, high, index) for low, high in spans)
    for kind, pool in indices.items():
        for index in pool.finish():
            findings.append(_finding("duplicate_handle", f"overlapping {kind} handle identity", index, doc.blocks[index]))
    findings.extend(_references(doc, indices))
    return findings


def _fields(index: int, block: RawBlock) -> list[Finding]:
    findings = []
    kind = block.obj_type
    seen = Counter(k for k, _ in block.pairs)
    for key in sorted(_REQUIRED.get(kind, set()) - seen.keys()):
        findings.append(_finding("required_key", f"missing required {key}", index, block))
    for key, count in seen.items():
        if count > 1:
            findings.append(_finding("duplicate_key", f"{key} occurs more than once", index, block))
    family = _FAMILY.get(kind)
    for key, value in block.pairs:
        if key not in _FIELDS[kind] and not (family and family.fullmatch(key)):
            findings.append(_finding("unknown_key", f"unclassified field {key[:80]!r}", index, block))
        number = key in _NUMBER_FIELDS.get(kind, ())
        number |= kind == "Sm" and bool(re.fullmatch(r"(?:I|O|GrpStI|GrpStO)[1-9][0-9]*|n[1-9][0-9]*[IO]", key))
        number |= kind == "Hd" and bool(re.fullmatch(r"TpN[0-9]+", key))
        if number and not _UINT.fullmatch(value):
            findings.append(_finding("value_form", f"{key} must be an unsigned decimal integer", index, block))
        if kind == "Dv" and key == "DvTg" and not (_UINT.fullmatch(value) and 0 < int(value) <= _MAX_HANDLE):
            findings.append(_finding("value_form", f"DvTg must be a decimal tag from 1 to {_MAX_HANDLE}", index, block))
    if kind == "FSgntr" and block.get("Sgntr") != "SimplWindow":
        findings.append(_finding("signature", "FSgntr must identify a SimplWindow program", index, block))
    if kind == "Sg" and block.get("SgTp", "") not in {"", "2", "4", "31"}:
        findings.append(_finding("signal_type", "unclassified SgTp", index, block))
    if kind in {"Hd", "Sg"}:
        key = "PrNm" if kind == "Hd" else "Nm"
        if not block.get(key):
            findings.append(_finding("empty_name", f"{key} must be nonempty", index, block))
    if kind in {"Sm", "Dv"} and (value := block.get("mC")) is not None and _UINT.fullmatch(value):
        slots = {int(m[2]) for k in seen if (m := _SLOT.fullmatch(k)) and m[1] == "C"}
        count = int(value)
        if count > len(slots) or sum(n <= count for n in slots) != count:
            findings.append(_finding("child_count", "mC exceeds the contiguous stored child list", index, block))
    if kind == "Sm":
        for prefix, bound in (("I", "mI"), ("O", "tO"), ("P", "mP")):
            slots = [int(m[2]) for k in seen if (m := _SLOT.fullmatch(k)) and m[1] == prefix]
            value = block.get(bound, "")
            if slots and (not _UINT.fullmatch(value) or max(slots) > int(value)):
                finding = _finding("list_bound", f"{bound} does not cover the highest {prefix} index", index, block)
                if (prefix in ("I", "P") and block.get("SmC") == "107" and _UINT.fullmatch(value)
                        and _UINT.fullmatch(block.get("mP", "")) and block.get("mI") == block.get("n1I")
                        and block.get("mI") == str(int(block.get("mP")) + 1)):
                    finding.severity = "WARN"
                findings.append(finding)
    return findings


def _references(doc: RawDocument, indices: dict[str, _Handles]) -> list[Finding]:
    findings = []
    reserved = set()
    for header in doc.of_type("Hd"):
        declared = []
        for key in ("S0Nd", "S1Nd", "SLNd"):
            value = header.get(key, "")
            if _UINT.fullmatch(value):
                reserved.add(int(value))
                declared.append(int(value))
        if 0 in declared or len(declared) != len(set(declared)):
            findings.append(_finding("reserved_identity", "header signal constants need distinct positive handles"))
    for handle in sorted(reserved):
        if indices["Sg"].owner(handle) is not None:
            findings.append(_finding("reserved_collision", "header reserved signal also declares an Sg"))
    parents: dict[int, int] = {}
    for index, block in enumerate(doc.blocks):
        kind = block.obj_type
        if kind not in _REFERENCES and kind != "Sm":
            continue
        for key, value in block.pairs:
            namespace = _REFERENCES.get(kind, {}).get(key)
            if kind == "Sm" and re.fullmatch(r"[IO][1-9][0-9]*", key):
                namespace = "Sg"
            if namespace is None:
                continue
            if not _UINT.fullmatch(value):
                findings.append(_finding("reference_form", f"{key} must contain an unsigned handle", index, block))
                continue
            target = int(value)
            if namespace == "Sg" and target in reserved:
                continue
            if kind == "Dv" and key == "PrH" and target == 1:
                continue
            owner = indices[namespace].owner(target)
            if owner is None:
                findings.append(_finding("reference_missing", f"{key} does not resolve to {namespace}", index, block))
            elif key == "PrH":
                parents[index] = owner
        if kind in {"Sm", "Dv"}:
            for key, value in block.pairs:
                if not re.fullmatch(r"C[1-9][0-9]*", key):
                    continue
                if not _UINT.fullmatch(value) or int(value) == 0:
                    findings.append(_finding("child_form", f"{key} must contain a positive handle", index, block))
                    continue
                child = indices[kind].owner(int(value))
                if child is None:
                    findings.append(_finding("child_missing", f"{key} does not resolve to {kind}", index, block))
                else:
                    parent = doc.blocks[child].get("PrH", "")
                    if not _UINT.fullmatch(parent) or indices[kind].owner(int(parent)) != index:
                        findings.append(_finding("child_parent", f"{key} child does not name this parent", index, block))
    done = set()
    for start in sorted(parents):
        path = set()
        cursor = start
        while cursor in parents and cursor not in done:
            if cursor in path:
                findings.append(_finding("parent_cycle", "parent links form a cycle", cursor, doc.blocks[cursor]))
                break
            path.add(cursor)
            cursor = parents[cursor]
        done.update(path)
    return findings
