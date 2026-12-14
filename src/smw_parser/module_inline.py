from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
import stat
from pathlib import Path
from typing import Callable, Sequence

try:
    from . import parse_smw
    from .bounded_io import BoundedReadError, read_bounded
except ImportError:  # direct-script compatibility
    import parse_smw
    from bounded_io import BoundedReadError, read_bounded


_CARRIAGE_SUFFIX = (".umc", ".usp", ".clz")
_MODULE_IDENTITY_SUFFIX = (*_CARRIAGE_SUFFIX, ".cmc")
MODULE_SOURCE_FORMATS = tuple(suffix[1:] for suffix in _MODULE_IDENTITY_SUFFIX)
MAX_MODULE_SOURCE_BYTES = 4 * 1024 * 1024
MAX_DECODED_MODULE_BYTES = 32 * 1024 * 1024


class ModuleDecodeLimitError(ValueError):
    """A shifted module exceeds its encoded or decoded byte budget."""


class ModuleIdentityError(ValueError):
    """A module name cannot address a module source."""


class ModuleDispositionError(ValueError):
    """A module source disposition escaped the closed vocabulary."""


def module_stem(nm: str) -> str:
    low = (nm or "").lower()
    for suf in _CARRIAGE_SUFFIX:
        if low.endswith(suf):
            return nm[: -len(suf)]
    return nm or ""


_MODULE_IDENTITY_DOMAIN = b"simplwin.module-identity/v1"


@dataclass(frozen=True, order=True)
class ModuleLookupKey:
    """Preserve the source suffix in lookup keys so different module formats cannot collide."""

    stem: str
    source_format: str

    def __post_init__(self) -> None:
        if not self.stem.strip():
            raise ModuleIdentityError("module lookup identity is empty")
        if self.source_format and self.source_format not in MODULE_SOURCE_FORMATS:
            raise ModuleIdentityError(
                f"unrecognized module source format: {self.source_format!r}"
            )

    def filename(self) -> str:
        return f"{self.stem}.{self.source_format}" if self.source_format else self.stem

    def with_format(self, source_format: str) -> "ModuleLookupKey":
        return ModuleLookupKey(self.stem, source_format)

    @property
    def identity_digest(self) -> str:
        """Use the same public digest for a resolved key and a refused query."""

        return _identity_digest(_reporting_identity(self.stem))


def module_lookup_key(name: str) -> ModuleLookupKey:
    """Reject names that cannot round-trip from the filesystem index back to the same lookup key."""

    if not isinstance(name, str) or any(character in name for character in "\x00\r\n"):
        raise ModuleIdentityError("module lookup identity must be a one-line string")
    basename = name.replace("\\", "/").rsplit("/", 1)[-1]
    # Preserve filename whitespace: the reference resolver distinguishes "A  B.umc" from "A B.umc".
    folded = basename.casefold()
    # Peel only the outer suffix so Foo.usp.umc remains addressable after enumerating the index.
    for suffix in _MODULE_IDENTITY_SUFFIX:
        if folded.endswith(suffix):
            return ModuleLookupKey(folded[: -len(suffix)], suffix[1:])
    return ModuleLookupKey(folded, "")


def normalize_module_identity(name: str) -> str:
    """Normalize for reporting only, preserving internal whitespace and erasing the format."""

    try:
        return _reporting_identity(module_lookup_key(name).stem)
    except ModuleIdentityError:
        return ""


def _reporting_identity(stem: str) -> str:
    """Loss permitted only on the privacy/reporting identity, never lookup."""

    return stem.strip()


def _identity_digest(normalized: str) -> str:
    return sha256(
        _MODULE_IDENTITY_DOMAIN + b"\x00" + normalized.encode("utf-8")
    ).hexdigest()


def module_identity_digest(name: str) -> str:
    """Hash a format-independent identity so build and interface reports can be joined."""

    return _identity_digest(normalize_module_identity(name))


MODULE_SOURCE_DISPOSITIONS = frozenset(
    {
        "resolved",
        "not_found",
        "compiled_only",
        "identity_mismatch",
        "ambiguous",
        "unreadable",
    }
)

# Blocking dispositions, most specific first, so an identity conflict is never reported as a missing source.
BLOCKING_CONTENT_DISPOSITIONS = ("identity_mismatch", "compiled_only", "unreadable")

_PLAINTEXT_LOGIC_MARKER = b"\nObjTp=Sm\n"
_PLAINTEXT_LOGIC_FORMATS = (".umc", ".cmc")

# Filename-bearing identity fields are drift evidence only; they do not gate filename resolution.
FILENAME_IDENTITY_FIELDS = ("PrNm", "FileName", "SmplCName")

# Editorial display names drift legitimately on a copy; all five fields are diagnostic only.
ADVISORY_IDENTITY_FIELDS = ("McNm", "CltNm")

_IDENTITY_FIELD_RE = re.compile(
    rb"^(" + b"|".join(
        field.encode("ascii")
        for field in (*FILENAME_IDENTITY_FIELDS, *ADVISORY_IDENTITY_FIELDS)
    ) + rb")=(.*)$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class ModuleSourceFacts:
    status: str
    advisory_name_drift: bool = False


@dataclass(frozen=True)
class ModuleCandidate:
    """The lowest key breaks ties only among byte-identical candidates."""

    key: tuple[object, ...]
    sha256: str
    facts: ModuleSourceFacts


def expects_plaintext_logic(source_name: str) -> bool:
    return (source_name or "").casefold().endswith(_PLAINTEXT_LOGIC_FORMATS)


def plaintext_region(payload: bytes) -> bytes:
    """A trailing FeSchVr body can follow usable plaintext logic in the same macro."""

    cut = payload.find(b"\x00")
    return payload if cut < 0 else payload[:cut]


#: Marks a shifted module body; everything after this line is the payload.
_SHIFTED_MARKER = b"FeSchVr="
_SHIFTED_LINE_END = re.compile(rb"\r\n|\n|\r")
#: The shifted payload is stored in blocks of this many bytes, each rotated on its own.
_SHIFTED_BLOCK = 1024
#: The tags of the field a block may carry, which the reader removes with them.
_SHIFTED_FIELD = (b"*PP*", b"*EPP*")
#: Run-length escape of the unshifted payload: count, repeated character and terminator, each behind a control byte.
_SHIFTED_RLE = re.compile(rb"\x1e(\d+)\x1d(.)\x1f", re.S)
#: A byte unshifted Windows-1252 text cannot hold: controls other than tab, line ends and the escape's own, or an undefined code.
_SHIFTED_NOT_TEXT = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1c\x7f\x81\x8d\x8f\x90\x9d]")


def _unshift_block(block: bytes) -> bytes:
    # Each rotated block wraps its own boundary bit, including the shorter final block.
    value = int.from_bytes(block, "big")
    return (value >> 1 | (value & 1) << 8 * len(block) - 1).to_bytes(len(block), "big")


def _without_field(block: bytes) -> bytes:
    opening, closing = (block.find(tag) for tag in _SHIFTED_FIELD)
    # The reader strips the first ordered PP/EPP pair within the block containing both markers.
    if 0 <= opening < closing:
        return block[:opening] + block[closing + len(_SHIFTED_FIELD[1]):]
    return block


def decode_shifted_module_body(payload: bytes) -> bytes:
    """Decode shifted FeSchVr records for counting declarations while leaving their build eligibility compiled-only."""

    marker = payload.find(_SHIFTED_MARKER)
    if marker < 0:
        return payload
    line_end = _SHIFTED_LINE_END.search(payload, marker)
    if line_end is None:
        return payload
    cut = line_end.end()
    head = payload[cut: cut + MAX_MODULE_SOURCE_BYTES + 1]
    # A NUL cuts the vendor reader's block short, so it cannot identify a shifted text body.
    if b"\x00" in head:
        return payload
    blocks = [_unshift_block(head[at: at + _SHIFTED_BLOCK]) for at in range(0, len(head), _SHIFTED_BLOCK)]
    if any(_SHIFTED_NOT_TEXT.search(block) for block in blocks):
        return payload
    if len(payload) - cut > MAX_MODULE_SOURCE_BYTES:
        raise ModuleDecodeLimitError("shifted module encoded body exceeds the 4 MiB limit")
    body = b"".join(_without_field(block) for block in blocks)
    maximum_digits = len(str(MAX_DECODED_MODULE_BYTES))
    output = bytearray()
    cursor = 0
    for hit in _SHIFTED_RLE.finditer(body):
        digits = hit.group(1).lstrip(b"0") or b"0"
        if len(digits) > maximum_digits:
            raise ModuleDecodeLimitError("shifted module run exceeds the decoded byte limit")
        count = int(digits)
        if len(output) + hit.start() - cursor + count > MAX_DECODED_MODULE_BYTES:
            raise ModuleDecodeLimitError("shifted module expansion exceeds the decoded byte limit")
        output.extend(body[cursor:hit.start()])
        output.extend(hit.group(2) * count)
        cursor = hit.end()
    if len(output) + len(body) - cursor > MAX_DECODED_MODULE_BYTES:
        raise ModuleDecodeLimitError("shifted module text exceeds the decoded byte limit")
    output.extend(body[cursor:])
    return bytes(output)


def classify_module_source(
    payload: bytes, identity: str, *, source_name: str
) -> ModuleSourceFacts:
    """A readable macro header alone does not establish that its logic can be expanded."""

    if not payload:
        return ModuleSourceFacts("unreadable")
    text = plaintext_region(payload).replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    if expects_plaintext_logic(source_name):
        if _PLAINTEXT_LOGIC_MARKER not in text:
            return ModuleSourceFacts("compiled_only")
    elif b"\x00" in payload:
        return ModuleSourceFacts("compiled_only")
    try:
        expected = module_lookup_key(identity).stem
    except ModuleIdentityError:
        expected = ""
    drift = False
    for match in _IDENTITY_FIELD_RE.finditer(text):
        value = match.group(2).decode("latin-1").strip().strip("'").strip('"')
        try:
            observed = module_lookup_key(value).stem
        except ModuleIdentityError:
            observed = ""
        if observed == expected:
            continue
        drift = True
    return ModuleSourceFacts("resolved", drift)


def reduce_module_candidates(
    candidates: Sequence[ModuleCandidate],
) -> tuple[str, ModuleCandidate | None]:
    """Collapse byte-identical candidates only: vendor precedence for conflicting roots is unproven."""

    if not candidates:
        return "not_found", None
    usable = [item for item in candidates if item.facts.status == "resolved"]
    if not usable:
        observed = {item.facts.status for item in candidates}
        for status in BLOCKING_CONTENT_DISPOSITIONS:
            if status in observed:
                if len({item.sha256 for item in candidates if item.facts.status == status}) > 1:
                    return "ambiguous", None
                return status, None
        raise ModuleDispositionError(
            "module candidate set reported no recognized disposition"
        )
    if len({item.sha256 for item in usable}) != 1:
        return "ambiguous", None
    return "resolved", min(usable, key=lambda item: item.key)


@dataclass(frozen=True)
class ModuleSourceResolution:
    status: str
    path: Path | None
    candidates: tuple[Path, ...]
    advisory_name_drift: bool = False


def _matches_key(filename: str, target: ModuleLookupKey) -> bool:
    try:
        return module_lookup_key(filename) == target
    except ModuleIdentityError:
        return False


def _module_candidates(module_nm: str, search_dirs) -> tuple[Path, ...]:
    try:
        key = module_lookup_key(module_nm)
    except ModuleIdentityError:
        return ()
    if key.source_format not in {"", "umc"}:
        return ()
    target = key.with_format("umc")
    fname = target.filename()
    found: list[Path] = []
    seen: set[tuple[int, int]] = set()
    for raw_dir in search_dirs:
        directory = Path(raw_dir)
        try:
            root = directory.resolve(strict=True)
            matches = sorted(
                (entry for entry in directory.iterdir() if _matches_key(entry.name, target)),
                key=lambda p: (p.name != fname, p.name),
            )
        except (OSError, RuntimeError):
            continue
        for candidate in matches:
            try:
                resolved = candidate.resolve(strict=True)
                if not resolved.is_relative_to(root):
                    continue
                info = resolved.stat()
            except (OSError, RuntimeError):
                continue
            identity = info.st_dev, info.st_ino
            if stat.S_ISREG(info.st_mode) and identity not in seen:
                seen.add(identity)
                found.append(candidate)
    return tuple(found)


def resolve_plaintext_umc(module_nm: str, search_dirs) -> ModuleSourceResolution:
    candidates = _module_candidates(module_nm, search_dirs)
    if not candidates:
        return ModuleSourceResolution("not_found", None, ())
    by_key: dict[tuple[object, ...], Path] = {}
    graded: list[ModuleCandidate] = []
    for index, path in enumerate(candidates):
        try:
            payload = read_bounded(path, maximum=MAX_MODULE_SOURCE_BYTES)
        except (OSError, BoundedReadError):
            facts, digest = ModuleSourceFacts("unreadable"), ""
        else:
            facts = classify_module_source(payload, module_nm, source_name=path.name)
            digest = sha256(payload).hexdigest()
        key = (index,)
        by_key[key] = path
        graded.append(ModuleCandidate(key, digest, facts))
    status, chosen = reduce_module_candidates(graded)
    if chosen is None:
        return ModuleSourceResolution(status, None, candidates)
    return ModuleSourceResolution(
        status, by_key[chosen.key], candidates, chosen.facts.advisory_name_drift
    )


def find_plaintext_umc(module_nm: str, search_dirs) -> Path | None:
    resolution = resolve_plaintext_umc(module_nm, search_dirs)
    return resolution.path if resolution.status == "resolved" else None


def module_status(module_nm: str, search_dirs) -> str:
    """Why a module can't be inlined, or '' if it can."""
    low = (module_nm or "").lower()
    if low.endswith(".usp") or low.endswith(".clz"):
        return "compiled SIMPL+/# — see the .usp/.clz source"
    resolution = resolve_plaintext_umc(module_nm, search_dirs)
    if resolution.status == "resolved":
        return ""
    if resolution.status == "ambiguous":
        return "ambiguous byte-different module sources in search dirs"
    if resolution.status == "compiled_only":
        return "compiled module body (FeSchVr blob) — no plaintext source found"
    if resolution.status == "identity_mismatch":
        return "module filename and internal public identity do not agree"
    if resolution.status == "unreadable":
        return "module source is empty, oversized, or unreadable"
    return "module source not found in search dirs"


def _symbol_fields(module_prog: "parse_smw.Program") -> dict[str, str]:
    for b in module_prog.raw.blocks:
        if b.obj_type == "Symbol":
            return b.to_dict()
    return {}


def _cue_for_pin(fields, pin: int, n1: int, fam1: str, fam2: str) -> str | None:
    if pin <= n1 or n1 <= 0:
        idx, fam = pin, fam1
    else:
        idx, fam = pin - n1, fam2
    return fields.get(f"{fam}{idx}")


def boundary_subst(parent_sym, parent_prog, module_prog) -> dict[str, str]:
    """Bind each public cue name to the parent signal at the corresponding pin."""
    fields = _symbol_fields(module_prog)
    # Macro boundary signals have the exact cue spelling, including brackets.
    n1i = _to_int(parent_sym.extras.get("n1I"))
    n1o = _to_int(parent_sym.extras.get("n1O"))
    subst: dict[str, str] = {}
    for pin, ph in parent_sym.inputs.items():
        cue = _cue_for_pin(fields, pin, n1i, "InputCue", "InputList2Cue")
        ps = parent_prog.signals.get(ph)
        if cue and ps and "UNUSED" not in cue:
            subst[cue] = ps.name
    for pin, ph in parent_sym.outputs.items():
        cue = _cue_for_pin(fields, pin, n1o, "OutputCue", "OutputList2Cue")
        ps = parent_prog.signals.get(ph)
        if cue and ps and "UNUSED" not in cue:
            subst[cue] = ps.name
    return subst


def make_namer(subst: dict[str, str]) -> Callable[[str], str]:
    def namer(name: str) -> str:
        return subst.get(name, name)

    return namer


def _to_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


_RESERVED_NODE_FIELDS = ("S0Nd", "S1Nd", "SLNd")

#: The signal name SIMPL Windows shows for each header reserved node.
RESERVED_SIGNAL_NAMES = {"S0Nd": "0", "S1Nd": "1", "SLNd": "Local"}


def reserved_signal_role(name: str) -> str | None:
    key = name.casefold()
    return next((role for role, shown in RESERVED_SIGNAL_NAMES.items() if shown.casefold() == key), None)


def reserved_node_handles(program: "parse_smw.Program") -> frozenset[int]:
    """Header-declared nodes can satisfy a pin reference without appearing in the Sg table."""

    handles: set[int] = set()
    for key in _RESERVED_NODE_FIELDS:
        raw = program.header.get(key)
        try:
            handle = int(raw)
        except (TypeError, ValueError):
            continue
        if 0 <= handle <= 0xFFFFFFFF:
            handles.add(handle)
    return frozenset(handles)


CARRIAGE_REASON_CODES: frozenset[str] = frozenset(
    (
        "wrong_smc",
        "no_parent",
        "parent_not_found",
        "parent_not_container",
        "invalid_count_field",
        "count_mismatch",
        "input_unwired",
        "output_unwired",
        "extra_input_pins",
        "extra_output_pins",
        "missing_input_signal",
        "missing_output_signal",
        "reserved_signal_binding",
        "missing_parameters",
    )
)


def module_carriage_reasons(
    module_symbol: "parse_smw.Symbol", program: "parse_smw.Program"
) -> tuple[str, ...]:
    """Report distinct compile-carriage failures without including source names or pin ranges."""

    reasons: list[str] = []

    def add(code: str) -> None:
        if code not in reasons:
            reasons.append(code)

    if module_symbol.smc != 155:
        add("wrong_smc")
        return tuple(reasons)
    if module_symbol.parent is None:
        add("no_parent")
        return tuple(reasons)
    parent = program.symbols.get(module_symbol.parent)
    if parent is None:
        add("parent_not_found")
        return tuple(reasons)
    if parent.smc != 156:
        add("parent_not_container")

    counts: dict[str, int] = {}
    for key in ("n1I", "n1O", "mI", "mO", "tO", "mP"):
        raw = module_symbol.extras.get(key)
        try:
            value = int(raw)
        except (TypeError, ValueError):
            add("invalid_count_field")
            value = 0
        if value < 0:
            add("invalid_count_field")
            value = 0
        counts[key] = value

    for key, expected_key in (("mI", "n1I"), ("mO", "n1O"), ("tO", "n1O")):
        if counts[key] != counts[expected_key]:
            add("count_mismatch")

    n1i, n1o = counts["n1I"], counts["n1O"]
    if any(pin not in module_symbol.inputs for pin in range(1, n1i + 1)):
        add("input_unwired")
    if any(pin not in module_symbol.outputs for pin in range(1, n1o + 1)):
        add("output_unwired")
    if any(not 1 <= pin <= n1i for pin in module_symbol.inputs):
        add("extra_input_pins")
    if any(not 1 <= pin <= n1o for pin in module_symbol.outputs):
        add("extra_output_pins")
    reserved_handles = reserved_node_handles(program)
    unresolved_inputs = {
        handle for handle in module_symbol.inputs.values() if handle not in program.signals
    }
    unresolved_outputs = {
        handle for handle in module_symbol.outputs.values() if handle not in program.signals
    }
    if unresolved_inputs.intersection(reserved_handles) or unresolved_outputs.intersection(
        reserved_handles
    ):
        add("reserved_signal_binding")
    if unresolved_inputs.difference(reserved_handles):
        add("missing_input_signal")
    if unresolved_outputs.difference(reserved_handles):
        add("missing_output_signal")
    if any(pin not in module_symbol.params for pin in range(1, counts["mP"] + 1)):
        add("missing_parameters")

    return tuple(reasons)


def module_editor_hierarchy_issues(
    module_symbol: "parse_smw.Symbol", program: "parse_smw.Program"
) -> tuple[str, ...]:
    """Check the reciprocal mC/Cn edge that the IDE writes but headless compilation can omit."""

    issues: list[str] = []
    if module_symbol.smc != 155:
        return (f"symbol {module_symbol.handle} is SmC={module_symbol.smc}, not 155",)
    if module_symbol.parent is None:
        return ("module has no PrH parent",)
    parent = program.symbols.get(module_symbol.parent)
    if parent is None:
        return (f"PrH={module_symbol.parent} does not resolve to a symbol",)
    if parent.smc != 156:
        issues.append(f"parent {parent.handle} is SmC={parent.smc}, not container 156")

    raw_count = parent.extras.get("mC")
    try:
        declared_count = int(raw_count)
    except (TypeError, ValueError):
        issues.append(f"parent mC={raw_count!r} is not an integer")
        declared_count = 0

    children: list[int] = []
    for index in range(1, declared_count + 1):
        raw_child = parent.extras.get(f"C{index}")
        try:
            children.append(int(raw_child))
        except (TypeError, ValueError):
            issues.append(f"parent C{index}={raw_child!r} is not an integer")
    if children.count(module_symbol.handle) != 1:
        issues.append(
            f"parent child list contains module {children.count(module_symbol.handle)} times"
        )
    for child_handle in children:
        child = program.symbols.get(child_handle)
        if child is not None and child.parent != parent.handle:
            issues.append(
                f"parent lists child {child_handle}, but its PrH is {child.parent!r}"
            )
    return tuple(issues)
