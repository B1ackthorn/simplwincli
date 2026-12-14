"""Bind signal names, runtime numbers and types to one program before accepting a scenario."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

CONTRACT_SCHEMA = "simplwin.scenario-signal-contract/v1"

SIGNAL_TYPES = ("digital", "analog", "serial")

ANALOG_MIN = 0
ANALOG_MAX = 0xFFFF

MAX_SERIAL_CHARS = 255

_NAME_RE = re.compile(r"^[^\s\x00-\x1f]{1,128}$")


class ScenarioError(RuntimeError):
    """A named refusal. `code` is stable; the message is for a human."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SignalEntry:
    name: str
    signum: int
    signal_type: str
    direction: str

    @property
    def settable(self) -> bool:
        return self.direction == "input"

    def as_row(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "signum": self.signum,
            "type": self.signal_type,
            "direction": self.direction,
        }


@dataclass(frozen=True)
class SignalContract:
    source_path: Path
    source_sha256: str
    reserved_signal_count: int
    entries: tuple[SignalEntry, ...]
    ambiguous_names: frozenset[str]
    derivation: str = "source-analysis"
    raw_input_sha256: str | None = None

    def canonical_bytes(self) -> bytes:
        document = {
            "schema_version": CONTRACT_SCHEMA,
            "reserved_signal_count": self.reserved_signal_count,
            "signals": [entry.as_row() for entry in self.entries],
        }
        return json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def report(self) -> dict[str, Any]:
        return {
            "schema_version": CONTRACT_SCHEMA,
            "source_sha256": self.source_sha256,
            "signals_sha256": self.sha256,
            "derivation": self.derivation,
            "raw_input_sha256": self.raw_input_sha256,
            "reserved_signal_count": self.reserved_signal_count,
            "signal_count": len(self.entries),
            "settable_count": sum(1 for e in self.entries if e.settable),
            "ambiguous_names": sorted(self.ambiguous_names),
            "signals": [entry.as_row() for entry in self.entries],
        }

    def _by_name(self) -> dict[str, SignalEntry]:
        return {entry.name: entry for entry in self.entries}

    def resolve(
        self,
        reference: Mapping[str, Any],
        *,
        where: str,
        for_stimulus: bool,
    ) -> SignalEntry:
        """Cross-check name, number and type to catch a scenario authored against a different signal table."""

        name = reference.get("name")
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise ScenarioError(
                "SCN-SIGNAL-MISMATCH", f"{where}: signal reference has no usable name"
            )
        if name in self.ambiguous_names:
            raise ScenarioError(
                "SCN-SIGNAL-AMBIGUOUS",
                f"{where}: the signal contract declares more than one signal named "
                f"{name!r}, so the reference names none of them",
            )
        entry = self._by_name().get(name)
        if entry is None:
            raise ScenarioError(
                "SCN-SIGNAL-MISSING",
                f"{where}: the signal contract declares no signal named {name!r}",
            )
        signum = reference.get("signum")
        if isinstance(signum, bool) or not isinstance(signum, int):
            raise ScenarioError(
                "SCN-SIGNAL-MISMATCH",
                f"{where}: signal {name!r} must pin an integer signum",
            )
        if signum != entry.signum:
            raise ScenarioError(
                "SCN-SIGNAL-MISMATCH",
                f"{where}: signal {name!r} is signum {entry.signum} in the contract, "
                f"but the scenario pins {signum}",
            )
        declared_type = reference.get("type")
        if declared_type != entry.signal_type:
            raise ScenarioError(
                "SCN-SIGNAL-MISMATCH",
                f"{where}: signal {name!r} is {entry.signal_type} in the contract, "
                f"but the scenario declares {declared_type!r}",
            )
        if entry.signum < self.reserved_signal_count:
            raise ScenarioError(
                "SCN-SIGNAL-RESERVED",
                f"{where}: signum {entry.signum} is below the runtime's reserved "
                f"floor of {self.reserved_signal_count} and belongs to the firmware",
            )
        if for_stimulus and not entry.settable:
            raise ScenarioError(
                "SCN-SIGNAL-OUTPUT-ONLY",
                f"{where}: signal {name!r} is driven by the program's own logic, "
                "so a stimulus on it would be overwritten and any observation of "
                "it would be reading this scenario's own write",
            )
        return entry

    def resolve_by_name(
        self,
        name: Any,
        *,
        where: str,
        for_stimulus: bool,
        expect_type: str | None = None,
    ) -> SignalEntry:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise ScenarioError(
                "SCN-SIGNAL-MISMATCH", f"{where}: signal reference has no usable name"
            )
        if name in self.ambiguous_names:
            raise ScenarioError(
                "SCN-SIGNAL-AMBIGUOUS",
                f"{where}: the signal contract declares more than one signal named "
                f"{name!r}, so the reference names none of them",
            )
        entry = self._by_name().get(name)
        if entry is None:
            raise ScenarioError(
                "SCN-SIGNAL-MISSING",
                f"{where}: the signal contract declares no signal named {name!r}",
            )
        reference = {
            "name": entry.name,
            "signum": entry.signum,
            "type": entry.signal_type if expect_type is None else expect_type,
        }
        return self.resolve(reference, where=where, for_stimulus=for_stimulus)


# Keep the same table-size bound as the product runtime resolver.
MAX_SIG_TABLE_ENTRIES = 250_000


def load_vendor_sig_contract(
    sig_path: str | Path, source_path: str | Path
) -> SignalContract:
    """Keep emitted SIG numbers; only top-level entries matching VENDOR_DIRECTION_PROFILE are console-settable."""

    from simpl_compiler.native import RESERVED_SIGNAL_COUNT
    from smw_parser.sig_parser import classify_type_marker, parse_sig

    source = Path(source_path).expanduser()
    if source.is_symlink() or not source.is_file():
        raise ScenarioError(
            "SCN-SOURCE-UNREADABLE",
            f"locked source {source} must be a regular non-symlink file",
        )
    source_digest = hashlib.sha256(source.read_bytes()).hexdigest()

    sig = Path(sig_path).expanduser()
    if sig.is_symlink() or not sig.is_file():
        raise ScenarioError(
            "SCN-SOURCE-UNREADABLE",
            f"vendor .sig {sig} must be a regular non-symlink file",
        )
    sig_bytes = sig.read_bytes()
    sig_digest = hashlib.sha256(sig_bytes).hexdigest()
    try:
        document = parse_sig(sig)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ScenarioError(
            "SCN-SOURCE-NOT-ANALYZABLE",
            f"{sig.name} does not parse as a .sig table: {exc}",
        ) from exc
    if len(document.entries) > MAX_SIG_TABLE_ENTRIES:
        raise ScenarioError(
            "SCN-SOURCE-NOT-ANALYZABLE",
            f"{sig.name} declares more than {MAX_SIG_TABLE_ENTRIES} entries",
        )

    seen: dict[str, int] = {}
    rows: list[SignalEntry] = []
    for entry in document.entries:
        if entry.source != "top" or entry.type not in SIGNAL_TYPES:
            continue
        name = _normalize_name(entry.name)
        if not name or not _NAME_RE.fullmatch(name):
            continue
        seen[name] = seen.get(name, 0) + 1
        profile = classify_type_marker(entry.type_marker)
        direction = (
            profile[1]
            if profile is not None and profile[0] == entry.type and entry.signum <= 0xFFFF
            else "output"
        )
        rows.append(
            SignalEntry(
                name=name,
                signum=entry.signum,
                signal_type=entry.type,
                direction=direction,
            )
        )
    ambiguous = frozenset(name for name, count in seen.items() if count > 1)
    reserved = int(RESERVED_SIGNAL_COUNT)
    # Firmware-reserved numbers and ambiguous names are never settable, even when a row has a direction.
    entries = tuple(
        sorted(
            (
                row
                if row.direction == "output"
                or (row.name not in ambiguous and row.signum >= reserved)
                else SignalEntry(
                    name=row.name,
                    signum=row.signum,
                    signal_type=row.signal_type,
                    direction="output",
                )
                for row in rows
            ),
            key=lambda item: (item.signum, item.name),
        )
    )
    return SignalContract(
        source_path=source,
        source_sha256=source_digest,
        reserved_signal_count=reserved,
        entries=entries,
        ambiguous_names=ambiguous,
        derivation="vendor-sig",
        raw_input_sha256=sig_digest,
    )


def _normalize_name(name: str) -> str:
    """Strip the editor's leading `//` filtered marker, as ctpdbg does."""

    name = name.strip()
    return name[2:].strip() if name.startswith("//") else name


def load_contract(source: str | Path) -> SignalContract:
    """Derive a locked SMW's contract through the same native analysis that assigns its signal numbers."""

    path = Path(source).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ScenarioError(
            "SCN-SOURCE-UNREADABLE",
            f"locked source {path} must be a regular non-symlink file",
        )
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    try:
        from simpl_compiler.native import RESERVED_SIGNAL_COUNT, analyze_smw
    except ImportError as exc:  # pragma: no cover - packaging failure
        raise ScenarioError(
            "SCN-SOURCE-NOT-ANALYZABLE", f"native analysis is unavailable: {exc}"
        ) from exc

    try:
        analysis = analyze_smw(path)
    except Exception as exc:  # noqa: BLE001 - any analysis failure is one refusal
        raise ScenarioError(
            "SCN-SOURCE-NOT-ANALYZABLE",
            f"the locked source {path.name} yields no typed signal table "
            f"({type(exc).__name__}: {exc}); a scenario cannot name signals in a "
            "program whose signal numbering is not derivable",
        ) from exc

    driven_handles = {
        handle
        for symbol in analysis.program.symbols.values()
        for handle in symbol.outputs.values()
    }
    seen: dict[str, int] = {}
    rows: list[SignalEntry] = []
    for binding in analysis.visible_signals:
        name = _normalize_name(binding.name)
        if not name or not _NAME_RE.fullmatch(name):
            # Unquotable names cannot be addressed by a scenario.
            continue
        if binding.signal_type not in SIGNAL_TYPES:
            continue
        seen[name] = seen.get(name, 0) + 1
        rows.append(
            SignalEntry(
                name=name,
                signum=binding.signum,
                signal_type=binding.signal_type,
                direction="output" if binding.handle in driven_handles else "input",
            )
        )
    ambiguous = frozenset(name for name, count in seen.items() if count > 1)
    entries = tuple(sorted(rows, key=lambda entry: (entry.signum, entry.name)))
    return SignalContract(
        source_path=path,
        source_sha256=digest,
        reserved_signal_count=int(RESERVED_SIGNAL_COUNT),
        entries=entries,
        ambiguous_names=ambiguous,
    )


def normalize_value(signal_type: str, value: Any, *, where: str) -> int | str:
    if signal_type == "digital":
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int) and value in (0, 1):
            return value
        raise ScenarioError(
            "SCN-VALUE-TYPE", f"{where}: a digital value must be true/false or 0/1"
        )
    if signal_type == "analog":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ScenarioError(
                "SCN-VALUE-TYPE", f"{where}: an analog value must be an integer"
            )
        if not ANALOG_MIN <= value <= ANALOG_MAX:
            raise ScenarioError(
                "SCN-VALUE-TYPE",
                f"{where}: an analog value must be within "
                f"{ANALOG_MIN}..{ANALOG_MAX}; got {value}",
            )
        return value
    if signal_type == "serial":
        if not isinstance(value, str):
            raise ScenarioError(
                "SCN-VALUE-TYPE", f"{where}: a serial value must be a string"
            )
        if len(value) > MAX_SERIAL_CHARS:
            raise ScenarioError(
                "SCN-VALUE-TYPE",
                f"{where}: a serial value may be at most {MAX_SERIAL_CHARS} "
                f"characters; got {len(value)}",
            )
        if any(ord(ch) > 0xFF for ch in value):
            raise ScenarioError(
                "SCN-VALUE-TYPE",
                f"{where}: a serial value carries bytes, so every character must "
                "be within 0x00..0xFF",
            )
        return value
    raise ScenarioError("SCN-VALUE-TYPE", f"{where}: unknown signal type {signal_type!r}")


def encode_value(signal_type: str, value: int | str) -> str:
    if signal_type == "digital":
        return "1" if value else "0"
    if signal_type == "analog":
        return str(int(value))
    if signal_type == "serial":
        return '"' + "".join(f"\\x{ord(ch):02X}" for ch in str(value)) + '"'
    raise ScenarioError(  # pragma: no cover - normalize_value gates this
        "SCN-VALUE-TYPE", f"unknown signal type {signal_type!r}"
    )


_ANALOG_DECIMAL = re.compile(r"^(-?\d+)d?$")
_ANALOG_HEX = re.compile(r"^0[xX]([0-9a-fA-F]+)$")
_SERIAL_BYTES = re.compile(r"^(?:\[[0-9A-Fa-f]{2}\])+$")
_SERIAL_BYTE = re.compile(r"\[([0-9A-Fa-f]{2})\]")


def parse_value(signal_type: str, raw: str, *, where: str) -> int | str:
    """Parse the wire reply using its declared type because the text alone cannot distinguish digital and analog values."""

    text = raw.strip()
    if signal_type == "digital":
        if text in ("0", "1"):
            return int(text)
        raise ScenarioError(
            "SCN-READBACK-UNPARSEABLE",
            f"{where}: a digital readback must be 0 or 1; got {text!r}",
        )
    if signal_type == "analog":
        match = _ANALOG_HEX.match(text)
        if match:
            return int(match.group(1), 16) & 0xFFFF
        match = _ANALOG_DECIMAL.match(text)
        if match:
            return int(match.group(1)) & 0xFFFF
        raise ScenarioError(
            "SCN-READBACK-UNPARSEABLE",
            f"{where}: an analog readback must be decimal or 0x-hex; got {text!r}",
        )
    if signal_type == "serial":
        if text in ("", "<empty>"):
            return ""
        if _SERIAL_BYTES.fullmatch(text):
            return "".join(chr(int(pair, 16)) for pair in _SERIAL_BYTE.findall(text))
        raise ScenarioError(
            "SCN-READBACK-UNPARSEABLE",
            f"{where}: a serial readback is a run of bracketed hex bytes, one "
            f"per byte, or empty; got {text!r}",
        )
    raise ScenarioError(  # pragma: no cover
        "SCN-READBACK-UNPARSEABLE", f"{where}: unknown signal type {signal_type!r}"
    )


def contract_rows(entries: Iterable[SignalEntry]) -> list[dict[str, Any]]:
    return [entry.as_row() for entry in entries]
