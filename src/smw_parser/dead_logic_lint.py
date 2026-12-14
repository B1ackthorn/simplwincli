from __future__ import annotations

from collections.abc import Iterator

if __package__:
    from .lint_findings import Finding
    from .parse_smw import PIN_RE, RawBlock, RawDocument, display_text
else:  # Preserve direct `python lint_smw.py` use.
    from lint_findings import Finding
    from parse_smw import PIN_RE, RawBlock, RawDocument, display_text

__all__ = [
    "DEAD_LOGIC_SCHEMA",
    "PIN_READ_NEVER_WRITTEN_RULE",
    "PIN_WRITTEN_NEVER_READ_RULE",
    "dead_logic_findings",
    "signal_pins",
]

DEAD_LOGIC_SCHEMA = "simplwin.lint-dead-logic/v1"
PIN_READ_NEVER_WRITTEN_RULE = "pin.read_never_written"
PIN_WRITTEN_NEVER_READ_RULE = "pin.written_never_read"

_PIN_OWNERS = ("Sm", "Dv")


def _check_endpoints(name: str) -> bool:
    # A named // signal suppresses these two diagnostics and can still appear in the debugger.
    return bool(name) and not name.startswith("//") and "_reserved__" not in name


def _label(block) -> str:
    comment = (display_text(block.get("Cmn1")) or "").strip()
    name = (display_text(block.get("Nm")) or "").strip()
    return f"{name} «{comment}»" if comment else name


def signal_pins(doc: RawDocument) -> Iterator[tuple[int, RawBlock, str, str]]:
    for index, block in enumerate(doc.blocks):
        if block.obj_type in _PIN_OWNERS:
            for key, value in block.pairs:
                if PIN_RE.fullmatch(key):
                    yield index, block, key, value


def dead_logic_findings(doc: RawDocument) -> list[Finding]:
    signals = {
        b.get("H"): b.get("Nm") or "" for b in doc.blocks if b.obj_type == "Sg"
    }
    pins: list[tuple[int, object, str, str]] = []
    written: set[str] = set()
    read: set[str] = set()
    for index, block, key, value in signal_pins(doc):
        if value in signals:
            (written if key[0] == "O" else read).add(value)
            pins.append((index, block, key, value))

    findings: list[Finding] = []
    for index, block, key, handle in pins:
        name = signals[handle]
        if not _check_endpoints(name):
            continue
        if key[0] == "I" and handle not in written:
            rule, verb, other = PIN_READ_NEVER_WRITTEN_RULE, "reads", "writes"
        elif key[0] == "O" and handle not in read:
            rule, verb, other = PIN_WRITTEN_NEVER_READ_RULE, "writes", "reads"
        else:
            continue
        findings.append(Finding(
            "WARN", rule,
            f"{block.obj_type} H={block.get('H')} {_label(block)} pin {key} "
            f"{verb} signal {display_text(name)!r} that no pin {other} (Sg H={handle})",
            index, block.obj_type, block.get("H")))
    return findings
