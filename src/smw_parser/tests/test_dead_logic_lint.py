from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from smw_parser.dead_logic_lint import (  # noqa: E402
    PIN_READ_NEVER_WRITTEN_RULE,
    PIN_WRITTEN_NEVER_READ_RULE,
    dead_logic_findings,
)
from smw_parser.parse_smw import RawDocument  # noqa: E402


def _doc(signals: dict[int, str], *blocks: list[str]) -> RawDocument:
    text = "[\nObjTp=Hd\nVersion=1\n]\n"
    for handle, name in signals.items():
        text += f"[\nObjTp=Sg\nH={handle}\nNm={name}\n]\n"
    for fields in blocks:
        text += "[\n" + "\n".join(fields) + "\n]\n"
    return RawDocument.parse_bytes(text.encode("latin-1"))


def _sm(handle: int, name: str, **pins: int) -> list[str]:
    return ["ObjTp=Sm", f"H={handle}", f"Nm={name}", "Cmn1=Room 1",
            *(f"{pin}={signal}" for pin, signal in pins.items())]


def _found(findings):
    return sorted((f.rule, f.handle, f.message.split(" pin ")[1].split()[0])
                  for f in findings)


def test_connected_signals_report_nothing():
    doc = _doc({10: "A", 11: "B"},
               _sm(1, "Driver", O1=10), _sm(2, "Gate", I1=10, O1=11),
               _sm(3, "Sink", I1=11))
    assert dead_logic_findings(doc) == []


def test_reports_the_pin_on_each_dead_side():
    doc = _doc({10: "Undriven", 11: "Unread"},
               _sm(2, "Gate", I1=10, O1=11))
    findings = dead_logic_findings(doc)
    assert _found(findings) == [
        (PIN_READ_NEVER_WRITTEN_RULE, "2", "I1"),
        (PIN_WRITTEN_NEVER_READ_RULE, "2", "O1"),
    ]
    assert {f.severity for f in findings} == {"WARN"}
    assert "Room 1" in findings[0].message
    assert "Sg H=10" in findings[0].message and "Sg H=11" in findings[1].message


def test_lint_displays_the_exact_windows_signal_name_for_spare_selection():
    doc = _doc({10: "Caf\xe9 \x96 Future\x85"}, _sm(2, "Gate", O1=10))
    finding, = dead_logic_findings(doc)
    assert "signal 'Café – Future…'" in finding.message


def test_one_finding_per_pin_when_a_signal_has_several():
    doc = _doc({10: "Undriven"},
               _sm(1, "A", I1=10), _sm(2, "B", I2=10))
    assert _found(dead_logic_findings(doc)) == [
        (PIN_READ_NEVER_WRITTEN_RULE, "1", "I1"),
        (PIN_READ_NEVER_WRITTEN_RULE, "2", "I2"),
    ]


def test_device_pins_count_as_writers_and_readers():
    doc = _doc({10: "Press", 11: "Feedback"},
               ["ObjTp=Dv", "H=5", "Nm=Panel", "O1=10", "I1=11"],
               _sm(2, "Logic", I1=10, O1=11))
    assert dead_logic_findings(doc) == []


def test_prefixed_and_reserved_signals_skip_missing_endpoint_diagnostics():
    doc = _doc({10: "//Disabled", 11: "__digital_reserved__"},
               _sm(1, "A", I1=10, O1=11))
    assert dead_logic_findings(doc) == []


def test_a_symbol_with_one_live_pin_is_not_reported_as_a_whole():
    doc = _doc({10: "Enable", 11: "Data", 12: "Out"},
               _sm(1, "Driver", O1=10, O2=11), _sm(2, "Buffer", I1=10, I2=11, O1=12))
    findings = dead_logic_findings(doc)
    assert _found(findings) == [(PIN_WRITTEN_NEVER_READ_RULE, "2", "O1")]
    assert "remov" not in findings[0].message.lower()
