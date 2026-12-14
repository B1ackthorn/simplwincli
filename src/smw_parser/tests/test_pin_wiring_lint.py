from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from simpl_compiler.device_symbol_lock import (  # noqa: E402
    DSL_AMBIGUOUS,
    DeviceSymbolLibraryError,
    DeviceSymbolLibrarySelector,
    resolve_device_symbol_library,
)
from smw_parser.bounded_io import BoundedReadError  # noqa: E402
from smw_parser.lint_smw import lint, main  # noqa: E402
from smw_parser.parse_smw import RawDocument  # noqa: E402
from smw_parser.pin_wiring_lint import (  # noqa: E402
    COUPLED_VARIABLE_IO,
    FIXED,
    INDEPENDENT_VARIABLE_IO,
    PIN_DECLARED_UNWIRED_RULE,
    SYMBOL_PIN_WIRING_SCHEMA,
    UNCLASSIFIED,
    VARIABLE_INPUTS,
    VARIABLE_OUTPUTS,
    arity_census,
    classify_symbol_arity,
    pin_declared_unwired_findings,
)

RELEASE = "9901"

BUFFER = 20
FIXED_GATE = 205
GATE = 3
STEPPER = 98
MACRO = 155
PANEL = 6972

_ROWS: dict[int, list[str]] = {
    BUFFER: [
        "Name=Fixture Buffer",
        "NumFixedInputs=1",
        "MaxVariableInputs=4000",
        "MaxVariableOutputs=4000",
        "Expand=expand_inputs_with_outputs",
        "OffsetOutputs=1",
        "InputCue1=enable",
        "InputCue2=i#",
        "OutputCue1=o#",
        "DefVal1=0",
        "DeviceCode=0",
    ],
    FIXED_GATE: [
        "Name=Fixture NOT",
        "NumFixedInputs=1",
        "NumFixedOutputs=1",
        "OutputCue1=out",
        "DeviceCode=0",
    ],
    GATE: [
        "Name=Fixture Transition Gate",
        "MaxVariableInputs=999",
        "NumFixedOutputs=1",
        "OutputCue1=out",
        "DeviceCode=0",
    ],
    STEPPER: [
        "Name=Fixture Stepper",
        "NumFixedInputs=2",
        "MaxVariableOutputs=999",
        "InputCue1=trigger",
        "InputCue2=reset",
        "OutputCue1=o#",
        "DeviceCode=0",
    ],
    MACRO: [
        "Name=Fixture Macro",
        "MaxVariableInputs=999",
        "MaxVariableOutputs=999",
        "DeviceCode=0",
    ],
    PANEL: [
        "Name=Fixture Panel",
        "MaxVariableInputs=4000",
        "MaxVariableOutputs=4000",
        "Expand=expand_inputs_with_outputs",
        "InputCue1=fb#",
        "OutputCue1=press#",
        "DeviceCode=2791",
    ],
}


def _library_bytes(rows: dict[int, list[str]], *, release: str = RELEASE) -> bytes:
    records = [["ObjTp=FSgntr", "Sgntr=SYMTIO", f"RelVrs={release}"]]
    for code, fields in sorted(rows.items()):
        records.append(["ObjTp=Symbol", f"Code={code}", *fields])
    text = ""
    for record in records:
        text += "[BEGIN]\r\n"
        for line in record:
            text += f"     {line}\r\n"
        text += "[END]\r\n"
    return text.encode("latin-1")


def _write_library(
    directory: Path,
    enumerated: dict[int, list[str]] | None = None,
    compact: dict[int, list[str]] | None = None,
    *,
    release: str = RELEASE,
) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    first = _library_bytes(enumerated if enumerated is not None else _ROWS,
                           release=release)
    # The resolver refuses two views that are one file, so the compact view must differ in content.
    second = _library_bytes(compact if compact is not None else _ROWS,
                            release=release) + b";compact\r\n"
    (directory / "fixture-symbols.tio").write_bytes(first)
    (directory / "fixture-symbols-compact.tio").write_bytes(second)
    return {
        "enumerated": {
            "filename": "fixture-symbols.tio",
            "sha256": sha256(first).hexdigest(),
        },
        "compact": {
            "filename": "fixture-symbols-compact.tio",
            "sha256": sha256(second).hexdigest(),
        },
        "release": release,
    }


def _resolve(directory: Path, selector: dict):
    return resolve_device_symbol_library(
        DeviceSymbolLibrarySelector.from_dict(selector), search_roots=[str(directory)]
    )


@pytest.fixture()
def library(tmp_path: Path):
    selector = _write_library(tmp_path / "library")
    return _resolve(tmp_path / "library", selector)


def test_symbol_library_accepts_hard_links_and_refuses_distinct_copies(tmp_path):
    selector = _write_library(tmp_path / "first")
    source = tmp_path / "first" / selector["enumerated"]["filename"]
    alias = tmp_path / "second" / source.name.upper()
    alias.parent.mkdir()
    alias.hardlink_to(source)
    assert _resolve(tmp_path, selector).declared_release == RELEASE
    alias.unlink()
    alias.write_bytes(source.read_bytes())
    with pytest.raises(DeviceSymbolLibraryError) as refused:
        _resolve(tmp_path, selector)
    assert refused.value.code == DSL_AMBIGUOUS


def _program(*symbols: list[str], signals: int = 4) -> str:

    children = [
        next(line.split("=", 1)[1] for line in fields if line.startswith("H="))
        for fields in symbols
    ]
    text = "[\nObjTp=Hd\nVersion=1\n]\n"
    for handle in range(100, 100 + signals):
        text += f"[\nObjTp=Sg\nH={handle}\nNm=S{handle}\n]\n"
    root = ["ObjTp=Sm", "H=1", "SmC=156", "Nm=Logic", "ObjVer=1", "CF=2",
            f"mC={len(children)}"]
    root += [f"C{index}={child}" for index, child in enumerate(children, start=1)]
    text += "[\n" + "\n".join(root) + "\n]\n"
    for fields in symbols:
        text += "[\n" + "\n".join(fields) + "\n]\n"
    return text


def _doc(tmp_path: Path, text: str) -> RawDocument:
    path = tmp_path / "Program.smw"
    path.write_text(text)
    return RawDocument.parse(str(path))


def _buffer(handle: int, n1i: int, n1o: int, inputs: dict[int, int],
            outputs: dict[int, int]) -> list[str]:
    fields = [
        "ObjTp=Sm", f"H={handle}", f"SmC={BUFFER}", "Nm=Buffer", "ObjVer=1",
        "PrH=1", "CF=2", f"n1I={n1i}", f"n1O={n1o}", f"mI={n1i}",
    ]
    fields += [f"I{pin}={signal}" for pin, signal in sorted(inputs.items())]
    fields += [f"mO={n1o}", f"tO={n1o}"]
    fields += [f"O{pin}={signal}" for pin, signal in sorted(outputs.items())]
    return fields


def _errors(findings) -> list:
    return [f for f in findings if f.severity == "ERROR"]


def test_the_six_arity_classes_come_out_of_the_locked_rows(library) -> None:
    assert classify_symbol_arity(library, BUFFER).arity_class == COUPLED_VARIABLE_IO
    assert classify_symbol_arity(library, FIXED_GATE).arity_class == FIXED
    assert classify_symbol_arity(library, GATE).arity_class == VARIABLE_INPUTS
    assert classify_symbol_arity(library, STEPPER).arity_class == VARIABLE_OUTPUTS
    assert classify_symbol_arity(library, MACRO).arity_class == INDEPENDENT_VARIABLE_IO
    panel = classify_symbol_arity(library, PANEL)
    assert panel.arity_class == UNCLASSIFIED
    assert panel.reason == "row-is-device-carried"
    assert [
        classify_symbol_arity(library, code).eligible
        for code in (BUFFER, FIXED_GATE, GATE, STEPPER, MACRO, PANEL)
    ] == [True, False, False, False, False, False]


def test_the_coupled_shape_states_its_offset_twice_and_both_must_agree(
    tmp_path: Path,
) -> None:
    rows = {BUFFER: [line for line in _ROWS[BUFFER] if line != "OffsetOutputs=1"]}
    rows[BUFFER].append("OffsetOutputs=2")
    selector = _write_library(tmp_path / "l", rows, rows)
    profile = classify_symbol_arity(_resolve(tmp_path / "l", selector), BUFFER)
    assert profile.arity_class == UNCLASSIFIED
    assert profile.reason == "row-output-offset-disagrees-with-its-fixed-input-count"


@pytest.mark.parametrize(
    "extra,reason",
    [
        ("CompilerInput=4", "row-selects-an-ordinal-remapping-method"),
        ("OffsetInputList1=8", "row-carries-an-unmodeled-index-offset"),
        ("FixedInputPositionOverride=Middle", "row-carries-an-unmodeled-field"),
        ("InputList2Cue1=a#", "row-declares-a-second-or-third-pin-list"),
        ("Expand2=expand_randomly", "row-expands-a-list-it-does-not-declare"),
    ],
)
def test_a_row_field_this_rule_has_not_read_leaves_the_symbol_unclassified(
    tmp_path: Path, extra: str, reason: str
) -> None:
    rows = {BUFFER: [*_ROWS[BUFFER], extra]}
    selector = _write_library(tmp_path / "l", rows, rows)
    profile = classify_symbol_arity(_resolve(tmp_path / "l", selector), BUFFER)
    assert profile.arity_class == UNCLASSIFIED
    assert profile.reason == reason


def test_an_unmodeled_expansion_rule_is_never_read_as_the_one_that_is(
    tmp_path: Path,
) -> None:
    rows = {
        BUFFER: [
            line if not line.startswith("Expand=") else "Expand=expand_All_with_Any"
            for line in _ROWS[BUFFER]
        ]
    }
    selector = _write_library(tmp_path / "l", rows, rows)
    profile = classify_symbol_arity(_resolve(tmp_path / "l", selector), BUFFER)
    assert profile.reason == "row-declares-an-unmodeled-expansion-rule"


def test_two_views_that_disagree_are_a_refusal_and_not_a_tiebreak(
    tmp_path: Path,
) -> None:
    compact = {BUFFER: [*_ROWS[BUFFER]]}
    compact[BUFFER] = [
        line if line != "NumFixedInputs=1" else "NumFixedInputs=0"
        for line in compact[BUFFER]
    ]
    selector = _write_library(tmp_path / "l", _ROWS, compact)
    profile = classify_symbol_arity(_resolve(tmp_path / "l", selector), BUFFER)
    assert profile.arity_class == UNCLASSIFIED
    assert profile.reason == "input-row-list-fixed-count-disagrees-with-its-enumerated-cues"


def test_a_symbol_code_the_library_never_declares_is_unclassified(library) -> None:
    profile = classify_symbol_arity(library, 7777)
    assert profile.arity_class == UNCLASSIFIED
    assert profile.reason == "DSL-NOT-FOUND"


def test_the_field_failure_shape_is_reported_before_compile(
    tmp_path: Path, library
) -> None:

    doc = _doc(
        tmp_path,
        _program(_buffer(20, n1i=1, n1o=1, inputs={1: 100}, outputs={1: 101})),
    )
    errors = _errors(pin_declared_unwired_findings(doc, library))
    assert len(errors) == 1
    assert errors[0].rule == PIN_DECLARED_UNWIRED_RULE
    assert errors[0].handle == "20"
    assert "O1" in errors[0].message and "I2" in errors[0].message
    assert "'o1'" in errors[0].message and "'i1'" in errors[0].message
    assert "declares only 1 input pin" in errors[0].message
    assert f"release {RELEASE!r}" in errors[0].message
    assert SYMBOL_PIN_WIRING_SCHEMA in errors[0].message


def test_a_slot_wired_on_both_sides_is_never_reported(tmp_path: Path, library) -> None:
    doc = _doc(
        tmp_path,
        _program(
            _buffer(20, n1i=3, n1o=2, inputs={1: 100, 2: 101, 3: 102},
                    outputs={1: 103, 2: 100})
        ),
    )
    findings = pin_declared_unwired_findings(doc, library)
    assert _errors(findings) == []
    assert findings[-1].rule == "stats.symbol_pin_wiring"
    assert "1 instance(s)" in findings[-1].message
    identity = library.to_evidence()
    assert identity["enumerated"]["filename"] in findings[-1].message
    assert identity["enumerated"]["sha256"] in findings[-1].message
    assert identity["compact"]["filename"] in findings[-1].message
    assert identity["compact"]["sha256"] in findings[-1].message


def test_an_unread_output_and_an_empty_slot_are_both_left_alone(
    tmp_path: Path, library
) -> None:
    doc = _doc(
        tmp_path,
        _program(
            _buffer(20, n1i=4, n1o=3, inputs={1: 100, 2: 101, 3: 102, 4: 103},
                    outputs={}),
            _buffer(21, n1i=4, n1o=3, inputs={1: 100, 2: 101, 4: 103},
                    outputs={1: 102, 3: 100}),
        ),
    )
    assert _errors(pin_declared_unwired_findings(doc, library)) == []


def test_the_five_ineligible_arity_classes_are_never_accused(
    tmp_path: Path, library
) -> None:
    doc = _doc(
        tmp_path,
        _program(
            ["ObjTp=Sm", "H=30", f"SmC={FIXED_GATE}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=1", "n1O=1", "mI=1", "mO=1", "tO=1", "O1=100"],
            ["ObjTp=Sm", "H=31", f"SmC={GATE}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=4", "n1O=1", "mI=4", "I1=100", "mO=1", "tO=1", "O1=101"],
            ["ObjTp=Sm", "H=32", f"SmC={STEPPER}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=2", "n1O=6", "mI=2", "I1=100", "mO=6", "tO=6", "O1=101"],
            ["ObjTp=Sm", "H=33", f"SmC={MACRO}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=40", "n1O=40", "mI=40", "I3=100", "mO=40", "tO=40", "O7=101"],
            ["ObjTp=Sm", "H=34", f"SmC={PANEL}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=499", "n1O=499", "mI=499", "I1=100", "mO=499", "tO=499",
             "O1=101"],
        ),
    )
    findings = pin_declared_unwired_findings(doc, library)
    assert _errors(findings) == []
    # Five ineligible symbols plus the `Logic` root the fixture library never declares.
    assert "6 symbol(s) of another arity class" in findings[-1].message


def test_an_instance_whose_shape_the_row_does_not_carry_is_skipped(
    tmp_path: Path, library
) -> None:

    doc = _doc(
        tmp_path,
        _program(
            ["ObjTp=Sm", "H=40", f"SmC={BUFFER}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=2", "n2I=1", "n1O=1", "mI=3", "I2=100", "mO=1", "tO=1",
             "O1=101"],
            ["ObjTp=Sm", "H=41", f"SmC={BUFFER}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=5", "n1O=2", "mI=2", "mO=2", "tO=1", "O1=101"],
        ),
    )
    findings = pin_declared_unwired_findings(doc, library)
    assert _errors(findings) == []
    assert "2 whose declared shape the library does not carry" in findings[-1].message


def test_the_census_counts_every_instance_and_names_no_program_fact(
    tmp_path: Path, library
) -> None:
    doc = _doc(
        tmp_path,
        _program(
            _buffer(20, n1i=2, n1o=1, inputs={1: 100, 2: 101}, outputs={1: 102}),
            ["ObjTp=Sm", "H=34", f"SmC={PANEL}", "ObjVer=1", "PrH=1", "CF=2",
             "n1I=8", "n1O=8", "mI=8", "mO=8", "tO=8"],
        ),
    )
    census = arity_census(doc, library)
    assert census["schema_version"] == SYMBOL_PIN_WIRING_SCHEMA
    assert census["library_release"] == RELEASE
    assert census["instances_by_arity_class"][COUPLED_VARIABLE_IO] == 1
    # The undeclared SmC=156 `Logic` root is unclassified too.
    assert census["instances_by_arity_class"][UNCLASSIFIED] == 2
    assert census["unclassified_reasons"]["row-is-device-carried"] == 1
    assert census["unclassified_reasons"]["DSL-NOT-FOUND"] == 1
    assert census["symbol_codes"] == 3


def test_the_base_linter_reports_nothing_new_without_a_locked_library(
    tmp_path: Path,
) -> None:
    doc = _doc(
        tmp_path,
        _program(_buffer(20, n1i=1, n1o=1, inputs={1: 100}, outputs={1: 101})),
    )
    assert not any(f.rule == PIN_DECLARED_UNWIRED_RULE for f in lint(doc))


def test_the_direct_cli_runs_the_rule_and_needs_both_of_its_flags(
    tmp_path: Path, capsys
) -> None:
    selector = _write_library(tmp_path / "library")
    lock = tmp_path / "symbol-library-lock.json"
    lock.write_text(json.dumps(selector))
    program = tmp_path / "Program.smw"
    program.write_text(
        _program(_buffer(20, n1i=1, n1o=1, inputs={1: 100}, outputs={1: 101}))
    )

    assert main([str(program), "--json"]) == 0

    status = main([
        str(program), "--json",
        "--symbol-library-lock", str(lock),
        "--symbol-library-search-root", str(tmp_path / "library"),
    ])
    assert status == 1
    capsys.readouterr()

    with pytest.raises(SystemExit):
        main([str(program), "--symbol-library-lock", str(lock)])
    with pytest.raises(SystemExit):
        main([str(program), "--symbol-library-search-root", str(tmp_path)])


def test_the_direct_cli_emits_the_finding_as_json(tmp_path: Path, capsys) -> None:
    selector = _write_library(tmp_path / "library")
    lock = tmp_path / "symbol-library-lock.json"
    lock.write_text(json.dumps(selector))
    program = tmp_path / "Program.smw"
    program.write_text(
        _program(_buffer(20, n1i=1, n1o=1, inputs={1: 100}, outputs={1: 101}))
    )
    main([
        str(program), "--json",
        "--symbol-library-lock", str(lock),
        "--symbol-library-search-root", str(tmp_path / "library"),
    ])
    reported = json.loads(capsys.readouterr().out)
    unwired = [f for f in reported if f["rule"] == PIN_DECLARED_UNWIRED_RULE]
    assert len(unwired) == 1
    assert unwired[0]["severity"] == "ERROR"
    assert unwired[0]["handle"] == "20"


def test_the_direct_cli_bounds_the_symbol_library_lock(tmp_path: Path) -> None:
    program = tmp_path / "Program.smw"
    program.write_text(_program())
    lock = tmp_path / "symbol-library-lock.json"
    lock.write_bytes(b" " * (1024 * 1024 + 1))

    with pytest.raises(BoundedReadError):
        main([
            str(program),
            "--symbol-library-lock", str(lock),
            "--symbol-library-search-root", str(tmp_path),
        ])
