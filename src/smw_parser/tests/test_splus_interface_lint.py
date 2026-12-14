from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from simpl_compiler.splus_interface import (  # noqa: E402
    USH_LOCK_AMBIGUOUS,
    USH_LOCK_DRIFT,
    USH_LOCK_MISSING,
    USH_LOCK_SOURCE_DRIFT,
    USH_NOT_LOCKED,
)
from simpl_compiler.splus_library import LOCK_SCHEMA_VERSION  # noqa: E402
from simpl_compiler.splus_translate import mangle_stem  # noqa: E402
from smw_parser.lint_smw import main  # noqa: E402
from smw_parser.parse_smw import RawDocument  # noqa: E402
from smw_parser.splus_interface_lint import (  # noqa: E402
    INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    SPLUS_EXTENT_FIELD_MALFORMED_RULE,
    SPLUS_EXTENT_FIELD_UNMODELED_RULE,
    SPLUS_EXTENT_NOT_CLOSED_RULE,
    SPLUS_INTERFACE_STATS_RULE,
    SPLUS_INTERFACE_UNRESOLVED_RULE,
    SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE,
    SPLUS_PIN_TYPE_MISMATCH_RULE,
    SPLUS_PIN_TYPE_STATS_RULE,
    USP_AMBIGUOUS,
    USP_MISSING,
    splus_extent_findings,
    splus_interface_findings,
)

USP_NAME = "Test Module v1.usp"
STEM = mangle_stem(Path(USP_NAME).stem)
USP_BYTES = b"#SYMBOL_NAME \"Test Module\"\r\n"


def _ush(source_filename: str = USP_NAME, *, non_trailing: bool = False) -> bytes:
    input_list2 = (
        "InputList2Cue1=Serial Var[#]\r\nInputList2SigType1=Serial\r\n"
        "InputList2Cue2=Serial B\r\nInputList2SigType2=Serial\r\n"
        if non_trailing
        else (
            "InputList2Cue1=Serial A\r\nInputList2SigType1=Serial\r\n"
            "InputList2Cue2=Serial B\r\nInputList2SigType2=Serial\r\n"
            "InputList2Cue3=Serial C\r\nInputList2SigType3=Serial\r\n"
        )
    )
    return (
        "[BEGIN]\r\n"
        "ObjTp=Symbol\r\n"
        "Name=Test Module v1\r\n"
        f"SmplCName={source_filename}\r\n"
        "InputCue1=Enable\r\n"
        "InputSigType1=Digital\r\n"
        f"{input_list2}"
        "OutputCue1=Result\r\n"
        "OutputSigType1=Digital\r\n"
        "ParamCue1=[Reference Name]\r\n"
        "ParamCue2=Some Param\r\n"
        "[END]\r\n"
    ).encode("ascii")


def _lock(*, usp: bytes = USP_BYTES, ush: bytes | None = None, stem: str = STEM) -> dict:
    return {
        "schema_version": LOCK_SCHEMA_VERSION,
        "modules": [
            {
                "stem": stem,
                "usp_sha256": sha256(usp).hexdigest(),
                "ush_sha256": sha256(_ush() if ush is None else ush).hexdigest(),
            }
        ],
    }


def _write_lock(tmp_path: Path, document: dict) -> Path:
    path = tmp_path / "managed-lock.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _write_pair(root: Path, *, usp: bytes = USP_BYTES, ush: bytes | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / USP_NAME).write_bytes(usp)
    (root / f"{STEM}.ush").write_bytes(_ush() if ush is None else ush)
    return root


def _sm(handle: int, fields: dict[str, int]) -> str:
    lines = ["ObjTp=Sm", f"H={handle}", "SmC=103", f"Nm={USP_NAME}", "ObjVer=1"]
    lines += [f"{key}={value}" for key, value in fields.items()]
    return "[\n" + "\n".join(lines) + "\n]\n"


def _sg(handle: int, *, sgtp: str | None = None) -> str:

    lines = ["ObjTp=Sg", f"H={handle}"]
    if sgtp is not None:
        lines.append(f"SgTp={sgtp}")
    return "[\n" + "\n".join(lines) + "\n]\n"


def _pin_type_ush(source_filename: str = USP_NAME) -> bytes:

    return (
        "[BEGIN]\r\n"
        "ObjTp=Symbol\r\n"
        "Name=Pin Type Test v1\r\n"
        f"SmplCName={source_filename}\r\n"
        "InputCue1=Enable\r\n"
        "InputSigType1=Digital\r\n"
        "InputList2Cue1=SerialFixed\r\n"
        "InputList2SigType1=Serial\r\n"
        "InputList2Cue2=AnalogTail[#]\r\n"
        "InputList2SigType2=Analog\r\n"
        "MaxVariableInputsList2=3\r\n"
        "OutputCue1=Result\r\n"
        "OutputSigType1=Digital\r\n"
        "OutputList2Cue1=[~UNUSED~]\r\n"
        "OutputList2SigType1=Digital\r\n"
        "ParamCue1=[Reference Name]\r\n"
        "[END]\r\n"
    ).encode("ascii")


_PIN_TYPE_FIELDS = {
    "n1I": 1, "n2I": 3, "mI": 4, "n1O": 1, "mO": 2, "tO": 2, "mP": 1,
    "I1": 10, "I2": 11, "I3": 12, "I4": 13, "O1": 14, "O2": 15,
}
_PIN_TYPE_SIGNALS = (
    _sg(10)
    + _sg(11)
    + _sg(12, sgtp="2")
    + _sg(13, sgtp="4")
    + _sg(14)
    + _sg(15)
)


def _pin_type_doc(tmp_path: Path, fields: dict[str, int] | None = None) -> RawDocument:
    return _doc(
        tmp_path,
        _sm(101, _PIN_TYPE_FIELDS if fields is None else fields),
        _PIN_TYPE_SIGNALS,
    )


_CLEAN = {"n1I": 1, "n2I": 3, "mI": 4, "n1O": 1, "mO": 1, "tO": 1, "mP": 1}
_DEFECT = {"n1I": 1, "n2I": 2, "n3I": 1, "mI": 4, "n1O": 1, "mO": 1, "tO": 1, "mP": 1}


def _doc(tmp_path: Path, *sm_blocks: str) -> RawDocument:
    text = "[\nObjTp=Hd\nVersion=1\n]\n" + "".join(sm_blocks)
    path = tmp_path / "Program.smw"
    path.write_text(text)
    return RawDocument.parse(str(path))


def _rules(findings, rule: str) -> list:
    return [f for f in findings if f.rule == rule]


def _param_ush(n_user_params: int, source_filename: str = USP_NAME) -> bytes:

    params = "ParamCue1=[Reference Name]\r\n"
    for index in range(2, n_user_params + 2):
        params += f"ParamCue{index}=Param{index - 1}\r\n"
    return (
        "[BEGIN]\r\n"
        "ObjTp=Symbol\r\n"
        "Name=Param Test v1\r\n"
        f"SmplCName={source_filename}\r\n"
        "InputCue1=Enable\r\n"
        "InputSigType1=Digital\r\n"
        "OutputCue1=Result\r\n"
        "OutputSigType1=Digital\r\n"
        f"{params}"
        "[END]\r\n"
    ).encode("ascii")


def _param_sm(handle: int, mp: int) -> str:
    return _sm(handle, {"n1I": 1, "n2I": 0, "mI": 1, "n1O": 1, "mO": 1, "tO": 1, "mP": mp})


def test_n3i_defect_trips_three_rules(tmp_path: Path):

    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    doc = _doc(tmp_path, _sm(101, _DEFECT))

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    assert [f.severity for f in _rules(findings, SPLUS_EXTENT_FIELD_UNMODELED_RULE)] == [
        "ERROR"
    ]
    assert _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE)
    assert all(f.severity == "ERROR" for f in _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE))
    out_of_range = _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert out_of_range and all(f.severity == "ERROR" for f in out_of_range)
    assert any("n2I" in f.message for f in out_of_range)
    assert not any(f.severity == "ERROR" for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_n3i_defect_default_authority_downgrades_range_finding_to_warn(tmp_path: Path):

    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    doc = _doc(tmp_path, _sm(101, _DEFECT))

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
    )

    assert [f.severity for f in _rules(findings, SPLUS_EXTENT_FIELD_UNMODELED_RULE)] == [
        "ERROR"
    ]
    assert all(f.severity == "ERROR" for f in _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE))
    out_of_range = _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert out_of_range and all(f.severity == "WARN" for f in out_of_range)
    assert not any(f.severity == "ERROR" for f in out_of_range)


def test_splus_extent_findings_needs_no_lock_at_all(tmp_path: Path):

    doc = _doc(tmp_path, _sm(101, _DEFECT))

    findings = splus_extent_findings(doc)

    assert [f.severity for f in _rules(findings, SPLUS_EXTENT_FIELD_UNMODELED_RULE)] == [
        "ERROR"
    ]
    assert _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE)
    assert all(f.severity == "ERROR" for f in _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE))
    assert not _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert not _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)
    assert not _rules(findings, SPLUS_INTERFACE_STATS_RULE)


@pytest.mark.parametrize(
    "cause",
    ["usp-missing", "ush-lock-missing", "ush-not-locked", "ush-lock-source-drift"],
)
def test_tier_a_fires_under_every_unresolved_interface_cause(tmp_path: Path, cause: str):

    root = tmp_path / "install"
    root.mkdir()
    doc = _doc(tmp_path, _sm(101, _DEFECT))

    if cause == "usp-missing":
        (root / f"{STEM}.ush").write_bytes(_ush())
        lock = _write_lock(tmp_path, _lock())
    elif cause == "ush-lock-missing":
        (root / USP_NAME).write_bytes(USP_BYTES)
        lock = _write_lock(tmp_path, _lock())
    elif cause == "ush-not-locked":
        _write_pair(root)
        lock = _write_lock(tmp_path, {"schema_version": LOCK_SCHEMA_VERSION, "modules": []})
    else:
        _write_pair(root, usp=b"different usp bytes\r\n")
        lock = _write_lock(tmp_path, _lock())

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert [f.severity for f in _rules(findings, SPLUS_EXTENT_FIELD_UNMODELED_RULE)] == [
        "ERROR"
    ]
    assert all(f.severity == "ERROR" for f in _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE))
    assert not _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)


def test_unnamed_instance_with_defect_still_trips_tier_a(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root = tmp_path / "install"
    root.mkdir()
    text = "[\nObjTp=Sm\nH=101\nSmC=103\nObjVer=1\n" + "\n".join(
        f"{k}={v}" for k, v in _DEFECT.items()
    ) + "\n]\n"
    doc = _doc(tmp_path, text)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert [f.severity for f in _rules(findings, SPLUS_EXTENT_FIELD_UNMODELED_RULE)] == [
        "ERROR"
    ]
    assert any(f.severity == "ERROR" for f in _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE))
    assert any("no Nm" in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_trailing_unwired_input_pin_with_closing_extent_is_clean(tmp_path: Path):

    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    fields = dict(_CLEAN)
    fields["I1"] = 900
    doc = _doc(tmp_path, _sm(101, fields))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(f.severity in ("ERROR", "WARN") for f in findings)


def test_invalid_interface_authority_refuses(tmp_path: Path):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    with pytest.raises(ValueError):
        splus_interface_findings(
            doc,
            managed_lock_path=lock,
            interface_search_roots=[str(tmp_path / "install")],
            interface_authority="authored",
        )


def test_corrected_twin_is_clean(tmp_path: Path):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    doc = _doc(tmp_path, _sm(102, _CLEAN))

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
    )

    assert not any(f.severity == "ERROR" for f in findings)
    stats = _rules(findings, SPLUS_INTERFACE_STATS_RULE)
    assert len(stats) == 1
    assert "1 of 1" in stats[0].message


@pytest.mark.parametrize("first, second", [(3, 99), (99, 3)])
def test_duplicate_extent_field_refused_regardless_of_order(
    tmp_path: Path, first: int, second: int
):

    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    lines = [
        "ObjTp=Sm",
        "H=201",
        "SmC=103",
        f"Nm={USP_NAME}",
        "ObjVer=1",
        "n1I=1",
        f"n2I={first}",
        f"n2I={second}",
        "mI=4",
        "n1O=1",
        "mO=1",
        "tO=1",
        "mP=1",
    ]
    block = "[\n" + "\n".join(lines) + "\n]\n"
    doc = _doc(tmp_path, block)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
    )

    malformed = _rules(findings, SPLUS_EXTENT_FIELD_MALFORMED_RULE)
    assert len(malformed) == 1
    assert malformed[0].severity == "ERROR"
    assert "n2I" in malformed[0].message
    assert not _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE)
    assert not _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)


def test_non_integer_extent_field_refused(tmp_path: Path):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    lines = [
        "ObjTp=Sm",
        "H=202",
        "SmC=103",
        f"Nm={USP_NAME}",
        "ObjVer=1",
        "n1I=abc",
        "n2I=3",
        "mI=4",
        "n1O=1",
        "mO=1",
        "tO=1",
        "mP=1",
    ]
    block = "[\n" + "\n".join(lines) + "\n]\n"
    doc = _doc(tmp_path, block)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
    )

    malformed = _rules(findings, SPLUS_EXTENT_FIELD_MALFORMED_RULE)
    assert len(malformed) == 1
    assert malformed[0].severity == "ERROR"
    assert "n1I" in malformed[0].message
    assert "not an integer" in malformed[0].message
    assert not _rules(findings, SPLUS_EXTENT_NOT_CLOSED_RULE)
    assert not _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)


def test_tier_b_findings_are_digest_bound(tmp_path: Path):

    _write_pair(tmp_path / "install")
    lock_doc = _lock()
    lock = _write_lock(tmp_path, lock_doc)
    doc = _doc(tmp_path, _sm(101, _DEFECT))

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        entrypoint_sha256="deadbeef" * 8,
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    usp_sha256 = lock_doc["modules"][0]["usp_sha256"]
    ush_sha256 = lock_doc["modules"][0]["ush_sha256"]
    tier_b_findings = _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert tier_b_findings
    for finding in tier_b_findings:
        assert finding.severity == "ERROR"
        assert usp_sha256 in finding.message
        assert ush_sha256 in finding.message
        assert STEM in finding.message
    stats = _rules(findings, SPLUS_INTERFACE_STATS_RULE)[0]
    assert "deadbeef" in stats.message
    assert INTERFACE_AUTHORITY_OPERATOR_ATTESTED in stats.message


def test_tier_a_findings_carry_no_interface_digest(tmp_path: Path):

    doc = _doc(tmp_path, _sm(101, _DEFECT))

    findings = splus_extent_findings(doc)

    error_findings = [f for f in findings if f.severity == "ERROR"]
    assert error_findings
    for finding in error_findings:
        assert "usp_sha256" not in finding.message
        assert "ush_sha256" not in finding.message
        assert USP_NAME in finding.message


def test_not_locked_is_info(tmp_path: Path):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, {"schema_version": LOCK_SCHEMA_VERSION, "modules": []})
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    unresolved = _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)
    assert any(USH_NOT_LOCKED in f.message for f in unresolved)


def test_lock_missing_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root = tmp_path / "install"
    root.mkdir()
    (root / USP_NAME).write_bytes(USP_BYTES)
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(USH_LOCK_MISSING in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_ush_ambiguous_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root1 = _write_pair(tmp_path / "install1")
    root2 = tmp_path / "install2"
    root2.mkdir()
    (root2 / f"{STEM}.ush").write_bytes(_ush() + b"; different\r\n")
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root1), str(root2)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(USH_LOCK_AMBIGUOUS in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_ush_drift_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root = tmp_path / "install"
    root.mkdir()
    (root / USP_NAME).write_bytes(USP_BYTES)
    (root / f"{STEM}.ush").write_bytes(_ush() + b"; drifted\r\n")
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(USH_LOCK_DRIFT in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_usp_source_drift_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    _write_pair(tmp_path / "install", usp=b"different usp bytes\r\n")
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(
        USH_LOCK_SOURCE_DRIFT in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)
    )


def test_usp_missing_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root = tmp_path / "install"
    root.mkdir()
    (root / f"{STEM}.ush").write_bytes(_ush())
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(USP_MISSING in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_usp_ambiguous_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root1 = tmp_path / "install1"
    root1.mkdir()
    (root1 / USP_NAME).write_bytes(USP_BYTES)
    (root1 / f"{STEM}.ush").write_bytes(_ush())
    root2 = tmp_path / "install2"
    root2.mkdir()
    (root2 / USP_NAME).write_bytes(USP_BYTES + b"more\r\n")
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(root1), str(root2)],
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(USP_AMBIGUOUS in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_suppressed_instance_is_skipped(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root = tmp_path / "install"
    root.mkdir()
    fields = dict(_DEFECT)
    text = _sm(101, fields).replace("]\n", "OpF=0\n]\n")
    doc = _doc(tmp_path, text)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert not _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)
    stats = _rules(findings, SPLUS_INTERFACE_STATS_RULE)[0]
    assert "0 of 0" in stats.message


def test_no_name_instance_is_info(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    root = tmp_path / "install"
    root.mkdir()
    text = "[\nObjTp=Sm\nH=101\nSmC=103\nObjVer=1\n" + "\n".join(
        f"{k}={v}" for k, v in _CLEAN.items()
    ) + "\n]\n"
    doc = _doc(tmp_path, text)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any("no Nm" in f.message for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE))


def test_non_trailing_expandable_cue_is_info(tmp_path: Path):
    root = tmp_path / "install"
    root.mkdir()
    ush_bytes = _ush(non_trailing=True)
    (root / USP_NAME).write_bytes(USP_BYTES)
    (root / f"{STEM}.ush").write_bytes(ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not any(f.severity == "ERROR" for f in findings)
    assert any(
        "non-trailing-expandable-cue" in f.message
        for f in _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)
    )


def test_absent_mp_skips_only_param_check(tmp_path: Path):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    fields = {k: v for k, v in _CLEAN.items() if k != "mP"}
    doc = _doc(tmp_path, _sm(101, fields))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(f.severity == "ERROR" for f in findings)



def test_zero_user_parameter_module_is_clean(tmp_path: Path):

    ush_bytes = _param_ush(0)
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _param_sm(101, mp=1))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(f.severity == "ERROR" for f in findings)


@pytest.mark.parametrize("n_user_params", [0, 1, 2, 20])
def test_fully_materialized_parameter_list_is_clean(tmp_path: Path, n_user_params: int):
    ush_bytes = _param_ush(n_user_params)
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _param_sm(101, mp=n_user_params + 1))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(f.severity == "ERROR" for f in findings)


@pytest.mark.parametrize("n_user_params", [0, 1, 2, 20])
def test_over_declared_parameter_count_still_errors(tmp_path: Path, n_user_params: int):

    ush_bytes = _param_ush(n_user_params)
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _param_sm(101, mp=n_user_params + 2))

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    out_of_range = _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert len(out_of_range) == 1
    assert out_of_range[0].severity == "ERROR"
    assert "mP" in out_of_range[0].message


@pytest.mark.parametrize("n_user_params", [0, 1, 2, 20])
def test_over_declared_parameter_count_is_warn_by_default(
    tmp_path: Path, n_user_params: int
):
    ush_bytes = _param_ush(n_user_params)
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _param_sm(101, mp=n_user_params + 2))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    out_of_range = _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert len(out_of_range) == 1
    assert out_of_range[0].severity == "WARN"


def test_mP_error_message_reports_raw_declared_value(tmp_path: Path):
    ush_bytes = _param_ush(1)
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _param_sm(101, mp=5))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    out_of_range = _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert len(out_of_range) == 1
    message = out_of_range[0].message
    assert "mP=5" in message
    assert "[Reference Name]" in message
    assert "4 user parameter" in message


def test_pin_type_mismatch_fires_for_a_fixed_and_a_materialized_tail_slot(
    tmp_path: Path,
):

    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _pin_type_doc(tmp_path)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    mismatches = _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    assert len(mismatches) == 2
    messages = [f.message for f in mismatches]
    assert any(m.startswith("Sm H=101 pin I2 ") for m in messages)
    assert any(m.startswith("Sm H=101 pin I4 ") for m in messages)
    assert not any("pin O2 " in m for m in messages)

    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)
    assert len(stats) == 1
    assert "2 sm.splus_pin_type_mismatch finding(s)" in stats[0].message
    assert "'unused-slot': 1" in stats[0].message


def test_pin_type_mismatch_is_warn_by_default(tmp_path: Path):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _pin_type_doc(tmp_path)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    mismatches = _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    assert len(mismatches) == 2
    assert all(f.severity == "WARN" for f in mismatches)
    assert not any(f.severity == "ERROR" for f in mismatches)


def test_pin_type_agreeing_program_is_clean(tmp_path: Path):

    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    signals = (
        _sg(10) + _sg(11, sgtp="4") + _sg(12, sgtp="2") + _sg(13, sgtp="2")
        + _sg(14) + _sg(15)
    )
    doc = _doc(tmp_path, _sm(101, _PIN_TYPE_FIELDS), signals)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    assert not any(f.severity in ("ERROR", "WARN") for f in findings)


def test_pin_type_ambiguous_extent_split_refuses_rather_than_compares(tmp_path: Path):

    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    fields = dict(_PIN_TYPE_FIELDS)
    fields["n2I"] = 2
    fields["mI"] = 3
    doc = _doc(tmp_path, _sm(101, fields), _PIN_TYPE_SIGNALS)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    mismatches = _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    assert len(mismatches) == 1
    assert mismatches[0].message.startswith("Sm H=101 pin I2 ")
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'pin-outside-declared-extent': 1" in stats.message


def test_pin_type_malformed_extent_field_refuses_pins_it_cannot_place(tmp_path: Path):

    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    lines = [
        "ObjTp=Sm", "H=101", "SmC=103", f"Nm={USP_NAME}", "ObjVer=1",
        "n1I=1", "n2I=3", "n2I=3", "mI=4", "n1O=1", "mO=2", "tO=2", "mP=1",
        "I1=10", "I2=11", "I3=12", "I4=13", "O1=14", "O2=15",
    ]
    block = "[\n" + "\n".join(lines) + "\n]\n"
    doc = _doc(tmp_path, block, _PIN_TYPE_SIGNALS)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    assert not _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'extent-field-malformed': 3" in stats.message
    assert "'unused-slot': 1" in stats.message


@pytest.mark.parametrize(
    ("ush_bytes", "fields", "signals", "refused"),
    [
        (
            _pin_type_ush(),
            {
                "n1I": 0, "n2I": 3, "mI": 3, "n1O": 1, "mO": 1,
                "tO": 1, "mP": 1, "I1": 11, "I2": 12, "I3": 13,
            },
            _sg(11) + _sg(12, sgtp="2") + _sg(13, sgtp="4"),
            3,
        ),
        (
            _ush(),
            {
                "n1I": 1, "n2I": 2, "mI": 3, "n1O": 1, "mO": 1,
                "tO": 1, "mP": 1, "I1": 10, "I2": 11, "I3": 13,
            },
            _sg(10) + _sg(11) + _sg(13, sgtp="4"),
            3,
        ),
        (
            (
                "[BEGIN]\r\nObjTp=Symbol\r\nName=Output Shift v1\r\n"
                f"SmplCName={USP_NAME}\r\n"
                "InputCue1=Enable\r\nInputSigType1=Digital\r\n"
                "OutputCue1=First\r\nOutputSigType1=Digital\r\n"
                "OutputCue2=Second\r\nOutputSigType2=Digital\r\n"
                "OutputList2Cue1=SerialOut\r\nOutputList2SigType1=Serial\r\n"
                "ParamCue1=[Reference Name]\r\n[END]\r\n"
            ).encode("ascii"),
            {
                "n1I": 1, "n2I": 0, "mI": 1, "n1O": 1, "mO": 2,
                "tO": 2, "mP": 1, "O1": 10, "O2": 11,
            },
            _sg(10) + _sg(11),
            2,
        ),
    ],
    ids=("input-first-list", "input-second-list-owner-drift", "output-first-list"),
)
@pytest.mark.parametrize("authority", ["pairing-only", INTERFACE_AUTHORITY_OPERATOR_ATTESTED])
def test_range_invalid_boundary_refuses_the_entire_direction_under_both_authorities(
    tmp_path: Path,
    ush_bytes: bytes,
    fields: dict[str, int],
    signals: str,
    refused: int,
    authority: str,
):
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _doc(tmp_path, _sm(101, fields), signals)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=authority,
    )

    assert _rules(findings, SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE)
    assert not _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert f"'extent-out-of-range': {refused}" in stats.message


def test_zero_materialized_expandable_tail_cannot_ground_a_mismatch(tmp_path: Path):
    ush_bytes = (
        "[BEGIN]\r\nObjTp=Symbol\r\nName=Zero Tail v1\r\n"
        f"SmplCName={USP_NAME}\r\n"
        "InputCue1=Enable\r\nInputSigType1=Digital\r\n"
        "InputList2Cue1=AnalogTail[#]\r\nInputList2SigType1=Analog\r\n"
        "MaxVariableInputsList2=2\r\n"
        "OutputCue1=Result\r\nOutputSigType1=Digital\r\n"
        "ParamCue1=[Reference Name]\r\n[END]\r\n"
    ).encode("ascii")
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    fields = {
        "n1I": 1, "n2I": 0, "mI": 1, "n1O": 1, "mO": 1,
        "tO": 1, "mP": 1, "I1": 10, "I2": 11,
    }
    doc = _doc(tmp_path, _sm(101, fields), _sg(10) + _sg(11))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'pin-outside-declared-extent': 1" in stats.message


def test_unwired_pin_is_not_compared(tmp_path: Path):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    fields = {key: value for key, value in _PIN_TYPE_FIELDS.items() if key != "I2"}
    doc = _doc(tmp_path, _sm(101, fields), _PIN_TYPE_SIGNALS)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    mismatches = _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    assert len(mismatches) == 1
    assert mismatches[0].message.startswith("Sm H=101 pin I4 ")


def test_unknown_interface_type_is_refused_not_compared(tmp_path: Path):
    ush_bytes = _pin_type_ush().replace(b"InputList2SigType1=Serial\r\n", b"")
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _pin_type_doc(tmp_path)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(
        "pin I2 " in finding.message
        for finding in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    )
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'interface-type-unknown': 1" in stats.message


def test_pin_past_a_nonexpandable_interface_list_is_refused(tmp_path: Path):
    ush_bytes = _pin_type_ush().replace(b"AnalogTail[#]", b"AnalogTail")
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _pin_type_doc(tmp_path)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(
        "pin I4 " in finding.message
        for finding in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    )
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'pin-outside-interface-list': 1" in stats.message


def test_output_pin_type_mismatch_uses_the_output_split(tmp_path: Path):
    ush_bytes = _pin_type_ush().replace(
        b"OutputList2Cue1=[~UNUSED~]\r\nOutputList2SigType1=Digital",
        b"OutputList2Cue1=SerialOut\r\nOutputList2SigType1=Serial",
    )
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    doc = _pin_type_doc(tmp_path)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert any(
        finding.message.startswith("Sm H=101 pin O2 ")
        for finding in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    )


def test_duplicate_pin_binding_is_refused_not_compared(tmp_path: Path):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    block = _sm(101, _PIN_TYPE_FIELDS).replace("]\n", "I2=12\n]\n")
    doc = _doc(tmp_path, block, _PIN_TYPE_SIGNALS)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(
        "pin I2 " in finding.message
        for finding in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    )
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'pin-binding-ambiguous': 1" in stats.message


@pytest.mark.parametrize(
    "ambiguous_signal",
    [
        _sg(11) + _sg(11, sgtp="4"),
        "[\nObjTp=Sg\nH=11\nSgTp=4\nSgTp=2\n]\n",
    ],
    ids=("duplicate-handle", "duplicate-type-field"),
)
def test_ambiguous_signal_declaration_is_refused_not_compared(
    tmp_path: Path, ambiguous_signal: str
):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    signals = (
        _sg(10) + ambiguous_signal + _sg(12, sgtp="2") + _sg(13, sgtp="4")
        + _sg(14) + _sg(15)
    )
    doc = _doc(tmp_path, _sm(101, _PIN_TYPE_FIELDS), signals)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path / "install")]
    )

    assert not any(
        "pin I2 " in finding.message
        for finding in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    )
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'signal-type-ambiguous': 1" in stats.message


def test_pin_type_missing_signal_is_refused_not_compared(tmp_path: Path):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    fields = dict(_PIN_TYPE_FIELDS)
    fields["I2"] = 999
    doc = _doc(tmp_path, _sm(101, fields), _PIN_TYPE_SIGNALS)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    assert not any("I2" in f.message for f in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE))
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'missing-signal': 1" in stats.message


def test_pin_type_unrecognized_sgtp_is_refused_not_compared(tmp_path: Path):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    signals = (
        _sg(10) + _sg(11, sgtp="99") + _sg(12, sgtp="2") + _sg(13, sgtp="4")
        + _sg(14) + _sg(15)
    )
    doc = _doc(tmp_path, _sm(101, _PIN_TYPE_FIELDS), signals)

    findings = splus_interface_findings(
        doc,
        managed_lock_path=lock,
        interface_search_roots=[str(tmp_path / "install")],
        interface_authority=INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
    )

    assert not any("I2" in f.message for f in _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE))
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)[0]
    assert "'signal-type-unknown': 1" in stats.message


def test_pin_type_unresolved_interface_yields_no_pin_type_findings_at_all(
    tmp_path: Path,
):

    root = tmp_path / "install"
    root.mkdir()
    lock = _write_lock(tmp_path, _lock())
    doc = _pin_type_doc(tmp_path)

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(root)]
    )

    assert not _rules(findings, SPLUS_PIN_TYPE_MISMATCH_RULE)
    stats = _rules(findings, SPLUS_PIN_TYPE_STATS_RULE)
    assert len(stats) == 1
    assert "0 wired pin(s)" in stats[0].message
    assert _rules(findings, SPLUS_INTERFACE_UNRESOLVED_RULE)


def test_managed_lock_unreadable_is_info(tmp_path: Path):
    lock = tmp_path / "missing-lock.json"
    doc = _doc(tmp_path, _sm(101, _CLEAN))

    findings = splus_interface_findings(
        doc, managed_lock_path=lock, interface_search_roots=[str(tmp_path)]
    )

    assert len(findings) == 1
    assert findings[0].severity == "INFO"


def test_cli_paired_flags_required(tmp_path: Path, capsys):
    lock = _write_lock(tmp_path, _lock())
    doc_path = tmp_path / "Program.smw"
    doc_path.write_text("[\nObjTp=Hd\nVersion=1\n]\n")
    with pytest.raises(SystemExit):
        main([str(doc_path), "--managed-lock", str(lock)])


def test_cli_reports_splus_findings(tmp_path: Path, capsys):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    text = "[\nObjTp=Hd\nVersion=1\n]\n" + _sm(101, _DEFECT)
    doc_path = tmp_path / "Program.smw"
    doc_path.write_text(text)

    rc = main([
        str(doc_path),
        "--managed-lock", str(lock),
        "--interface-search-root", str(tmp_path / "install"),
        "--json",
    ])

    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert any(f["rule"] == SPLUS_EXTENT_FIELD_UNMODELED_RULE for f in out)


def test_cli_tier_a_runs_without_any_splus_flag(tmp_path: Path, capsys):
    text = "[\nObjTp=Hd\nVersion=1\n]\n" + _sm(101, _DEFECT)
    doc_path = tmp_path / "Program.smw"
    doc_path.write_text(text)

    rc = main([str(doc_path), "--json"])

    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert any(f["rule"] == SPLUS_EXTENT_FIELD_UNMODELED_RULE for f in out)
    assert not any(f["rule"] == SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE for f in out)


def test_cli_interface_authority_requires_managed_lock(tmp_path: Path):
    doc_path = tmp_path / "Program.smw"
    doc_path.write_text("[\nObjTp=Hd\nVersion=1\n]\n")

    with pytest.raises(SystemExit):
        main([str(doc_path), "--interface-authority", INTERFACE_AUTHORITY_OPERATOR_ATTESTED])


def test_cli_invalid_interface_authority_choice_rejected(tmp_path: Path):
    lock = _write_lock(tmp_path, _lock())
    doc_path = tmp_path / "Program.smw"
    doc_path.write_text("[\nObjTp=Hd\nVersion=1\n]\n")

    with pytest.raises(SystemExit):
        main([
            str(doc_path),
            "--managed-lock", str(lock),
            "--interface-search-root", str(tmp_path),
            "--interface-authority", "authored",
        ])


def test_cli_interface_authority_elevates_range_finding_to_error(tmp_path: Path, capsys):
    _write_pair(tmp_path / "install")
    lock = _write_lock(tmp_path, _lock())
    text = "[\nObjTp=Hd\nVersion=1\n]\n" + _sm(101, _DEFECT)
    doc_path = tmp_path / "Program.smw"
    doc_path.write_text(text)

    rc_default = main([
        str(doc_path),
        "--managed-lock", str(lock),
        "--interface-search-root", str(tmp_path / "install"),
        "--json",
    ])
    assert rc_default == 1
    default_out = json.loads(capsys.readouterr().out)
    assert all(
        f["severity"] != "ERROR"
        for f in default_out
        if f["rule"] == SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE
    )

    rc_attested = main([
        str(doc_path),
        "--managed-lock", str(lock),
        "--interface-search-root", str(tmp_path / "install"),
        "--interface-authority", INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
        "--json",
    ])
    assert rc_attested == 1
    attested_out = json.loads(capsys.readouterr().out)
    assert any(
        f["rule"] == SPLUS_LIST_EXTENT_OUT_OF_RANGE_RULE and f["severity"] == "ERROR"
        for f in attested_out
    )


def test_cli_reports_pin_type_mismatch_with_the_shared_authority_gate(
    tmp_path: Path, capsys
):
    ush_bytes = _pin_type_ush()
    _write_pair(tmp_path / "install", ush=ush_bytes)
    lock = _write_lock(tmp_path, _lock(ush=ush_bytes))
    program_path = tmp_path / "Program.smw"
    program_path.write_text(
        "[\nObjTp=Hd\nVersion=1\n]\n"
        + _sm(101, _PIN_TYPE_FIELDS)
        + _PIN_TYPE_SIGNALS
    )
    base_args = [
        str(program_path),
        "--managed-lock", str(lock),
        "--interface-search-root", str(tmp_path / "install"),
        "--json",
    ]

    assert main(base_args) == 0
    default_findings = json.loads(capsys.readouterr().out)
    default_mismatches = [
        finding
        for finding in default_findings
        if finding["rule"] == SPLUS_PIN_TYPE_MISMATCH_RULE
    ]
    assert default_mismatches
    assert all(finding["severity"] == "WARN" for finding in default_mismatches)

    assert main(
        base_args[:-1]
        + [
            "--interface-authority",
            INTERFACE_AUTHORITY_OPERATOR_ATTESTED,
            "--json",
        ]
    ) == 1
    attested_findings = json.loads(capsys.readouterr().out)
    assert any(
        finding["rule"] == SPLUS_PIN_TYPE_MISMATCH_RULE
        and finding["severity"] == "ERROR"
        for finding in attested_findings
    )
