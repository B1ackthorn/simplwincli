"""All fixtures are synthetic clean-room CFG text."""

from __future__ import annotations

import pytest

from simpl_compiler.dataset.cfg import CfgFramingError, CfgLimits, parse_cfg
from simpl_compiler.dataset.method_lang import VocabularyCensus
from simpl_compiler.dataset.methods import (
    CONTROL_BOOL,
    CONTROL_INT,
    CONTROL_STRING,
    ControlConfigError,
    ControlDocument,
    ControlSchema,
    MethodTableError,
    MethodTableSchema,
    build_method_table,
    control_value_type,
    global_selector_digest,
)
from simpl_compiler.dataset.snapshot import (
    INS_G6_ROLE,
    OUTS_G6_ROLE,
    PARM_G6_ROLE,
)


def _table_source(methods: int, *, declared: int | None = None) -> bytes:
    declared = methods if declared is None else declared
    body = b"".join(
        b"[BEGIN]\r\nLead\r\nAlpha.Beta = Head(%d)\r\n[END]\r\n" % (index + 1)
        for index in range(methods)
    )
    return (
        b"[General]\r\nNumMethods=%d\r\nVersion=7\r\n" % declared
    ) + body


def _table(role: str, methods: int, *, declared: int | None = None):
    document = parse_cfg(_table_source(methods, declared=declared))
    return build_method_table(role, document, census=VocabularyCensus())


def test_declared_count_must_equal_parsed_count() -> None:
    table = _table(PARM_G6_ROLE, 3)

    assert table.declared_count == 3
    assert len(table.methods) == 3
    assert table.version == 7
    assert table.statement_count == 3
    assert table.directive_count == 3
    assert table.method_range == (1, 3)
    assert len(table.shape_digest()) == 64
    identity = table.identity()
    assert identity["declared_methods"] == identity["parsed_methods"] == 3

    with pytest.raises(MethodTableError, match="frames"):
        _table(PARM_G6_ROLE, 3, declared=4)


def test_shape_digest_changes_with_structure_not_spelling() -> None:
    one = _table(PARM_G6_ROLE, 2).shape_digest()
    other = _table(PARM_G6_ROLE, 3).shape_digest()

    assert one != other
    renamed = build_method_table(
        PARM_G6_ROLE,
        parse_cfg(
            b"[General]\r\nNumMethods=2\r\nVersion=7\r\n"
            b"[BEGIN]\r\nLead\r\nGamma.Delta = Other(1)\r\n[END]\r\n"
            b"[BEGIN]\r\nLead\r\nGamma.Delta = Other(2)\r\n[END]\r\n"
        ),
        census=VocabularyCensus(),
    )
    assert renamed.shape_digest() == one


def test_a_table_must_declare_exactly_one_version_count_section() -> None:
    with pytest.raises(MethodTableError, match="sections"):
        build_method_table(
            PARM_G6_ROLE,
            parse_cfg(b"[General]\r\nNumMethods=0\r\nVersion=1\r\n[Extra]\r\n"),
            census=VocabularyCensus(),
        )
    with pytest.raises(MethodTableError, match="General"):
        build_method_table(
            PARM_G6_ROLE,
            parse_cfg(b"[Other]\r\nNumMethods=0\r\nVersion=1\r\n"),
            census=VocabularyCensus(),
        )


@pytest.mark.parametrize(
    "header",
    [
        b"[General]\r\nVersion=1\r\n",
        b"[General]\r\nNumMethods=1\r\n",
        b"[General]\r\nNumMethods=x\r\nVersion=1\r\n",
        b"[General]\r\nNumMethods=-1\r\nVersion=1\r\n",
    ],
)
def test_strict_version_and_count_handling(header: bytes) -> None:
    with pytest.raises(MethodTableError):
        build_method_table(
            PARM_G6_ROLE, parse_cfg(header), census=VocabularyCensus()
        )


def test_alternate_schema_spellings_are_honoured() -> None:
    table = build_method_table(
        PARM_G6_ROLE,
        parse_cfg(b"[Head]\r\nCount=0\r\nRev=2\r\n"),
        schema=MethodTableSchema(section="Head", count_key="Count", version_key="Rev"),
        census=VocabularyCensus(),
    )

    assert table.version == 2
    assert table.methods == ()


CONTROL = (
    b"[VERSION]\r\nVersion=22\r\n"
    b"[Empty]\r\n"
    b"[Middle]\r\nCount=3\r\nFlag=FALSE\r\nPath=\\some\\place\r\n"
    b"[LGCMCVTBIN]\r\n"
    b"TrilistReg=1\r\nTrilistNoReg=2\r\nTrilistVarReg=3\r\n"
    b"TrilistVarNoReg=4\r\nNotTrilistReg=5\r\nNotTrilistNoReg=6\r\n"
    b"Switch=True\r\nLabel=Some Name\r\n"
    b"[Tail]\r\nExtra=1\r\n"
)


def _control(source: bytes = CONTROL) -> ControlDocument:
    return ControlDocument(parse_cfg(source, limits=CfgLimits(max_sections=5)))


def test_control_types_are_counted_and_strings_discarded() -> None:
    control = _control()

    assert control.version() == 22
    assert dict(control.value_type_counts) == {
        CONTROL_INT: 9,
        CONTROL_BOOL: 2,
        CONTROL_STRING: 2,
    }
    assert len(control.global_method_selectors) == 6
    report = control.report(
        {
            INS_G6_ROLE: _table(INS_G6_ROLE, 2),
            OUTS_G6_ROLE: _table(OUTS_G6_ROLE, 3),
            PARM_G6_ROLE: _table(PARM_G6_ROLE, 6),
        }
    )
    assert report["target_generation_resolved"] is False
    assert report["generation6_structural_fit"] == {
        INS_G6_ROLE: False,
        OUTS_G6_ROLE: False,
        PARM_G6_ROLE: True,
    }
    assert report["empty_sections"] == 1
    assert report["global_method_selectors_sha256"] == control.global_selector_sha256
    assert len(control.global_selector_sha256) == 64
    flattened = repr(report)
    for leaked in ("some", "place", "Some Name"):
        assert leaked not in flattened
    assert not hasattr(control, "_strings")


def test_global_selector_digest_pins_identity_and_value() -> None:
    baseline = global_selector_digest({"SyntheticAlpha": 1, "SyntheticBeta": 2})

    assert baseline == global_selector_digest(
        {"SyntheticAlpha": 1, "SyntheticBeta": 2}
    )
    assert baseline != global_selector_digest(
        {"SyntheticAlpha": 9, "SyntheticBeta": 2}
    )
    assert baseline != global_selector_digest({"SyntheticAlpha": 1})
    assert baseline != global_selector_digest(
        {"SyntheticAlpha": 1, "SyntheticBeta": 2, "SyntheticGamma": 3}
    )
    assert baseline != global_selector_digest(
        {"SyntheticAlphaRenamed": 1, "SyntheticBeta": 2}
    )


MARKER = b"C:\\Users\\someone\\SecretProjectMarker"


def test_control_string_values_never_enter_exception_text() -> None:
    marked = CONTROL.replace(b"Path=\\some\\place", b"Path=" + MARKER)
    control = _control(marked)
    report = control.report(
        {
            INS_G6_ROLE: _table(INS_G6_ROLE, 2),
            OUTS_G6_ROLE: _table(OUTS_G6_ROLE, 3),
            PARM_G6_ROLE: _table(PARM_G6_ROLE, 6),
        }
    )
    assert MARKER.decode() not in repr(report)

    unclassifiable = marked.replace(b"[Tail]\r\nExtra=1\r\n", MARKER + b"\r\n")
    with pytest.raises(CfgFramingError) as parse_excinfo:
        parse_cfg(unclassifiable, limits=CfgLimits(max_sections=5))
    assert MARKER.decode() not in str(parse_excinfo.value)

    wrong_type = marked.replace(b"TrilistReg=1\r\n", b"TrilistReg=" + MARKER + b"\r\n")
    with pytest.raises(ControlConfigError) as type_excinfo:
        _control(wrong_type)
    assert MARKER.decode() not in str(type_excinfo.value)
    assert "TrilistReg" in str(type_excinfo.value)

    missing_selector = marked.replace(b"NotTrilistNoReg=6\r\n", b"")
    with pytest.raises(ControlConfigError) as count_excinfo:
        _control(missing_selector)
    assert MARKER.decode() not in str(count_excinfo.value)

    with pytest.raises(ControlConfigError) as fit_excinfo:
        control.structural_fit({INS_G6_ROLE: _table(INS_G6_ROLE, 2)})
    assert MARKER.decode() not in str(fit_excinfo.value)


def test_control_document_selector_digest_changes_with_a_changed_selector() -> None:
    control = _control()
    changed = _control(CONTROL.replace(b"TrilistReg=1\r\n", b"TrilistReg=9\r\n"))

    assert control.global_selector_sha256 != changed.global_selector_sha256


def test_control_value_typing_is_closed() -> None:
    assert control_value_type("-12") == CONTROL_INT
    assert control_value_type("TRUE") == CONTROL_BOOL
    assert control_value_type("false") == CONTROL_BOOL
    assert control_value_type("\\host\\dir") == CONTROL_STRING
    assert control_value_type("12345678901") == CONTROL_STRING


def test_control_refuses_methods_wrong_section_count_and_missing_selectors() -> None:
    with pytest.raises(ControlConfigError, match="no methods"):
        ControlDocument(
            parse_cfg(CONTROL + b"[BEGIN]\r\n[END]\r\n", limits=CfgLimits(max_sections=5))
        )
    with pytest.raises(ControlConfigError, match="sections"):
        ControlDocument(parse_cfg(b"[VERSION]\r\nVersion=1\r\n"))
    without = CONTROL.replace(b"NotTrilistNoReg=6\r\n", b"")
    with pytest.raises(ControlConfigError, match="global method selectors"):
        ControlDocument(parse_cfg(without, limits=CfgLimits(max_sections=5)))


def test_control_refuses_a_non_integer_global_selector() -> None:
    broken = CONTROL.replace(b"TrilistReg=1\r\n", b"TrilistReg=NotANumber\r\n")
    with pytest.raises(ControlConfigError, match="not an integer"):
        _control(broken)


def test_control_schema_rejects_repeated_or_empty_keys() -> None:
    with pytest.raises(ControlConfigError):
        ControlSchema(global_method_keys=("A", "A"))
    with pytest.raises(ControlConfigError):
        ControlSchema(global_method_keys=())
