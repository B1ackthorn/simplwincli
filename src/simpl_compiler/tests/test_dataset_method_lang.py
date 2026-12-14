"""Every token here is synthetic; the real release vocabulary is never committed."""

from __future__ import annotations

import pytest

from simpl_compiler.dataset.cfg import CfgBodyLine, CfgLimits, CfgMethodBlock
from simpl_compiler.dataset.method_lang import (
    BARE_NAME_CLASS,
    Binary,
    CALL_HEAD_CLASS,
    Call,
    DECIMAL_FORM,
    DIRECTIVE_CLASS,
    Group,
    HEXADECIMAL_FORM,
    Literal,
    LoopContextProfile,
    LoopIndex,
    MODE_CLASS,
    MethodLanguageError,
    MethodVocabularyError,
    Name,
    QUALIFIER_CLASS,
    TARGET_CLASS,
    Unary,
    VOCABULARY_CLASSES,
    VocabularyCensus,
    VocabularyClass,
    VocabularyProfile,
    class_digest,
    parse_expression,
    parse_method,
    parse_statement,
    qualifier_tuple_digest,
    statement_depth,
    verify_loop_context,
)


def _census() -> VocabularyCensus:
    return VocabularyCensus()


def _statement(text: str, line: int = 1, **kwargs):
    return parse_statement(text, line, census=_census(), **kwargs)


def test_target_mode_qualifiers_and_value() -> None:
    statement = _statement("Alpha.Beta.Range:3.Slot:Index(2) = Value(7)")

    assert statement.target == "Alpha"
    assert statement.mode == "Beta"
    assert [qualifier.name for qualifier in statement.qualifiers] == ["Range", "Slot"]
    assert statement.qualifiers[0].value == Literal(3, DECIMAL_FORM)
    assert isinstance(statement.qualifiers[1].value, Call)
    assert statement.value == Call("Value", Literal(7, DECIMAL_FORM))
    assert statement.line == 1


def test_target_is_optional_but_mode_is_not() -> None:
    statement = _statement("Beta.Range:1.Slot:2 = 9")

    assert statement.target is None
    assert statement.mode == "Beta"
    assert len(statement.qualifiers) == 2


def test_padded_and_unpadded_equals_agree() -> None:
    assert _statement("Alpha.Beta=1").value == _statement("Alpha.Beta  =  1").value


def test_one_to_four_components_only() -> None:
    assert _statement("Beta = 1").target is None
    with pytest.raises(MethodLanguageError, match="left components"):
        _statement("A.B.C:1.D:2.E:3 = 1")
    assert _statement("A.B.C:1 = 1").target == "A"
    with pytest.raises(MethodLanguageError, match="no insertion mode"):
        _statement("Range:1.Slot:2 = 1")
    # Three plain head components leave no room for a mode after a target.
    with pytest.raises(MethodLanguageError):
        _statement("A.B.C = 1")


def test_qualifiers_must_be_trailing() -> None:
    with pytest.raises(MethodLanguageError, match="after a qualifier"):
        _statement("Alpha.Range:1.Beta = 1")


def test_literals_operators_precedence_and_grouping() -> None:
    census = _census()
    expression = parse_expression("1+2*3", label="e", census=census)
    assert expression == Binary(
        "+",
        Literal(1, DECIMAL_FORM),
        Binary("*", Literal(2, DECIMAL_FORM), Literal(3, DECIMAL_FORM)),
    )
    assert parse_expression("(1+2)*3", label="e", census=census) == Binary(
        "*",
        Group(Binary("+", Literal(1, DECIMAL_FORM), Literal(2, DECIMAL_FORM))),
        Literal(3, DECIMAL_FORM),
    )
    assert parse_expression("-4", label="e", census=census) == Unary(
        "-", Literal(4, DECIMAL_FORM)
    )
    assert parse_expression("0xFF", label="e", census=census) == Literal(
        255, HEXADECIMAL_FORM
    )
    assert parse_expression("Bare", label="e", census=census) == Name("Bare")
    assert parse_expression("Head(9)", label="e", census=census) == Call(
        "Head", Literal(9, DECIMAL_FORM)
    )
    profile = census.profile()
    assert profile.operator_kinds["binary+"] == 2
    assert profile.operator_kinds["unary-"] == 1
    assert profile.literal_forms[HEXADECIMAL_FORM] == 1


def test_loop_index_requires_a_range_qualifier() -> None:
    statement = _statement("Alpha.Beta.Range:4 = Value(%Loop+1)")
    assert isinstance(statement.value, Call)
    assert isinstance(statement.value.argument, Binary)
    assert statement.value.argument.left == LoopIndex("Loop")
    with pytest.raises(MethodLanguageError, match="no range qualifier"):
        _statement("Alpha.Beta = Value(%Loop)")


def test_loop_index_inside_a_qualifier_expression_is_rejected() -> None:
    with pytest.raises(MethodLanguageError, match="not permitted"):
        _statement("Alpha.Beta.Range:%Loop = Value(1)")
    with pytest.raises(MethodLanguageError, match="not permitted"):
        _statement("Alpha.Beta.Range:1.Slot:Head(%Loop) = Value(1)")


def test_loop_context_profile_pins_the_exact_synthetic_accepted_pair() -> None:
    census = _census()
    parse_statement(
        "Alpha.Beta.Range:1.Slot:2 = Value(%Loop)", 1, census=census
    )
    profile = census.loop_context_profile()

    assert profile.statement_count == 1
    assert profile.loop_occurrence_count == 1
    assert profile.qualifier_count == 2
    assert profile.qualifier_tuple_sha256 == qualifier_tuple_digest(("Range", "Slot"))
    assert profile.loop_in_qualifier_uses == 0


def test_loop_context_profile_differs_for_one_arbitrary_non_range_qualifier() -> None:
    census = _census()
    parse_statement("Alpha.Beta.Slot:2 = Value(%Loop)", 1, census=census)
    profile = census.loop_context_profile()

    accepted = qualifier_tuple_digest(("Range", "Slot"))
    assert profile.qualifier_count == 1
    assert profile.qualifier_tuple_sha256 != accepted
    with pytest.raises(MethodVocabularyError, match="qualifier count drift"):
        verify_loop_context(
            profile,
            LoopContextProfile(
                statement_count=1,
                loop_occurrence_count=1,
                qualifier_count=2,
                qualifier_tuple_sha256=accepted,
                loop_in_qualifier_uses=0,
            ),
        )


def test_loop_context_profile_differs_for_two_qualifiers_one_substituted() -> None:
    census = _census()
    parse_statement(
        "Alpha.Beta.Range:1.Other:2 = Value(%Loop)", 1, census=census
    )
    profile = census.loop_context_profile()

    expected = LoopContextProfile(
        statement_count=1,
        loop_occurrence_count=1,
        qualifier_count=2,
        qualifier_tuple_sha256=qualifier_tuple_digest(("Range", "Slot")),
        loop_in_qualifier_uses=0,
    )
    assert profile.qualifier_count == expected.qualifier_count
    with pytest.raises(MethodVocabularyError, match="qualifier digest drift"):
        verify_loop_context(profile, expected)


def test_loop_context_profile_rejects_heterogeneous_qualifier_context() -> None:
    census = _census()
    parse_statement("Alpha.Beta.Range:1.Slot:2 = Value(%Loop)", 1, census=census)
    parse_statement("Alpha.Beta.Slot:1 = Value(%Loop)", 2, census=census)

    with pytest.raises(MethodVocabularyError, match="do not share one ordered"):
        census.loop_context_profile()


def test_loop_context_profile_drift_is_reported_per_field() -> None:
    base = LoopContextProfile(
        statement_count=127,
        loop_occurrence_count=127,
        qualifier_count=2,
        qualifier_tuple_sha256=qualifier_tuple_digest(("Range", "Slot")),
        loop_in_qualifier_uses=0,
    )
    verify_loop_context(base, base)

    with pytest.raises(MethodVocabularyError, match="statement count drift"):
        verify_loop_context(
            LoopContextProfile(126, 127, 2, base.qualifier_tuple_sha256, 0), base
        )
    with pytest.raises(MethodVocabularyError, match="occurrence count drift"):
        verify_loop_context(
            LoopContextProfile(127, 128, 2, base.qualifier_tuple_sha256, 0), base
        )
    with pytest.raises(MethodVocabularyError, match="qualifier count drift"):
        verify_loop_context(
            LoopContextProfile(127, 127, 1, base.qualifier_tuple_sha256, 0), base
        )
    with pytest.raises(MethodVocabularyError, match="qualifier digest drift"):
        verify_loop_context(
            LoopContextProfile(127, 127, 2, qualifier_tuple_digest(("Other",)), 0),
            base,
        )
    with pytest.raises(MethodVocabularyError, match="qualifier-use count drift"):
        verify_loop_context(
            LoopContextProfile(127, 127, 2, base.qualifier_tuple_sha256, 1), base
        )


def test_loop_context_profile_validates_its_own_fields() -> None:
    with pytest.raises(MethodVocabularyError):
        LoopContextProfile(-1, 0, 0, "a" * 64, 0)
    with pytest.raises(MethodVocabularyError):
        LoopContextProfile(0, 0, 0, "short", 0)


@pytest.mark.parametrize(
    "source",
    [
        "Head(1,2)",
        "Head(1, 2)",
        "1,2",
        "Head(1",
        "(1",
        "1)",
        "1 & 2",
        "1 ** 2",
        "Head()",
        "%",
        "",
    ],
)
def test_malformed_expressions_fail(source: str) -> None:
    with pytest.raises(MethodLanguageError):
        parse_expression(source, label="e", census=_census())


def test_expression_depth_is_bounded() -> None:
    assert statement_depth(_statement("A.B = Head(Inner(1))")) == 2
    assert statement_depth(_statement("A.B = (1+2)*3")) == 1
    with pytest.raises(MethodLanguageError, match="expression depth"):
        _statement("A.B = Head(Inner(Deep(1)))")
    with pytest.raises(MethodLanguageError, match="expression depth"):
        _statement("A.B = ((1))", limits=CfgLimits(max_expression_depth=1))


def test_oversized_tokens_fail() -> None:
    with pytest.raises(MethodLanguageError):
        parse_expression("A" * 65, label="e", census=_census())
    with pytest.raises(MethodLanguageError):
        parse_expression("1" * 11, label="e", census=_census())
    with pytest.raises(MethodLanguageError):
        parse_expression("+".join(["1"] * 40), label="e", census=_census())


def _block(*lines: str) -> CfgMethodBlock:
    return CfgMethodBlock(
        index=0,
        begin_line=1,
        end_line=len(lines) + 2,
        body=tuple(
            CfgBodyLine(text=text, line=index + 2) for index, text in enumerate(lines)
        ),
    )


def test_directive_must_be_the_first_body_line() -> None:
    census = _census()
    method = parse_method(_block("Directive", "A.B = 1", "A.B = 2"), census=census)

    assert method.directive is not None
    assert method.directive.name == "Directive"
    assert len(method.statements) == 2
    assert method.statements[0].value != method.statements[1].value
    with pytest.raises(MethodLanguageError, match="first body line"):
        parse_method(_block("A.B = 1", "Directive"), census=_census())


def test_empty_method_parses_and_stays_empty() -> None:
    method = parse_method(_block(), census=_census())

    assert method.empty is True
    assert method.directive is None


def test_vocabulary_census_classifies_by_position() -> None:
    census = _census()
    parse_method(
        _block("Directive", "Alpha.Beta.Range:1 = Head(Shared)", "Shared.Beta = 2"),
        census=census,
    )
    profile = census.profile()

    assert profile.classes[TARGET_CLASS].distinct == 2
    assert profile.classes[MODE_CLASS].distinct == 1
    assert profile.classes[QUALIFIER_CLASS].distinct == 1
    assert profile.classes[CALL_HEAD_CLASS].distinct == 1
    assert profile.classes[BARE_NAME_CLASS].distinct == 1
    assert profile.classes[DIRECTIVE_CLASS].distinct == 1
    assert profile.token_memberships == 7
    # "Shared" is a target and a bare name: seven memberships, six spellings.
    assert census.distinct_spellings() == 6
    assert profile.classes[TARGET_CLASS].sha256 == class_digest(
        TARGET_CLASS, ["Alpha", "Shared"]
    )


def test_injected_profile_rejects_a_replaced_or_added_token() -> None:
    def census_for(*lines: str) -> VocabularyCensus:
        census = _census()
        parse_method(_block(*lines), census=census)
        return census

    expected = census_for("Alpha.Beta = Head(1)").profile()
    census_for("Alpha.Beta = Head(1)").verify(expected)

    with pytest.raises(MethodVocabularyError, match="digest drift"):
        census_for("Alpha.Gamma = Head(1)").verify(expected)
    with pytest.raises(MethodVocabularyError, match="spellings"):
        census_for("Alpha.Beta = Head(1)", "Other.Beta = Head(2)").verify(expected)
    with pytest.raises(MethodVocabularyError, match="occurrences"):
        census_for("Alpha.Beta = Head(1)", "Alpha.Beta = Head(2)").verify(expected)


def test_profile_rejects_a_reclassified_spelling() -> None:
    assert class_digest(TARGET_CLASS, ["X"]) != class_digest(MODE_CLASS, ["X"])
    with pytest.raises(MethodVocabularyError):
        class_digest("not-a-class", ["X"])
    with pytest.raises(MethodVocabularyError):
        VocabularyClass(name=TARGET_CLASS, distinct=1, occurrences=1, sha256="short")
    with pytest.raises(MethodVocabularyError):
        VocabularyClass(name=TARGET_CLASS, distinct=-1, occurrences=1, sha256="a" * 64)


def test_profile_requires_every_class_and_known_domains() -> None:
    complete = {
        name: VocabularyClass(name=name, distinct=0, occurrences=0, sha256="a" * 64)
        for name in VOCABULARY_CLASSES
    }
    VocabularyProfile(classes=complete, literal_forms={}, operator_kinds={}, loop_index_uses=0)
    with pytest.raises(MethodVocabularyError, match="every vocabulary class"):
        VocabularyProfile(
            classes={TARGET_CLASS: complete[TARGET_CLASS]},
            literal_forms={},
            operator_kinds={},
            loop_index_uses=0,
        )
    with pytest.raises(MethodVocabularyError, match="literal form"):
        VocabularyProfile(
            classes=complete,
            literal_forms={"octal": 1},
            operator_kinds={},
            loop_index_uses=0,
        )
    with pytest.raises(MethodVocabularyError, match="operator kind"):
        VocabularyProfile(
            classes=complete,
            literal_forms={},
            operator_kinds={"binary%": 1},
            loop_index_uses=0,
        )


def test_loop_and_literal_census_drift_is_reported() -> None:
    census = _census()
    parse_method(_block("A.B.R:1 = Head(%L)"), census=census)
    expected = census.profile()

    other = _census()
    parse_method(_block("A.B.R:1 = Head(1)"), census=other)
    with pytest.raises(MethodVocabularyError):
        other.verify(expected)


def test_no_module_level_dynamic_evaluation_is_used() -> None:
    from simpl_compiler.dataset import method_lang

    source = open(method_lang.__file__, encoding="utf-8").read()
    for forbidden in ("eval(", "exec(", "import ast", "__import__", "importlib"):
        assert forbidden not in source
