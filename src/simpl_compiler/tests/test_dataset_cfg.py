"""Every input here is synthetic clean-room text; no licensed byte, spelling or method body appears."""

from __future__ import annotations

from hashlib import sha256

import pytest

from simpl_compiler.dataset.cfg import (
    DEFAULT_CFG_LIMITS,
    CfgDecodeError,
    CfgDocumentationEntry,
    CfgDocumentationPolicy,
    CfgError,
    CfgFramingError,
    CfgLimits,
    CfgResourceLimitError,
    DOC_ANOMALY_BANNER,
    DOC_ANOMALY_FREE_TEXT,
    anomaly_digest,
    documentation_report,
    parse_cfg,
)


TINY = CfgLimits(
    max_bytes=4_096,
    max_physical_lines=64,
    max_line_bytes=48,
    max_methods=4,
    max_statements_per_method=3,
    max_statements=6,
    max_sections=2,
    max_fields_per_section=3,
)


def _role(body: bytes = b"", *, newline: bytes = b"\r\n") -> bytes:
    header = b"; synthetic clean-room role" + newline
    header += b"[General]" + newline
    header += b"NumMethods=1" + newline
    header += b"Version=1" + newline
    return header + body


METHOD = b"[BEGIN]\r\nAlpha.Beta = One(1)\r\n[END]\r\n"


def test_parses_sections_methods_and_counts_lines() -> None:
    document = parse_cfg(_role(METHOD))

    assert document.line_ending == "crlf"
    assert document.final_newline is True
    assert [section.name for section in document.sections] == ["General"]
    assert document.section("General").keys() == ("NumMethods", "Version")
    assert document.section("General").optional("Version") == "1"
    assert len(document.methods) == 1
    assert document.methods[0].body[0].text == "Alpha.Beta = One(1)"
    assert document.statement_lines == 1
    assert document.directive_lines == 0
    assert document.sha256 == sha256(_role(METHOD)).hexdigest()
    identity = document.identity()
    assert identity["methods"] == 1 and identity["comment_lines"] == 1


def test_accepts_lf_and_a_missing_final_newline() -> None:
    source = _role(b"[BEGIN]\nGamma.Delta = 2\n[END]", newline=b"\n")
    document = parse_cfg(source)

    assert document.line_ending == "lf"
    assert document.final_newline is False
    assert len(document.methods) == 1


@pytest.mark.parametrize(
    "source",
    [
        _role() + b"[BEGIN]\rAlpha.Beta = 1\r[END]\r",
        _role() + b"[BEGIN]\r\nAlpha.Beta = 1\n[END]\r\n",
        _role() + b"[BEGIN]\r\nAlpha.Beta = \x001\r\n[END]\r\n",
    ],
)
def test_refuses_bare_cr_mixed_endings_and_nul(source: bytes) -> None:
    with pytest.raises(CfgFramingError):
        parse_cfg(source)


@pytest.mark.parametrize("byte", [b"\x0b", b"\x0c", b"\xa0", b"\x1f"])
def test_refuses_non_ascii_whitespace(byte: bytes) -> None:
    with pytest.raises(CfgFramingError, match="whitespace"):
        parse_cfg(_role(b"[BEGIN]\r\nAlpha." + byte + b"Beta = 1\r\n[END]\r\n"))


def test_refuses_undecodable_semantic_text() -> None:
    with pytest.raises(CfgDecodeError):
        parse_cfg(_role(b"; \x81\r\n"))


def test_cp1252_punctuation_in_a_comment_decodes() -> None:
    document = parse_cfg(_role(b"; en\x96dash\r\n" + METHOD))

    assert document.comment_lines == 2


def test_leading_indentation_and_padding_are_grammar() -> None:
    document = parse_cfg(
        b"  [General]\r\n\tNumMethods=1\r\n Version = 1 \r\n  [BEGIN]\r\n"
        b"\tAlpha.Beta = 1\t\r\n [END]\r\n"
    )

    assert document.section("General").optional("Version") == "1"
    assert document.methods[0].body[0].text == "Alpha.Beta = 1"


def test_comment_with_equals_and_a_commented_key_stay_comments() -> None:
    document = parse_cfg(
        _role(b"; NumMethods=99\r\n;[BEGIN]\r\n" + METHOD)
    )

    assert document.comment_lines == 3
    assert document.field_count == 2
    assert len(document.methods) == 1


def test_ordered_repeated_fields_and_empty_and_duplicate_sections() -> None:
    document = parse_cfg(
        b"[General]\r\nNumMethods=1\r\nNumMethods=2\r\n[Empty]\r\n[General]\r\n"
        b"Version=3\r\n"
    )

    assert [section.name for section in document.sections] == [
        "General",
        "Empty",
        "General",
    ]
    assert document.sections[0].values("NumMethods") == ("1", "2")
    assert document.sections[1].fields == ()
    with pytest.raises(CfgError, match="more than once"):
        document.section("General")
    with pytest.raises(CfgError, match="repeats field"):
        document.sections[0].optional("NumMethods")


def test_field_outside_a_section_fails() -> None:
    with pytest.raises(CfgFramingError, match="outside any section"):
        parse_cfg(b"Version=1\r\n")


@pytest.mark.parametrize(
    "body",
    [
        b"[BEGIN]\r\n[BEGIN]\r\n[END]\r\n",
        b"[END]\r\n",
        b"[BEGIN]\r\nAlpha.Beta = 1\r\n",
        b"[BEGIN]\r\n[Other]\r\n[END]\r\n",
    ],
)
def test_method_framing_is_strict(body: bytes) -> None:
    with pytest.raises(CfgFramingError):
        parse_cfg(_role(body))


def test_empty_methods_and_in_method_comments_are_retained() -> None:
    document = parse_cfg(_role(b"[BEGIN]\r\n; note\r\n\r\n[END]\r\n"))

    assert document.methods[0].empty is True
    assert document.methods[0].comment_lines == 1
    assert document.methods[0].blank_lines == 1


def test_unknown_documentation_fails_closed() -> None:
    with pytest.raises(CfgFramingError, match="registered documentation"):
        parse_cfg(_role(b"[-=*> banner <*=-]\r\n"))
    with pytest.raises(CfgFramingError, match="registered documentation"):
        parse_cfg(_role(b"free text with no key\r\n"))


def test_registered_documentation_anomalies_are_counted_by_digest() -> None:
    banner = b"[-=*> banner <*=-]"
    free = b"free text with no key"
    policy = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_BANNER, anomaly_digest(DOC_ANOMALY_BANNER, banner)
            ),
            CfgDocumentationEntry(
                DOC_ANOMALY_FREE_TEXT, anomaly_digest(DOC_ANOMALY_FREE_TEXT, free)
            ),
        )
    )
    document = parse_cfg(
        _role(banner + b"\r\n" + free + b"\r\n" + METHOD), documentation=policy
    )

    assert [anomaly.kind for anomaly in document.anomalies] == [
        DOC_ANOMALY_BANNER,
        DOC_ANOMALY_FREE_TEXT,
    ]
    report = documentation_report({"parm-base": document})
    assert report["count"] == 2
    assert report["by_kind"] == {DOC_ANOMALY_BANNER: 1, DOC_ANOMALY_FREE_TEXT: 1}
    assert len(report["sha256"]) == 64
    with pytest.raises(CfgFramingError):
        parse_cfg(_role(b"[-=*> other <*=-]\r\n"), documentation=policy)


def test_a_registered_kind_cannot_launder_the_other_kind() -> None:
    banner = b"[-=*> banner <*=-]"
    policy = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_FREE_TEXT, anomaly_digest(DOC_ANOMALY_FREE_TEXT, banner)
            ),
        )
    )
    with pytest.raises(CfgFramingError):
        parse_cfg(_role(banner + b"\r\n"), documentation=policy)

    valid_section = b"[SyntheticSection]"
    section_as_free_text = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_FREE_TEXT,
                anomaly_digest(DOC_ANOMALY_FREE_TEXT, valid_section),
            ),
        )
    )
    with pytest.raises(CfgFramingError, match="wrong shape"):
        parse_cfg(_role(valid_section + b"\r\n"), documentation=section_as_free_text)

    field = b"SyntheticField=1"
    field_as_banner = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_BANNER,
                anomaly_digest(DOC_ANOMALY_BANNER, field),
            ),
        )
    )
    with pytest.raises(CfgFramingError, match="wrong shape"):
        parse_cfg(_role(field + b"\r\n"), documentation=field_as_banner)


def test_registered_field_shaped_anomaly_before_the_first_section_is_accepted() -> None:
    line = b"BuildInfo=1.0.0.0"
    source = b"; header\r\n" + line + b"\r\n[General]\r\nNumMethods=0\r\nVersion=1\r\n"

    with pytest.raises(CfgFramingError, match="field outside any section"):
        parse_cfg(source)

    policy = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_FREE_TEXT, anomaly_digest(DOC_ANOMALY_FREE_TEXT, line)
            ),
        )
    )
    document = parse_cfg(source, documentation=policy)
    assert [anomaly.kind for anomaly in document.anomalies] == [DOC_ANOMALY_FREE_TEXT]
    assert document.section("General").optional("NumMethods") == "0"


def test_registered_valid_section_shaped_banner_is_accepted() -> None:
    banner = b"[V100]"

    policy = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_BANNER, anomaly_digest(DOC_ANOMALY_BANNER, banner)
            ),
        )
    )
    document = parse_cfg(_role() + banner + b"\r\n", documentation=policy)
    assert [anomaly.kind for anomaly in document.anomalies] == [DOC_ANOMALY_BANNER]


def test_mutating_either_registered_digest_reverts_to_generic_grammar() -> None:
    line = b"BuildInfo=1.0.0.0"
    source = b"; header\r\n" + line + b"\r\n[General]\r\nNumMethods=0\r\nVersion=1\r\n"
    wrong_field_policy = CfgDocumentationPolicy(
        entries=(CfgDocumentationEntry(DOC_ANOMALY_FREE_TEXT, "a" * 64),)
    )
    with pytest.raises(CfgFramingError, match="field outside any section"):
        parse_cfg(source, documentation=wrong_field_policy)

    banner = b"[V100]"
    wrong_banner_policy = CfgDocumentationPolicy(
        entries=(CfgDocumentationEntry(DOC_ANOMALY_BANNER, "b" * 64),)
    )
    document = parse_cfg(
        _role() + banner + b"\r\n", documentation=wrong_banner_policy
    )
    assert document.anomalies == ()


def test_a_policy_that_registers_one_line_under_both_kinds_is_ambiguous() -> None:
    line = b"Odd=Thing"
    policy = CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_BANNER, anomaly_digest(DOC_ANOMALY_BANNER, line)
            ),
            CfgDocumentationEntry(
                DOC_ANOMALY_FREE_TEXT, anomaly_digest(DOC_ANOMALY_FREE_TEXT, line)
            ),
        )
    )
    with pytest.raises(CfgFramingError, match="more than one kind"):
        parse_cfg(_role() + line + b"\r\n", documentation=policy)


def test_documentation_policy_rejects_bad_input() -> None:
    with pytest.raises(CfgError):
        CfgDocumentationEntry("unknown-kind", "0" * 64)
    with pytest.raises(CfgError):
        CfgDocumentationEntry(DOC_ANOMALY_BANNER, "not-a-digest")
    with pytest.raises(CfgError):
        CfgDocumentationPolicy(
            entries=(
                CfgDocumentationEntry(DOC_ANOMALY_BANNER, "a" * 64),
                CfgDocumentationEntry(DOC_ANOMALY_FREE_TEXT, "a" * 64),
            )
        )
    with pytest.raises(CfgError):
        anomaly_digest("unknown", b"x")


def test_every_resource_ceiling_fails_independently() -> None:
    with pytest.raises(CfgResourceLimitError, match="max bytes"):
        parse_cfg(b"x" * 5_000, limits=TINY)
    with pytest.raises(CfgResourceLimitError, match="max physical lines"):
        parse_cfg(b"\r\n" * 65, limits=TINY)
    with pytest.raises(CfgResourceLimitError, match="line \\d+ exceeds max bytes"):
        parse_cfg(b"; " + b"c" * 60 + b"\r\n", limits=TINY)
    with pytest.raises(CfgResourceLimitError, match="max methods"):
        parse_cfg(b"[BEGIN]\r\n[END]\r\n" * 5, limits=TINY)
    with pytest.raises(CfgResourceLimitError, match="max statements \\("):
        parse_cfg(
            (b"[BEGIN]\r\n" + b"A.B = 1\r\n" * 3 + b"[END]\r\n") * 3, limits=TINY
        )
    with pytest.raises(CfgResourceLimitError, match="max statements \\("):
        parse_cfg(
            b"[BEGIN]\r\n" + b"A.B = 1\r\n" * 4 + b"[END]\r\n",
            limits=TINY,
        )
    with pytest.raises(CfgResourceLimitError, match="max sections"):
        parse_cfg(b"[A]\r\n[B]\r\n[C]\r\n", limits=TINY)
    with pytest.raises(CfgResourceLimitError, match="max fields"):
        parse_cfg(b"[A]\r\nK1=1\r\nK2=2\r\nK3=3\r\nK4=4\r\n", limits=TINY)
    with pytest.raises(CfgResourceLimitError, match="max directives"):
        parse_cfg(
            b"[BEGIN]\r\nAlpha\r\nBeta\r\nGamma\r\n[END]\r\n" * 2, limits=TINY
        )


def test_default_ceilings_are_bounded_headroom_above_release_1241() -> None:
    """Size limits keep headroom; depth, qualifier and left-component limits stay at the exact grammar maxima."""

    assert DEFAULT_CFG_LIMITS.max_bytes == 1_048_576
    assert DEFAULT_CFG_LIMITS.max_physical_lines == 32_768
    assert DEFAULT_CFG_LIMITS.max_line_bytes == 256
    assert DEFAULT_CFG_LIMITS.max_methods == 2_048
    assert DEFAULT_CFG_LIMITS.max_statements_per_method == 128
    assert DEFAULT_CFG_LIMITS.max_statements == 32_768
    assert DEFAULT_CFG_LIMITS.max_sections == 16
    assert DEFAULT_CFG_LIMITS.max_fields_per_section == 512
    assert DEFAULT_CFG_LIMITS.max_expression_depth == 2
    assert DEFAULT_CFG_LIMITS.max_qualifiers == 4
    assert DEFAULT_CFG_LIMITS.max_left_components == 4

    assert DEFAULT_CFG_LIMITS.max_bytes > 622_080
    assert DEFAULT_CFG_LIMITS.max_physical_lines > 17_605
    assert DEFAULT_CFG_LIMITS.max_line_bytes > 132
    assert DEFAULT_CFG_LIMITS.max_methods > 1_020
    assert DEFAULT_CFG_LIMITS.max_statements_per_method > 50
    assert DEFAULT_CFG_LIMITS.max_statements > 10_091


def test_default_ceilings_each_still_fail_independently() -> None:
    with pytest.raises(CfgResourceLimitError, match="max bytes"):
        parse_cfg(b"x" * (DEFAULT_CFG_LIMITS.max_bytes + 1))
    with pytest.raises(CfgResourceLimitError, match="max physical lines"):
        parse_cfg(b"\r\n" * (DEFAULT_CFG_LIMITS.max_physical_lines + 1))
    with pytest.raises(CfgResourceLimitError, match="line \\d+ exceeds max bytes"):
        parse_cfg(b"; " + b"c" * DEFAULT_CFG_LIMITS.max_line_bytes + b"\r\n")
    with pytest.raises(CfgResourceLimitError, match="max methods"):
        parse_cfg(
            b"[BEGIN]\r\n[END]\r\n" * (DEFAULT_CFG_LIMITS.max_methods + 1)
        )
    with pytest.raises(CfgResourceLimitError, match="max statements \\("):
        parse_cfg(
            b"[BEGIN]\r\n"
            + b"A.B = 1\r\n" * (DEFAULT_CFG_LIMITS.max_statements_per_method + 1)
            + b"[END]\r\n"
        )
    methods_needed = (
        DEFAULT_CFG_LIMITS.max_statements // DEFAULT_CFG_LIMITS.max_statements_per_method
        + 2
    )
    assert methods_needed < DEFAULT_CFG_LIMITS.max_methods
    generous_lines = CfgLimits(
        max_bytes=DEFAULT_CFG_LIMITS.max_bytes * 4,
        max_physical_lines=DEFAULT_CFG_LIMITS.max_physical_lines * 4,
        max_line_bytes=DEFAULT_CFG_LIMITS.max_line_bytes,
        max_methods=DEFAULT_CFG_LIMITS.max_methods,
        max_statements_per_method=DEFAULT_CFG_LIMITS.max_statements_per_method,
        max_statements=DEFAULT_CFG_LIMITS.max_statements,
        max_sections=DEFAULT_CFG_LIMITS.max_sections,
        max_fields_per_section=DEFAULT_CFG_LIMITS.max_fields_per_section,
    )
    with pytest.raises(CfgResourceLimitError, match="source exceeds max statements"):
        parse_cfg(
            (
                b"[BEGIN]\r\n"
                + b"A.B = 1\r\n" * DEFAULT_CFG_LIMITS.max_statements_per_method
                + b"[END]\r\n"
            )
            * methods_needed,
            limits=generous_lines,
        )
    with pytest.raises(CfgResourceLimitError, match="max sections"):
        parse_cfg(
            b"".join(
                b"[S%d]\r\n" % index
                for index in range(DEFAULT_CFG_LIMITS.max_sections + 1)
            )
        )
    with pytest.raises(CfgResourceLimitError, match="max fields"):
        parse_cfg(
            b"[A]\r\n"
            + b"".join(
                b"K%d=1\r\n" % index
                for index in range(DEFAULT_CFG_LIMITS.max_fields_per_section + 1)
            )
        )


def test_limits_reject_contradictory_configuration() -> None:
    with pytest.raises(ValueError):
        CfgLimits(max_bytes=0)
    with pytest.raises(ValueError):
        CfgLimits(max_statements_per_method=10, max_statements=5)
    with pytest.raises(ValueError):
        CfgLimits(max_left_components=1)


def test_parse_requires_bytes() -> None:
    with pytest.raises(TypeError):
        parse_cfg("[General]\r\n")  # type: ignore[arg-type]
