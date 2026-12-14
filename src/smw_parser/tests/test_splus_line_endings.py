from __future__ import annotations

import pytest

from smw_parser.parse_smw import RawDocument
from smw_parser.splus_line_endings import (
    LINE_ENDING_RULE,
    line_ending_faults,
    line_ending_findings,
    line_ending_warning,
    source_warnings,
    swallowed_comments,
    with_crlf,
)

HEAD = ['#SYMBOL_NAME "le probe"', "DIGITAL_INPUT go;", "DIGITAL_OUTPUT done;"]
BODY = ["PUSH go", "{", "    done = 1;", "}"]
COMMENT = "// a line comment"


def source(lines, end=b"\n", *, last=True) -> bytes:
    return end.join(line.encode() for line in lines) + (end if last else b"")


SHIFTED = b"FeSchVr=001\r\n" + bytes([0x8D, 0x0A, 0x0D, 0x41, 0x0A, 0x0D])
UTF16 = "\r\n".join([*HEAD, COMMENT, *BODY]).replace("\r\n", "\n").encode("utf-16")


@pytest.mark.parametrize(("data", "expected"), [
    (b"a\nb\n", b"a\r\nb\r\n"),
    (b"a\rb\r", b"a\r\nb\r\n"),
    (b"a\r\nb\r\n", b"a\r\nb\r\n"),
    (b"a\nb\r\nc\rd\r\r\ne", b"a\r\nb\r\nc\r\nd\r\n\r\ne"),
    (b"\xef\xbb\xbfa\nb", b"\xef\xbb\xbfa\r\nb"),
    (SHIFTED, SHIFTED),
    (UTF16, UTF16),
    (b"a\x00\nb", b"a\x00\nb"),
])
def test_plain_text_sources_leave_as_crlf_and_other_forms_pass_through(data, expected):
    assert with_crlf(data) == expected


def test_a_crlf_source_is_returned_as_the_same_bytes():
    data = source([*HEAD, COMMENT, *BODY], b"\r\n")
    assert with_crlf(data) is data
    assert line_ending_faults(data) is None
    assert line_ending_warning("probe.usp", data) is None


@pytest.mark.parametrize(("lines", "end", "silent"), [
    ([*HEAD, COMMENT, *BODY], b"\n", [(4, None)]),
    ([COMMENT, *HEAD, *BODY], b"\n", [(1, None)]),
    ([*HEAD, "/* a block comment */", *BODY], b"\n", []),
    ([*HEAD, *BODY, COMMENT], b"\n", []),
    ([*HEAD, '#DEFINE_CONSTANT URL "http://host/"', "'/'", *BODY], b"\n", []),
    ([*HEAD, "/* // inside */", *BODY], b"\n", []),
    ([*HEAD, COMMENT, "// another", *BODY], b"\n", [(4, None)]),
])
def test_a_comment_before_a_bare_line_feed_is_found_only_when_code_follows(lines, end, silent):
    data = source(lines, end)
    assert [(c.line, c.through_line) for c in swallowed_comments(data)] == silent
    faults = line_ending_faults(data)
    assert faults.first_bare_lf == 1


def test_a_comment_runs_to_the_next_carriage_return():
    data = source(HEAD) + (COMMENT + "\nPUSH go\n{\r\n    done = 1;\r\n}\r\n").encode()
    assert [(c.line, c.through_line) for c in swallowed_comments(data)] == [(4, 6)]
    assert "up to line 6" in line_ending_warning("probe.usp", data)


def test_comments_inside_a_dropped_stretch_are_not_counted_again():
    data = source(HEAD) + (COMMENT + "\nPUSH go\n{ // inside\r\n    done = 1; // again\n}\n// last\r\n").encode()
    assert [(c.line, c.through_line) for c in swallowed_comments(data)] == [(4, 6), (7, 9)]
    assert "(1 more // comment in the file does the same)" in line_ending_warning("probe.usp", data)


def test_a_comment_ended_by_a_carriage_return_is_not_extended():
    data = source(HEAD) + (COMMENT + "\r\n").encode() + source(BODY)
    assert swallowed_comments(data) == []
    assert line_ending_faults(data).first_bare_lf == 1


def test_lf_warning_states_the_effects_and_names_the_silent_case():
    silent = line_ending_warning("probe.usp", source([*HEAD, COMMENT, *BODY]))
    assert silent.startswith("probe.usp: line 1 ends in a bare line feed (LF).")
    assert "without an error or warning" in silent and '"End of file reached"' in silent
    assert "the // comment on line 4 ends in a bare LF, so SIMPL Windows drops every line after it." in silent
    assert "this tool's build" not in silent
    assert "`*.usp text eol=crlf`" in silent
    blocks_only = line_ending_warning("probe.usp", source([*HEAD, "/* a block comment */", *BODY]))
    assert '"End of file reached"' in blocks_only and "silent loss" not in blocks_only


@pytest.mark.parametrize("end", [b"\r", b"\r\n"])
def test_carriage_returns_end_comments_in_both_compilers(end):
    data = source(HEAD, b"\r\n") + source([COMMENT, *BODY], end)
    assert line_ending_faults(data) is None
    assert line_ending_warning("probe.usp", data) is None


def test_a_mixed_source_warns_only_about_its_bare_lf():
    assert line_ending_warning("probe.usp", b"// comment\rPUSH go\n{}") == line_ending_warning(
        "probe.usp", b"// comment\r\nPUSH go\n{}"
    )


@pytest.mark.parametrize("data", [SHIFTED, UTF16])
def test_forms_that_are_not_plain_text_get_no_warning(data):
    assert line_ending_faults(data) is None


def test_warnings_name_each_source_once_and_ignore_other_files():
    lf = source([*HEAD, *BODY])
    warnings = source_warnings([("A.usp", lf), ("a.USP", lf), ("Lib.usl", lf), ("Room.umc", lf),
                                ("Clean.usp", source(HEAD, b"\r\n"))])
    assert [w.split(":")[0] for w in warnings] == ["A.usp", "Lib.usl"]


def test_lint_findings_point_at_the_instance_that_uses_the_source(tmp_path):
    program = tmp_path / "Program.smw"
    program.write_text("[\nObjTp=Hd\nVersion=1\n]\n[\nObjTp=Sm\nH=7\nSmC=103\nNm=Probe.usp\n]\n")
    document = RawDocument.parse(str(program))
    lf = source([*HEAD, *BODY])
    findings = line_ending_findings(document, [("Probe.usp", lf), ("Other.usl", lf),
                                               ("Clean.usp", source(HEAD, b"\r\n"))])
    assert [(f.severity, f.rule, f.block_index, f.obj_type, f.handle) for f in findings] == [
        ("WARN", LINE_ENDING_RULE, 1, "Sm", "7"), ("WARN", LINE_ENDING_RULE, None, None, None)]
