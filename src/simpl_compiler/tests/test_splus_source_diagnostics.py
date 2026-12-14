import sys

import pytest

from simpl_compiler.splus_translate import CompileSession, SPlusTranslateError, translate_module_bytes, translate_source


@pytest.mark.parametrize("ending", ["\r", "\r\n", "\n"])
def test_each_source_line_ending_preserves_the_handler_and_its_line_number(ending):
    lines = ["// header", "#DEFAULT_VOLATILE", "DIGITAL_INPUT go;", "DIGITAL_OUTPUT done;", "PUSH go",
             "{", "// comment", "done = 1;", "}"]
    expected = translate_source("\r\n".join(lines), stem="Unit").csharp
    actual = translate_module_bytes(ending.join(lines).encode(), stem="Unit").csharp
    assert actual == expected
    assert [line for line in actual.splitlines() if "SourceCodeLine =" in line or ".Value =" in line] == [
        "                __context__.SourceCodeLine = 8;",
        "                DONE  .Value = (ushort) ( 1 ) ; ",
    ]


def test_mixed_line_endings_are_counted_before_preprocessing():
    lines = ["#IF_SERIES4", "DIGITAL_INPUT go;", "#ENDIF", "// comment", "PUSH go {", "Print(\"ok\");", "}"]
    mixed = "\r".join(lines[:3]) + "\r\n" + "\n".join(lines[3:])
    cs = translate_source(mixed, stem="Unit", series=(4,)).csharp
    assert cs == translate_source("\r\n".join(lines), stem="Unit", series=(4,)).csharp
    assert [line.strip() for line in cs.splitlines() if "SourceCodeLine =" in line] == ["__context__.SourceCodeLine = 6;"]


@pytest.mark.parametrize(("source", "reason"), [
    ('INTEGER count;\rFUNCTION Main() {\r count = "word"; }',
     "line 3: error 1200: cannot assign a string expression to numeric 'count'"),
    ("DIGITAL_OUTPUT lamps[3];\nFUNCTION Main() { lamps = 1; }",
     "line 2: error 1002: missing '[' after array assignment target 'lamps'"),
    ("DIGITAL_INPUT keys[2];\nINTEGER n;\nFUNCTION Main() { n = keys; }",
     "line 3: error 1007: missing array index for 'keys'"),
    ("FUNCTION Release() {}", "line 1: error 1000: 'Release' is a reserved SIMPL+ name"),
    ("FUNCTION Cycle() {}\nFUNCTION cycle() {}", "line 2: error 1000: 'cycle' is declared twice"),
    ("STRUCTURE Row { INTEGER n; };\nRow row;", "line 2: error 1000: 'row' is declared twice"),
    ("FUNCTION Main() {}\nFUNCTION Main() {}", "line 2: error 1000: 'Main' is declared twice"),
    ("FUNCTION f(INTEGER arg,\nINTEGER ARG) {}", "line 2: error 1000: 'ARG' is declared twice"),
    ("FUNCTION f(INTEGER arg) {\nINTEGER Arg; }", "line 2: error 1000: 'Arg' is declared twice"),
    ("FUNCTION f() {\nINTEGER Len; }", "line 2: error 1000: 'Len' is a reserved SIMPL+ name"),
    ("INTEGER Release;", "line 1: error 1000: 'Release' is a reserved SIMPL+ name"),
    ("DIGITAL_INPUT go;\nINTEGER GO;", "line 2: error 1000: 'GO' is declared twice"),
    ("FUNCTION Run() { INTEGER n;\nINTEGER N; }", "line 2: error 1000: 'N' is declared twice"),
    ("ANALOG_INPUT dial;\nRELEASE dial {}", "line 2: error 1003: RELEASE requires a DIGITAL_INPUT, got ANALOG_INPUT 'dial'"),
    ("ANALOG_OUTPUT level;\nCHANGE level {}", "line 2: error 1003: CHANGE requires an input, got ANALOG_OUTPUT 'level'"),
    ("INTEGER items[2];\nFUNCTION Main() { items=1; }", "line 2: error 1007: missing array index for 'items'"),
    ("STRING items[2][8], text[8];\nFUNCTION Main() { text=items; }", "line 2: error 1007: missing array index for 'items'"),
    ("CMUTEX gate;", "line 1: error 1017: SIMPL# type 'CMUTEX' must be spelled 'CMutex'"),
    ('INTEGER n;\nFUNCTION Main() { n = "a" + "b"; }', "line 2: error 1200: cannot assign a string expression to numeric 'n'"),
    ("INTEGER n;\nFUNCTION Main() { n=SetDate(1,2,2000); }", "line 2: error 1200: SetDate has no value"),
    ("FUNCTION f() { WAIT(1,tick) {}\nWAIT(2,TICK) {} }", "line 2: error 1311: WAIT label 'TICK' is used twice"),
    ("STRING text[8];\nFUNCTION Main() { text=2; }", "line 2: error 1400: cannot assign a number to string 'text'"),
    ('STRING text[8];\nFUNCTION Main() { text="abc; }', "line 2: error 1400: string literal has no closing quote"),
    ("// comment\n#HELP_BEGIN\nhelp\n", "line 4: error 1700: end of file before #HELP_END for #HELP_BEGIN on line 2"),
    ("INTEGER n;\nn=1;", "line 2: error 1100: statement outside of function scope"),
    ("INTEGER n\nFUNCTION Main() {}", "line 2: error 1002: expected ';', got keyword function"),
    ('// dependency\r#USER_SIMPLSHARP_LIBRARY "Example"', "line 2: #USER_SIMPLSHARP_LIBRARY 'Example' requires a resolved, locked SIMPL# library closure"),
])
def test_source_faults_give_the_line_and_cause(source, reason):
    with pytest.raises(SPlusTranslateError) as error:
        translate_source(source, stem="Unit")
    assert str(error.value) == reason


def test_a_word_the_vendor_does_not_reserve_stays_a_name():
    plain = translate_source("FUNCTION counter() {}", stem="Unit").csharp
    assert translate_source("FUNCTION downto() {}", stem="Unit").csharp == plain.replace("COUNTER", "DOWNTO")


@pytest.mark.parametrize(("control", "args"), [
    ("CancelWait", "tick"), ("PauseWait", "tick"), ("ResumeWait", "tick"), ("RetimeWait", "10, tick")
])
def test_wait_controls_need_an_earlier_label_even_on_the_same_line(control, args):
    call = f"{control}({args});"
    with pytest.raises(SPlusTranslateError) as error:
        translate_source(f"FUNCTION Main() {{\n {call} WAIT(1,Tick) {{}} }}", stem="Unit")
    assert str(error.value) == f"line 2: error 1311: WAIT label 'tick' must be declared before {control}"
    translate_source(f"FUNCTION Main() {{ WAIT(1,Tick) {{ {call} }} {call} }}", stem="Unit")


def test_refusal_leaves_the_compile_session_at_the_last_successful_module():
    session = CompileSession()
    with pytest.raises(SPlusTranslateError):
        translate_source('INTEGER n; FUNCTION Main() { WAIT(1) { n="x"; } }', stem="Unit", session=session)
    assert session == CompileSession()


@pytest.mark.parametrize(("call", "message"), [
    ("GetYearNum()", "GetYearNum must be used for its value"),
    ("CompareStrings(\"a\", \"b\")", "CompareStrings must be used for its value"),
    ("FileLength(2)", "FileLength must be used for its value"),
    ("CheckForNVRAMDisk()", "CheckForNVRAMDisk must be used for its value"),
])
def test_value_only_builtins_refuse_a_standalone_call(call, message):
    with pytest.raises(SPlusTranslateError) as error:
        translate_source(f"FUNCTION Main() {{\n{call}; }}", stem="Unit")
    assert str(error.value) == f"line 2: error 1400: {message}"


def test_deeply_nested_source_reports_the_expression_line():
    nested = "(" * 1500 + "1" + ")" * 1500
    with pytest.raises(SPlusTranslateError) as error:
        translate_source(f"INTEGER n; FUNCTION Main() {{\nn={nested}; }}", stem="Unit")
    assert str(error.value) == "line 2: source nesting exceeds the translator limit"


def test_string_trigger_retains_its_coverage_cause_and_vendor_diagnostic():
    with pytest.raises(SPlusTranslateError) as error:
        translate_source("STRING_INPUT text[8];\nPUSH text {}", stem="Unit")
    assert str(error.value) == "line 2: PUSH is not supported on a string signal"
    assert error.value.vendor_code == 1003
    assert error.value.__notes__ == ["error 1003: PUSH requires a DIGITAL_INPUT, got STRING_INPUT 'text'"]


@pytest.mark.parametrize("body", ["#DEFINE_CONSTANT limit {}", "INTEGER n; FUNCTION Main() {{ n={}; }}"])
def test_integer_conversion_limit_is_a_source_refusal(body):
    limit = sys.get_int_max_str_digits()
    if not limit:
        pytest.skip("the interpreter has no integer conversion limit")
    with pytest.raises(SPlusTranslateError) as error:
        translate_source("\r" + body.format("9" * (limit + 1)), stem="Unit")
    assert str(error.value) == "line 2: integer literal exceeds the supported digit limit"


def test_hexadecimal_prefix_without_digits_emits_zero():
    cs = translate_source("INTEGER n; FUNCTION Main() { n=0x; }", stem="Unit").csharp
    assert "                N = (ushort) ( 0 ) ; " in cs.splitlines()


def test_incomplete_expression_at_eof_gives_a_named_refusal():
    with pytest.raises(SPlusTranslateError) as error:
        translate_source("FUNCTION Main() {\nRETURN 1", stem="Unit")
    assert str(error.value) == "line 2: error 1002: expected ';', got end of input"
