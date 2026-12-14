import pytest

from simpl_compiler.splus_translate import SPlusTranslateError, translate_source


def emit(source):
    return translate_source(source, stem="Probe").csharp


def test_values_keep_hex_spelling_in_text_and_format_literals():
    cs = emit(r'''STRING_OUTPUT text;
FUNCTION Main() { text = "\x4a" + "\x4A"; MakeString(text, "\x4A%u\x4d", 7); }
''')
    assert 'TEXT  .UpdateValue ( "\\u004a" + "\\u004A"  ) ; ' in cs
    assert 'MakeString ( TEXT , "\\u004A{0:d}\\u004d", (ushort)7) ; ' in cs


def test_field_and_callback_positions_follow_source_order():
    cs = emit("""#DEFAULT_VOLATILE
DIGITAL_INPUT edge;
INTEGER first;
FUNCTION F() { first = 1; }
INTEGER middle;
PUSH edge { WAIT(50, pause) { middle = 1; } }
FUNCTION Last() { middle = 0; }
""")
    members = [line for line in cs.splitlines() if line in (
        "        ushort FIRST = 0;", "        private void F (  SplusExecutionContext __context__ ) ",
        "        ushort MIDDLE = 0;", "        object EDGE_OnPush_0 ( Object __EventInfo__ )",
        "    public void PAUSE_CallbackFn( object stateInfo )", "private void LAST (  SplusExecutionContext __context__ ) ",
        "private WaitFunction PAUSE_Callback;")]
    assert members == [
        "        ushort FIRST = 0;", "        private void F (  SplusExecutionContext __context__ ) ",
        "        ushort MIDDLE = 0;", "        object EDGE_OnPush_0 ( Object __EventInfo__ )",
        "    public void PAUSE_CallbackFn( object stateInfo )", "private void LAST (  SplusExecutionContext __context__ ) ",
        "private WaitFunction PAUSE_Callback;"]
    assert "            MIDDLE = (ushort) ( 1 ) ; " in cs.splitlines()


def test_each_function_numbers_its_for_loops_from_one():
    cs = emit("""FUNCTION First() { INTEGER i; FOR(i=1 TO 2) { i=i; } }
FUNCTION Last() { INTEGER j; FOR(j=3 TO 4) { j=j; } }""")
    assert [line.strip() for line in cs.splitlines() if "ushort __FN_FORSTART_VAL__" in line] == [
        "ushort __FN_FORSTART_VAL__1 = (ushort) ( 1 ) ;", "ushort __FN_FORSTART_VAL__1 = (ushort) ( 3 ) ;"]
    assert [line.strip() for line in cs.splitlines() if "ushort __FN_FOREND_VAL__" in line] == [
        "ushort __FN_FOREND_VAL__1 = (ushort)2;", "ushort __FN_FOREND_VAL__1 = (ushort)4;"]


def test_predicate_braces_distinguish_a_compound_from_a_single_statement():
    cs = emit("""#DEFAULT_VOLATILE
DIGITAL_INPUT edge;
INTEGER count;
PUSH edge { IF(count != 0) count = 2; ELSE { count = 3; } }""")
    assert "                if ( Functions.TestForTrue  ( ( Functions.BoolToInt (COUNT != 0))  ) ) \n                    {\n" in cs
    assert "                else \n                    { \n" in cs


def test_directive_blanks_and_method_indent_are_written_as_bytes():
    cs = emit("""#SYMBOL_NAME "Probe"
#CATEGORY "3"
#ENABLE_TRACE
DIGITAL_INPUT first, second, third;
PUSH first {}
PUSH second {}
PUSH third {}
""")
    assert "CCriticalSection();\n        \n        \n        Crestron.Logos.SplusObjects.DigitalInput FIRST;" in cs
    assert [line for line in cs.splitlines() if " ( Object __EventInfo__ )" in line] == [
        "        object FIRST_OnPush_0 ( Object __EventInfo__ )", "    object SECOND_OnPush_1 ( Object __EventInfo__ )",
        "object THIRD_OnPush_2 ( Object __EventInfo__ )"]


def test_next_case_and_until_use_the_previous_call_first_formal():
    cs = emit("""#DEFAULT_VOLATILE
DIGITAL_INPUT press;
STRING_OUTPUT status;
INTEGER i;
INTEGER_FUNCTION fallback() { IF(i) RETURN(1); }
PUSH press {
    SWITCH(i) { CASE(1): { status=ITOA(i); } CASE(2): { i=9; } CASE(3): { i=7; } }
    DO { DELAY(3); } UNTIL(0);
    DO { i=2; } UNTIL(i=2);
}
""")
    assert [line for line in cs.splitlines() if "__SPLS_TMPVAR__SWTCH_1__ ==" in line] == [
        "                        if  ( Functions.TestForTrue  (  ( __SPLS_TMPVAR__SWTCH_1__ == ( 1) ) ) ) ",
        "                        else if  ( Functions.TestForTrue  (  ( __SPLS_TMPVAR__SWTCH_1__ == (  (int) ( 2 ) ) ) ) ) ",
        "                        else if  ( Functions.TestForTrue  (  ( __SPLS_TMPVAR__SWTCH_1__ == ( 3) ) ) ) ",
    ]
    assert [line for line in cs.splitlines() if "while (false ==" in line] == [
        "                while (false == ( Functions.TestForTrue  (  (int) ( 0 ) ) )); ",
        "                while (false == ( Functions.TestForTrue  ( Functions.BoolToInt (I == 2)) )); ",
    ]
    assert "            return 0; // default return value (none specified in module)" in cs.splitlines()


def test_volatile_numeric_scalar_fields_have_zero_initializers():
    cs = emit("""#DEFAULT_VOLATILE
INTEGER a; SIGNED_INTEGER b; LONG_INTEGER c; SIGNED_LONG_INTEGER d; LONG_INTEGER cells[2];""")
    assert "        ushort A = 0;\n        short B = 0;\n        uint C = 0;\n        int D = 0;\n        uint [] CELLS;" in cs


def test_scalar_and_indexed_analog_reads_keep_the_accessor_gap():
    cs = emit("""ANALOG_INPUT level, bank[2];
INTEGER saved;
FUNCTION Main() { saved = level; saved = bank[1]; }""")
    assert "SAVED = (ushort) ( LEVEL  .UshortValue ) ; " in cs
    assert "SAVED = (ushort) ( BANK[ 1 ] .UshortValue ) ; " in cs


def test_builtin_call_distinguishes_a_string_value_from_a_numeric_expression():
    cs = emit("""STRING_OUTPUT word;
INTEGER n;
FUNCTION Main() { word = ITOA(n); n = ATOI(word); }""")
    assert "WORD  .UpdateValue ( Functions.ItoA (  (int) ( N ) )  ) ; " in cs
    assert "N = (ushort) ( Functions.Atoi( WORD ) ) ; " in cs


def test_disabled_trace_retains_the_formatted_call_in_a_comment():
    cs = emit('FUNCTION Main() { TRACE("value %u", 7); }')
    assert '/* Trace( "value {0:d}", (ushort)7) */ ; ' in cs


def test_rectangular_arrays_write_both_allocated_extents():
    cs = emit("#DEFAULT_VOLATILE\nINTEGER grid[2][4];")
    assert "GRID  = new ushort[ 3,5 ];" in cs


def test_string_array_elements_and_event_registration_in_the_initializer():
    cs = emit("#DEFAULT_VOLATILE\nSTRING rows[2][7]; DIGITAL_INPUT go; PUSH go {}")
    assert (
        "        ROWS  = new CrestronString[ 3 ];\n"
        "        for( uint i = 0; i < 3; i++ )\n"
        "            ROWS [i] = new CrestronString( Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII, 7, this );\n"
    ) in cs
    assert (
        "        GO = new Crestron.Logos.SplusObjects.DigitalInput( GO__DigitalInput__, this );\n"
        "        m_DigitalInputList.Add( GO__DigitalInput__, GO );\n"
    ) in cs
    assert "        GO.OnDigitalPush.Add( new InputChangeHandlerWrapper( GO_OnPush_0, false ) );" in cs.splitlines()


def test_switch_temporaries_follow_source_order_across_an_event_and_a_helper():
    cs = emit("""DIGITAL_INPUT go; INTEGER n;
PUSH go { SWITCH(n) { CASE(1): n=1; } }
FUNCTION Last() { SWITCH(n) { CASE(2): n=2; } }""")
    assert [line for line in cs.splitlines() if "int __SPLS_TMPVAR__SWTCH_" in line] == [
        "                    int __SPLS_TMPVAR__SWTCH_1__ = ((int)N);",
        "            int __SPLS_TMPVAR__SWTCH_2__ = ((int)N);",
    ]


def test_single_statement_wait_wraps_the_stamped_callback_body():
    cs = emit("INTEGER n; FUNCTION F() { WAIT(2, pause) n=1; }")
    assert (
        "                __LocalWait__.RemoveFromList();\n"
        "                \n"
        "            {\n"
        "            __context__.SourceCodeLine = 1;\n"
        "            N = (ushort) ( 1 ) ; \n"
        "            }\n"
    ) in cs


def test_explicit_byval_preserves_the_gap_before_the_parameter_type():
    cs = emit("FUNCTION F(INTEGER implicit, BYVAL INTEGER explicit) {}")
    assert "private void F (  SplusExecutionContext __context__, ushort IMPLICIT ,  ushort EXPLICIT ) " in cs


def test_help_and_constant_directives_write_gaps_where_the_class_reads_them():
    cs = emit('#HELP_PDF_FILE "Probe.pdf"\nDIGITAL_INPUT pin;\n#DEFINE_CONSTANT N 3\nFUNCTION F() {}')
    assert "CCriticalSection();\n        \n        Crestron.Logos.SplusObjects.DigitalInput PIN;\n        \n        private void F" in cs


def test_empty_signal_constant_section_writes_only_its_delimiters():
    cs = emit('#SYMBOL_NAME "Empty"')
    assert "nEncodingType ) {}\n" + "        \n" * 5 + "        [SplusStructAttribute(-1, true, false)]" in cs


def test_decimal_literals_keep_their_digits_and_constants_expand_to_decimal():
    cs = emit("#DEFINE_CONSTANT BASE 010\nANALOG_OUTPUT out; FUNCTION Main() { out=BASE+002; }")
    assert "OUT  .Value = (ushort) ( (10 + 002) ) ; " in cs


def test_while_block_delimiters_keep_the_source_body_form():
    cs = emit("INTEGER n; FUNCTION Main() { WHILE(n) n=1; WHILE(n) { n=2; } }")
    lines = cs.splitlines()
    assert [lines[i+1] for i, line in enumerate(lines) if "while (" in line] == [
        "                    {", "                    { ",
    ]


def test_runtime_calls_use_their_emitted_argument_forms():
    cs = emit("""UDP_SOCKET channel[128];
STRING text[20]; INTEGER n;
FUNCTION Main() { n=GetDateNum(); SetString(Chr(65), 1, text); SocketUDP_Disable(channel); }""")
    assert "N = (ushort) ( Functions.GetDateNum() ) ; " in cs
    assert "SetString ( Functions.Chr (  (int) ( 65 ) ) , (int)1, TEXT ) ; " in cs
    assert "Functions.SocketUDP_Disable ( CHANNEL ) ; " in cs


def test_string_returns_and_array_parameter_positions():
    cs = emit("""STRING_INPUT ports[2]; STRING_OUTPUT result;
STRING_FUNCTION Prefix(STRING s) { RETURN(Left(s, 2)); }
CALLBACK STRING_FUNCTION Port() { RETURN(ports[1]); }
FUNCTION Copy(STRING arr[]) { result=arr[1]; arr[1]="a"; MakeString(arr[1],"b"); }
""")
    assert "return ( Functions.Left ( S ,  (int) ( 2 ) ) ) ; " in cs
    assert "return ( PORTS [ 1 ] )  .ToString() ; " in cs
    assert "RESULT  .UpdateValue ( ARR [ 1]  ) ; " in cs
    assert 'ARR [ 1]  .UpdateValue ( "a"  ) ; ' in cs
    assert 'MakeString ( ARR [ 1] , "b") ; ' in cs


def test_cswitch_case_and_default_keep_the_source_braces():
    cs = emit("INTEGER n; FUNCTION Main() { CSWITCH(n) { CASE(1): n=3; DEFAULT: { n=4; } } }")
    assert "case 1 : \n                    \n                        {\n" in cs
    assert "default : \n                    \n                        { \n" in cs


def test_reference_arguments_keep_statement_call_spacing():
    cs = emit("INTEGER n; FUNCTION F(BYREF INTEGER a) {} FUNCTION Main() { F(n); }")
    assert "F (  __context__ ,   ref  N ) ; " in cs


def test_gather_reads_an_indexed_string_delimiter_in_string_context():
    cs = emit("STRING terms[2][10]; BUFFER_INPUT rx[80]; STRING_OUTPUT message; FUNCTION Main() { message=Gather(terms[1],rx); }")
    assert "MESSAGE  .UpdateValue ( Functions.Gather ( TERMS [ 1 ] , RX )  ) ; " in cs


def test_conditional_regions_end_with_a_blank_at_the_current_indent():
    cs = emit("""INTEGER n;
FUNCTION F() {
#IF_NOT_DEFINED ABSENT
n=1;
#ENDIF
#IF_DEFINED ABSENT
n=2;
#ENDIF
n=3;
}""")
    assert "N = (ushort) ( 1 ) ; \n            \n            __context__.SourceCodeLine = 6;\n            \n            __context__.SourceCodeLine = 9;" in cs


def test_wait_callbacks_resolve_variables_in_their_own_scope():
    with pytest.raises(SPlusTranslateError) as error:
        emit("INTEGER n; FUNCTION F() { INTEGER tmp; WAIT(1, pause) { n=tmp; } } FUNCTION G() {}")
    assert str(error.value) == "undeclared identifier: tmp"


def test_callback_strings_keep_the_variable_requirement_of_setstring():
    with pytest.raises(SPlusTranslateError) as error:
        emit("CALLBACK FUNCTION F(STRING arg) { STRING buf[8]; SetString(arg, 1, buf); }")
    assert str(error.value) == "CALLBACK string parameter arg is used where a string variable is required"


def test_setstring_value_uses_the_expression_delimiters():
    cs = emit('STRING buf[8]; INTEGER n; FUNCTION Main() { n=SetString("x", 1, buf); }')
    assert 'N = (ushort) ( SetString( "x" , (int)1 , BUF ) ) ; ' in cs


def test_string_getters_and_string_parameter_arguments_in_a_value():
    cs = emit("""STRING_PARAMETER p[10]; STRING_OUTPUT text;
STRING_FUNCTION F(STRING s) { RETURN(s); }
FUNCTION Main() { text=Time(); text=F(p); }""")
    assert "TEXT  .UpdateValue ( Functions.Time ( )  ) ; " in cs
    assert "TEXT  .UpdateValue ( F (  __context__ , P )  ) ; " in cs


def test_catch_changes_the_wait_body_indent_until_the_callback_guard():
    cs = emit("""DIGITAL_INPUT go; INTEGER n;
PUSH go { WAIT(1, pause) { TRY { n=1; } CATCH { n=2; } n=3; } }""")
    assert "                N = (ushort) ( 3 ) ; \n                \n            \n            \n        }\n        catch(Exception e)" in cs
    assert "\x00" not in cs


def test_wait_controls_are_written_with_a_space_before_their_parentheses():
    cs = emit("""DIGITAL_INPUT go;
ANALOG_OUTPUT n;
PUSH go
{
    WAIT(100, a) { n = 1; }
    PAUSEALLWAIT();
    RESUMEALLWAIT();
    PAUSEWAIT(a);
    RESUMEWAIT(a);
    CANCELWAIT(a);
    CANCELALLWAIT();
}
""")
    controls = [line for line in cs.splitlines() if "Wait (" in line and "CreateWait" not in line]
    assert controls == [
        "                PauseAllWait ( ) ; ", "                ResumeAllWait ( ) ; ",
        '                PauseWait ( "A" ) ; ', '                ResumeWait ( "A" ) ; ',
        '                CancelWait ( "A" ) ; ', "                CancelAllWait ( ) ; "]


def test_statement_and_value_calls_keep_their_own_casts_and_spacing():
    cs = emit("""#DEFAULT_VOLATILE
INTEGER number;
STRING buffer[32];
INTEGER items[3];
TCP_CLIENT client[32];
FILE_INFO info;
FUNCTION Main() {
    GetDst();
    number = GetDst();
    number = High(7);
    buffer = Date(2);
    FileOpen("a",2);
    number = FileOpen("a",2);
    FindFirst("a",info);
    ResizeArray(items,2);
    number = ResizeArray(items,2);
    SocketGetRemoteIPAddress(client,buffer);
    number = SocketGetRemoteIPAddress(client,buffer);
}
""")
    lines = cs.splitlines()
    assert [lines[n + 1] for n, line in enumerate(lines) if "__context__.SourceCodeLine =" in line] == [
        "                Functions.GetDst ( ) ; ",
        "                NUMBER = (ushort) ( Functions.GetDst() ) ; ",
        "                NUMBER = (ushort) ( Functions.High( (ushort) 7 ) ) ; ",
        "                BUFFER  .UpdateValue ( Functions.Date (  (int) ( 2 ) )  ) ; ",
        '                FileOpen ( "a" , (ushort) 2) ; ',
        '                NUMBER = (ushort) ( FileOpen( "a" ,(ushort) 2 ) ) ; ',
        '                FindFirst ( "a" ,  ref INFO ) ; ',
        "                Functions.ResizeArray (  ref ITEMS , (int)2, null ) ; ",
        "                NUMBER = (ushort) ( Functions.ResizeArray( ref ITEMS , (int)2 , null ) ) ; ",
        "                Functions.SocketGetRemoteIPAddress ( CLIENT ,  ref BUFFER ) ; ",
        "                NUMBER = (ushort) ( Functions.SocketGetRemoteIPAddress( CLIENT , ref BUFFER ) ) ; ",
    ]
