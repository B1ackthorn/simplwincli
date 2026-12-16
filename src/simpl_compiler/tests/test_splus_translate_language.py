"""Language rules of the SIMPL+ translator, on synthetic sources."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from simpl_compiler.splus_managed import ManagedCompileError, compile_assembly
from simpl_compiler.splus_translate import SPlusTranslateError, translate_source
from simpl_compiler.tests.owner_inputs import owner_input

REFERENCE_DIR = owner_input("splus-references")


def _translate(source: str) -> str:
    return translate_source('#SYMBOL_NAME "P"\n' + source, stem="P").csharp


def _squash(text: str) -> str:
    return "".join(text.split())


def _has(cs: str, expected: str) -> bool:
    return _squash(expected) in _squash(cs)


def _compile(source: str) -> None:
    wanted = ("SplusLibrary.dll", "SplusObjects.dll", "SimplSharpHelperInterface.dll", "SmartThreadPoolCE.dll")
    if not all((REFERENCE_DIR / name).is_file() for name in wanted):
        pytest.skip("Set up the Crestron SIMPL+ reference DLLs (docs/FIRST-RUN.md#optional-test-inputs)")
    references = {path.name: path.read_bytes() for path in REFERENCE_DIR.glob("*.dll")}
    try:
        compile_assembly(_translate(source), "Probe", references)
    except ManagedCompileError as error:
        if "not found" in str(error) or "dotnet" in str(error).casefold():
            pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")
        raise


CONSTANTS = """\
#DEFINE_CONSTANT RANGE_#1 10
#DEFINE_CONSTANT RANGE_#2 0x14
#DEFINE_CONSTANT DELIM ";"
#DEFINE_CONSTANT #SEP "\\x0D"
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
STRING_OUTPUT text$;
INTEGER n;
STRING msg[40];
PUSH go
{
    IF (level = RANGE_#1 || level = RANGE_#2) { out = 1; }
    MAKESTRING(msg, "%s%s", msg, DELIM);
    text$ = #SEP;
}
"""


def test_a_constant_name_may_carry_a_hash_after_its_first_character() -> None:
    cs = _translate(CONSTANTS)
    assert _has(cs, "LEVEL .UshortValue == 10")
    assert _has(cs, "LEVEL .UshortValue == 20")


def test_a_string_constant_reads_as_its_literal_in_either_spelling() -> None:
    cs = _translate(CONSTANTS)
    assert _has(cs, '";"')
    assert _has(cs, 'TEXT__DOLLAR__ .UpdateValue ( "\\u000D"')


def test_a_hash_inside_an_undeclared_name_keeps_the_identifier_refusal() -> None:
    with pytest.raises(SPlusTranslateError, match="undeclared identifier: other_#1"):
        _translate("DIGITAL_INPUT go;\nINTEGER n;\nPUSH go { n = other_#1; }\n")


def test_hashes_in_names_and_prefixed_constants() -> None:
    source = """#DEFINE_CONSTANT #STEP#X 3
DIGITAL_INPUT go#;
ANALOG_OUTPUT report#;
INTEGER count$#now;
INTEGER_FUNCTION twice#(INTEGER n#) { RETURN(n# + n#); }
PUSH go# { count$#now = twice#(#STEP#X); report# = count$#now; }
"""
    cs = _translate(source)
    for name in ("GO__POUND__", "REPORT__POUND__", "TWICE__POUND__", "COUNT__DOLLAR____POUND__NOW", "N__POUND__"):
        assert name in cs
    assert "STEP" not in cs


def test_control_escapes_in_literals_and_string_constants() -> None:
    cs = _translate(r'''#DEFINE_CONSTANT END_MARK "\0"
DIGITAL_INPUT go;
STRING_OUTPUT tx;
PUSH go { tx = END_MARK; tx = "\0123|\a|\b|\f|\v"; }
''')
    assert r'"\0"' in cs
    assert r'"\0123|\u0007|\u0008|\u000c|\u000b"' in cs


def test_newline_uses_the_previous_escape_in_the_same_literal_or_constant() -> None:
    cs = _translate(r'''#DEFINE_CONSTANT SEP "\r\x41\n"
DIGITAL_INPUT go;
STRING_OUTPUT tx;
PUSH go { tx = SEP; tx = "\rA\nB\n"; tx = "\x0d\n"; tx = "\r\t\n"; tx = "\r\\\n"; tx = "\n"; }
''')
    for literal in (r'"\r\u0041\n"', r'"\rA\nB\r\n"', r'"\u000d\r\n"', r'"\r\t\r\n"', r'"\r\\\n"', r'"\r\n"'):
        assert literal in cs


def test_a_string_constant_is_not_an_array_bound() -> None:
    with pytest.raises(SPlusTranslateError, match="array bound"):
        _translate('#DEFINE_CONSTANT DELIM ";"\nDIGITAL_INPUT go;\nSTRING s[DELIM];\nPUSH go { }\n')


BUILTINS = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
STRING work[20], rows[4][20];
INTEGER at;
PUSH go
{
    out = GetHourNum() * 60 + GetMinutesNum();
    out = GetDayOfWeekNum();
    at = Find("a", work);
    at = Find("a", work, at + 1);
    out = GetNumArrayRows(rows);
    GenerateUserWarning("warn %d", at);
    GenerateUserError("fail %d", at);
    Print("seen %u\\n", at);
}
"""


def test_the_time_functions_the_runtime_provides_lower_to_it() -> None:
    cs = _translate(BUILTINS)
    for expected in (
        "(Functions.GetHourNum() * 60) + Functions.GetMinutesNum()",
        "Functions.GetDayOfWeekNum()",
        "Functions.GetNumArrayRows ( ROWS )",
    ):
        assert _has(cs, expected), expected


def test_find_takes_an_optional_start_and_the_user_messages_share_one_lowering() -> None:
    cs = _translate(BUILTINS)
    assert _has(cs, 'Functions.Find( "a" , WORK )')
    assert _has(cs, 'Functions.Find( "a" , WORK , (AT + 1) )')
    for expected in ('GenerateUserWarning( "warn {0:d}"', 'GenerateUserError( "fail {0:d}"', 'Print( "seen {0:d}\\r\\n"'):
        assert _has(cs, expected), expected


@pytest.mark.parametrize(
    "statement, message",
    [
        ("n = Atoi(a, b);", "ATOI takes 1 argument"),
        ("n = Find(a);", "FIND takes 2 or 3"),
        ("n = Find(a, a, 1, 2);", "FIND takes 2 or 3"),
        ("n = Len();", "LEN takes 1 argument"),
        ("n = GetNumArrayRows(a);", "needs an array variable"),
        ("n = Low(1, 2);", "LOW takes 1 argument"),
        ("n = RemoveByLength(1);", "REMOVEBYLENGTH takes 2 argument"),
    ],
)
def test_a_built_in_given_the_wrong_number_of_arguments_is_refused_not_crashed(statement: str, message: str) -> None:
    with pytest.raises(SPlusTranslateError, match=f"(?i){message}"):
        _translate(f"DIGITAL_INPUT go;\nINTEGER n;\nSTRING a[8], b[8];\nPUSH go {{ {statement} }}\n")


HELPERS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
STRING_OUTPUT text$;
STRING line[16];
STRING_FUNCTION Pad(LONG_INTEGER value)
{
    STRING s[16];
    MAKESTRING(s, "%016lu", value);
    RETURN (s);
}
INTEGER_FUNCTION Hex(BYVAL INTEGER c)
{
    IF (c = 48) { RETURN (0); }
    RETURN (-1);
}
INTEGER_FUNCTION Take(BYREF STRING data)
{
    RETURN (Hex(GetC(data)));
}
PUSH go
{
    text$ = Pad(level);
    line = "0";
    level = Take(line);
}
"""


def test_a_helper_takes_long_integer_and_by_value_integer_parameters() -> None:
    cs = _translate(HELPERS)
    assert _has(cs, "private CrestronString PAD ( SplusExecutionContext __context__, uint VALUE )")
    assert _has(cs, "PAD( __context__ , (uint)( LEVEL .UintValue ) )")
    assert _has(cs, "private ushort HEX ( SplusExecutionContext __context__, ushort C )")


def test_a_by_reference_string_parameter_is_passed_by_reference() -> None:
    cs = _translate(HELPERS)
    assert _has(cs, "private ushort TAKE ( SplusExecutionContext __context__, ref CrestronString DATA )")
    assert _has(cs, "TAKE( __context__ , ref LINE )")


def test_a_negated_value_returned_as_an_integer_is_not_folded_to_ushort() -> None:
    cs = _translate(HELPERS)
    assert _has(cs, "return (ushort)( Functions.ToInteger( -(1) ))")


@pytest.mark.parametrize(
    "functions, call, message",
    [
        ("INTEGER_FUNCTION F(BYREF INTEGER n) { RETURN (n); }", "level = F(level);", "takes a variable of type INTEGER"),
        ("INTEGER_FUNCTION F(BYREF STRING s) { RETURN (1); }", 'level = F("x");', "takes a variable of type STRING"),
        ("INTEGER_FUNCTION F(BYVAL STRING s) { RETURN (1); }", 'level = F("x");', "BYVAL does not apply"),
        ("INTEGER_FUNCTION F(INTEGER n[][]) { RETURN (1); }", "level = F(1);", "two-dimensional array parameter"),
    ],
)
def test_a_helper_parameter_form_the_vendor_rejects_is_refused(functions: str, call: str, message: str) -> None:
    source = f"DIGITAL_INPUT go;\nANALOG_INPUT level;\n{functions}\nPUSH go {{ {call} }}\n"
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(source)


TCP = """\
DIGITAL_INPUT connect;
STRING_INPUT tx$[100];
DIGITAL_OUTPUT up;
ANALOG_OUTPUT status;
STRING_OUTPUT rx$;
STRING_PARAMETER address[40];
INTEGER_PARAMETER port;
TCP_CLIENT client[512];
SIGNED_INTEGER_FUNCTION_PLACEHOLDER
PUSH connect
{
    SIGNED_INTEGER err;
    err = SocketConnectClient(client, address, port, 1);
    IF (err < 0) { SocketDisconnectClient(client); }
}
CHANGE tx$
{
    IF (client.SocketStatus = 2) { SocketSend(client, tx$); }
}
SOCKETCONNECT client { up = 1; }
SOCKETDISCONNECT client { up = 0; }
SOCKETSTATUS client { status = client.SocketStatus; }
THREADSAFE SOCKETRECEIVE client
{
    rx$ = Gather("\\x0A", client.SocketRxBuf);
    IF (Len(client.SocketRxBuf) > 0) { ClearBuffer(client.SocketRxBuf); }
}
""".replace("SIGNED_INTEGER_FUNCTION_PLACEHOLDER\n", "")


def test_a_tcp_client_is_a_field_built_with_its_buffer_size() -> None:
    cs = _translate(TCP)
    assert _has(cs, "SplusTcpClient CLIENT;")
    assert _has(cs, "CLIENT = new SplusTcpClient ( 512, this );")
    # The socket is built after the module's globals and before its signals.
    assert cs.index("new SplusTcpClient") < cs.index("new Crestron.Logos.SplusObjects.DigitalInput")


def test_socket_events_get_the_socket_handler_shape_and_register_in_source_order() -> None:
    cs = _translate(TCP)
    assert _has(cs, "object CLIENT_OnSocketConnect_2 ( Object __Info__ )")
    assert _has(cs, "SocketEventInfo __SocketInfo__ = (SocketEventInfo)__Info__;")
    assert _has(cs, "SplusThreadStartCode(__SocketInfo__)")
    assert _has(cs, "ObjectFinallyHandler( __SocketInfo__ )")
    for expected in (
        "CLIENT.OnSocketConnect.Add( new SocketHandlerWrapper( CLIENT_OnSocketConnect_2, false ) );",
        "CLIENT.OnSocketDisconnect.Add( new SocketHandlerWrapper( CLIENT_OnSocketDisconnect_3, false ) );",
        "CLIENT.OnSocketStatus.Add( new SocketHandlerWrapper( CLIENT_OnSocketStatus_4, false ) );",
        "CLIENT.OnSocketReceive.Add( new SocketHandlerWrapper( CLIENT_OnSocketReceive_5, true ) );",
    ):
        assert _has(cs, expected), expected


def test_socket_functions_and_properties_lower_to_the_runtime_calls() -> None:
    cs = _translate(TCP)
    for expected in (
        "ERR = (short) ( Functions.SocketConnectClient( CLIENT , ADDRESS , (ushort)( PORT .Value ) , (ushort)( 1 ) ) )",
        "Functions.SocketDisconnectClient( CLIENT )",
        "Functions.SocketSend( CLIENT , TX__DOLLAR__ )",
        "CLIENT.SocketStatus == 2",
        "STATUS .Value = (ushort) ( CLIENT.SocketStatus )",
        'RX__DOLLAR__ .UpdateValue ( Functions.Gather ( "\\u000A" , CLIENT .  SocketRxBuf )',
        "Functions.Length( CLIENT.SocketRxBuf )",
        "Functions.ClearBuffer ( CLIENT.SocketRxBuf )",
    ):
        assert _has(cs, expected), expected


UDP = """\
DIGITAL_INPUT go;
STRING_INPUT tx$[100];
STRING_OUTPUT rx$;
STRING_PARAMETER address[40];
INTEGER_PARAMETER port;
UDP_SOCKET wall[2048];
PUSH go { SocketUDP_Enable(wall, address, port); SocketSend(wall, tx$); SocketUDP_Disable(wall); }
SOCKETRECEIVE wall { rx$ = wall.SocketRxBuf; }
"""


def test_a_udp_socket_enables_sends_and_reads_its_buffer() -> None:
    cs = _translate(UDP)
    assert _has(cs, "SplusUdpSocket WALL;")
    assert _has(cs, "WALL = new SplusUdpSocket ( 2048, this );")
    assert _has(cs, "Functions.SocketUDP_Enable( WALL , ADDRESS , (ushort)( PORT .Value ) )")
    assert _has(cs, "Functions.SocketUDP_Disable( WALL )")
    assert _has(cs, "RX__DOLLAR__ .UpdateValue ( WALL.SocketRxBuf )")


@pytest.mark.parametrize(
    "declarations, body, message",
    [
        ("TCP_CLIENT c;", "", "needs exactly one buffer size"),
        ("TCP_CLIENT c[10];", "SocketSend(d, \"x\");", "needs a TCP_CLIENT or TCP_SERVER or UDP_SOCKET variable"),
        ("UDP_SOCKET c[10];", "SocketConnectClient(c, \"a\", 1, 0);", "needs a TCP_CLIENT variable"),
        ("TCP_CLIENT c[10];", "SocketUDP_Disable(c);", "needs a UDP_SOCKET variable"),
        ("TCP_CLIENT c[10];", "SocketSend(c);", "takes 2 argument"),
        ("TCP_CLIENT c[10];", "n = c.Bogus;", "has no property"),
        ("UDP_SOCKET c[10];", "n = c.SocketStatus;", "has no property"),
        ("TCP_CLIENT c[10];", "SocketServerStopListen(c);", "needs a TCP_SERVER variable"),
        ("TCP_SERVER c[10];", "SocketSend(c, 1);", "needs a string argument"),
        ("TCP_SERVER c[10];", 'SocketServerStartListen(c, "", "port");', "needs a number argument"),
        ("TCP_SERVER c[10];", 'SocketGetRemoteIPAddress(c, "text");', "takes a variable of type STRING"),
    ],
)
def test_a_socket_use_that_is_not_proven_is_refused(declarations: str, body: str, message: str) -> None:
    source = f"DIGITAL_INPUT go;\nINTEGER n;\n{declarations}\nPUSH go {{ {body} }}\n"
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(source)


def test_a_socket_event_must_name_a_declared_socket() -> None:
    with pytest.raises(SPlusTranslateError, match="not a socket"):
        _translate("DIGITAL_INPUT go;\nSOCKETCONNECT nothing { }\nPUSH go { }\n")


def test_a_socket_name_is_unique_among_the_module_names_whatever_its_case() -> None:
    with pytest.raises(SPlusTranslateError, match="declared twice"):
        _translate("DIGITAL_INPUT go;\nTCP_CLIENT Go[10];\nPUSH go { }\n")


def test_sockets_constants_and_helpers_compile_against_the_runtime() -> None:
    _compile(TCP)
    _compile(UDP)
    _compile(CONSTANTS)
    _compile(BUILTINS)
    _compile(HELPERS)


EVENT = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT ticks;
INTEGER n;
EVENT { n = n + 1; ticks = n; }
PUSH go { n = 0; }
"""


def test_an_event_block_takes_no_number_and_registers_after_every_other_handler() -> None:
    cs = _translate(EVENT)
    assert _has(cs, "object Event ( Object __EventInfo__ )")
    assert _has(cs, "GO.OnDigitalPush.Add( new InputChangeHandlerWrapper( GO_OnPush_0, false ) );")
    assert cs.index("GO.OnDigitalPush.Add") < cs.index("OnEventStatement.Add( new InputChangeHandlerWrapper( Event, false ) );")


@pytest.mark.parametrize(
    "block, message",
    [("EVENT { n = 1; }\nEVENT { n = 2; }\n", "EVENT is declared twice"), ("THREADSAFE EVENT { n = 1; }\n", "THREADSAFE does not apply")],
)
def test_an_event_block_beyond_the_proven_shape_is_refused(block: str, message: str) -> None:
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(f"DIGITAL_INPUT go;\nINTEGER n;\n{block}PUSH go {{ }}\n")


def test_a_library_object_property_is_assigned_the_way_a_method_argument_crosses() -> None:
    closure = SimpleNamespace(assemblies=(), using_namespaces=(), resolve_type=lambda simple: SimpleNamespace(full_name=f"Lib.{simple}"))
    source = (
        '#SYMBOL_NAME "P"\n#USER_SIMPLSHARP_LIBRARY "Lib"\nDIGITAL_INPUT go;\nSTRING_INPUT address$[20];\nANALOG_INPUT level;\n'
        'Hub hub;\nPUSH go { hub.Address = address$; hub.Level = level; hub.Name = "x"; }\n'
    )
    cs = translate_source(source, stem="P", simplsharp=closure).csharp
    for expected in ("HUB . Address  =  ( ADDRESS__DOLLAR__  )  .ToString() ;", "HUB . Level = (ushort)( LEVEL .UshortValue ) ;", 'HUB . Name  =  ( "x"  )  .ToString() ;'):
        assert _has(cs, expected), expected


_LOCAL_OBJECT = (
    '#SYMBOL_NAME "P"\n#USER_SIMPLSHARP_LIBRARY "Lib"\nDIGITAL_INPUT go;\nSTRING_OUTPUT Hub$[20];\n'
    "FUNCTION Fill()\n{{\n    Hub hub;\n    {use}\n}}\nPUSH go {{ Fill(); }}\n"
)


def _library_closure():
    return SimpleNamespace(assemblies=(), using_namespaces=(), resolve_type=lambda simple: SimpleNamespace(full_name=f"Lib.{simple}"))


def test_a_local_of_a_library_type_is_built_where_it_is_declared() -> None:
    cs = translate_source(_LOCAL_OBJECT.format(use='hub.Start("x", "y");'), stem="P", simplsharp=_library_closure()).csharp
    assert _has(cs, "Lib.Hub HUB; HUB = new Lib.Hub();")
    assert _has(cs, 'HUB . Start ( "x", "y" )')


def test_a_library_object_local_cannot_be_assigned_whole_and_needs_a_library() -> None:
    with pytest.raises(SPlusTranslateError, match="library object"):
        translate_source(_LOCAL_OBJECT.format(use="hub = 1;"), stem="P", simplsharp=_library_closure())
    with pytest.raises(SPlusTranslateError, match="expected assignment or call"):
        translate_source(_LOCAL_OBJECT.format(use="").replace('#USER_SIMPLSHARP_LIBRARY "Lib"\n', ""), stem="P")


_TRACING = """\
DIGITAL_INPUT go;
INTEGER n;
PUSH go { Trace("seen %d", n); IF (n) Trace("again"); }
"""


def test_trace_is_left_out_unless_the_source_enables_it() -> None:
    off = _translate(_TRACING)
    assert [line.strip() for line in off.splitlines() if "Trace(" in line] == [
        '/* Trace( "seen {0:d}", (short)N) */ ;', '/* Trace( "again") */ ;',
    ]
    on = translate_source('#SYMBOL_NAME "P"\n#ENABLE_TRACE\n' + _TRACING, stem="P").csharp
    assert _has(on, 'Trace( "seen {0:d}", (short)N)')
    assert "TRACE omitted" not in on


def test_a_trace_that_is_left_out_is_still_checked() -> None:
    with pytest.raises(SPlusTranslateError, match="undeclared identifier"):
        _translate('DIGITAL_INPUT go;\nPUSH go { Trace("seen %d", nothing); }\n')
    with pytest.raises(SPlusTranslateError, match="requires a literal format string"):
        _translate("DIGITAL_INPUT go;\nINTEGER n;\nPUSH go { Trace(n); }\n")


SPAN_SOURCE = """\
#SYMBOL_NAME "Probe No *PP*abc*EPP*Span"
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
PUSH go
{
    INT*PP*one*EPP*EGER i;
    i = 2;
    level = i*PP*
    two*EPP* + 1;
}
"""


def test_an_inline_span_is_removed_wherever_it_stands_in_code() -> None:
    plain = SPAN_SOURCE.replace("*PP*one*EPP*", "").replace("*PP*\n    two*EPP*", "")
    assert translate_source(SPAN_SOURCE, stem="P").csharp == translate_source(plain, stem="P").csharp


def test_an_inline_span_keeps_the_line_numbers_after_it() -> None:
    with pytest.raises(SPlusTranslateError, match="line 10: "):
        translate_source(SPAN_SOURCE.replace("+ 1;", "+ 1;\n    i = ;"), stem="P")


@pytest.mark.parametrize(
    "statement, message",
    [
        ('text$ = "a*PP*b*EPP*c";', "inside a string literal"),
        ("i = 1; *PP*", "never closed"),
    ],
)
def test_an_inline_span_that_is_unproven_is_refused(statement: str, message: str) -> None:
    source = 'DIGITAL_INPUT go;\nSTRING_OUTPUT text$;\nPUSH go\n{\n    INTEGER i;\n    ' + statement + "\n}\n"
    with pytest.raises(SPlusTranslateError, match=message):
        translate_source(source, stem="P")


CONDITIONAL_SOURCE = """\
#SYMBOL_NAME "Probe"
//#DEFINE_CONSTANT FLAG 1
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
STRING_OUTPUT text$;
PUSH go
{
    #IF_NOT_DEFINED FLAG
        level = 1;
    #ENDIF

    #IF_DEFINED FLAG
        text$ = unseen(1, "never read");
        level = 2 +;
    #ENDIF
}
"""


def test_a_conditional_region_keeps_an_undefined_not_defined_body_and_drops_a_defined_body() -> None:
    cs = translate_source(CONDITIONAL_SOURCE, stem="P").csharp
    assert _has(
        cs,
        "__context__.SourceCodeLine = 8; __context__.SourceCodeLine = 9; LEVEL.Value = (ushort)(1);"
        " __context__.SourceCodeLine = 12;",
    )
    assert "SourceCodeLine = 10;" not in cs and "SourceCodeLine = 13;" not in cs and "unseen" not in cs.casefold()


def test_a_conditional_region_keeps_the_line_numbers_after_it() -> None:
    with pytest.raises(SPlusTranslateError, match="line 16: "):
        translate_source(CONDITIONAL_SOURCE.replace("    #ENDIF\n}", "    #ENDIF\n    i = ;\n}"), stem="P")


def test_a_conditional_directive_is_not_read_inside_a_comment() -> None:
    source = "DIGITAL_INPUT go;\nPUSH go\n{\n    /*\n    #IF_DEFINED X\n    */\n    // #ELSE\n}\n"
    translate_source(source, stem="P")


def test_inline_conditionals_keep_the_surviving_tokens_and_line_numbers():
    source = """ANALOG_OUTPUT value;
FUNCTION Main() {
    #IF_DEFINED Flag value = 12;
    value = 23; #ENDIF value = 34;
}
"""
    dropped = translate_source(source, stem="P").csharp
    assert "SourceCodeLine = 4;" in dropped and "( 34 )" in dropped and "( 12 )" not in dropped
    active = translate_source("#DEFINE_CONSTANT Flag 1\n" + source, stem="P").csharp
    assert all(f"( {n} )" in active for n in (12, 23, 34))


def test_expand_arguments_utf16_declarations_and_long_hex_formats():
    source = 'STRING s[12]; UTF16 STRING wide[10], many[2][10]; FUNCTION Main() { LONG_INTEGER n; MakeString(s, "%08LX", n); }'
    outputs = [translate_source(f"#DIGITAL_EXPAND {mode}\n" + source, stem="P").csharp
               for mode in ("AllWithAny", "Separately", "InputsWithOutputs", "InputsWithParams", "OutputsWithParams")]
    assert len(set(outputs)) == 1
    cs = outputs[0]
    assert "eEncodingASCII, 12" in cs and cs.count("eEncodingUTF16, 10") == 2 and '"{0:X8}"' in cs
    inherited = translate_source(source.replace("UTF16 STRING", "INHERIT STRING"), stem="P").csharp
    assert "eEncodingASCII, 12" in inherited and inherited.count("InheritedStringEncoding, 10") == 2


@pytest.mark.parametrize("series", [3, 4])
def test_an_inherited_string_keeps_its_own_encoding_in_stored_data(series):
    source = """#DEFAULT_NONVOLATILE
#ENCODING_ASCII
INHERIT STRING wide[10], words[2][8];
STRING plain[4];
FUNCTION Main() { wide=words[2]; }
"""
    cs = translate_source(source, stem="P", series=(series,)).csharp
    assert "_SplusNVRAM.WIDE" in cs and "_SplusNVRAM.WORDS" in cs
    assert "InheritedStringEncoding, 10" in cs and "InheritedStringEncoding, 8" in cs
    assert "eEncodingASCII, 4" in cs


@pytest.mark.parametrize(
    "source, message",
    [
        ("#DEFINE_CONSTANT FLAG 1\n#IF_DEFINED FLAG\n#ELSE\n#ENDIF\n", "takes none"),
        ("#IF_NOT_DEFINED FLAG\n#ELSE\n#ENDIF\n", "takes none"),
        ("#ELSE\n", "takes none"),
        ("#IF_SERIES2\n#ELSE\n#ELSE\n#ENDIF\n", "takes none"),
        ("#ENDIF\n", "without a conditional directive"),
        ("#IF_DEFINED FLAG\n", "never closed"),
        ("#IF_SERIES2\n#ELSE\n", "never closed"),
        ("#IF_SERIES3\n#ENDIF\n", "needs the target series"),
        ("#IF_DEFINED A\n#IF_SERIES2\n#ENDIF\n#ENDIF\n", "inside a dropped conditional region"),
        ("#IF_SERIES2\n#IF_DEFINED A\n#ELSE\n#ENDIF\n#ENDIF\n", "nested in a dropped series region"),
        ("#IF_DEFINED\n#ENDIF\n", "malformed conditional directive"),
        ("#IF_DEFINED 7\n#ENDIF\n", "malformed conditional directive"),
    ],
)
def test_a_conditional_form_the_vendor_rejects_or_no_evidence_covers_is_refused(source: str, message: str) -> None:
    with pytest.raises(SPlusTranslateError, match=message):
        translate_source("DIGITAL_INPUT go;\n" + source, stem="P")


def test_a_span_marker_inside_a_comment_is_left_alone() -> None:
    source = "DIGITAL_INPUT go;\nPUSH go\n{\n    // a *PP* note\n    /* *PP* */\n}\n"
    translate_source(source, stem="P")


@pytest.mark.parametrize(
    "statement, message",
    [
        ("i * 2;", "expected assignment or call, got symbol '\\*' after a Ident expression"),
        ("i i;", "expected assignment or call, got a name after a Ident expression"),
        ("i = 1 2;", "expected ';', got a number"),
        ("i = 1 \"s\";", "expected ';', got a string literal"),
        ("i = 1 if;", "expected ';', got keyword if"),
    ],
)
def test_a_parse_refusal_names_what_it_met(statement: str, message: str) -> None:
    source = "DIGITAL_INPUT go;\nPUSH go\n{\n    INTEGER i;\n    " + statement + "\n}\n"
    with pytest.raises(SPlusTranslateError, match=message):
        translate_source(source, stem="P")


def test_a_conditional_region_where_one_statement_is_expected_is_that_statement() -> None:
    source = "DIGITAL_INPUT go;\nANALOG_OUTPUT level;\nPUSH go\n{\n    if (go)\n        #IF_NOT_DEFINED A\n        level = 1;\n    #ENDIF\n    level = 2;\n}\n"
    cs = translate_source(source, stem="P").csharp
    assert _has(
        cs,
        "{ __context__.SourceCodeLine = 6; __context__.SourceCodeLine = 7; LEVEL.Value = (ushort)(1); }"
        " __context__.SourceCodeLine = 9; LEVEL.Value = (ushort)(2);",
    )


def test_a_constant_declared_as_a_character_is_its_code() -> None:
    source = """\
#DEFINE_CONSTANT SLASH '/'
#DEFINE_CONSTANT #TAB '\\x09'
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
PUSH go
{
    INTEGER c;
    c = 47;
    cSwitch (c)
    {
        case (SLASH): level = #TAB;
    }
}
"""
    cs = _translate(source)
    assert _has(cs, "case 47 :") and _has(cs, "LEVEL.Value = (ushort)(9);")

def test_tcp_server_lifetime_events_and_address_queries():
    source = """TCP_SERVER peer[89];
STRING host[64];
INTEGER port, result;
DIGITAL_INPUT go;
STRING_OUTPUT rx;
PUSH go {
    result = SocketServerStartListen(peer, host, port);
    result = SocketSend(peer, "test");
    result = SocketGetPortNumber(peer);
    result = SocketGetAddressAsRequested(peer, host);
    result = SocketGetRemoteIPAddress(peer, host);
    result = SocketServerStopListen(peer);
}
SOCKETCONNECT peer { result = 1; }
SOCKETDISCONNECT peer { result = 0; }
SOCKETRECEIVE peer { rx = peer.SocketRxBuf; }
SOCKETSTATUS peer { result = peer.SocketStatus; }
"""
    cs = _translate(source)
    for part in (
        "SplusTcpServer PEER;", "PEER = new SplusTcpServer(89, this);",
        "Functions.SocketServerStartListen(PEER, HOST, (ushort)(PORT))", 'Functions.SocketSend(PEER, "test")',
        "Functions.SocketGetPortNumber(PEER)", "Functions.SocketGetAddressAsRequested(PEER, ref HOST)",
        "Functions.SocketGetRemoteIPAddress(PEER, ref HOST)", "Functions.SocketServerStopListen(PEER)",
        "PEER.OnSocketConnect.Add(", "PEER.OnSocketDisconnect.Add(", "PEER.OnSocketReceive.Add(", "PEER.OnSocketStatus.Add(",
        "PEER.SocketRxBuf", "PEER.SocketStatus",
    ):
        assert _has(cs, part), part
