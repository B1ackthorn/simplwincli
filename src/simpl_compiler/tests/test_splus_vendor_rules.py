"""Translator rules read from the vendor's SIMPL+ compiler, on synthetic sources."""

from __future__ import annotations


import pytest

from simpl_compiler.splus_managed import ManagedCompileError, compile_assembly
from simpl_compiler.splus_translate import SPlusTranslateError, translate_source
from simpl_compiler.tests.owner_inputs import owner_input

REFERENCE_DIR = owner_input("splus-references")


def _translate(source: str, **options) -> str:
    return translate_source('#SYMBOL_NAME "P"\n' + source, stem="P", **options).csharp


def _squash(text: str) -> str:
    return "".join(text.split())


def _has(cs: str, expected: str) -> bool:
    return _squash(expected) in _squash(cs)


def _order(cs: str, *fragments: str) -> bool:
    """Whether the fragments occur in ``cs`` in the order given."""

    squashed, at = _squash(cs), 0
    for fragment in fragments:
        at = squashed.find(_squash(fragment), at)
        if at < 0:
            return False
        at += 1
    return True


def test_signed_parameters_have_numeric_slots_and_read_their_runtime_values():
    from simpl_compiler.table_route.splus_slots import declared_slots

    source = """DIGITAL_INPUT choose;
    ANALOG_OUTPUT result;
    SIGNED_INTEGER_PARAMETER trim, trims[2];
    SIGNED_LONG_INTEGER_PARAMETER offset, offsets[2];
    PUSH choose { result = trim + offset; result = trims[1] + offsets[2]; }
    """
    cs = _translate(source)
    assert _has(cs, "ShortParameter TRIM;") and _has(cs, "IntParameter OFFSET;")
    assert _has(cs, "TRIM.Value + OFFSET.Value") and _has(cs, "TRIMS[1].Value + OFFSETS[2].Value")
    assert _has(cs, "TRIMS = new InOutArray<ShortParameter>(2, this);;")
    slots = dict(declared_slots(source.encode()))
    assert [slots[f"ParamSigType{i}"] for i in range(2, 8)] == ["Numeric"] * 6
    with pytest.raises(SPlusTranslateError, match="parameter is read-only"):
        _translate("SIGNED_LONG_INTEGER_PARAMETER offset; FUNCTION Main() { offset=1; }")


def test_incomplete_percent_fields_at_the_end_of_a_format_and_literal_punctuation():
    cs = _translate('STRING_OUTPUT txt; FUNCTION Main() { MakeString(txt,"%s% ","x"); MakeString(txt,"p%?"); MakeString(txt,"%0d",3); }')
    assert _has(cs, '"{0}", "x"') and '"p%?"' in cs
    assert _has(cs, '"{0:d}", (short)3')


def test_zero_width_fields_use_their_plain_conversion():
    source = 'STRING_OUTPUT txt; INTEGER n; FUNCTION Main() { MakeString(txt,"%0d%0i%0u%0x%0ld%0lu%0s",n,n,n,n,n,n,"a"); }'
    assert _translate(source) == _translate(source.replace("%0", "%"))


def test_resize_counts_follow_the_rank_of_the_numeric_array():
    source = """INTEGER a[3], other[4], grid[2][3], n; FUNCTION Main() {
        ResizeArray(a, GetNumArrayRows(grid)); n=ResizeArray(a, GetNumArrayCols(other)); }"""
    cs = _translate(source)
    assert _has(cs, "ref A, (int)Functions.GetNumArrayRows(GRID), null")
    assert _has(cs, "ref A, (int)Functions.GetNumArrayCols(OTHER), null")
    with pytest.raises(SPlusTranslateError, match="two-dimensional"):
        _translate(source.replace("Rows(grid)", "Rows(other)"))


def test_negation_in_parentheses_uses_the_number_type_at_the_start_of_the_group():
    source = """INTEGER u; SIGNED_INTEGER s; SIGNED_LONG_INTEGER wide;
    FUNCTION Main() { s=2*(-1+u); IF((s>=-2) && (u>=-3)) u=1;
        IF(s>=-4) u=1; IF(((s+1)>=-5)) u=1; wide=(s+-6); }"""
    cs = _translate(source)
    for part in ("Functions.ToSignedLongInteger(-(1))", "S>=Functions.ToSignedInteger(-(2))",
                 "U>=Functions.ToInteger(-(3))", "S>=Functions.ToSignedLongInteger(-(4))",
                 "(S+1)>=Functions.ToInteger(-(5))", "S+Functions.ToSignedInteger(-(6))"):
        assert _has(cs, part), part


@pytest.mark.parametrize("kind", ["ANALOG_INPUT", "ANALOG_OUTPUT", "DIGITAL_INPUT", "INTEGER_PARAMETER"])
def test_group_starting_with_a_signal_or_numeric_parameter_uses_an_unsigned_word(kind):
    cs = _translate(f"{kind} signal; INTEGER n; FUNCTION Main() {{ IF((signal > -3) && (signal < 4)) n=1; }}")
    assert _has(cs, "> Functions.ToInteger(-(3))")


def test_directives_and_declarations_keep_their_lexical_context():
    source = """#LARGE_STACK
#DEFINE_CONSTANT limit$ 6
/*
#DEFINE_CONSTANT limit$ 99
#USER_SIMPLSHARP_LIBRARY "Ignore"
*/
ANALOG_INPUT #position;
ANALOG_OUTPUT picked;
FUNCTION Main() { picked = #position + limit$; }
"""
    cs = translate_source("\ufeff" + source, stem="P").csharp
    assert _has(cs, "__POUND__POSITION.UshortValue + 6")
    assert cs == translate_source(source.replace("#LARGE_STACK", ""), stem="P").csharp
    with pytest.raises(SPlusTranslateError, match="undefined constant"):
        _translate(source.replace("= #position", "= #absent"))


def test_local_structure_and_file_arrays_construct_each_element_and_pass_handles():
    source = """STRUCTURE Entry { INTEGER num; };
    FILE_INFO files[2];
    INTEGER n;
    FUNCTION Check(FILE_INFO f[]) { n=FindNext(f[n]); }
    FUNCTION Main() {
        DYNAMIC Entry rows[2];
        FILE_INFO local[3];
        ResizeStructureArray(rows, n); n=GetNumStructureArrayCols(rows);
        n=local[1].iDate; Check(files);
    }"""
    cs = _translate(source)
    for fragment in ("ROWS = new ENTRY[3]", "ROWS[i] = new ENTRY(this, true)",
                     "ROWS[i].PopulateCustomAttributeList(false)", "LOCAL = new FILE_INFO[4]",
                     "FILES[i].PopulateDefaults()", "Functions.GetNumArrayCols(ROWS)", "LOCAL[1].iDate",
                     "FILE_INFO [] F", "FindNext(ref F[N])", "CHECK(__context__, FILES)"):
        assert _has(cs, fragment), fragment


def test_nonbreaking_space_separates_tokens_and_preserves_the_literal_character():
    from simpl_compiler.splus_translate import translate_module_bytes

    source = 'STRING_OUTPUT label; INTEGER n; FUNCTION Main() { n\xa0=1; label="a\xa0b"; }'
    for encoding in ("latin-1", "utf-8"):
        cs = translate_module_bytes(source.encode(encoding), stem="Space").csharp
        assert _has(cs, "N=(ushort)(1)") and '"a\\u00a0b"' in cs


def test_ramp_member_widths_and_output_reference():
    cs = _translate("""ANALOG_INPUT sensed; ANALOG_OUTPUT output;
        RAMP_INFO infos[2]; INTEGER n;
        FUNCTION Main() { infos[1].rampUpperBound=sensed; infos[1].rampLowerBound=sensed;
                         infos[1].rampBaseValue=sensed; infos[1].rampIsRunnable=sensed;
                         infos[n].rampTargetValue=-sensed; infos[1].rampTransitionTime=sensed;
                         infos[2].rampIsAbsolute=sensed; n=CreateRamp(output, infos[n]); }""")
    for fragment in ("rampTargetValue=(int)(Functions.ToLongInteger(-(SENSED.IntValue)))",
                     "rampTransitionTime=(uint)(SENSED.UintValue)", "rampIsAbsolute=(ushort)(SENSED.UshortValue)",
                     "rampUpperBound=(int)(SENSED.IntValue)", "rampLowerBound=(int)(SENSED.IntValue)",
                     "rampBaseValue=(int)(SENSED.IntValue)", "rampIsRunnable=(ushort)(SENSED.UshortValue)",
                     "CreateRamp(OUTPUT, ref INFOS[N])"):
        assert _has(cs, fragment), fragment


def test_string_array_sizes_and_runtime_calls():
    cs = _translate("""INTEGER n; STRING words[2][20], msg[20]; INTEGER_PARAMETER bank[3];
        STRUCTURE Entry { INTEGER tag; }; Entry row;
        FUNCTION Main() {
            SIGNED_INTEGER total;
            ResizeArray(words,n+1,n); n=ResizeArray(words,n+1,n);
            n=SetByte(msg, 1, n); n=IsParameterDefined(bank[n]);
            n=SendMail(msg,msg,msg,msg,msg,msg,msg,msg);
            ReadStructure(n,row,total); WriteStructure(n,row,total);
        }""")
    for fragment in ("ResizeArray(ref WORDS,(int)(N+1),(int)N,null)",
                     "ResizeArray(ref WORDS,((int)N+1),(int)N,null)", "SetByte(MSG,(ushort)(1),(ushort)(N))",
                     "IsParameterDefined(BANK[N])", "SendMail(MSG,MSG,MSG,MSG,MSG,MSG,MSG,MSG)",
                     "ReadStructure((short)(N),ROW,ref TOTAL)", "WriteStructure((short)(N),ROW,ref TOTAL)"):
        assert _has(cs, fragment), fragment


def test_sender_address_is_read_in_a_udp_receive_event():
    source = "UDP_SOCKET sock[80]; STRING addr[40]; INTEGER n;\nSOCKETRECEIVE sock { n=SocketGetSenderIPAddress(sock,addr); }"
    assert _has(_translate(source), "Functions.SocketGetSenderIPAddress(SOCK,ref ADDR)")
    with pytest.raises(SPlusTranslateError, match="requires a SOCKETRECEIVE"):
        _translate(source.replace("SOCKETRECEIVE sock", "FUNCTION Main()"))


def test_continue_in_a_loop_negative_case_and_callback_array():
    source = """INTEGER n, values[2];
    CALLBACK FUNCTION Copy(INTEGER items[]) { n=items[1]; }
    FUNCTION Main() { WHILE(n<4) { n=n+1; IF(n=2) CONTINUE; }
        CSWITCH(n) { CASE(-1): Copy(values); } }"""
    cs = _translate(source)
    for fragment in ("continue;", "case -1:", "void COPY(ushort [] ITEMS)", "COPY((ushort[])(VALUES))"):
        assert _has(cs, fragment), fragment
    with pytest.raises(SPlusTranslateError, match="enclosing loop"):
        _translate("FUNCTION Main() { CONTINUE; }")


def test_callback_find_and_reverse_find_read_the_managed_string():
    cs = _translate('INTEGER n; CALLBACK FUNCTION Match(STRING word) { n=Find("x",word); n=ReverseFind(word,"x",3); }')
    assert _has(cs, 'Functions.Find("x",WORD.ToString())')
    assert _has(cs, 'Functions.ReverseFind(WORD.ToString(),"x",3)')


def test_storage_on_a_structure_definition_sets_its_members_independently_of_the_variable():
    from simpl_compiler.table_route.splus_storage import claim

    decl = "NONVOLATILE STRUCTURE Pair { INTEGER tag; };\n"
    cs = _translate(decl + "Pair rows[3];")
    assert "[SplusStructAttribute(0, false, true)]" in cs and _has(cs, "ROWS[i] = new PAIR(this, true)")
    assert claim(decl + "Pair rows[3];") == 0
    assert claim(decl + "NONVOLATILE Pair rows[3];") == claim(decl.replace("NONVOLATILE ", "") + "NONVOLATILE Pair rows[3];")


def test_mutex_is_constructed_by_simplsharp_initialization():
    source = "CMutex gate,other; INTEGER n; FUNCTION Main() { n=gate.waitformutex(); other.ReleaseMutex(); }"
    cs = _translate(source)
    assert _has(cs, "__CMutex__ GATE;")
    assert _has(cs, "LogosSimplSharpInitialize() { GATE = new __CMutex__();")
    assert _has(cs, "OTHER = new __CMutex__()")
    assert _has(cs, "GATE.WaitForMutex()") and _has(cs, "OTHER.ReleaseMutex()")
    with pytest.raises(SPlusTranslateError, match="has no value"):
        _translate(source.replace("n=gate.waitformutex()", "n=gate.releasemutex()"))


def test_rotations_take_the_width_of_the_left_operand_and_preserve_nested_braces():
    source = """ANALOG_INPUT level; INTEGER k, vals[2]; SIGNED_LONG_INTEGER wide;
    FUNCTION Main() {{ k=(level {{ 1); wide=(k+1 }} k); k=(vals[k] {{ 1); }}"""
    cs = _translate(source)
    for part in ("Functions.RotateLeft((ushort)LEVEL.UshortValue,1)",
                 "Functions.RotateRightLong((uint)(K+1),K)", "Functions.RotateLeftLong((uint)VALS[K],1)"):
        assert _has(cs, part), part


def test_file_info_reference_formals_take_array_variables_and_elements():
    cs = _translate("""FILE_INFO files[2]; INTEGER n;
        FUNCTION Check(BYREF FILE_INFO item, READONLYBYREF FILE_INFO allFiles[]) { n=FindNext(item); }
        FUNCTION Main() { Check(files[n], files); }""")
    assert _has(cs, "ref FILE_INFO ITEM, ref FILE_INFO [] ALLFILES")
    assert _has(cs, "CHECK(__context__, ref FILES[N], ref FILES)")


CALLS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
INTEGER total;
FUNCTION Tick(INTEGER a) { out = a; }
INTEGER_FUNCTION Twice(INTEGER a) { RETURN (a * 2); }
STRING_FUNCTION Label(INTEGER a) { RETURN (ITOA(a)); }
PUSH go
{
    Call Tick(level);
    CALL Twice(3);
    call Label(4);
    if (level > 2) call Tick(6);
    Tick(5);
}
"""


def test_call_is_the_call_statement_of_a_declared_function() -> None:
    cs = _translate(CALLS)
    assert _has(cs, "TICK ( __context__ , (ushort)( LEVEL .UshortValue )) ;")
    assert _has(cs, "TWICE ( __context__ , (ushort)( 3 )) ;")
    assert _has(cs, "LABEL ( __context__ , (ushort)( 4 )) ;")
    assert _has(cs, "{ __context__.SourceCodeLine = 14; TICK ( __context__ , (ushort)( 6 )) ; }")
    # The keyword changes nothing: the plain call statement has the same shape.
    assert _has(cs, "TICK ( __context__ , (ushort)( 5 )) ;")


@pytest.mark.parametrize("statement", ["Call Print(\"x\");", "Call Missing(1);", "Call total(1);"])
def test_call_of_anything_but_a_declared_function_is_refused(statement: str) -> None:
    with pytest.raises(SPlusTranslateError, match="CALL names no function the module declares"):
        _translate(CALLS.replace("Call Tick(level);", statement))


def test_call_needs_an_argument_list() -> None:
    with pytest.raises(SPlusTranslateError, match="expected '\\('"):
        _translate(CALLS.replace("Call Tick(level);", "Call Tick;"))


CONDITIONAL = """\
#DEFINE_CONSTANT HAVE 1
#IF_DEFINED HAVE
#CATEGORY "0"
#DEFINE_CONSTANT INNER 7
#ENDIF
#IF_DEFINED MISSING
#CATEGORY "1"
#ELSE
#DEFINE_CONSTANT OTHER 11
#ENDIF
#IF_NOT_DEFINED OTHER
#DEFINE_CONSTANT THIRD 13
#ENDIF
#IF_DEFINED LATER
#DEFINE_CONSTANT EARLY 15
#ENDIF
#DEFINE_CONSTANT LATER 1
DIGITAL_INPUT go;
ANALOG_OUTPUT out, mirror;
#IF_NOT_DEFINED MISSING
INTEGER extra;
#ENDIF
#IF_DEFINED MISSING
INTEGER never;
#ENDIF
#IF_DEFINED HAVE
FUNCTION Present() { mirror = INNER; }
#ENDIF
PUSH go
{
#IF_DEFINED HAVE
    out = 1;
    #IF_DEFINED MISSING
    out = 2;
    #ELSE
    out = 3;
    #ENDIF
    out = 4;
#ENDIF
#IF_NOT_DEFINED HAVE
    out = 5;
#ENDIF
#IF_NOT_DEFINED EARLY
    out = THIRD;
#ENDIF
#IF_DEFINED ON
    extra = 6;
#ENDIF
#IF_DEFINED extra
    out = 8;
#ENDIF
    Call Present();
}
"""


def test_a_conditional_test_holds_for_a_constant_defined_above_it_or_by_the_language() -> None:
    cs = _translate(CONDITIONAL)
    body = cs[cs.index("GO_OnPush_0") :]
    values = [part.split(")")[0] for part in _squash(body).split("OUT.Value=(ushort)(")[1:]]
    assert values == ["1", "4", "13"]
    assert _has(cs, "ushort EXTRA") and "NEVER" not in cs
    assert _has(cs, "private void PRESENT") and _has(cs, "MIRROR .Value = (ushort) ( 7 )")
    # ON is defined by the language; a variable is not a constant.
    assert _has(cs, "EXTRA = (ushort) ( 6 )") and "( 8 )" not in cs


def test_a_conditional_directive_inside_a_function_leaves_its_line_and_nothing_at_its_end() -> None:
    cs = _translate("DIGITAL_INPUT go;\nANALOG_OUTPUT out;\nPUSH go\n{\n#IF_DEFINED A\n    out = 1;\n#ENDIF\n    out = 2;\n}\n")
    assert _has(cs, "__context__.SourceCodeLine = 6; __context__.SourceCodeLine = 9; OUT .Value = (ushort) ( 2 ) ;")


@pytest.mark.parametrize("directive", ["IF_SERIES4", "IF_SERIES3", "IF_DEFINED missing"])
def test_semicolons_after_endif_are_statements_outside_the_region(directive):
    source = f"DIGITAL_INPUT go;\nPUSH go {{\n#{directive}\n\n#ENDIF ; // comment\n}}"
    assert _has(_translate(source, series=(4,)), "__context__.SourceCodeLine = 6; ;")


SERIES = """\
#IF_SERIES2
#DEFINE_CONSTANT WHICH 2
#ELSE
#DEFINE_CONSTANT WHICH 34
#ENDIF
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
PUSH go
{
    out = WHICH;
#IF_SERIES3
    out = 3;
#ELSE
    out = 30;
#ENDIF
#IF_SERIES4
    out = 4;
#ENDIF
}
"""


@pytest.mark.parametrize("series, values", [((3,), ["34", "3"]), ((4,), ["34", "30", "4"]), ((2, 3, 4), ["34", "30", "4"])])
def test_a_series_conditional_holds_for_the_series_the_csharp_is_generated_for(series, values) -> None:
    cs = _translate(SERIES, series=series)
    assert [part.split(")")[0] for part in _squash(cs).split("OUT.Value=(ushort)(")[1:]] == values


def test_the_two_series_branch_is_never_generated_and_needs_no_target() -> None:
    cs = _translate(SERIES.split("#IF_SERIES3")[0] + "}\n")
    assert _has(cs, "OUT .Value = (ushort) ( 34 )")


def test_a_series_conditional_without_a_stated_target_is_refused() -> None:
    with pytest.raises(SPlusTranslateError, match="#if_series3 needs the target series"):
        _translate(SERIES)


TYPED = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
volatile digital_output done;
VOLATILE ANALOG_OUTPUT out;
VOLATILE SIGNED_LONG_INTEGER wide[2];
LONG_INTEGER grid[1][2];
NONVOLATILE SIGNED_INTEGER kept[2];
NONVOLATILE LONG_INTEGER big;
VOLATILE INTEGER plain[3];
VOLATILE STRING text[8];
LONG_INTEGER count;
SIGNED_INTEGER small;
STRUCTURE Load
{
    INTEGER a;
    SIGNED_LONG_INTEGER level;
    STRING label[10];
    LONG_INTEGER totals[3];
    SIGNED_INTEGER steps[2];
    INTEGER cells[2][3];
    STRING names[2][8];
};
Load one;
Load many[3];
PUSH go
{
    count = 100000;
    small = small - 1;
    big = count;
    kept[1] = small;
    wide[2] = level;
    grid[1][2] = count;
    one.level = one.level - 10;
    one.totals[1] = count;
    one.steps[2] = small;
    one.cells[1][2] = 9;
    one.names[1] = "x";
    many[2].level = one.level;
    out = one.cells[1][2] + many[1].totals[3];
    done = 1;
}
"""


def test_a_global_of_each_number_type_is_declared_stored_and_assigned_as_its_type() -> None:
    cs = _translate(TYPED)
    assert _has(cs, "uint COUNT = 0;") and _has(cs, "short SMALL = 0;") and _has(cs, "int [] WIDE;") and _has(cs, "uint [,] GRID;")
    assert _has(cs, "[SplusStructAttribute(0, false, true)] public short [] KEPT;")
    assert _has(cs, "[SplusStructAttribute(1, false, true)] public uint BIG = 0;")
    assert _has(cs, "COUNT = (uint) ( 100000 ) ;") and _has(cs, "SMALL = (short) ( (SMALL - 1) ) ;")
    assert _has(cs, "_SplusNVRAM.BIG = (uint) ( COUNT ) ;") and _has(cs, "_SplusNVRAM.KEPT[ 1] = (short) ( SMALL ) ;")
    assert _has(cs, "WIDE[ 2] = (int) ( LEVEL .IntValue ) ;") and _has(cs, "GRID[ 1 , 2] = (uint) ( COUNT ) ;")


def test_globals_are_allocated_in_the_vendors_passes_by_type() -> None:
    cs = _translate(TYPED)
    # INTEGER arrays, SIGNED_INTEGER, LONG_INTEGER (one dimension before two), SIGNED_LONG_INTEGER, then strings.
    assert _order(
        cs,
        "PLAIN = new ushort[ 4 ];",
        "_SplusNVRAM.KEPT = new short[ 3 ];",
        "GRID = new uint[ 2 , 3 ];",
        "WIDE = new int[ 3 ];",
        "TEXT = new CrestronString(",
        "ONE = new LOAD( this, true );",
        "MANY = new LOAD[ 4 ];",
    )


def test_volatile_on_a_signal_changes_nothing_and_nonvolatile_is_refused() -> None:
    cs = _translate(TYPED)
    assert _has(cs, "Crestron.Logos.SplusObjects.DigitalOutput DONE;") and _has(cs, "DONE .Value = (ushort) ( 1 ) ;")
    with pytest.raises(SPlusTranslateError, match="NONVOLATILE does not apply"):
        _translate(TYPED.replace("VOLATILE ANALOG_OUTPUT out;", "NONVOLATILE ANALOG_OUTPUT out;"))


def test_a_structure_member_of_each_number_type_and_shape() -> None:
    cs = _translate(TYPED)
    assert _has(cs, "public ushort A = 0;") and _has(cs, "public int LEVEL = 0;")
    assert _has(cs, "public uint [] TOTALS;") and _has(cs, "public short [] STEPS;") and _has(cs, "public ushort [,] CELLS;")
    # The constructor allocates in the same passes as the module's globals.
    assert _order(
        cs,
        "CELLS = new ushort[ 3,4 ];",
        "STEPS = new short[ 3 ];",
        "TOTALS = new uint[ 4 ];",
        "LABEL = new CrestronString(",
        "NAMES = new CrestronString[ 3 ];",
    )
    assert _has(cs, "ONE.LEVEL = (int) ( (ONE.LEVEL - 10) ) ;")
    assert _has(cs, "ONE.TOTALS[ 1 ] = (uint) ( COUNT ) ;") and _has(cs, "ONE.STEPS[ 2 ] = (short) ( SMALL ) ;")
    assert _has(cs, "ONE.CELLS[ 1 , 2 ] = (ushort) ( 9 ) ;") and _has(cs, 'ONE.NAMES[ 1 ] .UpdateValue ( "x" ) ;')
    assert _has(cs, "MANY[ 2 ].LEVEL = (int) ( ONE.LEVEL ) ;")
    assert _has(cs, "OUT .Value = (ushort) ( (ONE.CELLS[ 1 , 2 ] + MANY[ 1 ].TOTALS[ 3 ]) ) ;")


WAITS = """\
DIGITAL_INPUT go, stop;
ANALOG_OUTPUT out;
FUNCTION Later()
{
    WAIT (100) { out = 1; }
    WAIT (200, Named) { out = 2; }
}
PUSH go
{
    WAIT (300)
    {
        out = 3;
        WAIT (400) { out = 4; }
    }
}
FUNCTION After()
{
    WAIT (500) { out = 5; }
}
RELEASE stop
{
    WAIT (600, Second) { out = 6; }
}
FUNCTION Main()
{
    WAIT (700) { out = 7; }
}
"""


def test_wait_callbacks_are_declared_and_initialised_in_source_order() -> None:
    cs = _translate(WAITS)
    names = [
        "__SPLS_TMPVAR__WAITLABEL_0__", "NAMED", "__SPLS_TMPVAR__WAITLABEL_1__", "__SPLS_TMPVAR__WAITLABEL_2__",
        "__SPLS_TMPVAR__WAITLABEL_3__", "SECOND", "__SPLS_TMPVAR__WAITLABEL_4__",
    ]
    assert _order(cs, *(f"private WaitFunction {name}_Callback;" for name in names))
    assert _order(cs, *(f"{name}_Callback = new WaitFunction( {name}_CallbackFn );" for name in names))
    assert _has(cs, 'CreateWait ( "__SPLS_TMPVAR__WAITLABEL_3__" , 500 , __SPLS_TMPVAR__WAITLABEL_3___Callback ) ;')


def test_setarray_fills_a_string_array_with_a_string_as_it_is() -> None:
    source = 'DIGITAL_INPUT go;\nSTRING queue[3][10], text[4];\nPUSH go\n{\n    SetArray(queue, "");\n    SetArray(queue, text);\n    SetArray(queue, 65);\n}\n'
    cs = _translate(source)
    assert _has(cs, 'Functions.SetArray ( QUEUE , "" ) ;') and _has(cs, "Functions.SetArray ( QUEUE , TEXT ) ;")
    assert _has(cs, "Functions.SetArray ( QUEUE , Convert.ToChar( 65 ).ToString() ) ;")


FUNCTIONS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
INTEGER total, numbers[4];
NONVOLATILE INTEGER kept;
LONG_INTEGER big, bigs[3];
SIGNED_INTEGER small;
SIGNED_LONG_INTEGER wide;
STRING text[20], texts[3][10];
LONG_INTEGER_FUNCTION Twice(LONG_INTEGER a) { RETURN (a * 2); }
SIGNED_INTEGER_FUNCTION Back(SIGNED_INTEGER a) { RETURN (0 - a); }
SIGNED_LONG_INTEGER_FUNCTION Pick(SIGNED_LONG_INTEGER a, INTEGER b) { IF (b > 1) { RETURN (a); } }
FUNCTION Set(BYREF INTEGER a, BYVAL INTEGER b, INTEGER c) { a = b + c; }
FUNCTION Each(BYREF LONG_INTEGER a, BYREF SIGNED_INTEGER b, BYREF SIGNED_LONG_INTEGER c) { a = a + 1; b = b - 1; c = c - 1; }
INTEGER_FUNCTION Mix(STRING s, BYREF STRING t, READONLYBYREF INTEGER r, READONLYBYREF STRING rs) { t = s; RETURN (r + Len(rs)); }
FUNCTION Arrays(INTEGER a[], BYREF INTEGER b[], STRING c[], BYREF STRING d[], LONG_INTEGER e[]) { a[1] = b[2] + e[1]; d[1] = c[2]; }
FUNCTION On(BYREF INTEGER a, INTEGER b, INTEGER c[], STRING d[]) { Set(a, 1, 2); Set(b, 1, 2); Arrays(c, c, d, d, bigs); }
PUSH go
{
    INTEGER one, some[3];
    STRING local[10];
    big = Twice(level);
    small = Back(small);
    wide = Pick(wide, 2);
    Set(total, level, 3);
    Set(one, numbers[1], 2);
    Set(kept, 1, 2);
    Each(big, small, wide);
    total = Mix(text, text, total, local);
    total = Mix("lit", local, one, text);
    Arrays(numbers, numbers, texts, texts, bigs);
    Arrays(some, some, texts, texts, bigs);
    On(total, total, numbers, texts);
}
"""


def test_a_value_function_returns_a_number_of_its_own_type() -> None:
    cs = _translate(FUNCTIONS)
    assert _has(cs, "private uint TWICE ( SplusExecutionContext __context__, uint A )") and _has(cs, "return (uint)( (A * 2) );")
    assert _has(cs, "private short BACK ( SplusExecutionContext __context__, short A )") and _has(cs, "return (short)( (0 - A) );")
    assert _has(cs, "private int PICK ( SplusExecutionContext __context__, int A, ushort B )")
    assert _has(cs, "return (int)( A ); } return 0; // default return value (none specified in module) }")


def test_parameters_are_values_references_and_arrays_of_their_types() -> None:
    cs = _translate(FUNCTIONS)
    assert _has(cs, "private void SET ( SplusExecutionContext __context__, ref ushort A, ushort B, ushort C )")
    assert _has(cs, "private void EACH ( SplusExecutionContext __context__, ref uint A, ref short B, ref int C )")
    assert _has(cs, "private ushort MIX ( SplusExecutionContext __context__, CrestronString S, ref CrestronString T, ref ushort R, ref CrestronString RS )")
    assert _has(cs, "private void ARRAYS ( SplusExecutionContext __context__, ushort [] A, ref ushort [] B, CrestronString [] C, ref CrestronString [] D, uint [] E )")
    assert _has(cs, "A [ 1] = (ushort) ( (B[ 2 ] + E[ 1 ]) ) ;") or _has(cs, "A[ 1] = (ushort) ( (B[ 2 ] + E[ 1 ]) ) ;")


def test_arguments_are_cast_passed_by_reference_or_passed_as_arrays() -> None:
    cs = _translate(FUNCTIONS)
    # A value is written as the parameter's type, an analog input read as that type.
    assert _has(cs, "BIG = (uint) ( TWICE ( __context__ , (uint)( LEVEL.UintValue ) ) ) ;")
    assert _has(cs, "SET ( __context__ , ref TOTAL , (ushort)( LEVEL.UshortValue ) , (ushort)( 3 ) ) ;")
    assert _has(cs, "SET ( __context__ , ref ONE , (ushort)( NUMBERS[ 1 ] ) , (ushort)( 2 ) ) ;")
    # A stored variable is passed where it lives.
    assert _has(cs, "SET ( __context__ , ref _SplusNVRAM.KEPT , (ushort)( 1 ) , (ushort)( 2 ) ) ;")
    assert _has(cs, "EACH ( __context__ , ref BIG , ref SMALL , ref WIDE ) ;")
    assert _has(cs, "MIX ( __context__ , TEXT , ref TEXT , ref TOTAL , ref LOCAL )")
    assert _has(cs, 'MIX ( __context__ , "lit" , ref LOCAL , ref ONE , ref TEXT )')
    assert _has(cs, "ARRAYS ( __context__ , (ushort[])( NUMBERS ) , ref NUMBERS , TEXTS , ref TEXTS , (uint[])( BIGS ) ) ;")
    assert _has(cs, "ARRAYS ( __context__ , (ushort[])( SOME ) , ref SOME , TEXTS , ref TEXTS , (uint[])( BIGS ) ) ;")
    # A function hands on its own number parameters, by reference or by value, and its arrays.
    assert _has(cs, "SET ( __context__ , ref A , (ushort)( 1 ) , (ushort)( 2 ) ) ;")
    assert _has(cs, "SET ( __context__ , ref B , (ushort)( 1 ) , (ushort)( 2 ) ) ;")
    assert _has(cs, "ARRAYS ( __context__ , (ushort[])( C ) , ref C , D , ref D , (uint[])( BIGS ) ) ;")


@pytest.mark.parametrize(
    "call, message",
    [
        ("Set(level, 1, 2);", "takes a variable of type INTEGER"),
        ("Set(out, 1, 2);", "takes a variable of type INTEGER"),
        ("Set(numbers[1], 1, 2);", "takes a variable of type INTEGER"),
        ("Set(small, 1, 2);", "takes a variable of type INTEGER"),
        ("Set(5, 1, 2);", "takes a variable of type INTEGER"),
        ('total = Mix(text, text, total, "lit");', "takes a variable of type STRING"),
        ("total = Mix(text, texts[1], total, text);", "takes a variable of type STRING"),
        ("Arrays(numbers, bigs, texts, texts, bigs);", "takes an array of type INTEGER"),
        ("Arrays(total, numbers, texts, texts, bigs);", "takes an array of type INTEGER"),
    ],
)
def test_an_argument_the_vendor_compiler_rejects_by_reference_is_refused(call: str, message: str) -> None:
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(FUNCTIONS.replace("    Each(big, small, wide);", f"    {call}"))


def test_a_string_parameter_cannot_be_handed_on_by_reference() -> None:
    source = FUNCTIONS.replace("{ t = s; RETURN (r + Len(rs)); }", "{ t = s; RETURN (Mix(s, t, r, rs)); }")
    with pytest.raises(SPlusTranslateError, match="cannot be handed on by reference"):
        _translate(source)


POSITIONS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
STRING_INPUT in$[20];
ANALOG_INPUT levels[3];
ANALOG_OUTPUT out;
DIGITAL_OUTPUT beep;
INTEGER total, numbers[4];
LONG_INTEGER big, bigs[3];
SIGNED_INTEGER small;
SIGNED_LONG_INTEGER wide;
STRING text[40];
STRUCTURE Item { INTEGER a; SIGNED_LONG_INTEGER w; LONG_INTEGER l; };
Item one;
LONG_INTEGER_FUNCTION Twice(LONG_INTEGER a) { RETURN (level + a); }
SIGNED_INTEGER_FUNCTION Back(SIGNED_INTEGER a) { RETURN (-a); }
INTEGER_FUNCTION Ints(INTEGER a, SIGNED_INTEGER b, LONG_INTEGER c, SIGNED_LONG_INTEGER d) { RETURN (-a); }
INTEGER_FUNCTION None() { RETURN (1); }
PUSH go
{
    INTEGER i;
    SIGNED_INTEGER s;
    big = level + 1;
    small = levels[2] - 3;
    wide = Len(text) + level;
    bigs[level] = numbers[level];
    total = big + level;
    small = Ints(level + 1, 2, 3, 4) + level;
    small = None() + level;
    total = -level;
    small = -small;
    wide = -wide;
    big = -small + -total;
    total = Ints(-1, -2, -3, -4);
    numbers[-small] = numbers[-total];
    total = (-small < 3);
    big = Abs(-small) + Max(-1, level);
    one.a = -1;
    one.w = -total;
    IF (-small < 3) { out = -small; }
    WHILE (-total > 5) { total = total + 1; }
    DO { total = total + 1; } UNTIL (-total > 3);
    FOR (i = -1 TO -total STEP -2) { out = i; }
    FOR (s = level TO 3) { out = s; }
    FOR (big = level TO 3) { out = 1; }
    MAKESTRING(text, "%d %u %ld %lu", -small, -total, wide, big);
    Delay(-total);
    Pulse(-total, beep);
    Pulse(i, beep);
    WAIT (-total) { out = 5; }
    CSWITCH (-total) { CASE (1): { out = 3; } }
    SWITCH (-small) { CASE (-1): { out = 4; } }
}
"""


def test_an_analog_input_reads_as_the_type_of_the_position() -> None:
    cs = _translate(POSITIONS)
    assert _has(cs, "BIG = (uint) ( (LEVEL.UintValue + 1) ) ;") and _has(cs, "SMALL = (short) ( (LEVELS[ 2 ].ShortValue - 3) ) ;")
    assert _has(cs, "WIDE = (int) ( (Functions.Length( TEXT ) + LEVEL.IntValue) ) ;")
    # The subscript of the target is no part of the value; the one of an element read is.
    assert _has(cs, "BIGS[ LEVEL.UshortValue] = (uint) ( NUMBERS[ LEVEL.UintValue ] ) ;")
    assert _has(cs, "TOTAL = (ushort) ( (BIG + LEVEL.UshortValue) ) ;")
    assert _has(cs, "return (uint)( (LEVEL.UintValue + A) );")
    assert _has(cs, "short __FN_FORSTART_VAL__2 = (short) ( LEVEL.ShortValue ) ;") and _has(cs, "uint __FN_FORSTART_VAL__3 = (uint) ( LEVEL.UintValue ) ;")


def test_past_a_call_with_arguments_an_analog_input_reads_as_an_integer_again() -> None:
    cs = _translate(POSITIONS)
    assert _has(cs, "SMALL = (short) ( (INTS ( __context__ , (ushort)( (LEVEL.UshortValue + 1) ) , (short)( 2 ) , (uint)( 3 ) , (int)( 4 ) ) + LEVEL.UshortValue) ) ;")
    assert _has(cs, "SMALL = (short) ( (NONE ( __context__ ) + LEVEL.ShortValue) ) ;")


def test_a_negation_converts_as_the_type_of_the_position() -> None:
    cs = _translate(POSITIONS)
    assert _has(cs, "TOTAL = (ushort) ( Functions.ToInteger( -(LEVEL.UshortValue) ) ) ;")
    assert _has(cs, "SMALL = (short) ( Functions.ToSignedInteger( -(SMALL) ) ) ;")
    assert _has(cs, "WIDE = (int) ( Functions.ToSignedLongInteger( -(WIDE) ) ) ;")
    assert _has(cs, "BIG = (uint) ( (Functions.ToLongInteger( -(SMALL) ) + Functions.ToLongInteger( -(TOTAL) )) ) ;")
    assert _has(cs, "return (short)( Functions.ToSignedInteger( -(A) ) );") and _has(cs, "return (ushort)( Functions.ToInteger( -(A) ) );")
    assert _has(
        cs,
        "INTS ( __context__ , (ushort)( Functions.ToInteger( -(1) ) ) , (short)( Functions.ToSignedInteger( -(2) ) ) ,"
        " (uint)( Functions.ToLongInteger( -(3) ) ) , (int)( Functions.ToSignedLongInteger( -(4) ) ) )",
    )
    assert _has(cs, "NUMBERS[ Functions.ToLongInteger( -(SMALL) )] = (ushort) ( NUMBERS[ Functions.ToLongInteger( -(TOTAL) ) ] ) ;")
    assert _has(cs, "TOTAL = (ushort) ( Functions.BoolToInt(Functions.ToSignedLongInteger( -(SMALL) ) < 3) ) ;")
    assert _has(cs, "if ( Functions.TestForTrue((Functions.BoolToInt(Functions.ToSignedLongInteger( -(SMALL) ) < 3))) )")
    assert _has(cs, "while ( Functions.TestForTrue((Functions.BoolToInt(Functions.ToSignedLongInteger( -(TOTAL) ) > 5))) )")
    assert _has(cs, "while (false == ( Functions.TestForTrue(Functions.BoolToInt(Functions.ToSignedLongInteger( -(TOTAL) ) > 3)) ));")
    assert _has(cs, "ushort __FN_FORSTART_VAL__1 = (ushort) ( Functions.ToLongInteger( -(1) ) ) ;")
    assert _has(cs, "ushort __FN_FOREND_VAL__1 = (ushort)Functions.ToLongInteger( -( TOTAL ) );")
    assert _has(cs, "int __FN_FORSTEP_VAL__1 = (int)Functions.ToLongInteger( -( 2 ) );")
    assert _has(cs, "BIG = (uint) ( (Functions.Abs ( Functions.ToInteger( -(SMALL) ) ) + Functions.Max( Functions.ToInteger( -(1) ) , LEVEL.UintValue )) ) ;")
    assert _has(cs, 'MakeString ( TEXT , "{0:d} {1:d} {2:d} {3:d}", (short)Functions.ToInteger( -( SMALL ) ), (ushort)Functions.ToInteger( -( TOTAL ) ), (int)WIDE, (uint)BIG) ;')
    assert _has(cs, "Functions.Delay ( (int) ( Functions.ToLongInteger( -(TOTAL) ) ) ) ;")
    assert _has(cs, "Functions.Pulse ( Functions.ToInteger( -(TOTAL) ), BEEP ) ;") and _has(cs, "Functions.Pulse ( I, BEEP ) ;")
    assert _has(cs, 'CreateWait ( "__SPLS_TMPVAR__WAITLABEL_0__" , Functions.ToLongInteger( -(TOTAL) ) , __SPLS_TMPVAR__WAITLABEL_0___Callback ) ;')
    assert _has(cs, "switch ((int)Functions.ToSignedLongInteger( -(TOTAL) ))")
    assert _has(cs, "int __SPLS_TMPVAR__SWTCH_1__ = ((int)Functions.ToSignedLongInteger( -(SMALL) ));")
    assert _has(cs, "__SPLS_TMPVAR__SWTCH_1__ == (Functions.ToLongInteger( -(1) ))")


@pytest.mark.parametrize(("kind", "cast", "accessor", "negate"), [
    ("INTEGER", "ushort", "UshortValue", "ToInteger"),
    ("SIGNED_INTEGER", "short", "ShortValue", "ToInteger"),
    ("LONG_INTEGER", "uint", "UintValue", "ToLongInteger"),
    ("SIGNED_LONG_INTEGER", "int", "IntValue", "ToLongInteger"),
])
def test_structure_members_read_the_declared_type_and_negate_to_its_unsigned_width(kind, cast, accessor, negate):
    cs = _translate(f"""ANALOG_INPUT level;
DIGITAL_INPUT go;
STRUCTURE Item {{ {kind} value, cells[3]; }};
Item one, rows[2];
PUSH go {{ one.value = -level; rows[1].cells[2] = -level; }}
""")
    rhs = f"= ({cast})(Functions.{negate}(-(LEVEL.{accessor})));"
    assert _has(cs, "ONE.VALUE" + rhs)
    assert _has(cs, "ROWS[1].CELLS[2]" + rhs)


BUILT_INS = """\
#DEFINE_CONSTANT LOW_MARK -3
DIGITAL_INPUT go;
ANALOG_INPUT level;
STRING_INPUT in$[20];
ANALOG_INPUT levels[3];
ANALOG_OUTPUT out;
INTEGER total, numbers[4], grid[2][3];
LONG_INTEGER big;
SIGNED_INTEGER small;
SIGNED_LONG_INTEGER wide;
STRING text[40], texts[3][10];
PUSH go
{
    total = GetMonthNum() + GetDateNum() + GetYearNum() + GetSecondsNum() + GetDst() + GetGmtOffset() + Rnd() + GetSeries();
    text = Date(1) + Time() + Day() + Month();
    SetDate(1, 2, 2003);
    SetClock(1, 2, 3);
    Seed(level);
    total = GetProgramNumber();
    text = GetSymbolReferenceName() + GetModelNumber() + MakeProgramFilename("a.txt");
    total = High(level) + Min(level, 4) + SMax(small, 3) + SMin(small, 4);
    total = MulDiv(level, 3, 4) + SMulDiv(small, 3, 4) + HighWord(big) + LowWord(big) + UpperChar(level) + LowerChar(65);
    big = RotateLeft(level, 2) + RotateRight(level, 3) + RotateLeftLong(big, 2) + RotateRightLong(big, 3);
    wide = Atosi(text) + HextoSI(text) + Atol(text) + HextoL(text) + Atosl(text) + HextoSL(text);
    total = FindNoCase("a", text) + ReverseFindNoCase("a", text, 2) + CompareStrings(text, "a") + CompareStringsNoCase(text, in$);
    total = Bit(text, 1, 2) + SetString(in$, 1, text);
    text = LtoA(big) + LtoHex(big) + Gather("a", in$, 5);
    total = GetNumArrayRows(grid) + GetNumArrayCols(grid) + GetNumArrayRows(texts) + GetNumArrayCols(numbers);
    total = IsSignalDefined(levels[2]) + IsSignalDefined(level);
    total = level UMOD 3;
    total = NOT(level) + !level;
    small = LOW_MARK + FILE_NOFILE + _O_CREAT;
    IF (small = LOW_MARK) { out = SEEK_END; }
}
"""


def test_the_languages_functions_are_written_as_the_vendor_writes_them() -> None:
    cs = _translate(BUILT_INS)
    for expected in (
        "Functions.GetMonthNum( ) + Functions.GetDateNum( )",
        "Functions.GetYearNum( )", "Functions.GetSecondsNum( )", "Functions.GetDst( )", "Functions.GetGmtOffset( )",
        "Functions.Rnd( )", "Functions.GetSeries( )",
        "Functions.Date( (int)( 1 ) ) + Functions.Time( )", "Functions.Day( )", "Functions.Month( )",
        "Functions.SetDate( (int)( 1 ) , (int)( 2 ) , (int)( 2003 ) ) ;",
        "Functions.SetClock( (int)( 1 ) , (int)( 2 ) , (int)( 3 ) ) ;",
        "Functions.Seed( (ushort)( LEVEL.UshortValue ) ) ;",
        "TOTAL = (ushort) ( GetProgramNumber( ) ) ;",
        'GetSymbolReferenceName( ) + GetModelNumber( ) + MakeProgramFilename( "a.txt" )',
        "Functions.High( (ushort) LEVEL.UshortValue ) + Functions.Min( LEVEL.UshortValue , 4 )",
        "Functions.SMax( SMALL , 3 )", "Functions.SMin( SMALL , 4 )",
        "Functions.MulDiv( (ushort)( LEVEL.UshortValue ) , (ushort)( 3 ) , (ushort)( 4 ) ) + Functions.SMulDiv( (short)( SMALL ) , (short)( 3 ) , (short)( 4 ) )",
        "Functions.HighWord( (uint)( BIG ) )", "Functions.LowWord( (uint)( BIG ) )",
        "Functions.UpperChar( (uint)( LEVEL.UshortValue ) )", "Functions.LowerChar( (uint)( 65 ) )",
        "Functions.RotateLeft( (ushort)( LEVEL.UintValue ) , (ushort)( 2 ) )", "Functions.RotateRight( (ushort)( LEVEL.UintValue ) , (ushort)( 3 ) )",
        "Functions.RotateLeftLong( (uint)( BIG ) , (uint)( 2 ) )", "Functions.RotateRightLong( (uint)( BIG ) , (uint)( 3 ) )",
        "Functions.Atosi( TEXT ) + Functions.HextoSI( TEXT )", "Functions.Atol( TEXT )", "Functions.HextoL( TEXT )",
        "Functions.Atosl( TEXT )", "Functions.HextoSL( TEXT )",
        'Functions.FindNoCase( "a" , TEXT ) + Functions.ReverseFindNoCase( "a" , TEXT , 2 )',
        'Functions.CompareStrings( TEXT , "a" )', "Functions.CompareStringsNoCase( TEXT , IN__DOLLAR__ )",
        "Bit( TEXT , (int)( 1 ) , (int)( 2 ) ) + SetString( IN__DOLLAR__ , (int)1 , TEXT )",
        'Functions.LtoA( (int)( BIG ) ) + Functions.LtoHex( (int)( BIG ) ) + Functions.Gather ( "a" , IN__DOLLAR__ , 5)',
        "Functions.GetNumArrayRows ( GRID ) + Functions.GetNumArrayCols ( GRID )", "Functions.GetNumArrayRows ( TEXTS )",
        "Functions.GetNumArrayCols ( NUMBERS )",
        "IsSignalDefined( LEVELS[ 2 ] ) + IsSignalDefined( LEVEL )",
        "TOTAL = (ushort) ( Mod( LEVEL.UshortValue , 3 ) ) ;",
        "Functions.OnesComplement( LEVEL.UshortValue ) + Functions.Not( LEVEL.UshortValue )",
    ):
        assert _has(cs, expected), expected


def test_a_predefined_or_a_negative_constant_is_its_number() -> None:
    cs = _translate(BUILT_INS)
    assert _has(cs, "SMALL = (short) ( ((-3 + -3024) + 256) ) ;")
    assert _has(cs, "Functions.BoolToInt(SMALL == -3)") and _has(cs, "OUT.Value = (ushort) ( 2 ) ;")


WAIT_CONTROL = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
PUSH go
{
    WAIT (100, Named) { out = 1; }
    PauseWait(Named);
    ResumeWait(Named);
    CancelWait(Named);
    PauseAllWait();
    ResumeAllWait();
    CancelAllWait();
}
"""


def test_the_wait_controls_name_a_wait_by_its_label() -> None:
    cs = _translate(WAIT_CONTROL)
    for expected in ('PauseWait( "NAMED" ) ;', 'ResumeWait( "NAMED" ) ;', 'CancelWait ( "NAMED" ) ;', "PauseAllWait( ) ;", "ResumeAllWait( ) ;", "CancelAllWait( ) ;"):
        assert _has(cs, expected), expected
    with pytest.raises(SPlusTranslateError, match="has no value"):
        _translate(WAIT_CONTROL.replace("PauseAllWait();", "out = PauseAllWait();"))


def test_the_include_path_directive_leaves_nothing() -> None:
    plain = "DIGITAL_INPUT go;\nANALOG_OUTPUT out;\nPUSH go { out = 1; }\n"
    with_path = '#INCLUDEPATH "C:\\\\Some\\\\Where"\n' + plain
    assert _translate(with_path).replace("SourceCodeLine = 5", "SourceCodeLine = 4") == _translate(plain)


FILES = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
STRING_INPUT name$[40];
STRING_OUTPUT text$;
INTEGER total, numbers[4];
LONG_INTEGER big, bigs[3];
SIGNED_INTEGER small, smalls[3];
SIGNED_LONG_INTEGER wide, wides[3];
STRING buffer[100], lines[3][20];
STRUCTURE Item { INTEGER a; LONG_INTEGER b; STRING s[10]; };
Item kept;
Item rows[2];
PUSH go
{
    SIGNED_INTEGER handle, result;
    INTEGER n;
    FILE_INFO found, other;
    Item local;
    StartFileOperations();
    handle = FileOpen(name$, _O_RDWR | _O_CREAT | _O_BINARY);
    handle = FileOpen(buffer, level);
    result = FileRead(handle, buffer, 10);
    result = FileWrite(handle, buffer, Len(buffer));
    result = FileWrite(handle, "abc", 3);
    wide = FileSeek(handle, big, SEEK_CUR);
    big = FileLength(handle);
    result = FileEOF(handle) + FileBOF(handle);
    result = FindFirst("*.*", found);
    result = FindNext(found);
    result = FindClose();
    buffer = found.Name;
    total = found.iAttributes + found.iTime + found.iDate;
    big = found.lSize;
    total = Len(other.name) + IsDirectory(found) + IsHidden(found) + IsSystem(found) + IsVolume(found) + IsReadonly(found);
    buffer = FileDate(found, 1) + FileTime(found) + FileDay(found) + FileMonth(found);
    total = FileGetDateNum(found) + FileGetYearNum(found);
    result = ReadInteger(handle, total) + ReadInteger(handle, n) + ReadInteger(handle, numbers[2]);
    result = ReadLongInteger(handle, big) + ReadSignedInteger(handle, small) + ReadSignedLongInteger(handle, wide);
    result = ReadString(handle, buffer);
    result = ReadIntegerArray(handle, numbers) + ReadLongIntegerArray(handle, bigs) + ReadSignedIntegerArray(handle, smalls);
    result = ReadSignedLongIntegerArray(handle, wides) + ReadStringArray(handle, lines);
    result = WriteInteger(handle, n + 1) + WriteLongInteger(handle, 70000) + WriteSignedInteger(handle, small);
    result = WriteSignedLongInteger(handle, wide) + WriteString(handle, buffer) + WriteString(handle, "lit");
    result = WriteIntegerArray(handle, numbers) + WriteStringArray(handle, lines);
    ReadStructure(handle, kept);
    ReadStructure(handle, rows[1], n);
    WriteStructure(handle, local);
    result = SetCurrentDirectory(name$) + MakeDirectory(buffer) + RemoveDirectory(buffer) + FileDelete(name$);
    buffer = GetCurrentDirectory();
    result = CheckForDisk() + CheckForNVRAMDisk() + WaitForNewDisk();
    result = FileOpenShared(buffer, _O_APPEND | _O_TEXT) + FileDeleteShared(name$) + FindFirstShared("*.*", found);
    result = FileClose(handle);
    local.a = n;
    text$ = local.s;
    EndFileOperations();
}
"""


def test_a_file_information_variable_and_a_local_structure_are_declared_then_constructed() -> None:
    cs = _translate(FILES)
    assert _has(cs, "FILE_INFO FOUND; FILE_INFO OTHER; FOUND = new FILE_INFO(); FOUND .PopulateDefaults(); OTHER = new FILE_INFO(); OTHER .PopulateDefaults();")
    assert _has(cs, "ITEM LOCAL; LOCAL = new ITEM( this, true ); LOCAL .PopulateCustomAttributeList( false );")
    assert _has(cs, "LOCAL.A = (ushort) ( N ) ;") and _has(cs, "TEXT__DOLLAR__ .UpdateValue ( LOCAL.S ) ;")


def test_file_functions_take_handles_buffers_and_variables_as_the_vendor_writes_them() -> None:
    cs = _translate(FILES)
    for expected in (
        "StartFileOperations( ) ;",
        "HANDLE = (short) ( FileOpen( NAME__DOLLAR__ , (ushort) ((2 | 256) | 32768) ) ) ;",
        # An argument of one of the language's functions reads an analog input as the position does.
        "HANDLE = (short) ( FileOpen( BUFFER , (ushort) LEVEL.ShortValue ) ) ;",
        "FileRead( (short)( HANDLE ) , BUFFER , (ushort)( 10 ) )",
        "FileWrite( (short)( HANDLE ) , BUFFER , (ushort)( Functions.Length( BUFFER ) ) )",
        'FileWrite( (short)( HANDLE ) , "abc" , (ushort)( 3 ) )',
        "WIDE = (int) ( FileSeek( (short)( HANDLE ) , (uint)( BIG ) , (ushort)( 1 ) ) ) ;",
        "BIG = (uint) ( FileLength( (short)( HANDLE ) ) ) ;",
        'FindFirst( "*.*" , ref FOUND )', "FindNext( ref FOUND )", "FindClose( )",
        "BUFFER .UpdateValue ( FOUND.Name ) ;",
        "TOTAL = (ushort) ( ((FOUND.iAttributes + FOUND.iTime) + FOUND.iDate) ) ;",
        "BIG = (uint) ( FOUND.lSize ) ;",
        "Functions.Length( OTHER.Name ) + Functions.IsDirectory( FOUND )",
        "Functions.FileDate( FOUND , (ushort)( 1 ) ) + Functions.FileTime( FOUND )",
        "Functions.FileGetDateNum( FOUND ) + Functions.FileGetYearNum( FOUND )",
        "ReadInteger( (short)( HANDLE ) , ref TOTAL ) + ReadInteger( (short)( HANDLE ) , ref N )) + ReadInteger( (short)( HANDLE ) , ref NUMBERS[ 2 ] )",
        "ReadLongInteger( (short)( HANDLE ) , ref BIG ) + ReadSignedInteger( (short)( HANDLE ) , ref SMALL )) + ReadSignedLongInteger( (short)( HANDLE ) , ref WIDE )",
        "ReadString( (short)( HANDLE ) , ref BUFFER )",
        "ReadIntegerArray( (short)( HANDLE ) , ref NUMBERS ) + ReadLongIntegerArray( (short)( HANDLE ) , ref BIGS )) + ReadSignedIntegerArray( (short)( HANDLE ) , ref SMALLS )",
        "ReadSignedLongIntegerArray( (short)( HANDLE ) , ref WIDES ) + ReadStringArray( (short)( HANDLE ) , ref LINES )",
        "WriteInteger( (short)( HANDLE ) , (ushort)( (N + 1) ) ) + WriteLongInteger( (short)( HANDLE ) , (uint)( 70000 ) )) + WriteSignedInteger( (short)( HANDLE ) , (short)( SMALL ) )",
        'WriteSignedLongInteger( (short)( HANDLE ) , (int)( WIDE ) ) + WriteString( (short)( HANDLE ) , BUFFER )) + WriteString( (short)( HANDLE ) , "lit" )',
        "WriteIntegerArray( (short)( HANDLE ) , NUMBERS ) + WriteStringArray( (short)( HANDLE ) , LINES )",
        "ReadStructure( (short)( HANDLE ) , KEPT ) ;",
        "ReadStructure( (short)( HANDLE ) , ROWS [ 1] , ref N ) ;",
        "WriteStructure( (short)( HANDLE ) , LOCAL ) ;",
        "SetCurrentDirectory( NAME__DOLLAR__ ) + MakeDirectory( BUFFER )) + RemoveDirectory( BUFFER )) + FileDelete( NAME__DOLLAR__ )",
        "BUFFER .UpdateValue ( GetCurrentDirectory( ) ) ;",
        "CheckForDisk( ) + CheckForNVRAMDisk( )) + WaitForNewDisk( )",
        'FileOpenShared( BUFFER , (ushort) (8 | 16384) ) + FileDeleteShared( NAME__DOLLAR__ )) + FindFirstShared( "*.*" , ref FOUND )',
        "EndFileOperations( ) ;",
    ):
        assert _has(cs, expected), expected


@pytest.mark.parametrize(
    "statement, message",
    [
        ("result = FileWrite(handle, name$, 3);", "FileWrite takes a STRING variable or a literal"),
        ("result = FileRead(handle, name$, 3);", "FileRead takes a STRING variable"),
        ("result = FindNext(buffer);", "FindNext takes a FILE_INFO variable"),
        ("result = ReadInteger(handle, big);", "ReadInteger takes a variable of type INTEGER"),
        ("result = ReadInteger(handle, level);", "ReadInteger takes a variable of type INTEGER"),
        ("result = ReadIntegerArray(handle, total);", "ReadIntegerArray takes an array of type INTEGER"),
        ("result = ReadStructure(handle, kept);", "ReadStructure has no value"),
        ("ReadStructure(handle, rows);", "ReadStructure takes one structure variable"),
        ("CheckForDisk();", "CheckForDisk must be used for its value"),
        ("total = found.Size;", "FILE_INFO has no member Size"),
        ("FILE_INFO files[2][3];", "FILE_INFO array takes one bound"),
        ("Item a, b;", "only one STRUCTURE variable"),
    ],
)
def test_a_file_function_use_the_vendor_compiler_rejects_or_no_evidence_covers_is_refused(statement: str, message: str) -> None:
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(FILES.replace("    StartFileOperations();", f"    {statement}"))


def test_file_write_takes_the_result_of_a_string_function():
    cs = _translate("""DIGITAL_INPUT go;
        INTEGER handle;
        STRING_FUNCTION Word() { RETURN ("value"); }
        PUSH go { FileWrite(handle, Time(), 2); filewrite(handle, Word(), 2); }
    """)
    assert _has(cs, "FileWrite((short)(HANDLE), Functions.Time(), (ushort)(2))")
    assert _has(cs, "FileWrite((short)(HANDLE), WORD(__context__), (ushort)(2))")


def test_ramp_information_is_allocated_and_passed_by_reference():
    cs = _translate("""DIGITAL_INPUT go;
        ANALOG_INPUT levels[2];
        ANALOG_OUTPUT outs[2];
        NONVOLATILE RAMP_INFO infos[3];
        INTEGER n;
        PUSH go {
            RAMP_INFO local[2], one;
            GetRampInfo(levels[n], local[n]); GetRampInfo(outs[1], infos[2]);
            n = one.RAMPTARGETVALUE; n = local[1].rampIdentifier;
            n = IsRamping(levels[1]); StopRamp(outs[n]);
        }""")
    for value in ("RAMP_INFO [] INFOS;", "INFOS = new RAMP_INFO[4];", "INFOS[i].PopulateDefaults()",
                  "ONE = new RAMP_INFO();", "LOCAL = new RAMP_INFO[3];", "LOCAL[i].PopulateDefaults()",
                  "GetRampInfo(LEVELS[N], ref LOCAL[N])", "GetRampInfo(OUTS[1], ref INFOS[2])",
                  "ONE.rampTargetValue", "LOCAL[1].rampIdentifier", "IsRamping(LEVELS[1])", "StopRamp(OUTS[N])"):
        assert _has(cs, value), value


@pytest.mark.parametrize("statement, message", [
    ("StopRamp(level);", "STOPRAMP needs an analog output"),
    ("n = IsRamping(n);", "ISRAMPING needs an analog signal"),
    ("GetRampInfo(level, n);", "GETRAMPINFO needs a RAMP_INFO variable"),
    ("GetRampInfo(level, rows);", "RAMP_INFO requires a scalar"),
    ("one.rampIdentifier = 1;", "rampIdentifier is read-only"),
    ("n = one.unknown;", "RAMP_INFO member"),
    ("RAMP_INFO grid[2][2];", "RAMP_INFO array takes one bound"),
])
def test_unestablished_ramp_access_is_refused(statement, message):
    source = "DIGITAL_INPUT go;\nANALOG_INPUT level;\nINTEGER n;\nRAMP_INFO rows[2],one;\n"
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(source + f"PUSH go {{ {statement} }}")


FILE_GLOBALS = """\
DIGITAL_INPUT go;
STRUCTURE Item { INTEGER a; };
FILE_INFO found;
Item many[2];
Item one;
STRING buf[20];
INTEGER garr[3];
FILE_INFO other;
TCP_CLIENT client[100];
FUNCTION Look(FILE_INFO info) { buf = info.Name; }
PUSH go
{
    SIGNED_INTEGER result;
    FILE_INFO mine;
    result = FindFirst("*.*", found);
    result = FindNext(other);
    buf = found.Name;
    Look(found);
    Look(mine);
}
"""


def test_file_information_numeric_members_take_their_declared_width():
    source = """DIGITAL_INPUT go;
ANALOG_INPUT level;
FILE_INFO info;
PUSH go { FILE_INFO local; local.iTime = -level; info.iDate = 5; info.iAttributes = level; info.lSize = -level; }
"""
    cs = _translate(source)
    assert _has(cs, "LOCAL.iTime = (ushort)(Functions.ToInteger(-(LEVEL.UshortValue)));")
    assert _has(cs, "INFO.iDate = (ushort)(5);")
    assert _has(cs, "INFO.iAttributes = (ushort)(LEVEL.UshortValue);")
    assert _has(cs, "INFO.lSize = (uint)(Functions.ToLongInteger(-(LEVEL.UintValue)));")
    with pytest.raises(SPlusTranslateError, match="assignment to FILE_INFO.Name"):
        _translate(source.replace("local.iTime = -level", 'local.Name = "label"'))
    with pytest.raises(SPlusTranslateError, match="needs a number"):
        _translate(source.replace("local.iTime = -level", 'local.iTime = "label"'))


def test_a_file_information_variable_outside_a_function_is_allocated_with_the_single_structures() -> None:
    cs = _translate(FILE_GLOBALS)
    assert _has(cs, "FILE_INFO FOUND;")
    # In source order among the single structures and sockets, after the strings and ahead of the structure arrays.
    assert _order(
        cs,
        "GARR = new ushort[ 4 ];",
        "BUF = new CrestronString(",
        "FOUND = new FILE_INFO(); FOUND .PopulateDefaults();",
        "ONE = new ITEM( this, true );",
        "OTHER = new FILE_INFO(); OTHER .PopulateDefaults();",
        "CLIENT = new SplusTcpClient ( 100, this );",
        "MANY = new ITEM[ 3 ];",
    )
    assert _has(cs, 'RESULT = (short) ( FindFirst( "*.*" , ref FOUND ) ) ;')
    assert _has(cs, "RESULT = (short) ( FindNext( ref OTHER ) ) ;")
    assert _has(cs, "BUF .UpdateValue ( FOUND.Name ) ;")


def test_a_function_takes_a_file_information_variable_as_the_variable_itself() -> None:
    cs = _translate(FILE_GLOBALS)
    assert _has(cs, "private void LOOK ( SplusExecutionContext __context__, FILE_INFO INFO )")
    assert _has(cs, "BUF .UpdateValue ( INFO.Name ) ;")
    assert _has(cs, "LOOK ( __context__ , FOUND) ;")
    assert _has(cs, "LOOK ( __context__ , MINE) ;")
    with pytest.raises(SPlusTranslateError, match="takes a FILE_INFO variable"):
        _translate(FILE_GLOBALS.replace("Look(mine);", "Look(buf);"))
    with pytest.raises(SPlusTranslateError, match="helper function parameters must be numbers, STRING, FILE_INFO or a STRUCTURE"):
        _translate(FILE_GLOBALS.replace("Look(FILE_INFO info)", "Look(BYVAL FILE_INFO info)"))


@pytest.mark.parametrize("qualifier", ["", "VOLATILE ", "NONVOLATILE "])
def test_file_information_stays_on_the_module_between_stored_fields(qualifier: str) -> None:
    cs = _translate(f"""#DEFAULT_NONVOLATILE
DIGITAL_INPUT go;
INTEGER first;
{qualifier}FILE_INFO found, entries[2];
INTEGER last;
PUSH go {{ first=last; }}
""")
    assert _has(cs, "FOUND = new FILE_INFO(); FOUND.PopulateDefaults();")
    assert _has(cs, "ENTRIES = new FILE_INFO[3];")
    assert _has(cs, "ENTRIES[i].PopulateDefaults();")
    assert _has(cs, "_SplusNVRAM.FIRST = (ushort)(_SplusNVRAM.LAST);")
    assert "FILE_INFO" not in cs.split("class SplusNVRAM")[1]


STORED = """\
#DEFAULT_NONVOLATILE
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
STRUCTURE Item { INTEGER a; STRING s[10]; INTEGER cells[1][2]; };
INTEGER plain, grid[2][3];
LONG_INTEGER wide[1][4];
SIGNED_INTEGER small[1][1];
Item one;
Item many[2];
VOLATILE Item loose;
VOLATILE INTEGER scratch[1][2];
STRING kept[8];
PUSH go
{
    grid[1][2] = level;
    wide[1][3] = grid[2][3] + small[1][1];
    one.a = level;
    many[1].cells[1][2] = 3;
    loose.a = one.a;
    scratch[1][1] = plain;
    kept = one.s;
}
"""


def test_a_stored_two_dimensional_array_and_a_stored_structure_are_members_of_the_stored_object() -> None:
    cs = _translate(STORED)
    assert _order(
        cs,
        "[SplusStructAttribute(0, false, true)] public ushort PLAIN = 0;",
        "[SplusStructAttribute(1, false, true)] public ushort [,] GRID;",
        "[SplusStructAttribute(2, false, true)] public uint [,] WIDE;",
        "[SplusStructAttribute(3, false, true)] public short [,] SMALL;",
        "[SplusStructAttribute(4, true, true)] public ITEM ONE;",
        "[SplusStructAttribute(5, true, true)] public ITEM [] MANY;",
        "[SplusStructAttribute(6, false, true)] public CrestronString KEPT;",
    )
    assert _has(cs, "_SplusNVRAM.GRID[ 1 , 2] = (ushort) ( LEVEL.UshortValue ) ;")
    assert _has(cs, "_SplusNVRAM.WIDE[ 1 , 3] = (uint) ( (_SplusNVRAM.GRID[ 2 , 3 ] + _SplusNVRAM.SMALL[ 1 , 1 ]) ) ;")
    assert _has(cs, "_SplusNVRAM.ONE.A = (ushort) ( LEVEL.UshortValue ) ;") and _has(cs, "LOOSE.A = (ushort) ( _SplusNVRAM.ONE.A ) ;")


def test_stored_and_volatile_variables_are_allocated_in_the_same_passes() -> None:
    cs = _translate(STORED)
    # A stored structure is constructed non-volatile and its attribute list is left alone.
    assert _order(
        cs,
        "_SplusNVRAM.GRID = new ushort[ 3 , 4 ];",
        "SCRATCH = new ushort[ 2 , 3 ];",
        "_SplusNVRAM.SMALL = new short[ 2 , 2 ];",
        "_SplusNVRAM.WIDE = new uint[ 2 , 5 ];",
        "_SplusNVRAM.KEPT = new CrestronString(",
        "_SplusNVRAM.ONE = new ITEM( this, false ); LOOSE = new ITEM( this, true ); LOOSE .PopulateCustomAttributeList( false );",
        "_SplusNVRAM.MANY = new ITEM[ 3 ];",
    )


def test_a_structures_members_are_marked_as_the_modules_storage_default() -> None:
    assert _has(_translate(STORED), "[SplusStructAttribute(2, false, true)] public ushort [,] CELLS;")
    volatile = _translate(STORED.replace("#DEFAULT_NONVOLATILE", "#DEFAULT_VOLATILE"))
    assert _has(volatile, "[SplusStructAttribute(2, false, false)] public ushort [,] CELLS;")


ENCODED = """\
{directive}
DIGITAL_INPUT go;
STRING_INPUT in$[20];
STRING text[40], lines[3][10];
NONVOLATILE STRING kept[8];
STRUCTURE Item {{ STRING s[10]; STRING names[2][8]; }};
Item one;
STRING_FUNCTION Nothing(INTEGER a) {{ a = 1; }}
PUSH go
{{
    STRING local[16];
    local = in$;
    text = local + Nothing(1);
    one.s = text;
}}
"""
UTF16_STRINGS = ENCODED.format(directive="#ENCODING_UTF16")
_ASCII = "Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII"
_UTF16 = "Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingUTF16"


@pytest.mark.parametrize(
    "directive, module, structure",
    [
        ("", _ASCII, _ASCII),
        ("#ENCODING_ASCII", _ASCII, _ASCII),
        ("#ENCODING_UTF16", _UTF16, _UTF16),
        ("#ENCODING_INHERIT_FROM_PARENT", "InheritedStringEncoding", "Owner.InheritedStringEncoding"),
        ("#ENCODING_INHERIT_FROM_PROGRAM", "InheritedStringEncoding", "Owner.InheritedStringEncoding"),
    ],
)
def test_every_string_is_constructed_with_the_modules_encoding(directive: str, module: str, structure: str) -> None:
    cs = _translate(ENCODED.format(directive=directive))
    for expected in (
        f"LOCAL = new CrestronString( {module}, 16, this );",
        f"TEXT = new CrestronString( {module}, 40, this );",
        f"LINES[i] = new CrestronString( {module}, 10, this );",
        f"_SplusNVRAM.KEPT = new CrestronString( {module}, 8, this );",
        f"S = new CrestronString( {structure}, 10, Owner );",
        f"NAMES [i] = new CrestronString( {structure}, 8, Owner );",
    ):
        assert _has(cs, expected), expected
    assert _squash(cs).count(_squash("new CrestronString(")) == 6


def test_a_string_function_that_states_no_result_returns_the_empty_string() -> None:
    assert _has(_translate(ENCODED.format(directive="#ENCODING_UTF16")), 'A = (ushort) ( 1 ) ; return ""; // default return value (none specified in module)\n }')


def test_a_second_encoding_directive_is_refused() -> None:
    with pytest.raises(SPlusTranslateError, match="an encoding directive is already set"):
        _translate(ENCODED.format(directive="#ENCODING_ASCII\n#ENCODING_UTF16"))


LOCALS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
STRING_INPUT in$[20];
ANALOG_OUTPUT out;
STRING text[40], lines[3][10];
FUNCTION Fill(STRING a[], BYREF STRING b[], INTEGER n)
{
    SetString("x", 1, a[n]);
    b[2] = a[1] + text;
}
PUSH go
{
    INTEGER grid[2][2], row[3], one, tail[1];
    LONG_INTEGER wide[1][2];
    STRING first[4], names[2][5], second[6], more[1][7];
    names[1] = in$;
    more[1] = names[1] + first + second;
    grid[1][2] = level;
    wide[1][1] = grid[2][2] + row[1] + tail[1];
    one = GetNumArrayRows(names) + GetNumArrayCols(grid) + GetNumArrayCols(row);
    Fill(names, more, one);
    Fill(lines, lines, 1);
    SetString(first, 1, names[2]);
    out = Len(names[1]) + grid[1][1];
}
"""


def test_a_local_declaration_declares_every_name_then_allocates_in_the_passes() -> None:
    cs = _translate(LOCALS)
    assert _has(cs, "ushort [,] GRID; ushort [] ROW; ushort ONE = 0; ushort [] TAIL; ROW = new ushort[ 4 ]; TAIL = new ushort[ 2 ]; GRID = new ushort[ 3,3 ];")
    assert _has(cs, "uint [,] WIDE; WIDE = new uint[ 2,3 ];")
    assert _has(cs, "CrestronString FIRST; CrestronString [] NAMES; CrestronString SECOND; CrestronString [] MORE; FIRST = new CrestronString(")
    assert _order(
        cs,
        "SECOND = new CrestronString(",
        "NAMES = new CrestronString[ 3 ]; for( uint i = 0; i < 3; i++ ) NAMES [i] = new CrestronString(",
        "MORE = new CrestronString[ 2 ];",
    )


def test_local_arrays_are_subscripted_sized_and_passed_like_global_ones() -> None:
    cs = _translate(LOCALS)
    assert _has(cs, "NAMES[ 1] .UpdateValue ( IN__DOLLAR__ ) ;") and _has(cs, "GRID[ 1 , 2] = (ushort) ( LEVEL.UshortValue ) ;")
    assert _has(cs, "WIDE[ 1 , 1] = (uint) ( ((GRID[ 2 , 2 ] + ROW[ 1 ]) + TAIL[ 1 ]) ) ;")
    assert _has(cs, "Functions.GetNumArrayRows ( NAMES ) + Functions.GetNumArrayCols ( GRID )) + Functions.GetNumArrayCols ( ROW )")
    assert _has(cs, "FILL ( __context__ , NAMES , ref MORE , (ushort)( ONE ) ) ;") and _has(cs, "FILL ( __context__ , LINES , ref LINES , (ushort)( 1 ) ) ;")
    # SETSTRING writes into a STRING variable or one element of an array of them.
    assert 'SetString ( "x" , (int)1, A [ N] ) ; ' in cs
    assert "SetString ( FIRST , (int)1, NAMES [ 2] ) ; " in cs
    with pytest.raises(SPlusTranslateError, match="too many bounds"):
        _translate(LOCALS.replace("LONG_INTEGER wide[1][2];", "LONG_INTEGER wide[1][2][3];"))


SOCKETS = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
TCP_CLIENT client[512];
SIGNED_INTEGER status;
SOCKETSTATUS client
{
    status = SocketGetStatus();
    IF (SocketGetStatus() = 2) { out = 1; }
}
PUSH go { out = 2; }
"""


def test_the_socket_status_is_read_from_the_status_events_information() -> None:
    cs = _translate(SOCKETS)
    assert _has(cs, "STATUS = (short) ( __SocketInfo__.SocketStatus ) ;")
    assert _has(cs, "Functions.BoolToInt(__SocketInfo__.SocketStatus == 2)")
    with pytest.raises(SPlusTranslateError, match="only valid inside a SOCKETSTATUS event"):
        _translate(SOCKETS.replace("PUSH go { out = 2; }", "PUSH go { status = SocketGetStatus(); }"))

GATHERS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
BUFFER_INPUT rx$[200];
STRING_OUTPUT text$;
STRING buf[100];
INTEGER total, limit;
SIGNED_LONG_INTEGER big;
CALLBACK GATHEREVENTHANDLER OnDone(GatherEventArgs e)
{
    STRING s[40];
    INTEGER n;
    TRY
    {
        IF (e.results >= 0)
        {
            s = e.rxstring;
            buf = e.RxString + "!";
            text$ = e.RxString;
            n = e.Results + 1;
            big = e.RESULTS;
            total = Len(e.RxString);
            MAKESTRING(buf, "%s", e.RxString);
        }
    }
    CATCH
    {
        total = 0;
    }
    RearmGatherAsync(e.Input);
}
CALLBACK GATHEREVENTHANDLER OnLength(GatherEventArgs done)
{
    RemoveGatherAsync(done.input);
}
PUSH go
{
    GatherAsync("\\x0A", rx$, OnDone);
    GatherAsync(buf, rx$, OnDone, limit + 5);
    GatherAsyncByLength(10, rx$, OnLength);
    GatherAsyncByLength(level, rx$, OnLength, level);
    RemoveGatherAsync(rx$);
    RearmGatherAsync(rx$);
}
"""


def test_a_gather_handler_takes_the_gathers_arguments_and_frees_the_input_after_it() -> None:
    cs = _translate(GATHERS)
    assert _order(
        cs,
        "object ONDONE ( Object __EventInfo__ )",
        "GatherEventArgs E = (GatherEventArgs)__EventInfo__;",
        "CrestronString S;",
        "ushort N = 0;",
        "try",
        "SplusExecutionContext __context__ = SplusSimplSharpDelegateThreadStartCode();",
        "finally { ObjectFinallyHandler(); E.Input.SetCanSpawnEvent(); }",
        "return this;",
    )
    assert _has(cs, "finally { ObjectFinallyHandler(); DONE.Input.SetCanSpawnEvent(); }")


def test_the_gathers_arguments_are_read_by_the_runtimes_spelling() -> None:
    cs = _translate(GATHERS)
    assert _has(cs, "Functions.BoolToInt(E.Results >= 0)")
    # A variable takes the gathered text by assignment, a signal is updated with it.
    assert _has(cs, "S = ( E.RxString ) .ToString() ;")
    assert _has(cs, 'BUF = ( E.RxString + "!" ) .ToString() ;')
    assert _has(cs, "TEXT__DOLLAR__ .UpdateValue ( E.RxString ) ;")
    assert _has(cs, "N = (ushort) ( (E.Results + 1) ) ;")
    assert _has(cs, "BIG = (int) ( E.Results ) ;")
    assert _has(cs, "TOTAL = (ushort) ( Functions.Length( E.RxString ) ) ;")
    assert _has(cs, 'MakeString ( BUF , "{0}", E.RxString ) ;')
    assert _has(cs, "Functions.RearmGatherAsync ( E.Input ) ;")
    assert _has(cs, "Functions.RemoveGatherAsync ( DONE.Input ) ;")


def test_a_gather_is_started_by_delimiter_or_by_length_and_names_its_handler() -> None:
    cs = _translate(GATHERS)
    assert _has(cs, 'Functions.GatherAsync ( "\\u000A" , RX__DOLLAR__ , ONDONE ) ;')
    assert _has(cs, "Functions.GatherAsync ( BUF , RX__DOLLAR__ , ONDONE , (LIMIT + 5) ) ;")
    assert _has(cs, "Functions.GatherAsync ( 10 , RX__DOLLAR__ , ONLENGTH ) ;")
    assert _has(cs, "Functions.GatherAsync ( LEVEL.UshortValue , RX__DOLLAR__ , ONLENGTH , LEVEL.UshortValue ) ;")
    assert _has(cs, "Functions.RemoveGatherAsync ( RX__DOLLAR__ ) ;")
    assert _has(cs, "Functions.RearmGatherAsync ( RX__DOLLAR__ ) ;")


def test_the_async_gather_functions_return_numbers():
    source = """BUFFER_INPUT rx[32];
        DIGITAL_INPUT go;
        INTEGER n;
        CALLBACK GATHEREVENTHANDLER Done(GatherEventArgs e) {
            n = RearmGatherAsync(e.Input); n = RemoveGatherAsync(e.Input);
        }
        PUSH go { n = GatherAsync("x", rx, Done); n = GatherAsyncByLength(3, rx, Done); }
    """
    cs = _translate(source)
    for call in ('GatherAsync("x",RX,DONE)', "GatherAsync(3,RX,DONE)", "RearmGatherAsync(E.Input)", "RemoveGatherAsync(E.Input)"):
        assert _has(cs, f"N=(ushort)(Functions.{call});")


def test_a_gather_handler_assigns_managed_string_values_to_its_variables():
    cs = _translate("""BUFFER_INPUT rx[64];
        STRING first[20], second[20];
        CALLBACK GATHEREVENTHANDLER Done(GatherEventArgs e) {
            first = "x"; first = second; first = first + RemoveByLength(2, second);
        }""")
    for value in ('"x"', "SECOND", "FIRST+Functions.Remove(2,SECOND)"):
        assert _has(cs, f"FIRST=({value}).ToString();")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("CALLBACK GATHEREVENTHANDLER OnLength", "GATHEREVENTHANDLER OnLength", "must follow CALLBACK"),
        ("OnLength(GatherEventArgs done)", "OnLength(GatherEventArgs done, INTEGER extra)", "takes one GatherEventArgs parameter"),
        ("OnLength(GatherEventArgs done)", "OnLength(INTEGER done)", "takes one GatherEventArgs parameter"),
        ("BUFFER_INPUT rx$[200];", "STRING_INPUT rx$[200];", "takes a BUFFER_INPUT"),
        ("BUFFER_INPUT rx$[200];", "BUFFER_INPUT rx$[2][200];", "takes a BUFFER_INPUT"),
        ('GatherAsync("\\x0A", rx$, OnDone);', 'GatherAsync("\\x0A", rx$, Missing);', "names no GATHEREVENTHANDLER"),
        ('GatherAsync("\\x0A", rx$, OnDone);', "GatherAsync(limit, rx$, OnDone);", "string literal or a STRING variable"),
        ("RemoveGatherAsync(done.input);", "RemoveGatherAsync(done.input); RETURN;", "RETURN in a GATHEREVENTHANDLER.*CS0126"),
        ("RemoveGatherAsync(done.input);", "IF (1) RETURN;", "CS0126"),
        ("RemoveGatherAsync(done.input);", "RETURN (1);", "error 1002"),
        ("RemoveGatherAsync(done.input);", "total = done.Count;", "GatherEventArgs has no member"),
        ("RemoveGatherAsync(done.input);", "done.Results = 3;", "unsupported assignment target"),
        ("RemoveGatherAsync(done.input);", "text$ = done.Input;", "only handed back"),
    ],
)
def test_a_gather_the_vendor_compiler_rejects_or_no_evidence_covers_is_refused(old: str, new: str, message: str) -> None:
    assert old in GATHERS
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(GATHERS.replace(old, new))


CALLBACKS = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
STRING_OUTPUT text$;
STRING g[50];
INTEGER total;
CALLBACK FUNCTION OnText(STRING msg, INTEGER value)
{
    INTEGER n;
    STRING s[20], t[10];
    INTEGER arr[3];
    STRING sa[2][10];
    s = msg;
    g = msg;
    text$ = msg;
    sa[1] = msg;
    n = Len(msg);
    arr[1] = value;
    total = value + n;
    MAKESTRING(t, "%s", msg);
}
CALLBACK STRING_FUNCTION OnName(STRING msg)
{
    STRING s[20];
    s = msg;
    RETURN (s);
}
PUSH go { out = total; }
"""


def test_a_callbacks_declarations_stand_ahead_of_its_guarded_body() -> None:
    cs = _translate(CALLBACKS)
    assert _order(
        cs,
        "public void ONTEXT ( SimplSharpString MSG, ushort VALUE )",
        "ushort N = 0;",
        "CrestronString S;",
        "CrestronString T;",
        "S = new CrestronString(",
        "T = new CrestronString(",
        "ushort [] ARR;",
        "ARR = new ushort[ 4 ];",
        "CrestronString [] SA;",
        "SA = new CrestronString[ 3 ];",
        "try",
        "SplusExecutionContext __context__ = SplusSimplSharpDelegateThreadStartCode();",
        "S = ( MSG .ToString() ) .ToString() ;",
    )
    assert _order(cs, "public SimplSharpString ONNAME ( SimplSharpString MSG )", "CrestronString S;", "try", "return ( S ) .ToString() ;")


def test_a_variable_takes_a_callbacks_string_by_assignment_and_a_signal_is_updated() -> None:
    cs = _translate(CALLBACKS)
    assert _has(cs, "G = ( MSG .ToString() ) .ToString() ;")
    assert _has(cs, "SA[ 1] = ( MSG .ToString() ) .ToString() ;")
    assert _has(cs, "TEXT__DOLLAR__ .UpdateValue ( MSG .ToString() ) ;")
    assert _has(cs, "N = (ushort) ( Functions.Length( MSG .ToString() .ToString() ) ) ;")
    assert _has(cs, 'MakeString ( T , "{0}", MSG .ToString() ) ;')


DYNAMIC = """\
#ENABLE_DYNAMIC
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
STRING_OUTPUT text$;
DYNAMIC STRING a[3];
STRING plain[10];
DYNAMIC INTEGER arr[5];
DYNAMIC LONG_INTEGER wide[2];
VOLATILE DYNAMIC STRING sa[2][10];
INTEGER fixed[4];
SIGNED_INTEGER status;
INTEGER n;
FUNCTION Grow(INTEGER size)
{
    DYNAMIC STRING loc[4];
    DYNAMIC INTEGER la[2];
    status = ResizeString(loc, size);
    status = ResizeArray(la, size);
}
PUSH go
{
    status = ResizeArray(wide, n + 1);
    status = ResizeString(a, 10);
    status = ResizeString(a, level);
    n = ResizeString(plain, Len(plain));
    ResizeString(a, n + 1);
    status = ResizeArray(arr, 20);
    ResizeArray(fixed, n);
    IF (ResizeString(a, 5) <> 0) { out = 1; }
    text$ = a;
}
"""


def test_a_dynamic_variable_is_declared_and_allocated_like_any_other() -> None:
    cs = _translate(DYNAMIC)
    assert cs == _translate(DYNAMIC.replace("VOLATILE DYNAMIC ", "").replace("DYNAMIC ", "").replace("#ENABLE_DYNAMIC\n", "\n"))
    assert _has(cs, "CrestronString A;")
    assert _has(cs, "ushort [] ARR;")
    assert _has(cs, "A = new CrestronString( Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII, 3, this );")
    assert _has(cs, "ARR = new ushort[ 6 ];")


def test_a_variable_is_resized_by_reference_and_the_result_is_a_number() -> None:
    cs = _translate(DYNAMIC)
    assert _has(cs, "STATUS = (short) ( Functions.ResizeString( ref A , 10 , null ) ) ;")
    # The size is read as the position around the call reads it.
    assert _has(cs, "STATUS = (short) ( Functions.ResizeString( ref A , LEVEL.ShortValue , null ) ) ;")
    assert _has(cs, "N = (ushort) ( Functions.ResizeString( ref PLAIN , Functions.Length( PLAIN ) , null ) ) ;")
    assert _has(cs, "Functions.ResizeString( ref A , (N + 1) , null ) ;")
    assert _has(cs, "STATUS = (short) ( Functions.ResizeArray( ref ARR , (int)20 , null ) ) ;")
    assert _has(cs, "Functions.ResizeArray( ref FIXED , (int)N , null ) ;")
    assert _has(cs, "STATUS = (short) ( Functions.ResizeArray( ref WIDE , ((int)N + 1) , null ) ) ;")
    assert _order(cs, "CrestronString LOC;", "LOC = new CrestronString(", "ushort [] LA;", "LA = new ushort[ 3 ];")
    assert _has(cs, "STATUS = (short) ( Functions.ResizeString( ref LOC , SIZE , null ) ) ;")
    assert _has(cs, "STATUS = (short) ( Functions.ResizeArray( ref LA , (int)SIZE , null ) ) ;")
    assert _has(cs, "Functions.BoolToInt(Functions.ResizeString( ref A , 5 , null ) != 0)")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("DYNAMIC STRING a[3];", "NONVOLATILE DYNAMIC STRING a[3];", "cannot be nonvolatile"),
        ("DYNAMIC INTEGER arr[5];", "DYNAMIC VOLATILE INTEGER arr[5];", "applies to a number or STRING variable"),
        ("status = ResizeArray(arr, 20);", "status = ResizeArray(arr, level);", "analog input read in this position"),
        ("status = ResizeArray(arr, 20);", "status = ResizeArray(sa, 4);", "takes an array of numbers"),
        ("status = ResizeArray(arr, 20);", "status = ResizeArray(arr, (n + 1) * 2);", "one operation on them as its size"),
        ("status = ResizeArray(arr, 20);", "status = ResizeArray(arr, n + (n * 2));", "one operation on them as its size"),
        ("status = ResizeArray(arr, 20);", "status = ResizeString(arr, 4);", "takes a STRING variable"),
        ("status = ResizeArray(arr, 20);", "status = ResizeString(sa[1], 4);", "takes a STRING variable"),
    ],
)
def test_a_dynamic_use_the_vendor_compiler_rejects_or_no_evidence_covers_is_refused(old: str, new: str, message: str) -> None:
    assert old in DYNAMIC
    with pytest.raises(SPlusTranslateError, match=message):
        _translate(DYNAMIC.replace(old, new))


def test_a_dynamic_variable_cannot_take_a_nonvolatile_default() -> None:
    with pytest.raises(SPlusTranslateError, match="cannot be nonvolatile"):
        _translate("#DEFAULT_NONVOLATILE\n" + DYNAMIC)


def test_dynamic_structure_arrays_allocate_normally_and_resize_in_statement_and_value_positions():
    source = """DIGITAL_INPUT go;
ANALOG_INPUT level;
SIGNED_LONG_INTEGER wide;
INTEGER n;
STRUCTURE Row { INTEGER tag; };
DYNAMIC Row cells[4];
PUSH go {
    ResizeStructureArray(cells, n + level);
    wide = ResizeStructureArray(cells, n + level);
    wide = ResizeStructureArray(cells, -level);
}
"""
    cs = _translate(source)
    assert cs == _translate(source.replace("DYNAMIC Row", "Row"))
    assert _has(cs, "Functions.ResizeArray(ref CELLS, (int)(N + LEVEL.UshortValue), null);")
    assert _has(cs, "Functions.ResizeArray(ref CELLS, ((int)N + LEVEL.IntValue), null)")
    assert _has(cs, "Functions.ResizeArray(ref CELLS, (int)Functions.ToInteger(-(LEVEL.IntValue)), null)")
    for var, message in (("DYNAMIC Row cells;", "requires an array"), ("Row cells;", "requires a volatile array"),
                         ("NONVOLATILE Row cells[4];", "requires a volatile array")):
        with pytest.raises(SPlusTranslateError, match=message):
            _translate(source.replace("DYNAMIC Row cells[4];", var))


CASES = """\
#DEFINE_CONSTANT MYCONST 7
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out;
INTEGER n, pick;
LONG_INTEGER wide;
PUSH go
{
    SWITCH (pick)
    {
        CASE (3): { out = 1; }
        CASE (MYCONST + 2): { out = 2; }
        CASE (n): { out = 3; }
        CASE (n + 1): { out = 4; }
        CASE (level): { out = 5; }
        CASE (wide): { out = 6; }
        CASE (-2): { out = 7; }
        DEFAULT: { out = 0; }
    }
    CSWITCH (pick)
    {
        CASE (1):
        CASE (2):
        CASE (3): out = 1;
        CASE (4):
        {
            out = 2;
            BREAK;
        }
        CASE (5):
        CASE (6): out = 4;
        DEFAULT: out = 3;
    }
}
"""


def test_a_switch_compares_its_subject_with_each_case_value_as_it_stands() -> None:
    cs = _translate(CASES)
    for value in ("3", "(7 + 2)", "N", "(N + 1)", "LEVEL.UshortValue", "WIDE", "Functions.ToLongInteger( -(2) )"):
        assert _has(cs, f"Functions.TestForTrue((__SPLS_TMPVAR__SWTCH_1__ == ({value})))"), value
    assert "(int)(N)" not in _squash(cs)


def test_the_cases_without_statements_that_open_a_cswitch_share_one_section() -> None:
    cs = _translate(CASES)
    assert _order(
        cs,
        "switch ((int)PICK)",
        "case 1 : case 2 : case 3 : { ",
        "OUT .Value = (ushort) ( 1 ) ;",
        "} goto case 4 ; case 4 : {",
        "break ; } goto case 5 ;",
        # Past the first statements, a case without any goes on to the next by itself.
        "case 5 : goto case 6 ; case 6 : {",
        "} goto default; default : {",
    )


@pytest.mark.parametrize("ending", ["CASE (9):\n        DEFAULT: out = 3;", "DEFAULT: out = 3;\n        CASE (9):", "CASE (9):"])
def test_a_case_without_statements_must_be_followed_by_another_case(ending: str) -> None:
    with pytest.raises(SPlusTranslateError, match="CASE without statements must be followed by another CASE"):
        _translate(CASES.replace("DEFAULT: out = 3;", ending))


PRINTS = """\
#PRINT_TO_TRACE
#ENABLE_TRACE
DIGITAL_INPUT go;
INTEGER n;
STRING s[10];
PUSH go
{
    PRINT("x %d %s\\n", n, s);
    TRACE("y %d", n);
}
"""


def test_print_is_written_as_a_trace_under_print_to_trace() -> None:
    cs = _translate(PRINTS)
    assert _has(cs, 'Trace( "x {0:d} {1}\\r\\n", (short)N, S )')
    assert _has(cs, 'Trace( "y {0:d}", (short)N)')
    assert "Print(" not in cs
    assert _has(_translate(PRINTS.replace("#PRINT_TO_TRACE\n", "")), 'Print( "x {0:d} {1}\\r\\n", (short)N, S )')
    silent = _translate(PRINTS.replace("#ENABLE_TRACE\n", ""))
    assert "Print(" not in silent
    assert [line.strip() for line in silent.splitlines() if "Trace(" in line] == [
        r'/* Trace( "x {0:d} {1}\r\n", (short)N, S ) */ ;',
        '/* Trace( "y {0:d}", (short)N) */ ;',
    ]


SIGNED_OPERATORS = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
INTEGER total, s;
SIGNED_INTEGER small;
SIGNED_LONG_INTEGER slong;
PUSH go
{
    IF (small S< 2) { out = 1; }
    IF ((small s>= 2) && (small S<= 9)) { out = 2; }
    slong = slong S/ small;
    total = (small S> 2) + (s < 3);
    MAKESTRING(text$, "%d", small s/ 10);
}
STRING_OUTPUT text$;
"""


def test_the_signed_operators_are_the_plain_comparison_and_the_runtimes_division() -> None:
    cs = _translate(SIGNED_OPERATORS)
    assert _has(cs, "Functions.BoolToInt(SMALL < 2)")
    assert _has(cs, "Functions.BoolToInt(SMALL >= 2)")
    assert _has(cs, "Functions.BoolToInt(SMALL <= 9)")
    assert _has(cs, "SLONG = (int) ( Divide( SLONG , SMALL ) ) ;")
    # A variable named S is still one where an operand is due.
    assert _has(cs, "TOTAL = (ushort) ( (Functions.BoolToInt(SMALL > 2) + Functions.BoolToInt(S < 3)) ) ;")
    assert _has(cs, "(short)Divide( SMALL , 10 )")


STRUCTURE_PARAMETERS = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
STRING_OUTPUT text$;
STRUCTURE Item { INTEGER a; STRING s[10]; INTEGER cells[3]; };
STRUCTURE Different { INTEGER b; };
Item one, other;
Item many[4];
Different odd;
INTEGER n;
FUNCTION Show(Item it) { out = it.a; text$ = it.s; n = it.cells[2]; }
FUNCTION Fill(BYREF Item it, INTEGER value) { it.a = value; it.s = "x"; it.cells[1] = value; }
INTEGER_FUNCTION Peek(READONLYBYREF Item it) { RETURN (it.a); }
FUNCTION All(Item its[], INTEGER count) { out = its[count].a; }
FUNCTION Each(BYREF Item its[]) { its[1].a = 2; Fill(its[2], 3); Show(its[1]); }
PUSH go
{
    Item mine;
    Show(one);
    Show(many[2]);
    Show(mine);
    Fill(one, 5);
    Fill(many[n], 6);
    n = Peek(other);
    All(many, 2);
    Each(many);
}
"""


def test_a_function_takes_a_structure_as_the_variable_itself_or_by_reference() -> None:
    cs = _translate(STRUCTURE_PARAMETERS)
    assert _has(cs, "private void SHOW ( SplusExecutionContext __context__, ITEM IT )")
    assert _has(cs, "private void FILL ( SplusExecutionContext __context__, ref ITEM IT, ushort VALUE )")
    assert _has(cs, "private ushort PEEK ( SplusExecutionContext __context__, ref ITEM IT )")
    assert _has(cs, "private void ALL ( SplusExecutionContext __context__, ITEM [] ITS, ushort COUNT )")
    assert _has(cs, "private void EACH ( SplusExecutionContext __context__, ref ITEM [] ITS )")
    # Its members are read and written through the parameter.
    assert _has(cs, "OUT .Value = (ushort) ( IT.A ) ;")
    assert _has(cs, "N = (ushort) ( IT.CELLS[ 2 ] ) ;")
    assert _has(cs, 'IT.S .UpdateValue ( "x" ) ;')
    assert _has(cs, "OUT .Value = (ushort) ( ITS[ COUNT ].A ) ;")
    assert _has(cs, "ITS[ 1 ].A = (ushort) ( 2 ) ;")


def test_a_structure_argument_is_a_variable_an_element_or_a_whole_array() -> None:
    cs = _translate(STRUCTURE_PARAMETERS)
    assert _has(cs, "SHOW ( __context__ , ONE) ;")
    assert _has(cs, "SHOW ( __context__ , MANY[ 2 ]) ;")
    assert _has(cs, "SHOW ( __context__ , MINE) ;")
    assert _has(cs, "FILL ( __context__ , ref ONE , (ushort)( 5 )) ;")
    assert _has(cs, "FILL ( __context__ , ref MANY[ N ] , (ushort)( 6 )) ;")
    assert _has(cs, "N = (ushort) ( PEEK ( __context__ , ref OTHER) ) ;")
    assert _has(cs, "ALL ( __context__ , MANY , (ushort)( 2 )) ;")
    assert _has(cs, "EACH ( __context__ , ref MANY) ;")
    assert _has(cs, "FILL ( __context__ , ref ITS[ 2 ] , (ushort)( 3 )) ;")
    assert _has(cs, "SHOW ( __context__ , ITS[ 1 ]) ;")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("Show(one);", "Show(odd);"),
        ("Show(one);", "Show(many);"),
        ("Show(one);", "Show(n);"),
        ("All(many, 2);", "All(one, 2);"),
        ("All(many, 2);", "All(many[1], 2);"),
    ],
)
def test_a_structure_parameter_takes_only_a_variable_of_its_own_structure(old: str, new: str) -> None:
    assert old in STRUCTURE_PARAMETERS
    with pytest.raises(SPlusTranslateError, match="of STRUCTURE Item"):
        _translate(STRUCTURE_PARAMETERS.replace(old, new))


def test_a_stored_structure_and_a_structure_by_value_keyword_stay_refused() -> None:
    with pytest.raises(SPlusTranslateError, match="of STRUCTURE Item"):
        _translate(STRUCTURE_PARAMETERS.replace("Item one, other;", "NONVOLATILE Item one, other;"))
    with pytest.raises(SPlusTranslateError, match="helper function parameters must be numbers"):
        _translate(STRUCTURE_PARAMETERS.replace("Show(Item it)", "Show(BYVAL Item it)"))


TYPED_CALLBACKS = """\
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
INTEGER total;
SIGNED_LONG_INTEGER big;
LONG_INTEGER wide;
SIGNED_INTEGER small;
CALLBACK FUNCTION OnMany(LONG_INTEGER a, SIGNED_INTEGER b, SIGNED_LONG_INTEGER c) { wide = a; small = b; big = c; total = c; }
CALLBACK SIGNED_LONG_INTEGER_FUNCTION OnAsk(SIGNED_LONG_INTEGER value) { RETURN (value + 1); }
CALLBACK LONG_INTEGER_FUNCTION OnWide(LONG_INTEGER value) { IF (value > 2) { RETURN (value); } }
CALLBACK SIGNED_INTEGER_FUNCTION OnSmall(SIGNED_INTEGER value) { RETURN (value); }
PUSH go { out = total; }
"""


def test_a_callback_takes_and_returns_numbers_of_every_type() -> None:
    cs = _translate(TYPED_CALLBACKS)
    assert _has(cs, "public void ONMANY ( uint A, short B, int C )")
    assert _has(cs, "WIDE = (uint) ( A ) ;")
    assert _has(cs, "TOTAL = (ushort) ( C ) ;")
    assert _order(cs, "public int ONASK ( int VALUE )", "return (int)( (VALUE + 1) );")
    assert _order(cs, "public uint ONWIDE ( uint VALUE )", "return (uint)( VALUE );", "return 0;")
    assert _order(cs, "public short ONSMALL ( short VALUE )", "return (short)( VALUE );")


FILLS = """\
DIGITAL_INPUT go;
ANALOG_INPUT level;
INTEGER n, garr[4];
LONG_INTEGER larr[3];
SIGNED_INTEGER sgarr[3];
SIGNED_LONG_INTEGER slarr[3];
PUSH go
{
    SetArray(garr, level);
    SetArray(larr, 5);
    SetArray(larr, level);
    SetArray(sgarr, -2);
    SetArray(slarr, n + 1);
}
"""


def test_an_array_is_filled_with_a_value_cast_to_its_elements_type() -> None:
    cs = _translate(FILLS)
    assert _has(cs, "Functions.SetArray ( ref GARR , (ushort)LEVEL.UshortValue )")
    assert _has(cs, "Functions.SetArray ( ref LARR , (uint)5 )")
    # An analog input reads as an INTEGER and a negation converts as one, whatever the array holds.
    assert _has(cs, "Functions.SetArray ( ref LARR , (uint)LEVEL.UshortValue )")
    assert _has(cs, "Functions.SetArray ( ref SGARR , (short)Functions.ToInteger( -(2) ) )")
    assert _has(cs, "Functions.SetArray ( ref SLARR , (int)(N + 1) )")


@pytest.mark.parametrize("name", ["FUNCTIONS", "POSITIONS", "BUILT_INS", "WAIT_CONTROL", "FILES", "TYPED", "CALLS", "STORED", "UTF16_STRINGS", "LOCALS", "SOCKETS", "GATHERS", "CALLBACKS", "DYNAMIC", "CASES", "PRINTS", "FILLS", "SIGNED_OPERATORS", "FILE_GLOBALS", "STRUCTURE_PARAMETERS", "TYPED_CALLBACKS"])
def test_the_generated_csharp_compiles_against_the_runtime(name: str) -> None:
    wanted = ("SplusLibrary.dll", "SplusObjects.dll", "SimplSharpHelperInterface.dll", "SmartThreadPoolCE.dll")
    if not all((REFERENCE_DIR / item).is_file() for item in wanted):
        pytest.skip("Set up the Crestron SIMPL+ reference DLLs (docs/FIRST-RUN.md#optional-test-inputs)")
    references = {path.name: path.read_bytes() for path in REFERENCE_DIR.glob("*.dll")}
    try:
        compile_assembly(_translate(globals()[name]), "P", references)
    except ManagedCompileError as error:
        if "error CS" in error.diagnostics:
            raise AssertionError(error.diagnostics) from error
        pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")


@pytest.mark.parametrize("directive", [
    '#HELP "text // inside the quotes"', '#HELP ""', "#OUTPUT_SHIFT 0", "#OUTPUT_SHIFT 37",
    "#OUTPUT_SHIFT 0x10 // shift", "#OUTPUT_SHIFT 2\n#OUTPUT_SHIFT 4",
    "#DIGITAL_EXPAND InputsWithOutputs", "#ANALOG_SERIAL_EXPAND AllWithAny",
    "#digital_expand separately\n#digital_expand allwithany", "#analog_serial_expand inputswithoutputs",
])
def test_header_directives_preserve_csharp_and_signal_indices(directive):
    body = (
        "DIGITAL_INPUT go;\nDIGITAL_OUTPUT bits[3];\nANALOG_OUTPUT level;\nSTRING_OUTPUT tx;\n"
        'PUSH go { bits[2] = 1; level = 3; tx = "ok"; }'
    )
    # Each directive holds one blank class member line (probes h_help_directive, h_help_directive_two).
    head = "g_criticalSection = new CCriticalSection();\n"
    plain = _translate("\n" * (directive.count("\n") + 1) + body)
    gaps = "        \n" * (directive.count("\n") + 1)
    assert _translate(directive + "\n" + body) == plain.replace(head, head + gaps, 1)


@pytest.mark.parametrize("directive", [
    '#HELP bare', '#HELP "a" extra', "#OUTPUT_SHIFT -1", "#OUTPUT_SHIFT OFFSET",
    "#DIGITAL_EXPAND invented", "#ANALOG_SERIAL_EXPAND 3", "#DIGITAL_EXPAND", "#DIGITAL_EXPAND AllWithAny extra",
])
def test_unsupported_header_arguments_refuse_the_directive(directive):
    with pytest.raises(SPlusTranslateError, match=f"unsupported {directive.split()[0]} argument"):
        _translate(directive + "\nDIGITAL_INPUT go;")


@pytest.mark.parametrize("directive", ['#HELP "words"', "#OUTPUT_SHIFT 1", "#DIGITAL_EXPAND Separately"])
def test_header_directives_are_not_statements(directive):
    with pytest.raises(SPlusTranslateError, match="belongs outside a function"):
        _translate("DIGITAL_INPUT go;\nPUSH go {\n" + directive + "\n}")


def test_typed_file_reads_pass_the_address_of_a_matching_structure_field():
    decl = """STRUCTURE Item { INTEGER a; LONG_INTEGER b; SIGNED_INTEGER c; SIGNED_LONG_INTEGER d; };
Item rows[3];
Item single;
DIGITAL_INPUT go;
ANALOG_OUTPUT out;
"""
    for function, member in (("ReadInteger", "a"), ("ReadLongInteger", "b"), ("ReadSignedInteger", "c"), ("ReadSignedLongInteger", "d")):
        cs = _translate(decl + f"PUSH go {{ out = {function}(1, rows[2].{member}) + {function}(1, single.{member}); }}")
        assert _has(cs, f"{function}( (short)( 1 ), ref ROWS[2].{member.upper()} )")
        assert _has(cs, f"{function}( (short)( 1 ), ref SINGLE.{member.upper()} )")
    array = decl.replace("SIGNED_INTEGER c;", "SIGNED_INTEGER c[4];")
    cs = _translate(array + "PUSH go { out = ReadSignedInteger(1, rows[2].c[3]); }")
    assert _has(cs, "ReadSignedInteger( (short)( 1 ), ref ROWS[2].C[3] )")
    with pytest.raises(SPlusTranslateError, match="takes a variable of type SIGNED_INTEGER"):
        _translate(array + "PUSH go { out = ReadSignedInteger(1, rows[2].c); }")
    with pytest.raises(SPlusTranslateError, match="takes a variable of type SIGNED_INTEGER"):
        _translate(decl + "PUSH go { out = ReadSignedInteger(1, rows[2].a); }")
