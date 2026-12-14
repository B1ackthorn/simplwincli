"""Rules the vendor's module compiler applies to sources of the kinds Crestron ships, on synthetic sources."""

import pytest

from simpl_compiler.splus_translate import SPlusTranslateError, translate_source


def translate(source):
    return translate_source(source, stem="StockProbe", series=(4,)).csharp


def test_strings_are_ordered_through_compare_strings():
    cs = translate("""
        DIGITAL_INPUT go;
        ANALOG_OUTPUT r;
        STRING a[20], b[20], list[4][20];
        INTEGER i;
        PUSH go
        {
            if (a > b) r = 1;
            if (list[i] < list[i + 1]) r = 2;
            if (Lower(a) > "m" && a < Chr(65)) r = 3;
        }
    """)
    assert "if ( Functions.TestForTrue  ( ( (Functions.CompareStrings( A, B ) > 0))  ) ) " in cs
    assert "( (Functions.CompareStrings( LIST[ I ] , LIST[ (I + 1) ] ) < 0))" in cs
    assert ("(Functions.TestForTrue ( (Functions.CompareStrings( Functions.Lower( A ), \"m\" ) > 0) ) && "
            "Functions.TestForTrue ( (Functions.CompareStrings( A , Functions.Chr( (int)( 65 ) ) ) < 0) ))") in cs


def test_a_string_is_not_ordered_against_a_number():
    with pytest.raises(SPlusTranslateError, match="ordered by > only against another string"):
        translate("DIGITAL_INPUT go; STRING a[9]; INTEGER n; PUSH go { if (a > n) n = 1; }")


def test_a_directive_named_in_help_text_conditions_nothing():
    cs = translate("""
        #HELP_BEGIN
        Use #IF_DEFINED Full to build the larger variant.
        #HELP_END
        DIGITAL_INPUT go;
        INTEGER n;
        PUSH go { n = 1; }
    """)
    assert "N = (ushort) ( 1 ) ;" in cs


def test_a_value_function_without_a_final_return_carries_the_vendor_note():
    cs = translate("""
        INTEGER n;
        STRING_FUNCTION Name() { n = 1; }
        CALLBACK INTEGER_FUNCTION Count() { n = 2; }
    """)
    note = "// default return value (none specified in module)"
    assert f'return ""; {note}' in cs.split("private CrestronString NAME", 1)[1]
    assert f"return 0; {note}" in cs.split("public ushort COUNT", 1)[1]


def test_a_return_without_a_value_leaves_an_event_with_its_object():
    cs = translate("DIGITAL_INPUT go; INTEGER n; PUSH go { if (n = 0) return; n = 1; }")
    assert "                    return  this ; \n" in cs


def test_a_callback_string_reads_with_one_space_except_where_a_string_takes_its_value():
    cs = translate("""
        STRING s[20];
        INTEGER n;
        CALLBACK FUNCTION Take(STRING value)
        {
            if (value <> "") n = Find("x", value);
            s = value;
        }
    """)
    assert 'Functions.BoolToInt (VALUE .ToString() != "")' in cs
    assert "S  =  ( VALUE  .ToString()  )  .ToString() ;" in cs


@pytest.mark.parametrize("directive", ['#HELP "Text"', "#OUTPUT_SHIFT 1", "#DIGITAL_EXPAND InputsWithOutputs",
                                       "#ANALOG_SERIAL_EXPAND InputsWithOutputs"])
def test_a_header_directive_holds_a_class_member_position(directive):
    body = "DIGITAL_INPUT go;\nINTEGER n;\nPUSH go { n = 1; }\n"
    head = "static CCriticalSection g_criticalSection = new CCriticalSection();\n"
    plain, marked = translate(f"\n{body}"), translate(f"{directive}\n{body}")
    assert marked.split(head, 1)[1].startswith("        \n" + plain.split(head, 1)[1])


def test_a_library_opens_its_main_assembly_first_then_the_others_by_name_and_no_framework_assembly():
    from types import SimpleNamespace

    from simpl_compiler.table_route.splus_assemblies import _import_order

    linked = ["Vendor.Main.dll", "Vendor.Model.dll", "Vendor.Sdk.dll", "System.Drawing.dll", "Vendor.Hosted.dll"]
    order = _import_order(SimpleNamespace(main="Vendor.Main.dll"), dict.fromkeys(linked, b""))
    assert order == ["Vendor.Main.dll", "Vendor.Hosted.dll", "Vendor.Model.dll", "Vendor.Sdk.dll"]


def test_a_gather_handler_reads_its_arguments_in_the_vendor_spacing():
    cs = translate("""
        BUFFER_INPUT rx$[200];
        STRING buf[100];
        SIGNED_INTEGER ok;
        CALLBACK GATHEREVENTHANDLER OnDone(GatherEventArgs e)
        {
            buf = e.RxString;
            ok = RearmGatherAsync(e.Input);
            RearmGatherAsync(e.Input);
        }
    """)
    assert "BUF  =  ( E .  RxString  )  .ToString() ;" in cs
    assert "OK = (short) ( Functions.RearmGatherAsync( E.Input ) ) ;" in cs
    assert "Functions.RearmGatherAsync ( E .  Input ) ;" in cs


def _library(body):
    from types import SimpleNamespace

    class Closure:
        assemblies, using_namespaces = (), ()

        def resolve_type(self, simple):
            from simpl_compiler.splus_library import SPlusLibraryError

            if simple not in ("Hub", "Tool", "Gate"):
                raise SPlusLibraryError(simple)
            return SimpleNamespace(name=simple, full_name=f"Lib.{simple}")

        def static_method_overloads(self, full_name, method):
            return {("Lib.Tool", "Parse"): (("ushort", "string"),), ("Lib.Tool", "Reset"): ((),),
                    ("Lib.Tool", "Scale"): (("ushort", "ushort"),)}.get((full_name, method), ())

        def public_members(self, owner, *, static):
            from simpl_compiler.splus_library import LibraryMember

            if static:
                return ({"Main": LibraryMember("object:Lib.Gate", True, True), "Mode": LibraryMember("ushort", True, True),
                         "Title": LibraryMember("string", True, True)}
                        if owner.full_name == "Lib.Tool" else {})
            return {"Link": LibraryMember("object:Lib.Gate", True, True), "Command": LibraryMember("string", True, True),
                                      "Level": LibraryMember("ushort", True, True),
                                      "State": LibraryMember("ushort", True, False)}

        def method_overloads(self, full_name, method):
            if full_name == "Lib.Gate":
                return {"Open": (("ushort",),)}.get(method, ())
            return {"Copy": (("string", "string", "short"),), "Find": (("string", "string"),), "Name": (("ushort",),),
                    "Path": ((),), "Put": (("string", "string"),), "Join": (("ushort", "ushort"),),
                    "Spec": (("ushort", "ushort"),),
                    "Rename": (("simplsharp_string",),), "Add": (("string", "string"),), "AddLevel": (("string", "ushort"),), "Both": (("ushort", "ushort"),)}.get(method, ())

    header = ('#USER_SIMPLSHARP_LIBRARY "Lib"\nDIGITAL_INPUT go;\nANALOG_OUTPUT level;\nSTRING_OUTPUT text$;\n'
              'STRING_PARAMETER names$[4][20];\nHub hub;\nGate gate;\n')
    return translate_source(header + body, stem="StockProbe", series=(4,), simplsharp=Closure()).csharp


def test_an_indexed_library_member_reads_compactly_as_a_number_and_spaced_as_a_string():
    cs = _library("PUSH go { level = hub.Slots[2]; text$ = hub.Names[2]; }")
    assert "LEVEL  .Value = (ushort) ( HUB.Slots[ 2 ] ) ;" in cs
    assert "TEXT__DOLLAR__  .UpdateValue ( HUB . Names [ 2 ]  ) ;" in cs


def test_a_library_method_given_numbers_is_called_compactly_where_a_string_takes_its_value():
    cs = _library("PUSH go { text$ = hub.Spec(level, 2); }")
    assert "TEXT__DOLLAR__  .UpdateValue ( HUB . Spec ( (ushort)( LEVEL  .Value ), (ushort)( 2 ))  ) ;" in cs


def test_a_library_object_member_is_written_in_the_vendor_spacing():
    cs = _library('INTEGER n; STRING s[9]; PUSH go { hub.Command = "x"; hub.Command = s; hub.Level = n; }')
    assert 'HUB . Command  =  ( "x"  )  .ToString() ; ' in cs
    assert "HUB . Command  =  ( S  )  .ToString() ; " in cs
    assert "HUB . Level = (ushort) ( N ) ; " in cs


def test_array_element_targets_close_in_the_vendor_spacing():
    cs = translate("""
        DIGITAL_INPUT go;
        BUFFER_INPUT rx[2][50];
        STRING_OUTPUT out$[2];
        STRING text[2][9];
        INTEGER grid[3][3], i;
        PUSH go { grid[i][2] = 1; rx[i] = ""; out$[i] = "b"; text[i] = "c"; }
    """)
    assert "GRID [ I , 2] = (ushort) ( 1 ) ;" in cs
    assert 'RX [ I ]  .UpdateValue ( ""  ) ;' in cs
    assert 'OUT__DOLLAR__ [ I]  .UpdateValue ( "b"  ) ;' in cs
    assert 'TEXT [ I ]  .UpdateValue ( "c"  ) ;' in cs


def test_a_library_member_chain_is_spaced_where_a_string_takes_its_value():
    cs = _library("INTEGER n; PUSH go { text$ = hub.Items[n - 1].Name; text$ = hub.Entry.Start; }")
    assert "TEXT__DOLLAR__  .UpdateValue ( HUB . Items [ (N - 1)] . Name  ) ;" in cs
    assert "TEXT__DOLLAR__  .UpdateValue ( HUB . Entry . Start  ) ;" in cs


def test_a_string_parameter_compared_on_the_right_keeps_its_trailing_space():
    cs = translate("""
        STRING_PARAMETER id[20];
        INTEGER n;
        CALLBACK FUNCTION Take(STRING value) { if (value <> id) n = 1; }
    """)
    assert "Functions.BoolToInt (VALUE .ToString() != ID ))" in cs


def test_a_structure_element_target_closes_on_a_number_and_after_a_space_on_a_string():
    cs = translate("""
        STRUCTURE Row { INTEGER keys[4]; STRING names[4][9]; };
        Row line;
        DIGITAL_INPUT go;
        INTEGER i;
        PUSH go { line.keys[i] = 1; line.names[i] = "a"; }
    """)
    assert "LINE . KEYS [ I] = (ushort) ( 1 ) ;" in cs
    assert 'LINE . NAMES [ I ]  .UpdateValue ( "a"  ) ;' in cs


def test_a_string_function_inside_a_string_value_is_written_in_its_string_value_form():
    cs = translate("""
        DIGITAL_INPUT go;
        STRING s[30], t[30];
        PUSH go { s = Left(Mid(t, 2, 3), 2); t = Remove(Chr(91), s); }
    """)
    assert "S  .UpdateValue ( Functions.Left ( Functions.Mid ( T ,  (int) ( 2 ) ,  (int) ( 3 ) ) ,  (int) ( 2 ) )  ) ;" in cs
    assert "T  .UpdateValue ( Functions.Remove ( Functions.Chr (  (int) ( 91 ) ) , S )  ) ;" in cs


def test_a_callback_string_formatted_or_lowered_in_a_string_value_reads_with_two_spaces():
    cs = translate("""
        STRING s[30];
        CALLBACK FUNCTION Take(STRING value) { MakeString(s, "%s", value); s = Left(Lower(value), 3); }
    """)
    assert 'MakeString ( S , "{0}", VALUE  .ToString() ) ;' in cs
    assert "S  =  ( Functions.Left ( Functions.Lower ( VALUE  .ToString() ) ,  (int) ( 3 ) )  )  .ToString() ;" in cs


def test_a_literal_brace_in_a_format_is_doubled():
    cs = translate('DIGITAL_INPUT go; STRING s[30]; INTEGER i; PUSH go { MakeString(s, "{%d,%d}", i, i); }')
    assert 'MakeString ( S , "{{{0:d},{1:d}}}", (short)I, (short)I) ;' in cs


@pytest.mark.parametrize("op", [">=", "<="])
def test_strings_are_not_ordered_by_an_inclusive_operator(op):
    with pytest.raises(SPlusTranslateError, match=rf"^line 6: error 1200: invalid string expression: .* not {op}$"):
        translate(f"DIGITAL_INPUT go;\nSTRING a[9], b[9];\nINTEGER n;\nPUSH go\n{{\n    if (a {op} b) n = 1;\n}}\n")


def test_a_string_parameter_is_ordered_with_its_trailing_space():
    cs = translate("DIGITAL_INPUT go; STRING_PARAMETER sp[20]; STRING a[20]; INTEGER n; PUSH go { if (sp < a) n = 1; if (a < sp) n = 2; }")
    assert "(Functions.CompareStrings( SP  , A ) < 0)" in cs
    assert "(Functions.CompareStrings( A , SP  ) < 0)" in cs


def test_a_not_before_a_string_negates_the_comparison_it_begins():
    cs = translate('DIGITAL_INPUT go; STRING s[20]; INTEGER c; PUSH go { if (!Left(s, 1) = "x") c = 1; c = !s <> "x"; }')
    assert 'Functions.TestForTrue  ( ( Functions.Not( Functions.BoolToInt (Functions.Left( S , (int)( 1 ) ) == "x") ))  )' in cs
    assert 'C = (ushort) ( Functions.Not( Functions.BoolToInt (S != "x") ) ) ;' in cs


def test_a_not_before_a_number_negates_the_number():
    cs = translate("DIGITAL_INPUT go; STRING s[20]; INTEGER c; PUSH go { c = !Len(s) = 0; }")
    assert "C = (ushort) ( Functions.BoolToInt (Functions.Not( Functions.Length( S ) ) == 0) ) ;" in cs


@pytest.mark.parametrize("kind", ["INTEGER_FUNCTION", "STRING_FUNCTION"])
def test_a_value_function_refuses_a_return_without_a_value(kind):
    with pytest.raises(SPlusTranslateError, match=r"^line 3: error 1002: missing '\(': a RETURN in a value function"):
        translate(f"DIGITAL_INPUT go;\nINTEGER a;\n{kind} F() {{ if (a) return; a = 1; }}\nPUSH go {{ a = 1; }}\n")


def test_a_conditional_region_holds_a_class_member_position_whatever_it_contains():
    cs = translate("""
        DIGITAL_INPUT go;
        INTEGER a;
        #IF_SERIES2
        INTEGER b;
        #ENDIF
        INTEGER d;
        PUSH go { a = 1; d = 2; }
    """)
    assert "        ushort A = 0;\n        \n        ushort D = 0;" in cs


def test_a_gather_handler_sets_each_local_declaration_apart():
    cs = translate("""
        BUFFER_INPUT rx$[200];
        CALLBACK GATHEREVENTHANDLER Done(GatherEventArgs e)
        {
            STRING tmp[50];
            SIGNED_INTEGER status;
            INTEGER tries;
            tries = 0;
        }
    """)
    assert ("            TMP  = new CrestronString( Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII, 50, this );\n"
            "            \n            short STATUS = 0;\n            \n            ushort TRIES = 0;\n            \n            try\n") in cs


def test_an_information_member_is_written_and_read_as_text_with_a_wide_gap():
    cs = translate("""
        DIGITAL_INPUT go;
        TCP_CLIENT tcp[1024];
        FILE_INFO fi, all[3];
        STRING s[100];
        INTEGER i;
        PUSH go { fi.iTime = 0; all[i].iDate = 1; s = "[" + fi.Name + "]"; s = RemoveByLength(Len(tcp.SocketRxBuf), tcp.SocketRxBuf); }
    """)
    assert "FI .  iTime = (ushort) ( 0 ) ;" in cs
    assert "ALL [ I] .  iDate = (ushort) ( 1 ) ;" in cs
    assert 'S  .UpdateValue ( "[" + FI .  Name + "]"  ) ;' in cs
    assert "S  .UpdateValue ( Functions.Remove ( Functions.Length( TCP.SocketRxBuf ), TCP .  SocketRxBuf )  ) ;" in cs


def test_a_remove_from_a_position_is_compact_in_a_number_and_spaced_in_a_string_value():
    cs = translate("""
        DIGITAL_INPUT go;
        STRING parts[3][20], t[20];
        INTEGER n;
        PUSH go { parts[2] = Remove("'", parts[1], 3); n = Atoi(Remove(".", t, 1)); }
    """)
    assert "PARTS [ 2 ]  .UpdateValue ( Functions.Remove ( \"'\" , PARTS [ 1 ] , 3)  ) ;" in cs
    assert 'N = (ushort) ( Functions.Atoi( Functions.Remove( "." , T , 1 ) ) ) ;' in cs


def test_signal_and_parameter_arguments_of_the_language_functions():
    cs = translate("""
        DIGITAL_INPUT go;
        ANALOG_OUTPUT lvl[4];
        STRING_PARAMETER speed$[9];
        INTEGER n, h;
        PUSH go { n = Atoi(speed$); if (IsRamping(lvl[n]) = 1) n = 2; FileWrite(h, Date(1), 10); }
    """)
    assert "N = (ushort) ( Functions.Atoi( SPEED__DOLLAR__  ) ) ;" in cs
    assert "Functions.BoolToInt (IsRamping( LVL[ N ] ) == 1)" in cs
    assert "FileWrite (  (short) ( H ) , Functions.Date (  (int) ( 1 ) ) ,  (ushort) ( 10 ) ) ;" in cs


def test_library_method_arguments_in_the_vendor_spacing():
    cs = _library('INTEGER n; STRING a[20], b[20]; PUSH go { if (hub.Copy(a, b, 1) = 0) n = 1; text$ = hub.Find(a, "*.x"); '
                  'MakeString(a, "%s%s", hub.Name(n), hub.Path()); hub.Put("k", names$[n]); }')
    assert "Functions.BoolToInt (HUB.Copy( A .ToString() , B .ToString() , (short)( 1 ) ) == 0)" in cs
    assert 'TEXT__DOLLAR__  .UpdateValue ( HUB . Find (  A  .ToString() , "*.x")  ) ;' in cs
    assert 'MakeString ( A , "{0}{1}", HUB . Name ( (ushort)( N )) , HUB . Path ( ) ) ;' in cs
    assert 'HUB . Put ( "k", NAMES__DOLLAR__[ N ] .ToString()) ;' in cs


def test_a_library_method_called_with_the_wrong_number_of_arguments_is_refused_with_the_vendor_number():
    with pytest.raises(SPlusTranslateError, match=r"^line 10: error 1502: 'Join' is called with 1 argument\(s\), but the library declares it with 2$"):
        _library("PUSH go\n{\n    hub.Join(1);\n}\n")


def test_a_numeric_library_member_compared_with_a_string_is_refused_with_the_vendor_number():
    with pytest.raises(SPlusTranslateError, match=r"^line 10: error 1200: invalid string expression: the library declares 'State' as ushort"):
        _library('PUSH go\n{\n    if (hub.State = "true") level = 1;\n}\n')


def test_a_missing_library_is_reported_at_the_line_the_vendor_names():
    from simpl_compiler.table_route.splus_assemblies import _missing_library

    source = ('#CRESTRON_SIMPLSHARP_LIBRARY "Kept"\n#CRESTRON_SIMPLSHARP_LIBRARY "Gone"\n\n// note\n/* block\n*/\n'
              '#USER_SIMPLSHARP_LIBRARY "Mine"\nDIGITAL_INPUT go;\n')
    stock = "error 1702: the Crestron database does not hold the SIMPL# library the module names"
    assert _missing_library(source, ["gone"]) == f"line 7: {stock}"
    assert _missing_library(source, ["kept"]) == f"line 2: {stock}"
    # The vendor gives a missing user library no number.
    assert _missing_library(source, ["mine"]) == "line 7: the build's inputs do not hold the SIMPL# library the module names"
    assert _missing_library(source, ["other"]) == ""


def test_a_numbered_refusal_keeps_its_line_and_others_do_not():
    from simpl_compiler.splus_translate import _source_error
    from simpl_compiler.table_route.splus_assemblies import _cause

    assert _cause(_source_error(4, 1502, "the call has the wrong number of arguments")) == (
        "line 4: error 1502: the call has the wrong number of arguments")
    assert _cause(SPlusTranslateError("line 4: an unsupported form")) == "an unsupported form"


def test_a_static_call_statement_stands_one_column_in_and_is_followed_by_a_line_of_one_space():
    cs = _library('BUFFER_INPUT rx$[100];\nINTEGER n;\nPUSH go { if (n) { Tool.Parse(n, Gather("x", rx$)); } Tool.Reset(); }')
    assert ('                     Tool.Parse( (ushort)( N ) ,  Functions.Gather( "x" , RX__DOLLAR__ ) .ToString() )  ;  \n'
            ' \n                    } ') in cs
    assert "                 Tool.Reset()  ;  \n \n" in cs


def test_an_object_a_static_member_holds_is_called_and_taken_by_a_variable_of_its_type():
    cs = _library("PUSH go { Tool.Main.Open(1); }\nFUNCTION Main() { gate = Tool.Main; }")
    assert "                 Tool.Main.Open( (ushort)( 1 ) )  ;  \n \n" in cs
    assert "GATE =Tool.Main; " in cs


def test_a_library_call_in_a_value_sets_every_argument_apart_from_its_comma():
    cs = _library("INTEGER n; PUSH go { if (hub.Both(n, 2) > 0) n = 1; }")
    assert "Functions.BoolToInt ( HUB.Both( (ushort)( N ) , (ushort)( 2 ) ) > 0 )" in cs


def test_a_static_call_handed_to_a_library_is_compact_and_converted_to_the_parameter():
    cs = _library('INTEGER n; PUSH go { hub.Add("k", Tool.Scale(n, 1)); hub.AddLevel("k", Tool.Scale(n, 1)); }')
    assert 'HUB . Add ( "k", Tool.Scale( (ushort)( N ) , (ushort)( 1 ) ) .ToString()) ;' in cs
    assert 'HUB . AddLevel ( "k", (ushort)( Tool.Scale( (ushort)( N ) , (ushort)( 1 ) ) )) ;' in cs


def test_a_local_declared_in_a_wait_is_set_apart_from_the_statements_after_it():
    cs = translate("DIGITAL_INPUT go; INTEGER n; PUSH go { WAIT(10, Later) { SIGNED_INTEGER status; status = 1; n = status; } }")
    assert "            short STATUS = 0;\n            \n            __context__.SourceCodeLine = 1;" in cs


def test_a_library_call_that_opens_an_event_has_no_stamp_and_the_blank_follows_it():
    cs = _library("PUSH go { Tool.Reset(); level = 1; }\nPUSH go { Tool.Main.Open(1); level = 2; }")
    assert ("SplusThreadStartCode(__SignalEventArg__);\n"
            "                 Tool.Reset()  ;  \n"
            " \n"
            "                \n"
            "                __context__.SourceCodeLine = 8;\n") in cs
    assert ("            SplusExecutionContext __context__ = SplusThreadStartCode(__SignalEventArg__);\n"
            "             Tool.Main.Open( (ushort)( 1 ) )  ;  \n"
            " \n"
            "            \n") in cs


def test_a_library_call_after_another_statement_keeps_its_stamp():
    cs = _library("PUSH go { level = 1; Tool.Reset(); }")
    assert "__context__.SourceCodeLine = 8;\n                 Tool.Reset()  ;  \n" in cs


def test_a_static_member_write_is_set_one_column_in_with_spaced_operators():
    cs = _library("PUSH go { level = 1; Tool.Mode = 3; }")
    assert "                 Tool.Mode  =  (ushort)( 3 )  ;  \n \n" in cs


def test_the_library_statements_that_open_main_stand_before_its_guarded_body():
    cs = _library("FUNCTION Main() { Tool.Mode = 2; Tool.Reset(); Tool.Main.Open(1); level = 1; }")
    main = cs.split("public override object FunctionMain", 1)[1]
    head, body = main.split("SplusFunctionMainStartCode();", 1)
    assert "Tool.Mode  =  (ushort)( 2 )  ;  \n \n" in head
    assert "Tool.Reset()  ;  \n \n" in head
    assert "Tool.Main.Open( (ushort)( 1 ) )  ;  \n \n" in head
    assert "Tool." not in body and "__context__.SourceCodeLine = " in body


def test_a_string_stored_into_an_element_of_a_library_member_is_spaced_and_converted():
    cs = _library('STRING s[9], names[2][9]; INTEGER n; PUSH go { hub.Names[2] = "x"; hub.Names[n - 1] = s; hub.Names[n] = names[n]; }')
    assert 'HUB . Names [ 2 ]  =  ( "x"  )  .ToString() ; ' in cs
    assert "HUB . Names [ (N - 1) ]  =  ( S  )  .ToString() ; " in cs
    assert "HUB . Names [ N ]  =  ( NAMES [ N ]  )  .ToString() ; " in cs


def test_the_wait_for_initialization_call_closes_up_in_a_value():
    cs = translate("DIGITAL_INPUT go; INTEGER n; PUSH go { WaitForInitializationComplete(); if (WaitForInitializationComplete() < 0) n = 1; }")
    assert "WaitForInitializationComplete ( ) ; " in cs
    assert "Functions.BoolToInt ( WaitForInitializationComplete() < 0 )" in cs


def test_a_callback_called_with_a_string_literal_or_a_callback_string_closes_tight():
    cs = translate("""
        DIGITAL_INPUT go;
        STRING s[9];
        CALLBACK FUNCTION Take(STRING value) { }
        CALLBACK FUNCTION Forward(STRING value) { Take(value); }
        PUSH go { Take("a"); }
    """)
    assert 'TAKE ( "a") ; ' in cs
    assert "TAKE ( VALUE .ToString()) ; " in cs


def test_a_callback_called_with_any_arguments_closes_tight():
    cs = translate("""
        DIGITAL_INPUT go;
        STRING s[9];
        INTEGER n;
        CALLBACK FUNCTION TakeNum(INTEGER a) { n = a; }
        CALLBACK FUNCTION TakeBoth(INTEGER a, STRING b) { n = a; }
        PUSH go { TakeNum(n); TakeBoth(n, s); }
    """)
    assert "TAKENUM ( (ushort)( N )) ; " in cs
    assert "TAKEBOTH ( (ushort)( N ), S) ; " in cs


def _series_body(directives):
    cs = translate(f"DIGITAL_INPUT go; INTEGER n, m;\nPUSH go {{ n = 1;\n{directives}\n m = 2; }}")
    return [line.strip() for line in cs.splitlines() if line.strip().startswith(("N =", "M ="))]


def test_a_series_test_with_nothing_in_its_body_leaves_no_else_body():
    assert _series_body("#if_series2\n#else\n n = 5;\n#endif") == ["N = (ushort) ( 1 ) ;", "M = (ushort) ( 2 ) ;"]
    assert _series_body("#if_series3\n// note\n#else\n n = 5;\n#endif") == ["N = (ushort) ( 1 ) ;", "M = (ushort) ( 2 ) ;"]
    assert _series_body("#if_series2\n ;\n#else\n n = 5;\n#endif") == [
        "N = (ushort) ( 1 ) ;", "N = (ushort) ( 5 ) ;", "M = (ushort) ( 2 ) ;"]


def _stamps(directives):
    cs = translate(f"DIGITAL_INPUT go; INTEGER n;\nPUSH go {{\n{directives}\n n = 2;\n}}")
    return [line.split("=")[1].strip(" ;") for line in cs.splitlines() if "SourceCodeLine =" in line][-1:]


def test_lines_left_inside_a_string_of_dropped_text_are_not_counted():
    assert _stamps('#if_defined NOPE\n Print("a\nb", n);\n#endif') == ["5"]
    assert _stamps('#if_defined NOPE\n Print("a\nb\nc\nd", n);\n#endif') == ["7"]
    assert _stamps('#if_defined NOPE\n Print("a\nb", n);\n Print("c\nd", n);\n#endif') == ["5"]
    assert _stamps('#if_defined NOPE\n // 5" pipe\n#endif') == ["6"]


def test_a_backslash_line_join_inside_a_string_of_dropped_text_loses_one_line():
    assert _stamps('#if_defined NOPE\n Print("a\\\nb", n);\n#endif') == ["6"]


def _case_values(body):
    cs = translate(f"DIGITAL_INPUT go; STRING s[40], t[40]; INTEGER n; PUSH go {{ switch (n) {{ {body} }} }}")
    return [line.split("== (", 1)[1].split(") ) )", 1)[0] for line in cs.splitlines() if "SWTCH_1__ ==" in line]


def test_a_case_value_takes_the_cast_of_a_number_taking_call_that_ends_the_case_before_it():
    assert _case_values('case (0): s = Date(3); case (1): s = "b"; case (2): s = "c";') == [" 0", "  (int) ( 1 ", " 2"]
    assert _case_values('case (0): s = "a" + Chr(n + 1); case (1): s = "b"; case (2): s = "c";') == [" 0", "  (int) ( 1 ", " 2"]


def test_an_operand_after_the_call_ends_the_cast_a_case_value_would_take():
    assert _case_values('case (0): s = "a" + ItoA(n) + "x"; case (1): s = "b"; case (2): s = "c";') == [" 0", " 1", " 2"]
    assert _case_values('case (0): MakeString(s, "%s%s", ItoA(n), t); case (1): s = "b";') == [" 0", " 1"]


def test_an_empty_then_branch_is_stamped_with_the_line_of_its_semicolon():
    cs = translate("DIGITAL_INPUT go;\nINTEGER n;\nPUSH go\n{\n    if (n = 0)\n        ;\n    else\n        n = 1;\n}\n")
    assert "SourceCodeLine = 5;\n                if (" in cs
    assert "                    __context__.SourceCodeLine = 6;\n                    ; \n" in cs


def test_a_hex_escape_after_a_newline_escape_keeps_its_place_in_every_string():
    cs = translate('DIGITAL_INPUT go; STRING s[40]; INTEGER n;\nPUSH go { Print("a\\nf(\\x22.l\\x22)\\nz %d\\n", n); s = "a\\nb\\x22c"; }')
    assert 'Print( "a\\r\\nf(\\u0022.l\\u0022)\\r\\nz {0:d}\\r\\n", (short)N) ;' in cs
    assert 'S  .UpdateValue ( "a\\r\\nb\\u0022c"  ) ;' in cs


def test_a_nul_escape_is_written_as_typed_before_a_digit_too():
    cs = translate('DIGITAL_INPUT go; STRING s[40];\nPUSH go { s = "a\\0123b"; }')
    assert 'S  .UpdateValue ( "a\\0123b"  ) ;' in cs


def test_a_nul_escape_and_a_tab_typed_in_a_string_are_written_as_the_source_has_them():
    cs = translate('DIGITAL_INPUT go; STRING s[40]; INTEGER n;\nPUSH go { s = s + "x\\0"; Print("\tn = %d\\n", n); }')
    assert 'S  .UpdateValue ( S + "x\\0"  ) ;' in cs
    assert 'Print( "\tn = {0:d}\\r\\n", (short)N) ;' in cs


def test_an_object_stored_into_a_library_member_joins_the_member_without_spaces():
    cs = _library("PUSH go { hub.Link = gate; }")
    assert "HUB . Link =GATE; " in cs


def test_a_number_stored_into_a_member_the_library_does_not_declare_is_spaced_like_a_declared_one():
    from types import SimpleNamespace

    class Bare:
        assemblies, using_namespaces = (), ()

        def resolve_type(self, simple):
            return SimpleNamespace(name=simple, full_name=f"Lib.{simple}")

    cs = translate_source('#USER_SIMPLSHARP_LIBRARY "Lib"\nDIGITAL_INPUT go;\nINTEGER_PARAMETER port;\nHub hub;\n'
                          "PUSH go { hub.Port = port; }", stem="StockProbe", series=(4,), simplsharp=Bare()).csharp
    assert "HUB . Port = (ushort) ( PORT  .Value ) ; " in cs


def test_a_string_array_element_handed_to_a_simplsharp_string_closes_on_one_space():
    cs = _library('STRING_PARAMETER name$[2][20]; PUSH go { hub.Rename(name$[1]); }')
    assert "HUB . Rename ( NAME__DOLLAR__[ 1 ] .ToSimplSharpString()) ; " in cs


def test_a_negative_cswitch_value_stands_apart_from_its_sign_unless_a_constant_holds_it():
    cs = translate("#DEFINE_CONSTANT HELD -3\nDIGITAL_INPUT go; INTEGER n; "
                   "PUSH go { cswitch (n) { case (-2): n = 1; case (HELD): n = 2; case (4): n = 3; } }")
    assert "            case - 2 : \n" in cs
    assert "goto case -3 ;" in cs and "            case -3 : \n" in cs
    assert "goto case 4 ;" in cs


def test_an_element_of_a_parameter_array_asked_about_is_set_on_its_index():
    cs = translate("DIGITAL_INPUT go; INTEGER_PARAMETER p[3]; INTEGER i; PUSH go { if (IsParameterDefined(p[i])) i = 1; }")
    assert "( IsParameterDefined( P[ I ] ))" in cs


def test_a_static_string_member_is_read_apart_from_its_type_and_written_from_a_variable_in_statement_form():
    cs = _library("STRING s[9]; PUSH go { text$ = Tool.Title; Tool.Title = s; }")
    assert "TEXT__DOLLAR__  .UpdateValue ( Tool . Title  ) ;" in cs
    assert "                 Tool.Title  =( S )  .ToString()  ;  \n \n" in cs


def test_a_three_argument_resize_statement_is_set_in_the_statement_spacing():
    cs = translate("DIGITAL_INPUT go; STRING list[5][20]; INTEGER i, w; PUSH go { ResizeArray(list, i + 1, w); }")
    assert "Functions.ResizeArray (  ref LIST , (int)(I + 1), (int)W, null ) ; " in cs


def test_the_text_ends_with_the_indentation_of_its_closing_brace():
    plain = translate("DIGITAL_INPUT go; INTEGER n; PUSH go { n = 1; }")
    assert plain.endswith("\n}\n")
    caught = translate("DIGITAL_INPUT go; INTEGER n; PUSH go { TRY { n = 1; } CATCH { n = 2; } }")
    last_lines = caught.split("\n")[-2:]
    assert last_lines[0].endswith("}") and last_lines[1] == " " * (len(last_lines[0]) - 1)


def test_loops_are_numbered_in_source_order_across_the_wait_that_holds_one():
    cs = translate("""
        DIGITAL_INPUT go;
        INTEGER i, j;
        PUSH go
        {
            WAIT (80, Later) { FOR (i = 1 TO 3) { j = 1; } }
            FOR (j = 1 TO 2) { i = 1; }
        }
    """)
    assert cs.index("__FN_FORSTART_VAL__2") < cs.index("__FN_FORSTART_VAL__1")


def test_library_statements_that_open_a_function_or_an_event_after_its_locals_carry_no_stamp():
    cs = _library("""
        FUNCTION Helper() { INTEGER k; Tool.Mode = 1; Tool.Reset(); k = 2; }
        PUSH go { INTEGER k; Tool.Reset(); Tool.Title = "x"; k = 2; }
    """)
    assert ("            ushort K = 0;\n            \n"
            "             Tool.Mode  =  (ushort)( 1 )  ;  \n \n"
            "             Tool.Reset()  ;  \n \n"
            "            \n"
            "            __context__.SourceCodeLine") in cs
    assert ('                 Tool.Title  =( "x" )  .ToString()  ;  \n \n                \n                __context__.SourceCodeLine') in cs


def test_a_module_level_array_of_information_structures_is_built_in_the_vendor_spacing():
    cs = translate("DIGITAL_INPUT go; FILE_INFO files[3]; INTEGER n; PUSH go { n = 1; }")
    assert ("        FILES  = new FILE_INFO[ 4 ];\n"
            "        for( uint i = 0; i < 4; i++ )\n"
            "        {\n"
            "            FILES [i] = new FILE_INFO();\n"
            "            FILES [i].PopulateDefaults();\n"
            "            \n"
            "        }\n") in cs
