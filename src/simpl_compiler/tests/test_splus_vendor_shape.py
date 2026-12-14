"""General vendor lowering rules, exercised only with synthetic sources."""

import re

from simpl_compiler.splus_translate import translate_source


def translate(source):
    return translate_source(source, stem="ShapeProbe").csharp


def test_main_override_is_emitted_only_for_a_source_main():
    assert "object FunctionMain" not in translate("DIGITAL_INPUT go; PUSH go {}")
    assert "object FunctionMain" in translate("FUNCTION Main() {}")


def test_bare_blocks_keep_scope_without_a_runtime_predicate():
    cs = translate("DIGITAL_INPUT go; ANALOG_OUTPUT value; PUSH go { { value=7; } }")
    assert "Functions.TestForTrue(1)" not in cs
    assert "VALUE  .Value = (ushort) ( 7 )" in cs


def test_waits_inside_bare_blocks_are_discovered():
    cs = translate("DIGITAL_INPUT go; PUSH go { { WAIT(2) {} } }")
    assert "CreateWait" in cs
    assert "_CallbackFn( object stateInfo )" in cs


def test_global_constructors_follow_type_passes_in_source_order():
    cs = translate("""
        #DEFAULT_VOLATILE
        STRUCTURE StateRecord { INTEGER value; };
        StateRecord state;
        STRING words[3][8];
        STRING second[8], first[8];
        INTEGER numbers[4];
        NONVOLATILE STRING retained[8];
    """)
    init = cs.split("public override void LogosSplusInitialize()", 1)[1]
    names = ("NUMBERS", "SECOND", "FIRST", "_SplusNVRAM.RETAINED", "WORDS", "STATE")
    offsets = [init.index(name + "  = new ") for name in names]
    assert offsets == sorted(offsets)


def test_retained_constructors_follow_the_same_type_passes():
    cs = translate('STRUCTURE State { INTEGER n; }; NONVOLATILE State states[2]; NONVOLATILE STRING names[2][20];')
    init = cs.split("public override void LogosSplusInitialize()", 1)[1]
    assert init.index("_SplusNVRAM.NAMES") < init.index("_SplusNVRAM.STATES")


def test_switch_case_comparisons_use_the_boolean_runtime_overload():
    cs = translate("DIGITAL_INPUT go; INTEGER key; PUSH go { SWITCH(key) { CASE(2): { key=3; } } }")
    predicate = next(line for line in cs.splitlines() if "if  (" in line)
    assert predicate.strip() == "if  ( Functions.TestForTrue  (  ( __SPLS_TMPVAR__SWTCH_1__ == ( 2) ) ) )"
    assert "Functions.BoolToInt" not in predicate


def test_braced_case_body_uses_the_case_scope_for_loop_temporaries():
    cs = translate("DIGITAL_INPUT go; INTEGER i; PUSH go { CSWITCH(1) { CASE(1): { FOR(i=1 TO 3) {} } } }")
    case = cs.split("case 1 :", 1)[1].split("for (", 1)[0]
    assert case.count("{") == 1


def test_initialization_installs_the_runtime_hostname_resolver_before_storage():
    cs = translate("DIGITAL_INPUT go; PUSH go {}")
    init = cs.split("public override void LogosSplusInitialize()", 1)[1]
    assert init.index("new SocketInfo( 1, this )") < init.index("InitialParametersClass.ResolveHostName = __socketinfo__.ResolveHostName")
    assert init.index("InitialParametersClass.ResolveHostName =") < init.index("new SplusNVRAM")


def test_unpadded_numeric_formats_convert_values_before_boxing():
    cs = translate('DIGITAL_INPUT go; ANALOG_INPUT level; INTEGER n; STRING text[80]; PUSH go { MAKESTRING(text,"%d %i %u",n,n,level); }')
    call = next(line for line in cs.splitlines() if "MakeString (" in line)
    assert call.count("(short)N") == 2
    assert "(ushort)LEVEL  .UshortValue" in call


def test_byte_reads_use_the_inherited_runtime_operation():
    cs = translate('DIGITAL_INPUT go; STRING_INPUT text[80]; ANALOG_OUTPUT value; PUSH go { value=BYTE(text,2); }')
    assert "Byte( TEXT , (int)( 2 ) )" in cs
    assert ".ToString()[" not in cs


def test_else_if_retains_the_vendor_else_block_around_nested_bindings():
    cs = translate('DIGITAL_INPUT go; INTEGER i; PUSH go { IF(go) {} ELSE IF(i) { FOR(i=1 TO 3) {} } }')
    assert "else if" not in cs
    assert cs.count("if ( Functions.TestForTrue") == 2
    assert cs.index("else ") < cs.rindex("if ( Functions.TestForTrue")


def test_main_locals_are_initialized_before_the_runtime_exception_boundary():
    cs = translate('FUNCTION Main() { INTEGER n; STRING text[20]; n=4; }')
    main = cs.split("public override object FunctionMain", 1)[1].split("public override void LogosSplusInitialize", 1)[0]
    assert main.index("ushort N = 0") < main.index("try")
    assert main.index("new CrestronString") < main.index("try")
    assert main.index("N = (ushort)") > main.index("SplusFunctionMainStartCode")


def test_digital_setarray_values_use_the_simpl_integer_width():
    cs = translate('DIGITAL_INPUT go; DIGITAL_OUTPUT matches[4]; PUSH go { SETARRAY(matches,0); }')
    assert "Functions.SetArray ( MATCHES , (ushort)0)" in cs


def test_empty_returns_follow_each_runtime_entrypoint_contract():
    cs = translate('''
        DIGITAL_INPUT go;
        FUNCTION Nothing() { RETURN; }
        PUSH go { RETURN; }
        FUNCTION Main() { RETURN; }
    ''')
    main = cs.split("public override object FunctionMain", 1)[1].split("public override void LogosSplusInitialize", 1)[0]
    assert "return;" not in main and main.count("return __obj__;") == 2
    event = cs.split("object GO_OnPush_0", 1)[1].split("private ", 1)[0]
    assert "return;" not in event and event.count("return  this ;") == 1 and event.count("return this;") == 1


def test_wait_returns_do_not_inherit_the_enclosing_event_contract():
    cs = translate('DIGITAL_INPUT go; PUSH go { WAIT(2) { RETURN; } }')
    wait = cs.split("_CallbackFn( object stateInfo )", 1)[1].split("public override", 1)[0]
    assert "return ;" in wait and "return this;" not in wait


def test_a_default_return_is_omitted_only_after_a_return_directly_in_the_body():
    cs = translate('''
        INTEGER n;
        CALLBACK INTEGER_FUNCTION Complete(INTEGER k) {
            CSWITCH(k) { CASE(1): { RETURN(7); } }
            RETURN(9);
        }
        CALLBACK INTEGER_FUNCTION Partial(INTEGER k) {
            CSWITCH(k) { CASE(1): { RETURN(7); } }
        }
        CALLBACK INTEGER_FUNCTION Branches(INTEGER k) {
            IF(k) { RETURN(1); } ELSE { RETURN(2); }
        }
        INTEGER_FUNCTION Pick(INTEGER k) {
            IF(k) RETURN(1); ELSE RETURN(2);
        }
        INTEGER_FUNCTION Early(INTEGER k) {
            RETURN(k);
            n = k;
        }
        INTEGER_FUNCTION Nested(INTEGER k) {
            { RETURN(k); }
        }
        STRING_FUNCTION Name(INTEGER k) {
            IF(k) { RETURN("a"); } ELSE { RETURN("b"); }
        }
    ''')

    def method(head: str) -> str:
        return re.split(r"\n        (?:public|private) |\n    \}", cs.split(head, 1)[1], maxsplit=1)[0]

    assert "return 0;" not in method("public ushort COMPLETE")
    for head in ("public ushort PARTIAL", "public ushort BRANCHES", "private ushort PICK", "private ushort NESTED"):
        assert "return 0;" in method(head), head
    assert "return 0;" not in method("private ushort EARLY")
    assert 'return "";' in method("private CrestronString NAME")


def test_a_loop_return_does_not_remove_the_zero_iteration_fallback():
    cs = translate('INTEGER_FUNCTION Count(INTEGER n) { WHILE(n) { RETURN(2); } }')
    method = cs.split("private ushort COUNT", 1)[1].split("public override", 1)[0]
    assert "return 0;" in method


def test_logical_not_uses_the_runtime_operation_in_values_and_predicates():
    cs = translate('DIGITAL_INPUT go; INTEGER n; PUSH go { n=!n; IF(!n) { n=1; } }')
    tokens = "".join(cs.split())
    assert tokens.count("Functions.Not(N)") == 2
    assert "Functions.TestForTrue((Functions.Not(N)))" in tokens
    assert "BoolToInt(!" not in tokens


def test_library_string_conversion_uses_the_declared_runtime_parameter_type():
    from simpl_compiler.splus_library import closure_from_assemblies
    from simplwin_clz.tests.managed_assembly import MethodFixture, TypeFixture, TypeTarget, managed_assembly

    image = managed_assembly("Example", [TypeFixture("Example", "Hub", methods=(
        MethodFixture("SendRuntime", parameters=(TypeTarget("Crestron.SimplSharp", "SimplSharpString", "Runtime"),)),
        MethodFixture("SendManaged", parameters=("string",)),
        MethodFixture("SendOther", parameters=(TypeTarget("Other", "SimplSharpString", "Other"),)),
    ))])
    closure = closure_from_assemblies(("Example",), {"Example.dll": image})
    assert closure.method_overloads("Example.Hub", "SendRuntime") == (("simplsharp_string",),)
    assert closure.method_overloads("Example.Hub", "SendOther") == (("other",),)
    cs = translate_source('''
        #USER_SIMPLSHARP_LIBRARY "Example"
        Hub hub;
        STRING_INPUT text[40];
        FUNCTION Main() { hub.SendRuntime(text); hub.SendManaged(text); }
    ''', stem="ShapeProbe", simplsharp=closure).csharp
    tokens = "".join(cs.split())
    assert "SendRuntime(TEXT.ToSimplSharpString())" in tokens
    assert "SendManaged(TEXT.ToString())" in tokens


def test_a_switch_case_chain_sits_in_its_own_block_after_the_subject():
    cs = translate('''
        INTEGER n, m;
        FUNCTION Pick() {
            SWITCH(n) {
                CASE(1): { SWITCH(m) { CASE(2): { n = 3; } } }
                DEFAULT: { n = 4; }
            }
        }
    ''')
    lines = [line.strip() for line in cs.splitlines() if line.strip()]
    subjects = [i for i, line in enumerate(lines) if line.startswith("int __SPLS_TMPVAR__SWTCH_")]
    assert len(subjects) == 2
    assert all(lines[i + 1] == "{" and lines[i + 2].startswith("if") for i in subjects)




def test_a_negated_for_step_is_converted_as_a_long_integer():
    cs = translate('''
        INTEGER i, n;
        FUNCTION Walk() {
            FOR (i = n TO 1 STEP -1) { n = i; }
            FOR (i = 1 TO n STEP 2) { n = i; }
            FOR (i = 1 TO n) { n = i; }
        }
    ''')
    steps = ["".join(line.split()) for line in cs.splitlines() if line.strip().startswith("int __FN_FORSTEP_VAL__")]
    assert steps == [
        "int__FN_FORSTEP_VAL__1=(int)Functions.ToLongInteger(-(1));",
        "int__FN_FORSTEP_VAL__2=(int)2;",
        "int__FN_FORSTEP_VAL__3=(int)1;",
    ]
