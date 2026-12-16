"""SIMPL# interop constructs of the SIMPL+ translator, on synthetic sources."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from simpl_compiler.splus_library import ResolvedLibrary, read_public_types
from simpl_compiler.splus_managed import ManagedCompileError, compile_assembly
from simpl_compiler.splus_translate import SPlusTranslateError, translate_source
from simpl_compiler.tests.owner_inputs import owner_input

REFERENCE_DIR = owner_input("splus-references")


class _Closure:
    """Stands in for a locked library closure: simple type names to qualified ones."""

    assemblies: tuple = ()
    using_namespaces: tuple = ()

    def __init__(self, **types: str) -> None:
        self.types = types

    def resolve_type(self, simple: str):
        return SimpleNamespace(full_name=self.types[simple])


HUB = _Closure(Hub="Lib.Hub")

HEADER = """\
#SYMBOL_NAME "Probe"
#USER_SIMPLSHARP_LIBRARY "Lib"
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
STRING_OUTPUT text$;
Hub hub;
"""


def _translate(body: str, *, header: str = HEADER, closure=HUB) -> str:
    return translate_source(header + body, stem="Probe", simplsharp=closure).csharp


def _squash(text: str) -> str:
    return "".join(text.split())


def _has(cs: str, expected: str) -> bool:
    return _squash(expected) in _squash(cs)


CALLBACKS = """\
INTEGER seen;
CALLBACK FUNCTION OnChanged(INTEGER pin, INTEGER value, STRING name)
{
    seen = seen + 1;
    level = value;
    text$ = name;
}
CALLBACK INTEGER_FUNCTION OnGet(INTEGER pin)
{
    RETURN (pin + 1);
}
CALLBACK STRING_FUNCTION OnName(INTEGER pin)
{
    RETURN ("none");
}
Function Main()
{
    RegisterDelegate(hub, Changed, OnChanged);
    RegisterDelegate(hub, GetValue, OnGet);
    RegisterDelegate(hub, GetName, OnName);
}
"""


def test_a_callback_is_a_public_method_over_the_managed_types() -> None:
    cs = _translate(CALLBACKS)
    assert _has(cs, "public void ONCHANGED ( ushort PIN, ushort VALUE, SimplSharpString NAME )")
    assert _has(cs, "public ushort ONGET ( ushort PIN )")
    assert _has(cs, "public SimplSharpString ONNAME ( ushort PIN )")
    assert cs.count("SplusSimplSharpDelegateThreadStartCode()") == 3
    # A callback runs on a library thread, so it carries no catch of its own.
    callback = cs[cs.index("ONCHANGED ("): cs.index("ONGET (")]
    assert "finally { ObjectFinallyHandler(); }" in callback
    assert "catch" not in callback


def test_a_string_parameter_is_read_as_a_managed_string_and_results_convert_back() -> None:
    cs = _translate(CALLBACKS)
    assert _has(cs, "TEXT__DOLLAR__.UpdateValue ( NAME .ToString() )")
    assert _has(cs, 'return ( "none" ) .ToString() ;')
    assert _has(cs, "return (ushort)( (PIN + 1) );")


def test_library_object_arrays_handlers_and_delegate_removal():
    source = """Hub group[2];
    EVENTHANDLER Notice(Hub source, EventArgs data) { level = 1; }
    EVENTHANDLER Tick(EventArgs origin) { level = 2; }
    FUNCTION Main() { Hub item; item = group[1]; UnregisterDelegate(hub, Changed); }
    """
    cs = _translate(source)
    for expected in ("Lib.Hub [] GROUP;", "GROUP = new Lib.Hub[3];", "for(uint i=0;i<3;i++)",
                     "GROUP[i] = new Lib.Hub();", "ITEM = GROUP[1];", "HUB.Changed = null;",
                     ", EventArgs DATA )", "/*EventArgs ORIGIN*/ )", "EventArgs ORIGIN = (EventArgs)__sender__;"):
        assert _has(cs, expected)
    assert cs.index("HUB  = new") < cs.index("GROUP = new")
    assert "EventArgs" in _translate(source.replace("EventArgs", "eVeNtArGs"))
    with pytest.raises(SPlusTranslateError, match="EventArgs member"):
        _translate(source.replace("level = 1", "level = data.Missing"))


@pytest.mark.parametrize("series", [3, 4])
def test_mutexes_scalars_then_object_arrays_in_declaration_order(series):
    body = """Hub units[4];
    CMutex gate;
    Switcher spares[2];
    Switcher rear;
    Hub backups[1];
    CMutex other;
    FUNCTION Main() { units[4].Start(); spares[1].Run(); }
    """
    closure = _Closure(Hub="Lib.Hub", Switcher="Lib.Switcher")
    cs = _squash(translate_source(HEADER + body, stem="Probe", simplsharp=closure, series=(series,)).csharp)
    constructors = ["GATE=new__CMutex__();", "OTHER=new__CMutex__();", "HUB=newLib.Hub();", "REAR=newLib.Switcher();"]
    for name, kind, length in [("UNITS", "Hub", 5), ("SPARES", "Switcher", 3), ("BACKUPS", "Hub", 2)]:
        constructors.append(f"{name}=newLib.{kind}[{length}];for(uinti=0;i<{length};i++){{{name}[i]=newLib.{kind}();}}")
    assert "".join(constructors) in cs


def test_event_payload_and_direct_property_assignments_resolve_the_declared_class():
    from simpl_compiler.splus_library import closure_from_assemblies

    library = """namespace Example {
      public class Hub { public void Start() {} }
      public class Port { public Hub Device { get; set; } }
      public class Notice<T> : System.EventArgs { public T Payload { get; private set; } }
      public class Forward<T> : Notice<T> { }
      public class Ready : Forward<Hub> { }
      public class Wrong : Notice<Port> { }
      public class Hidden : Notice<Hub> { private new Port Payload { get; set; } }
    }"""
    try:
        image = compile_assembly(library, "Lib", {})
    except ManagedCompileError as error:
        pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")
    closure = closure_from_assemblies(("Lib",), {"Lib.dll": image})
    header = HEADER + "Port ports[2];\n"
    body = """EVENTHANDLER OnReady(Port origin, Ready data) { hub=data.Payload; hub.Start(); }
        PUSH go { hub=ports[1].Device; }"""
    for series in (3, 4):
        cs = translate_source(header + body, stem="Probe", series=(series,), simplsharp=closure).csharp
        assert _has(cs, "HUB=DATA.Payload;")
        assert _has(cs, "HUB=PORTS[1].Device;")
    for invalid, reason in (("Wrong", "same declared type"), ("Hidden", "readable member")):
        with pytest.raises(SPlusTranslateError, match=reason):
            _translate(body.replace("Ready data", invalid + " data"), header=header, closure=closure)
    with pytest.raises(SPlusTranslateError, match="requires an element"):
        _translate(body.replace("ports[1]", "ports"), header=header, closure=closure)
    with pytest.raises(SPlusTranslateError, match="read-only"):
        _translate(body.replace("hub=data.Payload", "data.Payload=hub"), header=header, closure=closure)


def test_enum_members_ref_arguments_and_static_event_metadata():
    from simpl_compiler.splus_library import closure_from_assemblies

    source = """namespace Example {
      public enum Mode { On, Off }
      public class Base { public Mode Setting { get; set; } }
      public class Hub : Base {
        public static void Fill(ref Hub h) {}
        public void Take(ref Hub h) {}
        public void Label(string text) {}
        public static event System.Action<System.EventArgs> Tick;
      }
    }"""
    try:
        library = compile_assembly(source, "Lib", {})
    except ManagedCompileError as error:
        pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")
    closure = closure_from_assemblies(("Lib",), {"Lib.dll": library})
    header = HEADER.replace("Hub hub;", "Hub device;")
    body = """STRING_FUNCTION Text() { return("x"); }
        EVENTHANDLER Fired(EventArgs data) { level = 1; }
        PUSH go { device.Setting = Mode.On; Hub.Fill(device); device.Label(Text()); RegisterEvent(Hub, Tick, Fired); }"""
    cs = _translate(body, header=header, closure=closure)
    for expected in ("DEVICE.Setting =Mode.On;", "Hub.Fill(ref DEVICE)", "DEVICE.Label(TEXT(__context__).ToString())", "Hub.Tick += FIRED;"):
        assert _has(cs, expected)
    with pytest.raises(SPlusTranslateError, match="by-reference library argument"):
        _translate("PUSH go { device.Take(level); }", header=header, closure=closure)
    with pytest.raises(SPlusTranslateError, match="library enum"):
        _translate("PUSH go { level = (device.Setting = Mode.On); }", header=header, closure=closure)


def test_a_callback_that_can_fall_off_its_end_still_returns() -> None:
    cs = _translate("CALLBACK INTEGER_FUNCTION OnGet(INTEGER pin)\n{\n    seen = pin;\n}\nINTEGER seen;\n")
    assert "return 0;" in cs


def test_callbacks_can_be_invoked_directly_as_statements_and_values() -> None:
    cs = _translate('''ANALOG_INPUT source; SIGNED_LONG_INTEGER total; STRING buffer[24];
    CALLBACK FUNCTION Send(STRING s) { text$ = s; }
    CALLBACK FUNCTION Forward(STRING s) { Send(s); }
    CALLBACK SIGNED_LONG_INTEGER_FUNCTION ReadNumber(INTEGER x) { RETURN(x); }
    PUSH go { CALL Send(buffer); total = ReadNumber(source) + source; }
    ''')
    assert _has(cs, "SEND(BUFFER)") and _has(cs, "SEND(S.ToString())")
    assert _has(cs, "READNUMBER((ushort)(SOURCE.UshortValue)) + SOURCE.UshortValue")
    with pytest.raises(SPlusTranslateError, match="has no return value"):
        _translate("CALLBACK FUNCTION Empty() {} PUSH go { level = Empty(); }")


def test_register_delegate_assigns_the_callback_to_the_object_member() -> None:
    cs = _translate(CALLBACKS)
    assert _has(cs, "// RegisterDelegate( HUB , CHANGED , ONCHANGED )")
    assert _has(cs, "HUB .Changed = ONCHANGED;")
    assert _has(cs, "HUB .GetValue = ONGET;")
    assert _has(cs, "HUB .GetName = ONNAME;")


def test_register_delegate_needs_a_declared_callback_and_an_object() -> None:
    with pytest.raises(SPlusTranslateError, match="undeclared CALLBACK"):
        _translate("Function Main()\n{\n    RegisterDelegate(hub, Changed, Missing);\n}\n")
    with pytest.raises(SPlusTranslateError, match="takes an object"):
        _translate("CALLBACK FUNCTION OnA()\n{\n}\nFunction Main()\n{\n    RegisterDelegate(hub, OnA);\n}\n")
    with pytest.raises(SPlusTranslateError, match="requires a SIMPL# library object"):
        _translate(
            "INTEGER n;\nCALLBACK FUNCTION OnA()\n{\n}\nFunction Main()\n{\n    RegisterDelegate(n, Changed, OnA);\n}\n"
        )


def test_a_callback_string_parameter_reads_and_writes_managed_strings() -> None:
    cs = _translate('CALLBACK FUNCTION OnA(STRING s) { level = FindNoCase(s, s, 2); }')
    assert _has(cs, "Functions.FindNoCase(S.ToString(), S.ToString(), 2)")
    cs = _translate('STRING buf[8]; CALLBACK FUNCTION OnA(STRING s) { level = ATOI(s); s = buf; }')
    assert _has(cs, "Functions.Atoi(S.ToString().ToString())") and _has(cs, "S = (BUF).ToString();")


def test_callback_strings_pass_by_value_to_module_helpers_and_runtime_string_functions() -> None:
    cs = _translate('''STRING buf[20];
    FUNCTION Put(STRING x) { text$ = x; }
    CALLBACK FUNCTION Ready(STRING s) {
        Put(s); text$ = Upper(s); text$ = Lower(s);
        text$ = Remove("!", s); text$ = Remove(s, buf, 1); text$ = Remove("!", s, 1);
    }
    ''')
    for expected in ('PUT(__context__, S.ToString())', 'Functions.Upper(S.ToString())',
                     'Functions.Lower(S.ToString())', 'Functions.Remove("!", S.ToString())',
                     'Functions.Remove(S.ToString(), BUF, 1)', 'Functions.Remove("!", S.ToString(), 1)'):
        assert _has(cs, expected)


def test_callback_requires_a_function_keyword() -> None:
    with pytest.raises(SPlusTranslateError, match="CALLBACK must precede"):
        _translate("CALLBACK INTEGER x;\n")


def test_a_callback_is_a_delegate_target_for_waits_too() -> None:
    cs = _translate("CALLBACK FUNCTION OnA()\n{\n    WAIT (100, settle)\n    {\n        level = 1;\n    }\n}\n")
    assert 'CreateWait ( "SETTLE" , 100 , SETTLE_Callback ) ;' in cs
    assert "public void SETTLE_CallbackFn( object stateInfo )" in cs


LONGS = """\
#SYMBOL_NAME "Probe"
#USER_SIMPLSHARP_LIBRARY "Lib"
ANALOG_OUTPUT level;
LONG_INTEGER_PARAMETER warm, hold;
INTEGER_PARAMETER few;
STRING_PARAMETER tag[8];
Hub hub;
Function Main()
{
    hub.Param(1, warm);
    hub.Param(2, few);
    level = warm + few;
}
"""


def test_a_long_integer_parameter_is_a_32_bit_parameter_object() -> None:
    cs = _translate("", header=LONGS)
    assert "UIntParameter WARM;" in cs
    assert "WARM = new UIntParameter( WARM__Parameter__, this );" in cs
    assert "m_ParameterList.Add( WARM__Parameter__, WARM );" in cs
    assert "const uint WARM__Parameter__ = 10;" in cs
    assert "const uint HOLD__Parameter__ = 11;" in cs
    assert "const uint FEW__Parameter__ = 12;" in cs
    assert "const uint TAG__Parameter__ = 13;" in cs


def test_a_long_integer_keeps_its_width_across_the_library_boundary() -> None:
    cs = _translate("", header=LONGS)
    assert _has(cs, "(uint)( WARM.Value )")
    assert _has(cs, "(ushort)( FEW.Value )")


LABELLED = """\
#SYMBOL_NAME "Probe"
DIGITAL_INPUT go, stop;
ANALOG_INPUT pace;
ANALOG_OUTPUT level;
PUSH go
{
    WAIT (50, settle)
    {
        level = 1;
    }
    WAIT (200)
    {
        level = 2;
    }
}
PUSH stop
{
    CancelWait(settle);
    RetimeWait(pace + 5, settle);
}
"""


def test_labelled_and_anonymous_waits_have_their_own_callbacks() -> None:
    cs = translate_source(LABELLED, stem="Probe").csharp
    assert 'CreateWait ( "SETTLE" , 50 , SETTLE_Callback ) ;' in cs
    assert 'CreateWait ( "__SPLS_TMPVAR__WAITLABEL_0__" , 200 , __SPLS_TMPVAR__WAITLABEL_0___Callback ) ;' in cs
    assert "WAITLABEL_1" not in cs
    assert "private WaitFunction SETTLE_Callback;" in cs
    assert "SETTLE_Callback = new WaitFunction( SETTLE_CallbackFn );" in cs
    assert 'CancelWait ( "SETTLE" ) ;' in cs
    assert _has(cs, 'RetimeWait ( (int)(PACE  .UshortValue + 5), "SETTLE" ) ;')


def test_a_wait_duration_keeps_its_own_type_so_the_runtime_picks_the_overload() -> None:
    source = LABELLED.replace("WAIT (50, settle)", "WAIT (pace * 2, settle)").replace("WAIT (200)", "WAIT (pace)")
    cs = translate_source(source, stem="Probe").csharp
    assert _has(cs, 'CreateWait ( "SETTLE" , (PACE.UshortValue * 2) , SETTLE_Callback ) ;')
    assert _has(cs, 'CreateWait ( "__SPLS_TMPVAR__WAITLABEL_0__" , PACE.UshortValue , ')
    assert _has(cs, 'RetimeWait ( (int)(PACE  .UshortValue + 5), "SETTLE" ) ;')


def test_a_wait_label_is_declared_once_and_before_it_is_named() -> None:
    with pytest.raises(SPlusTranslateError, match="used twice"):
        translate_source(LABELLED.replace("WAIT (200)", "WAIT (200, settle)"), stem="Probe")
    with pytest.raises(SPlusTranslateError, match="must be declared before CancelWait"):
        translate_source(LABELLED.replace("CancelWait(settle)", "CancelWait(other)"), stem="Probe")


def test_a_wait_in_a_switch_gets_its_callback() -> None:
    source = """\
#SYMBOL_NAME "Probe"
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
PUSH go
{
    CSWITCH (1)
    {
        CASE (1): { WAIT (10) { level = 1; } }
    }
}
"""
    cs = translate_source(source, stem="Probe").csharp
    assert "public void __SPLS_TMPVAR__WAITLABEL_0___CallbackFn( object stateInfo )" in cs


BUILTINS = """\
#SYMBOL_NAME "Probe"
DIGITAL_OUTPUT beep, beeps[3];
DIGITAL_INPUT go;
STRING_INPUT line$[40];
STRING_OUTPUT part$;
ANALOG_OUTPUT ticks;
INTEGER i;
STRING work[40];
PUSH go
{
    part$ = Mid(line$, 2, 5);
    part$ = Left(work, i) + Right(line$, 3);
    work = Upper(Lower(work));
    part$ = Remove(" ", work);
    part$ = Remove(2, work);
    part$ = Gather("\\x0D", work);
    ClearBuffer(work);
    ticks = GetHSeconds();
    ticks = GetTicks();
    i = GetC(work);
    i = Random(1, 9);
    i = Find("a", work);
    i = ReverseFind("a", work);
    i = ReverseFind("a", work, i - 1);
    i = Abs(i);
    part$ = Remove("The ", work, 1);
    Print("at %S\\x0D", ItoA(i));
    Pulse(5, beep);
    Pulse(i, beeps[2]);
}
"""


def test_runtime_built_ins_lower_to_the_functions_class() -> None:
    cs = translate_source(BUILTINS, stem="Probe").csharp
    for expected in (
        "Functions.Mid ( LINE__DOLLAR__ , (int) ( 2 ) , (int) ( 5 ) )",
        "Functions.Left ( WORK , (int) ( I ) )",
        "Functions.Right ( LINE__DOLLAR__ , (int) ( 3 ) )",
        "Functions.Upper ( Functions.Lower ( WORK ) )",
        'Functions.Remove ( " " , WORK )',
        "Functions.Remove ( 2 , WORK )",
        'Functions.Gather ( "\\u000D" , WORK )',
        "Functions.ClearBuffer ( WORK )",
        "Functions.GetHSeconds()",
        "Functions.GetTicks()",
        "Functions.GetC ( WORK )",
        "Functions.Random ( (ushort)( 1 ) , (ushort)( 9 ) )",
        'Functions.Find( "a" , WORK )',
        'Functions.ReverseFind( "a" , WORK )',
        'Functions.ReverseFind( "a" , WORK , (I - 1) )',
        "Functions.Abs ( I )",
        'Functions.Remove ( "The " , WORK , 1)',
        'Print( "at {0}\\u000D", Functions.ItoA( (int)( I ) ) )',
        "Functions.Pulse ( 5, BEEP )",
        "Functions.Pulse ( I, BEEPS [ 2 ] )",
    ):
        assert _has(cs, expected), expected


@pytest.mark.parametrize(
    "statement, message",
    [
        ("Pulse(5, go);", "digital output"),
        ("Pulse(5, beeps);", "requires an index"),
        ("Pulse(5, beep[1]);", "not an array"),
        ("Pulse(5);", "takes a time"),
        ("Mid(line$, 1);", "takes 3 argument"),
        ("ReverseFind(work);", "REVERSEFIND takes 2 or 3"),
        ("GetTicks(1);", "takes 0 argument"),
        ("Abs();", "takes 1 argument"),
        ("PauseWait(x);", "must be declared before PauseWait"),
        ("SendMail(1);", "takes 8 argument"),
    ],
)
def test_a_built_in_used_wrongly_is_refused(statement: str, message: str) -> None:
    source = BUILTINS.split("PUSH go")[0] + "PUSH go\n{\n    " + statement + "\n}\n"
    with pytest.raises(SPlusTranslateError, match=message):
        translate_source(source, stem="Probe")


def test_the_symbol_instance_name_crosses_to_a_library_as_a_managed_string() -> None:
    cs = _translate("Function Main()\n{\n    hub.Start(\"Zone\", GetSymbolInstanceName());\n}\n")
    assert _has(cs, 'HUB . Start ( "Zone", GetSymbolInstanceName() .ToString())')


def test_a_string_built_in_crosses_to_a_library_as_a_managed_string() -> None:
    cs = _translate("Function Main()\n{\n    hub.Start(\"Zone\", ItoA(level));\n}\n")
    assert _has(cs, 'HUB . Start ( "Zone", Functions.ItoA(')
    assert _has(cs, ') .ToString())')
    assert not _has(cs, '(ushort)( Functions.ItoA')


def test_a_name_declared_twice_is_refused_not_emitted() -> None:
    with pytest.raises(SPlusTranslateError, match="declared twice"):
        translate_source('#SYMBOL_NAME "P"\nDIGITAL_INPUT a;\nINTEGER A;\nPUSH a { }\n', stem="P")


LIBRARY = """\
using Crestron.SimplSharp;
namespace Lib
{
    public delegate void ChangedDelegate(ushort pin, ushort value, SimplSharpString name);
    public delegate ushort GetDelegate(ushort pin);
    public delegate SimplSharpString NameDelegate(ushort pin);
    public class Hub
    {
        public ChangedDelegate Changed { get; set; }
        public GetDelegate GetValue { get; set; }
        public NameDelegate GetName { get; set; }
        public void Param(ushort slot, uint value) { }
        public void Start(string zone, string instance) { }
    }
}
"""


def _references() -> dict[str, bytes]:
    wanted = ("SplusLibrary.dll", "SplusObjects.dll", "SimplSharpHelperInterface.dll", "SmartThreadPoolCE.dll")
    if not all((REFERENCE_DIR / name).is_file() for name in wanted):
        pytest.skip("Set up the Crestron SIMPL+ reference DLLs (docs/FIRST-RUN.md#optional-test-inputs)")
    return {path.name: path.read_bytes() for path in REFERENCE_DIR.glob("*.dll")}


def _built_library(tmp_path: Path, references: dict[str, bytes]) -> ResolvedLibrary:
    try:
        image = compile_assembly(LIBRARY, "Lib", references)
    except ManagedCompileError as error:
        pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")
    path = tmp_path / "Lib.dll"
    path.write_bytes(image)
    return ResolvedLibrary(
        name="Lib",
        container_path=path,
        container_sha256="",
        main_assembly="Lib.dll",
        assemblies=(path,),
        types=read_public_types(image, assembly="Lib.dll"),
    )


def test_two_object_arrays_compile_against_the_declaring_library(tmp_path: Path) -> None:
    references = _references()
    library = _built_library(tmp_path, references)
    source = HEADER + 'Hub mainGroup[4]; Hub spare[2]; FUNCTION Main() { mainGroup[4].Start("a","b"); spare[0].Start("c","d"); }'
    translated = translate_source(source, stem="Probe", simplsharp=library)
    compile_assembly(translated.csharp, "Probe", references, extra_references=list(library.assemblies))


def test_callbacks_and_long_parameters_compile_against_a_library_that_takes_them(tmp_path: Path) -> None:
    references = _references()
    library = _built_library(tmp_path, references)
    source = """\
#SYMBOL_NAME "Probe"
#USER_SIMPLSHARP_LIBRARY "Lib"
ANALOG_OUTPUT level;
STRING_OUTPUT text$;
LONG_INTEGER_PARAMETER warm;
Hub hub;
INTEGER seen;
CALLBACK FUNCTION OnChanged(INTEGER pin, INTEGER value, STRING name)
{
    seen = seen + 1;
    level = value;
    text$ = name;
}
CALLBACK INTEGER_FUNCTION OnGet(INTEGER pin)
{
    RETURN (pin + 1);
}
CALLBACK STRING_FUNCTION OnName(INTEGER pin)
{
    RETURN ("none");
}
Function Main()
{
    RegisterDelegate(hub, Changed, OnChanged);
    RegisterDelegate(hub, GetValue, OnGet);
    RegisterDelegate(hub, GetName, OnName);
    hub.Param(1, warm);
    hub.Start("Zone", GetSymbolInstanceName());
}
"""
    translated = translate_source(source, stem="Probe", simplsharp=library)
    compile_assembly(translated.csharp, "Probe", references, extra_references=list(library.assemblies))


STORED = """\
#SYMBOL_NAME "Probe"
#DEFINE_CONSTANT ROOMS 42
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
STRING_OUTPUT text$;
STRUCTURE Preset { INTEGER source; STRING name[32]; };
NONVOLATILE Preset presets[ROOMS];
Preset scratch;
NONVOLATILE INTEGER owner, grid[3];
NONVOLATILE STRING note[10], queue[4][20];
INTEGER volatileCount;
PUSH go
{
    INTEGER i;
    owner = 19797;
    grid[2] = owner + 1;
    note = "abc";
    queue[1] = note;
    presets[3].source = grid[2];
    presets[3].name = "hello";
    scratch.source = presets[3].source;
    scratch.name = presets[3].name;
    level = presets[3].source + scratch.source + volatileCount;
    text$ = presets[3].name;
    FOR (i = 1 TO 3) { grid[i] = i; }
}
"""


def test_non_volatile_globals_are_members_of_the_module_memory_object() -> None:
    cs = translate_source(STORED, stem="Probe").csharp
    # Members in declaration order, each with its ordinal; a structure array is flagged as one.
    members = [
        ("0, true, true", "PRESET [] PRESETS"),
        ("1, false, true", "ushort OWNER = 0"),
        ("2, false, true", "ushort [] GRID"),
        ("3, false, true", "CrestronString NOTE"),
        ("4, false, true", "CrestronString [] QUEUE"),
    ]
    for flags, declaration in members:
        assert _has(cs, f"[SplusStructAttribute({flags})] public {declaration};"), declaration
    # Stored globals are not fields of the module class; they are built in the same passes as the rest.
    assert not _has(cs, "ushort OWNER;")
    assert _has(cs, "ushort VOLATILECOUNT = 0;")
    assert _has(cs, "_SplusNVRAM = new SplusNVRAM( this ); _SplusNVRAM.GRID = new ushort[ 4 ];")
    assert _has(cs, "_SplusNVRAM.PRESETS = new PRESET[ 43 ];")
    assert _has(cs, "_SplusNVRAM.PRESETS [i] = new PRESET( this, false );")
    assert _has(cs, "_SplusNVRAM.GRID = new ushort[ 4 ];")
    assert _has(cs, "_SplusNVRAM.NOTE = new CrestronString( Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII, 10, this );")
    assert _has(cs, "_SplusNVRAM.QUEUE = new CrestronString[ 5 ];")
    assert _has(cs, "_SplusNVRAM.PopulateCustomAttributeList( true );")


def test_stored_globals_are_read_and_written_through_the_memory_object() -> None:
    cs = translate_source(STORED, stem="Probe").csharp
    for expected in (
        "_SplusNVRAM.OWNER = (ushort) ( 19797 ) ;",
        "_SplusNVRAM.GRID[ 2] = (ushort) ( (_SplusNVRAM.OWNER + 1) ) ;",
        '_SplusNVRAM.NOTE .UpdateValue ( "abc" ) ;',
        "_SplusNVRAM.QUEUE[ 1] .UpdateValue ( _SplusNVRAM.NOTE ) ;",
        "_SplusNVRAM.PRESETS[ 3 ].SOURCE = (ushort) ( _SplusNVRAM.GRID[ 2 ] ) ;",
        '_SplusNVRAM.PRESETS[ 3 ].NAME .UpdateValue ( "hello" ) ;',
        "_SplusNVRAM.GRID[ I] = (ushort) ( I ) ;",
        "SCRATCH.SOURCE = (ushort) ( _SplusNVRAM.PRESETS[ 3 ].SOURCE ) ;",
    ):
        assert _has(cs, expected), expected


def test_globals_are_allocated_by_kind_in_source_order_whether_stored_or_not() -> None:
    """Integer arrays, two-dimensional ones, strings, string arrays, structures with sockets, then structure arrays."""
    source = (
        '#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nSTRUCTURE Item { INTEGER n; };\n'
        "Item many[2];\nItem one;\nTCP_CLIENT link[100];\nItem two;\nINTEGER grid[2][3];\n"
        "STRING lines[2][10];\nNONVOLATILE STRING kept[4][8];\nNONVOLATILE STRING note[10];\nSTRING text1[10];\n"
        "INTEGER rows[4];\nNONVOLATILE INTEGER saved[2];\nPUSH go { rows[1] = saved[1]; }\n"
    )
    cs = _squash(translate_source(source, stem="P").csharp)
    order = [
        "ROWS = new ushort[ 5 ];",
        "_SplusNVRAM.SAVED = new ushort[ 3 ];",
        "GRID = new ushort[ 3 , 4 ];",
        "_SplusNVRAM.NOTE = new CrestronString(",
        "TEXT1 = new CrestronString(",
        "LINES = new CrestronString[ 3 ];",
        "_SplusNVRAM.KEPT = new CrestronString[ 5 ];",
        "ONE = new ITEM( this, true );",
        "LINK = new SplusTcpClient ( 100, this );",
        "TWO = new ITEM( this, true );",
        "MANY = new ITEM[ 3 ];",
    ]
    positions = [cs.find(_squash(line)) for line in order]
    assert -1 not in positions, [line for line, at in zip(order, positions) if at < 0]
    assert positions == sorted(positions)


def test_structures_become_classes_beside_the_module_class() -> None:
    cs = translate_source(STORED, stem="Probe").csharp
    assert _has(cs, "[SplusStructAttribute(-1, true, false)] public class PRESET : SplusStructureBase")
    assert _has(cs, "[SplusStructAttribute(0, false, false)] public ushort SOURCE = 0;")
    assert _has(cs, "[SplusStructAttribute(1, false, false)] public CrestronString NAME;")
    assert _has(
        cs,
        "public PRESET( SplusObject __caller__, bool bIsStructureVolatile ) : base ( __caller__, bIsStructureVolatile )",
    )
    assert _has(cs, "NAME = new CrestronString( Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII, 32, Owner );")
    # The class sits in the namespace, after the module class, not inside it.
    assert cs.index("public class PRESET") > cs.index("SplusNVRAM _SplusNVRAM = null;")
    # A volatile structure variable is built volatile and registers its own members.
    assert _has(cs, "SCRATCH = new PRESET( this, true ); SCRATCH .PopulateCustomAttributeList( false );")


def test_a_volatile_structure_array_registers_each_element() -> None:
    source = (
        '#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nSTRUCTURE Item { INTEGER n; };\nItem items[5];\n'
        "PUSH go { items[2].n = 1; }\n"
    )
    cs = translate_source(source, stem="P").csharp
    assert _has(cs, "ITEM [] ITEMS;")
    assert _has(cs, "ITEMS = new ITEM[ 6 ];")
    assert _has(cs, "ITEMS [i] = new ITEM( this, true ); ITEMS [i].PopulateCustomAttributeList( false );")


def test_a_structure_string_array_member_is_built_by_the_structure() -> None:
    source = (
        '#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nSTRING_OUTPUT out$;\nSTRUCTURE CameraRecord { INTEGER n; STRING names[4][16]; };\n'
        "CameraRecord cam;\nPUSH go { cam.names[2] = \"a\"; out$ = cam.names[2]; }\n"
    )
    cs = translate_source(source, stem="P").csharp
    assert _has(cs, "public CrestronString [] NAMES;")
    assert _has(cs, "NAMES = new CrestronString[ 5 ];")
    assert _has(cs, "NAMES [i] = new CrestronString( Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII, 16, Owner );")
    assert _has(cs, 'CAM.NAMES[ 2 ] .UpdateValue ( "a" ) ;')
    assert _has(cs, "OUT__DOLLAR__ .UpdateValue ( CAM.NAMES[ 2 ] ) ;")


DEFAULT_STORED = """\
#SYMBOL_NAME "Probe"
#DEFAULT_NONVOLATILE
DIGITAL_INPUT go;
INTEGER count;
STRING text[8];
VOLATILE INTEGER scratch;
PUSH go { count = scratch; }
"""


def test_default_non_volatile_stores_every_global_except_those_declared_volatile() -> None:
    cs = translate_source(DEFAULT_STORED, stem="Probe").csharp
    assert _has(cs, "[SplusStructAttribute(0, false, true)] public ushort COUNT = 0;")
    assert _has(cs, "[SplusStructAttribute(1, false, true)] public CrestronString TEXT;")
    assert _has(cs, "ushort SCRATCH = 0;")
    assert _has(cs, "_SplusNVRAM.COUNT = (ushort) ( SCRATCH ) ;")
    volatile = DEFAULT_STORED.replace("#DEFAULT_NONVOLATILE", "#DEFAULT_VOLATILE")
    assert "COUNT = 0;\n" not in translate_source(volatile, stem="Probe").csharp.split("class SplusNVRAM")[1].split("}")[0]


def test_the_last_storage_default_directive_decides_for_the_whole_source() -> None:
    both = DEFAULT_STORED.replace("INTEGER count;", "#DEFAULT_VOLATILE\nINTEGER count;")
    cs = translate_source(both, stem="Probe").csharp
    assert _has(cs, "ushort COUNT = 0;")
    assert not _has(cs, "public ushort COUNT = 0;")


@pytest.mark.parametrize(
    "declaration, message",
    [
        ("NONVOLATILE DIGITAL_INPUT x;", "does not apply"),
        ("Item grid[2][3];", "error 1002.*two-dimensional"),
    ],
)
def test_storage_forms_without_an_established_lowering_are_refused(declaration: str, message: str) -> None:
    source = f'#SYMBOL_NAME "P"\nSTRUCTURE Item {{ INTEGER n; }};\n{declaration}\nDIGITAL_INPUT go;\nPUSH go {{ }}\n'
    with pytest.raises(SPlusTranslateError, match=message):
        translate_source(source, stem="P")


@pytest.mark.parametrize(
    "structure, use, message",
    [
        ("STRUCTURE T { INTEGER a[3][2][1]; };", "", "too many bounds"),
        ("STRUCTURE T { DIGITAL_INPUT a; };", "", "numbers or STRING"),
        ("STRUCTURE T { INTEGER a[3]; };", "v.a[1][2] = 1;", "not a two-dimensional array"),
        ("STRUCTURE T { STRING a; };", "", "needs a length"),
        ("STRUCTURE T { INTEGER a, a; };", "", "declared twice"),
        ("STRUCTURE T { INTEGER a; };", "v.b = 1;", "has no member"),
        ("STRUCTURE T { INTEGER a; };", "v[1].a = 1;", "is not an array"),
    ],
)
def test_a_structure_used_beyond_what_is_proven_is_refused(structure: str, use: str, message: str) -> None:
    source = f'#SYMBOL_NAME "P"\n{structure}\nT v;\nDIGITAL_INPUT go;\nPUSH go {{ {use} }}\n'
    with pytest.raises(SPlusTranslateError, match=message):
        translate_source(source, stem="P")


def test_a_string_array_is_counted_by_its_first_bound_and_sized_by_its_last() -> None:
    cs = translate_source('#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nSTRING names[5][20];\nPUSH go { names[1] = "x"; }\n', stem="P").csharp
    assert "new CrestronString[ 6 ]" in cs
    assert "eEncodingASCII, 20, this" in cs


def test_a_local_integer_array_is_an_array() -> None:
    cs = translate_source('#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nPUSH go { INTEGER t[4]; t[1] = 2; }\n', stem="P").csharp
    assert _has(cs, "ushort [] T; T = new ushort[ 5 ];")


def test_the_translators_stored_set_is_the_one_the_storage_rule_claims() -> None:
    """The instance record claims memory by the source's own reading; the module must hold exactly that."""

    from simpl_compiler.splus_translate import GlobalVar, StructVar, parse
    from simpl_compiler.table_route import splus_storage as rule

    def stored_bytes(text: str) -> int:
        module = parse(text)
        structures = {item.name: item for item in module.structures}
        total, any_stored = 0, False
        for item in module.field_items:
            if not isinstance(item, (GlobalVar, StructVar)) or not item.stored:
                continue
            any_stored = True
            if isinstance(item, StructVar):
                members = sum(
                    rule.SIZE_INTEGER if m.kind == "integer"
                    else (m.length + rule.STRING_OVERHEAD) * ((m.array_count or 0) + 1) + (rule.ARRAY_OVERHEAD if m.array_count else 0)
                    for m in structures[item.type_name].members
                )
                total += members * (item.array_count + 1) + rule.ARRAY_OVERHEAD
            elif item.kind == "integer":
                total += rule.SIZE_INTEGER * ((item.array_count or 0) + 1 if item.array_count is not None else 1)
                total += rule.ARRAY_OVERHEAD if item.array_count is not None else 0
            else:
                element = item.length + rule.STRING_OVERHEAD
                total += element * ((item.array_count or 0) + 1 if item.array_count is not None else 1)
                total += rule.ARRAY_OVERHEAD if item.array_count is not None else 0
        return total + rule.CLAIM_HEADER if any_stored else 0

    for source in (STORED, DEFAULT_STORED, 'DIGITAL_INPUT go;\nINTEGER a;\nSTRING s[4];\nPUSH go { }\n'):
        text = source if "#SYMBOL_NAME" in source else '#SYMBOL_NAME "P"\n' + source
        assert stored_bytes(text) == rule.claim(text), text


def test_non_volatile_globals_and_structures_compile_against_the_runtime(tmp_path: Path) -> None:
    references = _references()
    translated = translate_source(STORED, stem="Probe")
    compile_assembly(translated.csharp, "Probe", references)
    compile_assembly(translate_source(DEFAULT_STORED, stem="Probe").csharp, "Probe2", references)


def test_bit_operators_character_literals_and_predefined_constants() -> None:
    source = """\
#SYMBOL_NAME "P"
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
INTEGER a, b;
PUSH go
{
    a = (b & 0x0F) | (b ^ 3);
    b = 'A' + '\\r' + 'z' + '\\x0D' + a % 7 + (a MOD 5);
    IF (a = ON) { level = OFF; }
}
"""
    cs = translate_source(source, stem="P").csharp
    assert _has(cs, "A = (ushort) ( ((B & 15) | (B ^ 3)) ) ;")
    assert _has(cs, "(ushort) ( (((((65 + 13) + 122) + 13) + Mod( A , 7 )) + Mod( A , 5 )) ) ;")
    assert _has(cs, "A == 1")
    assert _has(cs, "LEVEL.Value = (ushort) ( 0 ) ;")


@pytest.mark.parametrize("literal", ["'ab'", "'\\n'", "'", "''"])
def test_a_character_literal_that_is_not_one_character_is_refused(literal: str) -> None:
    source = '#SYMBOL_NAME "P"\nINTEGER a;\nFunction Main() { a = ' + literal + '; }\n'
    with pytest.raises(SPlusTranslateError, match="character literal"):
        translate_source(source, stem="P")


def test_a_hex_format_passes_the_value_unconverted() -> None:
    source = (
        '#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nSTRING_OUTPUT out$;\nINTEGER n;\n'
        'PUSH go { MAKESTRING(out$, "%X-%x", n, n); }\n'
    )
    assert _has(translate_source(source, stem="P").csharp, 'MakeString ( OUT__DOLLAR__ , "{0:X}-{1:x}", N , N ) ;')


def test_a_string_function_returns_a_string_to_its_caller() -> None:
    source = """\
#SYMBOL_NAME "P"
DIGITAL_INPUT go;
STRING_OUTPUT out$;
STRING_FUNCTION Wrap(STRING s)
{
    STRING r[40];
    r = "<" + s + ">";
    RETURN (r);
}
PUSH go { out$ = Wrap("x"); }
"""
    cs = translate_source(source, stem="P").csharp
    assert _has(cs, "private CrestronString WRAP ( SplusExecutionContext __context__, CrestronString S )")
    assert _has(cs, "return ( R ) ;")
    assert _has(cs, 'OUT__DOLLAR__ .UpdateValue ( WRAP ( __context__ , "x") ) ;')
    assert _has(cs, "GetExceptionMessage") is False


def test_the_exception_message_is_available_only_in_a_catch_block() -> None:
    source = '#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nPUSH go { TRY { } CATCH { GenerateUserNotice("x %s", GetExceptionMessage()); } }\n'
    assert _has(translate_source(source, stem="P").csharp, "Functions.GetExceptionMessage ( __splus_exceptionobj__ )")
    with pytest.raises(SPlusTranslateError, match="only valid inside a CATCH"):
        translate_source('#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nPUSH go { GenerateUserNotice("x %s", GetExceptionMessage()); }\n', stem="P")


def test_a_string_literal_that_spells_an_operator_is_still_a_string() -> None:
    source = """\
#SYMBOL_NAME "P"
DIGITAL_INPUT go;
STRING_INPUT line$[20];
ANALOG_OUTPUT at;
Function Main() { }
PUSH go
{
    at = Find("-", line$) + Find("!", line$) + Find(")", line$) + Find("(", line$);
    IF (line$ = "-") { at = 0; }
}
"""
    cs = translate_source(source, stem="P").csharp
    for literal in ('"-"', '"!"', '")"', '"("'):
        assert _has(cs, f"Functions.Find ( {literal} , LINE__DOLLAR__ )"), literal
    assert _has(cs, 'LINE__DOLLAR__ == "-"')


def test_do_until_runs_the_body_first_and_stops_when_the_condition_holds() -> None:
    source = """\
#SYMBOL_NAME "P"
DIGITAL_INPUT go, ready;
ANALOG_OUTPUT level;
PUSH go
{
    DO
    {
        level = level + 1;
        WAIT (100) { level = 0; }
    }
    UNTIL (ready = 1);
}
"""
    cs = translate_source(source, stem="P").csharp
    assert _has(cs, "do { __context__.SourceCodeLine = ")
    assert _has(cs, "while (false == ( Functions.TestForTrue(Functions.BoolToInt(READY.Value == 1)) ));")
    assert _has(cs, 'CreateWait ( "__SPLS_TMPVAR__WAITLABEL_0__" , 100 ,')
    with pytest.raises(SPlusTranslateError, match="DO requires UNTIL"):
        translate_source('#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nPUSH go { DO { } }\n', stem="P")


TYPED = """\
#SYMBOL_NAME "P"
DIGITAL_INPUT go;
ANALOG_INPUT level;
ANALOG_OUTPUT out1;
PUSH go
{
    LONG_INTEGER scaled;
    SIGNED_INTEGER err, e2;
    SIGNED_LONG_INTEGER wide;
    scaled = level;
    err = 0 - 5;
    wide = err;
    IF (scaled > 100) { scaled = 100; }
    out1 = (scaled * 65535) / 100;
}
"""


def test_long_and_signed_locals_have_their_own_c_sharp_type_and_cast() -> None:
    cs = translate_source(TYPED, stem="P").csharp
    for expected in ("uint SCALED = 0;", "short ERR = 0;", "short E2 = 0;", "int WIDE = 0;"):
        assert _has(cs, expected), expected
    assert _has(cs, "SCALED = (uint) ( LEVEL.UintValue ) ;")
    assert _has(cs, "ERR = (short) ( (0 - 5) ) ;")
    assert _has(cs, "WIDE = (int) ( ERR ) ;")
    assert _has(cs, "SCALED = (uint) ( 100 ) ;")
    assert _has(cs, "OUT1.Value = (ushort) ( ((SCALED * 65535) / 100) ) ;")


@pytest.mark.parametrize(
    "body, expected",
    [
        ("LONG_INTEGER x[3];", "uint [] X; X = new uint[ 4 ];"),
        ("LONG_INTEGER x; x = level + 1;", "X = (uint) ( (LEVEL.UintValue + 1) ) ;"),
        ("SIGNED_INTEGER x; FOR (x = 1 TO 3) { }", "short __FN_FORSTART_VAL__1 = (short) ( 1 ) ;"),
    ],
)
def test_typed_locals_take_arrays_expressions_and_loops(body: str, expected: str) -> None:
    source = f'#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nANALOG_INPUT level;\nPUSH go {{ {body} }}\n'
    assert _has(translate_source(source, stem="P").csharp, expected)


def test_a_local_array_with_three_bounds_is_refused() -> None:
    source = '#SYMBOL_NAME "P"\nDIGITAL_INPUT go;\nPUSH go { INTEGER x[2][3][4]; }\n'
    with pytest.raises(SPlusTranslateError, match="too many bounds"):
        translate_source(source, stem="P")




def test_typed_locals_compile_against_the_runtime() -> None:
    compile_assembly(translate_source(TYPED, stem="P").csharp, "Typed", _references())


def test_the_crestron_library_directive_is_a_library_request_like_the_user_one() -> None:
    from simpl_compiler.splus_translate import scan_simplsharp_libraries

    text = '#USER_SIMPLSHARP_LIBRARY "One"\n// #USER_SIMPLSHARP_LIBRARY "Skipped"\n#crestron_simplsharp_library "Two"\n'
    assert scan_simplsharp_libraries(text) == ("One", "Two")
    both = _Closure(Hub="One.Hub", Spoke="Two.Spoke")
    header = HEADER.replace('#USER_SIMPLSHARP_LIBRARY "Lib"', '#USER_SIMPLSHARP_LIBRARY "One"\n#CRESTRON_SIMPLSHARP_LIBRARY "Two"') + "Spoke spoke;\n"
    cs = _translate("FUNCTION Main() { }\n", header=header, closure=both)
    assert _has(cs, "One.Hub HUB") and _has(cs, "Two.Spoke SPOKE")


class _StaticClosure(_Closure):
    def __init__(self, statics: dict, **types: str) -> None:
        super().__init__(**types)
        self.statics = statics

    def static_method_overloads(self, full_name: str, method: str):
        return self.statics.get((full_name, method), ())


_STATIC_HEADER = """\
#SYMBOL_NAME "Probe"
#CRESTRON_SIMPLSHARP_LIBRARY "Lib"
DIGITAL_INPUT go;
ANALOG_OUTPUT level;
"""


def test_a_static_method_of_a_linked_type_is_called_on_its_simple_name() -> None:
    closure = _StaticClosure({("Lib.Tool", "Next"): ((), ("int",))}, Tool="Lib.Tool")
    cs = _translate("PUSH go { level = Tool.Next(); level = Tool.Next(3); }\n", header=_STATIC_HEADER, closure=closure)
    assert _has(cs, "(ushort) ( Tool . Next () )") and _has(cs, "Tool . Next ((int)( 3 ))")
    assert "Lib.Tool . Next" not in cs


def test_a_static_call_the_library_does_not_declare_is_refused_by_name() -> None:
    closure = _StaticClosure({("Lib.Tool", "Next"): ((),)}, Tool="Lib.Tool")
    with pytest.raises(SPlusTranslateError, match="static method 'Missing' of a SIMPL# library type is not declared"):
        _translate("PUSH go { level = Tool.Missing(); }\n", header=_STATIC_HEADER, closure=closure)
    with pytest.raises(SPlusTranslateError, match=r"error 1502: 'Next' is called with 2 argument\(s\), but the library declares it with 0"):
        _translate("PUSH go { level = Tool.Next(1, 2); }\n", header=_STATIC_HEADER, closure=closure)


def test_a_name_that_is_not_a_linked_type_is_not_taken_for_one() -> None:
    class _NoTypes(_StaticClosure):
        def resolve_type(self, simple: str):
            from simpl_compiler.splus_library import SPlusLibraryError

            raise SPlusLibraryError(simple)

    with pytest.raises(SPlusTranslateError, match="member access requires a SIMPL# library object"):
        _translate("PUSH go { level = Tool.Next(); }\n", header=_STATIC_HEADER, closure=_NoTypes({}))


def test_library_fields_and_properties_use_their_declared_accessors(tmp_path) -> None:
    from simpl_compiler.splus_library import closure_from_assemblies

    library = """namespace Synthetic { public delegate void Notify(ushort value); public class Board {
        public static short Count;
        public static string Description;
        public static uint Setting { get; set; }
        public static readonly ushort Fixed = 7;
        public static ushort ReadOnly { get { return Fixed; } }
        public static ushort WriteOnly { set { Count = (short)value; } }
        public static ushort get_Pretend() { return Fixed; }
        private static ushort Hidden;
        public ushort Instance;
        public int Width { get; set; }
        public string Label;
        public int Locked { get; private set; }
        public static Notify Changed { get; set; }
        public static Notify FieldCallback;
    } }"""
    try:
        image = compile_assembly(library, "Lib", {})
    except ManagedCompileError as error:
        pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")
    assembly = tmp_path / "Lib.dll"
    assembly.write_bytes(image)
    closure = closure_from_assemblies(("Lib",), {"Lib.dll": image})
    resolved = ResolvedLibrary("Lib", assembly, "", assembly.name, (assembly,), closure.types)
    header = _STATIC_HEADER + "ANALOG_INPUT source;\nSTRING word[16];\nBoard device;\n"
    body = """PUSH go {
        Board.Count = -source; Board.Setting = source; Board.WriteOnly = 2;
        Board.Description = word; Board.Description = "value";
        level = Board.Fixed; level = Board.ReadOnly; level = Board.Setting;
        device.Width = source; device.Instance = 2; device.Label = "label";
    }"""
    for linked in (closure, resolved):
        cs = _translate(body, header=header, closure=linked)
        assert _has(cs, "Board.Count = (short)(") and "ShortValue" in cs
        assert _has(cs, "Board.Setting = (uint)(SOURCE.UintValue)")
        assert _has(cs, "Board.Description =( WORD ) .ToString()")
        assert _has(cs, 'Board.Description = ("value").ToString()')
        assert _has(cs, "LEVEL.Value = (ushort)(Board.ReadOnly)")
        assert _has(cs, "DEVICE.Width = (int)(SOURCE.IntValue)")
        assert _has(cs, "DEVICE.Instance = (ushort)(2)")
        assert _has(cs, 'DEVICE.Label = ("label").ToString()')
    with pytest.raises(SPlusTranslateError, match="instance member is read-only"):
        _translate("PUSH go { device.Locked = 1; }", header=header, closure=closure)
    handler = "CALLBACK FUNCTION Ready(INTEGER value) { level = value; }"
    cs = _translate(handler + "PUSH go { RegisterDelegate(board, Changed, Ready); }", header=header, closure=closure)
    assert _has(cs, "Board.Changed = READY;")
    for member in ("FieldCallback", "Setting", "Unknown"):
        with pytest.raises(SPlusTranslateError, match="writable static delegate"):
            _translate(handler + f"PUSH go {{ RegisterDelegate(Board, {member}, Ready); }}", header=header, closure=closure)
    main = _translate("FUNCTION Main() { INTEGER k; Board.Count = 2; k = 3; Board.Count = 4; }",
                      header=header, closure=closure).split("object FunctionMain", 1)[1]
    before, after = main.split("SplusFunctionMainStartCode", 1)
    assert before.count("Board.Count") == after.count("Board.Count") == 1
    assert "__context__." not in before
    for stmt in ("Board.Fixed = 1", "Board.ReadOnly = 2", "level = Board.WriteOnly",
                 "Board.count = 2", "board.Count = 2", "level = Board.Hidden",
                 "level = Board.Instance", "level = Board.Pretend", 'Board.Count = "x"'):
        with pytest.raises(SPlusTranslateError, match="SIMPL# static member"):
            _translate(f"PUSH go {{ {stmt}; }}", header=header, closure=closure)


def test_a_source_that_requests_a_library_without_a_closure_is_refused_for_either_directive() -> None:
    for directive in ("USER", "CRESTRON"):
        with pytest.raises(SPlusTranslateError, match="resolved, locked SIMPL# library closure"):
            translate_source(f'#{directive}_SIMPLSHARP_LIBRARY "Lib"\nFUNCTION Main() {{ }}\n', stem="Probe")


def _typed_closure():
    from simplwin_clz.tests.managed_assembly import MethodFixture, TypeFixture, TypeTarget, managed_assembly
    from simpl_compiler.splus_library import closure_from_assemblies

    base = TypeFixture("Lib", "Base", methods=(MethodFixture("Inherited", parameters=("int16",)),))
    hub = TypeFixture(
        "Lib",
        "Hub",
        extends=TypeTarget("Lib", "Base"),
        methods=(
            MethodFixture("SetSigned", parameters=("int16",)),
            MethodFixture("SetUnsigned", parameters=("uint16",)),
            MethodFixture("SetWide", parameters=("int32",)),
            MethodFixture("SetLong", parameters=("uint32",)),
            MethodFixture("Pair", parameters=("uint16", "uint32")),
            MethodFixture("Named", parameters=("string",)),
            MethodFixture("Mixed", parameters=("string", "int16")),
            MethodFixture("Either", parameters=("int16",)),
            MethodFixture("Either", parameters=("string",)),
            MethodFixture("Clash", parameters=("int16",)),
            MethodFixture("Clash", parameters=("uint32",)),
            MethodFixture("Reversed", parameters=("uint32",)),
            MethodFixture("Reversed", parameters=("int16",)),
            MethodFixture("Fill", parameters=("uint16[]",)),
            MethodFixture("Take", parameters=("int16",)),
            MethodFixture("Take", parameters=(TypeTarget("Lib", "Args"),)),
            MethodFixture("Switch", parameters=("boolean",)),
            MethodFixture("Switch", parameters=("uint16",)),
        ),
    )
    arguments = TypeFixture("Lib", "Args")
    image = managed_assembly("Lib", (hub, base, arguments))
    return closure_from_assemblies(("Lib",), {"Lib.dll": image})


TYPED_HEADER = """\
#SYMBOL_NAME "Probe"
#USER_SIMPLSHARP_LIBRARY "Lib"
DIGITAL_INPUT go;
ANALOG_INPUT level, bank[2];
INTEGER_PARAMETER gain;
LONG_INTEGER_PARAMETER warm;
STRING_INPUT label$[20];
Hub hub;
Args pack;
"""


def _typed(statements: str, *, closure=None) -> str:
    return _translate(f"PUSH go\n{{\n{statements}\n}}\n", header=TYPED_HEADER, closure=closure or _typed_closure())


def test_an_analog_input_crosses_through_the_accessor_of_the_width_the_library_declares() -> None:
    cs = _typed("hub.SetSigned(level);\nhub.SetUnsigned(level);\nhub.SetWide(level);\nhub.SetLong(level);")
    assert _has(cs, "HUB . SetSigned ( (short)( LEVEL.ShortValue ))")
    assert _has(cs, "HUB . SetUnsigned ( (ushort)( LEVEL.UshortValue ))")
    assert _has(cs, "HUB . SetWide ( (int)( LEVEL.IntValue ))")
    assert _has(cs, "HUB . SetLong ( (uint)( LEVEL.UintValue ))")


def test_an_element_of_an_analog_input_array_crosses_the_same_way() -> None:
    cs = _typed("hub.SetSigned(bank[2]);")
    assert _has(cs, "HUB . SetSigned ( (short)( BANK [ 2 ].ShortValue ))")


def test_the_declared_parameter_types_the_expression_and_its_subscript() -> None:
    cs = _typed("hub.SetWide(level + 1);\nhub.SetSigned(bank[level]);")
    assert _has(cs, "HUB . SetWide ( (int)( (LEVEL.IntValue + 1) ))")
    assert _has(cs, "(short)( BANK [ LEVEL.ShortValue ].ShortValue )")


def test_a_parameter_a_literal_and_a_negative_number_cross_as_the_declared_type() -> None:
    cs = _typed("hub.Pair(gain, warm);\nhub.SetUnsigned(warm);\nhub.SetWide(0);\nhub.SetSigned(-1);")
    assert _has(cs, "HUB . Pair ( (ushort)( GAIN.Value ), (uint)( WARM.Value ))")
    assert _has(cs, "HUB . SetUnsigned ( (ushort)( WARM.Value ))")
    assert _has(cs, "HUB . SetWide ( (int)( 0 ))")
    assert _has(cs, "HUB . SetSigned ( (short)( Functions.ToSignedInteger( -(1) ) ))")


def test_a_local_variable_crosses_as_the_declared_type_whatever_it_is_declared_as() -> None:
    cs = _typed("INTEGER i;\nSIGNED_INTEGER s;\nhub.SetSigned(i);\nhub.SetUnsigned(s);")
    assert _has(cs, "HUB . SetSigned ( (short)( I ))")
    assert _has(cs, "HUB . SetUnsigned ( (ushort)( S ))")


def test_a_string_operand_crosses_as_before_beside_a_typed_number() -> None:
    cs = _typed('hub.Named("zone");\nhub.Named(label$);\nhub.Mixed(label$, level);')
    assert _has(cs, 'HUB . Named ( "zone")')
    assert _has(cs, "HUB . Named ( LABEL__DOLLAR__ .ToString())")
    assert _has(cs, "HUB . Mixed ( LABEL__DOLLAR__ .ToString(), (short)( LEVEL.ShortValue ))")


def test_overloads_are_told_apart_by_the_kind_of_operand() -> None:
    cs = _typed('hub.Either(level);\nhub.Either("zone");')
    assert _has(cs, "HUB . Either ( (short)( LEVEL.ShortValue ))")
    assert _has(cs, 'HUB . Either ( "zone")')


def test_an_object_parameter_does_not_compete_with_a_number_parameter() -> None:
    cs = _typed("hub.Take(level);\nhub.Take(pack);")
    assert _has(cs, "HUB . Take ( (short)( LEVEL.ShortValue ))")
    assert _has(cs, "HUB . Take ( PACK)")


def test_single_numeric_overloads_select_the_first_library_declaration():
    cs = _typed("hub.Clash(level); hub.Reversed(level); hub.Clash(3); hub.Reversed(3);")
    assert _has(cs, "HUB.Clash((short)(LEVEL.ShortValue))") and _has(cs, "HUB.Reversed((uint)(LEVEL.UintValue))")
    assert _has(cs, "HUB.Clash((short)(3))") and _has(cs, "HUB.Reversed((uint)(3))")


def test_an_inherited_library_method_uses_the_instantiated_base_signature():
    from simpl_compiler.splus_library import closure_from_assemblies

    source = """namespace Crestron.SimplSharp { public class SimplSharpString {} }
        namespace Example {
            public class Parent<T> {
                public void Number(T n) {}
                public void Group(T[] ns) {}
                public void Wrapped(Crestron.SimplSharp.SimplSharpString text) {}
            }
            public class Mid<U> : Parent<U> {}
            public class Child : Mid<short> {}
        }"""
    try:
        image = compile_assembly(source, "Lib", {})
    except ManagedCompileError as error:
        pytest.skip(f"Check the .NET SDK and net472 references (docs/FIRST-RUN.md#install): {error}")
    closure = closure_from_assemblies(("Lib",), {"Lib.dll": image})
    assert closure.method_overloads("Example.Child", "Number") == (("short",),)
    assert closure.method_overloads("Example.Child", "Group") == (("short[]",),)
    assert closure.method_overloads("Example.Child", "Wrapped") == (("simplsharp_string",),)
    header = TYPED_HEADER.replace("Hub hub;", "Child hub;").replace("Args pack;", "")
    cs = _translate("PUSH go { hub.Number(level); hub.Wrapped(label$); }", header=header, closure=closure)
    assert _has(cs, "HUB.Number((short)(LEVEL.ShortValue))")
    assert _has(cs, "HUB.Wrapped(LABEL__DOLLAR__.ToSimplSharpString())")
    cs = _translate('STRING_FUNCTION Word() { RETURN("x"); } PUSH go { hub.Wrapped(Word()); hub.Wrapped(Time()); }',
                    header=header, closure=closure)
    assert _has(cs, 'HUB.Wrapped(WORD(__context__).ToSimplSharpString())')
    assert _has(cs, 'HUB.Wrapped(Functions.Time().ToSimplSharpString())')
    with pytest.raises(SPlusTranslateError, match="CALLBACK string parameter"):
        _translate("CALLBACK FUNCTION Ready(STRING value) { hub.Wrapped(value); }", header=header, closure=closure)


def test_callback_string_assignments_and_managed_library_parameters():
    header = TYPED_HEADER + 'STRING rows[2][16], word[16];\nSTRING_OUTPUT text;\n'
    body = '''CALLBACK FUNCTION Ready(STRING value) {
        STRING local[16];
        rows[1] = "x"; word = label$; local = word; text = value; hub.Named(value);
    }'''
    cs = _translate(body, header=header, closure=_typed_closure())
    for expression in ('ROWS[1]=("x").ToString()', 'WORD=(LABEL__DOLLAR__).ToString()',
                       'LOCAL=(WORD).ToString()', 'TEXT.UpdateValue(VALUE.ToString())',
                       'HUB.Named(VALUE.ToString().ToString())'):
        assert _has(cs, expression), expression


def test_an_unclassified_member_does_not_choose_between_numeric_overloads():
    with pytest.raises(SPlusTranslateError, match="several overloads"):
        _typed("hub.Clash(pack.Number);")


def test_structure_string_fields_follow_the_handler_and_library_parameter() -> None:
    header = TYPED_HEADER + '''STRUCTURE Entry { STRING label[24]; STRING labels[2][20]; INTEGER id; };
    Entry rows[3]; BUFFER_INPUT rx[32];
    '''
    cs = _translate('''
    CALLBACK FUNCTION Show(STRING s) { rows[1].labels[2] = pack.Title + "-" + s; }
    CALLBACK GATHEREVENTHANDLER ReadText(GatherEventArgs e) { rows[1].label = e.RxString; }
    PUSH go { rows[1].label = label$; hub.Mixed(rows[1].label, rows[level].id); }
    ''', header=header, closure=_typed_closure())
    for expression in ('ROWS[1].LABELS[2]=(PACK.Title+"-"+S.ToString()).ToString()',
                       'ROWS[1].LABEL=(E.RxString).ToString()', 'ROWS[1].LABEL.UpdateValue(LABEL__DOLLAR__)',
                       'HUB.Mixed(ROWS[1].LABEL.ToString(), (short)(ROWS[LEVEL.ShortValue].ID))'):
        assert _has(cs, expression), expression
    with pytest.raises(SPlusTranslateError, match="right-grouped string concatenation"):
        _translate('CALLBACK FUNCTION Show(STRING s) { rows[1].label=pack.Title+("-"+s); }',
                   header=header, closure=_typed_closure())


def test_an_overload_the_vendors_library_header_cannot_list_does_not_compete() -> None:
    # The header has no SIMPL+ type for a bool, so only the other overload can be called.
    assert _has(_typed("hub.Switch(1);"), "HUB . Switch ( (ushort)( 1 ))")


def test_a_member_of_a_library_objects_member_is_read_through_it() -> None:
    header = TYPED_HEADER + (
        "DIGITAL_OUTPUT pulses[4];\nSTRING_OUTPUT text$;\nSTRING s[20];\nINTEGER n;\n"
        "EVENTHANDLER OnArgs(Hub sender, Args args)\n{\n"
        "    STRING loc[10];\n"
        "    n = args.Data.Index;\n"
        "    text$ = args.Data.Path;\n"
        "    s = args.Data.Path;\n"
        "    loc = args.Name;\n"
        "    IF (args.Data.Index > 2) { PULSE(100, pulses[args.Data.Index]); }\n"
        "    n = LEN(args.Data.Path);\n"
        "    sender.Mixed(args.Data.Path, args.Data.Index);\n"
        "    sender.Named(args.Name);\n"
        "}\n"
    )
    cs = _translate("PUSH go { }\n", header=header, closure=_typed_closure())
    assert _has(cs, "N = (ushort) ( ARGS.Data.Index ) ;")
    # A library member updates a string variable as it updates a signal.
    assert _has(cs, "TEXT__DOLLAR__ .UpdateValue ( ARGS.Data.Path ) ;")
    assert _has(cs, "S .UpdateValue ( ARGS.Data.Path ) ;")
    assert _has(cs, "LOC .UpdateValue ( ARGS.Name ) ;")
    assert _has(cs, "Functions.BoolToInt(ARGS.Data.Index > 2)")
    assert _has(cs, "Functions.Pulse ( 100, PULSES [ ARGS.Data.Index ] ) ;")
    assert _has(cs, "N = (ushort) ( Functions.Length( ARGS.Data.Path ) ) ;")
    assert _has(cs, "SENDER . Mixed ( ARGS.Data.Path .ToString(), (short)( ARGS.Data.Index ))")
    assert _has(cs, "SENDER . Named ( ARGS.Name .ToString())")
    assert cs.index("CrestronString LOC;") < cs.index("SplusSimplSharpDelegateThreadStartCode();", cs.index("public void ONARGS"))
    assert cs.index("public void ONARGS") < cs.index("CrestronString LOC;") < cs.index("try", cs.index("public void ONARGS"))


def test_a_member_chain_needs_a_library_object_at_its_root() -> None:
    with pytest.raises(SPlusTranslateError, match="member access requires a SIMPL# library object, got 'level'"):
        _typed("hub.SetSigned(level.Data.Index);")


def test_reading_a_member_through_an_indexed_library_property() -> None:
    cs = _typed("""hub.SetSigned(pack.Rows[level].Count); hub.Named(pack.Rows[level].Next.Title);
                hub.Named(pack.Data.Rows[level].Title); hub.Named(pack.Rows[1].Children[2].Title);""")
    assert _has(cs, "HUB.SetSigned((short)(PACK.Rows[LEVEL.ShortValue].Count))")
    assert _has(cs, "HUB.Named(PACK.Rows[LEVEL.UshortValue].Next.Title.ToString())")
    assert _has(cs, "HUB.Named(PACK.Data.Rows[LEVEL.UshortValue].Title.ToString())")
    assert _has(cs, "HUB.Named(PACK.Rows[1].Children[2].Title.ToString())")


def test_a_method_the_base_class_declares_is_typed_from_the_derived_type() -> None:
    assert _has(_typed("hub.Inherited(level);"), "HUB . Inherited ( (short)( LEVEL.ShortValue ))")


def test_a_local_object_and_an_event_sender_are_typed_by_their_own_type() -> None:
    header = TYPED_HEADER + "EVENTHANDLER OnArgs(Hub sender, Args args)\n{\n    sender.SetSigned(level);\n}\n"
    cs = _translate("PUSH go\n{\n    Hub other;\n    other.SetWide(level);\n}\n", header=header, closure=_typed_closure())
    assert _has(cs, "OTHER . SetWide ( (int)( LEVEL.IntValue ))")
    assert _has(cs, "SENDER . SetSigned ( (short)( LEVEL.ShortValue ))")


def test_an_event_sender_is_declared_and_cast_by_the_simple_name_of_its_type() -> None:
    """Only the parameter comment carries the full name; the source's spelling of the type does not matter."""
    header = TYPED_HEADER + "EVENTHANDLER OnArgs(HUB sender, Args args)\n{\n    sender.SetSigned(level);\n}\n"
    lines = _translate("PUSH go\n{\n}\n", header=header, closure=_typed_closure()).splitlines()
    start = next(index for index, line in enumerate(lines) if "public void ONARGS" in line)
    assert lines[start].endswith("( object __sender__ /*Lib.Hub SENDER */, Lib.Args ARGS ) ")
    assert lines[start + 2] == "            Hub  SENDER  = (Hub )__sender__;"


def test_a_call_the_library_cannot_say_anything_about_keeps_the_narrowing() -> None:
    # A closure that states no methods, and a method the library does not declare, both leave ``ushort``.
    assert _has(_typed("hub.SetSigned(level);", closure=HUB_WITH_NO_METHODS), "HUB . SetSigned ( (ushort)( LEVEL.UshortValue ))")
    assert _has(_typed("hub.Absent(level);"), "HUB . Absent ( (ushort)( LEVEL.UshortValue ))")
    # An array parameter is not one of the four number types.
    assert _has(_typed("hub.Fill(level);"), "HUB . Fill ( (ushort)( LEVEL.UshortValue ))")


HUB_WITH_NO_METHODS = _Closure(Hub="Lib.Hub", Args="Lib.Args")


NEGATIONS = """\
#SYMBOL_NAME "Probe"
DIGITAL_INPUT go;
ANALOG_INPUT bank[3];
ANALOG_OUTPUT level;
INTEGER count, i;
PUSH go
{
    SIGNED_INTEGER offset;
    count = -1;
    level = -(count);
    offset = -1;
    Print("at %d of %d\\x0D", i, bank[i]);
}
"""


def test_a_negated_value_stored_as_an_integer_is_narrowed_by_the_runtime() -> None:
    cs = translate_source(NEGATIONS, stem="Probe").csharp
    assert _has(cs, "COUNT = (ushort) ( Functions.ToInteger( -(1) ) ) ;")
    assert _has(cs, "LEVEL .Value = (ushort) ( Functions.ToInteger( -(COUNT) ) ) ;")
    assert _has(cs, "OFFSET = (short) ( Functions.ToSignedInteger( -(1) ) ) ;")


def test_an_element_of_an_analog_input_array_in_a_format_reads_through_the_accessor() -> None:
    cs = translate_source(NEGATIONS, stem="Probe").csharp
    assert _has(cs, 'Print( "at {0:d} of {1:d}\\u000D", (short)I, (short)BANK[ I ] .UshortValue)')


ELEMENTS = """\
STRING_INPUT names[3][20];
ANALOG_INPUT levels[3];
CHANGE names
{
    INTEGER n;
    n = GetLastModifiedArrayIndex();
    hub.Names[n] = names[n];
    hub.Slots[n] = levels[n];
    text$ = hub.Names[n];
}
"""


def test_an_array_member_of_a_library_object_is_indexed_and_assigned() -> None:
    cs = _translate(ELEMENTS)
    assert _has(cs, "HUB . Names [ N ]  =  ( NAMES [ N ]  )  .ToString() ;")
    assert _has(cs, "HUB . Slots[ N ] = (ushort)( LEVELS [ N ] .UshortValue ) ;")
    assert _has(cs, "HUB . Names[ N ]")


def test_an_indexed_member_of_something_that_is_not_a_library_object_is_refused() -> None:
    with pytest.raises(SPlusTranslateError, match="unsupported indexed expression"):
        _translate("INTEGER n;\nFunction Main()\n{\n    n = unknown.Items[1];\n}\n")


def test_numeric_instance_method_values_use_compact_member_access():
    cs = _translate("FUNCTION Main() { level = hub.Read(); level = hub.Next(3); }")
    assert "LEVEL  .Value = (ushort) ( HUB.Read() ) ; " in cs
    assert "LEVEL  .Value = (ushort) ( HUB.Next( (ushort)( 3 ) ) ) ; " in cs
