"""One vendor compile writes the socket set-up once and numbers unlabelled waits across modules and target series."""

import re

import pytest

from simpl_compiler.splus_managed import ManagedCompileError, compile_assembly
from simpl_compiler.splus_translate import (SOCKET_SETUP, CompileSession, SPlusTranslateError, csharp_passes,
                                            first_unlabelled_wait, translate_source)

SOURCE = "DIGITAL_INPUT go; ANALOG_OUTPUT level; PUSH go { level = 1; }"


def translate(**options):
    return translate_source(SOURCE, stem="SessionProbe", **options).csharp


def initialize(csharp):
    return csharp.split("public override void LogosSplusInitialize()", 1)[1].split("\n    }", 1)[0]


def carried(csharp):
    lines = [line.strip() for line in initialize(csharp).splitlines()]
    found = [line in lines for line in SOCKET_SETUP]
    assert found[0] == found[1]
    return found[0]


def without_setup(csharp):
    return "\n".join(line for line in csharp.splitlines() if line.strip() not in SOCKET_SETUP)


def test_a_fresh_compile_writes_the_set_up_at_the_head_of_initialize():
    body = initialize(translate())
    assert body.index(SOCKET_SETUP[0]) < body.index(SOCKET_SETUP[1]) < body.index("_SplusNVRAM = new SplusNVRAM( this );")


def test_only_the_first_module_a_compile_generates_carries_the_set_up():
    session = CompileSession()
    first, second, third = (translate(session=session) for _ in range(3))
    assert [carried(first), carried(second), carried(third)] == [True, False, False]
    assert without_setup(first) == without_setup(second) and second == third
    assert not session.socket_setup_pending


def test_a_session_whose_set_up_is_written_writes_it_for_no_series():
    for series in (None, (3,), (4,), (3, 4)):
        assert not carried(translate(session=CompileSession(socket_setup_pending=False), series=series))


@pytest.mark.parametrize(
    "series, passes, expected",
    [((3,), 1, True), ((4,), 1, True), ((2, 3), 1, True), ((2, 4), 1, True), ((3, 4), 2, False), ((2, 3, 4), 2, False)],
)
def test_a_module_compile_leaves_its_last_series_generation(series, passes, expected):
    session = CompileSession()
    csharp = translate(session=session, series=series)
    assert csharp_passes(series) == passes
    assert carried(csharp) is expected
    assert without_setup(csharp) == without_setup(translate())
    assert not session.socket_setup_pending


@pytest.mark.parametrize("series", [(), (2,), (5,), (3, 5)])
def test_a_compile_that_generates_no_csharp_is_refused_and_leaves_the_session(series):
    session = CompileSession()
    with pytest.raises(SPlusTranslateError):
        translate_source(WAITS, stem="WaitProbe", session=session, series=series)
    assert session == CompileSession()


WAITS = """\
DIGITAL_INPUT go, stop;
ANALOG_OUTPUT level;
FUNCTION Settle()
{
    WAIT (10) { level = 1; WAIT (20) { level = 2; } }
}
PUSH go
{
    WAIT (30, held) { level = 3; }
    Settle();
    WAIT (40) { level = 4; }
}
PUSH stop
{
    CancelWait(held);
}
FUNCTION Main()
{
    WAIT (50) { level = 5; }
}
"""


def label(number):
    return f"__SPLS_TMPVAR__WAITLABEL_{number}__"


def wait_names(csharp):
    """The name each ``CreateWait`` gives its wait, by the wait's duration."""

    return {int(duration): name for name, duration in re.findall(r'CreateWait \( "(\w+)" , (\d+) ,', csharp)}


def test_unlabelled_waits_are_numbered_in_source_order_and_a_labelled_one_takes_no_number():
    csharp = translate_source(WAITS, stem="WaitProbe").csharp
    names = wait_names(csharp)
    assert names == {10: label(0), 20: label(1), 30: "HELD", 40: label(2), 50: label(3)}
    for name in names.values():
        assert f"private WaitFunction {name}_Callback;" in csharp
        assert f"{name}_Callback = new WaitFunction( {name}_CallbackFn );" in csharp
        assert f"public void {name}_CallbackFn( object stateInfo )" in csharp


def test_the_count_runs_on_across_the_modules_of_a_compile():
    session = CompileSession()
    first = wait_names(translate_source(WAITS, stem="WaitProbe", session=session).csharp)
    translate(session=session)
    second = wait_names(translate_source(WAITS, stem="WaitProbe", session=session).csharp)
    assert [first[10], first[50], second[10], second[50]] == [label(0), label(3), label(4), label(7)]
    assert session.unlabelled_waits == 8


def test_a_session_starts_from_the_count_it_is_given():
    names = wait_names(translate_source(WAITS, stem="WaitProbe", session=CompileSession(unlabelled_waits=7)).csharp)
    assert [names[duration] for duration in (10, 20, 40, 50)] == [label(7), label(8), label(9), label(10)]


@pytest.mark.parametrize("series, first", [((3,), 0), ((2, 4), 0), ((3, 4), 4), ((2, 3, 4), 4)])
def test_each_csharp_generation_of_a_module_compile_takes_its_own_numbers(series, first):
    session = CompileSession()
    names = wait_names(translate_source(WAITS, stem="WaitProbe", session=session, series=series).csharp)
    assert [names[10], names[50]] == [label(first), label(first + 3)]
    assert session.unlabelled_waits == 4 * csharp_passes(series)


def test_a_compiled_module_names_the_count_its_generation_started_from():
    fields = " ".join(f"private object {label(number)}_Callback;" for number in (12, 9, 10))
    source = f"namespace Probe {{ public class Module {{ {fields} private object {label(3)}_Other; private object HELD_Callback; }} }}"
    try:
        numbered = compile_assembly(source, "WaitFields", {})
        unnumbered = compile_assembly("namespace Probe { public class Empty { } }", "NoWaits", {})
    except (ManagedCompileError, OSError, ValueError) as error:
        pytest.skip(f"open compiler unavailable: {error}")
    assert (first_unlabelled_wait(numbered), first_unlabelled_wait(unnumbered)) == (9, 0)
