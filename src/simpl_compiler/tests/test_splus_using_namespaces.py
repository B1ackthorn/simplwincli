"""A translated module opens the namespaces of the libraries it links, in the vendor's order."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from simpl_compiler.splus_library import closure_from_assemblies, read_namespaces
from simpl_compiler.splus_managed import ManagedCompileError, compile_assembly
from simpl_compiler.splus_translate import translate_source
from simpl_compiler.table_route import splus_layout
from simpl_compiler.table_route.splus_assemblies import _program_library
from simpl_compiler.tests.splus_module_assembly import Assembly

LIBRARY = """
namespace Zeta { public interface IOnly { } }
namespace Alpha { public interface IFirst { } public class First { } }
namespace Hidden { internal class Quiet { } }
namespace Beta { public class Second { } }
namespace Unseen { internal interface IUnseen { } }
namespace Generic { public class Box<T> { } }
namespace Outer { internal class Host { public class Inner { } } }
namespace Machine { internal class Worker { private struct State { } } }
namespace Private { internal class Shell { private class Core { } } }
namespace Modes { internal class Holder { internal enum Mode { On } } }
"""

def _assembly(name: str = "Probe") -> bytes:
    try:
        return compile_assembly(LIBRARY, name, {})
    except (ManagedCompileError, OSError, ValueError) as error:
        pytest.skip(f"open compiler unavailable: {error}")


def test_reflected_type_namespaces_lead_then_those_of_the_other_visible_types() -> None:
    found = read_namespaces(_assembly(), assembly="Probe.dll")
    assert set(found[:3]) == {"Alpha", "Beta", "Outer"} and set(found[3:]) == {"Zeta", "Generic", "Machine", "Modes"}


def test_namespaces_of_only_hidden_types_are_not_opened() -> None:
    found = read_namespaces(_assembly(), assembly="Probe.dll")
    assert {"Hidden", "Unseen", "Private"}.isdisjoint(found)


def test_a_closure_lists_each_namespace_once_in_assembly_order() -> None:
    closure = closure_from_assemblies(("One", "Two"), {"One.dll": _assembly("One"), "Two.dll": _assembly("Two")})
    assert closure.using_namespaces == read_namespaces(_assembly("One"), assembly="One.dll")


def test_the_translated_header_opens_the_closure_namespaces_after_the_platform_ones() -> None:
    closure = SimpleNamespace(assemblies=(), using_namespaces=("Alpha", "Beta"), resolve_type=lambda simple: SimpleNamespace(full_name=f"Alpha.{simple}"))
    source = '#SYMBOL_NAME "Probe"\n#USER_SIMPLSHARP_LIBRARY "Lib"\nDIGITAL_INPUT go;\n'
    lines = translate_source(source, stem="Probe", simplsharp=closure).csharp.splitlines()
    start = lines.index("using Crestron.SimplSharp;")
    assert lines[start + 1 : start + 4] == ["using Alpha;", "using Beta;", ""]


def test_each_directive_opens_namespaces_in_program_first_use_order() -> None:
    assemblies = {}
    for name in ("Seed", "Common", "App", "Other"):
        image = Assembly(name)
        base = image.type_ref(image.assembly_ref("mscorlib"), "System", "Object")
        image.type_def("Item", base, name)
        image.type_def("Duplicate", base, "Shared")
        assemblies[name + ".dll"] = image.build()

    def layout(key, *names):
        return splus_layout.layout({name + ".dll": assemblies[name + ".dll"] for name in names},
                                   key=key, runtime=())

    seed = layout("Seed", "Seed", "Common", "Other")
    app = layout("App", "Common", "App")
    other = layout("Other", "Other")
    source = '#USER_SIMPLSHARP_LIBRARY "App"\n#USER_SIMPLSHARP_LIBRARY "Other"\nDIGITAL_INPUT run;\n'

    def imports(order):
        closure = _program_library(("App", "Other"), (app, other), order, closure_from_assemblies)
        assert closure.resolve_type("Duplicate").assembly == "App.dll"
        emitted = translate_source(source, stem="Probe", simplsharp=closure).csharp
        return emitted.split("using Crestron.SimplSharp;\n", 1)[1].split("\n\n", 1)[0]

    assert imports({}) == "using App;\nusing Shared;\nusing Common;\nusing Other;"
    order = {}
    _program_library(("Seed",), (seed,), order, closure_from_assemblies)
    assert imports(order) == "using Common;\nusing Shared;\nusing App;\nusing Other;"
