"""Source libraries have their own module scope and pass the caller through nested calls."""

import pytest

from simpl_compiler import splus_source
from simpl_compiler.splus_header import archive_header
from simpl_compiler.splus_translate import SPlusTranslateError, translate_source
from simpl_compiler.table_route.flatten import ModuleFinder


USE = '#USER_LIBRARY "MathLib"\n'
PINS = "DIGITAL_INPUT pushButton;\nANALOG_OUTPUT level;\n"
CALL = PINS + "PUSH pushButton { level=Twice(7); }\n"
HELPER = b"INTEGER_FUNCTION Twice(INTEGER n) { RETURN(n*2); }\n"


def _translate(source=USE + CALL, library=HELPER, *, series=4, **files):
    return translate_source(source, stem="MainModule", series=(series,), source_libraries={"MathLib.usl": library, **files})


@pytest.mark.parametrize("series", [3, 4])
def test_the_header_lists_first_use_but_a_nested_function_is_built_before_its_caller(series):
    source = USE + USE + CALL
    files = {
        "MathLib.usl": b'#USER_LIBRARY "Scale"\nINTEGER_FUNCTION Twice(INTEGER n) { RETURN(Gain(n)); }',
        "Scale.usl": HELPER.replace(b"Twice", b"Gain"),
        "Unused.usl": b"invalid",
    }
    result = translate_source(source, stem="Volume", series=(series,), source_libraries=files)
    assert list(result.source_libraries) == ["Scale.usl", "MathLib.usl"]
    assert "UserModuleClass_SCALE.GAIN( __context__, __caller__," in result.source_libraries["MathLib.usl"]
    assert "UserModuleClass_MATHLIB.TWICE( __context__, this," in result.csharp
    assert "UserModule_SCALE" not in result.csharp
    header = archive_header(source.encode(), "Volume.usp", series=series, containers={}, source_libraries=files)
    assert [row.strip() for row in header.splitlines() if b"Usl" in row] == [b"Usl1=MathLib.usl", b"Usl2=Scale.usl"]


@pytest.mark.parametrize("series", [3, 4])
def test_only_the_active_branch_can_import_constants_and_functions(series):
    source = ('/*\n#USER_LIBRARY "Absent"\n*/\n#HELP_BEGIN\n#USER_LIBRARY "Text"\n#HELP_END\n'
              '#IF_SERIES3\n#USER_LIBRARY "mathlib"\n#ELSE\n#USER_LIBRARY "Other"\n#ENDIF\n'
              '#IF_DEFINED WIDTH\n' + CALL.replace("Twice(7)", "Twice(WIDTH)") + "#ENDIF\n")
    result = _translate(source, b"#DEFINE_CONSTANT WIDTH 3\n" + HELPER, series=series,
                        **{"Other.usl": b"#DEFINE_CONSTANT WIDTH 4\n" + HELPER})
    assert list(result.source_libraries) == ["MathLib.usl" if series == 3 else "Other.usl"]
    assert f"(ushort)( {series} )" in result.csharp


def test_importing_a_function_does_not_import_its_dependencies_or_caller_variables():
    inner = {"Scale.usl": b"#DEFINE_CONSTANT GAIN 3\n" + HELPER}
    for use in ["Twice(7)", "GAIN"]:
        with pytest.raises(SPlusTranslateError, match="Twice|GAIN"):
            _translate(USE + CALL.replace("Twice(7)", use), b'#USER_LIBRARY "Scale"\n', **inner)
    with pytest.raises(SPlusTranslateError, match="undeclared identifier"):
        _translate(library=HELPER.replace(b"n*2", b"level"))


def test_a_later_direct_import_supplies_both_the_function_and_the_constant():
    result = _translate(USE + '#USER_LIBRARY "Other"\n' + CALL.replace("Twice(7)", "Twice(SIZE)"),
                        b"#DEFINE_CONSTANT SIZE 5\n" + HELPER, **{"Other.usl": b"#DEFINE_CONSTANT SIZE 6\n" + HELPER})
    assert "UserModuleClass_OTHER.TWICE( __context__, this, (ushort)( 6 )" in result.csharp


def test_library_runtime_operations_and_reference_arguments_use_the_calling_module():
    library = b"""#ENCODING_INHERIT_FROM_PROGRAM
FUNCTION ChangeIt(BYREF INTEGER n) {
    STRING part[32];
    MakeString(part, "%s", GetSymbolInstanceName());
    SetString("x",1,part);
    n=Byte(part,1) % 3;
}"""
    result = _translate(USE + PINS + "INTEGER sample;\nPUSH pushButton { ChangeIt(sample); }", library)
    code = result.source_libraries["MathLib.usl"]
    for method in ("MakeString", "Byte", "Mod", "SetString", "GetSymbolInstanceName", "InheritedStringEncoding"):
        assert "__caller__." + method in code
    assert "ref  SAMPLE" in result.csharp
    assert "SourceCodeLine" not in code


def test_shifts_before_rotation_use_the_wide_runtime_operation():
    result = _translate(library=HELPER.replace(b"n*2", b"((n+1)>>1){{4"))
    assert "RotateLeftLong" in result.source_libraries["MathLib.usl"]


@pytest.mark.parametrize(("source", "library", "code"), [
    ('#USER_LIBRARY "Absent"\n', HELPER, 1701),
    ('#CRESTRON_LIBRARY "MathLib"\n', HELPER, 1702),
    ('#USER_LIBRARY ""\n', HELPER, 1707),
    ('#USER_LIBRARY MathLib\n', HELPER, 1608),
    ('#USER_LIBRARY "MathLib";\n', HELPER, 1100),
    (USE, b"INTEGER counter;\n" + HELPER, 1308),
    (USE, b"DIGITAL_INPUT signal;\n" + HELPER, 1308),
    (USE, b"#DEFINE_CONSTANT SIZE 2+2\n" + HELPER, 1100),
    (USE, HELPER.replace(b"n*2", b"n S/ 2"), 1100),
    (USE, b'STRING_FUNCTION Text(STRING arg){RETURN(arg+"!");}', 1002),
    (USE + "INTEGER Twice;\n", HELPER, 1000),
    (USE + "INTEGER SIZE;\n", b"#DEFINE_CONSTANT SIZE 3\n" + HELPER, 1000),
    (USE + "#DEFINE_CONSTANT SIZE 2\n", b"#DEFINE_CONSTANT SIZE 3\n" + HELPER, 1000),
])
def test_source_library_diagnostics(source, library, code):
    with pytest.raises(SPlusTranslateError) as caught:
        _translate(source + PINS, library, **{"MathLib.csl": HELPER})
    assert caught.value.vendor_code == code


def test_unsafe_ambiguous_and_circular_names_never_select_a_file(tmp_path):
    for name in ("../MathLib", "C:\\MathLib", "data:stream", "CON", "MathLib "):
        with pytest.raises(SPlusTranslateError, match="plain"):
            _translate(f'#USER_LIBRARY "{name}"\n' + CALL)
    with pytest.raises(SPlusTranslateError, match="ambiguous"):
        _translate(**{"MATHLIB.usl": HELPER})
    with pytest.raises(SPlusTranslateError, match="circular"):
        _translate(library=b'#USER_LIBRARY "Sub"\n', **{"Sub.usl": USE.encode()})
    other = tmp_path / "other"
    other.mkdir()
    for directory in (tmp_path, other):
        (directory / "MathLib.usl").write_bytes(HELPER)
    with pytest.raises(SPlusTranslateError, match="ambiguous"):
        ModuleFinder([tmp_path, other], series=4).source_library("MathLib.usl")


@pytest.mark.parametrize("limit", ["MAX_DEPTH", "MAX_FILES", "MAX_TOTAL_BYTES", "MAX_SOURCE_BYTES"])
def test_resolution_is_bounded(monkeypatch, limit):
    monkeypatch.setattr(splus_source, limit, 1)
    with pytest.raises(SPlusTranslateError, match="limit"):
        _translate(library=b'#USER_LIBRARY "Sub"\n', **{"Sub.usl": HELPER})
