from __future__ import annotations

from datetime import datetime, timezone

import pytest

from simpl_compiler.project_build import LockedProjectBuildError, SPlusHeaderRefusal
from simpl_compiler.splus import SPlusSignatureError
from simpl_compiler.splus_header import archive_header, build_header
from simplwin_project.ide_archive import ArchiveFile, with_headers


def _symbol(header: bytes) -> list[str]:
    lines = header.decode("ascii").split("\r\n")
    start = lines.index("  ObjTp=Symbol")
    return [line.strip() for line in lines[start:lines.index("[END]", start)]]


def _blocks(header: bytes, kind: str) -> list[list[str]]:
    text = header.decode("ascii")
    return [
        [line.strip() for line in block.split("\r\n") if line.strip() and line != "[END]"]
        for block in text.split("[BEGIN]\r\n")[1:]
        if block.startswith(f"  ObjTp={kind}\r\n")
    ]


SOURCE = """\
#SYMBOL_NAME "Room Logic"
#CATEGORY "46" "[Site]" // Custom
#DEFINE_CONSTANT #ZONES 3
#ENABLE_STACK_CHECKING
DIGITAL_INPUT Power, Zone_Select[#ZONES];
ANALOG_INPUT Level, _SKIP_, Source[2];
STRING_INPUT Command$[64], Names$[2][32];
DIGITAL_OUTPUT Ready;
STRING_OUTPUT Status$;
INTEGER_PARAMETER _SKIP_, Mode;
STRING_PARAMETER Room_ID[8];
#BEGIN_PARAMETER_PROPERTIES Mode
  propValidUnits = unitDecimal;
  propDefaultValue = 1d;
  propList = { 0d, "Off" }, { 1d, "On" };
#END_PARAMETER_PROPERTIES
/* WaitForInitializationComplete() in a comment uses nothing */
Function Main()
{
    WaitForInitializationComplete();
}
"""


def test_cues_expand_arrays_and_keep_the_last_one_expandable() -> None:
    symbol = _symbol(build_header(SOURCE, "Room Logic v1.0.usp"))

    assert symbol[:12] == [
        "ObjTp=Symbol",
        symbol[1],
        "Exclusions_CDS=5,6",
        "Inclusions_CDS=7",
        "Name=Room Logic",
        "SmplCName=Room Logic v1.0.usp",
        "Code=1",
        "SysRev5=4.000",
        "SMWRev=2.02.05",
        "InputCue1=Power",
        "InputSigType1=Digital",
        "InputCue2=Zone_Select[#]",
    ]
    assert [line for line in symbol if line.startswith("InputList2Cue")] == [
        "InputList2Cue1=Level",
        "InputList2Cue2=[~UNUSED~]",
        "InputList2Cue3=Source[1]",
        "InputList2Cue4=Source[2]",
        "InputList2Cue5=Command$",
        "InputList2Cue6=Names$[#]",
    ]
    for field in ("MinVariableInputs=2", "MaxVariableInputs=4", "MinVariableInputsList2=6",
                  "MaxVariableInputsList2=7", "SymbolTree=46", "UserSymTreeName=[Site]"):
        assert field in symbol


def test_parameters_name_list_values_and_skip_their_unused_handles() -> None:
    header = build_header(SOURCE, "Room Logic v1.0.usp")
    symbol = _symbol(header)

    assert [line for line in symbol if line.startswith(("ParamCue", "ParamSigType"))][:7] == [
        "ParamCue1=[Reference Name]",
        "ParamCue2=[~UNUSED~]",
        "ParamSigType2=Constant",
        "ParamCue3=Mode,0d,1d",
        "ParamSigType3=List",
        "ParamCue4=Room_ID",
        "ParamSigType4=String",
    ]
    assert [line for line in symbol if line.startswith(("Pp", "MPp"))] == ["Pp1=1", "Pp3=3", "Pp4=4", "MPp=4"]
    assert [block[1] for block in _blocks(header, "Dp")] == ["H=1", "H=3", "H=4"]
    assert _blocks(header, "Dp")[1][2:] == ["Tp=1", "HD=True", "DV=1d", "Sgn=0", "Lng=False", "NF=1", "NoS=True",
                                            "DNF=1", "VVS=2", "VN=2", "Val1=0d", "Lbl1=Off", "Val2=1d", "Lbl2=On"]


def test_revisions_are_the_highest_any_used_word_requires() -> None:
    base = '#SYMBOL_NAME "x"\nDIGITAL_INPUT a;\n'
    plain = _symbol(build_header(base, "x.usp"))
    waited = _symbol(build_header(base + "Function Main() { WaitForInitializationComplete(); }\n", "x.usp"))
    threaded = _symbol(build_header(base + "THREADSAFE PUSH a { }\n", "x.usp"))

    assert not [line for line in plain if line.startswith(("SysRev5", "SMWRev"))]
    assert "SysRev5=3.090" in waited and not [line for line in waited if line.startswith("SMWRev")]
    assert {"SysRev5=4.006", "SMWRev=3.00.00"} <= set(threaded)
    assert "Name=Logic v1" in _symbol(build_header("DIGITAL_INPUT a;\n", "Logic v1.usp"))


@pytest.mark.parametrize(
    "source,match",
    (
        ('#SYMBOL_NAME "x"\n#HELP "a\\b"\n', "backslash"),
        ('#SYMBOL_NAME "x"\n#CRESTRON_LIBRARY "y"\n', "CRESTRON_LIBRARY"),
        ('#SYMBOL_NAME "x"\nLONG_INTEGER n;\n', "LONG_INTEGER"),
        ('#SYMBOL_NAME "x"\n#CATEGORY "abc"\n', "CATEGORY"),
        ('#SYMBOL_NAME "x"\nSIGNED_INTEGER_PARAMETER p;\n', "SIGNED_INTEGER_PARAMETER"),
        ('#SYMBOL_NAME "x"\n#USER_SIMPLSHARP_LIBRARY "Lib"\n', "not supplied"),
        ('#SYMBOL_NAME "x"\nINTEGER_PARAMETER p;\n#BEGIN_PARAMETER_PROPERTIES p\n propNotes = 1;\n'
         "#END_PARAMETER_PROPERTIES\n", "not supported"),
    ),
)
def test_unproven_header_inputs_are_refused(source: str, match: str) -> None:
    with pytest.raises(SPlusSignatureError, match=match):
        build_header(source, "x.usp")


def test_a_single_target_determines_the_header_pins_and_libraries() -> None:
    source = ('#SYMBOL_NAME "x"\n#IF_SERIES4\n#USER_SIMPLSHARP_LIBRARY "Desktop"\n'
              'DIGITAL_INPUT four;\n#ELSE\nDIGITAL_INPUT three;\n#ENDIF\n')
    third = archive_header(source.encode(), "x.usp", series=3, containers={})
    assert b"three" in third and b"Desktop" not in third and b"four" not in third
    with pytest.raises(SPlusSignatureError, match="Desktop.clz"):
        archive_header(source.encode(), "x.usp", series=4, containers={})
    with pytest.raises(SPlusSignatureError, match="single target"):
        build_header(source, "x.usp", targets={3, 4})


def test_only_proven_targets_are_written() -> None:
    source = '#SYMBOL_NAME "x"\nDIGITAL_INPUT a;\n'
    assert "Inclusions_CDS=6,7" in _symbol(build_header(source, "x.usp", targets={3, 4}))
    third = archive_header(source.encode(), "x.usp", series=3, containers={})
    assert "Inclusions_CDS=6" in _symbol(third)
    assert "Exclusions_CDS=5,7" in _symbol(third)
    with pytest.raises(SPlusSignatureError, match="target series"):
        build_header(source, "x.usp", targets={2})
    with pytest.raises(SPlusSignatureError, match="series is not known"):
        archive_header(source.encode(), "x.usp", series=None, containers={})


def _hd(header: bytes) -> bytes:
    start = header.index(b"[BEGIN]\r\n  ObjTp=Hd\r\n")
    return header[start:header.index(b"[END]\r\n", start) + 7]


def _comment(*lines: str) -> bytes:
    return b"[BEGIN]\r\n  ObjTp=Hd\r\n" + b"".join(f"  Cmn{i}={line}\r\n".encode() for i, line in
                                                     enumerate(lines, start=1)) + b"[END]\r\n"


def _help(*lines: str) -> str:
    return "#HELP_BEGIN\r\n" + "".join(line + "\r\n" for line in lines) + "#HELP_END\r\nDIGITAL_INPUT a;\r\n"


@pytest.mark.parametrize(
    "lines,expected",
    (
        (["v1.0", "- Notes"], ["v1.0\\\\- Notes"]),
        (["a" * 63 + " " + "b" * 5], ["a" * 63 + "||1", "b" * 5]),
        (["a" * 62 + " " + "b" * 5], ["a" * 62 + " " + "b" * 5]),
        (["a" * 63 + "-b", "c"], ["a" * 63 + "-", "b\\\\c"]),
        (["a" * 64 + ".b:c"], ["a" * 64 + ".", "b:c"]),
        (["a" * 63 + "\tb"], ["a" * 63 + "\t", "b"]),
        (["a" * 63, "b"], ["a" * 63 + "\\\\", "b"]),
        (["a" * 63 + ",;*)'!/(b"], ["a" * 63 + ",;*)'!/(b"]),
        (["*" * 100], ["*" * 81, "*" * 19]),
        (["a" * 63 + " " * 100 + "b"], ["a" * 63 + "||1", "||p", "||Sb"]),
        (["      Six", "Four    "], ["||6Six\\\\Four||4"]),
        (["Path C:\\dir a||3 | b"], ["Path C:\\dir a||3 | b"]),
        (["a" * 63 + "\\" + "b" * 30], ["a" * 63 + "\\" + "b" * 17, "b" * 13]),
        (["a" * 63 + "|" + "b" * 30], ["a" * 63 + "|" + "b" * 17, "b" * 13]),
        (["", "", "Alpha", "", ""], ["Alpha\\\\\\\\"]),
        ([""], []),
        ([], []),
    ),
)
def test_help_text_is_the_comment_field_cut_after_a_break_from_the_64th_character(lines, expected) -> None:
    assert _hd(build_header(_help(*lines), "x.usp")) == _comment(*expected)


@pytest.mark.parametrize(
    "source,expected",
    (
        ("#HELP_BEGIN Alpha\r\nBeta\r\n#HELP_END\r\n", ["||1Alpha\\\\Beta"]),
        ("   #help_begin\r\nAlpha\r\nBeta #HELP_END\r\n", ["Alpha"]),
        ("#HELP_BEGIN\r\nAlpha\r\n#HELP_END trailing words\r\n", ["Alpha"]),
        ("#HELP_BEGIN\r\nAlpha\nBeta\r\n#HELP_END\r\n", ["AlphaBeta"]),
        ("#HELP_BEGIN\nAlpha\nBeta\n#HELP_END\r\n", []),
        ("#HELP_BEGIN\r\nAlpha // and \"/*\r\n#HELP_END\r\n", ["Alpha // and \"/*"]),
        ("#HELP_BEGIN   \r\nAlpha\r\n#HELP_END\r\n", ["||3\\\\Alpha"]),
        ("#HELP_BEGIN\r\n\r\nOne\r\n\r\n#HELP_END\r\n#HELP_BEGIN\r\n\r\nTwo\r\n#HELP_END\r\n", ["One" + "\\\\" * 4 + "Two"]),
        ('#HELP "One"\r\n#HELP_BEGIN\r\nTwo\r\n#HELP_END\r\n', ["One\\\\\\\\Two"]),
        ('#HELP_BEGIN\r\nOne\r\n#HELP_END\r\n#HELP "Two"\r\n', ["One\\\\Two"]),
        ('#HELP ""\r\n#HELP "x"\r\n', ["x"]),
    ),
)
def test_help_text_is_read_by_carriage_return(source: str, expected: list[str]) -> None:
    assert _hd(build_header(source + "DIGITAL_INPUT a;\r\n", "x.usp")) == _comment(*expected)


@pytest.mark.parametrize(
    "source,match",
    (
        ("#HELP_BEGIN\r\nAlpha\r\n#HELP_END\nDIGITAL_INPUT a;\r\n", "line feed without a carriage return"),
        ("#HELP_BEGIN\r\nAlpha\rBeta\r\n#HELP_END\r\n", "lone carriage return"),
        ("#HELP_END\r\n", "without its beginning"),
    ),
)
def test_help_forms_not_established_are_refused(source: str, match: str) -> None:
    with pytest.raises(SPlusSignatureError, match=match):
        build_header(source, "x.usp")


@pytest.mark.parametrize(
    "lines,tree",
    (
        (['#CATEGORY "24"'], b"  SymbolTree=24\r\n  Hint="),
        (['#CATEGORY "59"'], b"  SymbolTree=59\r\n  Hint="),
        (['#CATEGORY "60"'], b"  SymbolTree=32\r\n  Hint="),
        (['#CATEGORY "1000"'], b"  SymbolTree=32\r\n  Hint="),
        (['#CATEGORY ""'], b"  SymbolTree=32\r\n  Hint="),
        (['#CATEGORY "46"'], b"  SymbolTree=46\r\n  UserSymTreeName=<unnamed>\r\n  Hint="),
        (['#CATEGORY "46" "Site"'], b"  SymbolTree=46\r\n  UserSymTreeName=Site\r\n  Hint="),
        (['#CATEGORY "46" "Site"', '#CATEGORY "8"'], b"  SymbolTree=8\r\n  Hint="),
    ),
)
def test_category_files_the_symbol_and_the_last_directive_wins(lines: list[str], tree: bytes) -> None:
    assert tree in build_header("\r\n".join(lines) + "\r\nDIGITAL_INPUT a;\r\n", "x.usp")


@pytest.mark.parametrize(
    "line,match",
    (
        ('#CATEGORY "10" "Named"', "only category 46"),
        ('#CATEGORY "46" ""', "empty category"),
        ('#CATEGORY "-1"', "not a number"),
        ("#CATEGORY 8", "quoted number"),
        ('#CATEGORY "1001"', "not supported"),
        ('#CATEGORY "08"', "not supported"),
    ),
)
def test_category_forms_the_compiler_rejects_or_that_are_unknown_are_refused(line: str, match: str) -> None:
    with pytest.raises(SPlusSignatureError, match=match):
        build_header(line + "\r\nDIGITAL_INPUT a;\r\n", "x.usp")


def _dp(header: bytes, handle: int) -> bytes:
    start = header.index(f"[BEGIN]\r\n  ObjTp=Dp\r\n  H={handle}\r\n".encode())
    return header[start:header.index(b"[END]\r\n", start) + 7]


def _lines(*lines: str) -> bytes:
    return "".join(f"  {line}\r\n" for line in lines).encode()


def test_property_blocks_merge_and_units_keep_their_own_order() -> None:
    header = build_header(
        "INTEGER_PARAMETER p, q;\r\n"
        "#BEGIN_PARAMETER_PROPERTIES p, q\r\n propValidUnits = unitTicks|unitHex|unitDecimal|unitTime;\r\n"
        " propBounds = 0d, 10d;\r\n#END_PARAMETER_PROPERTIES\r\n"
        "#BEGIN_PARAMETER_PROPERTIES q\r\n propDefaultValue = 3d;\r\n#END_PARAMETER_PROPERTIES\r\n", "x.usp")

    assert _lines("ParamCue3=q", "ParamSigType3=Constant|Time|HexAddress|Constant") in header
    assert _dp(header, 3) == b"[BEGIN]\r\n" + _lines(
        "ObjTp=Dp", "H=3", "Tp=1", "HD=True", "DV=3d", "Sgn=0", "Lng=False", "NF=51", "NoS=True", "DNF=1", "VVS=1",
        "LR=0d", "HR=10d") + b"[END]\r\n"
    later = build_header("INTEGER_PARAMETER p;\r\n#BEGIN_PARAMETER_PROPERTIES p\r\n propDefaultValue = 1d;\r\n"
                         "#END_PARAMETER_PROPERTIES\r\n#BEGIN_PARAMETER_PROPERTIES p\r\n propDefaultValue = 2d;\r\n"
                         "#END_PARAMETER_PROPERTIES\r\n", "x.usp")
    assert _lines("HD=True", "DV=2d") in _dp(later, 2)
    with pytest.raises(SPlusSignatureError, match="propDefaultValue before propBounds"):
        build_header("INTEGER_PARAMETER p;\r\n#BEGIN_PARAMETER_PROPERTIES p\r\n propDefaultValue = 1d;\r\n"
                     " propBounds = 0d, 5d;\r\n#END_PARAMETER_PROPERTIES\r\n", "x.usp")


def test_time_values_are_written_with_a_lower_case_suffix() -> None:
    header = build_header("LONG_INTEGER_PARAMETER t;\r\n#BEGIN_PARAMETER_PROPERTIES t\r\n propValidUnits = unitTime;\r\n"
                          " propDefaultValue = 1800S;\r\n#END_PARAMETER_PROPERTIES\r\n", "x.usp")

    assert _dp(header, 2) == b"[BEGIN]\r\n" + _lines(
        "ObjTp=Dp", "H=2", "Tp=1", "HD=True", "DV=1800s", "Sgn=0", "Lng=True", "NF=16", "NoS=True", "DNF=16",
        "VVS=0") + b"[END]\r\n"


def test_string_parameters_take_a_list_and_skip_like_integers() -> None:
    header = build_header(
        'INTEGER_PARAMETER p;\r\nSTRING_PARAMETER _SKIP_, s[16], _SKIP_;\r\n#BEGIN_PARAMETER_PROPERTIES s\r\n'
        ' propValidUnits = unitString;\r\n propDefaultValue = "two";\r\n'
        ' propList = { "one" , "One" } , { "two" , "Two" };\r\n#END_PARAMETER_PROPERTIES\r\n', "x.usp")

    assert _lines("ParamCue3=[~UNUSED~]", "ParamSigType3=Constant", "ParamCue4=s,one,two", "ParamSigType4=List",
                  "ParamCue5=[~UNUSED~]", "ParamSigType5=Constant") in header
    assert _lines("MinVariableParams=4", "MaxVariableParams=4") in header
    assert _lines("Pp1=1", "Pp2=2", "Pp4=4", "MPp=4") in header
    assert _dp(header, 4) == b"[BEGIN]\r\n" + _lines(
        "ObjTp=Dp", "H=4", "Tp=1", "HD=True", "DV=two", "NoS=False", "VVS=2", "VN=2", "Val1=one", "Lbl1=One",
        "Val2=two", "Lbl2=Two") + b"[END]\r\n"


def test_a_last_array_with_a_fewest_count_sets_its_list_minimum() -> None:
    header = build_header("STRING_OUTPUT _SKIP_, tx$, names$[29,29];\r\n", "x.usp")

    assert _lines("OutputList2Cue1=[~UNUSED~]", "OutputList2SigType1=Serial", "OutputList2Cue2=tx$",
                  "OutputList2SigType2=Serial", "OutputList2Cue3=names$[#]", "OutputList2SigType3=Serial") in header
    assert _lines("MinVariableOutputsList2=31", "MaxVariableOutputsList2=31") in header


def test_parameter_text_is_one_key_per_line_after_the_short_description() -> None:
    header = build_header(
        "INTEGER_PARAMETER p, q;\r\n#BEGIN_PARAMETER_PROPERTIES p, q\r\n"
        "   #BEGIN_PROP_NOTES\r\nNote one\r\n   #END_PROP_NOTES\r\n"
        "   #BEGIN_PROP_FULL_DESCRIPTION  \r\n\r\n  \"Quoted\" text, ' // kept \r\n\r\n   #END_PROP_FULL_DESCRIPTION\r\n"
        '   propShortDescription = "Short";\r\n#END_PARAMETER_PROPERTIES\r\n'
        "#BEGIN_PARAMETER_PROPERTIES q\r\n   #BEGIN_PROP_FULL_DESCRIPTION One line\r\n"
        "   #END_PROP_FULL_DESCRIPTION\r\n#END_PARAMETER_PROPERTIES\r\n", "x.usp")

    assert _dp(header, 2) == b"[BEGIN]\r\n" + _lines(
        "ObjTp=Dp", "H=2", "Tp=1", "SD=Short", "FD1=  \\\\", "FD2=\\\\", "FD3=  \"Quoted\" text, ' // kept \\\\", "FD4=",
        "Nt=Note one", "HD=False", "Sgn=0", "Lng=False", "NF=63", "NoS=True", "DNF=1", "VVS=0") + b"[END]\r\n"
    assert _lines("SD=Short", "FD= One line", "Nt=Note one") in _dp(header, 3)


def test_an_include_path_is_carried_in_the_header_block() -> None:
    header = build_header('#INCLUDEPATH "C:\\Lib"\r\nDIGITAL_INPUT a;\r\n', "x.usp")

    assert _hd(header) == b"[BEGIN]\r\n  ObjTp=Hd\r\n  IncludePath1=C:\\Lib\r\n[END]\r\n"


def test_module_text_that_does_not_end_a_statement_is_refused() -> None:
    with pytest.raises(SPlusSignatureError, match="ends inside a statement"):
        build_header('#SYMBOL_NAME "Test Module"\r\nmore\r\n', "x.usp")


WHEN = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _item(name: str, data: bytes, **properties) -> ArchiveFile:
    return ArchiveFile(name, data, WHEN, **properties)


def test_archive_carries_a_generated_header_ahead_of_its_source() -> None:
    source = b'#SYMBOL_NAME "Logic"\r\nDIGITAL_INPUT a;\r\n'
    existing = _item("Kept.ush", b"stock header")
    listed_again = _item("Logic v1.usp", source)
    items = [_item("Logic v1.usp", source), _item("Kept.usp", b"#bad", in_manifest=False), existing, listed_again]

    result = with_headers(items, 4, WHEN, 0x20)

    assert [(item.name, item.in_manifest) for item in result] == [
        ("Logic v1.ush", True), ("Logic v1.usp", False), ("Kept.usp", False), ("Kept.ush", True), ("Logic v1.usp", True)
    ]
    assert result[0].data == build_header(source.decode(), "Logic v1.usp")
    assert result[3] is existing and result[4] is listed_again


def test_archive_names_every_module_whose_header_cannot_be_written() -> None:
    items = [_item("Help.usp", b'#SYMBOL_NAME "h"\r\n#CATEGORY "abc"\r\n'),
             _item("Fine.usp", b'#SYMBOL_NAME "f"\r\n'),
             _item("Lib.usp", b'#SYMBOL_NAME "l"\r\n#USER_SIMPLSHARP_LIBRARY "Missing"\r\n')]

    with pytest.raises(SPlusHeaderRefusal, match=r"Help\.usp \(#CATEGORY.*Lib\.usp \(SIMPL# library Missing\.clz") as refused:
        with_headers(items, 4, WHEN, 0x20)
    assert isinstance(refused.value, LockedProjectBuildError)
    assert refused.value.code == "SPLUS-HEADER-UNWRITABLE"
    assert list(refused.value.modules) == ["Help.usp", "Lib.usp"]
    with pytest.raises(SPlusHeaderRefusal, match=r"Fine\.usp \(the program's SIMPL\+ target series is not known\)"):
        with_headers(items[1:2], None, WHEN, 0x20)


def test_a_library_a_generated_module_lists_by_its_source_name_takes_the_header_symbol_name(monkeypatch) -> None:
    import simpl_compiler.splus_header as splus_header

    header = b"[BEGIN]\r\n  ObjTp=Symbol\r\n  Name=Logic Symbol\r\n  clz1=Lib\r\n[END]\r\n"
    monkeypatch.setattr(splus_header, "archive_header", lambda *_args, **_options: header)
    items = [_item("Logic v1.usp", b"source"), _item("Lib.clz", b"library", module="Logic v1"),
             _item("Lib.clz", b"library", module="Logic v1.ush"), _item("Lib.clz", b"library")]

    result = with_headers(items, 4, WHEN, 0x20)

    assert [(item.name, item.module) for item in result] == [
        ("Logic v1.ush", ""), ("Logic v1.usp", ""), ("Lib.clz", "Logic Symbol"), ("Lib.clz", "Logic v1.ush"), ("Lib.clz", "")
    ]
