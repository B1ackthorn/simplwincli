"""Derive target-4.06 interface headers using the highest revision required by any source language word."""

from __future__ import annotations

from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import zipfile

from . import splus_source
from .splus import SPLUS_COMPILER_STAMP, SPlusSignatureError, compiled_stem
from .splus_translate import SPlusTranslateError, active_source


# Symbols the stock compiler excludes and control-system families it includes, per set of target series.
_EXCLUSIONS_4 = (
    "1,19,20,21,88,89,167,168,179,213,214,215,216,217,225,226,248,249,266,267,310,362,378,380,405,407,408,"
    "409,478,522,537,554,586,590,611,624,718,756,767,830,841,842,854,883,955,1032,1062,1079,1128,1129,1134,"
    "1140,1157,1158,1195,1199,1220,1221,1222,1223,1299,1348,1349,1439,1472,1473,1499,1746,1766,1803,1975,"
    "2229,2354,2514,2523,2532,2567,2574,2590,2651,2655,2706,2707,2817,2886,2938,2947,3181,3197,3233,3235,"
    "3236,3427,3454,3567,3568,3601,3602,3680,3682,3706,3708,3710,3735,3736,3816,3888,3902,3903,3912,3918,"
    "3925,3926,4176,4193,4206,4207,4308,4476,4591,4769,5360,5388,5420,5455,5497,5699,5813,5919,6150,6161,"
)
_EXCLUSIONS_34 = (
    "1,19,20,21,88,89,167,168,179,213,214,215,216,217,225,226,248,249,266,267,310,362,378,380,405,407,408,"
    "409,478,522,537,554,586,590,611,624,718,756,767,830,841,842,854,883,955,1032,1062,1079,1128,1129,1134,"
    "1140,1157,1158,1195,1199,1220,1221,1222,1223,1299,1348,1349,1439,1472,1473,1499,1746,1803,1975,2229,"
    "2354,2514,2523,2532,2706,2707,3235,3236,3427,3454,3567,3568,3601,3602,3708,3902,3903,3912,3918,3925,"
    "3926,4206,4207,"
)
_EXCLUSIONS_234 = "1,19,20,21,88,89,167,168,179,213,214,215,216,217,225,226,248,249,266,267,310,718,756,854,"
TARGETS = {
    frozenset({3}): (_EXCLUSIONS_34 + "6089,6101,6114,6136,6343,6356,6357,6423,8939,8943,17537,17561,17569,17579,", "5,7", "6"),
    frozenset({4}): (_EXCLUSIONS_4, "5,6", "7"),
    frozenset({3, 4}): (_EXCLUSIONS_34, "5", "6,7"),
    frozenset({2, 3, 4}): (_EXCLUSIONS_234, "", "5,6,7"),
}
DEFAULT_TARGET = frozenset({4})

# The SysRev5 and SMWRev revisions each language word requires; None when it depends on where the word is used.
_REVISIONS = {
    ("", "2.02.00"): "SPLUS_EXCEPTION_OUT_OF_RANGE SPLUS_EXCEPTION_UNKNOWN",
    ("", "3.00.00"): (
        "#ENCODING_ASCII #ENCODING_INHERIT_FROM_PARENT #ENCODING_INHERIT_FROM_PROGRAM #ENCODING_UTF16 "
        "#IF_SERIES2 #IF_SERIES3 ASCII catch DelegateProperty ENCODING_ASCII ENCODING_INHERIT ENCODING_UTF16 "
        "FileDeleteShared FileOpenShared FindFirstShared GetEncoding INHERIT SetEncoding ToASCII ToUTF16 try "
        "UTF16"
    ),
    ("", "4.04.01"): "GatherAsync GatherAsyncByLength GatherEventHandler RearmGatherAsync RemoveGatherAsync",
    ("", "4.05.05"): "GatherByLengthWithDest GatherWithDest",
    ("", "4.14.00"): "#IF_SERIES4",
    ("1.014", "2.02.00"): (
        "_O_APPEND _O_BINARY _O_CREAT _O_EXCL _O_RDONLY _O_RDWR _O_TEXT _O_TRUNC _O_WRONLY _TYPEDEF_DLLCLASS_ "
        "_TYPEDEF_STRUCT_ ADIRENT AHIDDEN ARCHIVE ARDONLY ASYSTEM AVOLUME CLASS CLASSREF EACCES EBADF EEXIST "
        "EMFILE ENOENT FILE_ACCES FILE_BAD_USER FILE_BADFILE FILE_BINERR FILE_CORRUPT FILE_EXIST FILE_INFO "
        "FILE_INTERNAL FILE_INVENC FILE_INVNAME FILE_INVPARCMB FILE_INVPARM FILE_IO_ERROR FILE_LONGPATH "
        "FILE_MAXFILE_SIZE FILE_NEWER_VERSION FILE_NO_BLOCK FILE_NO_DISK FILE_NO_DROBJ FILE_NO_FINODE "
        "FILE_NO_MEMORY FILE_NOEMPTY FILE_NOFILE FILE_NOSPC FILE_NVALFP FILE_PEMFILE FILE_SHARE "
        "FILE_TYPEUNSUPP FILE_UNAUTH NAMESPACE SEEK_CUR SEEK_END SEEK_SET STRUCTURE"
    ),
    ("1.014", None): "LONG_INTEGER LONG_INTEGER_FUNCTION",
    ("1.019", ""): (
        "ReadInteger ReadIntegerArray ReadLongInteger ReadLongIntegerArray ReadSignedInteger "
        "ReadSignedIntegerArray ReadSignedLongInteger ReadSignedLongIntegerArray ReadString ReadStringArray "
        "ReadStructure SIGNED_INTEGER SIGNED_INTEGER_FUNCTION WriteInteger WriteIntegerArray WriteLongInteger "
        "WriteLongIntegerArray WriteSignedInteger WriteSignedIntegerArray WriteSignedLongInteger "
        "WriteSignedLongIntegerArray WriteString WriteStringArray WriteStructure"
    ),
    ("1.019", None): "SIGNED_LONG_INTEGER SIGNED_LONG_INTEGER_FUNCTION",
    ("2.005", "2.02.00"): (
        "SMTP_ERROR_AUTH_LOGIN_UNSUPPORTED SMTP_ERROR_AUTHENTICATION SMTP_ERROR_CONNECT SMTP_ERROR_FATAL "
        "SMTP_ERROR_ILLEGAL_CMD SMTP_ERROR_NU_BUFFERS SMTP_ERROR_NU_CONNECT SMTP_ERROR_RECV SMTP_ERROR_SEND "
        "SMTP_FAILURE_ATTACHMENT_OPEN SMTP_FAILURE_CC_RCPT_COMMAND SMTP_FAILURE_DATA_COMMAND "
        "SMTP_FAILURE_MAIL_COMMAND SMTP_FAILURE_TO_RCPT_COMMAND SMTP_OK unitCharacter unitDecimal unitHex "
        "unitPercent unitString unitTicks unitTime"
    ),
    ("2.005", ""): "SendMail",
    ("3.030", ""): "CheckForNVRAMDisk GenerateUserError GenerateUserNotice GenerateUserWarning SendCresnetPacket",
    ("3.080", ""): "SendMailWithAttachments",
    ("3.083", "2.02.05"): "#ENABLE_STACK_CHECKING #LARGE_STACK #STACK_SIZE",
    ("3.090", ""): "WaitForInitializationComplete",
    ("3.137", ""): (
        "CompareStrings CompareStringsNoCase FindNoCase HextoI HextoL HextoSI HextoSL HighWord LowerChar "
        "LowWord ReverseFindNoCase SetByte UpperChar"
    ),
    ("3.154", "3.00.00"): (
        "GetExceptionCode GetExceptionMessage GetModelNumber GetProgramNumber GetSeries MakeProgramFilename"
    ),
    ("3.154", ""): (
        "GatherByLength GetDst GetGmtOffset GetSymbolInstanceName GetSymbolReferenceName RemoveByLength "
        "SetGmtOffset"
    ),
    ("4.000", "2.02.00"): "RAMP_INFO TCP_CLIENT TCP_SERVER UDP_SOCKET",
    ("4.000", "4.04.01"): "GatherEventArgs",
    ("4.000", ""): (
        "#DYNAMIC_INITIALSIZE #ENABLE_DYNAMIC #MAX_INTERNAL_BUFFER_SIZE CEvent CMutex CompareRampsByAttribute "
        "CompareRampsById CreateRamp DYNAMIC EventArgs GetRampInfo InitializeRampInfo InitializeRampInfoArray "
        "INTEGER_PARAMETER IsRamping LONG_INTEGER_PARAMETER ResizeArray ResizeString ResizeStructureArray "
        "SIGNED_INTEGER_PARAMETER SIGNED_LONG_INTEGER_PARAMETER SocketCONNECT SocketConnectClient "
        "SocketDISCONNECT SocketDisconnectClient SocketGetAddressAsRequested SocketGetPortNumber "
        "SocketGetRemoteIPAddress SocketGetSenderIPAddress SocketGetStatus SocketIsBroadcast "
        "SocketIsMulticast SocketRECEIVE SocketSend SocketServerStartListen SocketServerStopListen "
        "SocketSTATUS SocketUDP_Disable SocketUDP_Enable StopRamp STRING_PARAMETER"
    ),
    ("4.001", ""): "SendMailAdvance",
    ("4.006", "3.00.00"): "THREADSAFE",
}
REVISIONS = {
    word.casefold(): revisions for revisions, words in _REVISIONS.items() for word in words.split()
}

_IO = {
    "digital_input": ("Input", "Digital"),
    "digital_output": ("Output", "Digital"),
    "analog_input": ("InputList2", "Analog"),
    "string_input": ("InputList2", "Serial"),
    "buffer_input": ("InputList2", "Serial"),
    "analog_output": ("OutputList2", "Analog"),
    "string_output": ("OutputList2", "Serial"),
}
_PARAMETERS = {"integer_parameter": False, "long_integer_parameter": True, "string_parameter": None}
_LISTS = ("Input", "Output", "InputList2", "OutputList2")
_MAXIMA = {
    "Input": "VariableInputs",
    "InputList2": "VariableInputsList2",
    "Output": "VariableOutputs",
    "OutputList2": "VariableOutputsList2",
}
#: Each unit's flag and the name it gives a parameter's signal type.
_UNITS = {
    "unitdecimal": (1, "Constant"),
    "unithex": (2, "HexAddress"),
    "unitpercent": (4, "Percent"),
    "unittime": (16, "Time"),
    "unitticks": (32, "Constant"),
}
_ALL_UNITS = 63
#: A parameter's signal type names its units in this order, whatever order the source lists them in.
_UNIT_ORDER = (1, 16, 2, 4, 32)
_UNUSED = "[~UNUSED~]"
#: #CATEGORY numbers the compiler files as written; it files an empty one, and those up to the last, under 32.
_CATEGORY_KEPT = 59
_CATEGORY_LAST = 1000
_ENCODINGS = {
    "encoding_ascii": 0,
    "encoding_utf16": 1,
    "encoding_inherit_from_program": 2,
    "encoding_inherit_from_parent": 3,
}
#: Directives whose only effect on the header is the revision their word requires.
_PLAIN_DIRECTIVES = frozenset(
    {
        "default_volatile",
        "default_nonvolatile",
        "enable_dynamic",
        "enable_stack_checking",
        "enable_trace",
        "print_to_trace",
        "define_constant",
        "if_defined",
        "if_not_defined",
        "if_series2",
        "if_series3",
        "if_series4",
        "endif",
        "else",
    }
)
#: Parameter text blocks: their end directive and the key that carries them, in the order a block writes them.
_TEXT_BLOCKS = {"begin_prop_full_description": ("#END_PROP_FULL_DESCRIPTION", "FD"),
                "begin_prop_notes": ("#END_PROP_NOTES", "Nt")}
_TEXT_BEGIN = re.compile(r"[ \t]*#(BEGIN_PROP_FULL_DESCRIPTION|BEGIN_PROP_NOTES)\b", re.I)
_HELP_BEGIN = re.compile(r"[ \t]*#HELP_BEGIN\b", re.I)
#: Comment lines are cut after the first of these that ends at least the 64th character, or at the 81st.
_COMMENT_BREAKS = frozenset(" \t-.:\r")
_COMMENT_SHORTEST = 64
_COMMENT_LONGEST = 81

_IDENT = re.compile(r"[A-Za-z_#][A-Za-z0-9_$#]*")
_NUMBER = re.compile(r"0[xX][0-9A-Fa-f]+|[0-9]+(?:\.[0-9]+)*[A-Za-z%]*")
_STRING = re.compile(r'"(?:\\.|[^"\\\n])*"')
_CHAR = re.compile(r"'(?:\\[xX][0-9A-Fa-f]{2}|\\.|[^\\'\n])'")
_DIRECTIVE = re.compile(r"[ \t]*#([A-Za-z_][A-Za-z0-9_]*)(.*)")
_QUOTED = re.compile(r'"([^"\r\n]*)"')


@dataclass
class _Token:
    kind: str  # 'name' | 'number' | 'string' | 'sym' | 'text'
    value: str
    span: tuple | None = None  # a text block's first and last line


@dataclass
class _Parameter:
    name: str
    long: bool | None  # None: a string parameter


@dataclass
class _Source:
    symbol_name: str | None = None
    hint: str = ""
    pdf_help: str = ""
    category: str | None = None
    category_name: str | None = None
    encoding: int | None = None
    libraries: list = field(default_factory=list)
    words: set = field(default_factory=set)
    lists: dict = field(default_factory=lambda: {name: [] for name in _LISTS})
    parameters: list = field(default_factory=list)
    properties: list = field(default_factory=list)
    constants: dict = field(default_factory=dict)
    help: list = field(default_factory=list)  # (line, help block's last line or #HELP text) in source order
    include_paths: list = field(default_factory=list)


def _refuse(message: str) -> SPlusSignatureError:
    return SPlusSignatureError(message)


def _strip_comments(text: str, blocks: dict | None = None) -> list[tuple[str, bool]]:
    """Each source line without its comments, and whether it starts inside a block comment.

    Help and parameter text is not source: a block's lines are blanked but for its opening directive, and
    ``blocks`` maps the number of its first line to that of its last.
    """

    out = []
    in_comment = False
    block = None
    for number, line in enumerate(text.split("\n")):
        started = in_comment
        if not in_comment and block is None and (begin := _HELP_BEGIN.match(line) or _TEXT_BEGIN.match(line)):
            block = (number, "#HELP_END" if begin.re is _HELP_BEGIN else _TEXT_BLOCKS[begin.group(1).casefold()][0])
            out.append((line[:begin.end()], False))
            line = line[begin.end():]
        elif block is not None:
            out.append(("", False))
        if block is not None:
            # The compiler ends help text at the first #HELP_END anywhere and skips the rest of that line.
            if block[1].casefold() in line.casefold():
                if block[1] != "#HELP_END" and (number == block[0] or not re.match(rf"[ \t]*{block[1]}\b", line, re.I)):
                    raise _refuse(f"{block[1]} that does not start its own line is not supported")
                if blocks is not None:
                    blocks[block[0]] = number
                block = None
            continue
        if not in_comment and re.match(r"[ \t]*#(HELP_END|END_PROP_FULL_DESCRIPTION|END_PROP_NOTES)\b", line, re.I):
            raise _refuse("a text block's end directive without its beginning")
        kept = []
        i = 0
        n = len(line)
        while i < n:
            if in_comment:
                end = line.find("*/", i)
                if end < 0:
                    i = n
                    break
                in_comment = False
                i = end + 2
                kept.append(" ")
                continue
            ch = line[i]
            if ch == '"':
                match = _STRING.match(line, i)
                if match is None:
                    raise _refuse("unterminated string constant")
                kept.append(match.group())
                i = match.end()
            elif ch == "'" and (match := _CHAR.match(line, i)):
                kept.append(match.group())
                i = match.end()
            elif line.startswith("//", i):
                break
            elif line.startswith("/*", i):
                in_comment = True
                i += 2
            else:
                kept.append(ch)
                i += 1
        out.append(("".join(kept), started))
    if in_comment:
        raise _refuse("block comment is never closed")
    if block is not None:
        raise _refuse("a directive block is never closed")
    return out


def _tokens(line: str) -> list[_Token]:
    tokens = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch in " \t\r\f\v":
            i += 1
        elif ch == '"':
            match = _STRING.match(line, i)
            tokens.append(_Token("string", match.group()[1:-1]))
            i = match.end()
        elif ch == "'":
            match = _CHAR.match(line, i)
            if match is None:
                raise _refuse("malformed character constant")
            tokens.append(_Token("number", match.group()))
            i = match.end()
        elif ch.isdigit():
            match = _NUMBER.match(line, i)
            tokens.append(_Token("number", match.group()))
            i = match.end()
        elif match := _IDENT.match(line, i):
            tokens.append(_Token("name", match.group()))
            i = match.end()
        else:
            tokens.append(_Token("sym", ch))
            i += 1
    return tokens


def _directive_string(rest: str, directive: str) -> str:
    match = _QUOTED.match(rest.strip())
    if match is None or rest.strip()[match.end():].strip():
        raise _refuse(f"#{directive.upper()} needs one quoted value")
    return match.group(1)


def _read_source(text: str) -> tuple[_Source, list[_Token]]:
    source = _Source()
    code: list[_Token] = []
    blocks: dict[int, int] = {}
    lines = _strip_comments(text, blocks)
    in_properties: list | None = None
    for number, (raw, in_comment) in enumerate(lines):
        directive = None if in_comment else _DIRECTIVE.match(raw)
        if directive is None:
            line_tokens = _tokens(raw)
            if in_properties is not None:
                in_properties.extend(line_tokens)
            else:
                code.extend(line_tokens)
            continue
        name = directive.group(1).casefold()
        rest = directive.group(2)
        source.words.add("#" + name)
        if name == "help_begin":
            source.help.append((number, blocks[number]))
        elif name == "help":
            value = _directive_string(rest, name)
            if "\\" in value:
                raise _refuse("#HELP text with a backslash is not supported")
            source.help.append((number, value))
        elif name in _TEXT_BLOCKS:
            if in_properties is None:
                raise _refuse(f"#{name.upper()} outside #BEGIN_PARAMETER_PROPERTIES")
            in_properties.append(_Token("text", _TEXT_BLOCKS[name][1], (number, blocks[number])))
        elif name == "includepath":
            source.include_paths.append(_directive_string(rest, name))
        elif name == "begin_parameter_properties":
            if in_properties is not None:
                raise _refuse("nested #BEGIN_PARAMETER_PROPERTIES")
            names = [item.strip() for item in rest.split(",")]
            in_properties = []
            source.properties.append((names, in_properties))
        elif name == "end_parameter_properties":
            if in_properties is None:
                raise _refuse("#END_PARAMETER_PROPERTIES without a block")
            in_properties = None
        elif name == "symbol_name":
            if source.symbol_name is not None:
                raise _refuse("exactly one #SYMBOL_NAME directive is required")
            source.symbol_name = _directive_string(rest, name)
        elif name == "hint":
            source.hint = _directive_string(rest, name)
        elif name == "help_pdf_file":
            source.pdf_help = _directive_string(rest, name)
        elif name == "category":
            values = _QUOTED.findall(rest)
            if not 1 <= len(values) <= 2 or _QUOTED.sub("", rest).strip():
                raise _refuse("#CATEGORY takes a quoted number and, for category 46, a quoted name")
            if values[0] and not values[0].isdigit():
                raise _refuse(f"#CATEGORY {values[0]!r} is not a number")
            if len(values) == 2 and values[0] != "46":
                raise _refuse(f"#CATEGORY {values[0]!r} takes no name; only category 46 does")
            if len(values) == 2 and not values[1]:
                raise _refuse("#CATEGORY 46 names an empty category")
            if values[0][:1] == "0" and values[0] != "0" or values[0] and int(values[0]) > _CATEGORY_LAST:
                raise _refuse(f"#CATEGORY {values[0]!r} is not supported")
            source.category = values[0] if values[0] and int(values[0]) <= _CATEGORY_KEPT else "32"
            source.category_name = values[1] if len(values) == 2 else "<unnamed>" if values[0] == "46" else None
        elif name in _ENCODINGS:
            if source.encoding is not None:
                raise _refuse("the module's encoding directive cannot be read")
            source.encoding = _ENCODINGS[name]
        elif name == "user_simplsharp_library":
            source.libraries.append(_directive_string(rest, name))
        elif name in ("digital_expand", "analog_serial_expand"):
            if rest.strip().casefold() != "separately":
                raise _refuse(f"#{name.upper()} {rest.strip()} is not supported")
        elif name not in _PLAIN_DIRECTIVES:
            raise _refuse(f"directive #{name.upper()} is not supported")
    if in_properties is not None:
        raise _refuse("a directive block is never closed")
    return source, code


def _block_text(source: str, begin: int, end: int, opening: re.Pattern, closing: str) -> str:
    """A text block as the compiler reads it: by carriage return, from just after its opening directive to the
    start of the line that holds its closing one, a bare line feed dropped."""

    pieces = re.split(r"(\r\n|\r|\n)", source)
    if "\r" in pieces[2 * begin + 1:2 * end:2]:
        raise _refuse("a text block with a lone carriage return is not supported")
    first = sum(map(len, pieces[:2 * begin]))
    opened = opening.match(source, first).end()
    closed = re.compile(closing, re.I).search(source, opened).start()
    line_start = source.rfind("\r", opened, closed) + 1
    after = sum(map(len, pieces[:2 * end + 1]))
    resumed = source.find("\r", after)
    if source[source.rfind("\r", 0, first) + 1:first].strip() or source[after:None if resumed < 0 else resumed].strip():
        raise _refuse(f"a line feed without a carriage return beside {closing} or its beginning is not supported")
    return source[opened:line_start].replace("\n", "").replace("\r", "\r\n") if line_start else ""


def _help_text(source: str, pieces: list) -> str:
    """Help blocks and #HELP lines in source order; leading line breaks and the last line break are dropped."""

    source = source.removeprefix("\ufeff")
    text = "".join(_block_text(source, begin, end, _HELP_BEGIN, "#HELP_END") if isinstance(end, int) else end + "\r\n"
                   for begin, end in pieces).lstrip("\r\n")
    return text[:-2] if text.endswith("\r\n") else text


def _parameter_text(source: str, key: str, span: tuple[int, int]) -> list[str]:
    """A parameter's text block, one key per source line: one line drops its number, others end in a line break."""

    closing = next(end for end, name in _TEXT_BLOCKS.values() if name == key)
    text = _block_text(source.removeprefix("\ufeff"), *span, _TEXT_BEGIN, closing)
    if "\n" in text.replace("\r\n", ""):
        raise _refuse(f"{closing} text with a bare line feed is not supported")
    text = text.removeprefix("\r\n")
    text = text[:-2] if text.endswith("\r\n") else text
    if not text:
        return []
    lines = text.split("\r\n")
    if len(lines) == 1:
        return [f"{key}={lines[0]}"]
    return [f"{key}{index}={line}\\\\" for index, line in enumerate(lines[:-1], start=1)] + [f"{key}{len(lines)}={lines[-1]}"]


def _comment_lines(text: str) -> list[str]:
    """SIMPL Windows' multi-line comment field: CRLF written as two backslashes, cut into lines of 64 to 81."""

    if re.search(r"[^\t\r\n\x20-\x7e]", text):
        raise _refuse("help text must be printable ASCII")
    units = re.findall(r"\r\n|[\s\S]", text)
    lines = []
    current: list[str] = []
    length = 0
    for index, unit in enumerate(units):
        current.append(unit)
        length += len(unit)
        if index == len(units) - 1:
            break
        if length >= _COMMENT_LONGEST or length >= _COMMENT_SHORTEST and unit[0] in _COMMENT_BREAKS:
            lines.append("".join(current))
            current = []
            length = 0
    if current:
        lines.append("".join(current))
    return [_comment_line(line) for line in lines]


def _comment_line(line: str) -> str:
    """Spaces at either end of a comment line are written as ``||`` and the character that many places after ``0``."""

    lead, body, trail = re.fullmatch(r"( *)(.*?)( *)", line.replace("\r\n", "\\\\"), re.S).groups()
    if not body:
        return f"||{chr(48 + len(lead))}"
    return "".join((f"||{chr(48 + len(lead))}" if lead else "", body, f"||{chr(48 + len(trail))}" if trail else ""))


def _bound(tokens: list[_Token], i: int, constants: dict) -> tuple[int, int]:
    token = tokens[i] if i < len(tokens) else None
    if token is not None and token.kind == "number" and token.value.isdigit():
        return int(token.value), i + 1
    if token is not None and token.kind == "number" and token.value[:2].casefold() == "0x":
        return int(token.value, 16), i + 1
    if token is not None and token.kind == "name" and token.value.casefold() in constants:
        return constants[token.value.casefold()], i + 1
    raise _refuse("array bound is not an integer constant")


def _constant(tokens: list[_Token], i: int, constants: dict) -> tuple[tuple[int, int | None], int]:
    """One bracket group: its bound, the fewest elements a ``[count, fewest]`` group states, and the next index."""

    value, i = _bound(tokens, i, constants)
    fewest = None
    if i < len(tokens) and tokens[i].value == ",":
        fewest, i = _bound(tokens, i + 1, constants)
    if i >= len(tokens) or tokens[i].value != "]":
        raise _refuse("array bound is not a single integer constant")
    return (value, fewest), i + 1


def _constants(text: str) -> dict:
    constants = {}
    for line, in_comment in _strip_comments(text):
        if in_comment:
            continue
        match = re.match(r"[ \t]*#DEFINE_CONSTANT[ \t]+(#?[A-Za-z_][A-Za-z0-9_$#]*)[ \t]+(\S+)[ \t]*$", line, re.I)
        if match is None:
            continue
        value = match.group(2)
        if re.fullmatch(r"[0-9]+", value):
            constants[match.group(1).casefold()] = int(value)
        elif re.fullmatch(r"0[xX][0-9A-Fa-f]+", value):
            constants[match.group(1).casefold()] = int(value, 16)
    return constants


def _declarations(source: _Source, code: list[_Token], constants: dict) -> None:
    depth = 0
    i = 0
    n = len(code)
    seen: set[tuple[str, str]] = set()
    while i < n:
        token = code[i]
        if token.kind == "sym" and token.value == "{":
            depth += 1
        elif token.kind == "sym" and token.value == "}":
            depth -= 1
        if depth or token.kind != "name":
            i += 1
            continue
        word = token.value.casefold()
        if word not in _IO and word not in _PARAMETERS:
            if word.startswith("signed_") and word.endswith("_parameter"):
                raise _refuse(f"{token.value} parameters are not supported")
            i += 1
            continue
        i += 1
        while True:
            if i >= n or code[i].kind != "name":
                raise _refuse(f"malformed {token.value} declaration")
            name = code[i].value
            i += 1
            groups = []
            while i < n and code[i].value == "[":
                group, i = _constant(code, i + 1, constants)
                groups.append(group)
            bounds = [value for value, _fewest in groups]
            capacity = word in ("string_input", "buffer_input", "string_parameter")
            fewest = groups[0][1] if groups and (len(groups) == 2 or not capacity) else None
            if any(group[1] is not None for group in groups[1 if fewest is not None else 0:]) or (
                    fewest is not None and word in _PARAMETERS):
                raise _refuse(f"{token.value} {name} bound form is not supported")
            if name.casefold() == "_skip_":
                if bounds:
                    raise _refuse(f"_SKIP_ form in {token.value} is not supported")
                entry = (_UNUSED, 1, False)
            else:
                identity = ("parameter" if word in _PARAMETERS else _IO[word][0][:5], name.casefold())
                if identity in seen:
                    raise _refuse(f"duplicate cue {name!r}")
                seen.add(identity)
                strings = word in ("string_input", "buffer_input", "string_parameter")
                if word == "string_output" and bounds:
                    count = bounds[0]
                    if len(bounds) != 1:
                        raise _refuse(f"{name} declaration is not supported")
                elif strings:
                    if not bounds or len(bounds) > 2:
                        raise _refuse(f"{token.value} {name} requires a length")
                    count = bounds[0] if len(bounds) == 2 else None
                else:
                    if len(bounds) > 1:
                        raise _refuse(f"{name} declaration is not supported")
                    count = bounds[0] if bounds else None
                if count is not None and not 1 <= count <= 65535:
                    raise _refuse(f"{name} array size is outside 1..65535")
                if fewest is not None and not 1 <= fewest <= count:
                    raise _refuse(f"{name} fewest elements {fewest} is not supported")
                entry = (name, count or 1, count is not None)
            if word in _PARAMETERS:
                source.parameters.append((_Parameter(name, _PARAMETERS[word]), entry))
            else:
                source.lists[_IO[word][0]].append(((*entry, fewest), _IO[word][1]))
            if i < n and code[i].value == ",":
                i += 1
                continue
            if i < n and code[i].value == ";":
                i += 1
                break
            raise _refuse(f"malformed {token.value} declaration")
    if depth:
        raise _refuse("unbalanced braces")
    if code and code[-1].value not in (";", "}"):
        raise _refuse(f"module text ends inside a statement at {code[-1].value!r}")


def _used_words(code: list[_Token]) -> set[str]:
    words = set()
    for index, token in enumerate(code):
        if token.kind == "name" and not (index and code[index - 1].value == "."):
            words.add(token.value.casefold())
    return words


def _revisions(words: set[str], *, minimum_simpl: str = "") -> tuple[str, str]:
    system = ""
    simpl = minimum_simpl
    open_simpl = ""
    for word in words:
        revisions = REVISIONS.get(word)
        if revisions is None:
            continue
        system = max(system, revisions[0])
        if revisions[1] is None:
            open_simpl = max(open_simpl, "2.02.00")
        else:
            simpl = max(simpl, revisions[1])
    if open_simpl > simpl:
        raise _refuse("the SIMPL Windows revision a LONG_INTEGER declaration requires depends on its use")
    return system, simpl


def _value(tokens: list[_Token], what: str) -> str:
    if len(tokens) != 1:
        raise _refuse(f"parameter property {what} form is not supported")
    return tokens[0].value


def _integer_text(token: _Token, units: int) -> str:
    match = re.fullmatch(r"([0-9]+)([dDsS]?)", token.value) if token.kind == "number" else None
    suffix = match.group(2).casefold() if match else None
    if suffix == "" and units in (1, _ALL_UNITS) or suffix == "d" and units & 1:
        return f"{int(match.group(1))}d"
    if suffix == "s" and units & 16 and str(int(match.group(1))) == match.group(1):
        return f"{match.group(1)}s"
    raise _refuse(f"parameter value {token.value} is not supported")


def _properties(parameter: _Parameter, tokens: list[_Token]) -> dict[str, list[_Token]]:
    statements: list[list[_Token]] = [[]]
    for token in tokens:
        if token.value == ";" and token.kind == "sym":
            statements.append([])
        else:
            statements[-1].append(token)
    found: dict[str, list[_Token]] = {}
    for statement in statements:
        while statement and statement[0].kind == "text":
            text = statement.pop(0)
            if text.value in found:
                raise _refuse(f"parameter {parameter.name} has two {text.value} blocks")
            found[text.value] = [text]
        if not statement:
            continue
        if len(statement) < 3 or statement[0].kind != "name" or statement[1].value != "=":
            raise _refuse(f"parameter property form for {parameter.name} is not supported")
        key = statement[0].value.casefold()
        if key in found:
            raise _refuse(f"parameter property {statement[0].value} is repeated")
        found[key] = statement[2:]
    unknown = set(found) - {"propvalidunits", "propdefaultunit", "propdefaultvalue", "propbounds", "proplist",
                            "propshortdescription", "FD", "Nt"}
    if unknown:
        raise _refuse(f"parameter property {sorted(unknown)[0]} is not supported")
    return found


def _parameter_block(parameter: _Parameter, handle: int, found: dict, source: str) -> tuple[str, list[str], str]:
    lines = ["ObjTp=Dp", f"H={handle}", "Tp=1"]
    if "propshortdescription" in found:
        token = found["propshortdescription"]
        if len(token) != 1 or token[0].kind != "string":
            raise _refuse("propShortDescription must be one string")
        lines.append(f"SD={token[0].value}")
    for key in ("FD", "Nt"):
        if key in found:
            lines += _parameter_text(source, key, found[key][0].span)
    keys = list(found)
    if "propbounds" in found and "propdefaultvalue" in found and keys.index("propdefaultvalue") < keys.index("propbounds"):
        raise _refuse(f"parameter {parameter.name} sets propDefaultValue before propBounds")
    if parameter.long is None:
        if set(found) - {"propvalidunits", "propdefaultunit", "propdefaultvalue", "propshortdescription", "proplist",
                         "FD", "Nt"}:
            raise _refuse(f"string parameter {parameter.name} property is not supported")
        for key in ("propvalidunits", "propdefaultunit"):
            if key in found and [t.value.casefold() for t in found[key]] != ["unitstring"]:
                raise _refuse(f"string parameter {parameter.name} units are not supported")
        if "propdefaultvalue" in found:
            token = found["propdefaultvalue"]
            if len(token) != 1 or token[0].kind != "string":
                raise _refuse(f"string parameter {parameter.name} default is not supported")
            lines += ["HD=True", f"DV={token[0].value}"]
        else:
            lines.append("HD=False")
        lines.append("NoS=False")
        if "proplist" not in found:
            return "String", lines + ["VVS=0"], ""
        items = _list_items(found["proplist"], None)
        lines += ["VVS=2", f"VN={len(items)}"]
        for index, (value, label) in enumerate(items, start=1):
            lines += [f"Val{index}={value}", f"Lbl{index}={label}"]
        return "List", lines, "".join(f",{value}" for value, _label in items)
    units = _ALL_UNITS
    names = []
    if "propvalidunits" in found:
        units = 0
        for index, token in enumerate(found["propvalidunits"]):
            if index % 2:
                if token.value != "|":
                    raise _refuse("propValidUnits form is not supported")
                continue
            unit = _UNITS.get(token.value.casefold())
            if unit is None or units & unit[0]:
                raise _refuse(f"parameter unit {token.value} is not supported")
            units |= unit[0]
            names.append((_UNIT_ORDER.index(unit[0]), unit[1]))
    default_unit = 1
    if "propdefaultunit" in found:
        unit = _UNITS.get(_value(found["propdefaultunit"], "propDefaultUnit").casefold())
        if unit is None or not units & unit[0]:
            raise _refuse("propDefaultUnit is not supported")
        default_unit = unit[0]
    elif units != _ALL_UNITS:
        default_unit = units & -units
    signal_type = "|".join(name for _order, name in sorted(names)) if names else "Constant"
    if "propdefaultvalue" in found:
        default = found["propdefaultvalue"]
        if len(default) != 1:
            raise _refuse(f"parameter {parameter.name} default is not supported")
        lines += ["HD=True", f"DV={_integer_text(default[0], units)}"]
    else:
        lines.append("HD=False")
    lines += ["Sgn=0", f"Lng={parameter.long}", f"NF={units}", "NoS=True", f"DNF={default_unit}"]
    if "propbounds" in found and "proplist" in found:
        raise _refuse("propBounds with propList is not supported")
    values = ""
    if "propbounds" in found:
        bounds = found["propbounds"]
        if len(bounds) != 3 or bounds[1].value != ",":
            raise _refuse("propBounds form is not supported")
        lines += ["VVS=1", f"LR={_integer_text(bounds[0], units)}", f"HR={_integer_text(bounds[2], units)}"]
    elif "proplist" in found:
        items = _list_items(found["proplist"], units)
        lines += ["VVS=2", f"VN={len(items)}"]
        for index, (value, label) in enumerate(items, start=1):
            lines += [f"Val{index}={value}", f"Lbl{index}={label}"]
        signal_type = "List"
        values = "".join(f",{value}" for value, _label in items)
    else:
        lines.append("VVS=0")
    return signal_type, lines, values


def _list_items(tokens: list[_Token], units: int) -> list[tuple[str, str]]:
    items = []
    i = 0
    while i < len(tokens):
        group = tokens[i : i + 5]
        if (len(group) != 5 or group[0].value != "{" or group[2].value != "," or group[3].kind != "string"
                or group[4].value != "}"):
            raise _refuse("propList form is not supported")
        if units is None:
            if group[1].kind != "string":
                raise _refuse("propList form is not supported")
            value = group[1].value
        else:
            value = _integer_text(group[1], units)
        items.append((value, group[3].value))
        i += 5
        if i < len(tokens):
            if tokens[i].value != ",":
                raise _refuse("propList form is not supported")
            i += 1
    if not items:
        raise _refuse("propList is empty")
    return items


def _expand(entries: list, *, last_expands: bool) -> tuple[list[tuple[str, str]], int, int]:
    """The cue list, and the fewest and most slots, of one list's declarations in source order."""

    cues = []
    for position, ((name, count, array, fewest), signal_type) in enumerate(entries):
        if array and last_expands and position == len(entries) - 1:
            cues.append((f"{name}[#]", signal_type))
            return cues, len(cues) - 1 + (fewest or 1), len(cues) - 1 + count
        if fewest is not None:
            raise _refuse(f"{name}[{count}, {fewest}] before the last declaration of its list is not supported")
        if array:
            cues.extend((f"{name}[{index}]", signal_type) for index in range(1, count + 1))
        else:
            cues.append((name, signal_type))
    return cues, len(cues), len(cues)


#: Words every SIMPL# library's generated declarations carry: its namespace, its classes and their ``GetHashCode``.
_LIBRARY_WORDS = frozenset({"namespace", "class", "signed_long_integer_function"})
#: Marks a library whose declarations include public events.
_EVENTS = " events"


def _owned(tables, table: int, row: int, column: int, children: int) -> range:
    first = tables.number(table, row, column)
    last = tables.number(table, row + 1, column) if row + 1 < tables.rows[table] else tables.rows.get(children, 0) + 1
    return range(first - 1, last - 1)


def _compressed(blob: bytes, offset: int) -> int:
    first = blob[offset]
    if first < 0x80:
        return first
    if first < 0xC0:
        return (first & 0x3F) << 8 | blob[offset + 1]
    return (first & 0x1F) << 24 | blob[offset + 1] << 16 | blob[offset + 2] << 8 | blob[offset + 3]


def library_words(container: bytes, library: str) -> frozenset[str]:
    """The stock compiler exposes public delegate properties as DelegateProperty."""

    from .splus_assembly_identity import _Tables
    from .splus_library import SPlusLibraryError

    type_ref, type_def, method_def, event_map, event, property_map, prop, semantics = 1, 2, 6, 18, 20, 21, 23, 24
    try:
        with zipfile.ZipFile(BytesIO(container)) as archive:
            members = [name for name in archive.namelist()
                       if PurePosixPath(name).name.casefold() == f"{library}.dll".casefold()]
            if len(members) != 1:
                raise _refuse(f"SIMPL# library {library} has no single {library}.dll")
            data = archive.read(members[0])
        tables = _Tables(data)

        def public_type(row: int) -> bool:
            return tables.number(type_def, row, 0) & 7 in (1, 2)

        def delegate(row: int) -> bool:
            base = tables.number(type_def, row, 3)
            if base & 3 != 1 or not 0 < base >> 2 <= tables.rows.get(type_ref, 0):
                return False
            return (tables.string(type_ref, (base >> 2) - 1, 2), tables.string(type_ref, (base >> 2) - 1, 1)) == (
                "System", "MulticastDelegate")

        def public_accessor(association: int) -> bool:
            return any(
                tables.number(semantics, index, 2) == association
                and tables.number(method_def, tables.number(semantics, index, 1) - 1, 2) & 7 == 6
                for index in range(tables.rows.get(semantics, 0))
            )

        words = set(_LIBRARY_WORDS)
        for index in range(tables.rows.get(property_map, 0)):
            if not public_type(tables.number(property_map, index, 0) - 1):
                continue
            for pid in _owned(tables, property_map, index, 1, prop):
                signature = tables.blob(prop, pid, 2)
                if signature[:3] != b"\x28\x00\x12" or len(signature) < 4:
                    continue
                coded = _compressed(signature, 3)
                if (not coded & 3 and 0 < coded >> 2 <= tables.rows.get(type_def, 0) and delegate((coded >> 2) - 1)
                        and public_accessor((pid + 1) << 1 | 1)):
                    words.add("delegateproperty")
        for index in range(tables.rows.get(event_map, 0)):
            if public_type(tables.number(event_map, index, 0) - 1) and any(
                public_accessor((eid + 1) << 1) for eid in _owned(tables, event_map, index, 1, event)
            ):
                words.add(_EVENTS)
    except (zipfile.BadZipFile, SPlusLibraryError, ValueError, KeyError, IndexError) as exc:
        if isinstance(exc, SPlusSignatureError):
            raise
        raise _refuse(f"SIMPL# library {library} cannot be read: {exc}") from exc
    return frozenset(words)


def build_header(source: str, source_name: str | Path, *, targets=DEFAULT_TARGET,
                 libraries: dict[str, frozenset[str]] | None = None,
                 source_libraries: dict[str, bytes] | None = None, containers: dict[str, bytes] | None = None) -> bytes:
    target = TARGETS.get(frozenset(targets))
    if target is None:
        raise _refuse(f"target series {sorted(targets)} is not supported")
    try:
        normalized = source.replace("\r\n", "\n").replace("\r", "\n")
        sources = splus_source.resolve(normalized, source_libraries, series=max(targets))
        if len(targets) != 1 and re.search(r"^[ \t]*#IF_SERIES[234]\b", source, re.I | re.M):
            raise _refuse("series conditionals need a single target")
        text = sources.module.text if sources else active_source(normalized, series=max(targets))
    except SPlusTranslateError as exc:
        raise _refuse(str(exc)) from exc
    module, code = _read_source(text)
    constants = _constants(sources.module.declarations if sources else text)
    _declarations(module, code, constants)
    words = _used_words(code) | module.words
    help_text = _help_text(source, module.help) if module.help else ""
    minimum_simpl = ""
    if sources:
        for unit in sources.libraries:
            support, body = _read_source(unit.text.replace("\r\n", "\n"))
            library_words_used = _used_words(body) | support.words
            if library_words_used.intersection({"long_integer", "long_integer_function", "signed_long_integer", "signed_long_integer_function"}):
                minimum_simpl = "2.02.00"
            words |= library_words_used
            if support.symbol_name is not None:
                module.symbol_name = support.symbol_name
            if support.help:
                if help_text:
                    raise _refuse("help is declared in both a module and a SIMPL+ source library")
                help_text = _help_text(unit.text, support.help)
            for library in support.libraries:
                if library not in module.libraries:
                    module.libraries.append(library)
    for _names, tokens in module.properties:
        words |= _used_words(tokens)
    for library in module.libraries:
        carried = (libraries or {}).get(library.casefold())
        if carried is None and containers is not None:
            container = containers.get(f"{library}.clz".casefold())
            if container is None:
                raise _refuse(f"SIMPL# library {library}.clz is not in the archive")
            carried = library_words(container, library)
        if carried is None:
            raise _refuse(f"SIMPL# library {library} is not supplied")
        words |= carried
    system, simpl = _revisions(words, minimum_simpl=minimum_simpl)
    if _EVENTS in words and system < "4.000":
        raise _refuse("a SIMPL# library declares events and the module's control-system revision depends on them")

    declared = {parameter.name.casefold(): parameter for parameter, _entry in module.parameters}
    found: dict[str, dict] = {}
    for names, tokens in module.properties:
        if len({name.casefold() for name in names}) != len(names):
            raise _refuse("parameter properties name a parameter twice")
        for name in names:
            if name.casefold() not in declared:
                raise _refuse(f"parameter properties name {name!r}, which is not a declared parameter")
        for name in names:
            found.setdefault(name.casefold(), {}).update(_properties(declared[name.casefold()], tokens))

    comment = _comment_lines(help_text) if help_text else []
    if module.include_paths and (comment or len(module.include_paths) > 1):
        raise _refuse("#INCLUDEPATH beside help text or another #INCLUDEPATH is not supported")
    name = Path(source_name).stem
    symbol = [
        "ObjTp=Symbol",
        f"Exclusions={target[0]}",
        f"Exclusions_CDS={target[1]}",
        f"Inclusions_CDS={target[2]}",
        f"Name={module.symbol_name if module.symbol_name is not None else name}",
        f"SmplCName={name}.usp",
        "Code=1",
    ]
    if system:
        symbol.append(f"SysRev5={system}")
    if simpl:
        symbol.append(f"SMWRev={simpl}")
    counts = {}
    for list_name in _LISTS:
        cues, low, high = _expand(module.lists[list_name], last_expands=True)
        counts[list_name] = (low, high)
        for index, (cue, signal_type) in enumerate(cues, start=1):
            symbol += [f"{list_name}Cue{index}={cue}", f"{list_name}SigType{index}={signal_type}"]
    symbol.append("ParamCue1=[Reference Name]")
    handle = 2
    blocks = []
    parameter_slots = []
    used_handles = []
    for parameter, (cue, count, array) in module.parameters:
        parameter_slots.append(array)
        if cue == _UNUSED:
            symbol += [f"ParamCue{handle}={cue}", "ParamSigType{}=Constant".format(handle)]
            handle += 1
            continue
        signal_type, block, values = _parameter_block(parameter, handle, found.get(parameter.name.casefold(), {}), source)
        names = [f"{cue}[{index}]" for index in range(1, count + 1)] if array else [cue]
        for cue_name in names:
            symbol += [f"ParamCue{handle}={cue_name}{values}", f"ParamSigType{handle}={signal_type}"]
            blocks.append([line if not line.startswith("H=") else f"H={handle}" for line in block])
            used_handles.append(handle)
            handle += 1
    total = handle - 2
    fewest = total
    if module.parameters and parameter_slots[-1]:
        fewest = total - module.parameters[-1][1][1] + 1
    for list_name in ("Input", "InputList2", "Output", "OutputList2"):
        low, high = counts[list_name]
        key = _MAXIMA[list_name]
        symbol += [f"Min{key}={low}", f"Max{key}={high}"]
    symbol += [f"MinVariableParams={fewest}", f"MaxVariableParams={total}"]
    symbol += [
        "Expand=expand_separately",
        "Expand2=expand_separately",
        "ProgramTree=Logic",
        f"SymbolTree={module.category or '32'}",
    ]
    if module.category_name is not None:
        symbol.append(f"UserSymTreeName={module.category_name}")
    symbol += [
        f"Hint={module.hint}",
        f"PdfHelp={module.pdf_help}",
        "HelpID= ",
        "Render=4",
        "Smpl-C=16",
        "CompilerCode=-48",
        "CompilerParamCode=27",
        "CompilerParamCode5=14",
        "NumFixedParams=1",
        *(f"Pp{index}={index}" for index in (1, *used_handles)),
        f"MPp={max((1, *used_handles))}",
        "NVStorage=10",
        "ParamSigType1=String",
        "SmplCInputCue1=o#",
        "SmplCOutputCue1=i#",
        "SmplCInputList2Cue1=an#",
        "SmplCOutputList2Cue1=ai#",
        f"SPlus2CompiledName=S2_{compiled_stem(source_name)}",
        "SymJam=NonExclusive",
        f"FileName={name}.ush",
        f"SIMPLPlusModuleEncoding={module.encoding or 0}",
        *(f"Usl{index}={library}" for index, library in enumerate(sources.order if sources else (), start=1)),
        *(f"clz{index}={library}" for index, library in enumerate(module.libraries, start=1)),
    ]

    def block(lines: list[str]) -> list[str]:
        return ["[BEGIN]", *(f"  {line}" for line in lines), "[END]"]

    lines = [
        *block(["Version=1"]),
        *block(
            [
                "ObjTp=FSgntr",
                "Sgntr=UserSPlus",
                "RelVrs=1",
                "IntStrVrs=1",
                f"SPlusVrs={SPLUS_COMPILER_STAMP}",
                "CrossCplrVrs=1.3",
            ]
        ),
        *block(["ObjTp=Hd", *(f"IncludePath{index}={path}" for index, path in enumerate(module.include_paths, start=1)),
                *(f"Cmn{index}={line}" for index, line in enumerate(comment, start=1))]),
        *block(symbol),
        *block(["ObjTp=Dp", "H=1", "Tp=1", "NoS=False"]),
    ]
    for parameter_block in blocks:
        lines += block(parameter_block)
    output = "\r\n".join(lines) + "\r\n"
    try:
        return output.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _refuse("header text must be ASCII") from exc


def archive_header(source: bytes, source_name: str, *, series: int | None, containers: dict[str, bytes],
                   source_libraries: dict[str, bytes] | None = None) -> bytes:
    from .splus_translate import decode_module_source

    if series not in (3, 4):
        raise _refuse("the program's SIMPL+ target series is not known")
    text = decode_module_source(source)
    return build_header(text, source_name, targets={series}, source_libraries=source_libraries,
                        containers={name.casefold(): data for name, data in containers.items()})
