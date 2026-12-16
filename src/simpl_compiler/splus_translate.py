from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import re
from typing import Optional, Sequence, Union

from .splus_library import LibraryMember, PublicType, SPlusLibraryError


class SPlusTranslateError(ValueError):
    """The source is invalid or uses a construct this translator does not yet cover."""

    vendor_code: int | None = None


def _vendor_error(number: int, reason: str) -> SPlusTranslateError:
    """A fault the vendor's compiler reports by number, raised where the source line is not at hand."""
    error = SPlusTranslateError(f"error {number}: {reason}")
    error.vendor_code = number
    return error


def _source_error(line: int, number: int, reason: str, *, cause: str | None = None) -> SPlusTranslateError:
    diagnostic = f"error {number}: {reason}"
    error = SPlusTranslateError(f"line {line}: {cause or diagnostic}")
    error.vendor_code = number
    if cause:
        error.add_note(diagnostic)
    return error


@dataclass(frozen=True)
class Token:
    kind: str  # 'name' | 'number' | 'string' | 'sym' | 'conditional' | 'endif' | 'eof'
    value: str
    line: int
    doubled_brace: bool = False


#: Words of the SIMPL+ language a diagnostic may spell; every other name is the source's own and is not quoted.
_LANGUAGE_WORDS = frozenset(
    {
        "if", "else", "for", "to", "step", "while", "do", "until", "switch", "cswitch", "case", "default",
        "break", "return", "wait", "try", "catch", "makestring", "terminateevent", "call", "function", "integer_function",
        "string_function", "signed_integer_function", "long_integer_function", "signed_long_integer_function",
        "callback", "eventhandler", "gathereventhandler", "structure", "integer", "string", "long_integer",
        "signed_integer", "signed_long_integer", "push", "release", "change", "event", "threadsafe", "main",
    }
)


def describe_token(tok: "Token") -> str:
    if tok.kind == "sym":
        return f"symbol {tok.value!r}"
    if tok.kind == "name":
        word = tok.value.casefold()
        return f"keyword {word}" if word in _LANGUAGE_WORDS else "a name"
    if tok.kind == "number":
        return "a number"
    if tok.kind == "string":
        return "a string literal"
    return "end of input"


_MULTI_SYM = ("<<", ">>", "<>", "<=", ">=", "&&", "||", "!=")
_SINGLE_SYM = set("(){}[],;:=+-*/<>!.&|^%")
LANGUAGE_SYMBOLS = frozenset(_MULTI_SYM) | frozenset(_SINGLE_SYM)

#: The ordinary escape values; the string reader handles hex and a newline following an escaped CR.
_STRING_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\r\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    '"': '"',
}

# No '\n': a SIMPL+ newline in a string is two characters and a character literal holds one.
_CHAR_LITERAL = re.compile(r"'(\\[xX][0-9A-Fa-f]{2}|\\[rt\\\"']|[^\\'\n])'")


def _char_literal_code(body: str) -> int:
    if body[0] != "\\":
        return ord(body)
    if body[1] in "xX":
        return int(body[2:], 16)
    return ord({"r": "\r", "t": "\t"}.get(body[1], body[1]))


_IDENT_START = re.compile(r"[A-Za-z_]")
_DIRECTIVE_CONT = re.compile(r"[A-Za-z0-9_$]")
_IDENT_CONT = re.compile(r"[A-Za-z0-9_$#]")

_IGNORABLE_DIRECTIVES = {
    "category",
    "hint",
    "default_volatile",
    "default_nonvolatile",
    "enable_dynamic",
    "enable_trace",
    "print_to_trace",
    "enable_stack_checking",
    "symbol_name",
    "help_pdf_file",
    "encoding_ascii",
    "encoding_utf16",
    "encoding_inherit_from_parent",
    "encoding_inherit_from_program",
    # A folder the vendor's compile searches for libraries; the build's libraries are the lock's.
    "includepath",
}
_SOURCE_LIBRARY_DIRECTIVES = {"crestron_library", "user_library"}
# The vendor's string-constructor encoding argument per directive; an inheriting module uses its own object's.
_ASCII_ENCODING = "Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingASCII"
_INHERITED_ENCODING = "InheritedStringEncoding"
_STRING_ENCODINGS = {
    "encoding_ascii": _ASCII_ENCODING,
    "encoding_utf16": "Crestron.Logos.SplusObjects.CrestronStringEncoding.eEncodingUTF16",
    "encoding_inherit_from_parent": _INHERITED_ENCODING,
    "encoding_inherit_from_program": _INHERITED_ENCODING,
}
#: The number the vendor's interface header states for a module under each encoding directive.
_HEADER_ENCODINGS = {
    "encoding_ascii": 0,
    "encoding_utf16": 1,
    "encoding_inherit_from_program": 2,
    "encoding_inherit_from_parent": 3,
}
_LIBRARY_DIRECTIVES = {"user_simplsharp_library", "crestron_simplsharp_library"}

_DEFINE_CONSTANT = re.compile(
    r"[ \t]*#[ \t]*DEFINE_CONSTANT[ \t]+(#?)([A-Za-z_][A-Za-z0-9_$#]*)[ \t]+"
    r"""(0[xX][0-9a-fA-F]+|-?[0-9]+|"(?:\\.|[^"\\\n])*"|'(?:\\[xX][0-9A-Fa-f]{2}|\\[rt\\"']|[^\\'\n])')""",
    re.IGNORECASE,
)
_EXPAND_ARGUMENT = re.compile(r"[ \t]+(?:Separately|AllWithAny|InputsWithOutputs|InputsWithParams|OutputsWithParams)[ \t]*(?://[^\n]*)?\r?$", re.IGNORECASE)
_HEADER_ARGUMENTS = {
    "digital_expand": _EXPAND_ARGUMENT,
    "analog_serial_expand": _EXPAND_ARGUMENT,
    "large_stack": re.compile(r"[ \t]*(?://[^\n]*)?\r?$"),
    "help": re.compile(r'[ \t]+"(?:\\[^\r\n]|[^"\\\r\n])*"[ \t]*(?://[^\n]*)?\r?$'),
    "output_shift": re.compile(r"[ \t]+(?:0[xX][0-9A-Fa-f]+|[0-9]+)[ \t]*(?://[^\n]*)?\r?$"),
}
_SIMPLSHARP_LIBRARY = re.compile(
    r'^\s*#\s*(USER|CRESTRON)_SIMPLSHARP_LIBRARY\s+"([^"\r\n]+)"',
    re.IGNORECASE,
)


class _StringValue(str):
    """A decoded string with the C# spelling of the characters the vendor writes other than by their value."""

    def __new__(cls, text: str, hex_digits: dict[int, str]):
        value = super().__new__(cls, text)
        value.hex_digits = hex_digits
        return value


def _read_string(text: str, i: int) -> tuple[str, int, int]:
    """Decode from just after the opening quote, returning the next position and source line count."""

    out: list[str] = []
    lines = 0
    escaped_cr = False
    hex_digits = {}
    while i < len(text) and text[i] != '"':
        if text[i] == "\\" and i + 1 < len(text):
            escape = text[i + 1]
            digits = text[i + 2 : i + 4]
            if escape in "xX" and len(digits) == 2 and all(c in "0123456789abcdefABCDEF" for c in digits):
                hex_digits[sum(map(len, out))] = "\\u00" + digits
                out.append(chr(int(digits, 16)))
                i += 4
                continue
            if escape == "0":
                hex_digits[sum(map(len, out))] = "\\0"
            out.append("\n" if escape == "n" and escaped_cr else _STRING_ESCAPES.get(escape, escape))
            if escape != "\\":
                escaped_cr = escape == "r"
            i += 2
        else:
            if text[i] == "\t":
                hex_digits[sum(map(len, out))] = "\t"
            out.append(text[i])
            lines += text[i] == "\n"
            i += 1
    return _StringValue("".join(out), hex_digits), i + 1, lines


def _source_integer(text: str, line: int) -> int:
    try:
        if text.lower().startswith("0x"):
            number = int(text, 16)
            str(number)  # Hexadecimal tokens are emitted in decimal.
            return number
        return int(text)
    except ValueError as exc:
        raise SPlusTranslateError(f"line {line}: integer literal exceeds the supported digit limit") from exc


def _scan_define_constants(text: str) -> tuple[dict[str, int | str], dict[str, int | str]]:
    """Bare constants can be distinguished from variable names only in expression context."""

    hashed: dict[str, int | str] = {}
    bare: dict[str, int | str] = {}
    for number, line in _directive_lines(text):
        hit = _DEFINE_CONSTANT.match(line)
        if hit:
            sigil, name, value = hit.group(1), hit.group(2), hit.group(3)
            if value.startswith('"'):
                bound = _read_string(value, 1)[0]
            elif value.startswith("'"):
                bound = _char_literal_code(value[1:-1])
            else:
                bound = _source_integer(value, number)
            (hashed if sigil else bare)[name.casefold()] = bound
    return hashed, bare


def scan_simplsharp_libraries(text: str, *, stock: Optional[bool] = None) -> tuple[str, ...]:
    names: list[str] = []
    for _, line in _directive_lines(text):
        hit = _SIMPLSHARP_LIBRARY.match(line)
        if hit and hit.group(2) not in names and stock in (None, hit.group(1).casefold() == "crestron"):
            names.append(hit.group(2))
    return tuple(names)


_SPAN_OPEN = "*PP*"
_SPAN_CLOSE = "*EPP*"


def remove_marked_spans(text: str) -> str:
    """The vendor strips marked spans even inside identifiers; retain newlines for diagnostics."""

    if _SPAN_OPEN not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    line_start = True
    while i < n:
        if line_start and not in_string and text[i] == "#":
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(text[i:end])
            i = end
            continue
        line_start = text[i] == "\n" or (line_start and text[i] in " \t\r")
        if text.startswith(_SPAN_OPEN, i):
            if in_string:
                raise SPlusTranslateError("inline span marker inside a string literal is not supported")
            end = text.find(_SPAN_CLOSE, i + len(_SPAN_OPEN))
            if end < 0:
                raise SPlusTranslateError("inline span marker is never closed")
            out.append("\n" * text.count("\n", i, end))
            i = end + len(_SPAN_CLOSE)
            continue
        ch = text[i]
        if in_string:
            if ch == "\\":
                out.append(text[i : i + 2])
                i += 2
                continue
            in_string = ch != '"' and ch != "\n"
        elif ch == '"':
            in_string = True
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(text[i:end])
            i = end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(text[i:end])
            i = end
            continue
        elif ch == "'" and (literal := _CHAR_LITERAL.match(text, i)):
            out.append(literal.group(0))
            i = literal.end()
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_SERIES_CONDITIONALS = {"if_series2": 2, "if_series3": 3, "if_series4": 4}
_CONDITIONAL_DIRECTIVES = frozenset({"if_defined", "if_not_defined", *_SERIES_CONDITIONALS})
_CONDITIONAL_NAME = re.compile(r"#(if_defined|if_not_defined|if_series[234]|else|endif)(?![A-Za-z0-9_$#])", re.I)
_CONDITIONAL_SUBJECT = re.compile(r"[ \t]+([A-Za-z_][A-Za-z0-9_#$]*)")
_PREPROCESSOR_TOKEN = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|'(?:\\.|[^'\\\n])*'"""
    # Help text is not source: a directive named in it conditions nothing.
    r"|(?m:^)[ \t]*#help_begin(?![A-Za-z0-9_$#])[\s\S]*?(?:#help_end|\Z)"
    r"|(?P<source_library>(?m:^)[ \t]*#[ \t]*(?:user|crestron)_library\b[^\n]*)"
    r"|(?<![A-Za-z0-9_$#])#(?:define_constant|if_defined|if_not_defined|if_series[234]|else|endif)(?![A-Za-z0-9_$#])",
    re.I,
)


_COMMENT_OR_BLANK = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")


def _ends_in_block_comment(line: str, in_comment: bool) -> bool:
    i = 0
    n = len(line)
    in_string = False
    while i < n:
        if in_comment:
            end = line.find("*/", i)
            if end < 0:
                return True
            in_comment = False
            i = end + 2
            continue
        pair = line[i : i + 2]
        ch = line[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            in_string = ch != '"'
        elif ch == '"':
            in_string = True
        elif pair == "//":
            return False
        elif pair == "/*":
            in_comment = True
            i += 1
        i += 1
    return in_comment


def _directive_lines(text: str):
    in_comment = False
    in_help = False
    for number, line in enumerate(text.splitlines(), 1):
        if in_help:
            in_help = "#help_end" not in line.casefold()
            continue
        if not in_comment and line.lstrip().startswith("#"):
            if re.match(r"[ \t]*#help_begin\b", line, re.I):
                in_help = "#help_end" not in line.casefold()
                continue
            yield number, line
        if in_comment or "/*" in line:
            in_comment = _ends_in_block_comment(line, in_comment)


def csharp_target(series) -> Optional[int]:
    """The series of the C# generation a compile for target ``series`` leaves: its last one; ``None`` when unstated."""

    if series is None:
        return None
    targets = set(series) & set(CSHARP_SERIES)
    return max(targets) if targets else None


def _lines_lost_in_dropped(text: str) -> int:
    """Lines the vendor does not count in dropped text: one for each line left inside a string, and each ``\\`` line join."""

    lost = 0
    in_string = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and in_string:
            join = text.startswith("\r\n", i + 1)
            if join or text.startswith("\n", i + 1):
                lost += 1
                i += 3 if join else 2
            else:
                i += 2
            continue
        if ch == '"':
            in_string = not in_string
        elif ch == "\n":
            lost += in_string
            in_string = False
        elif not in_string and text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        elif not in_string and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        i += 1
    return lost


def resolve_conditional_compilation(text: str, *, series: Optional[int] = None, import_library=None) -> str:
    """IF_DEFINED skips through its matching ENDIF, including ELSE; series conditionals take the ELSE branch."""

    if import_library is None and not _CONDITIONAL_NAME.search(text):
        return text
    defined = set(_PREDEFINED_CONSTANTS)
    out = []
    # Each frame records the enclosing state, whether the test holds, and whether it has seen an ELSE.
    frames = []
    active = True
    cursor, number = 0, 1

    def append(chunk: str, keep: bool):
        out.append(chunk if keep else " " + "\n" * (chunk.count("\n") - _lines_lost_in_dropped(chunk)))

    for match in _PREPROCESSOR_TOKEN.finditer(text):
        token = match.group()
        if match.lastgroup == "source_library":
            if import_library is None:
                continue
        elif token[0] != "#" or token[1:11].casefold() == "help_begin":
            continue
        chunk = text[cursor:match.start()]
        number += chunk.count("\n")
        append(chunk, active)
        cursor = match.end()
        if match.lastgroup == "source_library":
            if active:
                defined.update(import_library(token, number))
            out.append(" ")
            continue
        kind = token[1:].casefold()
        if kind == "define_constant":
            if active and (constant := _DEFINE_CONSTANT.match(text, match.start())):
                defined.add(constant.group(2).casefold())
            append(token, active)
            continue
        if kind == "endif":
            if not frames:
                raise SPlusTranslateError(f"line {number}: #ENDIF without a conditional directive")
            active = frames.pop()[0]
            append(token, active)
            continue
        if kind == "else":
            if not frames:
                raise SPlusTranslateError(f"line {number}: #ELSE where the conditional region being read takes none")
            parent, holds, series_region, seen, opened, body_start = frames[-1]
            if not parent:
                if any(frame[0] and frame[2] and not frame[1] for frame in frames):
                    raise SPlusTranslateError(f"line {number}: #ELSE of a conditional nested in a dropped series region is not supported")
            elif series_region and not seen:
                frames[-1] = parent, holds, series_region, True, opened, body_start
                # A series test with nothing in its body leaves no ELSE body at all.
                active = not holds and bool(_COMMENT_OR_BLANK.sub("", text[body_start:match.start()]).strip())
            elif active or seen:
                raise SPlusTranslateError(f"line {number}: #ELSE where the conditional region being read takes none")
            out.append(" ")
            continue
        if kind in _SERIES_CONDITIONALS:
            if not active:
                raise SPlusTranslateError(f"line {number}: a series conditional inside a dropped conditional region is not supported")
            named = _SERIES_CONDITIONALS[kind]
            if named != 2 and series is None:
                raise SPlusTranslateError(f"line {number}: conditional directive #{kind} needs the target series")
            holds = named != 2 and named == series
        else:
            subject = _CONDITIONAL_SUBJECT.match(text, cursor)
            if subject is None:
                raise SPlusTranslateError(f"line {number}: malformed conditional directive #{kind}")
            cursor = subject.end()
            holds = (subject.group(1).casefold() in defined) == (kind == "if_defined")
        append(text[match.start():cursor], active)
        frames.append((active, holds, kind in _SERIES_CONDITIONALS, False, number, cursor))
        active = active and holds
    if frames:
        raise SPlusTranslateError(f"line {frames[-1][4]}: conditional directive is never closed with #ENDIF")
    out.append(text[cursor:])
    return "".join(out)


def active_source(text: str, *, series: Optional[int], import_library=None) -> str:
    """The source visible to one compiler pass, preserving source line numbers."""
    text = re.sub(r"\r(?!\n)", "\r\n", text)
    return resolve_conditional_compilation(remove_marked_spans(text.removeprefix("\ufeff")), series=series, import_library=import_library)


def tokenize(text: str, directives: Optional[dict] = None, *, series: Optional[int] = None,
             imported_constants: str | None = None) -> tuple[list[Token], dict[str, int]]:
    """The last live storage directive sets the module default."""

    if imported_constants is None:
        text = active_source(text, series=series)
    if directives is not None:
        directives["simplsharp_libraries"] = scan_simplsharp_libraries(text)
    constants, bare_constants = _scan_define_constants((imported_constants or "") + text)
    tokens: list[Token] = []
    i = 0
    n = len(text)
    line = 1
    at_line_start = True
    seen_encoding = 0

    def skip_directive_line() -> None:
        nonlocal i, line
        while i < n and text[i] != "\n":
            i += 1

    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            at_line_start = True
            continue
        if ch in " \t\r\xa0":
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    line += 1
                i += 1
            i += 2
            at_line_start = False
            continue
        if ch == "#" and (at_line_start or _CONDITIONAL_NAME.match(text, i)):
            start_line = line
            i += 1
            m = _IDENT_START.match(text, i)
            if not m:
                raise SPlusTranslateError(f"line {start_line}: malformed directive")
            j = i
            while j < n and _DIRECTIVE_CONT.match(text, j):
                j += 1
            directive = text[i:j].casefold()
            if directives is not None and directive in {
                "symbol_name", "category", "hint", "define_constant", "default_volatile", "default_nonvolatile",
                "help_begin", "help_pdf_file", "help", "output_shift", "digital_expand", "analog_serial_expand",
                *_STRING_ENCODINGS,
            }:
                gaps = directives.setdefault("directive_gaps", {})
                gaps[len(tokens)] = gaps.get(len(tokens), 0) + 1
            i = j
            if directive == "define_constant":
                skip_directive_line()
                continue
            if directive in _CONDITIONAL_DIRECTIVES:
                if directive in ("if_defined", "if_not_defined"):
                    i = _CONDITIONAL_SUBJECT.match(text, i).end()
                at_line_start = False
                tokens.append(Token("conditional", directive, start_line))
                continue
            if directive == "endif":
                if directives is not None:
                    # A closed conditional region holds a class member position, whatever it contained.
                    gaps = directives.setdefault("directive_gaps", {})
                    gaps[len(tokens)] = gaps.get(len(tokens), 0) + 1
                at_line_start = False
                tokens.append(Token("endif", directive, start_line))
                continue
            if directive == "begin_parameter_properties":
                while i < n:
                    if text[i] == "\n":
                        line += 1
                    if text.lower().startswith("#end_parameter_properties", i):
                        skip_directive_line()
                        break
                    i += 1
                continue
            if directive in _HEADER_ARGUMENTS:
                start = i
                skip_directive_line()
                if not _HEADER_ARGUMENTS[directive].fullmatch(text[start:i]):
                    raise SPlusTranslateError(f"line {start_line}: unsupported #{directive.upper()} argument")
                tokens.append(Token("header_directive", directive, start_line))
                continue
            if directive == "help_begin":
                while i < n:
                    if text[i] == "\n":
                        line += 1
                    if text.lower().startswith("#help_end", i):
                        skip_directive_line()
                        break
                    i += 1
                else:
                    raise _source_error(line, 1700, f"end of file before #HELP_END for #HELP_BEGIN on line {start_line}")
                continue
            if directive in _IGNORABLE_DIRECTIVES:
                if directive in _STRING_ENCODINGS and (seen_encoding := seen_encoding + 1) > 1:
                    # The vendor compiler takes one encoding directive and rejects a second.
                    raise SPlusTranslateError(f"line {start_line}: an encoding directive is already set")
                if directives is not None:
                    if directive in ("default_nonvolatile", "default_volatile"):
                        directives["default_nonvolatile"] = directive == "default_nonvolatile"
                    elif directive in ("enable_trace", "print_to_trace"):
                        directives[directive] = True
                    elif directive in _STRING_ENCODINGS:
                        directives["string_encoding"] = _STRING_ENCODINGS[directive]
                        directives["header_encoding"] = _HEADER_ENCODINGS[directive]
                skip_directive_line()
                continue
            if directive in _LIBRARY_DIRECTIVES:
                if directives is not None:
                    directives.setdefault("library_line", start_line)
                skip_directive_line()
                continue
            if directive in _SOURCE_LIBRARY_DIRECTIVES:
                raise SPlusTranslateError(f"line {start_line}: #{directive.upper()} requires a resolved SIMPL+ source library")
            raise SPlusTranslateError(
                f"line {start_line}: unsupported preprocessor directive #{directive}"
            )
        if ch == "#":
            # Inline constant reference, e.g. "Search$[#ELEMENT_LEN]".
            start_line = line
            i += 1
            m = _IDENT_START.match(text, i)
            if not m:
                raise SPlusTranslateError(f"line {start_line}: malformed constant ref")
            j = i
            while j < n and _IDENT_CONT.match(text, j):
                j += 1
            name = text[i:j]
            i = j
            at_line_start = False
            value = constants.get(name.casefold())
            if value is None:
                tokens.append(Token("name", "#" + name, start_line))
            else:
                tokens.append(Token("string", value, start_line) if isinstance(value, str) else Token("number", str(value), start_line))
            continue
        if ch == '"':
            start_line = line
            value, i, lines = _read_string(text, i + 1)
            if i > n:
                raise _source_error(start_line, 1400, "string literal has no closing quote")
            line += lines
            tokens.append(Token("string", value, start_line))
            at_line_start = False
            continue
        if ch == "'":
            # A character literal is the code of its character.
            start_line = line
            literal = _CHAR_LITERAL.match(text, i)
            if literal is None:
                raise SPlusTranslateError(f"line {start_line}: unsupported character literal")
            tokens.append(Token("number", str(_char_literal_code(literal.group(1))), start_line))
            i = literal.end()
            at_line_start = False
            continue
        if ch in "0123456789":
            start_line = line
            j = i
            if ch == "0" and i + 1 < n and text[i + 1] in "xX":
                j = i + 2
                while j < n and text[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j == i + 2:
                    value = 0
                else:
                    value = _source_integer(text[i:j], line)
                tokens.append(Token("number", str(value), start_line))
            else:
                while j < n and text[j] in "0123456789":
                    j += 1
                tokens.append(Token("number", text[i:j], start_line))
            i = j
            at_line_start = False
            continue
        if _IDENT_START.match(ch):
            start_line = line
            j = i
            while j < n and _IDENT_CONT.match(text, j):
                j += 1
            tokens.append(Token("name", text[i:j], start_line))
            i = j
            at_line_start = False
            continue
        matched = False
        for sym in _MULTI_SYM:
            if text.startswith(sym, i):
                tokens.append(Token("sym", sym, line))
                i += len(sym)
                matched = True
                at_line_start = False
                break
        if matched:
            continue
        if ch in _SINGLE_SYM:
            tokens.append(Token("sym", ch, line, ch in "{}" and text[i + 1:i + 2] == ch))
            i += 1
            at_line_start = False
            continue
        raise SPlusTranslateError(f"line {line}: unexpected character {ch!r}")

    tokens.append(Token("eof", "", line))
    return tokens, bare_constants


@dataclass(frozen=True)
class Num:
    value: int
    spelling: str = ""


@dataclass(frozen=True)
class Str:
    value: str


@dataclass(frozen=True)
class Ident:
    name: str
    line: int = field(default=0, compare=False, repr=False)


@dataclass(frozen=True)
class Index:
    base: object
    index: object


@dataclass(frozen=True)
class Call:
    name: str
    args: tuple
    line: int = field(default=0, compare=False, repr=False)


@dataclass(frozen=True)
class Unary:
    op: str
    operand: object
    grouped: bool = False


@dataclass(frozen=True)
class Binary:
    op: str
    left: object
    right: object
    grouped: bool = False


@dataclass(frozen=True)
class Member:
    """``obj.Name`` -- a field/property read on a SIMPL# object."""

    base: object
    name: str


@dataclass(frozen=True)
class MethodCall:
    """``obj.Name(args)`` -- an instance method call on a SIMPL# object."""

    base: object
    name: str
    args: tuple


Expr = Union[Num, Str, Ident, Index, Call, Unary, Binary, Member, MethodCall]


@dataclass
class Assign:
    target: Expr
    value: Expr
    line: int = 0


@dataclass
class ExprStmt:
    call: Call
    line: int = 0
    #: Written ``CALL name(...)``: the callee must be a function the module declares.
    keyword: bool = False


@dataclass
class MakeString:
    dest: Expr
    fmt: str
    args: tuple
    line: int = 0


@dataclass
class Block:
    body: list
    line: int = 0


@dataclass
class If:
    cond: Expr
    then: list
    else_: Optional[object]  # list[Stmt] | If | None
    line: int = 0
    then_braces: bool = True
    else_braces: bool = False


@dataclass
class For:
    var: str
    start: Expr
    end: Expr
    step: Optional[Expr]
    body: list
    line: int = 0
    braces: bool = True


@dataclass
class CSwitch:
    subject: Expr
    cases: list  # list[tuple[list[int], list[Stmt]]]
    line: int = 0
    default: Optional[list] = None


@dataclass
class Switch:
    subject: Expr
    cases: list  # list[tuple[Expr, list[Stmt]]]
    default: Optional[list]
    line: int = 0


@dataclass
class Terminate:
    line: int = 0


@dataclass
class LoopJump:
    keyword: str
    line: int


@dataclass
class Empty:
    line: int = 0
    #: A conditional directive's place in a block: the line is stamped and nothing else is written.
    directive: bool = False
    #: A conditional region ends with an unstamped blank line.
    silent: bool = False


@dataclass
class LocalDecl:
    kind: str  # a variable keyword | 'file_info' | 'structure' or 'object' (a type named by ``type_name``)
    names: list  # list[tuple[str, Optional[int]]]: each name with its bound, a string's capacity
    line: int = 0
    type_name: str = ""
    # The leading bound of a name declared with two, by case-folded name: a string array's count, a 2-D array's first dimension.
    outer: dict = field(default_factory=dict)


@dataclass
class Wait:
    duration: Expr
    body: list
    line: int = 0
    label: Optional[str] = None  # ``WAIT (time, label)``: a wait other statements can name
    token: int = 0  # the WAIT keyword's position in the module's tokens: unlabelled waits are numbered in source order
    braces: bool = True


@dataclass
class While:
    cond: Expr
    body: list
    line: int = 0
    braces: bool = True


@dataclass
class DoUntil:
    """``DO { ... } UNTIL (cond);``: the body runs, then again while the condition is false."""

    body: list
    cond: Expr
    line: int = 0


@dataclass(frozen=True)
class Param:
    name: str
    kind: str  # a number keyword of ``_LOCAL_CTYPE`` | 'string' | 'file_info' | 'structure' (a type named by ``type_name``)
    by_ref: bool = False  # BYREF or READONLYBYREF: the caller's variable itself
    array: bool = False  # declared ``name[]``
    type_name: str = ""
    by_value: bool = False


@dataclass
class HelperFunction:
    name: str
    body: list
    params: list = field(default_factory=list)  # list[Param]
    result: str = ""  # '' (no value) | a number keyword of ``_LOCAL_CTYPE`` | 'string'

    @property
    def returns(self) -> bool:
        return bool(self.result)

    @property
    def string_result(self) -> bool:
        return self.result == "string"


@dataclass(frozen=True)
class SourceExports:
    namespace: str
    class_name: str
    helpers: tuple[HelperFunction, ...]


@dataclass
class CallbackFunction:
    """``CALLBACK FUNCTION`` / ``INTEGER_FUNCTION`` / ``STRING_FUNCTION``: a delegate target a SIMPL# object calls."""

    name: str
    body: list
    params: list[Param] = field(default_factory=list)
    returns: str = ""  # '' (no value) | a number keyword | 'string'


@dataclass
class GatherHandler:
    """``CALLBACK GATHEREVENTHANDLER Name(GatherEventArgs args) { ... }``: what an asynchronous gather calls when it ends."""

    name: str
    args_name: str
    body: list


@dataclass
class Return:
    value: Optional[Expr]
    line: int = 0


@dataclass
class Try:
    body: list
    handler: list
    line: int = 0


Stmt = Union[
    Assign, ExprStmt, MakeString, Block, If, For, CSwitch, Switch, Terminate, LoopJump, Empty,
    LocalDecl, Wait, Return, While, Try, DoUntil,
]


def _returns_at_top_level(statements: list) -> bool:
    # The vendor drops a value function's default return only after a RETURN directly in its body.
    return any(isinstance(stmt, Return) for stmt in statements)


@dataclass
class Decl:
    kind: str
    name: str
    array_count: Optional[int]
    string_len: Optional[int]


@dataclass
class GlobalVar:
    kind: str  # a number keyword of ``_LOCAL_CTYPE`` | 'string'
    name: str
    length: Optional[int]
    array_count: Optional[int] = None
    # Second dimension of a genuine 2-D ``INTEGER name[N][M]`` array; never set for ``string``.
    array_count2: Optional[int] = None
    #: Kept in the processor's non-volatile memory, through the module's ``SplusNVRAM`` object.
    stored: bool = False
    encoding: Optional[str] = None


@dataclass
class StructMember:
    kind: str  # a number keyword of ``_LOCAL_CTYPE`` | 'string'
    name: str
    length: Optional[int] = None  # string capacity
    array_count: Optional[int] = None  # elements of an array
    array_count2: Optional[int] = None  # second dimension of a two-dimensional number array


@dataclass
class StructType:
    name: str
    members: list  # list[StructMember]
    stored_members: bool


@dataclass
class StructVar:
    type_name: str
    name: str
    array_count: Optional[int] = None
    stored: bool = False


@dataclass(frozen=True)
class PublicSlot:
    """Preserve array syntax even for a single element because it changes the published cue."""

    kind: str
    name: Optional[str]
    count: int = 1
    array: bool = False


@dataclass
class ObjectVar:
    """A global whose type comes from a ``#USER_SIMPLSHARP_LIBRARY``."""

    type_name: str
    name: str
    bound: Optional[int] = None


@dataclass
class RuntimeInfoVar:
    name: str
    kind: str
    bound: Optional[int] = None


@dataclass
class MutexVar:
    name: str


@dataclass
class SocketVar:
    kind: str  # one of SOCKET_TYPES
    name: str
    size: int


@dataclass
class EventBlock:
    triggers: list  # list[tuple[str, str]]  (kind, signal name)
    body: list
    threadsafe: bool = False


@dataclass
class EventHandlerDef:
    name: str
    sender_type: str
    sender_name: str
    args_type: Optional[str]
    args_name: Optional[str]
    body: list


@dataclass
class FunctionMain:
    body: list


@dataclass
class Module:
    field_items: list  # list[Decl | GlobalVar | StructVar | ObjectVar | SocketVar | RuntimeInfoVar], source order
    events: list
    function_main: Optional[FunctionMain]
    helpers: list
    simplsharp_libraries: tuple = ()
    library_line: int = field(default=0, kw_only=True)
    method_positions: list = field(default_factory=list, kw_only=True)
    event_handlers: list = field(default_factory=list)
    public_slots: tuple = ()
    callbacks: list = field(default_factory=list)
    gather_handlers: list = field(default_factory=list)
    structures: list = field(default_factory=list)
    #: ``#ENABLE_TRACE`` is present: without it the vendor leaves every TRACE call out of the output.
    trace_enabled: bool = False
    #: ``#PRINT_TO_TRACE`` is present: the vendor writes every PRINT as it writes a TRACE.
    print_to_trace: bool = False
    #: Whether the module's storage default is non-volatile (its last ``#DEFAULT_*`` directive).
    default_stored: bool = False
    #: The encoding the module's strings are constructed with, as the generated code names it.
    string_encoding: str = _ASCII_ENCODING


_NUMERIC_PARAMETER_TYPES = {
    "integer_parameter": "UShortParameter",
    "signed_integer_parameter": "ShortParameter",
    "long_integer_parameter": "UIntParameter",
    "signed_long_integer_parameter": "IntParameter",
}
IO_TYPE_KEYWORDS = {
    "digital_input",
    "digital_output",
    "analog_input",
    "analog_output",
    "string_input",
    "buffer_input",
    "string_output",
    *_NUMERIC_PARAMETER_TYPES,
    "string_parameter",
}
STRING_KINDS = {"string_input", "buffer_input", "string_output", "string_parameter"}
EVENT_KEYWORDS = {"change", "push", "release"}
SOCKET_TYPES = {"tcp_client": "SplusTcpClient", "tcp_server": "SplusTcpServer", "udp_socket": "SplusUdpSocket"}
#: The runtime socket set-up the generator writes at the head of the first ``LogosSplusInitialize`` of a compile.
SOCKET_SETUP = (
    "SocketInfo __socketinfo__ = new SocketInfo( 1, this );",
    "InitialParametersClass.ResolveHostName = __socketinfo__.ResolveHostName;",
)
#: Control-system series a SIMPL+ compile can target; only the 3- and 4-Series targets are generated as C#.
TARGET_SERIES = (2, 3, 4)
CSHARP_SERIES = (3, 4)


@dataclass
class CompileSession:
    """Socket setup is emitted once per compile session and unlabeled WAIT numbering spans modules and targets."""

    socket_setup_pending: bool = True
    # A fresh compiler starts the WAIT counter at zero. Reusing the process preserves it across invocations.
    unlabelled_waits: int = 0

    def generate(self, passes: int = 1) -> bool:
        """Whether the last of ``passes`` generations of one module carries the set-up; any generation consumes it."""

        emitted = self.socket_setup_pending and passes == 1
        if passes:
            self.socket_setup_pending = False
        return emitted

    def number_waits(self, count: int, passes: int = 1) -> int:
        """The number the last of ``passes`` generations gives the first of a module's ``count`` unlabelled waits."""

        first = self.unlabelled_waits + count * (passes - 1)
        self.unlabelled_waits += count * passes
        return first


def carries_socket_setup(assembly: bytes) -> bool:
    """Whether a compiled module was generated with :data:`SOCKET_SETUP`: only that set-up constructs a ``SocketInfo``."""

    from .splus_assembly_identity import references_member

    return references_member(assembly, "Crestron.Logos.SplusObjects", "SocketInfo", ".ctor")


_UNLABELLED_WAIT_FIELD = re.compile(r"__SPLS_TMPVAR__WAITLABEL_(\d+)___Callback")


def first_unlabelled_wait(assembly: bytes) -> int:
    """A module without an unlabelled WAIT leaves the initial session counter unobservable."""

    from .splus_assembly_identity import field_names

    numbers = [int(match.group(1)) for name in field_names(assembly) if (match := _UNLABELLED_WAIT_FIELD.fullmatch(name))]
    return min(numbers, default=0)


def header_encoding(text: str, *, series: Optional[int] = None, imported_constants: str | None = None) -> int:
    """The encoding the vendor's interface header states for a module: its encoding directive's number, 0 without one."""

    directives: dict = {}
    tokenize(text, directives, series=series, imported_constants=imported_constants)
    return directives.get("header_encoding", 0)


def csharp_passes(series) -> int:
    """How many C# generations one compile of a module makes for target ``series``; ``None`` is one target."""

    if series is None:
        return 1
    targets = set(series)
    unknown = sorted(targets - set(TARGET_SERIES), key=str)
    if unknown:
        raise SPlusTranslateError(f"unknown target series {unknown}")
    passes = len(targets & set(CSHARP_SERIES))
    if not passes:
        raise SPlusTranslateError("no 3-Series or 4-Series target: the compile generates no C#")
    return passes
SOCKET_EVENTS = {
    "socketconnect": "OnSocketConnect",
    "socketdisconnect": "OnSocketDisconnect",
    "socketreceive": "OnSocketReceive",
    "socketstatus": "OnSocketStatus",
}
# Socket properties, by the socket kinds that carry them, as the vendor's output shows.
_SOCKET_PROPERTIES = {
    "socketstatus": ("SocketStatus", ("tcp_client", "tcp_server")),
    "socketrxbuf": ("SocketRxBuf", ("tcp_client", "tcp_server", "udp_socket")),
}
_LOCAL_CTYPE = {"integer": "ushort", "long_integer": "uint", "signed_integer": "short", "signed_long_integer": "int"}
_NUMBER_KIND = {ctype: kind for kind, ctype in _LOCAL_CTYPE.items()}
_VARIABLE_KINDS = frozenset(_LOCAL_CTYPE) | {"string"}
#: How an analog input reads when it is assigned whole to a variable of that C# type.
_ANALOG_ACCESSOR = {"ushort": "UshortValue", "uint": "UintValue", "short": "ShortValue", "int": "IntValue"}
#: The C# primitives a library method can declare for a number it takes; only the four SIMPL+ number types are typed from them.
_NUMERIC_PARAMETERS = frozenset({"bool", "byte", "char", "double", "float", "int", "long", "sbyte", "short", "uint", "ulong", "ushort"})
# The constants the language predefines, with the values the vendor compiler writes for them.
_PREDEFINED_CONSTANTS = {
    name.casefold(): value
    for name, value in {
        "ON": 1, "OFF": 0, "ENCODING_ASCII": 1, "ENCODING_UTF16": 2, "ENCODING_INHERIT": 3, "SIGNAL_DEFAULT_VALUE": 100000,
        "SOCKET_INVALID_SOCKET": -1, "SOCKET_NO_CONNECT_TASK": -2, "SOCKET_NO_DNS_RESOLVE": -3,
        "SOCKET_INVALID_PORT_NUMBER": -4, "SOCKET_NOT_CONNECTED": -5, "SOCKET_STRING_TOO_SMALL": -6,
        "SOCKET_CLIENT_CONNECTED": -7, "SOCKET_CLIENT_CONNECT_IN_PROGRESS": -8, "SOCKET_ETHERNET_NOT_INITIALIZED": -9,
        "RAMP_BOUNDS": -20, "RAMP_INVALID": -15, "RAMP_NO_CREATE": -14, "RAMP_BAD_POINTER": -13,
        "RAMP_ILLEGAL_ISABSOLUTE": -12, "RAMP_NO_SIGNAL": -8, "RAMP_SUCCESS": 0, "RAMP_DIFFERENT_RAMP": 0,
        "RAMP_SAME_RAMP": 1, "RAMP_RAMP_PRESENT": 1, "RAMP_NO_RAMP": 2, "RAMP_NO_RAMP_PRESENT": 3,
        "RAMP_ILLEGAL_TARGET_VALUE": -21, "RAMP_ILLEGAL_BASE_VALUE": -22,
        "_O_RDONLY": 0, "_O_WRONLY": 1, "_O_RDWR": 2, "_O_APPEND": 8, "_O_CREAT": 256, "_O_TRUNC": 512, "_O_EXCL": 1024,
        "_O_TEXT": 16384, "_O_BINARY": 32768,
        "ENOENT": -3024, "EMFILE": -3019, "EEXIST": -3025, "EACCES": -3021, "EBADF": -3020,
        "SEEK_SET": 0, "SEEK_CUR": 1, "SEEK_END": 2,
        "ARDONLY": 1, "AHIDDEN": 2, "ASYSTEM": 4, "AVOLUME": 8, "ADIRENT": 16, "ARCHIVE": 32,
        "FILE_BAD_USER": -3000, "FILE_NO_DISK": -3004, "FILE_LONGPATH": -3017, "FILE_INVNAME": -3018,
        "FILE_PEMFILE": -3019, "FILE_BADFILE": -3020, "FILE_ACCES": -3021, "FILE_NOSPC": -3022, "FILE_SHARE": -3023,
        "FILE_NOFILE": -3024, "FILE_EXIST": -3025, "FILE_NVALFP": -3026, "FILE_MAXFILE_SIZE": -3027,
        "FILE_NOEMPTY": -3028, "FILE_INVPARM": -3029, "FILE_INVPARCMB": -3030, "FILE_NO_MEMORY": -3031,
        "FILE_NO_BLOCK": -3032, "FILE_NO_FINODE": -3033, "FILE_NO_DROBJ": -3034, "FILE_IO_ERROR": -3035,
        "FILE_INTERNAL": -3036, "FILE_UNAUTH": -4000, "FILE_TYPEUNSUPP": -4001, "FILE_INVENC": -4002,
        "FILE_BINERR": -4003, "FILE_CORRUPT": -4004, "FILE_NEWER_VERSION": -4005,
        "SMTP_OK": 0, "SMTP_ERROR_FATAL": -1, "SMTP_ERROR_ILLEGAL_CMD": -2, "SMTP_ERROR_CONNECT": -3,
        "SMTP_ERROR_SEND": -4, "SMTP_ERROR_RECV": -5, "SMTP_ERROR_NU_CONNECT": -6, "SMTP_ERROR_NU_BUFFERS": -7,
        "SMTP_ERROR_AUTHENTICATION": -8, "SMTP_ERROR_AUTH_LOGIN_UNSUPPORTED": -9, "SMTP_FAILURE_TO_RCPT_COMMAND": 3,
        "SMTP_FAILURE_CC_RCPT_COMMAND": 4, "SMTP_FAILURE_DATA_COMMAND": 5, "SMTP_FAILURE_MAIL_COMMAND": 2,
        "SMTP_FAILURE_ATTACHMENT_OPEN": 6,
        "unitDecimal": 1, "unitTime": 16, "unitHex": 2, "unitPercent": 4, "unitTicks": 32, "unitCharacter": 8,
        "unitString": 4096, "SPLUS_EXCEPTION_UNKNOWN": -4000, "SPLUS_EXCEPTION_OUT_OF_RANGE": -4001,
    }.items()
}
_FUNCTION_RESULT = {
    "function": "",
    "integer_function": "integer",
    "signed_integer_function": "signed_integer",
    "long_integer_function": "long_integer",
    "signed_long_integer_function": "signed_long_integer",
    "string_function": "string",
}
# A gather handler's keyword, its parameter type, and that type's members as the runtime spells them.
_GATHER_HANDLER = "gathereventhandler"
_GATHER_ARGS = "gathereventargs"
_GATHER_MEMBERS = {"results": ("Results", "number"), "rxstring": ("RxString", "string"), "input": ("Input", "input")}
#: The language's own structure describing one found file; a function may declare variables of it.
_FILE_INFO = "file_info"
_RAMP_INFO = "ramp_info"
_STRUCTURE = "structure"


class _Parser:
    def __init__(
        self,
        tokens: Sequence[Token],
        *,
        bare_constants: Optional[dict] = None,
        simplsharp_libraries: Sequence[str] = (),
        default_stored: bool = False,
    ) -> None:
        self.tokens = tokens
        self.i = 0
        self.in_loop = False
        self.module_names: dict[str, str] = {}
        self.wait_labels: set[str] = set()
        self.bare_constants = dict(bare_constants or {})
        self.default_stored = default_stored
        self.struct_types: dict[str, StructType] = {}
        self.simplsharp_libraries = tuple(simplsharp_libraries)
        # Names declared as SIMPL# object globals; only these may carry a member access, so ``foo.Bar`` fails closed elsewhere.
        self.object_vars: dict[str, str] = {}
        #: Public-face slot runs in source order, ``_SKIP_`` included.
        self.public_slots: list[PublicSlot] = []

    @property
    def cur(self) -> Token:
        return self.tokens[self.i]

    def _kw(self) -> str:
        tok = self.cur
        return tok.value.casefold() if tok.kind == "name" else ""

    def _advance(self) -> Token:
        tok = self.cur
        self.i += 1
        return tok

    def _sym(self, value: str) -> bool:
        return self.cur.kind == "sym" and self.cur.value == value

    def _expect_sym(self, sym: str) -> Token:
        if self.cur.kind != "sym" or self.cur.value != sym:
            reason = f"expected {sym!r}, got {describe_token(self.cur)}"
            if sym in (";", "]"):
                raise _source_error(self.cur.line, 1002, reason)
            raise SPlusTranslateError(f"line {self.cur.line}: {reason}")
        return self._advance()

    def _expect_name(self) -> Token:
        if self.cur.kind != "name":
            raise SPlusTranslateError(
                f"line {self.cur.line}: expected identifier, got {describe_token(self.cur)}"
            )
        return self._advance()

    def _declared_name(self) -> Token:
        token = self._expect_name()
        if token.value.casefold() in _RESERVED_NAMES:
            raise _source_error(token.line, 1000, f"{token.value!r} is a reserved SIMPL+ name")
        return token

    def _module_name(self, kind: str = "", *, main: bool = False) -> str:
        token = self._expect_name() if main else self._declared_name()
        key = token.value.casefold()
        if key in self.module_names:
            raise _source_error(token.line, 1000, f"{token.value!r} is declared twice")
        self.module_names[key] = kind
        return token.value

    def _expect_kw(self, keyword: str) -> Token:
        if self._kw() != keyword:
            raise SPlusTranslateError(
                f"line {self.cur.line}: expected {keyword!r}, got {describe_token(self.cur)}"
            )
        return self._advance()

    def parse_expr(self) -> Expr:
        return self._parse_or()

    def _parse_or(self) -> Expr:
        left = self._parse_and()
        while self.cur.value == "||" or self._kw() == "or":
            self._advance()
            right = self._parse_and()
            left = Binary("||", left, right)
        return left

    def _parse_and(self) -> Expr:
        left = self._parse_bit_or()
        while self.cur.value == "&&" or self._kw() == "and":
            self._advance()
            right = self._parse_bit_or()
            left = Binary("&&", left, right)
        return left

    def _parse_bit_or(self) -> Expr:
        left = self._parse_bit_xor()
        while self.cur.value == "|":
            self._advance()
            left = Binary("|", left, self._parse_bit_xor())
        return left

    def _parse_bit_xor(self) -> Expr:
        left = self._parse_bit_and()
        while self.cur.value == "^":
            self._advance()
            left = Binary("^", left, self._parse_bit_and())
        return left

    def _parse_bit_and(self) -> Expr:
        left = self._parse_equality()
        while self.cur.value == "&":
            self._advance()
            left = Binary("&", left, self._parse_equality())
        return left

    def _parse_equality(self) -> Expr:
        left = self._parse_relational()
        while self.cur.value in ("=", "<>", "!="):
            op = self._advance().value
            right = self._parse_relational()
            left = Binary("==" if op == "=" else "!=", left, right)
        return left

    def _signed(self, symbols: tuple) -> bool:
        """Whether a signed operator stands here: the letter S ahead of one of ``symbols``, where an operator is due."""

        if self._kw() != "s":
            return False
        following = self.tokens[self.i + 1]
        return following.kind == "sym" and following.value in symbols

    def _parse_relational(self) -> Expr:
        left = self._parse_shift()
        while self.cur.value in ("<", ">", "<=", ">=") or self._signed(("<", ">", "<=", ">=")):
            if self.cur.kind == "name":
                # ``S<`` and its kind: the vendor compiler writes the plain comparison.
                self._advance()
            op = self._advance().value
            right = self._parse_shift()
            left = Binary(op, left, right)
        return left

    def _parse_shift(self) -> Expr:
        left = self._parse_additive()
        while self.cur.doubled_brace or self.cur.kind == "sym" and self.cur.value in ("<<", ">>"):
            rotate = self.cur.doubled_brace
            op = self._advance().value
            if rotate:
                op += self._advance().value
            right = self._parse_additive()
            left = Binary(op, left, right)
        return left

    def _parse_additive(self) -> Expr:
        left = self._parse_mult()
        while self.cur.value in ("+", "-"):
            op = self._advance().value
            right = self._parse_mult()
            left = Binary(op, left, right)
        return left

    def _parse_mult(self) -> Expr:
        left = self._parse_unary()
        while self.cur.value in ("*", "/", "%") or self._kw() in ("mod", "umod") or self._signed(("/",)):
            op = self._advance().value
            if op.casefold() in ("mod", "umod"):
                op = "%"
            elif op.casefold() == "s":
                self._advance()
                op = "s/"
            right = self._parse_unary()
            left = Binary(op, left, right)
        return left

    def _parse_unary(self) -> Expr:
        if self._sym("-"):
            self._advance()
            return Unary("-", self._parse_unary())
        if self._sym("!"):
            self._advance()
            return Unary("!", self._parse_unary())
        if self._kw() == "not":
            self._advance()
            return Unary("~", self._parse_unary())
        return self._parse_primary()

    def _parse_primary(self) -> Expr:
        tok = self.cur
        if tok.kind == "number":
            self._advance()
            return Num(_source_integer(tok.value, tok.line), tok.value)
        if tok.kind == "string":
            self._advance()
            return Str(tok.value)
        if tok.kind == "sym" and tok.value == "(":
            self._advance()
            expr = self.parse_expr()
            self._expect_sym(")")
            return replace(expr, grouped=True) if isinstance(expr, (Unary, Binary)) else expr
        if tok.kind == "name":
            name = self._advance().value
            if self.cur.value == "(":
                return self._parse_call(tok)
            if (
                self.cur.value != "."
                and name.casefold() in self.bare_constants
            ):
                # ``#DEFINE_CONSTANT NAME value``: a bare identifier that is a compile-time literal, not a variable.
                value = self.bare_constants[name.casefold()]
                return Str(value) if isinstance(value, str) else Num(value)
            if name.casefold() in _PREDEFINED_CONSTANTS and self.cur.value not in ("[", "."):
                return Num(_PREDEFINED_CONSTANTS[name.casefold()])
            node: Expr = Ident(name, tok.line)
            while self.cur.value in ("[", "."):
                if self.cur.value == "[":
                    self._advance()
                    idx = self.parse_expr()
                    self._expect_sym("]")
                    node = Index(node, idx)
                    continue
                self._advance()
                member = self._expect_name().value
                if self.cur.value == "(":
                    node = MethodCall(node, member, self._parse_call_args())
                else:
                    node = Member(node, member)
            return node
        raise SPlusTranslateError(f"line {tok.line}: unexpected token {tok.value!r}")

    def _parse_call(self, token: Token) -> Call:
        args = self._parse_call_args()
        name = token.value.casefold()
        if name in ("cancelwait", "pausewait", "resumewait", "retimewait") and len(args) == (2 if name == "retimewait" else 1):
            label = args[-1]
            if isinstance(label, Ident) and label.name.casefold() not in self.wait_labels:
                raise _source_error(token.line, 1311, f"WAIT label {label.name!r} must be declared before {token.value}")
        return Call(token.value, args, token.line)

    def _parse_call_args(self) -> tuple:
        self._expect_sym("(")
        args: list = []
        if not self._sym(")"):
            args.append(self.parse_expr())
            while self.cur.value == ",":
                self._advance()
                args.append(self.parse_expr())
        self._expect_sym(")")
        return tuple(args)

    def _bracket_int(self) -> int:
        self._expect_sym("[")
        value = self._bound()
        self._expect_sym("]")
        return value

    def _bound(self) -> int:
        if self.cur.kind == "number":
            token = self._advance()
            return _source_integer(token.value, token.line)
        if self.cur.kind == "name" and isinstance(self.bare_constants.get(self.cur.value.casefold()), int):
            return self.bare_constants[self._advance().value.casefold()]
        raise SPlusTranslateError(f"line {self.cur.line}: array bound must be a literal or constant")

    def _io_bounds(self) -> list[list[int]]:
        groups: list[list[int]] = []
        while self.cur.value == "[":
            self._advance()
            bounds = [self._bound()]
            while self.cur.value == ",":
                self._advance()
                bounds.append(self._bound())
            self._expect_sym("]")
            groups.append(bounds)
        return groups

    def parse_io_declarations(self, kind: str) -> list[Decl]:
        self._advance()
        decls: list[Decl] = []
        while True:
            if self._kw() == "_skip_":
                self._advance()
                count = self._bracket_int() if self.cur.value == "[" else 1
                # A _SKIP_ takes no managed const index but occupies its slot; a .ush is reconciled against the public slot order.
                self.public_slots.append(PublicSlot(kind, None, count))
            else:
                name = self._module_name(kind)
                groups = self._io_bounds()
                dims = [bound for group in groups for bound in group]
                if kind == "string_output":
                    # Outputs never carry a receive-buffer capacity: the first bracket is the array count, like digital/analog.
                    array_count = dims[0] if dims else None
                    if len(dims) > 2:
                        raise SPlusTranslateError(
                            f"declaration of {name!r} has too many array bounds"
                        )
                    string_len = None
                elif kind in STRING_KINDS:
                    if len(groups) > 2 or any(len(group) > 2 for group in groups) or (len(groups) == 2 and len(groups[1]) != 1):
                        raise SPlusTranslateError(
                            f"declaration of {name!r} has unsupported serial bounds"
                        )
                    if len(dims) == 0:
                        array_count, string_len = None, None
                    elif len(dims) == 1:
                        array_count, string_len = None, dims[0]
                    else:
                        # Array metadata belongs to the first bracket; the following bracket sizes each receiver.
                        array_count, string_len = dims[0], groups[-1][-1]
                else:
                    # The first bound counts the signals; the vendor ignores a capacity bound on a digital or analog signal.
                    if len(dims) > 2:
                        raise SPlusTranslateError(
                            f"declaration of {name!r} has too many array bounds"
                        )
                    array_count = dims[0] if dims else None
                    string_len = None
                decls.append(Decl(kind, name, array_count, string_len))
                self.public_slots.append(
                    PublicSlot(kind, name, array_count or 1, bool(array_count))
                )
            if self.cur.value == ",":
                self._advance()
                continue
            break
        self._expect_sym(";")
        return decls

    def parse_global_var(self, kind: str, stored: bool = False) -> list[GlobalVar]:
        self._advance()
        out: list[GlobalVar] = []
        while True:
            name = self._module_name(kind)
            dims = []
            while self.cur.value == "[":
                dims.append(self._bracket_int())
            if len(dims) > 2:
                raise SPlusTranslateError(
                    f"declaration of {name!r} has too many array bounds"
                )
            array_count2 = None
            if kind == "string":
                # ``STRING name[count][length]``: the last bound is the capacity.
                length = dims[-1] if dims else None
                array_count = dims[0] if len(dims) == 2 else None
            else:
                length = None
                array_count = dims[0] if dims else None
                # A second bracket on a number is a genuine 2-D scalar array (``INTEGER grid[N][M];``), not a string length.
                array_count2 = dims[1] if len(dims) == 2 else None
            out.append(GlobalVar(kind, name, length, array_count, array_count2, stored))
            if self.cur.value == ",":
                self._advance()
                continue
            break
        self._expect_sym(";")
        return out

    def _parse_function_params(self, *, helper: bool = False) -> list[Param]:
        """The vendor passes unqualified numbers by value and rejects BYVAL on strings or arrays."""

        self._expect_sym("(")
        params: list = []
        names: set[str] = set()

        def parameter_name() -> str:
            token = self._declared_name()
            key = token.value.casefold()
            if key in names:
                raise _source_error(token.line, 1000, f"{token.value!r} is declared twice")
            names.add(key)
            return token.value

        if self.cur.value != ")":
            while True:
                line = self.cur.line
                qualifier = ""
                if helper and self._kw() in ("byval", "byref", "readonlybyref"):
                    qualifier = self._advance().value.casefold()
                kind = self._kw()
                if helper and qualifier != "byval" and self.cur.kind == "name" and kind in self.struct_types:
                    # A structure is taken as the variable itself, or by reference; an array of them likewise.
                    structure = self.struct_types[self._advance().value.casefold()]
                    pname = parameter_name()
                    array = self.cur.value == "[" and self.tokens[self.i + 1].value == "]"
                    if array:
                        self._advance()
                        self._advance()
                    params.append(Param(pname, _STRUCTURE, bool(qualifier), array, structure.name))
                    if self.cur.value == ",":
                        self._advance()
                        continue
                    break
                if helper and kind == _FILE_INFO and qualifier != "byval":
                    self._advance()
                    pname = parameter_name()
                    array = self.cur.value == "["
                    if array:
                        self._advance()
                        self._expect_sym("]")
                    params.append(Param(pname, _FILE_INFO, by_ref=bool(qualifier), array=array))
                    if self.cur.value == ",":
                        self._advance()
                        continue
                    break
                if kind not in _VARIABLE_KINDS:
                    raise SPlusTranslateError(
                        f"line {line}: helper function parameters must be numbers, STRING" + (", FILE_INFO or a STRUCTURE" if helper else "")
                    )
                self._advance()
                pname = parameter_name()
                array = False
                if self.cur.value == "[":
                    if self.tokens[self.i + 1].value == "]":
                        if not helper and kind != "integer":
                            raise SPlusTranslateError(f"line {line}: an open CALLBACK array currently requires INTEGER elements")
                        self._advance()
                        self._advance()
                        array = True
                        if self.cur.value == "[":
                            raise SPlusTranslateError(f"line {line}: a two-dimensional array parameter is not supported")
                    else:
                        self._bracket_int()
                if qualifier == "byval" and (kind == "string" or array):
                    raise SPlusTranslateError(f"line {line}: BYVAL does not apply to a STRING or an array parameter")
                params.append(Param(pname, kind, qualifier in ("byref", "readonlybyref"), array, by_value=qualifier == "byval"))
                if self.cur.value == ",":
                    self._advance()
                    continue
                break
        self._expect_sym(")")
        return params

    def parse_local_decl(self, *, module_scope: bool = False) -> LocalDecl:
        line = self.cur.line
        kind = self._advance().value.casefold()
        names = []
        outer: dict = {}
        while True:
            name = self._module_name(kind) if module_scope else self._declared_name().value
            length = None
            if self.cur.value == "[":
                length = self._bracket_int()
                if self.cur.value == "[":
                    if kind in (_FILE_INFO, _RAMP_INFO):
                        raise SPlusTranslateError(f"line {line}: a {kind.upper()} array takes one bound")
                    outer[name.casefold()], length = length, self._bracket_int()
                if self.cur.value == "[":
                    raise SPlusTranslateError(f"line {line}: local array {name!r} has too many bounds")
            names.append((name, length))
            if self.cur.value == ",":
                self._advance()
                continue
            break
        self._expect_sym(";")
        return LocalDecl(kind, names, line, outer=outer)

    def parse_stmt_or_block(self) -> list:
        if self.cur.value == "{":
            return self.parse_block_body()
        if self.cur.kind == "conditional":
            # A conditional region where one statement is expected is that statement, to its #ENDIF.
            statements, depth = [], 0
            while True:
                if self.cur.kind == "eof":
                    raise SPlusTranslateError("unterminated conditional region")
                depth += (self.cur.kind == "conditional") - (self.cur.kind == "endif")
                statements.append(self.parse_statement())
                if depth == 0:
                    return statements
        return [self.parse_statement()]

    def _body_in_loop(self, active: bool) -> list:
        outer, self.in_loop = self.in_loop, active
        body = self.parse_stmt_or_block()
        self.in_loop = outer
        return body

    def parse_block_body(self) -> list:
        self._expect_sym("{")
        stmts = []
        while self.cur.value != "}":
            if self.cur.kind == "eof":
                raise SPlusTranslateError("unterminated block")
            stmts.append(self.parse_statement())
        self._expect_sym("}")
        return stmts

    def parse_statement(self) -> Stmt:
        line = self.cur.line
        kw = self._kw()
        if self.cur.kind == "header_directive":
            raise SPlusTranslateError(f"line {line}: #{self.cur.value.upper()} belongs outside a function")
        if self.cur.kind == "conditional":
            self._advance()
            return Empty(line, True)
        if self.cur.kind == "endif":
            self._advance()
            return Empty(line, True, silent=True)
        if self.cur.value == ";":
            self._advance()
            return Empty(line)
        if self.cur.value == "{":
            return Block(self.parse_block_body(), line)
        if kw in _VARIABLE_KINDS or kw in (_FILE_INFO, _RAMP_INFO):
            return self.parse_local_decl()
        if kw == "dynamic" and self.tokens[self.i + 1].kind == "name" and self.tokens[self.i + 1].value.casefold() in _VARIABLE_KINDS:
            self._advance()
            return self.parse_local_decl()
        dynamic_structure = kw == "dynamic" and self.tokens[self.i + 1].value.casefold() in self.struct_types
        if dynamic_structure:
            self._advance()
            kw = self._kw()
        if self.cur.kind == "name" and kw in self.struct_types and self.tokens[self.i + 1].kind == "name":
            # ``Type name;``: a local of a structure type the module declares.
            structure = self.struct_types[self._advance().value.casefold()]
            name = self._expect_name().value
            bound = self._bracket_int() if self.cur.value == "[" else None
            if dynamic_structure and bound is None:
                raise SPlusTranslateError(f"line {line}: DYNAMIC STRUCTURE requires an array")
            if self.cur.value != ";":
                raise SPlusTranslateError(f"line {line}: only one STRUCTURE variable with at most one bound is taken per local declaration")
            self._advance()
            return LocalDecl(_STRUCTURE, [(name, bound)], line, structure.name)
        if kw == "if":
            return self._parse_if()
        if kw == "for":
            return self._parse_for()
        if kw == "cswitch":
            return self._parse_cswitch()
        if kw == "switch":
            return self._parse_switch()
        if kw == "wait":
            token = self.i
            self._advance()
            self._expect_sym("(")
            duration = self.parse_expr()
            label = None
            if self.cur.value == ",":
                self._advance()
                label = self._expect_name().value
                self.wait_labels.add(label.casefold())
            self._expect_sym(")")
            braces = self.cur.value == "{"
            return Wait(duration, self._body_in_loop(False), line, label, token, braces)
        if kw == "while":
            self._advance()
            self._expect_sym("(")
            cond = self.parse_expr()
            self._expect_sym(")")
            braces = self.cur.value == "{"
            return While(cond, self._body_in_loop(True), line, braces)
        if kw == "do":
            self._advance()
            body = self._body_in_loop(True)
            if self._kw() != "until":
                raise SPlusTranslateError(f"line {line}: DO requires UNTIL")
            self._advance()
            self._expect_sym("(")
            cond = self.parse_expr()
            self._expect_sym(")")
            self._expect_sym(";")
            return DoUntil(body, cond, line)
        if kw == "return":
            self._advance()
            value: Optional[Expr] = None
            if self._sym("("):
                self._advance()
                if not self._sym(")"):
                    value = self.parse_expr()
                self._expect_sym(")")
            elif not self._sym(";"):
                value = self.parse_expr()
            self._expect_sym(";")
            return Return(value, line)
        if kw == "terminateevent":
            self._advance()
            self._expect_sym(";")
            return Terminate(line)
        if kw in ("break", "continue"):
            if kw == "continue" and not self.in_loop:
                raise SPlusTranslateError(f"line {line}: CONTINUE requires an enclosing loop")
            self._advance()
            self._expect_sym(";")
            return LoopJump(kw, line)
        if kw == "makestring":
            return self._parse_makestring()
        if kw == "call":
            self._advance()
            call = self._parse_call(self._expect_name())
            self._expect_sym(";")
            return ExprStmt(call, line, keyword=True)
        if kw == "try":
            self._advance()
            body = self.parse_stmt_or_block()
            if self._kw() != "catch":
                raise SPlusTranslateError(f"line {line}: TRY requires a CATCH")
            self._advance()
            # SIMPL+ spells the handler bare: there is no exception declarator, and the vendor's lowering supplies its own name.
            handler = self.parse_stmt_or_block()
            return Try(body, handler, line)
        if (
            self.simplsharp_libraries
            and self.cur.kind == "name"
            and self.tokens[self.i + 1].kind == "name"
            and self.tokens[self.i + 2].kind == "sym"
            and self.tokens[self.i + 2].value == ";"
        ):
            # ``Type name;``: a local of a SIMPL# library type.
            type_name = self._advance().value
            name = self._advance().value
            self._advance()
            return LocalDecl("object", [(name, None)], line, type_name)
        target = self._parse_primary()
        if self.cur.value == "=":
            self._advance()
            value = self.parse_expr()
            self._expect_sym(";")
            return Assign(target, value, line)
        if isinstance(target, (Call, MethodCall)):
            self._expect_sym(";")
            return ExprStmt(target, line)
        raise SPlusTranslateError(
            f"line {line}: expected assignment or call, got {describe_token(self.cur)} after a {type(target).__name__} expression"
        )

    def _parse_makestring(self) -> MakeString:
        line = self.cur.line
        self._advance()
        self._expect_sym("(")
        dest = self._parse_primary()
        self._expect_sym(",")
        fmt_tok = self.cur
        if fmt_tok.kind != "string":
            raise SPlusTranslateError(f"line {line}: MAKESTRING format must be a string")
        self._advance()
        args = []
        while self.cur.value == ",":
            self._advance()
            args.append(self.parse_expr())
        self._expect_sym(")")
        self._expect_sym(";")
        return MakeString(dest, fmt_tok.value, tuple(args), line)

    def _parse_if(self) -> If:
        line = self.cur.line
        self._advance()
        self._expect_sym("(")
        cond = self.parse_expr()
        self._expect_sym(")")
        then_braces = self.cur.value == "{"
        else_braces = False
        if self.cur.value == ";":
            # SIMPL+ quirk: ``IF (cond);`` has an empty then-body and the next statement is an unconditional sibling.
            then_body: list = [Empty(self.cur.line)]
            self._advance()
        else:
            then_body = self.parse_stmt_or_block()
        else_: Optional[object] = None
        if self._kw() == "else":
            self._advance()
            else_braces = self.cur.value == "{"
            if self._kw() == "if":
                else_ = self._parse_if()
            else:
                else_ = self.parse_stmt_or_block()
        return If(cond, then_body, else_, line, then_braces, else_braces)

    def _parse_for(self) -> For:
        line = self.cur.line
        self._advance()
        self._expect_sym("(")
        var = self._expect_name().value
        self._expect_sym("=")
        start = self.parse_expr()
        if self._kw() != "to":
            raise SPlusTranslateError(f"line {line}: expected TO in FOR")
        self._advance()
        end = self.parse_expr()
        step = None
        if self._kw() == "step":
            self._advance()
            step = self.parse_expr()
        self._expect_sym(")")
        braces = self.cur.value == "{"
        body = self._body_in_loop(True)
        return For(var, start, end, step, body, line, braces)

    def _parse_cswitch(self) -> CSwitch:
        line = self.cur.line
        self._advance()
        self._expect_sym("(")
        subject = self.parse_expr()
        self._expect_sym(")")
        self._expect_sym("{")
        cases = []
        default: Optional[list] = None
        while self.cur.value != "}":
            if self._kw() == "default":
                self._advance()
                self._expect_sym(":")
                body = []
                while self._kw() not in ("case", "default") and self.cur.value != "}":
                    body.append(self.parse_statement())
                default = body
                continue
            self._expect_kw("case")
            self._expect_sym("(")
            values = [self._parse_const_int()]
            while self.cur.value == ",":
                self._advance()
                values.append(self._parse_const_int())
            self._expect_sym(")")
            self._expect_sym(":")
            body = []
            while self._kw() not in ("case", "default") and self.cur.value != "}":
                body.append(self.parse_statement())
            if not body and self._kw() != "case":
                # The vendor compiler rejects a CASE without statements ahead of DEFAULT or the closing brace.
                raise SPlusTranslateError(f"line {self.cur.line}: a CASE without statements must be followed by another CASE")
            cases.append((values, body))
        self._expect_sym("}")
        return CSwitch(subject, cases, line, default)

    def _parse_const_int(self) -> int:
        expr = self.parse_expr()
        if isinstance(expr, Num):
            return expr.value
        if isinstance(expr, Unary) and expr.op == "-" and isinstance(expr.operand, Num):
            return _WrittenNegative(-expr.operand.value)
        raise SPlusTranslateError("CSWITCH CASE values must be constant integers")

    def _parse_switch(self) -> Switch:
        line = self.cur.line
        self._advance()
        self._expect_sym("(")
        subject = self.parse_expr()
        self._expect_sym(")")
        self._expect_sym("{")
        cases = []
        default = None
        while self.cur.value != "}":
            if self._kw() == "case":
                self._advance()
                self._expect_sym("(")
                value = self.parse_expr()
                self._expect_sym(")")
                self._expect_sym(":")
                body = []
                while self._kw() not in ("case", "default") and self.cur.value != "}":
                    body.append(self.parse_statement())
                cases.append((value, body))
            elif self._kw() == "default":
                self._advance()
                self._expect_sym(":")
                body = []
                while self._kw() not in ("case", "default") and self.cur.value != "}":
                    body.append(self.parse_statement())
                default = body
            else:
                raise SPlusTranslateError(
                    f"line {self.cur.line}: expected CASE/DEFAULT in SWITCH"
                )
        self._expect_sym("}")
        return Switch(subject, cases, default, line)

    def parse_module(self, directive_gaps: dict[int, int] | None = None) -> Module:
        field_items: list = []
        methods: list = []
        events: list = []
        function_main: Optional[FunctionMain] = None
        helpers: list[HelperFunction] = []
        event_handlers: list[EventHandlerDef] = []
        callbacks: list[CallbackFunction] = []
        gather_handlers: list[GatherHandler] = []
        structures: list[StructType] = []
        gaps = directive_gaps or {}
        while True:
            # A directive gap occupies a class member position without declaring a field or method.
            methods.extend([(len(field_items), None)] * gaps.get(self.i, 0))
            if self.cur.kind == "eof":
                break
            kw = self._kw()
            if self.cur.kind in ("conditional", "endif", "header_directive"):
                self._advance()
                continue
            if kw in IO_TYPE_KEYWORDS:
                field_items.extend(self.parse_io_declarations(kw))
                continue
            if kw in SOCKET_TYPES:
                field_items.extend(self._parse_sockets(kw))
                continue
            if kw == "cmutex":
                token = self._advance()
                if token.value != "CMutex":
                    raise _source_error(token.line, 1017, f"SIMPL# type {token.value!r} must be spelled 'CMutex'")
                field_items.append(MutexVar(self._module_name()))
                while self._sym(","):
                    self._advance()
                    field_items.append(MutexVar(self._module_name()))
                self._expect_sym(";")
                continue
            if kw in _VARIABLE_KINDS:
                field_items.extend(self.parse_global_var(kw, self.default_stored))
                continue
            if kw in ("utf16", "inherit") and self.tokens[self.i + 1].value.casefold() == "string":
                self._advance()
                for variable in self.parse_global_var("string", self.default_stored):
                    variable.encoding = _INHERITED_ENCODING if kw == "inherit" else _STRING_ENCODINGS["encoding_utf16"]
                    field_items.append(variable)
                continue
            if kw == "structure":
                structures.append(self._parse_structure(self.default_stored))
                continue
            if kw in (_FILE_INFO, _RAMP_INFO):
                field_items.extend(self._parse_runtime_info_vars())
                continue
            if kw == "dynamic":
                field_items.extend(self._parse_dynamic(self.default_stored))
                continue
            if kw in ("nonvolatile", "volatile"):
                stored = kw == "nonvolatile"
                line = self.cur.line
                self._advance()
                kw = self._kw()
                if kw == "structure":
                    structures.append(self._parse_structure(stored))
                elif kw in (_FILE_INFO, _RAMP_INFO):
                    field_items.extend(self._parse_runtime_info_vars())
                elif kw == "dynamic":
                    field_items.extend(self._parse_dynamic(stored))
                elif kw in _VARIABLE_KINDS:
                    field_items.extend(self.parse_global_var(kw, stored))
                elif self.cur.kind == "name" and kw in self.struct_types:
                    field_items.extend(self._parse_struct_vars(stored))
                elif kw in IO_TYPE_KEYWORDS and not stored:
                    # A signal or parameter is never stored: VOLATILE states what it already is.
                    field_items.extend(self.parse_io_declarations(kw))
                else:
                    raise SPlusTranslateError(
                        f"line {line}: {'NONVOLATILE' if stored else 'VOLATILE'} does not apply to {self.cur.value!r}"
                    )
                continue
            if self.cur.kind == "name" and kw in self.struct_types:
                field_items.extend(self._parse_struct_vars(self.default_stored))
                continue
            if kw in _FUNCTION_RESULT and kw != "function":
                self._advance()
                name = self._module_name("function")
                params = self._parse_function_params(helper=True)
                helpers.append(HelperFunction(name, self.parse_block_body(), params, _FUNCTION_RESULT[kw]))
                methods.append((len(field_items), helpers[-1]))
                continue
            if kw == "function":
                nxt = self.tokens[self.i + 1]
                if nxt.kind == "name" and nxt.value.casefold() == "main":
                    self._advance()
                    self._module_name("function", main=True)
                    self._expect_sym("(")
                    self._expect_sym(")")
                    body = self.parse_block_body()
                    function_main = FunctionMain(body)
                    methods.append((len(field_items), function_main))
                    continue
                self._advance()
                name = self._module_name("function")
                params = self._parse_function_params(helper=True)
                helpers.append(HelperFunction(name, self.parse_block_body(), params))
                methods.append((len(field_items), helpers[-1]))
                continue
            if kw == "eventhandler":
                event_handlers.append(self._parse_event_handler())
                methods.append((len(field_items), event_handlers[-1]))
                continue
            if kw == "callback":
                declared = self._parse_callback()
                methods.append((len(field_items), declared))
                (gather_handlers if isinstance(declared, GatherHandler) else callbacks).append(declared)
                continue
            if kw == _GATHER_HANDLER:
                raise SPlusTranslateError(f"line {self.cur.line}: GATHEREVENTHANDLER must follow CALLBACK")
            threadsafe = kw == "threadsafe"
            if threadsafe:
                self._advance()
                kw = self._kw()
            if kw == "event" and self.tokens[self.i + 1].value == "{":
                if threadsafe:
                    raise SPlusTranslateError(f"line {self.cur.line}: THREADSAFE does not apply to EVENT")
                if any(block.triggers[0][0] == "event" for block in events):
                    raise SPlusTranslateError(f"line {self.cur.line}: EVENT is declared twice")
                self._advance()
                events.append(EventBlock([("event", "")], self.parse_block_body(), False))
                methods.append((len(field_items), events[-1]))
                continue
            if kw in SOCKET_EVENTS:
                event = self._advance().value.casefold()
                socket = self._expect_name().value
                events.append(EventBlock([(event, socket)], self.parse_block_body(), threadsafe))
                methods.append((len(field_items), events[-1]))
                continue
            if kw in EVENT_KEYWORDS:
                triggers = []
                while self._kw() in EVENT_KEYWORDS or self._kw() == "threadsafe":
                    if self._kw() == "threadsafe":
                        # ``THREADSAFE PUSH a, b`` may repeat the modifier on each trigger of a multi-trigger block.
                        self._advance()
                        threadsafe = True
                        continue
                    trig_kind = self._advance().value.casefold()
                    triggers.append((trig_kind, self._trigger_name(trig_kind)))
                    while self.cur.value == ",":
                        self._advance()
                        triggers.append((trig_kind, self._trigger_name(trig_kind)))
                body = self.parse_block_body()
                events.append(EventBlock(triggers, body, threadsafe))
                methods.append((len(field_items), events[-1]))
                continue
            if threadsafe:
                raise SPlusTranslateError(
                    f"line {self.cur.line}: THREADSAFE must precede an event block"
                )
            if self.cur.kind == "name":
                following = self.tokens[self.i + 1]
                if following.value in ("=", "(") or following.kind == "eof":
                    raise _source_error(self.cur.line, 1100, "statement outside of function scope")
                if (not self.simplsharp_libraries and following.kind == "name"
                        and self.tokens[self.i + 2].value == ";"):
                    raise _source_error(self.cur.line, 1100, f"unsupported top-level construct {self.cur.value!r}: unknown type")
            if self.simplsharp_libraries and self.cur.kind == "name":
                field_items.extend(self._parse_object_vars())
                continue
            raise SPlusTranslateError(
                f"line {self.cur.line}: unsupported top-level construct "
                f"{self.cur.value!r}"
            )
        return Module(
            field_items,
            events,
            function_main,
            helpers,
            method_positions=methods,
            simplsharp_libraries=self.simplsharp_libraries,
            event_handlers=event_handlers,
            public_slots=tuple(self.public_slots),
            callbacks=callbacks,
            gather_handlers=gather_handlers,
            structures=structures,
        )

    def _trigger_name(self, kind: str) -> str:
        signal = self._expect_name()
        signal_type = self.module_names.get(signal.value.casefold())
        if kind in ("push", "release") and signal_type in IO_TYPE_KEYWORDS and signal_type != "digital_input":
            reason = f"{kind.upper()} requires a DIGITAL_INPUT, got {signal_type.upper()} {signal.value!r}"
            # Coverage groups existing trigger refusals by their cause text.
            cause = f"{kind.upper()} is not supported on a string signal" if signal_type in STRING_KINDS else None
            raise _source_error(signal.line, 1003, reason, cause=cause)
        if kind == "change" and signal_type in IO_TYPE_KEYWORDS and signal_type not in (
            "digital_input", "analog_input", "string_input", "buffer_input",
        ):
            raise _source_error(signal.line, 1003, f"CHANGE requires an input, got {signal_type.upper()} {signal.value!r}")
        return signal.value

    def _parse_dynamic(self, stored: bool) -> list[GlobalVar] | list[StructVar]:
        """A dynamic variable uses ordinary allocation and must be volatile."""

        line = self.cur.line
        self._advance()
        kind = self._kw()
        if stored:
            raise SPlusTranslateError(f"line {line}: a DYNAMIC variable cannot be nonvolatile")
        if kind in self.struct_types:
            variables = self._parse_struct_vars(False)
            if any(var.array_count is None for var in variables):
                raise SPlusTranslateError(f"line {line}: DYNAMIC STRUCTURE requires an array")
            return variables
        if kind not in _VARIABLE_KINDS:
            raise SPlusTranslateError(f"line {line}: DYNAMIC applies to a number or STRING variable or a STRUCTURE array")
        return self.parse_global_var(kind, False)

    def _parse_sockets(self, kind: str) -> list:
        line = self.cur.line
        self._advance()
        items = []
        while True:
            name = self._module_name(kind)
            dims = [bound for group in self._io_bounds() for bound in group]
            if len(dims) != 1:
                raise SPlusTranslateError(f"line {line}: {kind.upper()} {name} needs exactly one buffer size")
            items.append(SocketVar(kind, name, dims[0]))
            if self.cur.value != ",":
                break
            self._advance()
        self._expect_sym(";")
        return items

    def _parse_structure(self, stored: bool) -> StructType:
        line = self.cur.line
        self._advance()
        name = self._module_name("structure")
        self._expect_sym("{")
        members: list[StructMember] = []
        while self.cur.value != "}":
            kind = self._kw()
            if kind not in _VARIABLE_KINDS:
                raise SPlusTranslateError(
                    f"line {self.cur.line}: STRUCTURE members must be numbers or STRING, got {self.cur.value!r}"
                )
            self._advance()
            while True:
                token = self._expect_name()
                member = token.value
                dims: list[int] = []
                while self.cur.value == "[":
                    dims.append(self._bracket_int())
                if kind != "string" and len(dims) > 2:
                    raise SPlusTranslateError(f"line {line}: array member {member!r} of a STRUCTURE has too many bounds")
                if kind == "string" and len(dims) not in (1, 2):
                    raise SPlusTranslateError(f"line {line}: STRING member {member!r} of a STRUCTURE needs a length")
                if any(item.name.casefold() == member.casefold() for item in members):
                    raise _source_error(token.line, 1000, f"STRUCTURE member {member!r} is declared twice")
                if kind == "string":
                    members.append(StructMember(kind, member, dims[-1], dims[0] if len(dims) == 2 else None))
                else:
                    members.append(
                        StructMember(kind, member, None, dims[0] if dims else None, dims[1] if len(dims) == 2 else None)
                    )
                if self.cur.value == ",":
                    self._advance()
                    continue
                break
            self._expect_sym(";")
        self._expect_sym("}")
        if self.cur.value == ";":
            self._advance()
        structure = StructType(name, members, stored)
        self.struct_types[name.casefold()] = structure
        return structure

    def _parse_runtime_info_vars(self) -> list[RuntimeInfoVar]:
        decl = self.parse_local_decl(module_scope=True)
        return [RuntimeInfoVar(name, decl.kind, bound) for name, bound in decl.names]

    def _parse_struct_vars(self, stored: bool) -> list:
        structure = self.struct_types[self._advance().value.casefold()]
        out: list[StructVar] = []
        while True:
            name = self._module_name()
            count = None
            if self.cur.value == "[":
                count = self._bracket_int()
                if self.cur.value == "[":
                    raise _source_error(self.cur.line, 1002, f"unexpected '[': a two-dimensional array {name!r} of a STRUCTURE is invalid")
            out.append(StructVar(structure.name, name, count, stored))
            if self.cur.value == ",":
                self._advance()
                continue
            break
        self._expect_sym(";")
        return out

    def _parse_object_vars(self) -> list:
        type_name = self._expect_name().value
        out: list = []
        while True:
            name = self._module_name()
            self.object_vars[name.casefold()] = type_name
            bound = self._bracket_int() if self._sym("[") else None
            out.append(ObjectVar(type_name, name, bound))
            if self.cur.value == ",":
                self._advance()
                continue
            break
        self._expect_sym(";")
        return out

    def _parse_callback(self) -> Union[CallbackFunction, GatherHandler]:
        line = self.cur.line
        self._advance()
        if self._kw() == _GATHER_HANDLER:
            self._advance()
            name = self._module_name("function")
            self._expect_sym("(")
            # The vendor compiler takes exactly one parameter, of the runtime's gather arguments type.
            if self._kw() != _GATHER_ARGS or self.tokens[self.i + 1].kind != "name" or self.tokens[self.i + 2].value != ")":
                raise SPlusTranslateError(f"line {line}: a GATHEREVENTHANDLER takes one GatherEventArgs parameter")
            self._advance()
            args_name = self._advance().value
            self._advance()
            return GatherHandler(name, args_name, self.parse_block_body())
        returns = _FUNCTION_RESULT.get(self._kw())
        if returns is None:
            raise SPlusTranslateError(f"line {line}: CALLBACK must precede a function keyword or GATHEREVENTHANDLER")
        self._advance()
        name = self._module_name("function")
        params = self._parse_function_params()
        return CallbackFunction(name, self.parse_block_body(), params, returns)

    def _parse_event_handler(self) -> EventHandlerDef:
        line = self.cur.line
        self._advance()
        name = self._module_name("function")
        self._expect_sym("(")
        sender_type = self._expect_name().value
        sender_name = self._expect_name().value
        args_type = args_name = None
        if self._sym(","):
            self._advance()
            args_type = self._expect_name().value
            args_name = self._expect_name().value
        self._expect_sym(")")
        if self.cur.value == ",":
            raise SPlusTranslateError(
                f"line {line}: EVENTHANDLER takes exactly a sender and an "
                "event-args parameter"
            )
        saved = dict(self.object_vars)
        self.object_vars[sender_name.casefold()] = sender_type
        if args_name:
            self.object_vars[args_name.casefold()] = args_type
        body = self.parse_block_body()
        self.object_vars = saved
        return EventHandlerDef(
            name, sender_type, sender_name, args_type, args_name, body
        )


def parse(
    text: str, *, series: Optional[int] = None, imported_constants: str | None = None,
    imported_names: Sequence[str] = (),
) -> Module:
    """The module a source declares; ``series`` is the series its C# is generated for, when the caller states one."""

    directives: dict = {}
    tokens, bare_constants = tokenize(text, directives, series=series, imported_constants=imported_constants)
    parser = _Parser(
        tokens,
        bare_constants=bare_constants,
        simplsharp_libraries=directives["simplsharp_libraries"],
        default_stored=directives.get("default_nonvolatile", False),
    )
    parser.module_names.update((name.casefold(), "import") for name in imported_names)
    try:
        module = parser.parse_module(directives.get("directive_gaps"))
    except RecursionError as exc:
        raise SPlusTranslateError(f"line {parser.cur.line}: source nesting exceeds the translator limit") from exc
    module.library_line = directives.get("library_line", 0)
    module.trace_enabled = directives.get("enable_trace", False)
    module.print_to_trace = directives.get("print_to_trace", False)
    module.default_stored = directives.get("default_nonvolatile", False)
    module.string_encoding = directives.get("string_encoding", _ASCII_ENCODING)
    return module


# The vendor numbers constants independently in each allocation space.

_SPACE = {
    "digital_input": "digital_input",
    "digital_output": "digital_output",
    "analog_input": "analog_serial_input",
    "string_input": "analog_serial_input",
    "buffer_input": "analog_serial_input",
    "analog_output": "analog_serial_output",
    "string_output": "analog_serial_output",
    **dict.fromkeys(_NUMERIC_PARAMETER_TYPES, "parameter"),
    "string_parameter": "parameter",
}
_SUFFIX = {
    "digital_input": "DigitalInput",
    "digital_output": "DigitalOutput",
    "analog_input": "AnalogSerialInput",
    "string_input": "AnalogSerialInput",
    "buffer_input": "AnalogSerialInput",
    "analog_output": "AnalogSerialOutput",
    "string_output": "AnalogSerialOutput",
    **dict.fromkeys(_NUMERIC_PARAMETER_TYPES, "Parameter"),
    "string_parameter": "Parameter",
}
# Ten reserved parameter slots precede the first user parameter, which is always const value 10.
_PARAMETER_RESERVED = 10


@dataclass
class Allocation:
    const_value: dict = field(default_factory=dict)  # id(Decl) -> int


def allocate(module: Module) -> Allocation:
    counters = {
        "digital_input": 0,
        "digital_output": 0,
        "analog_serial_input": 0,
        "analog_serial_output": 0,
        "parameter": _PARAMETER_RESERVED,
    }
    alloc = Allocation()
    for item in module.field_items:
        if not isinstance(item, Decl):
            continue
        space = _SPACE[item.kind]
        alloc.const_value[id(item)] = counters[space]
        counters[space] += item.array_count or 1
    return alloc


_MANGLE = re.compile(r"[^A-Za-z0-9_]")


def mangle_stem(stem: str) -> str:
    return _MANGLE.sub("_", stem)


CRESTRON_MODULE_SUFFIX = ".csp"


def is_crestron_module(name: str) -> bool:
    """Whether a SIMPL+ source name is a Crestron module: the compile reads its source as ``.csp``, not ``.usp``."""

    return name.casefold().endswith(CRESTRON_MODULE_SUFFIX)


def module_names(mangled_upper: str, *, crestron_module: bool = False) -> tuple[str, str]:
    prefix = "CrestronModule" if crestron_module else "UserModule"
    return f"{prefix}_{mangled_upper}", f"{prefix}Class_{mangled_upper}"


def mangle_ident(name: str) -> str:
    return name.upper().replace("$", "__DOLLAR__").replace("#", "__POUND__")


_SCALAR_TYPE_QUALIFIED = {
    "digital_input": "Crestron.Logos.SplusObjects.DigitalInput",
    "digital_output": "Crestron.Logos.SplusObjects.DigitalOutput",
    "analog_input": "Crestron.Logos.SplusObjects.AnalogInput",
    "analog_output": "Crestron.Logos.SplusObjects.AnalogOutput",
    "string_input": "Crestron.Logos.SplusObjects.StringInput",
    "buffer_input": "Crestron.Logos.SplusObjects.BufferInput",
    "string_output": "Crestron.Logos.SplusObjects.StringOutput",
    **_NUMERIC_PARAMETER_TYPES,
    "string_parameter": "StringParameter",
}
_SCALAR_TYPE_SHORT = {
    "digital_input": "DigitalInput",
    "digital_output": "DigitalOutput",
    "analog_input": "AnalogInput",
    "analog_output": "AnalogOutput",
    "string_input": "StringInput",
    "buffer_input": "BufferInput",
    "string_output": "StringOutput",
    **_NUMERIC_PARAMETER_TYPES,
    "string_parameter": "StringParameter",
}
_LIST_NAME = {
    "digital_input": "m_DigitalInputList",
    "digital_output": "m_DigitalOutputList",
    "analog_input": "m_AnalogInputList",
    "analog_output": "m_AnalogOutputList",
    "string_input": "m_StringInputList",
    "buffer_input": "m_StringInputList",
    "string_output": "m_StringOutputList",
    **dict.fromkeys(_NUMERIC_PARAMETER_TYPES, "m_ParameterList"),
    "string_parameter": "m_ParameterList",
}
# The vendor's LogosSplusInitialize constructs objects in this fixed kind order; field declarations follow source order.
_INIT_ORDER = (
    "digital_input",
    "digital_output",
    "analog_input",
    "analog_output",
    "string_input",
    "string_output",
    "buffer_input",
    *_NUMERIC_PARAMETER_TYPES,
    "string_parameter",
)


#: The vendor's first allocation pass for each number type; its two-dimensional arrays take the pass after it.
_NUMBER_PASS = {"integer": 0, "signed_integer": 2, "long_integer": 4, "signed_long_integer": 6}


def _allocation_pass(item) -> int:
    """Each vendor allocation pass preserves source order within its type and dimension."""
    if isinstance(item, RuntimeInfoVar):
        return 10 if item.bound is None else 11
    if isinstance(item, SocketVar):
        return 10
    if isinstance(item, StructVar):
        return 10 if item.array_count is None else 11
    if item.kind == "string":
        return 8 if item.array_count is None else 9
    return _NUMBER_PASS[item.kind] + (item.array_count2 is not None)


_REGISTER_LIST = {
    "change": {"digital": "OnDigitalChange", "analog": "OnAnalogChange", "string": "OnSerialChange"},
    "push": {"digital": "OnDigitalPush"},
    "release": {"digital": "OnDigitalRelease"},
}

# Built-ins lowered to ``Functions.<Name>``, a letter per argument: s string, i int, u ushort, m string or integer marker.
_FUNCTION_SHAPES = {
    "mid": ("Mid", "sii"),
    "left": ("Left", "si"),
    "right": ("Right", "si"),
    "upper": ("Upper", "s"),
    "lower": ("Lower", "s"),
    "remove": ("Remove", "ms"),
    "gather": ("Gather", "ms"),
    "clearbuffer": ("ClearBuffer", "s"),
    "getc": ("GetC", "s"),
    "gethseconds": ("GetHSeconds", ""),
    "getticks": ("GetTicks", ""),
    "abs": ("Abs", "m"),
    "gethournum": ("GetHourNum", ""),
    "getminutesnum": ("GetMinutesNum", ""),
    "getdayofweeknum": ("GetDayOfWeekNum", ""),
    "random": ("Random", "uu"),
}
# Socket built-ins: runtime function, allowed socket kinds, argument letters (s string, u ushort, r STRING by reference).
_SOCKET_FUNCTIONS = {
    "socketconnectclient": ("SocketConnectClient", ("tcp_client",), "suu"),
    "socketdisconnectclient": ("SocketDisconnectClient", ("tcp_client",), ""),
    "socketserverstartlisten": ("SocketServerStartListen", ("tcp_server",), "su"),
    "socketserverstoplisten": ("SocketServerStopListen", ("tcp_server",), ""),
    "socketsend": ("SocketSend", ("tcp_client", "tcp_server", "udp_socket"), "s"),
    "socketgetportnumber": ("SocketGetPortNumber", ("tcp_client", "tcp_server"), ""),
    "socketgetremoteipaddress": ("SocketGetRemoteIPAddress", ("tcp_client", "tcp_server"), "r"),
    "socketgetsenderipaddress": ("SocketGetSenderIPAddress", ("udp_socket",), "r"),
    "socketgetaddressasrequested": ("SocketGetAddressAsRequested", ("tcp_client", "tcp_server"), "r"),
    "socketudp_enable": ("SocketUDP_Enable", ("udp_socket",), "su"),
    "socketudp_disable": ("SocketUDP_Disable", ("udp_socket",), ""),
}
#: A position where the vendor's reading of an analog input, or its conversion of a negation, is not established.
_UNESTABLISHED = "not established"
#: How an analog input reads where no number type is in force.
_ANALOG_DEFAULT = "ushort"
#: The runtime's conversion of a negated value, by the number type of the position it is written in.
_NEGATION = {
    "integer": "ToInteger",
    "signed_integer": "ToSignedInteger",
    "long_integer": "ToLongInteger",
    "signed_long_integer": "ToSignedLongInteger",
}
#: The vendor's note on the value a value function returns when its body ends without a RETURN.
_DEFAULT_RETURN = " // default return value (none specified in module)"
#: The string orderings, by the text the vendor writes between the two operands of CompareStrings.
_ORDERINGS = {">": ",", "<": " ,"}


def _parameter_type(param: Param) -> str:
    if param.kind == _FILE_INFO:
        return f"{'ref ' if param.by_ref else ''}FILE_INFO{' []' if param.array else ''}"
    if param.kind == _STRUCTURE:
        return f"{'ref ' if param.by_ref else ''}{mangle_ident(param.type_name)}{' []' if param.array else ''}"
    ctype = "CrestronString" if param.kind == "string" else _LOCAL_CTYPE[param.kind]
    return f"{'ref ' if param.by_ref else ''}{ctype}{' []' if param.array else ''}"
@dataclass(frozen=True)
class _Builtin:
    name: str
    shapes: tuple
    qualified: bool = True  # a member of the runtime's ``Functions``; otherwise a method of the module itself
    text: bool = False  # its value is a string
    #: ``True``: it has no value, so only a statement may call it; ``False``: it must be used for its value.
    statement: Optional[bool] = None


def _numbers_and_strings(prefix: str, value: str, array: str) -> dict:
    """The typed read or write functions of a file: one per number kind and STRING, one value or a whole array."""

    spelled = {"integer": "Integer", "long_integer": "LongInteger", "signed_integer": "SignedInteger",
               "signed_long_integer": "SignedLongInteger", "string": "String"}
    found = {}
    for kind, word in spelled.items():
        one = value.format(kind=kind, ctype=_LOCAL_CTYPE.get(kind, ""))
        if kind == "string":
            one = "ref string" if prefix == "Read" else "text"
        found[f"{prefix}{word}".casefold()] = _Builtin(f"{prefix}{word}", (("short", one),), qualified=False)
        found[f"{prefix}{word}Array".casefold()] = _Builtin(f"{prefix}{word}Array", (("short", array.format(kind=kind)),), qualified=False)
    return found


#: The language's own functions written from one table; the remaining ones have their own cases in ``Emitter._call``.
_BUILTINS = {
    **{name.casefold(): _Builtin(name, ((),)) for name in (
        "GetDst", "GetGmtOffset")},
    **{name.casefold(): _Builtin(name, ((),), statement=False) for name in (
        "GetMonthNum", "GetDateNum", "GetYearNum", "GetSecondsNum", "Rnd", "GetSeries")},
    **{name.casefold(): _Builtin(name, ((),), text=True, statement=False) for name in ("Time", "Day", "Month")},
    "date": _Builtin("Date", (("int",),), text=True, statement=False),
    "setdate": _Builtin("SetDate", (("int", "int", "int"),), statement=True),
    "setclock": _Builtin("SetClock", (("int", "int", "int"),), statement=True),
    "seed": _Builtin("Seed", (("ushort",),), statement=True),
    "getprogramnumber": _Builtin("GetProgramNumber", ((),), qualified=False, statement=False),
    "getsymbolreferencename": _Builtin("GetSymbolReferenceName", ((),), qualified=False, text=True, statement=False),
    "getmodelnumber": _Builtin("GetModelNumber", ((),), qualified=False, text=True, statement=False),
    "makeprogramfilename": _Builtin("MakeProgramFilename", (("string",),), qualified=False, text=True, statement=False),
    "high": _Builtin("High", (("ushort",),), statement=False),
    "min": _Builtin("Min", (("number", "number"),), statement=False),
    "smax": _Builtin("SMax", (("number", "number"),), statement=False),
    "smin": _Builtin("SMin", (("number", "number"),), statement=False),
    "muldiv": _Builtin("MulDiv", (("ushort", "ushort", "ushort"),), statement=False),
    "smuldiv": _Builtin("SMulDiv", (("short", "short", "short"),), statement=False),
    "highword": _Builtin("HighWord", (("uint",),), statement=False),
    "lowword": _Builtin("LowWord", (("uint",),), statement=False),
    "upperchar": _Builtin("UpperChar", (("uint",),), statement=False),
    "lowerchar": _Builtin("LowerChar", (("uint",),), statement=False),
    "rotateleft": _Builtin("RotateLeft", (("ushort", "ushort"),), statement=False),
    "rotateright": _Builtin("RotateRight", (("ushort", "ushort"),), statement=False),
    "rotateleftlong": _Builtin("RotateLeftLong", (("uint", "uint"),), statement=False),
    "rotaterightlong": _Builtin("RotateRightLong", (("uint", "uint"),), statement=False),
    **{name.casefold(): _Builtin(name, (("string",),), statement=False) for name in (
        "Atosi", "HextoSI", "Atol", "HextoL", "Atosl", "HextoSL")},
    "findnocase": _Builtin("FindNoCase", (("string", "string"), ("string", "string", "number")), statement=False),
    "reversefindnocase": _Builtin("ReverseFindNoCase", (("string", "string"), ("string", "string", "number")), statement=False),
    "comparestrings": _Builtin("CompareStrings", (("string", "string"),), statement=False),
    "comparestringsnocase": _Builtin("CompareStringsNoCase", (("string", "string"),), statement=False),
    "bit": _Builtin("Bit", (("string", "int", "int"),), qualified=False, statement=False),
    "ltoa": _Builtin("LtoA", (("int",),), text=True, statement=False),
    "ltohex": _Builtin("LtoHex", (("int",),), text=True, statement=False),
    "setstring": _Builtin("SetString", (("string", "int", "target"),), qualified=False),
    "setbyte": _Builtin("SetByte", (("text", "ushort", "ushort"),), qualified=False),
    "sendmail": _Builtin("SendMail", (("string",) * 8,), qualified=False),
    "pausewait": _Builtin("PauseWait", (("wait",),), qualified=False, statement=True),
    "resumewait": _Builtin("ResumeWait", (("wait",),), qualified=False, statement=True),
    "cancelallwait": _Builtin("CancelAllWait", ((),), qualified=False, statement=True),
    "pauseallwait": _Builtin("PauseAllWait", ((),), qualified=False, statement=True),
    "resumeallwait": _Builtin("ResumeAllWait", ((),), qualified=False, statement=True),
    "startfileoperations": _Builtin("StartFileOperations", ((),), qualified=False),
    "endfileoperations": _Builtin("EndFileOperations", ((),), qualified=False),
    "fileopen": _Builtin("FileOpen", (("string", "ushort"),), qualified=False),
    "fileclose": _Builtin("FileClose", (("short",),), qualified=False),
    "fileread": _Builtin("FileRead", (("short", "buffer", "ushort"),), qualified=False),
    "filewrite": _Builtin("FileWrite", (("short", "text", "ushort"),), qualified=False),
    "fileseek": _Builtin("FileSeek", (("short", "uint", "ushort"),), qualified=False),
    "filelength": _Builtin("FileLength", (("short",),), qualified=False, statement=False),
    "fileeof": _Builtin("FileEOF", (("short",),), qualified=False, statement=False),
    "filebof": _Builtin("FileBOF", (("short",),), qualified=False, statement=False),
    "filedelete": _Builtin("FileDelete", (("string",),), qualified=False),
    "setcurrentdirectory": _Builtin("SetCurrentDirectory", (("string",),), qualified=False),
    "findfirst": _Builtin("FindFirst", (("string", "ref file"),), qualified=False),
    "findnext": _Builtin("FindNext", (("ref file",),), qualified=False),
    "findclose": _Builtin("FindClose", ((),), qualified=False),
    "fileopenshared": _Builtin("FileOpenShared", (("string", "ushort"),), qualified=False),
    "filedeleteshared": _Builtin("FileDeleteShared", (("string",),), qualified=False),
    "findfirstshared": _Builtin("FindFirstShared", (("string", "ref file"),), qualified=False),
    "getcurrentdirectory": _Builtin("GetCurrentDirectory", ((),), qualified=False, text=True, statement=False),
    **{name.casefold(): _Builtin(name, (("string",),), qualified=False) for name in (
        "MakeDirectory", "RemoveDirectory", "MakeDirectoryShared", "RemoveDirectoryShared")},
    "checkfornvramdisk": _Builtin("CheckForNVRAMDisk", ((),), qualified=False, statement=False),
    "waitfornewdisk": _Builtin("WaitForNewDisk", ((),), qualified=False),
    "checkfordisk": _Builtin("CheckForDisk", ((),), qualified=False, statement=False),
    "readstructure": _Builtin("ReadStructure", (("short", "structure"), ("short", "structure", "ref count")), qualified=False, statement=True),
    "writestructure": _Builtin("WriteStructure", (("short", "structure"), ("short", "structure", "ref count")), qualified=False, statement=True),
    **{name.casefold(): _Builtin(name, (("file",),), statement=False) for name in (
        "IsDirectory", "IsHidden", "IsSystem", "IsVolume", "IsReadonly", "FileGetDateNum", "FileGetDayOfWeekNum",
        "FileGetHourNum", "FileGetMinutesNum", "FileGetMonthNum", "FileGetSecondsNum", "FileGetYearNum")},
    **{name.casefold(): _Builtin(name, (("file",),), text=True, statement=False) for name in ("FileTime", "FileDay", "FileMonth")},
    "filedate": _Builtin("FileDate", (("file", "ushort"),), text=True, statement=False),
    **_numbers_and_strings("Read", "ref field {kind}", "ref array {kind}"),
    **_numbers_and_strings("Write", "{ctype}", "array {kind}"),
}
_RESERVED_NAMES = _LANGUAGE_WORDS.union(IO_TYPE_KEYWORDS, _BUILTINS, _FUNCTION_SHAPES, _SOCKET_FUNCTIONS, (
    "atoi byte cancelwait chr createramp delay find gatherasync gatherasyncbylength gatherbylength "
    "generateusererror generateusernotice generateuserwarning getexceptionmessage getlastmodifiedarrayindex "
    "getnumarraycols getnumarrayrows getnumstructurearraycols getrampinfo getsymbolinstancename hextoi "
    "isparameterdefined isramping issignaldefined itoa itohex len low max print processlogic pulse "
    "rearmgatherasync registerdelegate registerevent removebylength removegatherasync resizearray resizestring "
    "resizestructurearray retimewait reversefind setarray socketgetstatus stopramp trace unregisterdelegate "
    "waitforinitializationcomplete "
).split())

#: The members of the language's FILE_INFO structure, as the runtime spells them, and what each holds.
_FILE_INFO_MEMBERS = {
    "name": ("Name", "string"),
    "iattributes": ("iAttributes", "integer"),
    "itime": ("iTime", "integer"),
    "idate": ("iDate", "integer"),
    "lsize": ("lSize", "long_integer"),
}
_RAMP_INFO_MEMBERS = {
    "rampupperbound": ("rampUpperBound", "signed_long_integer"),
    "ramplowerbound": ("rampLowerBound", "signed_long_integer"),
    "rampbasevalue": ("rampBaseValue", "signed_long_integer"),
    "rampisrunnable": ("rampIsRunnable", "integer"),
    "ramptargetvalue": ("rampTargetValue", "signed_long_integer"),
    "ramptransitiontime": ("rampTransitionTime", "long_integer"),
    "rampisabsolute": ("rampIsAbsolute", "integer"),
    "rampidentifier": ("rampIdentifier", "long_integer"),
}
#: Built-ins whose value is a string, so a marker that is one of their results stays a string.
_STRING_VALUED = {
    "chr", "itoa", "itohex", "mid", "left", "right", "upper", "lower", "remove", "removebylength", "gather", "getsymbolinstancename",
    *(name for name, builtin in _BUILTINS.items() if builtin.text),
}

class _Ctx:
    def __init__(self, module: Module, alloc: Allocation) -> None:
        self.decls: dict[str, Decl] = {}
        self.globals: dict[str, GlobalVar] = {}
        self.struct_vars: dict[str, StructVar] = {}
        self.structs: dict[str, StructType] = {item.name.casefold(): item for item in module.structures}
        # SIMPL# object names to their source-spelled type, including the sender/args of the EVENTHANDLER being emitted.
        self.objects: dict[str, str] = {}
        self.object_arrays: dict[str, ObjectVar] = {}
        self.sockets: dict[str, SocketVar] = {}
        self.mutexes: set[str] = set()
        self.runtime_infos: dict[str, RuntimeInfoVar] = {}
        self.alloc = alloc
        for item in module.field_items:
            if isinstance(item, SocketVar):
                self.sockets[item.name.casefold()] = item
            elif isinstance(item, MutexVar):
                self.mutexes.add(item.name.casefold())
            elif isinstance(item, RuntimeInfoVar):
                self.runtime_infos[item.name.casefold()] = item
            elif isinstance(item, Decl):
                self.decls[item.name.casefold()] = item
            elif isinstance(item, ObjectVar):
                self.objects[item.name.casefold()] = item.type_name
                if item.bound is not None:
                    self.object_arrays[item.name.casefold()] = item
            elif isinstance(item, StructVar):
                self.struct_vars[item.name.casefold()] = item
            else:
                self.globals[item.name.casefold()] = item
        # Local arrays, local structure variables and the function's parameters by name; all three follow ``locals``.
        self.local_arrays: set[str] = set()
        self.local_grids: set[str] = set()
        self.local_structs: dict[str, StructVar] = {}
        self.params: dict[str, Param] = {}
        self.locals = {}
        #: Source-spelled type names of the local SIMPL# objects, valid for the names ``locals`` calls ``object``.
        self.local_objects: dict[str, str] = {}
        self.object_locals: dict[str, str] = {}
        self.in_event = False
        self.in_callback = False
        self.socket_event = ""
        #: The gather arguments parameter of the gather handler being written, by case-folded name.
        self.gather_args: Optional[str] = None
        #: The active callback/helper return contract, and the number type a value function returns.
        self.returns = ""
        self.return_kind = "integer"

    @property
    def locals(self) -> dict[str, str]:
        """Callback strings cross the managed boundary as read-only strings."""

        return self._locals

    @locals.setter
    def locals(self, value: dict[str, str]) -> None:
        self._locals = value
        self.local_arrays = set()
        self.local_grids = set()
        self.local_structs = {}
        self.params = {}

    def is_object(self, name: str) -> bool:
        key = name.casefold()
        return key in self.object_locals or self.locals.get(key) == "object" or key in self.objects

    def is_callback_string(self, name: str) -> bool:
        return self.locals.get(name.casefold()) == "callback_string"

    def info_kind(self, name: str) -> Optional[str]:
        key = name.casefold()
        if key in self.locals:
            return self.locals[key]
        item = self.runtime_infos.get(key)
        return item.kind if item is not None else None

    def push_locals(self, decls: list[LocalDecl]) -> None:
        for decl in decls:
            for name, length in decl.names:
                if name.casefold() in self.locals:
                    raise _source_error(decl.line, 1000, f"{name!r} is declared twice")
                self.locals[name.casefold()] = decl.kind
                if decl.kind == "object":
                    self.local_objects[name.casefold()] = decl.type_name
                elif decl.kind == _STRUCTURE:
                    self.local_structs[name.casefold()] = StructVar(decl.type_name, name, length)
                elif decl.kind == "string":
                    if name.casefold() in decl.outer:
                        self.local_arrays.add(name.casefold())
                elif name.casefold() in decl.outer:
                    self.local_grids.add(name.casefold())
                elif length is not None and (decl.kind in _LOCAL_CTYPE or decl.kind in (_FILE_INFO, _RAMP_INFO)):
                    self.local_arrays.add(name.casefold())

    def push_params(self, params: list) -> None:
        for param in params:
            self.locals[param.name.casefold()] = param.kind
            self.params[param.name.casefold()] = param
            if param.kind == _STRUCTURE:
                self.local_structs[param.name.casefold()] = StructVar(param.type_name, param.name, 0 if param.array else None)
            elif param.array:
                self.local_arrays.add(param.name.casefold())

    def signal_kind(self, name: str) -> Optional[str]:
        decl = self.decls.get(name.casefold())
        return decl.kind if decl else None

    def is_string(self, name: str) -> bool:
        key = name.casefold()
        if key in self.locals:
            return self.locals[key] == "string"
        if key in self.globals:
            return self.globals[key].kind == "string"
        decl = self.decls.get(key)
        return bool(decl) and decl.kind in STRING_KINDS

    def const_name(self, decl: Decl) -> str:
        return f"{mangle_ident(decl.name)}__{_SUFFIX[decl.kind]}__"


def _cs_string(value: str) -> str:
    """Use Unicode escapes for non-ASCII bytes to match vendor output across source encodings."""

    out = []
    digits = getattr(value, "hex_digits", {})
    for position, char in enumerate(value):
        if position in digits:
            out.append(digits[position])
            continue
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\r":
            out.append("\\r")
        elif char == "\n":
            out.append("\\n")
        elif char == "\t":
            out.append("\\t")
        elif " " <= char <= "~":
            out.append(char)
        else:
            out.append(f"\\u{ord(char):04x}")
    return '"' + "".join(out) + '"'


def _walk_statements(statements: list, found: list, kinds: tuple) -> None:
    """The statements of a body in source order, those of the given kinds collected, nested bodies and WAIT bodies included."""
    for stmt in statements:
        if isinstance(stmt, kinds):
            found.append(stmt)
        if isinstance(stmt, If):
            _walk_statements(stmt.then, found, kinds)
            if isinstance(stmt.else_, list):
                _walk_statements(stmt.else_, found, kinds)
            elif isinstance(stmt.else_, If):
                _walk_statements([stmt.else_], found, kinds)
        elif isinstance(stmt, (Wait, Block, For, While, DoUntil)):
            _walk_statements(stmt.body, found, kinds)
        elif isinstance(stmt, Try):
            _walk_statements(stmt.body, found, kinds)
            _walk_statements(stmt.handler, found, kinds)
        elif isinstance(stmt, (CSwitch, Switch)):
            for _case, body in stmt.cases:
                _walk_statements(body, found, kinds)
            if stmt.default:
                _walk_statements(stmt.default, found, kinds)


def _body_waits(statements: list) -> list[Wait]:
    waits: list[Wait] = []
    _walk_statements(statements, waits, (Wait,))
    return waits


def _module_methods(module: Module) -> list:
    if module.method_positions:
        return [(n, method) for n, method in module.method_positions
                if not isinstance(method, FunctionMain) or method is module.function_main]
    grouped = [*module.event_handlers, *module.callbacks, *module.gather_handlers, *module.events, *module.helpers]
    if module.function_main is not None:
        grouped.append(module.function_main)
    return [(len(module.field_items), method) for method in grouped]


def _module_waits(module: Module) -> list[Wait]:
    return sorted((wait for _, method in _module_methods(module) if method is not None for wait in _body_waits(method.body)), key=lambda wait: wait.token)


class Emitter:
    def __init__(
        self, module: Module, class_name: str, simplsharp=None, *, socket_setup: bool = True, first_wait: int = 0,
        imports: Sequence[SourceExports] = (), library: bool = False,
    ) -> None:
        self.module = module
        self.class_name = class_name
        self.simplsharp = simplsharp
        self.library = library
        self.caller = "__caller__" if library else "this"
        self.receiver = "__caller__." if library else ""
        self._public_members: dict[tuple[str, bool], dict[str, LibraryMember]] = {}
        self.socket_setup = socket_setup
        self.alloc = allocate(module)
        self.ctx = _Ctx(module, self.alloc)
        self._for_counter = 0
        self._for_numbers: dict[int, int] = {}
        self._switch_counter = 0
        self._in_catch = 0
        self._previous_formal = ""
        # The C# type an analog input reads as, and the type a negation converts to (None: not established), here.
        self._analog_ctype = _ANALOG_DEFAULT
        self._negation: Optional[str] = None
        self._wait_names: dict[int, str] = {}
        self._named_waits: dict[str, str] = {}
        self._name_waits(first_wait)
        self._functions: dict[str, HelperFunction] = {
            h.name.casefold(): h for h in module.helpers
        }
        self._owners: dict[str, str] = {}
        for imported in imports:
            for helper in imported.helpers:
                key = helper.name.casefold()
                if key in self._functions and key not in self._owners:
                    raise _vendor_error(1000, f"function {helper.name!r} is already declared by a SIMPL+ library")
                self._owners[key] = imported.class_name
                self._functions[key] = helper
        self._event_handlers: dict[str, EventHandlerDef] = {
            h.name.casefold(): h for h in module.event_handlers
        }
        self._callbacks: dict[str, CallbackFunction] = {
            c.name.casefold(): c for c in module.callbacks
        }
        self._gather_handlers: dict[str, GatherHandler] = {h.name.casefold(): h for h in module.gather_handlers}

    def _is_object_expr(self, expr: Expr) -> bool:
        return isinstance(expr, Ident) and self.ctx.is_object(expr.name)

    def _name_waits(self, first_wait: int) -> None:
        """Name each WAIT: by its label, or by the session's number for it; a labelled one takes no number."""

        waits = _module_waits(self.module)
        unlabelled = sorted((wait for wait in waits if wait.label is None), key=lambda wait: wait.token)
        numbers = {id(wait): first_wait + n for n, wait in enumerate(unlabelled)}
        for wait in waits:
            if wait.label is None:
                self._wait_names[id(wait)] = f"__SPLS_TMPVAR__WAITLABEL_{numbers[id(wait)]}__"
                continue
            name = mangle_ident(wait.label)
            if name in self._named_waits:
                raise _source_error(wait.line, 1311, f"WAIT label {wait.label!r} is used twice")
            self._named_waits[name] = name
            self._wait_names[id(wait)] = name

    def _wait_label(self, label: Expr) -> str:
        if not isinstance(label, Ident) or mangle_ident(label.name) not in self._named_waits:
            raise SPlusTranslateError(f"WAIT label is not declared by a WAIT statement: {getattr(label, 'name', label)!r}")
        return f'"{mangle_ident(label.name)}"'

    def _var_ref(self, name: str) -> str:
        """A variable's C# name; globals kept in non-volatile memory live in the module's ``SplusNVRAM``."""

        key = name.casefold()
        if key not in self.ctx.locals:
            var = self.ctx.globals.get(key) or self.ctx.struct_vars.get(key)
            if var is not None and var.stored:
                return f"_SplusNVRAM.{mangle_ident(name)}"
        return mangle_ident(name)

    def _struct_member(self, expr: Expr, *, target=False):
        """``(C# reference, member)`` for ``var.Member`` / ``var[i].Member`` of a structure variable, else ``None``."""

        if not isinstance(expr, Member):
            return None
        base = expr.base
        element = None
        if isinstance(base, Index):
            element, base = base.index, base.base
        if not isinstance(base, Ident):
            return None
        key = base.name.casefold()
        local = key in self.ctx.locals
        var = self.ctx.local_structs.get(key) if local else self.ctx.struct_vars.get(key)
        if var is None:
            return None
        if (element is None) != (var.array_count is None):
            raise SPlusTranslateError(
                f"{var.name} {'needs an index' if element is None else 'is not an array'}"
            )
        structure = self.ctx.structs[var.type_name.casefold()]
        member = next((m for m in structure.members if m.name.casefold() == expr.name.casefold()), None)
        if member is None:
            raise SPlusTranslateError(f"STRUCTURE {structure.name} has no member {expr.name}")
        ref = mangle_ident(var.name) if local else self._var_ref(var.name)
        if element is not None:
            ref = f"{ref} [ {self.csharp(element)}]" if target else f"{ref}[ {self.csharp(element)} ]"
        dot = " . " if target else "."
        return f"{ref}{dot}{mangle_ident(member.name)}", member

    def _gather_member(self, expr: Expr) -> Optional[tuple[str, str]]:
        """``(C# reference, what it holds)`` of a member of the gather handler's arguments, else ``None``."""

        if not isinstance(expr, Member) or not isinstance(expr.base, Ident) or self.ctx.gather_args is None:
            return None
        key = expr.base.name.casefold()
        if key != self.ctx.gather_args or key in self.ctx.locals:
            return None
        member = _GATHER_MEMBERS.get(expr.name.casefold())
        if member is None:
            raise SPlusTranslateError(f"GatherEventArgs has no member {expr.name}")
        return f"{mangle_ident(expr.base.name)}.{member[0]}", member[1]

    def _socket_property(self, expr: Expr):
        """``SOCKET.property`` of a declared socket as C#, or ``None`` when the base is not a socket."""

        if not isinstance(expr, Member) or not isinstance(expr.base, Ident):
            return None
        var = self.ctx.sockets.get(expr.base.name.casefold())
        if var is None:
            return None
        known = _SOCKET_PROPERTIES.get(expr.name.casefold())
        if known is None or var.kind not in known[1]:
            raise SPlusTranslateError(f"{var.kind.upper()} {var.name} has no property {expr.name}")
        return f"{mangle_ident(var.name)}.{known[0]}"

    def _numeric_read(self, expr: Ident) -> str:
        name = expr.name
        key = name.casefold()
        if key in self.ctx.locals:
            return mangle_ident(name)
        if key in self.ctx.globals:
            return self._var_ref(name)
        decl = self.ctx.decls.get(key)
        if decl is None:
            if name.startswith("#"):
                raise SPlusTranslateError("undefined constant or undeclared hash-prefixed identifier")
            raise SPlusTranslateError(f"undeclared identifier: {name}")
        if decl.array_count is not None:
            raise _source_error(expr.line, 1007, f"missing array index for {name!r}")
        accessor = {
            "digital_input": ".Value",
            "digital_output": ".Value",
            "analog_input": self._analog_accessor(),
            "analog_output": ".Value",
        }.get(decl.kind, ".Value" if decl.kind in _NUMERIC_PARAMETER_TYPES else None)
        if accessor is None:
            raise SPlusTranslateError(f"{name} is not a numeric signal")
        return f"{mangle_ident(name)}  {accessor}"

    def _analog_accessor(self) -> str:
        if self._analog_ctype == _UNESTABLISHED:
            raise SPlusTranslateError("an analog input read in this position is not supported")
        return f".{_ANALOG_ACCESSOR[self._analog_ctype]}"

    @contextmanager
    def _position(self, *, analog: Optional[str] = None, negation: Optional[str] = ""):
        """Omitted conversion settings inherit the surrounding expression's settings."""

        saved = self._analog_ctype, self._negation
        if analog is not None:
            self._analog_ctype = analog
        if negation != "":
            self._negation = negation
        try:
            yield
        finally:
            self._analog_ctype, self._negation = saved

    def _typed(self, expr: Expr, kind: str) -> str:
        with self._position(analog=_LOCAL_CTYPE[kind], negation=kind):
            return self.csharp(expr)

    def _index(self, expr: Expr) -> str:
        """An array subscript: a negation in it converts as a LONG_INTEGER."""

        with self._position(negation="long_integer"):
            return self.csharp(expr)

    def _parameter_gap(self, expr):
        base = expr.base if isinstance(expr, Index) else expr
        if not isinstance(base, Ident):
            return ""
        key = base.name.casefold()
        return " " if key not in self.ctx.locals and self.ctx.signal_kind(base.name) == "string_parameter" else ""

    def _bare_ref(self, expr: Expr, *, callback_value: bool = False, string_context: bool = False) -> str:
        """A string-typed or already-object reference: no accessor suffix."""

        if isinstance(expr, Ident):
            key = expr.name.casefold()
            if not (
                key in self.ctx.locals
                or key in self.ctx.globals
                or key in self.ctx.decls
                or self.ctx.is_object(expr.name)
            ):
                raise SPlusTranslateError(f"undeclared identifier: {expr.name}")
            if self.ctx.is_callback_string(expr.name):
                if callback_value:
                    return self.csharp(expr)
                raise SPlusTranslateError(
                    f"CALLBACK string parameter {expr.name} is used where a string variable is required"
                )
            return self._var_ref(expr.name)
        if string_context:
            return self._string_value(expr)
        if isinstance(expr, Index):
            decl = self.ctx.decls.get(expr.base.name.casefold()) if isinstance(expr.base, Ident) else None
            if decl is not None and decl.kind not in STRING_KINDS:
                return self.csharp(expr)  # an element of a numeric signal array is read through the signal's accessor
            return f"{self.csharp(expr.base)}[ {self.csharp(expr.index)} ]"
        return self.csharp(expr)

    def csharp(self, expr: Expr) -> str:
        if isinstance(expr, (Unary, Binary)) and expr.grouped and expr.op not in ("&&", "||", "==", "!=", "<", ">", "<=", ">="):
            with self._position(negation=self._group_negation(expr)):
                return self.csharp(replace(expr, grouped=False))
        if isinstance(expr, Num):
            return expr.spelling or str(expr.value)
        if isinstance(expr, Str):
            return _cs_string(expr.value)
        if isinstance(expr, Ident):
            if self.ctx.is_callback_string(expr.name):
                return f"{mangle_ident(expr.name)} .ToString()"
            if self.ctx.is_string(expr.name):
                return self._var_ref(expr.name)
            return self._numeric_read(expr)
        if isinstance(expr, Index) and isinstance(expr.base, Member):
            resolved = self._struct_member(expr.base)
            if resolved is None:
                if self._is_object_element(expr):
                    return f"{self._object_ref(expr.base.base, indexed=True)}.{expr.base.name}[ {self.csharp(expr.index)} ]"
                raise SPlusTranslateError("unsupported indexed expression")
            if resolved[1].array_count is None or resolved[1].array_count2 is not None:
                raise SPlusTranslateError("unsupported indexed expression")
            return f"{resolved[0]}[ {self._index(expr.index)} ]"
        if isinstance(expr, Index):
            if isinstance(expr.base, Index):
                # ``grid[i][j]`` on a 2-D number array: C# spells a rectangular array's element ``grid[i, j]``.
                outer = expr.base
                resolved = self._struct_member(outer.base)
                if resolved is not None:
                    if resolved[1].array_count2 is None:
                        raise SPlusTranslateError(f"STRUCTURE member {resolved[1].name} is not a two-dimensional array")
                    return f"{resolved[0]}[ {self._index(outer.index)} , {self._index(expr.index)} ]"
                base_name = outer.base.name if isinstance(outer.base, Ident) else None
                key = (base_name or "").casefold()
                var = self.ctx.globals.get(key)
                grid = key in self.ctx.local_grids if key in self.ctx.locals else var is not None and var.array_count2 is not None
                if not grid:
                    raise SPlusTranslateError(
                        f"{base_name or expr!r} is not a two-dimensional array"
                    )
                return (
                    f"{self._var_ref(base_name)}[ {self._index(outer.index)} , "
                    f"{self._index(expr.index)} ]"
                )
            base_name = expr.base.name if isinstance(expr.base, Ident) else None
            idx = self._index(expr.index)
            if base_name and self.ctx.is_string(base_name):
                return f"{self._var_ref(base_name)}[ {idx} ]"
            if base_name:
                var = self.ctx.globals.get(base_name.casefold())
                if var is not None and var.array_count2 is not None:
                    raise SPlusTranslateError(
                        f"{base_name} is two-dimensional and needs two subscripts"
                    )
                decl = self.ctx.decls.get(base_name.casefold())
                kind = decl.kind if decl else ""
                accessor = self._analog_accessor() if kind == "analog_input" else (
                    ".Value" if kind in ("digital_input", "digital_output", "analog_output") or kind in _NUMERIC_PARAMETER_TYPES else ""
                )
                suffix = " " + accessor if accessor else ""
                return f"{self._var_ref(base_name)}[ {idx} ]{suffix}"
            raise SPlusTranslateError("unsupported indexed expression")
        if isinstance(expr, Member):
            resolved = self._struct_member(expr)
            if resolved is not None:
                return resolved[0]
            socket = self._socket_property(expr)
            if socket is not None:
                return socket
            file_member = self._info_member(expr)
            if file_member is not None:
                return file_member[0]
            gathered = self._gather_member(expr)
            if gathered is not None:
                if gathered[1] == "input":
                    raise SPlusTranslateError("the input of a gather is only handed back to RearmGatherAsync or RemoveGatherAsync")
                return gathered[0]
            static = self._static_member(expr)
            if static is not None:
                return static[0]
            return f"{self._object_ref(expr.base, indexed=True)}.{expr.name}"
        if isinstance(expr, MethodCall):
            return self._method_call(expr)
        if isinstance(expr, Call):
            return self._call(expr)
        if isinstance(expr, Unary):
            if expr.op == "-":
                # The runtime narrows a negated value to the number type of the position it is written in.
                if self._negation == _UNESTABLISHED:
                    raise SPlusTranslateError("a negation in this position is not supported")
                negated = f"-( {self.csharp(expr.operand)} )"
                conversion = _NEGATION.get(self._negation or "")
                return f"Functions.{conversion}( {negated} )" if conversion else negated
            if expr.op == "~":
                return f"Functions.OnesComplement( {self.csharp(expr.operand)} )"
            return f"Functions.Not( {self.csharp(expr.operand)} )"
        if isinstance(expr, Binary):
            if expr.op in ("{{", "}}"):
                wide = self._rotate_wide(expr.left)
                if self._operand_kind(expr.right) != "number":
                    raise SPlusTranslateError("rotation requires a numeric count")
                method = "RotateLeft" if expr.op == "{{" else "RotateRight"
                return (f"Crestron.Logos.SplusLibrary.Functions.{method}{'Long' if wide else ''}("
                        f" ({'uint' if wide else 'ushort'}){self.csharp(expr.left)} , {self.csharp(expr.right)} )")
            if expr.op in ("==", "!=", "<", ">", "<=", ">="):
                self._require_comparable(expr)
            if (expr.op in ("==", "!=", "<", ">", "<=", ">=") and isinstance(expr.left, Unary) and expr.left.op == "!"
                    and not expr.left.grouped and self._operand_kind(expr.left.operand) == "string"):
                # A string has no logical negation, so the vendor negates the comparison the NOT begins.
                return self.csharp(Unary("!", replace(expr, left=expr.left.operand)))
            if expr.op in (*_ORDERINGS, ">=", "<=") and "string" in (self._operand_kind(expr.left), self._operand_kind(expr.right)):
                return self._string_ordering(expr)
            if expr.op in ("&&", "||", "==", "!=", "<", ">", "<=", ">="):
                # A comparison's value is an integer 0/1: the vendor adds TestForTrue to BoolToInt only in a predicate.
                pad = "" if expr.op in ("==", "!=") else " "
                return f"Functions.BoolToInt ({pad}{self._bool_operand(expr)}{pad})"
            if expr.op == "%":
                return f"{self.receiver}Mod( {self.csharp(expr.left)} , {self.csharp(expr.right)} )"
            if expr.op == "s/":
                if self.library:
                    raise _vendor_error(1100, "signed division in a SIMPL+ library does not compile")
                return f"Divide( {self.csharp(expr.left)} , {self.csharp(expr.right)} )"
            return f"({self.csharp(expr.left)} {expr.op} {self.csharp(expr.right)})"
        raise SPlusTranslateError(f"unsupported expression: {expr!r}")

    def _group_negation(self, expr: Expr) -> str:
        while isinstance(expr, Binary):
            expr = expr.left
            if isinstance(expr, (Binary, Unary)) and expr.grouped:
                return "integer"
        if isinstance(expr, Num) or isinstance(expr, Unary) and expr.op == "-":
            return "signed_long_integer"
        if isinstance(expr, Ident):
            shape = self._variable_shape(expr)
            if shape and not shape[1] and shape[0] in _LOCAL_CTYPE:
                return shape[0]
            key = expr.name.casefold()
            signal = self.ctx.decls.get(key) if key not in self.ctx.locals else None
            if signal and signal.array_count is None and signal.kind in ("analog_input", "analog_output", "digital_input", "integer_parameter"):
                return "integer"
        return _UNESTABLISHED

    def _rotate_wide(self, expr: Expr) -> bool:
        if isinstance(expr, Num):
            return True
        if isinstance(expr, Binary) and expr.op in (">>", "<<") and isinstance(expr.right, Num):
            self._rotate_wide(expr.left)
            return True
        if isinstance(expr, Call) and expr.name.casefold() == "gethournum":
            return True
        if isinstance(expr, Binary) and expr.op == "+":
            a, b = self._rotate_wide(expr.left), self._rotate_wide(expr.right)
            return a or b
        base = expr.base if isinstance(expr, Index) else expr
        if isinstance(base, Ident):
            shape = self._variable_shape(base)
            if shape is not None and shape[1] == isinstance(expr, Index) and shape[0] in _LOCAL_CTYPE:
                return isinstance(expr, Index) or "long" in shape[0]
            if self.ctx.signal_kind(base.name) == "analog_input":
                return False
        raise SPlusTranslateError("rotation operand width is unestablished for this expression")

    @staticmethod
    def _arguments(call: Call, count: int) -> tuple:
        if len(call.args) != count:
            raise SPlusTranslateError(f"{call.name} takes {count} argument(s), got {len(call.args)}")
        return call.args

    def _call(self, call: Call, *, statement: bool = False) -> str:
        """A call of one of the language's functions or of a function the module declares; ``statement`` when it is a statement of its own."""

        if call.name.casefold() in self._functions or call.name.casefold() in self._callbacks:
            return self._language_call(call, statement)
        # A negated argument of one of the language's functions converts as an INTEGER unless the function says otherwise.
        with self._position(negation="integer"):
            return self._language_call(call, statement)

    def _language_call(self, call: Call, statement: bool) -> str:
        lname = call.name.casefold()
        self._previous_formal = ""
        if lname == "getlastmodifiedarrayindex":
            if not self.ctx.in_event:
                raise SPlusTranslateError(
                    "GETLASTMODIFIEDARRAYINDEX is only valid inside an event handler"
                )
            return "Functions.GetLastModifiedArrayIndex( __SignalEventArg__ )"
        if lname in ("getrampinfo", "createramp", "isramping", "stopramp"):
            signal, *info = self._arguments(call, 2 if lname in ("getrampinfo", "createramp") else 1)
            base = signal.base if isinstance(signal, Index) else signal
            decl = self.ctx.decls.get(base.name.casefold()) if isinstance(base, Ident) else None
            output_only = lname in ("createramp", "stopramp")
            if decl is None or decl.kind not in ("analog_input", "analog_output") or (output_only and decl.kind != "analog_output"):
                raise SPlusTranslateError(f"{call.name.upper()} needs an analog {'output' if output_only else 'signal'}")
            ref = self._signal_ref(signal, decl.kind)
            if not statement and isinstance(signal, Index):
                ref = f"{mangle_ident(decl.name)}[ {self.csharp(signal.index)} ]"
            gap = " " if statement else ""
            if info:
                ramp = self._info_ref(info[0], _RAMP_INFO)
                if ramp is None:
                    raise SPlusTranslateError(f"{call.name.upper()} needs a RAMP_INFO variable")
                return f"{'CreateRamp' if lname == 'createramp' else 'GetRampInfo'}{gap}( {ref} , {gap}ref {ramp} )"
            return f"{'IsRamping' if lname == 'isramping' else 'StopRamp'}{gap}( {ref} )"
        if lname == "atoi":
            (arg,) = self._arguments(call, 1)
            if isinstance(arg, Ident) and self.ctx.is_callback_string(arg.name):
                return f"Functions.Atoi( {self.csharp(arg)} .ToString() )"
            return f"Functions.Atoi( {self._bare_ref(arg)}{self._parameter_gap(arg) if isinstance(arg, Ident) else ''} )"
        if lname == "itoa":
            (arg,) = self._arguments(call, 1)
            return f"Functions.ItoA( (int)( {self.csharp(arg)} ) )"
        if lname == "itohex":
            (arg,) = self._arguments(call, 1)
            return f"Functions.ItoHex( (int)( {self.csharp(arg)} ) )"
        if lname == "hextoi":
            (arg,) = self._arguments(call, 1)
            return f"Functions.HextoI( {self._bare_ref(arg)}{self._parameter_gap(arg)} )"
        if lname == "chr":
            (arg,) = self._arguments(call, 1)
            return f"Functions.Chr( (int)( {self.csharp(arg)} ) )"
        if lname == "len":
            (arg,) = self._arguments(call, 1)
            if isinstance(arg, Ident) and self.ctx.is_callback_string(arg.name):
                return f"Functions.Length( {mangle_ident(arg.name)} .ToString() .ToString() )"
            return f"Functions.Length( {self._bare_ref(arg)}{self._parameter_gap(arg) if isinstance(arg, Ident) else ''} )"
        if lname == "max":
            first, second = self._arguments(call, 2)
            return f"Functions.Max( {self.csharp(first)} , {self.csharp(second)} )"
        if lname == "byte":
            text_arg, index_arg = self._arguments(call, 2)
            space = self._parameter_gap(text_arg) if isinstance(text_arg, Ident) else ""
            return f"{self.receiver}Byte( {self._bare_ref(text_arg)}{space} , (int)( {self.csharp(index_arg)} ) )"
        if lname in ("find", "reversefind"):
            if len(call.args) not in (2, 3):
                raise SPlusTranslateError(f"{call.name.upper()} takes 2 or 3 arguments, got {len(call.args)}")
            a, b, *start = call.args
            tail = f" , {self.csharp(start[0])}" if start else ""
            runtime = "Find" if lname == "find" else "ReverseFind"
            return f"Functions.{runtime}( {self._bare_ref(a, callback_value=True)} , {self._bare_ref(b, callback_value=True)}{self._parameter_gap(b) if isinstance(b, Ident) else ''}{tail} )"
        if lname in ("remove", "gather") and len(call.args) == 3:
            # A third argument is REMOVE's start position, GATHER's time limit.
            search, source, count = call.args
            name = "Remove" if lname == "remove" else "Gather"
            marker, text = (self._bare_ref(arg, callback_value=lname == "remove",
                                           string_context=statement and isinstance(arg, (Index, Member, Call)))
                            for arg in (search, source))
            if not statement:
                return f"Functions.{name}( {marker} , {text} , {self.csharp(count)} )"
            return f"Functions.{name} ( {marker} , {text} , {self.csharp(count)})"
        if lname == "removebylength":
            length, value = self._arguments(call, 2)
            return f"Functions.Remove( {self.csharp(length)} , {self._bare_ref(value)} )"
        if lname == "processlogic":
            return "Functions.ProcessLogic ( )"
        if lname == "low":
            (arg,) = self._arguments(call, 1)
            return f"Functions.Low( (ushort) {self.csharp(arg)} )"
        if lname == "delay":
            self._previous_formal = "int"
            (arg,) = self._arguments(call, 1)
            with self._position(negation="long_integer"):
                return f"Functions.Delay (  (int) ( {self.csharp(arg)} ) )"
        if lname == "socketgetstatus":
            self._arguments(call, 0)
            if self.ctx.socket_event != "socketstatus":
                raise SPlusTranslateError("SOCKETGETSTATUS is only valid inside a SOCKETSTATUS event")
            return "__SocketInfo__.SocketStatus"
        if lname in ("gatherasync", "gatherasyncbylength"):
            return self._gather_async(call, statement=statement)
        if lname in ("rearmgatherasync", "removegatherasync"):
            (arg,) = self._arguments(call, 1)
            gathered = self._gather_member(arg)
            if gathered is not None and gathered[1] == "input":
                target = gathered[0].replace(".", " .  ") if statement else gathered[0]
            else:
                target = self._gather_input(arg, call.name)
            name = "RearmGatherAsync" if lname == "rearmgatherasync" else "RemoveGatherAsync"
            return f"Functions.{name}{' ' if statement else ''}( {target} )"
        if lname == "resizestring":
            target, size = self._arguments(call, 2)
            if self._variable_shape(target) != ("string", False):
                raise SPlusTranslateError("RESIZESTRING takes a STRING variable")
            return f"Functions.ResizeString( ref {self._var_ref(target.name)} , {self.csharp(size)} , null )"
        if lname == "resizestructurearray":
            target, size = self._arguments(call, 2)
            key = target.name.casefold() if isinstance(target, Ident) else ""
            var = self.ctx.local_structs.get(key) if key in self.ctx.locals else self.ctx.struct_vars.get(key) or self.ctx.globals.get(key)
            if (var is None or var.array_count is None or var.stored
                    or isinstance(var, GlobalVar) and (var.kind not in _LOCAL_CTYPE or var.array_count2 is not None)):
                raise SPlusTranslateError("RESIZESTRUCTUREARRAY requires a volatile array of structures or module numbers")
            if self._operand_kind(size) != "number":
                raise SPlusTranslateError("RESIZESTRUCTUREARRAY needs a numeric size")
            count = f"(int){self.csharp(size)}" if statement else self._resize_count(size)
            return self._resize_array(var.name, count, statement)
        if lname == "resizearray":
            if len(call.args) == 3:
                target, size, width = call.args
                if self._variable_shape(target) != ("string", True):
                    raise SPlusTranslateError("three-argument RESIZEARRAY needs an array of strings")
                if any(self._operand_kind(arg) != "number" for arg in (size, width)):
                    raise SPlusTranslateError("RESIZEARRAY needs numeric dimensions")
                count = f"(int){self.csharp(size)}" if statement else self._resize_count(size)
                if statement:
                    return f"Functions.ResizeArray (  ref {self._var_ref(target.name)} , {count}, (int){self.csharp(width)}, null )"
                return f"Functions.ResizeArray( ref {self._var_ref(target.name)} , {count} , (int){self.csharp(width)} , null )"
            target, size = self._arguments(call, 2)
            shape = self._variable_shape(target)
            if shape is None or shape[0] not in _LOCAL_CTYPE or not shape[1]:
                raise SPlusTranslateError("RESIZEARRAY takes an array of numbers")
            # The vendor's own C# does not compile when the size reads an analog input.
            with self._position(analog=_UNESTABLISHED):
                if isinstance(size, (Num, Ident)) or isinstance(size, Call) and size.name.casefold() in ("getnumarrayrows", "getnumarraycols"):
                    count = f"(int){self.csharp(size)}"
                elif (isinstance(size, Binary) and isinstance(size.left, (Num, Ident))
                      and not isinstance(size.right, Binary) and size.op in ("+", "-", "*", "/")):
                    # The cast stands ahead of the first operand, inside the parentheses.
                    count = f"((int){self.csharp(size.left)} {size.op} {self.csharp(size.right)})"
                else:
                    raise SPlusTranslateError("RESIZEARRAY takes a number, a variable or one operation on them as its size")
                return self._resize_array(target.name, count, statement)
        if lname == "getexceptionmessage" and not call.args:
            if not self._in_catch:
                raise SPlusTranslateError("GETEXCEPTIONMESSAGE is only valid inside a CATCH block")
            return "Functions.GetExceptionMessage (  __splus_exceptionobj__ )"
        if lname in ("trace", "print", "generateusernotice", "generateuserwarning", "generateusererror"):
            if not call.args or not isinstance(call.args[0], Str):
                raise SPlusTranslateError(f"{call.name.upper()} requires a literal format string")
            fmt, order, wrap = _convert_format(call.args[0].value, call.line)
            # TRACE's first argument is the format, so placeholder i is call.args[i + 1].
            if len(call.args) - 1 != len(order):
                raise SPlusTranslateError(
                    f"TRACE format takes {len(order)} argument(s), got "
                    f"{len(call.args) - 1}"
                )
            args = self._format_arguments(call.args[1:], order, wrap)
            if lname == "print" and self.module.print_to_trace:
                lname = "trace"
            runtime_name = {
                "trace": "Trace", "print": "Print", "generateusernotice": "GenerateUserNotice",
                "generateuserwarning": "GenerateUserWarning", "generateusererror": "GenerateUserError",
            }[lname]
            gap = " " if lname.startswith("generateuser") else ""
            invocation = f"{self.receiver}{runtime_name}{gap}( {_cs_string(fmt)}" + (", " + args if args else "") + ")"
            if lname == "trace" and not self.module.trace_enabled:
                return "/* " + invocation.replace("*/", "* /") + " */"
            return invocation
        if lname == "setarray":
            if len(call.args) != 2 or not isinstance(call.args[0], Ident):
                raise SPlusTranslateError("SETARRAY requires an array and a scalar value")
            target = call.args[0].name
            value = self.csharp(call.args[1])
            decl = self.ctx.decls.get(target.casefold())
            if decl is not None:
                # An InOutArray has its own SetArray overload: passed directly, without ref, at the signal kind's width.
                if decl.kind == "digital_output":
                    return (
                        f"Functions.SetArray ( {mangle_ident(target)} , "
                        f"(ushort){value})"
                    )
                if decl.kind == "analog_output":
                    return (
                        f"Functions.SetArray ( {mangle_ident(target)} , "
                        f"(ushort){value})"
                    )
                if decl.kind == "string_output":
                    return (
                        f"Functions.SetArray ( {mangle_ident(target)} , "
                        f"{value} )"
                    )
                raise SPlusTranslateError(
                    f"SETARRAY is not supported on a {decl.kind} signal"
                )
            if self.ctx.is_string(target):
                # A string fills a string array as it is; a number is the code of the character that does.
                if self._operand_kind(call.args[1]) != "string":
                    value = f"Convert.ToChar( {value} ).ToString()"
                return f"Functions.SetArray ( {self._var_ref(target)} , {value} )"
            return f"Functions.SetArray (  ref {self._var_ref(target)} , ({self._local_ctype(target)}){value})"
        if lname == "gatherbylength":
            length, source = self._arguments(call, 2)
            return (
                f"Functions.Gather ( {self.csharp(length)}, "
                f"{self._bare_ref(source)} )"
            )
        if lname in ("getnumarrayrows", "getnumarraycols"):
            (arg,) = self._arguments(call, 1)
            key = arg.name.casefold() if isinstance(arg, Ident) else ""
            if key in self.ctx.locals:
                array = key in self.ctx.local_arrays or key in self.ctx.local_grids
            else:
                array = key in self.ctx.globals and self.ctx.globals[key].array_count is not None
            if not array:
                raise SPlusTranslateError(f"{call.name.upper()} needs an array variable")
            shape = self._variable_shape(arg)
            if lname == "getnumarrayrows" and shape and shape[0] in _LOCAL_CTYPE:
                raise SPlusTranslateError("GETNUMARRAYROWS needs a two-dimensional numeric array or a string array")
            return f"Functions.{'GetNumArrayRows' if lname == 'getnumarrayrows' else 'GetNumArrayCols'}( {self._var_ref(arg.name)} )"
        if lname == "getnumstructurearraycols":
            (arg,) = self._arguments(call, 1)
            key = arg.name.casefold() if isinstance(arg, Ident) else ""
            var = self.ctx.local_structs.get(key) if key in self.ctx.locals else self.ctx.struct_vars.get(key)
            if var is None or var.array_count is None:
                raise SPlusTranslateError("GETNUMSTRUCTUREARRAYCOLS needs an array of structures")
            return f"Functions.GetNumArrayCols( {self._var_ref(arg.name)} )"
        if lname == "isparameterdefined":
            (arg,) = self._arguments(call, 1)
            base = arg.base if isinstance(arg, Index) else arg
            decl = self.ctx.decls.get(base.name.casefold()) if isinstance(base, Ident) else None
            if decl is None or not decl.kind.endswith("_parameter"):
                raise SPlusTranslateError("ISPARAMETERDEFINED needs a parameter")
            if base is not arg:
                return f"IsParameterDefined( {mangle_ident(decl.name)}[ {self._index(arg.index)} ] )"
            return f"IsParameterDefined( {self._signal_ref(arg, decl.kind)} )"
        socket_function = _SOCKET_FUNCTIONS.get(lname)
        if socket_function is not None:
            if lname == "socketgetsenderipaddress" and self.ctx.socket_event != "socketreceive":
                raise SPlusTranslateError("SOCKETGETSENDERIPADDRESS requires a SOCKETRECEIVE event")
            return self._socket_call(call, *socket_function, statement=statement)
        shape = _FUNCTION_SHAPES.get(lname)
        if shape is not None:
            return self._function_call(call, *shape, compact=not statement)
        if lname == "pulse":
            if len(call.args) != 2:
                raise SPlusTranslateError("PULSE takes a time and a digital output")
            time, signal = call.args
            return f"Functions.Pulse ( {self.csharp(time)}, {self._signal_ref(signal, 'digital_output')} )"
        if lname == "cancelwait":
            if len(call.args) != 1:
                raise SPlusTranslateError("CANCELWAIT takes a WAIT label")
            return f"CancelWait ( {self._wait_label(call.args[0])} )"
        if lname == "retimewait":
            if len(call.args) != 2:
                raise SPlusTranslateError("RETIMEWAIT takes a time and a WAIT label")
            return f"RetimeWait ( {self._wait_duration(call.args[0], cast=True)}, {self._wait_label(call.args[1])} )"
        if lname == "getsymbolinstancename" and not call.args:
            return self.receiver + "GetSymbolInstanceName()"
        if lname == "registerevent":
            return self._register_event(call)
        if lname in ("registerdelegate", "unregisterdelegate"):
            return self._register_delegate(call)
        if lname == "waitforinitializationcomplete":
            return "WaitForInitializationComplete ( )" if statement else "WaitForInitializationComplete()"
        if lname == "issignaldefined":
            (arg,) = self._arguments(call, 1)
            whole = arg.base if isinstance(arg, Index) else arg
            decl = self.ctx.decls.get(whole.name.casefold()) if isinstance(whole, Ident) else None
            if decl is not None and whole is not arg and whole.name.casefold() not in self.ctx.locals:
                # The signal itself, not its value: an element of a signal array carries no accessor.
                return f"IsSignalDefined( {mangle_ident(decl.name)}[ {self._index(arg.index)} ] )"
            return f"IsSignalDefined( {self._bare_ref(arg)} )"
        builtin = _BUILTINS.get(lname)
        if builtin is not None:
            if builtin.statement is not None and builtin.statement != statement:
                if statement:
                    raise _source_error(call.line, 1400, f"{call.name} must be used for its value")
                raise _source_error(call.line, 1200, f"{call.name} has no value")
            return self._builtin_call(call, builtin, statement=statement)
        helper = self._functions.get(lname)
        callback = self._callbacks.get(lname)
        if helper is not None or callback is not None:
            if helper is not None:
                params = helper.params
            else:
                if not statement and not callback.returns:
                    raise SPlusTranslateError(f"CALLBACK function {call.name} has no return value")
                params = callback.params
            if len(call.args) != len(params):
                raise SPlusTranslateError(
                    f"{call.name} expects {len(params)} argument(s), "
                    f"got {len(call.args)}"
                )
            arguments = []
            for param, arg in zip(params, call.args):
                value = self._helper_argument(param, arg)
                if param.by_ref:
                    value = f"  ref  {value} " if statement else f"ref {value}"
                arguments.append(value)
            args = (", " if statement else " , ").join(arguments)
            if params:
                # Past a call with arguments the vendor reads an analog input as an INTEGER again for the rest of the expression.
                self._analog_ctype = _ANALOG_DEFAULT
            closes_tight = callback is not None and bool(call.args) and not params[-1].by_ref
            call_args = f" {args}" if closes_tight else f" {args} "
            if helper is not None:
                owner = self._owners.get(lname)
                if owner or self.library:
                    target = f"{owner}." if owner else ""
                    actuals = f"__context__, {self.caller}" + (f", {args}" if args else "")
                    return f"{target}{mangle_ident(call.name)}( {actuals} )"
                if not statement:
                    return f"{mangle_ident(call.name)}( __context__" + (f" , {args}" if args else "") + " )"
                call_args = f"  __context__ , {args}" if args else "  __context__  "
            return f"{mangle_ident(call.name)} ({call_args})"
        raise SPlusTranslateError(f"unsupported built-in function: {call.name}")

    def _builtin_call(self, call: Call, builtin: _Builtin, *, statement: bool, string_value: bool = False) -> str:
        shape = next((shape for shape in builtin.shapes if len(shape) == len(call.args)), None)
        if shape is None:
            counts = " or ".join(str(len(shape)) for shape in builtin.shapes)
            raise SPlusTranslateError(f"{call.name} takes {counts} argument(s), got {len(call.args)}")
        expanded = statement or string_value
        self._previous_formal = "int" if shape[:1] == ("int",) else ""
        if builtin.name == "High":
            return f"Functions.High( (ushort) {self.csharp(call.args[0])} )"
        if builtin.name in ("FileOpen", "FileOpenShared"):
            path, mode = call.args
            filename = self._bare_ref(path, string_context=expanded)
            flags = self.csharp(mode)
            if expanded:
                return f"{self.receiver}{builtin.name} ( {filename} , (ushort) {flags})"
            return f"{self.receiver}{builtin.name}( {filename} ,(ushort) {flags} )"
        if builtin.name == "SetString":
            value, position, target = call.args
            text = self._bare_ref(value, string_context=statement)
            index = self.csharp(position)
            destination = self._builtin_argument(call.name, "target", target)
            if statement:
                return f"{self.receiver}SetString ( {text} , (int){index}, {destination} )"
            return f"{self.receiver}SetString( {text} , (int){index} , {destination} )"
        arguments = " , ".join(self._builtin_argument(call.name, kind, arg, expanded=expanded) for kind, arg in zip(shape, call.args))
        name = ("Functions." if builtin.qualified else self.receiver) + builtin.name
        if expanded:
            close = ")" if shape and shape[-1].startswith("ref field ") else " )"
            return f"{name} ( {arguments}{close}" if arguments else f"{name} ( )"
        return f"{name}( {arguments} )" if arguments else f"{name}()"

    def _gather_input(self, expr: Expr, function: str) -> str:
        """The single BUFFER_INPUT an asynchronous gather reads: the vendor compiler takes no other signal."""

        decl = self.ctx.decls.get(expr.name.casefold()) if isinstance(expr, Ident) else None
        if decl is None or decl.kind != "buffer_input" or decl.array_count is not None or expr.name.casefold() in self.ctx.locals:
            raise SPlusTranslateError(f"{function} takes a BUFFER_INPUT")
        return mangle_ident(decl.name)

    def _gather_async(self, call: Call, *, statement: bool) -> str:
        """``GATHERASYNC(delimiter, input, handler[, time])`` or ``GATHERASYNCBYLENGTH(length, input, handler[, time])``."""

        if len(call.args) not in (3, 4):
            raise SPlusTranslateError(f"{call.name} takes 3 or 4 argument(s), got {len(call.args)}")
        first, source, handler, *time = call.args
        if call.name.casefold() == "gatherasyncbylength":
            lead = self.csharp(first)
        elif isinstance(first, Str) or self._variable_shape(first) == ("string", False):
            lead = self._bare_ref(first)
        else:
            raise SPlusTranslateError(f"{call.name} takes a string literal or a STRING variable as its delimiter")
        if not isinstance(handler, Ident) or handler.name.casefold() not in self._gather_handlers:
            raise SPlusTranslateError(f"{call.name} names no GATHEREVENTHANDLER the module declares")
        tail = f" , {self.csharp(time[0])}" if time else ""
        gap = " " if statement else ""
        comma = "," if statement and call.name.casefold() == "gatherasyncbylength" else " ,"
        return f"Functions.GatherAsync{gap}( {lead}{comma} {self._gather_input(source, call.name)} , {mangle_ident(handler.name)}{tail} )"

    def _managed_string(self, expr: Expr) -> Optional[str]:
        """A callback or gather handler assigns text to a string variable through a managed string."""
        if not self.ctx.in_callback and self.ctx.gather_args is None:
            return None
        if self._operand_kind(expr) in ("string", "member"):
            return self._string_value(expr)
        if isinstance(expr, Binary) and expr.op == "+":
            left, right = self._managed_string(expr.left), self._managed_string(expr.right)
            if left is not None and right is not None:
                if isinstance(expr.right, Binary):
                    raise SPlusTranslateError("right-grouped string concatenation in a callback or gather is unestablished")
                return f"{left} + {right}"
        return None

    def _builtin_argument(self, function: str, kind: str, arg: Expr, *, expanded: bool = False) -> str:
        if kind == "string":
            return self._bare_ref(arg, callback_value=function.casefold() == "findnocase", string_context=expanded and isinstance(arg, Call))
        if kind in _ANALOG_ACCESSOR:
            if expanded:
                return f" ({kind}) ( {self.csharp(arg)} )"
            return f"({kind})( {self.csharp(arg)} )"
        if kind == "number":
            return self.csharp(arg)
        if kind == "wait":
            return self._wait_label(arg)
        by_ref = kind.startswith("ref ")
        wanted = kind.removeprefix("ref ")
        prefix = (" ref " if expanded else "ref ") if by_ref else ""
        if wanted == "count":
            shape = self._variable_shape(arg)
            if shape is None or shape[1] or shape[0] not in _LOCAL_CTYPE:
                raise SPlusTranslateError(f"{function} takes a numeric count variable")
            return prefix + self._var_ref(arg.name)
        if wanted == "file":
            ref = self._info_ref(arg, _FILE_INFO)
            if ref is None:
                raise SPlusTranslateError(f"{function} takes a FILE_INFO variable")
            return prefix + ref
        if wanted == "structure":
            whole = arg.base if isinstance(arg, Index) else arg
            key = whole.name.casefold() if isinstance(whole, Ident) else ""
            local = key in self.ctx.locals
            var = self.ctx.local_structs.get(key) if local else self.ctx.struct_vars.get(key)
            if var is None or (var.array_count is None) != (whole is arg):
                raise SPlusTranslateError(f"{function} takes one structure variable")
            ref = mangle_ident(var.name) if local else self._var_ref(var.name)
            return ref if whole is arg else f"{ref} [ {self._index(arg.index)}]"
        if wanted in ("text", "buffer", "target"):
            if wanted == "text" and isinstance(arg, Str):
                return _cs_string(arg.value)
            if function.casefold() == "filewrite" and wanted == "text" and isinstance(arg, Call) and self._operand_kind(arg) == "string":
                return self._string_value(arg) if expanded else self.csharp(arg)
            if wanted == "target" and isinstance(arg, Index) and self._variable_shape(arg.base) == ("string", True):
                return f"{self._var_ref(arg.base.name)} [ {self._index(arg.index)}]"
            if self._variable_shape(arg) != ("string", False):
                raise SPlusTranslateError(f"{function} takes a STRING variable" + (" or a literal" if wanted == "text" else ""))
            return self._var_ref(arg.name)
        array = wanted.startswith("array ")
        wanted = wanted.removeprefix("array ")
        whole = arg.base if isinstance(arg, Index) and not array and wanted != "string" else arg
        if wanted.startswith("field "):
            wanted = wanted.removeprefix("field ")
            resolved = self._struct_member(whole)
            if resolved is not None:
                ref, member = resolved
                indexed = whole is not arg
                if member.kind == wanted and member.array_count2 is None and indexed == (member.array_count is not None):
                    return f"{prefix}{ref}[ {self._index(arg.index)} ]" if indexed else f"{prefix}{ref}"
        if self._variable_shape(whole) != (wanted, array or whole is not arg):
            raise SPlusTranslateError(
                f"{function} takes {'an array' if array else 'a variable'} of type {wanted.upper()}"
            )
        ref = self._var_ref(whole.name)
        return f"{prefix}{ref}" if whole is arg else f"{prefix}{ref}[ {self._index(arg.index)} ]"

    def _info_ref(self, expr: Expr, kind: str) -> Optional[str]:
        base = expr.base if isinstance(expr, Index) else expr
        if not isinstance(base, Ident) or self.ctx.info_kind(base.name) != kind:
            return None
        key = base.name.casefold()
        array = key in self.ctx.local_arrays if key in self.ctx.locals else self.ctx.runtime_infos[key].bound is not None
        if array != isinstance(expr, Index):
            raise SPlusTranslateError(f"{kind.upper()} requires a scalar or one array element")
        ref = mangle_ident(base.name)
        return f"{ref}[ {self.csharp(expr.index)} ]" if array else ref

    def _info_member(self, expr: Member) -> Optional[tuple[str, str]]:
        if (file := self._info_ref(expr.base, _FILE_INFO)) is not None:
            member = _FILE_INFO_MEMBERS.get(expr.name.casefold())
            if member is None:
                raise SPlusTranslateError(f"FILE_INFO has no member {expr.name}")
            return f"{file}.{member[0]}", member[1]
        ramp = self._info_ref(expr.base, _RAMP_INFO)
        if ramp is None:
            return None
        member = _RAMP_INFO_MEMBERS.get(expr.name.casefold())
        if member is None:
            raise SPlusTranslateError(f"RAMP_INFO member {expr.name!r} is not supported")
        return f"{ramp}.{member[0]}", member[1]

    def _spaced_info(self, expr: Member, ref: str) -> str:
        """An information member written, or read where a string takes its value: ``FI .  iTime``, ``FI [ I] .  iTime``."""
        member = ref.rpartition(".")[2]
        if isinstance(expr.base, Index):
            return f"{mangle_ident(expr.base.base.name)} [ {self.csharp(expr.base.index)}] .  {member}"
        return f"{mangle_ident(expr.base.name)} .  {member}"

    def _helper_argument(self, param: Param, arg: Expr) -> str:
        """Reference and array parameters require whole variables of the exact declared type."""

        if param.kind == _FILE_INFO:
            if param.array:
                if isinstance(arg, Ident) and self.ctx.info_kind(arg.name) == _FILE_INFO:
                    key = arg.name.casefold()
                    array = key in self.ctx.local_arrays if key in self.ctx.locals else self.ctx.runtime_infos[key].bound is not None
                    if array:
                        return mangle_ident(arg.name)
                raise SPlusTranslateError(f"parameter {param.name} takes an array of FILE_INFO")
            ref = self._info_ref(arg, _FILE_INFO)
            if ref is None:
                raise SPlusTranslateError(f"parameter {param.name} takes a FILE_INFO variable")
            return ref
        if param.kind == _STRUCTURE:
            # A structure variable, or one element of an array of them; an array parameter takes the whole array.
            whole = arg.base if isinstance(arg, Index) and not param.array else arg
            key = whole.name.casefold() if isinstance(whole, Ident) else ""
            local = key in self.ctx.locals
            var = self.ctx.local_structs.get(key) if local else self.ctx.struct_vars.get(key)
            if (
                var is None
                or var.type_name.casefold() != param.type_name.casefold()
                or (var.array_count is None) == (param.array or whole is not arg)
                or var.stored
            ):
                raise SPlusTranslateError(
                    f"parameter {param.name} takes {'an array' if param.array else 'a variable'} of STRUCTURE {param.type_name}"
                )
            ref = mangle_ident(var.name) if whole is arg else f"{mangle_ident(var.name)}[ {self._index(arg.index)} ]"
            return ref
        if not param.by_ref and not param.array:
            if param.kind == "string":
                return self._bare_ref(arg, callback_value=True) + self._parameter_gap(arg)
            return f"({_LOCAL_CTYPE[param.kind]})( {self._typed(arg, param.kind)} )"
        if self._variable_shape(arg) != (param.kind, param.array):
            raise SPlusTranslateError(
                f"parameter {param.name} takes {'an array' if param.array else 'a variable'} of type {param.kind.upper()}"
            )
        ref = self._var_ref(arg.name)
        if not param.by_ref:
            return ref if param.kind == "string" else f"({_LOCAL_CTYPE[param.kind]}[])( {ref} )"
        if param.kind == "string" and not param.array and arg.name.casefold() in self.ctx.params:
            raise SPlusTranslateError(f"STRING parameter {arg.name} cannot be handed on by reference")
        return ref

    def _indexed_object(self, expr: Expr) -> Optional[ObjectVar]:
        if isinstance(expr, Index) and isinstance(expr.base, Ident):
            key = expr.base.name.casefold()
            if key not in self.ctx.locals:
                return self.ctx.object_arrays.get(key)
        return None

    def _object_ref(self, expr: Expr, *, indexed: bool = False) -> str:
        if array := self._indexed_object(expr):
            return f"{mangle_ident(array.name)}[ {self._index(expr.index)} ]"
        if isinstance(expr, Ident) and self.ctx.is_object(expr.name):
            if (self._receiver_type(expr) or "").casefold() == "eventargs":
                raise SPlusTranslateError("EventArgs member access is unsupported")
            if expr.name.casefold() in self.ctx.object_arrays and expr.name.casefold() not in self.ctx.locals:
                raise SPlusTranslateError("library object array requires an element")
            return mangle_ident(expr.name)
        if indexed and self._is_object_element(expr):
            return self.csharp(expr)
        if isinstance(expr, Member) and self._gather_member(expr) is None:
            return f"{self._object_ref(expr.base, indexed=indexed)}.{expr.name}"
        receiver = repr(expr.name) if isinstance(expr, Ident) else type(expr).__name__
        raise SPlusTranslateError(f"member access requires a SIMPL# library object, got {receiver}")

    def _is_library_member(self, expr: Expr) -> bool:
        while isinstance(expr, Member):
            expr = expr.base
        return self._is_object_element(expr) or isinstance(expr, Ident) and self.ctx.is_object(expr.name)

    def _object_type(self, simple_name: str) -> str:
        """The fully-qualified .NET name of a locked SIMPL# library type."""

        if simple_name.casefold() == "eventargs":
            return "EventArgs"
        if self.simplsharp is None:
            raise SPlusTranslateError(
                f"type {simple_name!r} needs a resolved #USER_SIMPLSHARP_LIBRARY"
            )
        return self.simplsharp.resolve_type(simple_name).full_name

    def _receiver_type(self, base: Expr) -> Optional[str]:
        if array := self._indexed_object(base):
            return array.type_name
        if not isinstance(base, Ident):
            return None
        key = base.name.casefold()
        if key in self.ctx.object_locals:
            return self.ctx.object_locals[key]
        if self.ctx.locals.get(key) == "object":
            return self.ctx.local_objects.get(key)
        return self.ctx.objects.get(key)

    def _is_object_element(self, expr: Expr) -> bool:
        """``obj.Member[i]``: an element of an array member of a SIMPL# library object."""

        return (
            isinstance(expr, Index)
            and isinstance(expr.base, Member)
            and self._is_library_member(expr.base)
        )

    def _operand_kind(self, expr: Expr) -> str:
        """``string``, ``object``, ``member`` (a library member, whose type the source does not state) or ``number``."""

        if isinstance(expr, Str):
            return "string"
        if isinstance(expr, Member) and (member := self._struct_member(expr)) is not None and member[1].array_count is None:
            return "string" if member[1].kind == "string" else "number"
        if isinstance(expr, Member) and self._info_member(expr) is not None:
            return "string" if self._info_member(expr)[1] == "string" else "number"
        if self._gather_member(expr) is not None:
            return self._gather_member(expr)[1]
        if isinstance(expr, Member) and (static := self._static_member(expr)) is not None:
            return "string" if static[1] == "string" else "number"
        if isinstance(expr, (Member, MethodCall)) or self._is_object_element(expr):
            return "member"
        if isinstance(expr, Call) and expr.name.casefold() in _STRING_VALUED:
            return "string"
        if isinstance(expr, Call) and getattr(self._functions.get(expr.name.casefold()), "string_result", False):
            return "string"
        if isinstance(expr, Call) and getattr(self._callbacks.get(expr.name.casefold()), "returns", "") == "string":
            return "string"
        if isinstance(expr, Ident):
            if self.ctx.is_object(expr.name):
                return "object"
            if self.ctx.is_string(expr.name) or self.ctx.is_callback_string(expr.name):
                return "string"
        if isinstance(expr, Index) and self._is_string_variable(expr):
            return "string"
        return "number"

    def _parameter_kinds(self, receiver: Expr, name: str, arguments: tuple) -> Optional[tuple[str, ...]]:
        """Narrow from the library signature only when the operands select a unique interpretation."""

        overloads = getattr(self.simplsharp, "method_overloads", None)
        type_name = self._receiver_type(receiver)
        if overloads is None or type_name is None:
            return None
        return self._fitting_kind(overloads(self._object_type(type_name), name), name, arguments, instance=True)

    def _fitting_kind(self, declared, name: str, arguments: tuple, *, instance: bool = False) -> Optional[tuple[str, ...]]:
        """The one declared reading of ``name`` that takes every argument as the kind of operand it is, else ``None``."""

        available = [kinds for kinds in declared or () if len(kinds) == len(arguments)]
        if declared and not available:
            counts = " or ".join(str(count) for count in sorted({len(kinds) for kinds in declared}))
            raise _vendor_error(1502, f"{name!r} is called with {len(arguments)} argument(s), but the library declares it with {counts}")
        fitting = [
            kinds for kinds in available
            # A number without a SIMPL+ type is absent from the vendor's library header.
            if not any(kind in _NUMERIC_PARAMETERS and kind not in _ANALOG_ACCESSOR for kind in kinds)
            and all(self._accepts(kind, arg) for kind, arg in zip(kinds, arguments))
        ]
        if not fitting and available and all("ref" in kinds for kinds in available):
            raise SPlusTranslateError("a by-reference library argument requires a library object variable")
        if len(fitting) > 1:
            if (instance and len(arguments) == 1 and self._operand_kind(arguments[0]) == "number"
                    and all(kinds[0] in _ANALOG_ACCESSOR for kinds in fitting)):
                return fitting[0]
            raise SPlusTranslateError(f"method {name!r} has several overloads that take these arguments")
        return fitting[0] if fitting else None

    def _accepts(self, kind: str, expr: Expr) -> bool:
        """Whether a parameter of ``kind`` can take the operand: a string a ``string``, a number a number type, an object any other."""

        if kind == "ref":
            return isinstance(expr, Ident) and self.ctx.is_object(expr.name)
        operand = self._operand_kind(expr)
        if operand == "member":
            return True
        if kind in {"string", "simplsharp_string"}:
            return operand == "string"
        if kind in _NUMERIC_PARAMETERS:
            return operand == "number"
        return operand == "object"

    def _typed_argument(self, expr: Expr, ctype: str) -> str:
        return f"({ctype})( {self._typed(expr, _NUMBER_KIND[ctype])} )"

    def _library_argument(self, expr: Expr, declared: Optional[str] = None) -> str:
        """Preserve long integer width at the library boundary and narrow unconstrained shorter numbers to ushort."""

        with self._position(analog=_ANALOG_DEFAULT, negation=None):
            return self._library_value(expr, declared)

    def _library_value(self, expr: Expr, declared: Optional[str]) -> str:
        if declared == "ref":
            if not isinstance(expr, Ident) or not self.ctx.is_object(expr.name):
                raise SPlusTranslateError("a by-reference library argument requires a library object variable")
            return f"ref {self._object_ref(expr)}"
        if declared == "string" and isinstance(expr, Call) and self._operand_kind(expr) == "string":
            return f"{self.csharp(expr)} .ToString()"
        if declared in _ANALOG_ACCESSOR and self._operand_kind(expr) == "number":
            return self._typed_argument(expr, declared)
        if declared == "simplsharp_string":
            if isinstance(expr, Ident) and self.ctx.is_callback_string(expr.name):
                raise SPlusTranslateError("a CALLBACK string parameter cannot be passed to a SimplSharpString library parameter")
            if self._is_string_variable(expr):
                gap = self._parameter_gap(expr) if isinstance(expr, Ident) else ""
                return f"{self._bare_ref(expr)}{gap} .ToSimplSharpString()"
            if isinstance(expr, Call) and (expr.name.casefold() in {"gather", "left", "date", "time"}
                                           or getattr(self._functions.get(expr.name.casefold()), "string_result", False)):
                return f"{self.csharp(expr)} .ToSimplSharpString()"
        if declared == "string" and isinstance(expr, Member) and self._is_string_variable(expr):
            return f"{self._bare_ref(expr)}{self._parameter_gap(expr)} .ToString()"
        if declared == "string" and isinstance(expr, Index) and self._is_string_variable(expr):
            return f"{self._bare_ref(expr)} .ToString()"
        if isinstance(expr, Str):
            return _cs_string(expr.value)
        gathered = self._gather_member(expr)
        if gathered is not None:
            if gathered[1] != "string" or declared == "simplsharp_string":
                raise SPlusTranslateError("only the text of a gather, as a string, is handed to a SIMPL# library")
            return f"{gathered[0]} .ToString()"
        if isinstance(expr, Member) and self._is_library_member(expr):
            # A library object's member is converted to the parameter the library declares for it.
            if declared == "string":
                return f"{self.csharp(expr)} .ToString()"
            if declared in _ANALOG_ACCESSOR:
                return self._typed_argument(expr, declared)
        if isinstance(expr, MethodCall) and (static := self._static_type(expr.base)) is not None:
            # A static call handed to a library is written compactly, cast to a number parameter's type.
            text = self._static_call(expr, static.full_name, nested=True)
            if declared == "string":
                return f"{text} .ToString()"
            return f"({declared})( {text} )" if declared in _ANALOG_ACCESSOR else text
        if isinstance(expr, (Member, MethodCall)) or self._is_object_element(expr):
            return self.csharp(expr)
        if declared == "string" and isinstance(expr, Ident) and self.ctx.is_callback_string(expr.name):
            return f"{self.csharp(expr)} .ToString()"
        if isinstance(expr, Call) and expr.name.casefold() in _STRING_VALUED:
            return f"{self.csharp(expr)} .ToString()"
        if isinstance(expr, Ident) and self.ctx.is_object(expr.name):
            return mangle_ident(expr.name)
        if isinstance(expr, Ident) and (
            self.ctx.is_string(expr.name) or self.ctx.is_callback_string(expr.name)
        ):
            return f"{self._var_ref(expr.name)}{self._parameter_gap(expr)} .ToString()"
        if self._is_string_variable(expr) and isinstance(expr, (Index, Member)):
            return f"{self._bare_ref(expr)}{self._parameter_gap(expr)} .ToString()"
        if isinstance(expr, Ident) and self._is_long(expr.name):
            return f"(uint)( {self.csharp(expr)} )"
        if isinstance(expr, Ident) and self._local_ctype(expr.name) != "ushort":
            return f"({self._local_ctype(expr.name)})( {self.csharp(expr)} )"
        return f"(ushort)( {self.csharp(expr)} )"

    def _is_long(self, name: str) -> bool:
        decl = self.ctx.decls.get(name.casefold())
        return decl is not None and decl.kind == "long_integer_parameter"

    def _static_type(self, expr: Expr) -> Optional[PublicType]:
        """The linked library type ``expr`` spells, when it names no declared variable."""

        if not isinstance(expr, Ident) or self.simplsharp is None:
            return None
        key = expr.name.casefold()
        if (key in self.ctx.decls or key in self.ctx.locals or key in self.ctx.globals or key in self.ctx.struct_vars
                or key in self.ctx.runtime_infos or self.ctx.is_object(expr.name)):
            return None
        try:
            return self.simplsharp.resolve_type(expr.name)
        except SPlusLibraryError:
            return None

    def _declared_member(self, owner: PublicType, name: str, *, static: bool) -> Optional[LibraryMember]:
        key = owner.full_name, static
        if key not in self._public_members:
            lookup = getattr(self.simplsharp, "public_members", None)
            self._public_members[key] = lookup(owner, static=static) if lookup else {}
        return self._public_members[key].get(name)

    def _static_object(self, expr: Expr) -> Optional[tuple[str, str]]:
        """``Type.Member``: a static property of a library type that holds an object, and that object's type."""
        owner = self._static_type(expr.base) if isinstance(expr, Member) else None
        member = self._declared_member(owner, expr.name, static=True) if owner is not None else None
        if member is None or not member.kind.startswith("object:") or not member.readable:
            return None
        if expr.base.name != owner.name:
            raise SPlusTranslateError("SIMPL# static member access requires the declared type spelling")
        return f"{owner.name}.{expr.name}", member.kind.removeprefix("object:")

    def _static_member(self, expr: Member, *, write: bool = False, enum_value: bool = False) -> Optional[tuple[str, str]]:
        owner = self._static_type(expr.base)
        if owner is None:
            return None
        if expr.base.name != owner.name:
            raise SPlusTranslateError("SIMPL# static member access requires the declared type spelling")
        member = self._declared_member(owner, expr.name, static=True)
        if member and member.kind.startswith("enum:"):
            if enum_value and member.readable:
                return f"{owner.name}.{expr.name}", member.kind
            raise SPlusTranslateError("library enum use outside a matching member assignment is unproven")
        if member is None or member.kind not in (*_ANALOG_ACCESSOR, "string"):
            raise SPlusTranslateError("SIMPL# static member is absent or has an unsupported type")
        if not (member.writable if write else member.readable):
            raise SPlusTranslateError("SIMPL# static member access is unavailable for this operation")
        return f"{owner.name}.{expr.name}", member.kind

    def _static_call(self, call: MethodCall, type_name: str, *, statement: bool = False, nested: bool = False) -> str:
        overloads = getattr(self.simplsharp, "static_method_overloads", None)
        declared = overloads(type_name, call.name) if overloads is not None else None
        if not declared:
            raise SPlusTranslateError(f"static method {call.name!r} of a SIMPL# library type is not declared by the library")
        kinds = self._fitting_kind(declared, call.name, call.args)
        if kinds is None:
            raise SPlusTranslateError(f"static method {call.name!r} has no overload that takes these arguments")
        values = [self._library_argument(arg, kind) for arg, kind in zip(call.args, kinds)]
        args = ", ".join(values)
        # The vendor names the type as the source does, by its simple name; its namespace is among those opened.
        if statement:
            rendered = " , ".join(f" {value}" if value.endswith(".ToString()") else value for value in values)
            return f"{type_name.rpartition('.')[2]}.{call.name}({f' {rendered} ' if rendered else ''})"
        if nested:
            return f"{type_name.rpartition('.')[2]}.{call.name}({' ' + ' , '.join(values) + ' ' if values else ''})"
        if not call.args:
            return f"{type_name.rpartition('.')[2]}.{call.name}()"
        return f"{type_name.rpartition('.')[2]} . {call.name} ( {args})"

    def _held_call(self, call: MethodCall, ref: str, type_name: str) -> str:
        """A method of the object a static property holds, called as a statement."""
        overloads = getattr(self.simplsharp, "method_overloads", None)
        kinds = (self._fitting_kind(overloads(type_name, call.name), call.name, call.args, instance=True) if overloads else None)
        values = [self._library_argument(arg, kind) for arg, kind in zip(call.args, kinds or (None,) * len(call.args))]
        rendered = " , ".join(f" {value}" if value.endswith(".ToString()") else value for value in values)
        return f"{ref}.{call.name}({f' {rendered} ' if rendered else ''})"

    def _method_call(self, call: MethodCall, *, statement: bool = False) -> str:
        if isinstance(call.base, Ident) and call.base.name.casefold() in self.ctx.mutexes and call.base.name.casefold() not in self.ctx.locals:
            method = {"waitformutex": "WaitForMutex", "releasemutex": "ReleaseMutex"}.get(call.name.casefold())
            if call.args or method is None:
                raise SPlusTranslateError("CMUTEX takes WaitForMutex() or ReleaseMutex()")
            if not statement and method == "ReleaseMutex":
                raise SPlusTranslateError("CMUTEX.ReleaseMutex has no value")
            return f"{mangle_ident(call.base.name)} . {method} ( )"
        static_type = self._static_type(call.base)
        if static_type is not None:
            return self._static_call(call, static_type.full_name)
        target = self._object_ref(call.base)
        kinds = self._parameter_kinds(call.base, call.name, call.args) or (None,) * len(call.args)
        values = [self._library_argument(arg, kind) for arg, kind in zip(call.args, kinds)]
        if not statement:
            # In a value, the arguments stand apart from the commas between them.
            args = " , ".join(values)
            return f"{target}.{call.name}({f' {args} ' if args else ''})"
        args = ", ".join(values)
        return f"{target} . {call.name} ({f' {args}' if args else ' '})"

    def _register_delegate(self, call: Call) -> str:
        """``REGISTERDELEGATE(obj, Member, Callback)`` -> the callback becomes the object's delegate member."""

        unregister = call.name.casefold() == "unregisterdelegate"
        count = 2 if unregister else 3
        if len(call.args) != count or not all(isinstance(arg, Ident) for arg in call.args):
            raise SPlusTranslateError(
                "REGISTERDELEGATE takes an object, a delegate name and a callback name"
            )
        obj, member = call.args[:2]
        owner = self._static_type(obj)
        if owner is None:
            target = self._object_ref(obj)
        else:
            slot = self._declared_member(owner, member.name, static=True)
            if slot is None or slot.kind != "delegate" or not slot.writable:
                raise SPlusTranslateError("REGISTERDELEGATE requires a writable static delegate of the named type")
            target = owner.name
        if unregister:
            return f"// UnregisterDelegate( {target} , {mangle_ident(member.name)} ) \n        {target} .{member.name} = null; "
        callback = call.args[2]
        if callback.name.casefold() not in self._callbacks:
            raise SPlusTranslateError(
                f"REGISTERDELEGATE names an undeclared CALLBACK function: {callback.name}"
            )
        name = mangle_ident(callback.name)
        return (
            f"// RegisterDelegate( {target} , {mangle_ident(member.name)} , {name} ) \n"
            f"{target} .{member.name}  = {name};"
        )

    def _register_event(self, call: Call) -> str:
        """The vendor guards event subscription with a process-wide critical section."""

        if len(call.args) != 3 or not all(
            isinstance(arg, Ident) for arg in call.args
        ):
            raise SPlusTranslateError(
                "REGISTEREVENT takes an object, an event name and a handler name"
            )
        obj, event, handler = self._arguments(call, 3)
        owner = self._static_type(obj)
        if owner is not None:
            slot = self._declared_member(owner, event.name, static=True)
            if slot is None or slot.kind != "event":
                raise SPlusTranslateError("REGISTEREVENT requires a public static event")
            target = owner.name
        else:
            target = self._object_ref(obj)
        if handler.name.casefold() not in self._event_handlers:
            raise SPlusTranslateError(
                f"REGISTEREVENT names an undeclared EVENTHANDLER: {handler.name}"
            )
        return (
            f"// RegisterEvent( {target} , {mangle_ident(event.name)} , "
            f"{mangle_ident(handler.name)} ) \n"
            f"try {{ g_criticalSection.Enter(); {target} .{event.name}  += "
            f"{mangle_ident(handler.name)}; }} "
            "finally { g_criticalSection.Leave(); }\n"
        )

    def _require_comparable(self, expr: Binary) -> None:
        """A library member the library declares as a number cannot be compared with a string."""
        for side, other in ((expr.left, expr.right), (expr.right, expr.left)):
            owner = self._receiver_type(side.base) if isinstance(side, Member) and self.simplsharp is not None else None
            if owner is None or owner.casefold() == "eventargs" or self._operand_kind(other) != "string":
                continue
            member = self._declared_member(self.simplsharp.resolve_type(owner), side.name, static=False)
            if member is not None and member.kind != "string":
                raise _vendor_error(1200, f"invalid string expression: the library declares {side.name!r} as {member.kind}, not a string")

    def _string_ordering(self, expr: Binary) -> str:
        """``a < b`` on strings: the runtime string type has no ordering operator, so the vendor compares through the library."""

        if expr.op not in _ORDERINGS:
            raise _vendor_error(1200, f"invalid string expression: strings are ordered only by < and >, not {expr.op}")
        if self._operand_kind(expr.left) != "string" or self._operand_kind(expr.right) != "string":
            raise SPlusTranslateError(f"a string can be ordered by {expr.op} only against another string")
        left, right = (self.csharp(side) + (self._parameter_gap(side) if isinstance(side, Ident) else "")
                       for side in (expr.left, expr.right))
        return f"(Functions.CompareStrings( {left}{_ORDERINGS[expr.op]} {right} ) {expr.op} 0)"

    def _bool_operand(self, expr: Binary) -> str:
        """The bare C# ``bool`` inside one comparison or logical operator."""

        if expr.op in ("&&", "||"):
            return f"(Functions.TestForTrue ( {self.csharp(expr.left)} ) {expr.op} Functions.TestForTrue ( {self.csharp(expr.right)} ))"
        if expr.op in ("==", "!=") and (
            self._is_object_expr(expr.left) or self._is_object_expr(expr.right)
        ):
            # Two SIMPL# handles compare by reference; neither side has a numeric reading.
            left = self._object_ref(expr.left)
            right = self._object_ref(expr.right)
            return f"{left} {expr.op} {right}"
        with self._position(negation=self._group_negation(expr) if expr.grouped else "signed_long_integer"):
            left, right = (self.csharp(side) + (self._parameter_gap(side) if isinstance(side, Ident) else "")
                           for side in (expr.left, expr.right))
            return f"{left} {expr.op} {right}"

    def to_bool(self, expr: Expr) -> str:
        """Vendor predicates round-trip booleans through BoolToInt before TestForTrue."""

        return f"Functions.TestForTrue  ( ( {self.csharp(expr)})  )"

    def as_int(self, expr: Expr) -> str:
        """A SWITCH case value: the vendor compares the subject with it as it stands, without a cast."""

        if isinstance(expr, Binary) and expr.op in ("&&", "||"):
            return self.csharp(expr)
        # A negated case value is compared as the runtime converts it, a LONG_INTEGER.
        with self._position(negation="long_integer"):
            return self.csharp(expr)

    def _assign_target_kind(self, target: Expr) -> tuple[str, str]:
        if isinstance(target, Ident):
            name = target.name
        elif isinstance(target, Index):
            base = target.base
            if isinstance(base, Index):  # ``grid[i][j] = ...``
                base = base.base
            if not isinstance(base, Ident):
                raise SPlusTranslateError("unsupported assignment target")
            name = base.name
        else:
            raise SPlusTranslateError("unsupported assignment target")
        key = name.casefold()
        if key in self.ctx.locals:
            if self.ctx.locals[key] == "object":
                raise SPlusTranslateError(f"{name} is a library object and cannot be assigned whole")
            if self.ctx.is_callback_string(name):
                raise SPlusTranslateError(f"CALLBACK string parameter {name} cannot be assigned")
            return name, ("string" if self.ctx.locals[key] == "string" else "plain_numeric")
        if key in self.ctx.globals:
            gvar = self.ctx.globals[key]
            return name, ("string" if gvar.kind == "string" else "plain_numeric")
        decl = self.ctx.decls.get(key)
        if decl is None:
            raise SPlusTranslateError(f"assignment to undeclared identifier: {name}")
        if decl.kind in ("signed_integer_parameter", "signed_long_integer_parameter"):
            raise SPlusTranslateError("a signed numeric parameter is read-only")
        return name, ("string" if decl.kind in STRING_KINDS else "signal_numeric")

    def _emit_assign(self, stmt: Assign, out: list, indent: str) -> None:
        if isinstance(stmt.target, Ident) and self.ctx.is_callback_string(stmt.target.name):
            value = self._managed_string(stmt.value)
            if value is None:
                raise SPlusTranslateError("CALLBACK string assignment requires a string value")
            out.append(f"{indent}{mangle_ident(stmt.target.name)} = ( {value} ) .ToString() ; ")
            return
        if isinstance(stmt.target, Ident) and self.ctx.is_object(stmt.target.name) and isinstance(stmt.value, Member) and (
                held := self._static_object(stmt.value)) is not None:
            if self._object_type(self._receiver_type(stmt.target)) != held[1]:
                raise SPlusTranslateError("a library object takes a static object only of its own declared type")
            out.append(f"{indent}{self._object_ref(stmt.target)} ={held[0]}; ")
            return
        if (isinstance(stmt.target, Ident) and self.ctx.is_object(stmt.target.name)
                and isinstance(stmt.value, Member) and (owner := self._receiver_type(stmt.value.base))):
            receiver = self._object_ref(stmt.value.base)
            member = self._declared_member(self.simplsharp.resolve_type(owner), stmt.value.name, static=False)
            if not member or not member.readable:
                raise SPlusTranslateError("the SIMPL# instance has no readable member of that name")
            if member.kind != "object:" + self._object_type(self._receiver_type(stmt.target)):
                raise SPlusTranslateError("library object member assignment requires the same declared type")
            out.append(f"{indent}{self._object_ref(stmt.target)} ={receiver}.{stmt.value.name}; ")
            return
        if (isinstance(stmt.target, Ident) and self.ctx.locals.get(stmt.target.name.casefold()) == "object"
                and isinstance(stmt.value, Index) and isinstance(stmt.value.base, Ident)):
            array = self._indexed_object(stmt.value)
            if not array or self._receiver_type(stmt.target) != array.type_name:
                raise SPlusTranslateError("library object element assignment requires the same declared type")
            out.append(f"{indent}{mangle_ident(stmt.target.name)} ={self._object_ref(stmt.value)}; ")
            return
        target = self._static_member(stmt.target, write=True) if isinstance(stmt.target, Member) else None
        if target is None and isinstance(stmt.target, Member) and (owner := self._receiver_type(stmt.target.base)):
            if owner.casefold() == "eventargs":
                raise SPlusTranslateError("EventArgs member access is unsupported")
            member = self._declared_member(self.simplsharp.resolve_type(owner), stmt.target.name, static=False)
            if member is not None:
                if not member.writable:
                    raise SPlusTranslateError("SIMPL# instance member is read-only")
                target = f"{self._object_ref(stmt.target.base)}.{stmt.target.name}", member.kind
        if target is not None:
            ref, kind = target
            if kind.startswith("enum:"):
                value = self._static_member(stmt.value, enum_value=True) if isinstance(stmt.value, Member) else None
                if value is None or value[1] != kind:
                    raise SPlusTranslateError("library enum assignment requires a literal of the declared type")
                out.append(f"{indent}{self._object_ref(stmt.target.base)} . {stmt.target.name} ={value[0]}; ")
                return
            instance = self._receiver_type(stmt.target.base) is not None
            if kind == "string" and self._operand_kind(stmt.value) == "string":
                if instance and isinstance(stmt.value, (Ident, Call, Str, Index)):
                    lhs = self._object_ref(stmt.target.base) + " . " + stmt.target.name
                    out.append(f"{indent}{lhs}  =  ( {self._string_value(stmt.value)}  )  .ToString() ; ")
                    return
                if not instance and isinstance(stmt.value, (Str, Ident, Call, Index)):
                    text = (self.csharp(stmt.value) if isinstance(stmt.value, Str)
                            else self._library_argument(stmt.value, "string").removesuffix(".ToString()").rstrip())
                    out.append(f"{indent} {ref}  =( {text} )  .ToString()  ;  \n ")
                    return
                if isinstance(stmt.value, Str):
                    value = f"({self.csharp(stmt.value)}).ToString()"
                else:
                    value = self._library_argument(stmt.value, "string")
            elif kind in _ANALOG_ACCESSOR and self._operand_kind(stmt.value) == "number":
                if instance:
                    lhs = self._object_ref(stmt.target.base) + " . " + stmt.target.name
                    out.append(f"{indent}{lhs} = ({kind}) ( {self._typed(stmt.value, _NUMBER_KIND[kind])} ) ; ")
                    return
                value = self._typed_argument(stmt.value, kind)
            elif kind.startswith("object:") and instance and self._operand_kind(stmt.value) == "object":
                value_type = self._receiver_type(stmt.value)
                if not value_type or kind != "object:" + self._object_type(value_type):
                    raise SPlusTranslateError("library object member assignment requires the same declared type")
                out.append(f"{indent}{self._object_ref(stmt.target.base)} . {stmt.target.name} ={self._library_argument(stmt.value)}; ")
                return
            else:
                scope = "instance" if self._receiver_type(stmt.target.base) else "static"
                raise SPlusTranslateError(f"SIMPL# {scope} member assignment needs a matching value type")
            out.append(f"{indent} {ref}  =  {value}  ;  \n ")
            return
        file_member = self._info_member(stmt.target) if isinstance(stmt.target, Member) else None
        if file_member is not None:
            if stmt.target.name.casefold() == "rampidentifier":
                raise SPlusTranslateError("RAMP_INFO.rampIdentifier is read-only")
            ref, kind = file_member
            if kind == "string":
                raise SPlusTranslateError("assignment to FILE_INFO.Name is unsupported")
            if self._operand_kind(stmt.value) != "number":
                raise SPlusTranslateError("assignment to a numeric information member needs a number")
            with self._position(analog=_LOCAL_CTYPE[kind], negation=kind.removeprefix("signed_")):
                out.append(f"{indent}{self._spaced_info(stmt.target, ref)} = ({_LOCAL_CTYPE[kind]}) ( {self.csharp(stmt.value)} ) ; ")
            return
        if self._is_object_element(stmt.target) and self._struct_member(stmt.target.base) is None:
            if not isinstance(stmt.target.base.base, Ident):
                raise SPlusTranslateError("assignment to an indexed member of a nested library object is unsupported")
            if self._operand_kind(stmt.value) == "string" and isinstance(stmt.value, (Ident, Call, Str, Index)):
                out.append(f"{indent}{self._string_value(stmt.target)}  =  ( {self._string_value(stmt.value)}  )  .ToString() ; ")
                return
            out.append(f"{indent}{self.csharp(stmt.target)} = {self._library_argument(stmt.value)} ; ")
            return
        whole = stmt.target
        while isinstance(whole, Index):
            whole = whole.base
        member = self._struct_member(whole, target=True)
        if member is not None:
            field_ = member[1]
            ref = member[0]
            if isinstance(stmt.target, Index):
                # A string element closes after a space, a number's on its index.
                trail = " " if field_.kind == "string" else ""
                if isinstance(stmt.target.base, Index):
                    ref += f" [ {self._index(stmt.target.base.index)} , {self._index(stmt.target.index)}{trail}]"
                else:
                    ref += f" [ {self._index(stmt.target.index)}{trail}]"
                self.csharp(stmt.target)
            if field_.kind == "string":
                out.append(indent + self._string_assignment(ref, stmt.value, variable=True))
            else:
                # A member reads the declared type but narrows a negation using only its width.
                with self._position(analog=_LOCAL_CTYPE[field_.kind], negation=field_.kind.removeprefix("signed_")):
                    out.append(f"{indent}{ref} = ({_LOCAL_CTYPE[field_.kind]}) ( {self.csharp(stmt.value)} ) ; ")
            return
        if isinstance(stmt.target, Index) and isinstance(stmt.target.base, Member):
            target = self.csharp(stmt.target)
            out.append(f"{indent}{target}  .UpdateValue ( {self.csharp(stmt.value)}  ) ; ")
            return
        if (
            isinstance(stmt.target, Member)
            and isinstance(stmt.target.base, Ident)
            and self.ctx.is_object(stmt.target.base.name)
        ):
            target = f"{self._object_ref(stmt.target.base)} . {stmt.target.name}"
            if self._operand_kind(stmt.value) == "string":
                out.append(f"{indent}{target}  =  ( {self._string_value(stmt.value)}  )  .ToString() ; ")
            elif self._operand_kind(stmt.value) == "object":
                out.append(f"{indent}{target} ={self._library_argument(stmt.value)}; ")
            elif self._operand_kind(stmt.value) == "number":
                out.append(f"{indent}{target} = (ushort) ( {self._typed(stmt.value, _NUMBER_KIND['ushort'])} ) ; ")
            else:
                out.append(f"{indent}{target} = {self._library_argument(stmt.value)} ; ")
            return
        name, kind = self._assign_target_kind(stmt.target)
        if isinstance(stmt.target, Ident) and name.casefold() not in self.ctx.locals:
            decl = self.ctx.decls.get(name.casefold())
            if decl and decl.array_count is not None:
                raise _source_error(stmt.line, 1002, f"missing '[' after array assignment target {name!r}")
        if isinstance(stmt.target, Ident):
            self._require_scalar(stmt.target)
        self._require_scalar(stmt.value)
        ref = self._var_ref(name)
        if isinstance(stmt.target, Index):
            if isinstance(stmt.target.base, Index):
                outer = self._index(stmt.target.base.index)
                ref = f"{ref} [ {outer} , {self._index(stmt.target.index)}]"
            else:
                array_decl = self.ctx.decls.get(name.casefold())
                # An output's element closes on its index; a variable's, or an input's, after a space.
                written = array_decl is not None and array_decl.kind == "string_output"
                trail = " " if kind == "string" and not written and name.casefold() not in self.ctx.params else ""
                ref = f"{ref} [ {self._index(stmt.target.index)}{trail}]"
        if kind == "string":
            variable = name.casefold() in self.ctx.locals or name.casefold() in self.ctx.globals
            if isinstance(stmt.value, Num) or isinstance(stmt.value, Ident) and self._operand_kind(stmt.value) == "number":
                raise _source_error(stmt.line, 1400, f"cannot assign a number to string {name!r}")
            out.append(indent + self._string_assignment(ref, stmt.value, variable=variable))
            return
        number = "integer" if kind == "signal_numeric" else self._number_kind(name)
        value = self._typed(stmt.value, number)
        if self._contains_string_value(stmt.value):
            raise _source_error(stmt.line, 1200, f"cannot assign a string expression to numeric {name!r}")
        if kind == "signal_numeric":
            ref += "  .Value"
        out.append(f"{indent}{ref} = ({_LOCAL_CTYPE[number]}) ( {value} ) ; ")

    def _require_scalar(self, expr: Expr) -> None:
        if isinstance(expr, Binary):
            self._require_scalar(expr.left)
            self._require_scalar(expr.right)
        elif isinstance(expr, Ident):
            key = expr.name.casefold()
            if key in self.ctx.locals:
                array = key in self.ctx.local_arrays or key in self.ctx.local_grids
            else:
                variable = self.ctx.globals.get(key)
                array = variable is not None and variable.array_count is not None
            if array:
                raise _source_error(expr.line, 1007, f"missing array index for {expr.name!r}")

    def _contains_string_value(self, expr: Expr) -> bool:
        if isinstance(expr, Binary) and expr.op == "+":
            return self._contains_string_value(expr.left) or self._contains_string_value(expr.right)
        return self._operand_kind(expr) == "string"

    def _string_assignment(self, ref: str, value: Expr, *, variable: bool) -> str:
        if variable and (managed := self._managed_string(value)) is not None:
            return f"{ref}  =  ( {managed}  )  .ToString() ; "
        return f"{ref}  .UpdateValue ( {self._string_value(value)}  ) ; "

    def _string_value(self, expr: Expr) -> str:
        base = expr.base if isinstance(expr, Index) else expr
        member = self._struct_member(base, target=True)
        if member and member[1].kind == "string":
            if isinstance(expr, Index):
                if member[1].array_count is None or member[1].array_count2 is not None:
                    raise SPlusTranslateError("unsupported indexed expression")
                return f"{member[0]} [ {self._index(expr.index)} ]"
            return member[0]
        if isinstance(expr, Ident) and self.ctx.is_callback_string(expr.name):
            return f"{mangle_ident(expr.name)}  .ToString()"
        if isinstance(expr, Call) and expr.name.casefold() == "getsymbolinstancename" and not expr.args:
            return self.receiver + "GetSymbolInstanceName ( )"
        if isinstance(expr, Binary) and expr.op == "+" and not expr.grouped:
            left = self._string_value(expr.left)
            right = self.csharp(expr.right) if isinstance(expr.right, Binary) else self._string_value(expr.right)
            if not isinstance(expr.right, Call):
                # An operand written after a call ends the type that call's parameter carried.
                self._previous_formal = ""
            return f"{left} + {right}"
        if isinstance(expr, Index) and isinstance(expr.base, Member) and self._is_object_element(expr):
            return f"{self._string_value(expr.base)} [ {self._index(expr.index)} ]"
        if isinstance(expr, Index) and isinstance(expr.base, Ident) and self.ctx.is_string(expr.base.name):
            trail = "" if expr.base.name.casefold() in self.ctx.params else " "
            return f"{self._var_ref(expr.base.name)} [ {self._index(expr.index)}{trail}]"
        if isinstance(expr, Call):
            builtin = _BUILTINS.get(expr.name.casefold())
            if builtin and builtin.text:
                with self._position(negation="integer"):
                    return self._builtin_call(expr, builtin, statement=False, string_value=True)
            if expr.name.casefold() == "removebylength":
                length, source = self._arguments(expr, 2)
                text = self._bare_ref(source, string_context=isinstance(source, (Index, Member, Call)))
                return f"Functions.Remove ( {self.csharp(length)}, {text} )"
            if expr.name.casefold() in self._functions or expr.name.casefold() in _FUNCTION_SHAPES:
                return self._call(expr, statement=True)
            names = {"chr": "Chr", "itoa": "ItoA", "itohex": "ItoHex"}
            if expr.name.casefold() in names:
                with self._position(negation="integer"):
                    return self._function_call(expr, names[expr.name.casefold()], "i")
        if isinstance(expr, Member):
            if (socket := self._socket_property(expr)) is not None:
                return socket.replace(".", " .  ")
            if (gathered := self._gather_member(expr)) is not None and gathered[1] == "string":
                return gathered[0].replace(".", " .  ")
            if (info := self._info_member(expr)) is not None and info[1] == "string":
                return self._spaced_info(expr, info[0])
            if self._is_library_member(expr):
                return self._spaced_receiver(expr.base) + " . " + expr.name
            if (static := self._static_member(expr)) is not None and static[1] == "string":
                return static[0].replace(".", " . ", 1)
        if isinstance(expr, MethodCall) and self._receiver_type(expr.base) is not None:
            kinds = self._parameter_kinds(expr.base, expr.name, expr.args) or (None,) * len(expr.args)
            values = [self._library_argument(arg, kind) for arg, kind in zip(expr.args, kinds)]
            # A string argument's conversion is set apart by a space on each side.
            rendered = [f" {value.removesuffix('.ToString()').rstrip()}  .ToString() " if value.endswith(" .ToString()") else value
                        for value in values]
            return f"{self._object_ref(expr.base)} . {expr.name} ( {', '.join(rendered)})"
        return self.csharp(expr)

    def _spaced_receiver(self, expr: Expr) -> str:
        """The object a library member is read from, where a string takes the member's value."""
        if isinstance(expr, Member) and self._gather_member(expr) is None:
            return f"{self._spaced_receiver(expr.base)} . {expr.name}"
        if self._is_object_element(expr):
            return f"{self._spaced_receiver(expr.base)} [ {self._index(expr.index)}]"
        return self._object_ref(expr, indexed=True)

    def _resize_array(self, name: str, count: str, statement: bool) -> str:
        ref = self._var_ref(name)
        if statement:
            return f"Functions.ResizeArray (  ref {ref} , {count}, null )"
        return f"Functions.ResizeArray( ref {ref} , {count} , null )"

    def _resize_count(self, size: Expr) -> str:
        """A resize used as a value casts the first operand of its size."""
        if isinstance(size, Binary):
            if size.op not in ("+", "-", "*", "/"):
                raise SPlusTranslateError("RESIZESTRUCTUREARRAY size operator is unsupported in a value")
            return f"({self._resize_count(size.left)} {size.op} {self.csharp(size.right)})"
        return f"(int){self.csharp(size)}"

    def _format_arguments(self, values, order, wraps):
        numbers = {"ushort", "short", "uint", "int", "hex", "hex_long"}
        rendered = ", ".join(self._format_argument(values[pos], wrap) + ("" if wrap in numbers or wrap.startswith("pad:") else " ")
                             for pos, wrap in zip(order, wraps))
        if order and not isinstance(values[order[-1]], Call):
            self._previous_formal = ""
        return rendered

    def _format_argument(self, expr: Expr, wrap: str) -> str:
        """A %c signal operand needs its numeric value, while %s accepts its object identity."""

        if wrap == "":
            if isinstance(expr, Ident) and self.ctx.is_callback_string(expr.name):
                return self._string_value(expr)
            return self._string_value(expr) if isinstance(expr, (Call, Index, Member, MethodCall)) else self._bare_ref(expr)
        if wrap == "hex_long":
            if isinstance(expr, Ident) and self.ctx.locals.get(expr.name.casefold()) in ("long_integer", "signed_long_integer"):
                return self.csharp(expr)
            raise SPlusTranslateError("format %lX takes a LONG_INTEGER local variable")
        if wrap == "hex":
            if self._is_string_variable(expr):
                return self._string_value(expr) if isinstance(expr, (Call, Index, Member)) else self._bare_ref(expr)
            # A number is substituted as it stands, whatever it is.
            with self._position(negation="integer"):
                return self.csharp(expr)
        if wrap.startswith("pad:"):
            if self._operand_kind(expr) != "string":
                raise SPlusTranslateError("zero-padded MAKESTRING string field needs a string argument")
            return f"{self._string_value(expr)} .PadLeft( {wrap[4:]}, '0' )"
        if wrap != "chr":
            if self._is_string_variable(expr):
                raise SPlusTranslateError("MAKESTRING numeric conversion given a string")
            with self._position(negation="integer"):
                return f"({wrap}){self.csharp(expr)}"
        ref = self.csharp(expr)
        if ref.startswith("(") and ref.endswith(")"):
            ref = ref[1:-1]
        if " << " in ref or " >> " in ref:
            ref = f"({ref})"
        return f"Functions.Chr ( {ref} )"

    def _is_string_variable(self, expr: Expr) -> bool:
        if isinstance(expr, Member) and self._socket_property(expr) is not None:
            return expr.name.casefold() == "socketrxbuf"
        if isinstance(expr, Member) and self._info_member(expr) is not None:
            return self._info_member(expr)[1] == "string"
        resolved = self._struct_member(expr.base if isinstance(expr, Index) else expr)
        if resolved is not None:
            return resolved[1].kind == "string"
        if isinstance(expr, Index):
            expr = expr.base
        return isinstance(expr, Ident) and self.ctx.is_string(expr.name)

    def _stamp(self, line: int, out: list, indent: str) -> None:
        if not self.library:
            out.append(f"{indent}__context__.SourceCodeLine = {line};")

    def _emit_block(self, stmts: list, out: list, indent: str) -> None:
        for stmt in stmts:
            try:
                self._emit_stmt(stmt, out, indent)
            except RecursionError as exc:
                raise SPlusTranslateError(f"line {stmt.line}: source nesting exceeds the translator limit") from exc
            except SPlusTranslateError as exc:
                if getattr(exc, "vendor_code", None) is None or str(exc).startswith("line ") or not getattr(stmt, "line", None):
                    raise
                located = SPlusTranslateError(f"line {stmt.line}: {exc}")
                located.__dict__.update(exc.__dict__)
                raise located from exc

    def _emit_stmt(self, stmt: Stmt, out: list, indent: str) -> None:
        self._previous_formal = ""
        if isinstance(stmt, Block):
            out.append(f"{indent}{{")
            self._emit_block(stmt.body, out, indent + "    ")
            out.append(f"{indent}}}")
            return
        if isinstance(stmt, LocalDecl):
            if stmt.kind in _VARIABLE_KINDS:
                out.extend(self._local_variables(stmt, indent))
                return
            if stmt.kind == _STRUCTURE:
                name, bound = stmt.names[0]
                var = StructVar(stmt.type_name, name, bound)
                out.append(f"{indent}{mangle_ident(var.type_name)}{' []' if bound is not None else ''} {mangle_ident(name)};")
                out.extend(self._initialize_structure(var, mangle_ident(name), indent))
                return
            if stmt.kind in (_FILE_INFO, _RAMP_INFO):
                info = stmt.kind.upper()
                for name, bound in stmt.names:
                    out.append(f"{indent}{info}{' []' if bound is not None else ''} {mangle_ident(name)};")
                for name, bound in sorted(stmt.names, key=lambda item: item[1] is not None):
                    out.extend(self._initialize_info(info, name, bound, indent))
                return
            for name, _ in stmt.names:
                ref = mangle_ident(name)
                library_type = self._object_type(stmt.type_name)
                out.append(f"{indent}{library_type} {ref};")
                out.append(f"{indent}{ref}  = new {library_type}();")
            return
        if isinstance(stmt, Empty):
            if stmt.silent:
                out.append(indent)
                return
            self._stamp(stmt.line, out, indent)
            if not stmt.directive:
                out.append(f"{indent}; ")
            return
        if isinstance(stmt, Assign):
            self._stamp(stmt.line, out, indent)
            self._emit_assign(stmt, out, indent)
            return
        if isinstance(stmt, ExprStmt):
            if stmt.keyword and stmt.call.name.casefold() not in self._functions and stmt.call.name.casefold() not in self._callbacks:
                raise SPlusTranslateError(f"line {stmt.line}: CALL names no function the module declares")
            self._stamp(stmt.line, out, indent)
            if (text := self._library_call_text(stmt)) is not None:
                out.append(f"{indent} {text}  ;  \n ")
                return
            rendered = (
                self._method_call(stmt.call, statement=True)
                if isinstance(stmt.call, MethodCall)
                else self._call(stmt.call, statement=True)
            )
            if isinstance(stmt.call, Call) and stmt.call.name.casefold() in (
                "gethseconds", "getnumarraycols", "getnumarrayrows", "getnumstructurearraycols",
                "isparameterdefined", "low", "removebylength", "socketgetstatus",
            ):
                raise _source_error(stmt.call.line, 1400, f"{stmt.call.name} must be used for its value")
            if isinstance(stmt.call, Call) and stmt.call.name.casefold() in ("registerdelegate", "registerevent"):
                rendered = rendered.replace("\n", "\n" + indent)
                if stmt.call.name.casefold() == "registerevent":
                    rendered = rendered[:-1] if indent else rendered
            out.append(f"{indent}{rendered} ; ")
            return
        if isinstance(stmt, Try):
            self._stamp(stmt.line, out, indent)
            out.append(f"{indent}try ")
            out.append(f"{indent}    {{ ")
            self._emit_block(stmt.body, out, indent + "    ")
            out.append(f"{indent}    }} ")
            out.append(f"{indent}")
            out.append(f"{indent}catch (Exception __splus_exception__)")
            out.append(f"{indent}    {{ ")
            out.append(
                f"{indent}    SimplPlusException __splus_exceptionobj__ = "
                f"new SimplPlusException(__splus_exception__, {self.caller} );"
            )
            out.append(indent + "    ")
            self._in_catch += 1
            self._emit_block(stmt.handler, out, indent + "    ")
            self._in_catch -= 1
            out.append(indent + "    ")
            out.append(f"{indent}    }}")
            out.append(f"{indent}    ")
            out.append(_CATCH_INDENT)
            return
        if isinstance(stmt, MakeString):
            self._stamp(stmt.line, out, indent)
            fmt, arg_order, wraps = _convert_format(stmt.fmt, stmt.line)
            args = self._format_arguments(stmt.args, arg_order, wraps)
            dest = self._string_value(stmt.dest) if isinstance(stmt.dest, (Member, Index)) else self._bare_ref(stmt.dest)
            if isinstance(stmt.dest, Index) and isinstance(stmt.dest.base, Ident):
                trail = "" if self.ctx.signal_kind(stmt.dest.base.name) or stmt.dest.base.name.casefold() in self.ctx.params else " "
                dest = f"{self.csharp(stmt.dest.base)} [ {self._index(stmt.dest.index)}{trail}]"
            call = f"{self.receiver}MakeString ( {dest} , {_cs_string(fmt)}"
            if args:
                call += f", {args})"
            else:
                call += ")"
            out.append(f"{indent}{call} ; ")
            return
        if isinstance(stmt, Terminate):
            self._stamp(stmt.line, out, indent)
            out.append(f"{indent}Functions.TerminateEvent (); ")
            return
        if isinstance(stmt, LoopJump):
            self._stamp(stmt.line, out, indent)
            out.append(f"{indent}{stmt.keyword} ; ")
            return
        if isinstance(stmt, If):
            self._emit_if(stmt, out, indent)
            return
        if isinstance(stmt, For):
            self._emit_for(stmt, out, indent)
            return
        if isinstance(stmt, While):
            self._stamp(stmt.line, out, indent)
            out.append(f"{indent}while ( {self.to_bool(stmt.cond)} ) ")
            space = " " if stmt.braces else ""
            out.append(f"{indent}    {{{space}")
            self._emit_block(stmt.body, out, indent + "    ")
            self._stamp_loop_end(stmt, out, indent + "    ")
            out.append(f"{indent}    }}{space}")
            out.append(indent)
            return
        if isinstance(stmt, DoUntil):
            self._stamp(stmt.line, out, indent)
            out.append(f"{indent}do ")
            out.append(f"{indent}    {{ ")
            self._emit_block(stmt.body, out, indent + "    ")
            out.append(f"{indent}    }} ")
            formal = self._previous_formal
            cond = self.csharp(stmt.cond)
            if formal:
                cond = f" ({formal}) ( {cond} ) "
            out.append(f"{indent}while (false == ( Functions.TestForTrue  ( {cond}) )); ")
            return
        if isinstance(stmt, CSwitch):
            self._emit_cswitch(stmt, out, indent)
            return
        if isinstance(stmt, Switch):
            self._emit_switch(stmt, out, indent)
            return
        if isinstance(stmt, Return):
            if self.ctx.gather_args is not None:
                if stmt.value is not None:
                    raise _source_error(stmt.line, 1002, "a GATHEREVENTHANDLER cannot return a value")
                raise SPlusTranslateError(
                    f"line {stmt.line}: RETURN in a GATHEREVENTHANDLER produces invalid C# (CS0126). "
                    "Use IF to guard the remaining statements."
                )
            if stmt.value is None and self.ctx.returns in ("helper_integer", "helper_string"):
                raise _source_error(stmt.line, 1002, "missing '(': a RETURN in a value function must give the value")
            self._stamp(stmt.line, out, indent)
            if stmt.value is None:
                default = {"main": "__obj__", "integer": "0", "string": '( "" ) .ToString()'}.get(self.ctx.returns)
                if self.ctx.returns == "event":
                    out.append(f"{indent}return  this ; ")
                else:
                    out.append(f"{indent}return{(' ' + default) if default is not None else ' '}; ")
            elif self.ctx.returns == "string":
                out.append(f"{indent}return ( {self._string_value(stmt.value)} )  .ToString() ; ")
            elif self.ctx.returns == "helper_string":
                if self.library and isinstance(stmt.value, Binary) and stmt.value.op == "+":
                    raise _source_error(stmt.line, 1002, "assign the concatenation to a STRING before returning it")
                out.append(f"{indent}return ( {self._string_value(stmt.value)} ) ; ")
            else:
                number = self.ctx.return_kind
                out.append(f"{indent}return ({_LOCAL_CTYPE[number]})( {self._typed(stmt.value, number)}) ; ")
            return
        if isinstance(stmt, Wait):
            name = self._wait_names[id(stmt)]
            self._stamp(stmt.line, out, indent)
            # The runtime overloads the duration by integer type; the vendor passes the value uncast.
            with self._position(negation="long_integer"):
                duration = self.csharp(stmt.duration)
            out.append(f'{indent}CreateWait ( "{name}" , {duration} , {name}_Callback ) ;')
            return
        raise SPlusTranslateError(f"unsupported statement: {stmt!r}")

    def _number_kind(self, name: str) -> str:
        """The number type of the variable ``name``, a local before a global; INTEGER for anything else."""

        key = name.casefold()
        kind = self.ctx.locals.get(key)
        if kind is None and key in self.ctx.globals:
            kind = self.ctx.globals[key].kind
        return kind if kind in _LOCAL_CTYPE else "integer"

    def _local_variables(self, stmt: LocalDecl, indent: str) -> list[str]:
        """Declare locals before allocating them in the same type and dimension passes as globals."""

        text = stmt.kind == "string"
        base = "CrestronString" if text else _LOCAL_CTYPE[stmt.kind]
        encoding = self.module.string_encoding
        if encoding == _INHERITED_ENCODING:
            encoding = self.receiver + encoding
        declared: list[str] = []
        passes: tuple[list[str], list[str]] = ([], [])
        for name, length in stmt.names:
            ref, outer = mangle_ident(name), stmt.outer.get(name.casefold())
            if text and outer is None:
                declared.append(f"{indent}CrestronString {ref};")
                passes[0].append(f"{indent}{ref}  = new CrestronString( {encoding}, {length if length is not None else 0}, {self.caller} );")
            elif text:
                declared.append(f"{indent}CrestronString [] {ref};")
                passes[1].extend(
                    [
                        f"{indent}{ref}  = new CrestronString[ {outer + 1} ];",
                        f"{indent}for( uint i = 0; i < {outer + 1}; i++ )",
                        f"{indent}    {ref} [i] = new CrestronString( {encoding}, {length}, {self.caller} );",
                    ]
                )
            elif outer is not None:
                declared.append(f"{indent}{base} [,] {ref};")
                passes[1].append(f"{indent}{ref}  = new {base}[ {outer + 1},{length + 1} ];")
            elif length is not None:
                declared.append(f"{indent}{base} [] {ref};")
                passes[0].append(f"{indent}{ref}  = new {base}[ {length + 1} ];")
            else:
                declared.append(f"{indent}{base} {ref} = 0;")
        return [*declared, *passes[0], *passes[1]]

    def _local_ctype(self, name: str) -> str:
        return _LOCAL_CTYPE[self._number_kind(name)]

    def _variable_shape(self, expr: Expr) -> Optional[tuple[str, bool]]:
        if not isinstance(expr, Ident):
            return None
        key = expr.name.casefold()
        kind = self.ctx.locals.get(key)
        if kind is not None:
            return (kind, key in self.ctx.local_arrays) if kind in _VARIABLE_KINDS and key not in self.ctx.local_grids else None
        var = self.ctx.globals.get(key)
        if var is None or var.kind not in _VARIABLE_KINDS or var.array_count2 is not None:
            return None
        return var.kind, var.array_count is not None

    def _wait_duration(self, expr: Expr, *, cast: bool = False) -> str:
        text = self.csharp(expr)
        return f"(int){text}" if cast else text if isinstance(expr, Num) else f"(int)( {text} )"

    def _signal_ref(self, expr: Expr, kind: str) -> str:
        """A signal itself (not its value), an array element of it included, of the given declaration kind."""

        base = expr.base if isinstance(expr, Index) else expr
        decl = self.ctx.decls.get(base.name.casefold()) if isinstance(base, Ident) else None
        if decl is None or decl.kind != kind:
            raise SPlusTranslateError(f"expected a {kind.replace('_', ' ')} signal")
        if isinstance(expr, Index):
            if decl.array_count is None:
                raise SPlusTranslateError(f"{decl.name} is not an array")
            return f"{mangle_ident(decl.name)} [ {self.csharp(expr.index)}]"
        if decl.array_count is not None:
            raise SPlusTranslateError(f"array {decl.name} requires an index")
        return mangle_ident(decl.name)

    def _socket_call(self, call: Call, name: str, sockets: tuple, kinds: str, *, statement: bool) -> str:
        if len(call.args) != len(kinds) + 1:
            raise SPlusTranslateError(f"{call.name} takes {len(kinds) + 1} argument(s), got {len(call.args)}")
        target = call.args[0]
        var = self.ctx.sockets.get(target.name.casefold()) if isinstance(target, Ident) else None
        if var is None or var.kind not in sockets:
            raise SPlusTranslateError(f"{call.name} needs a {' or '.join(kind.upper() for kind in sockets)} variable")
        rendered = [mangle_ident(var.name)]
        for arg, kind in zip(call.args[1:], kinds):
            if kind == "r":
                rendered.append(self._builtin_argument(call.name, "ref string", arg, expanded=statement))
            else:
                wanted = "string" if kind == "s" else "number"
                if var.kind == "tcp_server" and self._operand_kind(arg) != wanted:
                    raise SPlusTranslateError(f"{call.name} needs a {wanted} argument")
                if kind == "s":
                    text = self._bare_ref(arg, string_context=name != "SocketConnectClient")
                    rendered.append(text + self._parameter_gap(arg))
                else:
                    rendered.append(self._builtin_argument(call.name, "ushort", arg, expanded=statement))
        leader = " " if statement else ""
        return f"Functions.{name}{leader}( {' , '.join(rendered)} )"

    def _function_call(self, call: Call, name: str, kinds: str, *, compact=False) -> str:
        self._previous_formal = {"i": "int", "u": "ushort"}.get(kinds[:1], "")
        if len(call.args) != len(kinds):
            raise SPlusTranslateError(f"{call.name} takes {len(kinds)} argument(s), got {len(call.args)}")
        rendered = []
        for arg, kind in zip(call.args, kinds):
            if kind == "s":
                text = self._bare_ref(arg, callback_value=name in {"Lower", "Upper", "Remove"},
                                      string_context=not compact and isinstance(arg, (Index, Member, Call)))
                if compact and isinstance(arg, Ident):
                    text += self._parameter_gap(arg)
                elif isinstance(arg, Ident) and self.ctx.is_callback_string(arg.name):
                    text = self._string_value(arg)
                rendered.append(text)
            elif kind == "i":
                rendered.append(f"(int)( {self.csharp(arg)} )" if compact else f" (int) ( {self.csharp(arg)} )")
            elif kind == "u":
                rendered.append(f"(ushort)( {self.csharp(arg)} )")
            elif isinstance(arg, Str) or self._is_string_variable(arg) or (
                isinstance(arg, Call) and arg.name.casefold() in _STRING_VALUED
            ):
                rendered.append(self._bare_ref(arg, callback_value=name == "Remove",
                                               string_context=not compact and isinstance(arg, (Index, Member, Call))))
            else:
                rendered.append(self.csharp(arg))
        gap = "" if compact else " "
        return f"Functions.{name}{gap}( {' , '.join(rendered)} )" if rendered else f"Functions.{name}()"

    def _emit_if(self, stmt: If, out: list, indent: str) -> None:
        then_end = " " if stmt.then_braces else ""
        else_end = " " if stmt.else_braces else ""
        self._stamp(stmt.line, out, indent)
        out.append(f"{indent}if ( {self.to_bool(stmt.cond)} ) ")
        out.append(f"{indent}    {{{then_end}")
        self._emit_block(stmt.then, out, indent + "    ")
        out.append(f"{indent}    }}{then_end}")
        out.append(indent)
        if stmt.else_ is None:
            return
        out.append(f"{indent}else ")
        out.append(f"{indent}    {{{else_end}")
        if isinstance(stmt.else_, If):
            self._emit_if(stmt.else_, out, indent + "    ")
        else:
            self._emit_block(stmt.else_, out, indent + "    ")
        out.append(f"{indent}    }}{else_end}")
        out.append(indent)

    def _emit_for(self, stmt: For, out: list, indent: str) -> None:
        self._for_counter += 1
        n = self._for_numbers.get(id(stmt), self._for_counter)
        ctype = self._local_ctype(stmt.var)
        self._stamp(stmt.line, out, indent)
        var = self._var_ref(stmt.var)
        # Bounds and step evaluate as LONG_INTEGER; an analog input reads as the variable's type only in the first bound.
        with self._position(analog=ctype, negation="long_integer"):
            start = self.csharp(stmt.start)
        with self._position(analog=_ANALOG_DEFAULT if ctype == _ANALOG_DEFAULT else _UNESTABLISHED, negation="long_integer"):
            end = self.csharp(stmt.end)
            step = self.csharp(stmt.step) if stmt.step is not None else "1"
        out.append(f"{indent}{ctype} __FN_FORSTART_VAL__{n} = ({ctype}) ( {start} ) ;")
        out.append(f"{indent}{ctype} __FN_FOREND_VAL__{n} = ({ctype}){end}; ")
        out.append(f"{indent}int __FN_FORSTEP_VAL__{n} = (int){step}; ")
        out.append(
            f"{indent}for ( {var}  = __FN_FORSTART_VAL__{n}; "
            f"(__FN_FORSTEP_VAL__{n} > 0)  ? ( ({var}  >= __FN_FORSTART_VAL__{n}) "
            f"&& ({var}  <= __FN_FOREND_VAL__{n}) ) : ( ({var}  <= __FN_FORSTART_VAL__{n}) "
            f"&& ({var}  >= __FN_FOREND_VAL__{n}) ) ; "
            f"{var}  += ({ctype})__FN_FORSTEP_VAL__{n}) "
        )
        space = " " if stmt.braces else ""
        out.append(f"{indent}    {{{space}")
        self._emit_block(stmt.body, out, indent + "    ")
        self._stamp_loop_end(stmt, out, indent + "    ")
        out.append(f"{indent}    }}{space}")
        out.append(indent)

    def _stamp_loop_end(self, stmt, out: list, indent: str) -> None:
        """A loop whose body can fall off its end re-stamps the loop's own line before it repeats."""

        if not stmt.body or not isinstance(stmt.body[-1], Return):
            self._stamp(stmt.line, out, indent)

    def _emit_cswitch(self, stmt: CSwitch, out: list, indent: str) -> None:
        self._stamp(stmt.line, out, indent)
        with self._position(negation="signed_long_integer"):
            subject = self._numeric_read_expr(stmt.subject)
        out.append(f"{indent}switch ((int){subject})")
        out.append(indent)
        out.append(f"{indent}    {{ ")
        body_seen = False
        for case_index, (values, body) in enumerate(stmt.cases):
            for value in values:
                out.append(f"{indent}    case {_case_label(value)} : ")
            if not body and not body_seen:
                # The cases without statements that open a CSWITCH share the section of the first case that has some.
                continue
            if body:
                body_seen = True
                out.append(indent + "    ")
                space = " " if body and isinstance(body[0], Block) else ""
                out.append(f"{indent}        {{{space}")
                self._emit_case_body(body, out, indent + "        ")
                out.append(f"{indent}        }}{space}")
                out.append(indent + "    ")
            if case_index + 1 < len(stmt.cases):
                next_value = stmt.cases[case_index + 1][0][0]
                out.append(f"{indent}    goto case {_case_label(next_value)} ;")
            elif stmt.default is not None:
                out.append(f"{indent}    goto default;")
            else:
                out.append(f"{indent}    break;")
        if stmt.default is not None:
            out.append(f"{indent}    default : ")
            out.append(indent + "    ")
            space = " " if stmt.default and isinstance(stmt.default[0], Block) else ""
            out.append(f"{indent}        {{{space}")
            self._emit_case_body(stmt.default, out, indent + "        ")
            out.append(f"{indent}        }}{space}")
            out.append(f"{indent}    break;")
            out.append(indent + "    ")
        out.append(f"{indent}    }} ")
        out.extend((indent + "    ", indent))

    def _numeric_read_expr(self, expr: Expr) -> str:
        if isinstance(expr, Ident):
            return self._numeric_read(expr)
        return self.csharp(expr)

    def _emit_case_body(self, body: list, out: list, indent: str) -> None:
        if len(body) == 1 and isinstance(body[0], Block):
            body = body[0].body
        self._emit_block(body, out, indent)

    def _emit_switch(self, stmt: Switch, out: list, indent: str) -> None:
        self._switch_counter += 1
        n = self._switch_counter
        self._stamp(stmt.line, out, indent)
        with self._position(negation="signed_long_integer"):
            subject = self._numeric_read_expr(stmt.subject)
        out.append(indent)
        indent += "    "
        out.append(f"{indent}{{")
        out.append(f"{indent}int __SPLS_TMPVAR__SWTCH_{n}__ = ((int){subject});")
        out.append(indent)
        inner = indent + "    "
        out.append(f"{inner}{{ ")
        first = True
        for value_expr, body in stmt.cases:
            space = " " if body and isinstance(body[0], Block) else ""
            formal = self._previous_formal
            value = self.as_int(value_expr)
            if formal:
                value = f" ({formal}) ( {value} ) "
            cond = f"__SPLS_TMPVAR__SWTCH_{n}__ == ( {value})"
            keyword = "if" if first else "else if"
            first = False
            out.append(f"{inner}{keyword}  ( {self.to_bool_raw(cond)} ) ")
            out.append(f"{inner}    {{{space}")
            self._emit_case_body(body, out, inner + "    ")
            out.append(f"{inner}    }}{space}")
            out.append(inner)
        if stmt.default is not None:
            out.append(f"{inner}else ")
            space = " " if stmt.default and isinstance(stmt.default[0], Block) else ""
            out.append(f"{inner}    {{{space}")
            self._emit_case_body(stmt.default, out, inner + "    ")
            out.append(f"{inner}    }}{space}")
            out.append(inner)
        out.append(f"{inner}}} ")
        out.extend((inner, indent + "}", indent, indent[:-4]))

    def to_bool_raw(self, csharp_bool_source: str) -> str:
        return f"Functions.TestForTrue  (  ( {csharp_bool_source} ) )"

    def _numbered_events(self) -> list:
        """``(number, block)`` per event block: an EVENT block takes no number, so the others count past it."""

        numbered, count = [], 0
        for block in self.module.events:
            if block.triggers[0][0] == "event":
                numbered.append((-1, block))
            else:
                numbered.append((count, block))
                count += 1
        return numbered

    def _event_handler_name(self, block: EventBlock, n: int) -> str:
        kind, signal = block.triggers[0]
        if kind == "event":
            return "Event"
        if kind in SOCKET_EVENTS:
            return f"{mangle_ident(signal)}_{SOCKET_EVENTS[kind]}_{n}"
        cap = {"change": "Change", "push": "Push", "release": "Release"}[kind]
        return f"{mangle_ident(signal)}_On{cap}_{n}"

    def emit_event_handler(self, block: EventBlock, n: int) -> str:
        socket_event = block.triggers[0][0] in SOCKET_EVENTS
        # ``GETLASTMODIFIEDARRAYINDEX`` reads the signal event's arguments, which a socket event does not carry.
        self.ctx.in_event = not socket_event
        self.ctx.socket_event = block.triggers[0][0]
        self.ctx.returns = "event"
        name = self._event_handler_name(block, n)
        locals_decls = [s for s in block.body if isinstance(s, LocalDecl)]
        self.ctx.locals = {}
        self.ctx.push_locals(locals_decls)
        body_out: list = []
        first_statement = next((n for n, stmt in enumerate(block.body) if not isinstance(stmt, LocalDecl)), len(block.body))
        for stmt in block.body[:first_statement]:
            self._emit_stmt(stmt, body_out, "                ")
            body_out.append("                ")
        self._emit_opening(block.body[first_statement:], body_out, "                ")
        self.ctx.in_event = False
        self.ctx.socket_event = ""
        self.ctx.returns = ""
        body_text = "\n".join(body_out)
        if socket_event:
            return (
                f"        object {name} ( Object __Info__ )\n"
                "        \n"
                "            { \n"
                "            SocketEventInfo __SocketInfo__ = (SocketEventInfo)__Info__;\n"
                "            try\n"
                "            {\n"
                "                SplusExecutionContext __context__ = SplusThreadStartCode(__SocketInfo__);\n"
                f"{body_text}\n                \n                \n"
                "            }\n"
                "            catch(Exception e) { ObjectCatchHandler(e); }\n"
                "            finally { ObjectFinallyHandler( __SocketInfo__ ); }\n"
                "            return this;\n"
                "            \n"
                "        }"
            )
        return (
            f"        object {name} ( Object __EventInfo__ )\n"
            + ("" if block.triggers[0][0] == "event" else "        \n") +
            "            { \n"
            "            Crestron.Logos.SplusObjects.SignalEventArgs "
            "__SignalEventArg__ = "
            "(Crestron.Logos.SplusObjects.SignalEventArgs)__EventInfo__;\n"
            "            try\n"
            "            {\n"
            "                SplusExecutionContext __context__ = "
            "SplusThreadStartCode(__SignalEventArg__);\n"
            f"{body_text}\n                \n                \n"
            "            }\n"
            "            catch(Exception e) { ObjectCatchHandler(e); }\n"
            "            finally { ObjectFinallyHandler( __SignalEventArg__ ); }\n"
            "            return this;\n"
            "            \n"
            "        }"
        )

    def _is_static_write(self, stmt: Stmt) -> bool:
        return isinstance(stmt, Assign) and isinstance(stmt.target, Member) and self._static_member(stmt.target, write=True) is not None

    def _emit_opening(self, stmts: list, out: list, indent: str) -> None:
        """The body after its locals: statements on a library type that open it carry no stamp, and the blank line follows them."""
        lead = 0
        while lead < len(stmts) and (self._is_static_write(stmts[lead]) or self._library_call_text(stmts[lead]) is not None):
            written: list = []
            self._emit_stmt(stmts[lead], written, indent)
            out.extend(written[1:])
            lead += 1
        out.append(indent)
        self._emit_block(stmts[lead:], out, indent)

    def _library_call_text(self, stmt: Stmt) -> Optional[str]:
        """A call on a library type or on the object a static member holds; the vendor sets it one column in."""
        call = stmt.call if isinstance(stmt, ExprStmt) else None
        if not isinstance(call, MethodCall) or stmt.keyword:
            return None
        if (static := self._static_type(call.base)) is not None:
            return self._static_call(call, static.full_name, statement=True)
        if (held := self._static_object(call.base)) is not None:
            return self._held_call(call, *held)
        return None

    def emit_simplsharp_handler(self, handler: EventHandlerDef) -> str:
        """Cast the event's object sender on entry so the handler can compare it by reference."""

        sender_type = self._object_type(handler.sender_type)
        sender_class = sender_type.rpartition(".")[2]
        saved = dict(self.ctx.object_locals)
        self.ctx.object_locals = {handler.sender_name.casefold(): handler.sender_type}
        args = ""
        if handler.args_name is not None:
            self.ctx.object_locals[handler.args_name.casefold()] = handler.args_type
            args = f", {self._object_type(handler.args_type)} {mangle_ident(handler.args_name)}"
        self.ctx.locals = {}
        self.ctx.in_event = False
        self.ctx.returns = ""
        locals_decls = [s for s in handler.body if isinstance(s, LocalDecl)]
        self.ctx.push_locals(locals_decls)
        # The handler's own declarations stand ahead of the guarded body.
        declarations: list[str] = []
        for decl in locals_decls:
            self._emit_stmt(decl, declarations, "            ")
            declarations.append("            ")
        body: list[str] = []
        self._emit_block([s for s in handler.body if not isinstance(s, LocalDecl)], body, "                ")
        self.ctx.object_locals = saved
        sender = mangle_ident(handler.sender_name)
        rendered = (
            f"        public void {mangle_ident(handler.name)} "
            f"( object __sender__ /*{sender_type} {sender} */{args} ) \n"
            "            { \n"
            f"            {sender_class}  {sender}  = "
            f"({sender_class} )__sender__;\n"
            + "".join(f"{line}\n" for line in declarations)
            + "            try\n"
            "            {\n"
            "                SplusExecutionContext __context__ = "
            "SplusSimplSharpDelegateThreadStartCode();\n"
            + "                \n" + "\n".join(body)
            + "\n                \n                \n            }\n"
            "            finally { ObjectFinallyHandler(); }\n"
            "            }\n            "
        )
        return rendered

    def emit_simplsharp_initialize(self) -> str:
        out = []
        for item in self.module.field_items:
            if isinstance(item, MutexVar):
                out.append(f"    {mangle_ident(item.name)}  = new __CMutex__();")
        for item in self.module.field_items:
            if isinstance(item, ObjectVar) and item.bound is None:
                out.append(f"    {mangle_ident(item.name)}  = new {self._object_type(item.type_name)}();")
        for item in self.ctx.object_arrays.values():
            kind, name, count = self._object_type(item.type_name), mangle_ident(item.name), item.bound + 1
            out.extend((f"    {name} = new {kind}[ {count} ];", f"    for( uint i = 0; i < {count}; i++ )",
                        "    {", f"        {name} [i] = new {kind}();", "    }"))
        return "\n".join(out)

    def emit_callback(self, callback: CallbackFunction) -> str:
        """Callback integers cross the delegate boundary as ushort and strings as managed strings."""

        self.ctx.in_event = False
        number = callback.returns in _LOCAL_CTYPE
        self.ctx.returns = "integer" if number else callback.returns
        self.ctx.return_kind = callback.returns if number else "integer"
        self.ctx.locals = {
            p.name.casefold(): "callback_string" if p.kind == "string" else p.kind for p in callback.params
        }
        self.ctx.local_arrays.update(p.name.casefold() for p in callback.params if p.array)
        locals_decls = [s for s in callback.body if isinstance(s, LocalDecl)]
        self.ctx.push_locals(locals_decls)
        # The function's own declarations stand ahead of the guarded body.
        declarations: list[str] = []
        for decl in locals_decls:
            self._emit_stmt(decl, declarations, "            ")
            declarations.append("            ")
        body: list[str] = []
        self.ctx.in_callback = True
        self._emit_block([s for s in callback.body if not isinstance(s, LocalDecl)], body, "                ")
        self.ctx.in_callback = False
        result = _LOCAL_CTYPE[callback.returns] if number else {"": "void", "string": "SimplSharpString"}[callback.returns]
        signature = " , ".join(
            f"{'SimplSharpString' if p.kind == 'string' else _parameter_type(p)} {mangle_ident(p.name)}"
            for p in callback.params
        )
        fallback = f"\n            return 0;{_DEFAULT_RETURN}" if number else {"": "", "string": '\n            return ( "" ) .ToString();'}[callback.returns]
        if _returns_at_top_level(callback.body):
            fallback = ""
        rendered = (
            f"        public {result} {mangle_ident(callback.name)} ( {signature + chr(32) if signature else ''}) \n"
            "            { \n"
            + "".join(f"{line}\n" for line in declarations)
            + "            try\n"
            "            {\n"
            "                SplusExecutionContext __context__ = "
            "SplusSimplSharpDelegateThreadStartCode();\n"
            + "                \n" + "".join(line + "\n" for line in body)
            + "                \n                \n            }\n"
            "            finally { ObjectFinallyHandler(); }"
            + fallback
            + "\n            }\n            "
        )
        self.ctx.returns = ""
        self.ctx.return_kind = "integer"
        return rendered

    def emit_gather_handler(self, handler: GatherHandler) -> str:
        """One method per GATHEREVENTHANDLER: the runtime hands it the gather's arguments and lets the input spawn events again after it."""

        self.ctx.in_event = False
        self.ctx.returns = ""
        locals_decls = [s for s in handler.body if isinstance(s, LocalDecl)]
        self.ctx.locals = {}
        self.ctx.push_locals(locals_decls)
        if handler.args_name.casefold() in self.ctx.locals:
            raise SPlusTranslateError(f"{handler.args_name!r} is declared twice")
        self.ctx.gather_args = handler.args_name.casefold()
        declarations: list[str] = []
        for decl in locals_decls:
            self._emit_stmt(decl, declarations, "            ")
            declarations.append("            ")
        body: list[str] = []
        self._emit_block([s for s in handler.body if not isinstance(s, LocalDecl)], body, "                ")
        self.ctx.gather_args = None
        args = mangle_ident(handler.args_name)
        rendered = (
            f"        object {mangle_ident(handler.name)} ( Object __EventInfo__ ) \n"
            "            { \n"
            f"            GatherEventArgs {args} = (GatherEventArgs)__EventInfo__;\n"
            + "".join(f"{line}\n" for line in declarations)
            + "            try\n"
            "            {\n"
            "                SplusExecutionContext __context__ = SplusSimplSharpDelegateThreadStartCode();\n"
            + "                \n" + "".join(line + "\n" for line in body)
            + "                \n                \n            }\n"
            f"            finally {{ ObjectFinallyHandler(); {args}.Input.SetCanSpawnEvent(); }}\n"
            "            return this;\n"
            "            }\n            "
        )
        return rendered

    def emit_function_main(self) -> str:
        declarations: list[str] = []
        if self.module.function_main is None:
            return ""
        else:
            self.ctx.in_event = False
            self.ctx.returns = "main"
            locals_decls = [
                s for s in self.module.function_main.body if isinstance(s, LocalDecl)
            ]
            self.ctx.locals = {}
            self.ctx.push_locals(locals_decls)
            for decl in locals_decls:
                self._emit_stmt(decl, declarations, "        ")
                declarations.append("        ")
            statements = [s for s in self.module.function_main.body if not isinstance(s, LocalDecl)]
            start = 0
            for stmt in statements:
                if self._is_static_write(stmt):
                    self._emit_assign(stmt, declarations, "        ")
                elif (text := self._library_call_text(stmt)) is not None:
                    declarations.append(f"         {text}  ;  \n ")
                else:
                    break
                start += 1
            body_out: list = []
            self._emit_block(statements[start:], body_out, "            ")
        declarations_text = "\n".join([*declarations, ""]) if declarations else ""
        return (
            "    public override object FunctionMain (  object __obj__ ) \n"
            "        { \n"
            f"{declarations_text}"
            "        try\n"
            "        {\n"
            "            SplusExecutionContext __context__ = "
            "SplusFunctionMainStartCode();\n"
            "            \n" + "".join(line + "\n" for line in body_out) + "            \n            \n"
            "        }\n"
            "        catch(Exception e) { ObjectCatchHandler(e); }\n"
            "        finally { ObjectFinallyHandler(); }\n"
            "        return __obj__;\n"
            "        }"
        )

    def emit_helper(self, helper: HelperFunction) -> str:
        self.ctx.in_event = False
        # Each helper's locals, its parameters included, are its own; a later helper must not see an earlier one's names.
        self.ctx.locals = {}
        self.ctx.push_params(helper.params)
        self.ctx.push_locals([s for s in helper.body if isinstance(s, LocalDecl)])
        self.ctx.returns = "helper_string" if helper.string_result else ("helper_integer" if helper.returns else "")
        self.ctx.return_kind = helper.result if helper.result in _LOCAL_CTYPE else "integer"
        body: list[str] = []
        first_statement = next((n for n, stmt in enumerate(helper.body) if not isinstance(stmt, LocalDecl)), len(helper.body))
        for stmt in helper.body[:first_statement]:
            self._emit_stmt(stmt, body, "            ")
            body.append("            ")
        self._emit_opening(helper.body[first_statement:], body, "            ")
        body.append("            ")
        self.ctx.returns = ""
        self.ctx.return_kind = "integer"
        ret_type = "CrestronString" if helper.string_result else (_LOCAL_CTYPE[helper.result] if helper.returns else "void")
        params = " , ".join(f"{' ' if param.by_value else ''}{_parameter_type(param)} {mangle_ident(param.name)}" for param in helper.params)
        param_sig = ", " + params if params else ""
        access = "private"
        if self.library:
            access = "static public"
            param_sig = ", SplusObject __caller__" + param_sig
        if _returns_at_top_level(helper.body):
            trailer = "\n            }"
        elif helper.string_result:
            trailer = f'\n            return "";{_DEFAULT_RETURN}\n            }}'
        else:
            trailer = (
                f"\n            return 0;{_DEFAULT_RETURN}\n            }}"
                if helper.returns
                else "\n            }"
            )
        rendered = (
            f"        {access} {ret_type} {mangle_ident(helper.name)} "
            f"(  SplusExecutionContext __context__{param_sig} ) "
            "\n            { \n"
            + "\n".join(body)
            + trailer + "\n            "
        )
        return rendered

    def emit_wait_callback(self, wait: Wait, indent: int) -> str:
        name = self._wait_names[id(wait)]
        self.ctx.in_event = False
        self.ctx.returns = ""
        self.ctx.locals = {}
        self.ctx.push_locals([s for s in wait.body if isinstance(s, LocalDecl)])
        base = " " * indent
        guard = base + "    "
        prologue = guard + "    "
        lines = [base + f"public void {name}_CallbackFn( object stateInfo )", base + "{", base, guard + "try",
                 guard + "{", prologue + "Wait __LocalWait__ = (Wait)stateInfo;",
                 prologue + "SplusExecutionContext __context__ = SplusThreadStartCode(__LocalWait__);",
                 prologue + "__LocalWait__.RemoveFromList();", prologue, "            " if wait.braces else "            {"]
        body = []
        for stmt in wait.body:
            self._emit_block([stmt], body, "            ")
            if isinstance(stmt, LocalDecl):
                body.append("            ")
        body.extend(["            " if wait.braces else "            }", "        ", "        "])
        lines.append(_at_indent("\n".join(body), 0, 0))
        lines.extend([guard + "}", guard + "catch(Exception e) { ObjectCatchHandler(e); }",
                      guard + "finally { ObjectFinallyHandler(); }", guard, base + "}", base])
        return "\n".join(lines)

    def emit_fields(self, fields) -> str:
        lines = []
        for item in fields:
            if isinstance(item, Decl):
                if item.array_count is not None:
                    inner = _SCALAR_TYPE_QUALIFIED[item.kind]
                    lines.append(f"        InOutArray<{inner}> {mangle_ident(item.name)};")
                else:
                    lines.append(
                        f"        {_SCALAR_TYPE_QUALIFIED[item.kind]} {mangle_ident(item.name)};"
                    )
            elif isinstance(item, SocketVar):
                lines.append(f"        {SOCKET_TYPES[item.kind]} {mangle_ident(item.name)};")
            elif isinstance(item, MutexVar):
                lines.append(f"        __CMutex__ {mangle_ident(item.name)};")
            elif isinstance(item, RuntimeInfoVar):
                lines.append(f"        {item.kind.upper()}{' []' if item.bound is not None else ''} {mangle_ident(item.name)};")
            elif isinstance(item, ObjectVar):
                lines.append(
                    f"        {self._object_type(item.type_name)}{' []' if item.bound is not None else ''} "
                    f"{mangle_ident(item.name)};"
                )
            elif item.stored:
                continue
            elif isinstance(item, StructVar):
                brackets = " []" if item.array_count is not None else ""
                lines.append(f"        {mangle_ident(item.type_name)}{brackets} {mangle_ident(item.name)};")
            else:
                type_name = "CrestronString" if item.kind == "string" else _LOCAL_CTYPE[item.kind]
                if item.array_count2 is not None:
                    type_name += " [,]"
                elif item.array_count is not None:
                    type_name += " []"
                initial = " = 0" if item.kind in _LOCAL_CTYPE and item.array_count is None else ""
                lines.append(f"        {type_name} {mangle_ident(item.name)}{initial};")
        return "\n".join(lines)

    def _ctor_args(self, decl: Decl, const: str, *, array_index: Optional[str]) -> str:
        # An output array element's ctor is (const+i, this): outputs never carry the group-base argument inputs do.
        is_output = decl.kind in ("digital_output", "analog_output", "string_output")
        parts = []
        if array_index is not None:
            parts.append(f"{const} + {array_index}")
            if not is_output:
                parts.append(const)
        else:
            parts.append(const)
        if decl.kind in ("string_input", "buffer_input") and decl.string_len is not None:
            parts.append(str(decl.string_len))
        parts.append("this")
        return ", ".join(parts)

    def emit_initialize(self) -> str:
        out: list = [
            *(f"        {line}" for line in SOCKET_SETUP if self.socket_setup),
            "        _SplusNVRAM = new SplusNVRAM( this );",
        ]
        allocated = [item for item in self.module.field_items if isinstance(item, (GlobalVar, StructVar, SocketVar, RuntimeInfoVar))]
        for item in sorted(allocated, key=_allocation_pass):
            out.extend(self._initialize_global(item))
        out.append("        ")
        for kind in _INIT_ORDER:
            for item in self.module.field_items:
                if not isinstance(item, Decl) or item.kind != kind:
                    continue
                ref = mangle_ident(item.name)
                const = self.ctx.const_name(item)
                short_type = _SCALAR_TYPE_SHORT[kind]
                qualified_type = _SCALAR_TYPE_QUALIFIED[kind]
                list_name = _LIST_NAME[kind]
                if item.array_count is None:
                    args = self._ctor_args(item, const, array_index=None)
                    out.append(f"        {ref} = new {qualified_type}( {args} );")
                    out.append(f"        {list_name}.Add( {const}, {ref} );")
                    out.append("        ")
                else:
                    n = item.array_count
                    ending = ";;" if kind == "signed_integer_parameter" else ";"
                    out.append(f"        {ref} = new InOutArray<{short_type}>( {n}, this ){ending}")
                    out.append(f"        for( uint i = 0; i < {n}; i++ )")
                    out.append("        {")
                    args = self._ctor_args(item, const, array_index="i")
                    out.append(f"            {ref}[i+1] = new {qualified_type}( {args} );")
                    out.append(f"            {list_name}.Add( {const} + i, {ref}[i+1] );")
                    out.append("        }")
                    out.append("        ")
        for name in self._wait_names.values():
            out.append(
                f"        {name}_Callback = new WaitFunction( {name}_CallbackFn );"
            )
        out.append("        ")
        last_registration = ""
        for n, block in self._numbered_events():
            handler = self._event_handler_name(block, n)
            for kind, signal in block.triggers:
                if kind == "event":
                    # The runtime's EVENT registers after every other handler, wherever the block sits in the source.
                    last_registration = f"        OnEventStatement.Add( new InputChangeHandlerWrapper( {handler}, false ) );"
                    continue
                if kind in SOCKET_EVENTS:
                    if signal.casefold() not in self.ctx.sockets:
                        raise SPlusTranslateError(f"{kind.upper()} names {signal}, which is not a socket")
                    threadsafe = "true" if block.threadsafe else "false"
                    out.append(
                        f"        {mangle_ident(signal)}.{SOCKET_EVENTS[kind]}.Add( new SocketHandlerWrapper( {handler}, {threadsafe} ) );"
                    )
                    continue
                decl = self.ctx.decls.get(signal.casefold())
                if decl is None:
                    raise SPlusTranslateError(f"event trigger on undeclared signal {signal}")
                category = (
                    "digital"
                    if decl.kind.startswith("digital")
                    else ("analog" if decl.kind.startswith("analog") else "string")
                )
                prop = _REGISTER_LIST[kind].get(category)
                if prop is None:
                    raise SPlusTranslateError(
                        f"{kind.upper()} is not supported on a {category} signal"
                    )
                ref = mangle_ident(signal)
                # The wrapper's second argument is THREADSAFE; the runtime serializes a block without it.
                threadsafe = "true" if block.threadsafe else "false"
                if decl.array_count is None:
                    out.append(
                        f"        {ref}.{prop}.Add( new InputChangeHandlerWrapper( {handler}, {threadsafe} ) );"
                    )
                else:
                    out.append(f"        for( uint i = 0; i < {decl.array_count}; i++ )")
                    out.append(
                        f"            {ref}[i+1].{prop}.Add( new InputChangeHandlerWrapper( {handler}, {threadsafe} ) );"
                    )
                    out.append("            ")
        if last_registration:
            out.append(last_registration)
        else:
            out.append("        ")
        out.append("        _SplusNVRAM.PopulateCustomAttributeList( true );")
        out.append("        ")
        out.append("        NVRAM = _SplusNVRAM;")
        out.append("        ")
        return "\n".join(out)

    @staticmethod
    def _initialize_info(kind: str, name: str, bound: Optional[int], indent: str, *, module_level: bool = False) -> list[str]:
        ref = mangle_ident(name)
        if bound is None:
            return [f"{indent}{ref}  = new {kind}();", f"{indent}{ref} .PopulateDefaults();"]
        if module_level:
            return [
                f"{indent}{ref}  = new {kind}[ {bound + 1} ];",
                f"{indent}for( uint i = 0; i < {bound + 1}; i++ )",
                f"{indent}{{", f"{indent}    {ref} [i] = new {kind}();",
                f"{indent}    {ref} [i].PopulateDefaults();", f"{indent}    ", f"{indent}}}",
            ]
        return [
            f"{indent}{ref} = new {kind}[{bound + 1}];",
            f"{indent}for (uint i = 0; i < {bound + 1}; i++)",
            f"{indent}{{", f"{indent}    {ref}[i] = new {kind}();",
            f"{indent}    {ref}[i].PopulateDefaults();", f"{indent}}}",
        ]

    @staticmethod
    def _initialize_structure(item: StructVar, ref: str, indent: str) -> list[str]:
        type_name = mangle_ident(item.type_name)
        volatile = "false" if item.stored else "true"
        if item.array_count is None:
            lines = [f"{indent}{ref}  = new {type_name}( this, {volatile} );"]
            if not item.stored:
                lines.append(f"{indent}{ref} .PopulateCustomAttributeList( false );")
            return lines
        count = item.array_count + 1
        lines = [f"{indent}{ref}  = new {type_name}[ {count} ];", f"{indent}for( uint i = 0; i < {count}; i++ )",
                 f"{indent}{{", f"{indent}    {ref} [i] = new {type_name}( this, {volatile} );"]
        if not item.stored:
            lines.append(f"{indent}    {ref} [i].PopulateCustomAttributeList( false );")
        return [*lines, indent + "    ", f"{indent}}}"]

    def _initialize_global(self, item) -> list:
        if isinstance(item, SocketVar):
            return [f"        {mangle_ident(item.name)}  = new {SOCKET_TYPES[item.kind]} ( {item.size}, this );"]
        if isinstance(item, RuntimeInfoVar):
            return self._initialize_info(item.kind.upper(), item.name, item.bound, "        ", module_level=True)
        ref = self._var_ref(item.name)
        encoding = self.module.string_encoding
        if isinstance(item, StructVar):
            return self._initialize_structure(item, ref, "        ")
        if item.kind == "string":
            encoding = item.encoding or encoding
            cap = item.length if item.length is not None else 0
            if item.array_count is None:
                return [f"        {ref}  = new CrestronString( {encoding}, {cap}, this );"]
            count = item.array_count + 1
            return [
                f"        {ref}  = new CrestronString[ {count} ];",
                f"        for( uint i = 0; i < {count}; i++ )",
                f"            {ref} [i] = new CrestronString( {encoding}, {cap}, this );",
            ]
        ctype = _LOCAL_CTYPE[item.kind]
        if item.array_count2 is not None:
            return [f"        {ref}  = new {ctype}[ {item.array_count + 1},{item.array_count2 + 1} ];"]
        if item.array_count is not None:
            return [f"        {ref}  = new {ctype}[ {item.array_count + 1} ];"]
        return []

    def emit_nvram_members(self, method_indent: int) -> str:
        """The members of the module's ``SplusNVRAM`` object: its stored globals, in declaration order."""

        lines = []
        stored = [item for item in self.module.field_items if isinstance(item, (GlobalVar, StructVar)) and item.stored]
        for ordinal, item in enumerate(stored):
            if isinstance(item, StructVar):
                brackets = " []" if item.array_count is not None else ""
                type_text, flag, initial = f"{mangle_ident(item.type_name)}{brackets}", "true", ""
            else:
                base = "CrestronString" if item.kind == "string" else _LOCAL_CTYPE[item.kind]
                array = item.array_count is not None
                brackets = " [,]" if item.array_count2 is not None else (" []" if array else "")
                type_text = f"{base}{brackets}"
                flag = "false"
                initial = " = 0" if item.kind != "string" and not array else ""
            absolute = " " * max(0, 16 - method_indent)
            indent = absolute if ordinal else "        "
            lines.append(f"{indent}[SplusStructAttribute({ordinal}, {flag}, true)]")
            lines.append(f"{absolute}public {type_text} {mangle_ident(item.name)}{initial};")

        return "\n".join(lines)

    def emit_structures(self) -> str:
        """One ``SplusStructureBase`` class per STRUCTURE, beside the module class."""

        out = []
        for structure in self.module.structures:
            name = mangle_ident(structure.name)
            lines = ["[SplusStructAttribute(-1, true, false)]", f"public class {name} : SplusStructureBase", "{", ""]
            stored = "true" if structure.stored_members else "false"
            for ordinal, member in enumerate(structure.members):
                lines.append(f"    [SplusStructAttribute({ordinal}, false, {stored})]")
                type_name = "CrestronString" if member.kind == "string" else _LOCAL_CTYPE[member.kind]
                if member.array_count2 is not None:
                    lines.append(f"    public {type_name}  [,] {mangle_ident(member.name)};")
                elif member.array_count is not None:
                    lines.append(f"    public {type_name}  [] {mangle_ident(member.name)};")
                elif member.kind == "string":
                    lines.append(f"    public CrestronString  {mangle_ident(member.name)};")
                else:
                    lines.append(f"    public {type_name}  {mangle_ident(member.name)} = 0;")
                lines.append("    ")
            lines += [
                "    ",
                f"    public {name}( SplusObject __caller__, bool bIsStructureVolatile ) : base ( __caller__, bIsStructureVolatile )",
                "    {",
            ]
            for member in sorted(structure.members, key=_allocation_pass):
                if member.kind != "string":
                    ctype = _LOCAL_CTYPE[member.kind]
                    if member.array_count2 is not None:
                        lines.append(
                            f"        {mangle_ident(member.name)}  = new {ctype}[ {member.array_count + 1},{member.array_count2 + 1} ];"
                        )
                    elif member.array_count is not None:
                        lines.append(f"        {mangle_ident(member.name)}  = new {ctype}[ {member.array_count + 1} ];")
                    continue
                encoding = self.module.string_encoding
                if encoding == _INHERITED_ENCODING:
                    encoding = f"Owner.{_INHERITED_ENCODING}"
                if member.array_count is None:
                    lines.append(
                        f"        {mangle_ident(member.name)}  = new CrestronString( {encoding}, {member.length}, Owner );"
                    )
                    continue
                count = member.array_count + 1
                lines += [
                    f"        {mangle_ident(member.name)}  = new CrestronString[ {count} ];",
                    f"        for( uint i = 0; i < {count}; i++ )",
                    f"            {mangle_ident(member.name)} [i] = new CrestronString( {encoding}, {member.length}, Owner );",
                ]
            out.append("\n".join([*lines, "        ", "        ", "    }", "    ", "}", ""]))
        return "".join(out)

    def emit_consts(self) -> str:
        lines = []
        for item in self.module.field_items:
            if isinstance(item, Decl):
                lines.append(
                    f"    const uint {self.ctx.const_name(item)} = "
                    f"{self.alloc.const_value[id(item)]};"
                )
        return "\n".join(lines)


_NUMERIC_CASTS = {"d": "short", "i": "short", "u": "ushort"}
#: The 32-bit conversions ``%ld`` and ``%lu``.
_LONG_CASTS = {"d": "int", "i": "int", "u": "uint"}


class _WrittenNegative(int):
    """A negative number the source writes with a minus sign, as opposed to a constant that holds one."""


def _case_label(value: int) -> str:
    return f"- {-value}" if isinstance(value, _WrittenNegative) else str(value)


def _convert_format(fmt: str, line: int) -> tuple[str, list[int], list[str]]:
    out = []
    arg_order: list[int] = []
    wrap: list[str] = []
    i = 0
    arg_index = 0
    hex_digits = {}
    source_digits = getattr(fmt, "hex_digits", {})
    while i < len(fmt):
        ch = fmt[i]
        if ch == "%" and fmt[i:] in ("%", "% "):
            break
        if ch == "%" and i + 1 < len(fmt):
            if fmt.startswith(("0d", "0i", "0u", "0x", "0ld", "0lu", "0s"), i + 1):
                i += 1
            spec = fmt[i + 1]
            if spec == "?":
                out.append("%?")
                i += 2
                continue
            if spec == "%":
                out.append("%")
                i += 2
                continue
            if spec in ("s", "S", "c"):
                out.append(f"{{{arg_index}}}")
                arg_order.append(arg_index)
                wrap.append("chr" if spec == "c" else "")
                arg_index += 1
                i += 2
                continue
            if spec in ("u", "d", "i"):
                out.append(f"{{{arg_index}:d}}")
                arg_order.append(arg_index)
                wrap.append(_NUMERIC_CASTS[spec])
                arg_index += 1
                i += 2
                continue
            if spec in ("X", "x"):
                out.append(f"{{{arg_index}:{spec}}}")
                arg_order.append(arg_index)
                wrap.append("hex")
                arg_index += 1
                i += 2
                continue
            if spec == "l" and fmt[i + 2 : i + 3] in _LONG_CASTS:
                out.append(f"{{{arg_index}:d}}")
                arg_order.append(arg_index)
                wrap.append(_LONG_CASTS[fmt[i + 2]])
                arg_index += 1
                i += 3
                continue
            padded = _PADDED_SPEC.match(fmt, i)
            if padded:
                width, long, conversion = padded.groups()
                kind = _padded_lowering(_source_integer(width, line), bool(long), conversion)
                if kind is not None:
                    placeholder, cast = kind
                    out.append(placeholder.format(arg_index))
                    arg_order.append(arg_index)
                    wrap.append(cast)
                    arg_index += 1
                    i = padded.end()
                    continue
            aligned = _ALIGNED_SPEC.match(fmt, i)
            if aligned:
                kind = _aligned_lowering(*aligned.groups())
                if kind is not None:
                    placeholder, cast = kind
                    out.append(placeholder.format(arg_index))
                    arg_order.append(arg_index)
                    wrap.append(cast)
                    arg_index += 1
                    i = aligned.end()
                    continue
            raise SPlusTranslateError(f"unsupported MAKESTRING format specifier %{spec}")
        if i in source_digits:
            hex_digits[sum(map(len, out))] = source_digits[i]
        # A literal brace is doubled so that the runtime's formatter reads it as text.
        out.append(ch * 2 if ch in "{}" else ch)
        i += 1
    return _StringValue("".join(out), hex_digits), arg_order, wrap


_PADDED_SPEC = re.compile(r"%0([1-9][0-9]*)(l|L(?=X)|)([A-Za-z])")
#: A field with a sign, space or left flag, a width, or both: ``%5d``, ``%+d``, ``%-3d``, ``%2s``, ``%3X``.
_ALIGNED_SPEC = re.compile(r"%([-+ ]?)([1-9][0-9]*)?(l?)([A-Za-z])")


def _aligned_lowering(flag: str, width: Optional[str], long: str, conversion: str) -> tuple[str, str] | None:
    """Vendor alignment takes the field width and drops the flag for numeric conversions."""

    if not flag and width is None:
        return None
    align = f",{width}" if width is not None else ""
    if conversion in _NUMERIC_CASTS and not long:
        return f"{{{{{{0}}{align}:d}}}}", _NUMERIC_CASTS[conversion]
    if conversion == "s" and not long:
        return f"{{{{{{0}}{align}}}}}", ""
    if flag:
        return None
    if long:
        return (f"{{{{{{0}}{align}:d}}}}", _LONG_CASTS[conversion]) if conversion in _LONG_CASTS else None
    if conversion in ("X", "x"):
        return f"{{{{{{0}}{align}:{conversion}}}}}", "hex"
    return None


def _padded_lowering(width: int, long: bool, conversion: str) -> tuple[str, str] | None:
    """Placeholder template and argument wrap for a zero-padded conversion, or ``None``."""

    if long:
        if conversion in _LONG_CASTS:
            return f"{{{{{{0}}:d{width}}}}}", _LONG_CASTS[conversion]
        return (f"{{{{{{0}}:{conversion}{width}}}}}", "hex_long") if conversion in ("X", "x") else None
    if conversion in ("X", "x"):
        return f"{{{{{{0}}:{conversion}{width}}}}}", "hex"
    if conversion in _NUMERIC_CASTS:
        return f"{{{{{{0}}:d{width}}}}}", _NUMERIC_CASTS[conversion]
    if conversion in ("s", "S"):
        return "{{{0}}}", f"pad:{width}"
    return None


_CONSTRUCTOR = (
    "public {class_name} ( string InstanceName, string ReferenceID, Crestron.Logos.SplusObjects.CrestronStringEncoding nEncodingType )"
    " : base( InstanceName, ReferenceID, nEncodingType ) {{}}"
)

_BOILERPLATE_TEMPLATE = """\
    public override void LogosSimplSharpInitialize()
    {{
{simplsharp_initialize}{inner}
{inner}
    }}
{indent}
    {constructor}
{indent}
{indent}
{wait_fields}{indent}
{indent}
{consts}{indent}
    [SplusStructAttribute(-1, true, false)]
    public class SplusNVRAM : SplusStructureBase
    {{
{indent}
        public SplusNVRAM( SplusObject __caller__ ) : base( __caller__ ) {{}}
{inner}
{nvram_members}{inner}
    }}
{indent}
    SplusNVRAM _SplusNVRAM = null;
{indent}
"""

_HELPER_TYPES = """\
    public class __CEvent__{suffix} : CEvent
    {{
        public __CEvent__{suffix}() {{}}
        public void Close() {{ base.Close(); }}
        public int Reset() {{ return base.Reset() ? 1 : 0; }}
        public int Set() {{ return base.Set() ? 1 : 0; }}
        public int Wait( int timeOutInMs ) {{ return base.Wait( timeOutInMs ) ? 1 : 0; }}
    }}
    public class __CMutex__{suffix} : CMutex
    {{
        public __CMutex__{suffix}() {{}}
        public void Close() {{ base.Close(); }}
        public void ReleaseMutex() {{ base.ReleaseMutex(); }}
        public int WaitForMutex() {{ return base.WaitForMutex() ? 1 : 0; }}
    }}
     {static}public int IsNull{suffix}( object obj ){{ return (obj == null) ? 1 : 0; }}
}}

"""


@dataclass
class TranslationResult:
    namespace: str
    class_name: str
    csharp: str
    source_libraries: dict[str, str] = field(default_factory=dict)


# The writer leaves the rest of a source body one level deeper after CATCH.
_CATCH_INDENT = "\x00"


def _at_indent(text: str, baseline: int, indent: int) -> str:
    lines = []
    for line in text.split("\n"):
        if line == _CATCH_INDENT:
            indent += 4
            continue
        if line == " ":
            # The line after a static call holds one space wherever the call stands.
            lines.append(line)
            continue
        prefix = len(line) - len(line.lstrip(" "))
        lines.append(" " * max(0, prefix + indent - baseline) + line[prefix:])
    return "\n".join(lines)


def translate_module(
    module: Module,
    mangled_upper: str,
    simplsharp=None,
    *,
    session: CompileSession | None = None,
    series=None,
    crestron_module: bool = False,
    imports: Sequence[SourceExports] = (),
    library: str = "",
) -> TranslationResult:
    """Return the final generation for the requested series, advancing the supplied compile session."""

    if module.simplsharp_libraries and simplsharp is None:
        raise SPlusTranslateError(
            (f"line {module.library_line}: " if module.library_line else "")
            + "#USER_SIMPLSHARP_LIBRARY "
            + ", ".join(repr(n) for n in module.simplsharp_libraries)
            + " requires a resolved, locked SIMPL# library closure"
        )
    passes = csharp_passes(series)
    namespace, class_name = module_names(mangled_upper, crestron_module=crestron_module)
    pending = CompileSession() if session is None else replace(session)
    socket_setup = pending.generate(passes)
    first_wait = pending.number_waits(sum(wait.label is None for wait in _module_waits(module)), passes)
    emitter = Emitter(module, class_name, simplsharp, socket_setup=socket_setup, first_wait=first_wait,
                      imports=imports, library=bool(library))

    event_numbers = {id(block): n for n, block in emitter._numbered_events()}
    methods = []
    indent = 8
    first_field = 0
    for field_count, method in _module_methods(module):
        fields = emitter.emit_fields(module.field_items[first_field:field_count])
        if fields:
            methods.append(_at_indent(fields, 8, indent))
        first_field = field_count
        if method is None:
            methods.append(" " * indent)
            continue
        emitter._for_counter = 0
        loops: list = []
        _walk_statements(getattr(method, "body", ()), loops, (For,))
        emitter._for_numbers = {id(loop): number for number, loop in enumerate(loops, 1)}
        if isinstance(method, HelperFunction):
            body = emitter.emit_helper(method)
        elif isinstance(method, CallbackFunction):
            body = emitter.emit_callback(method)
        elif isinstance(method, GatherHandler):
            body = emitter.emit_gather_handler(method)
        elif isinstance(method, EventHandlerDef):
            body = emitter.emit_simplsharp_handler(method)
        elif isinstance(method, FunctionMain):
            body = emitter.emit_function_main()
        else:
            body = emitter.emit_event_handler(method, event_numbers[id(method)])
        baseline = 4 if isinstance(method, FunctionMain) else 8
        methods.append(_at_indent(body, baseline, indent))
        indent += 4 * body.split("\n").count(_CATCH_INDENT)
        if isinstance(method, EventBlock):
            methods.append(" " * indent)
            indent = max(0, indent - 4)
        elif isinstance(method, FunctionMain):
            methods.append(" " * (indent + 4))
        for wait in _body_waits(method.body):
            methods.append(emitter.emit_wait_callback(wait, indent))
            indent = max(0, indent - 4)
    fields = emitter.emit_fields(module.field_items[first_field:])
    if fields:
        methods.append(_at_indent(fields, 8, indent))
    initialize = emitter.emit_initialize()
    consts = emitter.emit_consts()
    simplsharp_initialize = emitter.emit_simplsharp_initialize()
    nvram_members = emitter.emit_nvram_members(indent)
    structures = emitter.emit_structures()

    parts = [
        "using System;",
        "using System.Collections;",
        "using System.Collections.Generic;",
        "using System.Text;",
        "using System.Threading;",
        "using System.Linq;",
        "using Crestron;",
        "using Crestron.Logos.SplusLibrary;",
        "using Crestron.Logos.SplusObjects;",
        "using Crestron.SimplSharp;",
        *(f"using {item.namespace};" for item in imports),
        *(f"using {name};" for name in (simplsharp.using_namespaces if simplsharp is not None else ())),
        "",
        f"namespace {namespace}",
        "{",
        f"    public class {class_name} : SplusObject",
        "    {",
        "        static CCriticalSection g_criticalSection = new CCriticalSection();",
        *methods,
    ]
    constructor = _CONSTRUCTOR.format(class_name=class_name)
    if library:
        parts.append("        " + constructor)
        parts.append(_HELPER_TYPES.format(suffix=mangled_upper if module.helpers else mangle_stem(library), static="static "))
        parts.append("}")
        return TranslationResult(namespace, class_name, "\n".join(parts))
    tail = [
        "    ",
        "    public override void LogosSplusInitialize()",
        "    {",
        initialize,
        "    }",
        "    ",
        _BOILERPLATE_TEMPLATE.format(
            indent="    ", inner="        ",
            constructor=constructor,
            consts=consts + "\n" if consts else "",
            wait_fields="".join(f"    private WaitFunction {name}_Callback;\n" for name in emitter._wait_names.values()),
            simplsharp_initialize="".join("    " + line + "\n" for line in simplsharp_initialize.splitlines()),
            nvram_members=nvram_members + ("\n" + " " * max(0, 8 - indent) if nvram_members else ""),
        ) + _HELPER_TYPES.format(suffix="", static="").rstrip("\n"),
    ]
    parts.append(_at_indent("\n".join(tail), 4, indent))
    outside = max(0, indent - 4)
    parts.extend([" " * outside] * (1 if structures else 2))
    if structures:
        parts.append(_at_indent(structures, 0, outside))
    closing = " " * max(0, outside - 4)
    parts.extend([closing + "}", closing])
    csharp = "\n".join(parts)
    if session is not None:
        session.socket_setup_pending = pending.socket_setup_pending
        session.unlabelled_waits = pending.unlabelled_waits
    return TranslationResult(namespace=namespace, class_name=class_name, csharp=csharp)


def translate_source(
    text: str,
    *,
    stem: str,
    simplsharp=None,
    session: CompileSession | None = None,
    series=None,
    crestron_module: bool = False,
    source_libraries=None,
) -> TranslationResult:
    from .splus_source import resolve

    sources = resolve(text, source_libraries, series=csharp_target(series))
    if sources is not None:
        return sources.translate(stem=stem, simplsharp=simplsharp, session=session, series=series, crestron_module=crestron_module)
    module = parse(text, series=csharp_target(series))
    return translate_module(
        module, mangle_stem(stem).upper(), simplsharp, session=session, series=series, crestron_module=crestron_module
    )


def decode_module_source(data: bytes) -> str:
    """Decode the source container and the single-byte nonbreaking space accepted in module text."""
    from smw_parser.module_inline import decode_shifted_module_body

    raw = decode_shifted_module_body(data)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if b"\xa0" in raw:
            text = raw.decode("utf-8", "surrogateescape").replace("\udca0", "\xa0")
            raw = text.encode("utf-8", "surrogateescape")
        return raw.decode("utf-8", errors="replace")


# SIMPL Windows writes this literal into a module template's ``#USER_SIMPLSHARP_LIBRARY`` line; it names no library.
_LIBRARY_NAME_PLACEHOLDER = "[**SimplSharp Library Name**]"


def requested_libraries(usp_bytes: bytes, *, stock: Optional[bool] = None) -> tuple[str, ...]:
    return library_names(decode_module_source(usp_bytes), stock=stock)


def library_names(text: str, *, stock: Optional[bool] = None) -> tuple[str, ...]:
    return tuple(
        name
        for name in scan_simplsharp_libraries(text, stock=stock)
        if name.strip() and name.strip() != _LIBRARY_NAME_PLACEHOLDER
    )


def translate_module_bytes(
    data: bytes,
    *,
    stem: str,
    simplsharp=None,
    session: CompileSession | None = None,
    series=None,
    crestron_module: bool = False,
    source_libraries=None,
) -> TranslationResult:
    from smw_parser.module_inline import ModuleDecodeLimitError

    try:
        text = decode_module_source(data)
    except ModuleDecodeLimitError as exc:
        raise SPlusTranslateError(str(exc)) from exc
    return translate_source(
        text, stem=stem, simplsharp=simplsharp, session=session, series=series, crestron_module=crestron_module,
        source_libraries=source_libraries,
    )
