"""Size source declarations using the runtime layout in splus_nvram and its inherited UTF16 sizing convention."""

from __future__ import annotations

import ast
import operator
import re
from dataclasses import dataclass, field, replace

SIZE_INTEGER = 2
SIZE_LONG_INTEGER = 4
STRING_OVERHEAD = 8
# Bytes ahead of the first stored variable, and ahead of the elements of an array of one dimension.
CLAIM_HEADER = 4
ARRAY_OVERHEAD = 4
# Bytes ahead of a 2-D integer array's elements; the runtime sizes no deeper array, nor a 2-D string or structure array.
MATRIX_OVERHEAD = 8
_OVERHEAD = (0, ARRAY_OVERHEAD, MATRIX_OVERHEAD)

_INTEGER_TYPES = {
    "INTEGER": SIZE_INTEGER,
    "SIGNED_INTEGER": SIZE_INTEGER,
    "LONG_INTEGER": SIZE_LONG_INTEGER,
    "SIGNED_LONG_INTEGER": SIZE_LONG_INTEGER,
}
# Declarations that take no stored memory of their own.
_NOT_VARIABLES = frozenset(
    {
        "DIGITAL_INPUT", "ANALOG_INPUT", "STRING_INPUT", "BUFFER_INPUT", "DIGITAL_OUTPUT", "ANALOG_OUTPUT", "STRING_OUTPUT",
        "INTEGER_PARAMETER", "LONG_INTEGER_PARAMETER", "SIGNED_INTEGER_PARAMETER", "SIGNED_LONG_INTEGER_PARAMETER",
        "STRING_PARAMETER", "TCP_CLIENT", "TCP_SERVER", "UDP_SOCKET", "CEVENT", "CMUTEX", "FILE_INFO", "RAMP_INFO",
    }
)
_OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv}
_COMMENT = re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/', re.S)
_HELP = re.compile(r"#HELP_BEGIN.*?#HELP_END", re.S | re.I)
_PARAMETER_PROPERTIES = re.compile(
    r"^[ \t]*#BEGIN_PARAMETER_PROPERTIES\b[^\n]*\n.*?^[ \t]*#END_PARAMETER_PROPERTIES\b[^\n]*",
    re.M | re.S | re.I,
)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_LIBRARY_DIRECTIVE = re.compile(r'^\s*#(?:CRESTRON|USER)_SIMPLSHARP_LIBRARY\s+"([^"]+)"', re.M | re.I)
_ENCODING_DIRECTIVE = "#ENCODING_"
# Bytes per character of string capacity by encoding directive; inherited encodings count as UTF16, which the vendor measures.
_STRING_UNITS = {"#ENCODING_ASCII": 1, "#ENCODING_UTF16": 4, "#ENCODING_INHERIT_FROM_PROGRAM": 4, "#ENCODING_INHERIT_FROM_PARENT": 4}

ARRAY_DIMENSIONS = "array of more dimensions than the runtime sizes"
STRING_ENCODING = "string in a module that declares an encoding this rule does not size"
STRING_CAPACITY = "string without a capacity"


class StorageError(ValueError):
    def __init__(self, case: str, detail: str = "") -> None:
        super().__init__(f"{case}: {detail}" if detail else case)
        self.case = case


@dataclass
class _Source:
    constants: dict[str, int] = field(default_factory=dict)
    structures: dict[str, list[tuple[str, list[int]]]] = field(default_factory=dict)
    default_stored: bool = False
    encodings: set[str] = field(default_factory=set)

    @property
    def string_units(self) -> int | None:
        """Bytes per character of a string's capacity; ``None`` when the declared encoding is not one this rule sizes."""

        if not self.encodings:
            return 1
        return _STRING_UNITS.get(next(iter(self.encodings))) if len(self.encodings) == 1 else None


def _blank(match: re.Match) -> str:
    text = match.group(0)
    return text if text[0] == '"' else re.sub(r"[^\n]", " ", text)


def _clean(text: str) -> str:
    """The source without comments and help text; string literals stay."""

    return _PARAMETER_PROPERTIES.sub(_blank, _HELP.sub(_blank, _COMMENT.sub(_blank, text)))


def libraries(text: str) -> tuple[str, ...]:
    return tuple(_LIBRARY_DIRECTIVE.findall(_clean(text)))


def _statements(text: str):
    """Top-level statements as ``(head, body)``; ``body`` is the braced block after a head, else ``None``."""

    depth = 0
    start = body_start = 0
    head = ""
    quoted = False
    index = 0
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "{":
            if depth == 0:
                head, body_start = text[start:index], index + 1
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                yield head.strip(), text[body_start:index]
                start = index + 1
        elif char == ";" and depth == 0:
            yield text[start:index].strip(), None
            start = index + 1
        index += 1


def _evaluate(node: ast.AST, constants: dict[str, int]) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.Name) and node.id.casefold() in constants:
        return constants[node.id.casefold()]
    if isinstance(node, ast.BinOp) and type(node.op) in _OPERATORS:
        return _OPERATORS[type(node.op)](_evaluate(node.left, constants), _evaluate(node.right, constants))
    raise StorageError("unreadable number")


def _number(text: str, constants: dict[str, int]) -> int:
    text = text.strip()
    if "#" in text:
        if text.casefold() in constants:
            return constants[text.casefold()]
        raise StorageError("unreadable number", text)
    if re.fullmatch(r"[0-9A-Fa-f]+[hH]", text):
        return int(text[:-1], 16)
    if re.fullmatch(r"\d+[dD]", text):
        return int(text[:-1])
    try:
        return _evaluate(ast.parse(text.replace("/", "//"), mode="eval").body, constants)
    except (SyntaxError, ZeroDivisionError, StorageError) as error:
        raise StorageError("unreadable number", text) from error


def _declarators(text: str) -> list[str]:
    parts, depth, current = [], 0, ""
    for char in text:
        depth += (char == "[") - (char == "]")
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return [part.strip() for part in parts if part.strip()]


def _dimensions(declarator: str, constants: dict[str, int]) -> list[int]:
    if _NAME.match(declarator) is None:
        raise StorageError("unreadable declaration", declarator)
    return [_number(item, constants) for item in re.findall(r"\[([^\]]*)\]", declarator)]


def _size(kind: str, dims: list[int], source: _Source) -> int:
    """Bytes of one variable of type ``kind``; an array dimension of ``n`` holds ``n + 1`` elements."""

    upper = kind.upper()
    sized = 1
    if upper == "STRING":
        if not dims or dims[-1] < 1:
            raise StorageError(STRING_CAPACITY)
        if source.string_units is None:
            raise StorageError(STRING_ENCODING)
        element, counts = dims[-1] * source.string_units + STRING_OVERHEAD, dims[:-1]
    elif upper in _INTEGER_TYPES:
        element, counts, sized = _INTEGER_TYPES[upper], dims, len(_OVERHEAD) - 1
    elif kind in source.structures:
        element = sum(_size(member_kind, member_dims, source) for member_kind, member_dims in source.structures[kind])
        counts = dims
    else:
        raise StorageError("unknown type", kind)
    if len(counts) > sized:
        raise StorageError(ARRAY_DIMENSIONS)
    for count in counts:
        element *= count + 1
    return element + _OVERHEAD[len(counts)]


def _directives(cleaned: str, source: _Source) -> None:
    for line in cleaned.splitlines():
        words = line.split(None, 2)
        if not words:
            continue
        head = words[0].upper()
        if head == "#DEFINE_CONSTANT" and len(words) == 3:
            try:
                source.constants[words[1].casefold()] = _number(words[2], source.constants)
            except StorageError:
                pass
        elif head in ("#DEFAULT_NONVOLATILE", "#DEFAULT_VOLATILE"):
            source.default_stored = head == "#DEFAULT_NONVOLATILE"
        elif head.startswith(_ENCODING_DIRECTIVE):
            source.encodings.add(head)


def _structure(block: str, source: _Source) -> list[tuple[str, list[int]]]:
    members = []
    for head, _ in _statements(block + ";"):
        parts = head.split(None, 1)
        if len(parts) == 2:
            members += [(parts[0], _dimensions(item, source.constants)) for item in _declarators(parts[1])]
    return members


def claim(text: str) -> int:
    """Bytes of stored memory a module with this source claims; zero when it stores nothing."""

    cleaned = _clean(text)
    source = _Source()
    _directives(cleaned, source)
    body = "\n".join(line for line in cleaned.splitlines() if not line.lstrip().startswith("#"))
    total = 0
    stored_any = False
    for head, block in _statements(body):
        words = head.split(None, 1)
        if not words:
            continue
        keyword = words[0].upper()
        stored = source.default_stored
        if keyword in ("NONVOLATILE", "VOLATILE"):
            stored = keyword == "NONVOLATILE"
            words = words[1].split(None, 1) if len(words) > 1 else []
            keyword = words[0].upper() if words else ""
        if keyword == "STRUCTURE" and block is not None and len(words) == 2:
            source.structures[words[1].strip()] = _structure(block, source)
            continue
        if block is not None or keyword in _NOT_VARIABLES:
            continue
        if not stored or len(words) < 2:
            continue
        declaration = source
        if keyword in ("UTF16", "INHERIT"):
            kind, *rest = words[1].split(None, 1)
            if kind.upper() != "STRING" or not rest:
                raise StorageError("unreadable declaration", head)
            words = [kind, rest[0]]
            # Explicit UTF16 and inherited strings both reserve four bytes per character.
            declaration = replace(source, encodings={"#ENCODING_UTF16"})
        for declarator in _declarators(words[1]):
            total += _size(words[0], _dimensions(declarator, source.constants), declaration)
            stored_any = True
    return total + CLAIM_HEADER if stored_any else 0
