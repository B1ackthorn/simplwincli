"""Evaluate installed methods with loop indices substituted before expression parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Callable, Mapping

from .vocabulary import INSERTION_MODES, field_digest, mode_digest, qualifier_digest, target_digest

LOOP_INDEX = "%d"
_QUALIFIER_SPLIT = re.compile(r"\.(?=[A-Za-z]:)")
_CALL = re.compile(r"^([A-Za-z_][A-Za-z_0-9]*)\((.*)\)$", re.S)
_TOKEN = re.compile(r"\s*(0[xX][0-9A-Fa-f]+|\d+|[A-Za-z_][A-Za-z_0-9]*|[-+*/\\^()])")
_BLOCK_OPEN = "[BEGIN]"
_BLOCK_CLOSE = "[END]"


class MethodError(ValueError):
    pass


@dataclass(frozen=True)
class Statement:
    target: str
    mode: str
    qualifiers: dict[str, str]
    value: str

    @property
    def call(self) -> tuple[str, str] | None:
        match = _CALL.match(self.value)
        return (match.group(1), match.group(2)) if match else None

    @property
    def head(self) -> str:
        call = self.call
        return field_digest(call[0] if call else self.value)

    @property
    def target_digest(self) -> str:
        return target_digest(self.target) if self.target else ""

    @property
    def mode_digest(self) -> str:
        return mode_digest(self.mode)

    def qualifier(self, digest: str, default: str) -> str:
        for letter, expression in self.qualifiers.items():
            if qualifier_digest(letter) == digest:
                return expression
        return default


@dataclass
class Method:
    number: int
    directives: frozenset[str] = frozenset()
    assignments: dict[str, str] = field(default_factory=dict)
    statements: list[Statement] = field(default_factory=list)

    def has_directive(self, digest: str) -> bool:
        return digest in self.directives

    def identity(self) -> str:
        """Digest of the method's content: what it does, independent of its number."""

        digest = sha256(b"simplwin.table-method/v1")
        for directive in sorted(self.directives):
            digest.update(b"\x00d" + directive.encode("ascii"))
        for key, value in sorted(self.assignments.items()):
            digest.update(b"\x00a" + key.encode("utf-8") + b"\x00" + value.encode("utf-8"))
        for statement in self.statements:
            digest.update(
                b"\x00s"
                + "\x01".join(
                    (
                        statement.target,
                        statement.mode,
                        ",".join(f"{k}:{v}" for k, v in sorted(statement.qualifiers.items())),
                        statement.value,
                    )
                ).encode("utf-8")
            )
        return digest.hexdigest()


def parse_methods(data: bytes) -> dict[int, Method]:
    methods: dict[int, Method] = {}
    current: Method | None = None
    directives: set[str] = set()
    for raw in data.decode("latin-1").splitlines():
        line = raw.strip()
        if line == _BLOCK_OPEN:
            current = Method(len(methods) + 1)
            directives = set()
            continue
        if line == _BLOCK_CLOSE:
            if current is not None:
                current.directives = frozenset(directives)
                methods[current.number] = current
            current = None
            continue
        if current is None or not line or line.startswith(";"):
            continue
        left, sep, right = line.partition("=")
        if not sep:
            directives.add(field_digest(line))
            continue
        parts = _QUALIFIER_SPLIT.split(left.strip())
        head = parts[0].split(".")
        qualifiers = {}
        for part in parts[1:]:
            letter, _, expression = part.partition(":")
            qualifiers[letter.lower()] = expression.strip()
        if len(head) == 1 and not qualifiers and mode_digest(head[0]) not in INSERTION_MODES:
            current.assignments[head[0].lower()] = right.strip()
            continue
        target = head[0].lower() if len(head) > 1 else ""
        current.statements.append(Statement(target, head[-1].lower(), qualifiers, right.strip()))
    return methods


def evaluate(text: str, functions: Mapping[str, Callable[[int], int]], index: int | None = None) -> int:
    """Divide with truncation toward zero as required by the table dialect."""

    if index is not None:
        text = text.replace(LOOP_INDEX, str(index))
    parser = _Expression(_tokenize(text), functions)
    try:
        result = parser.sums()
    except IndexError as error:
        raise MethodError("truncated expression") from error
    if parser.position != len(parser.tokens):
        raise MethodError("trailing text in an expression")
    return result


class _Expression:
    """One expression's parse, held in an object rather than closures so that it leaves no reference cycle."""

    __slots__ = ("tokens", "functions", "position")

    def __init__(self, tokens: list[str], functions: Mapping[str, Callable[[int], int]]):
        self.tokens = tokens
        self.functions = functions
        self.position = 0

    def peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self) -> str:
        token = self.tokens[self.position]
        self.position += 1
        return token

    def primary(self) -> int:
        token = self.take()
        if token == "(":
            value = self.sums()
            if self.take() != ")":
                raise MethodError("unbalanced expression")
            return value
        if token == "-":
            return -self.primary()
        if token == "+":
            return self.primary()
        if token[0].isdigit():
            return int(token, 16) if token[:2].lower() == "0x" else int(token)
        if self.peek() == "(":
            self.take()
            argument = self.sums()
            if self.take() != ")":
                raise MethodError("unbalanced call")
            function = self.functions.get(field_digest(token))
            if function is None:
                raise MethodError("expression calls a function with no bound operation")
            return function(argument)
        raise MethodError("expression holds a name with no value")

    def powers(self) -> int:
        value = self.primary()
        while self.peek() == "^":
            self.take()
            value = value ** self.primary()
        return value

    def products(self) -> int:
        value = self.powers()
        while self.peek() in ("*", "/", "\\"):
            operator = self.take()
            right = self.powers()
            if operator == "*":
                value *= right
            elif right == 0:
                raise MethodError("division by zero in an expression")
            else:
                quotient = abs(value) // abs(right)
                value = quotient if (value >= 0) == (right >= 0) else -quotient
        return value

    def sums(self) -> int:
        value = self.products()
        while self.peek() in ("+", "-"):
            if self.take() == "+":
                value += self.products()
            else:
                value -= self.products()
        return value


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    cursor = 0
    stripped = text.strip()
    while cursor < len(stripped):
        match = _TOKEN.match(stripped, cursor)
        if match is None:
            raise MethodError("cannot read an expression")
        tokens.append(match.group(1))
        cursor = match.end()
    return tokens
