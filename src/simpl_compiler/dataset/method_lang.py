"""Parse CFG methods as ordered statements with an optional leading directive."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from types import MappingProxyType
from typing import Mapping, Sequence

from .cfg import CfgError, CfgLimits, CfgMethodBlock, DEFAULT_CFG_LIMITS


TARGET_CLASS = "target"
MODE_CLASS = "insertion-mode"
QUALIFIER_CLASS = "qualifier"
CALL_HEAD_CLASS = "call-head"
BARE_NAME_CLASS = "bare-name"
DIRECTIVE_CLASS = "directive"
VOCABULARY_CLASSES: tuple[str, ...] = (
    TARGET_CLASS,
    MODE_CLASS,
    QUALIFIER_CLASS,
    CALL_HEAD_CLASS,
    BARE_NAME_CLASS,
    DIRECTIVE_CLASS,
)

DECIMAL_FORM = "decimal"
HEXADECIMAL_FORM = "hexadecimal"
LITERAL_FORMS: tuple[str, ...] = (DECIMAL_FORM, HEXADECIMAL_FORM)

BINARY_OPERATORS: tuple[str, ...] = ("+", "-", "*", "/")
UNARY_OPERATORS: tuple[str, ...] = ("-",)
OPERATOR_KINDS: tuple[str, ...] = (
    "binary+",
    "binary-",
    "binary*",
    "binary/",
    "unary-",
)

_VOCABULARY_DIGEST_DOMAIN = b"simplwin.cfg-vocabulary/v1"
MAX_IDENTIFIER_CHARS = 64
MAX_LITERAL_DIGITS = 10
MAX_EXPRESSION_TOKENS = 64

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HEXADECIMAL = re.compile(r"0[xX][0-9A-Fa-f]+")
_DECIMAL = re.compile(r"[0-9]+")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class MethodLanguageError(CfgError):
    """A method body violated the bounded statement grammar."""


class MethodVocabularyError(MethodLanguageError):
    """An observed vocabulary disagreed with the pinned release profile."""


@dataclass(frozen=True, slots=True)
class Literal:
    value: int
    form: str

    @property
    def depth(self) -> int:
        return 0


@dataclass(frozen=True, slots=True)
class LoopIndex:
    """A ``%name`` loop-index reference; never resolved here."""

    name: str

    @property
    def depth(self) -> int:
        return 0


@dataclass(frozen=True, slots=True)
class Name:
    name: str

    @property
    def depth(self) -> int:
        return 0


@dataclass(frozen=True, slots=True)
class Call:
    head: str
    argument: "Expression"

    @property
    def depth(self) -> int:
        return 1 + self.argument.depth


@dataclass(frozen=True, slots=True)
class Group:
    inner: "Expression"

    @property
    def depth(self) -> int:
        return 1 + self.inner.depth


@dataclass(frozen=True, slots=True)
class Unary:
    operator: str
    operand: "Expression"

    @property
    def depth(self) -> int:
        return self.operand.depth


@dataclass(frozen=True, slots=True)
class Binary:
    operator: str
    left: "Expression"
    right: "Expression"

    @property
    def depth(self) -> int:
        return max(self.left.depth, self.right.depth)


Expression = Literal | LoopIndex | Name | Call | Group | Unary | Binary


@dataclass(frozen=True, slots=True)
class Qualifier:
    """One trailing ``name:expression`` qualifier."""

    name: str
    value: Expression


@dataclass(frozen=True, slots=True)
class Statement:
    target: str | None
    mode: str
    qualifiers: tuple[Qualifier, ...]
    value: Expression
    line: int


@dataclass(frozen=True, slots=True)
class Directive:
    """A bare directive: first body line only, no value."""

    name: str
    line: int


@dataclass(frozen=True, slots=True)
class Method:
    index: int
    begin_line: int
    end_line: int
    directive: Directive | None
    statements: tuple[Statement, ...]

    @property
    def empty(self) -> bool:
        return self.directive is None and not self.statements


def class_digest(class_name: str, spellings: Sequence[str]) -> str:
    if class_name not in VOCABULARY_CLASSES:
        raise MethodVocabularyError(f"unknown vocabulary class {class_name!r}")
    digest = sha256(_VOCABULARY_DIGEST_DOMAIN + b"\x00" + class_name.encode("ascii"))
    for spelling in sorted(set(spellings)):
        digest.update(b"\x1f")
        digest.update(spelling.encode("utf-8"))
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class VocabularyClass:
    name: str
    distinct: int
    occurrences: int
    sha256: str

    def __post_init__(self) -> None:
        if self.name not in VOCABULARY_CLASSES:
            raise MethodVocabularyError(f"unknown vocabulary class {self.name!r}")
        for label in ("distinct", "occurrences"):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise MethodVocabularyError(f"{label} must be a non-negative integer")
        if not _SHA256.fullmatch(self.sha256):
            raise MethodVocabularyError("class digest is not a sha256 hex digest")

    def report(self) -> dict[str, object]:
        return {
            "distinct": self.distinct,
            "occurrences": self.occurrences,
            "sha256": self.sha256,
        }


_LOOP_CONTEXT_DIGEST_DOMAIN = b"simplwin.cfg-loop-context/v1"


def qualifier_tuple_digest(qualifiers: Sequence[str]) -> str:
    digest = sha256(_LOOP_CONTEXT_DIGEST_DOMAIN)
    for name in qualifiers:
        digest.update(b"\x1f")
        digest.update(name.encode("utf-8"))
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class LoopContextProfile:
    statement_count: int
    loop_occurrence_count: int
    qualifier_count: int
    qualifier_tuple_sha256: str
    loop_in_qualifier_uses: int

    def __post_init__(self) -> None:
        for label in (
            "statement_count",
            "loop_occurrence_count",
            "qualifier_count",
            "loop_in_qualifier_uses",
        ):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise MethodVocabularyError(f"{label} must be a non-negative integer")
        if not _SHA256.fullmatch(self.qualifier_tuple_sha256):
            raise MethodVocabularyError(
                "loop context qualifier digest is not a sha256 hex digest"
            )

    def report(self) -> dict[str, object]:
        return {
            "statement_count": self.statement_count,
            "loop_occurrence_count": self.loop_occurrence_count,
            "qualifier_count": self.qualifier_count,
            "qualifier_tuple_sha256": self.qualifier_tuple_sha256,
            "loop_in_qualifier_uses": self.loop_in_qualifier_uses,
        }


def verify_loop_context(observed: LoopContextProfile, expected: LoopContextProfile) -> None:
    if observed.statement_count != expected.statement_count:
        raise MethodVocabularyError("loop context statement count drift")
    if observed.loop_occurrence_count != expected.loop_occurrence_count:
        raise MethodVocabularyError("loop context occurrence count drift")
    if observed.qualifier_count != expected.qualifier_count:
        raise MethodVocabularyError("loop context qualifier count drift")
    if observed.qualifier_tuple_sha256 != expected.qualifier_tuple_sha256:
        raise MethodVocabularyError("loop context qualifier digest drift")
    if observed.loop_in_qualifier_uses != expected.loop_in_qualifier_uses:
        raise MethodVocabularyError("loop context qualifier-use count drift")


@dataclass(frozen=True, slots=True)
class VocabularyProfile:
    classes: Mapping[str, VocabularyClass]
    literal_forms: Mapping[str, int]
    operator_kinds: Mapping[str, int]
    loop_index_uses: int

    def __post_init__(self) -> None:
        classes = dict(self.classes)
        if set(classes) != set(VOCABULARY_CLASSES):
            raise MethodVocabularyError("profile must pin every vocabulary class")
        for name, entry in classes.items():
            if entry.name != name:
                raise MethodVocabularyError("profile class name disagrees with its key")
        object.__setattr__(self, "classes", MappingProxyType(classes))
        forms = dict(self.literal_forms)
        if set(forms) - set(LITERAL_FORMS):
            raise MethodVocabularyError("profile names an unknown literal form")
        object.__setattr__(self, "literal_forms", MappingProxyType(forms))
        kinds = dict(self.operator_kinds)
        if set(kinds) - set(OPERATOR_KINDS):
            raise MethodVocabularyError("profile names an unknown operator kind")
        object.__setattr__(self, "operator_kinds", MappingProxyType(kinds))

    @property
    def token_memberships(self) -> int:
        return sum(entry.distinct for entry in self.classes.values())

    def report(self) -> dict[str, object]:
        return {
            "classes": {
                name: self.classes[name].report()
                for name in VOCABULARY_CLASSES
            },
            "token_memberships": self.token_memberships,
            "literal_forms": dict(sorted(self.literal_forms.items())),
            "operator_kinds": dict(sorted(self.operator_kinds.items())),
            "loop_index_uses": self.loop_index_uses,
        }


class VocabularyCensus:
    def __init__(self) -> None:
        self._spellings: dict[str, set[str]] = {
            name: set() for name in VOCABULARY_CLASSES
        }
        self._occurrences: dict[str, int] = {name: 0 for name in VOCABULARY_CLASSES}
        self._literals: dict[str, int] = {}
        self._operators: dict[str, int] = {}
        self._loop_index_uses = 0
        self._loop_qualifier_tuples: list[tuple[str, ...]] = []

    def record(self, class_name: str, spelling: str) -> None:
        self._spellings[class_name].add(spelling)
        self._occurrences[class_name] += 1

    def record_literal(self, form: str) -> None:
        self._literals[form] = self._literals.get(form, 0) + 1

    def record_operator(self, kind: str) -> None:
        self._operators[kind] = self._operators.get(kind, 0) + 1

    def record_loop_index(self) -> None:
        self._loop_index_uses += 1

    def record_loop_statement(self, qualifiers: tuple[str, ...]) -> None:
        self._loop_qualifier_tuples.append(qualifiers)

    def loop_context_profile(self) -> "LoopContextProfile":
        distinct = set(self._loop_qualifier_tuples)
        if len(distinct) > 1:
            raise MethodVocabularyError(
                "loop-using statements do not share one ordered qualifier context"
            )
        tuple_ = next(iter(distinct), ())
        return LoopContextProfile(
            statement_count=len(self._loop_qualifier_tuples),
            loop_occurrence_count=self._loop_index_uses,
            qualifier_count=len(tuple_),
            qualifier_tuple_sha256=qualifier_tuple_digest(tuple_),
            loop_in_qualifier_uses=0,
        )

    @property
    def loop_index_uses(self) -> int:
        return self._loop_index_uses

    def spellings(self, class_name: str) -> tuple[str, ...]:
        return tuple(sorted(self._spellings[class_name]))

    def distinct_spellings(self) -> int:
        combined: set[str] = set()
        for values in self._spellings.values():
            combined |= values
        return len(combined)

    def profile(self) -> VocabularyProfile:
        return VocabularyProfile(
            classes={
                name: VocabularyClass(
                    name=name,
                    distinct=len(self._spellings[name]),
                    occurrences=self._occurrences[name],
                    sha256=class_digest(name, sorted(self._spellings[name])),
                )
                for name in VOCABULARY_CLASSES
            },
            literal_forms=dict(sorted(self._literals.items())),
            operator_kinds=dict(sorted(self._operators.items())),
            loop_index_uses=self._loop_index_uses,
        )

    def verify(self, expected: VocabularyProfile) -> None:
        observed = self.profile()
        for name in VOCABULARY_CLASSES:
            want = expected.classes[name]
            got = observed.classes[name]
            if got.distinct != want.distinct:
                raise MethodVocabularyError(
                    f"class {name} declares {got.distinct} spellings, expected "
                    f"{want.distinct}"
                )
            if got.occurrences != want.occurrences:
                raise MethodVocabularyError(
                    f"class {name} has {got.occurrences} occurrences, expected "
                    f"{want.occurrences}"
                )
            if got.sha256 != want.sha256:
                raise MethodVocabularyError(f"class {name} vocabulary digest drift")
        if dict(observed.literal_forms) != dict(expected.literal_forms):
            raise MethodVocabularyError("literal-form census drift")
        if dict(observed.operator_kinds) != dict(expected.operator_kinds):
            raise MethodVocabularyError("operator census drift")
        if observed.loop_index_uses != expected.loop_index_uses:
            raise MethodVocabularyError("loop-index use census drift")


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str
    text: str


def _lex(source: str, *, label: str) -> tuple[_Token, ...]:
    tokens: list[_Token] = []
    position = 0
    size = len(source)
    while position < size:
        character = source[position]
        if character in " \t":
            position += 1
            continue
        if len(tokens) >= MAX_EXPRESSION_TOKENS:
            raise MethodLanguageError(f"{label} exceeds {MAX_EXPRESSION_TOKENS} tokens")
        if character == "%":
            match = _IDENTIFIER.match(source, position + 1)
            if match is None:
                raise MethodLanguageError(f"{label} has a loop index with no name")
            if len(match.group()) > MAX_IDENTIFIER_CHARS:
                raise MethodLanguageError(f"{label} has an oversized loop-index name")
            tokens.append(_Token("loop", match.group()))
            position = match.end()
            continue
        match = _HEXADECIMAL.match(source, position)
        if match is not None:
            if len(match.group()) - 2 > MAX_LITERAL_DIGITS:
                raise MethodLanguageError(f"{label} has an oversized hex literal")
            tokens.append(_Token("hex", match.group()))
            position = match.end()
            continue
        match = _DECIMAL.match(source, position)
        if match is not None:
            if len(match.group()) > MAX_LITERAL_DIGITS:
                raise MethodLanguageError(f"{label} has an oversized decimal literal")
            tokens.append(_Token("dec", match.group()))
            position = match.end()
            continue
        match = _IDENTIFIER.match(source, position)
        if match is not None:
            if len(match.group()) > MAX_IDENTIFIER_CHARS:
                raise MethodLanguageError(f"{label} has an oversized identifier")
            tokens.append(_Token("name", match.group()))
            position = match.end()
            continue
        if character in "()":
            tokens.append(_Token(character, character))
            position += 1
            continue
        if character in BINARY_OPERATORS:
            tokens.append(_Token("op", character))
            position += 1
            continue
        raise MethodLanguageError(
            f"{label} contains a character that is not part of the grammar"
        )
    if not tokens:
        raise MethodLanguageError(f"{label} is empty")
    return tuple(tokens)


class _Parser:
    def __init__(
        self,
        tokens: tuple[_Token, ...],
        *,
        label: str,
        limits: CfgLimits,
        census: VocabularyCensus,
        allow_loop: bool = True,
    ) -> None:
        self._tokens = tokens
        self._position = 0
        self._label = label
        self._limits = limits
        self._census = census
        self._depth = 0
        self._allow_loop = allow_loop

    def parse(self) -> Expression:
        value = self._expression()
        if self._position != len(self._tokens):
            raise MethodLanguageError(f"{self._label} has trailing tokens")
        return value

    def _peek(self) -> _Token | None:
        if self._position < len(self._tokens):
            return self._tokens[self._position]
        return None

    def _take(self) -> _Token:
        token = self._peek()
        if token is None:
            raise MethodLanguageError(f"{self._label} ended early")
        self._position += 1
        return token

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > self._limits.max_expression_depth:
            raise MethodLanguageError(
                f"{self._label} exceeds max expression depth "
                f"({self._limits.max_expression_depth})"
            )

    def _expression(self) -> Expression:
        left = self._term()
        while True:
            token = self._peek()
            if token is None or token.kind != "op" or token.text not in "+-":
                return left
            self._position += 1
            self._census.record_operator(f"binary{token.text}")
            left = Binary(operator=token.text, left=left, right=self._term())

    def _term(self) -> Expression:
        left = self._factor()
        while True:
            token = self._peek()
            if token is None or token.kind != "op" or token.text not in "*/":
                return left
            self._position += 1
            self._census.record_operator(f"binary{token.text}")
            left = Binary(operator=token.text, left=left, right=self._factor())

    def _factor(self) -> Expression:
        token = self._peek()
        if token is not None and token.kind == "op":
            if token.text not in UNARY_OPERATORS:
                raise MethodLanguageError(
                    f"{self._label} uses an unsupported unary operator"
                )
            self._position += 1
            self._census.record_operator(f"unary{token.text}")
            return Unary(operator=token.text, operand=self._factor())
        return self._atom()

    def _atom(self) -> Expression:
        token = self._take()
        if token.kind == "dec":
            self._census.record_literal(DECIMAL_FORM)
            return Literal(value=int(token.text, 10), form=DECIMAL_FORM)
        if token.kind == "hex":
            self._census.record_literal(HEXADECIMAL_FORM)
            return Literal(value=int(token.text, 16), form=HEXADECIMAL_FORM)
        if token.kind == "loop":
            if not self._allow_loop:
                raise MethodLanguageError(
                    f"{self._label} uses a loop index where it is not permitted"
                )
            self._census.record_loop_index()
            return LoopIndex(name=token.text)
        if token.kind == "(":
            self._enter()
            inner = self._expression()
            self._expect_close()
            self._depth -= 1
            return Group(inner=inner)
        if token.kind == "name":
            following = self._peek()
            if following is not None and following.kind == "(":
                self._position += 1
                self._enter()
                self._census.record(CALL_HEAD_CLASS, token.text)
                argument = self._expression()
                self._expect_close()
                self._depth -= 1
                return Call(head=token.text, argument=argument)
            self._census.record(BARE_NAME_CLASS, token.text)
            return Name(name=token.text)
        raise MethodLanguageError(f"{self._label} has an unexpected token")

    def _expect_close(self) -> None:
        token = self._peek()
        if token is None:
            raise MethodLanguageError(f"{self._label} has an unbalanced parenthesis")
        if token.kind != ")":
            raise MethodLanguageError(
                f"{self._label} expects a single argument and a closing "
                "parenthesis"
            )
        self._position += 1


def parse_expression(
    source: str,
    *,
    label: str,
    limits: CfgLimits = DEFAULT_CFG_LIMITS,
    census: VocabularyCensus | None = None,
    allow_loop: bool = True,
) -> Expression:
    """Forbid loop indices in qualifier values."""

    tracker = census if census is not None else VocabularyCensus()
    return _Parser(
        _lex(source, label=label),
        label=label,
        limits=limits,
        census=tracker,
        allow_loop=allow_loop,
    ).parse()


def _identifier(text: str, label: str) -> str:
    if not _IDENTIFIER.fullmatch(text):
        raise MethodLanguageError(f"{label} is not an identifier")
    if len(text) > MAX_IDENTIFIER_CHARS:
        raise MethodLanguageError(f"{label} exceeds {MAX_IDENTIFIER_CHARS} characters")
    return text


def parse_statement(
    text: str,
    line: int,
    *,
    limits: CfgLimits = DEFAULT_CFG_LIMITS,
    census: VocabularyCensus,
) -> Statement:
    label = f"statement on line {line}"
    left, separator, right = text.partition("=")
    if not separator:
        raise MethodLanguageError(f"{label} has no '='")
    # CFG permits space around the equals sign while TIO preserves field bytes.
    left = left.strip(" \t")
    right = right.strip(" \t")
    if not left:
        raise MethodLanguageError(f"{label} has an empty left side")

    components = left.split(".")
    if not 1 <= len(components) <= limits.max_left_components:
        raise MethodLanguageError(
            f"{label} has {len(components)} left components, expected 1 to "
            f"{limits.max_left_components}"
        )

    head: list[str] = []
    qualifiers: list[Qualifier] = []
    for index, component in enumerate(components):
        name, colon, argument = component.partition(":")
        name = _identifier(name.strip(" \t"), f"{label} component {index}")
        if not colon:
            if qualifiers:
                raise MethodLanguageError(
                    f"{label} places a plain component after a qualifier"
                )
            head.append(name)
            continue
        if len(qualifiers) >= limits.max_qualifiers:
            raise MethodLanguageError(
                f"{label} exceeds max qualifiers ({limits.max_qualifiers})"
            )
        census.record(QUALIFIER_CLASS, name)
        qualifiers.append(
            Qualifier(
                name=name,
                value=parse_expression(
                    argument.strip(" \t"),
                    label=f"{label} qualifier {index}",
                    limits=limits,
                    census=census,
                    allow_loop=False,
                ),
            )
        )

    if len(head) == 2:
        target: str | None = head[0]
        mode = head[1]
        census.record(TARGET_CLASS, target)
    elif len(head) == 1:
        target = None
        mode = head[0]
    else:
        raise MethodLanguageError(
            f"{label} declares no insertion mode before its qualifiers"
        )
    census.record(MODE_CLASS, mode)

    before = census.loop_index_uses
    value = parse_expression(right, label=f"{label} value", limits=limits, census=census)
    if census.loop_index_uses > before:
        if not qualifiers:
            # A loop index has no binding outside a range qualifier on its own statement.
            raise MethodLanguageError(
                f"{label} uses a loop index with no range qualifier"
            )
        census.record_loop_statement(tuple(qualifier.name for qualifier in qualifiers))
    return Statement(
        target=target,
        mode=mode,
        qualifiers=tuple(qualifiers),
        value=value,
        line=line,
    )


def parse_method(
    block: CfgMethodBlock,
    *,
    limits: CfgLimits = DEFAULT_CFG_LIMITS,
    census: VocabularyCensus,
) -> Method:
    directive: Directive | None = None
    statements: list[Statement] = []
    for position, body_line in enumerate(block.body):
        if "=" not in body_line.text:
            if position != 0:
                raise MethodLanguageError(
                    f"line {body_line.line}: a bare directive may appear only as "
                    "the first body line"
                )
            name = _identifier(
                body_line.text.strip(" \t"), f"directive on line {body_line.line}"
            )
            census.record(DIRECTIVE_CLASS, name)
            directive = Directive(name=name, line=body_line.line)
            continue
        statements.append(
            parse_statement(
                body_line.text, body_line.line, limits=limits, census=census
            )
        )
    return Method(
        index=block.index,
        begin_line=block.begin_line,
        end_line=block.end_line,
        directive=directive,
        statements=tuple(statements),
    )


def expression_depth(expression: Expression) -> int:
    """Grouping-nesting depth: call arguments and parenthesized groups."""

    return expression.depth


def statement_depth(statement: Statement) -> int:
    return max(
        [expression_depth(statement.value)]
        + [expression_depth(qualifier.value) for qualifier in statement.qualifiers]
    )
