"""In the CFG dialect bracketed tokens introduce sections or frame methods, unlike TIO records."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Mapping

from .records import DatasetError, SEMANTIC_ENCODING, _count_physical_lines, _iter_lines, _positive


BEGIN_TOKEN = "BEGIN"
END_TOKEN = "END"
CFG_COMMENT_PREFIX = ";"
# Only ';' starts a CFG comment; '#' and '//' are ordinary content here, unlike in TIO.
CFG_COMMENT_PREFIXES = (CFG_COMMENT_PREFIX,)

DOC_ANOMALY_BANNER = "bracket-banner"
DOC_ANOMALY_FREE_TEXT = "free-text"
DOC_ANOMALY_KINDS = frozenset({DOC_ANOMALY_BANNER, DOC_ANOMALY_FREE_TEXT})
_ANOMALY_DIGEST_DOMAIN = b"simplwin.cfg-doc-anomaly/v1"

_SECTION_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
_FIELD_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class CfgError(DatasetError):
    """Base error for the CFG dialect."""


class CfgFramingError(CfgError):
    """The source violated the CFG section/method grammar."""


class CfgResourceLimitError(CfgError):
    """The source exceeded a declared CFG resource ceiling."""


class CfgDecodeError(CfgError):
    """A CFG semantic view could not be produced from the raw bytes."""


@dataclass(frozen=True, slots=True)
class CfgLimits:
    max_bytes: int = 1_048_576
    max_physical_lines: int = 32_768
    max_line_bytes: int = 256
    max_methods: int = 2_048
    max_statements_per_method: int = 128
    max_statements: int = 32_768
    max_sections: int = 16
    max_fields_per_section: int = 512
    max_expression_depth: int = 2
    max_qualifiers: int = 4
    max_left_components: int = 4

    def __post_init__(self) -> None:
        for label in (
            "max_bytes",
            "max_physical_lines",
            "max_line_bytes",
            "max_methods",
            "max_statements_per_method",
            "max_statements",
            "max_sections",
            "max_fields_per_section",
            "max_expression_depth",
            "max_qualifiers",
            "max_left_components",
        ):
            _positive(getattr(self, label), label)
        if self.max_statements_per_method > self.max_statements:
            raise ValueError(
                "max_statements_per_method must not exceed max_statements"
            )
        if self.max_left_components < 2:
            raise ValueError("max_left_components must allow a target and a mode")


DEFAULT_CFG_LIMITS = CfgLimits()


def cfg_text(data: bytes, *, label: str) -> str:
    """Decode CFG bytes through the strict Windows-1252 semantic view."""

    try:
        return data.decode(SEMANTIC_ENCODING)
    except UnicodeDecodeError as exc:
        raise CfgDecodeError(
            f"{label} is not decodable as {SEMANTIC_ENCODING}"
        ) from exc


def anomaly_digest(kind: str, raw_line: bytes) -> str:
    if kind not in DOC_ANOMALY_KINDS:
        raise CfgError(f"unknown documentation anomaly kind {kind!r}")
    return sha256(
        _ANOMALY_DIGEST_DOMAIN
        + b"\x00"
        + kind.encode("ascii")
        + b"\x00"
        + bytes(raw_line)
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class CfgDocumentationEntry:
    kind: str
    sha256: str

    def __post_init__(self) -> None:
        if self.kind not in DOC_ANOMALY_KINDS:
            raise CfgError(f"unknown documentation anomaly kind {self.kind!r}")
        if not _SHA256.fullmatch(self.sha256):
            raise CfgError("documentation anomaly digest is not a sha256 hex digest")


@dataclass(frozen=True, slots=True)
class CfgDocumentationPolicy:
    entries: tuple[CfgDocumentationEntry, ...] = ()

    def __post_init__(self) -> None:
        digests = [entry.sha256 for entry in self.entries]
        if len(set(digests)) != len(digests):
            raise CfgError("documentation policy repeats a digest")

    def registered(self, kind: str, digest: str) -> bool:
        return any(
            entry.kind == kind and entry.sha256 == digest for entry in self.entries
        )

    def report(self) -> dict[str, object]:
        return {
            "registered": len(self.entries),
            "kinds": sorted({entry.kind for entry in self.entries}),
        }


STRICT_DOCUMENTATION = CfgDocumentationPolicy()


@dataclass(frozen=True, slots=True)
class CfgField:
    """Split at the first equals sign so later ones remain part of the value."""

    key: str
    value: str
    line: int


@dataclass(frozen=True, slots=True)
class CfgSection:
    name: str
    line: int
    fields: tuple[CfgField, ...]

    def values(self, key: str) -> tuple[str, ...]:
        return tuple(field.value for field in self.fields if field.key == key)

    def optional(self, key: str) -> str | None:
        found = self.values(key)
        if not found:
            return None
        if len(found) > 1:
            raise CfgError(f"section {self.name} repeats field {key}")
        return found[0]

    def keys(self) -> tuple[str, ...]:
        return tuple(field.key for field in self.fields)


@dataclass(frozen=True, slots=True)
class CfgBodyLine:
    text: str
    line: int


@dataclass(frozen=True, slots=True)
class CfgMethodBlock:
    index: int
    begin_line: int
    end_line: int
    body: tuple[CfgBodyLine, ...]
    comment_lines: int = 0
    blank_lines: int = 0

    @property
    def empty(self) -> bool:
        return not self.body


@dataclass(frozen=True, slots=True)
class CfgAnomaly:
    kind: str
    line: int
    sha256: str


@dataclass(frozen=True, slots=True)
class CfgDocument:
    sections: tuple[CfgSection, ...]
    methods: tuple[CfgMethodBlock, ...]
    anomalies: tuple[CfgAnomaly, ...]
    byte_count: int
    sha256: str
    newline: bytes
    physical_lines: int
    comment_lines: int
    blank_lines: int
    body_lines: int
    statement_lines: int
    directive_lines: int
    field_count: int
    final_newline: bool

    @property
    def line_ending(self) -> str:
        return "crlf" if self.newline == b"\r\n" else "lf"

    def section(self, name: str) -> CfgSection:
        found = [section for section in self.sections if section.name == name]
        if not found:
            raise CfgError(f"document declares no section {name!r}")
        if len(found) > 1:
            raise CfgError(f"document declares section {name!r} more than once")
        return found[0]

    def identity(self) -> dict[str, object]:
        """Sanitized structural identity: counts, digests, never content."""

        return {
            "sha256": self.sha256,
            "byte_count": self.byte_count,
            "line_ending": self.line_ending,
            "final_newline": self.final_newline,
            "physical_lines": self.physical_lines,
            "sections": len(self.sections),
            "section_fields": self.field_count,
            "methods": len(self.methods),
            "body_lines": self.body_lines,
            "statement_lines": self.statement_lines,
            "directive_lines": self.directive_lines,
            "empty_methods": sum(1 for method in self.methods if method.empty),
            "comment_lines": self.comment_lines,
            "blank_lines": self.blank_lines,
            "documentation_anomalies": len(self.anomalies),
        }


def _bracket_token(text: str) -> str | None:
    if len(text) >= 2 and text[0] == "[" and text[-1] == "]":
        return text[1:-1]
    return None


def _check_whitespace(text: str, number: int) -> None:
    """Only ASCII spaces and tabs delimit tokens in this dialect."""

    for character in text:
        if character in " \t":
            continue
        if character.isspace() or ord(character) < 32:
            raise CfgFramingError(
                f"line {number} contains a whitespace character that is not "
                "ASCII space or tab"
            )


def parse_cfg(
    data: bytes,
    *,
    limits: CfgLimits = DEFAULT_CFG_LIMITS,
    documentation: CfgDocumentationPolicy = STRICT_DOCUMENTATION,
) -> CfgDocument:
    """Accept a final unterminated physical line while enforcing method and section framing."""

    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("cfg source must be bytes")
    data = bytes(data)
    if len(data) > limits.max_bytes:
        raise CfgResourceLimitError(
            f"source exceeds max bytes ({len(data)} > {limits.max_bytes})"
        )
    if b"\x00" in data:
        raise CfgFramingError("source contains a NUL byte")

    newline = b"\r\n" if b"\r\n" in data else b"\n"
    physical_lines = _count_physical_lines(data)
    if physical_lines > limits.max_physical_lines:
        raise CfgResourceLimitError(
            "source exceeds max physical lines "
            f"({physical_lines} > {limits.max_physical_lines})"
        )

    sections: list[CfgSection] = []
    anomalies: list[CfgAnomaly] = []
    methods: list[CfgMethodBlock] = []
    open_section: str | None = None
    open_section_line = 0
    open_fields: list[CfgField] = []
    body: list[CfgBodyLine] | None = None
    begin_line = 0
    comment_lines = 0
    blank_lines = 0
    method_comments = 0
    method_blanks = 0
    body_lines = 0
    statement_lines = 0
    directive_lines = 0
    field_count = 0

    def close_section() -> None:
        nonlocal open_section, open_fields
        if open_section is not None:
            sections.append(
                CfgSection(
                    name=open_section,
                    line=open_section_line,
                    fields=tuple(open_fields),
                )
            )
        open_section = None
        open_fields = []

    for number, raw in _iter_lines(data, newline):
        if len(raw) > limits.max_line_bytes:
            raise CfgResourceLimitError(
                f"line {number} exceeds max bytes "
                f"({len(raw)} > {limits.max_line_bytes})"
            )
        if b"\r" in raw or b"\n" in raw:
            raise CfgFramingError(
                f"line {number} contains an embedded CR or LF that does not "
                "match the document line ending"
            )
        text = cfg_text(raw, label=f"line {number}")
        _check_whitespace(text, number)
        stripped = text.strip(" \t")

        if not stripped:
            blank_lines += 1
            if body is not None:
                method_blanks += 1
            continue
        if stripped.startswith(CFG_COMMENT_PREFIX):
            # A comment can contain an equals sign.
            comment_lines += 1
            if body is not None:
                method_comments += 1
            continue

        token = _bracket_token(stripped)
        if token == BEGIN_TOKEN:
            if body is not None:
                raise CfgFramingError(
                    f"line {number}: nested [BEGIN] before the method opened on "
                    f"line {begin_line} closed"
                )
            if len(methods) >= limits.max_methods:
                raise CfgResourceLimitError(
                    f"source exceeds max methods ({limits.max_methods})"
                )
            close_section()
            body = []
            begin_line = number
            method_comments = 0
            method_blanks = 0
            continue
        if token == END_TOKEN:
            if body is None:
                raise CfgFramingError(f"line {number}: [END] without [BEGIN]")
            methods.append(
                CfgMethodBlock(
                    index=len(methods),
                    begin_line=begin_line,
                    end_line=number,
                    body=tuple(body),
                    comment_lines=method_comments,
                    blank_lines=method_blanks,
                )
            )
            body = None
            continue
        if token is not None and body is not None:
            raise CfgFramingError(
                f"line {number}: section inside the method opened on line "
                f"{begin_line}"
            )

        if body is not None:
            if len(body) >= limits.max_statements_per_method:
                raise CfgResourceLimitError(
                    f"method opened on line {begin_line} exceeds max statements "
                    f"({limits.max_statements_per_method})"
                )
            # The first bare directive consumes a body line but no statement budget.
            if "=" in stripped:
                if statement_lines >= limits.max_statements:
                    raise CfgResourceLimitError(
                        f"source exceeds max statements ({limits.max_statements})"
                    )
                statement_lines += 1
            else:
                if directive_lines >= limits.max_methods:
                    raise CfgResourceLimitError(
                        f"source exceeds max directives ({limits.max_methods})"
                    )
                directive_lines += 1
            body.append(CfgBodyLine(text=stripped, line=number))
            body_lines += 1
            continue

        # A registered documentation line can resemble a section or assignment.
        banner_digest = anomaly_digest(DOC_ANOMALY_BANNER, raw)
        freetext_digest = anomaly_digest(DOC_ANOMALY_FREE_TEXT, raw)
        banner_hit = documentation.registered(DOC_ANOMALY_BANNER, banner_digest)
        freetext_hit = documentation.registered(DOC_ANOMALY_FREE_TEXT, freetext_digest)
        if banner_hit and freetext_hit:
            raise CfgFramingError(
                f"line {number}: registered documentation anomaly matches "
                "more than one kind"
            )

        if banner_hit:
            if token is None:
                raise CfgFramingError(
                    f"line {number}: registered banner anomaly has the wrong shape"
                )
            anomalies.append(
                CfgAnomaly(
                    kind=DOC_ANOMALY_BANNER, line=number, sha256=banner_digest
                )
            )
            continue

        if freetext_hit:
            if token is not None:
                raise CfgFramingError(
                    f"line {number}: registered free-text anomaly has the wrong shape"
                )
            anomalies.append(
                CfgAnomaly(
                    kind=DOC_ANOMALY_FREE_TEXT, line=number, sha256=freetext_digest
                )
            )
            continue

        if token is not None:
            if _SECTION_NAME.fullmatch(token):
                if len(sections) + (open_section is not None) >= limits.max_sections:
                    raise CfgResourceLimitError(
                        f"source exceeds max sections ({limits.max_sections})"
                    )
                close_section()
                open_section = token
                open_section_line = number
                continue
            raise CfgFramingError(
                f"line {number}: bracket token is neither a method "
                "delimiter, a section name, nor a registered documentation "
                "anomaly"
            )

        key, separator, value = stripped.partition("=")
        key = key.strip(" \t")
        if separator and _FIELD_KEY.fullmatch(key):
            if open_section is None:
                raise CfgFramingError(
                    f"line {number}: field outside any section"
                )
            if len(open_fields) >= limits.max_fields_per_section:
                raise CfgResourceLimitError(
                    f"section {open_section} exceeds max fields "
                    f"({limits.max_fields_per_section})"
                )
            open_fields.append(
                CfgField(key=key, value=value.strip(" \t"), line=number)
            )
            field_count += 1
            continue

        # Omit the source line from diagnostics because it can contain licensed text.
        raise CfgFramingError(
            f"line {number}: content is neither a field nor a registered "
            "documentation anomaly"
        )

    if body is not None:
        raise CfgFramingError(
            f"end of source with the method opened on line {begin_line} unclosed"
        )
    close_section()

    return CfgDocument(
        sections=tuple(sections),
        methods=tuple(methods),
        anomalies=tuple(anomalies),
        byte_count=len(data),
        sha256=sha256(data).hexdigest(),
        newline=newline,
        physical_lines=physical_lines,
        comment_lines=comment_lines,
        blank_lines=blank_lines,
        body_lines=body_lines,
        statement_lines=statement_lines,
        directive_lines=directive_lines,
        field_count=field_count,
        final_newline=data.endswith(newline),
    )


def documentation_report(
    documents: Mapping[str, CfgDocument],
) -> dict[str, object]:
    entries: list[str] = []
    kinds: dict[str, int] = {}
    for role in sorted(documents):
        for anomaly in documents[role].anomalies:
            entries.append(f"{role}\x1f{anomaly.kind}\x1f{anomaly.sha256}")
            kinds[anomaly.kind] = kinds.get(anomaly.kind, 0) + 1
    digest = sha256()
    for entry in sorted(entries):
        digest.update(entry.encode("utf-8"))
        digest.update(b"\x1e")
    return {
        "count": len(entries),
        "by_kind": dict(sorted(kinds.items())),
        "sha256": digest.hexdigest(),
    }
