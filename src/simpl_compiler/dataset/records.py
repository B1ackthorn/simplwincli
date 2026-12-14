"""Preserve source bytes and repeated fields when reading bounded TIO records."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from typing import Iterator, Mapping

from simpl_compiler.data_errors import DatasetError
from smw_parser.bounded_io import BoundedReadError, read_verified


BEGIN_DELIMITER = b"[BEGIN]"
END_DELIMITER = b"[END]"
DEFAULT_COMMENT_PREFIXES = (b";", b"#", b"//")
SEMANTIC_ENCODING = "cp1252"

# Bucket names no catalog record can declare: an object type starts with a letter.
UNTYPED_OBJECT_TYPE = "<untyped>"
AMBIGUOUS_OBJECT_TYPE = "<ambiguous>"
MAX_OBJECT_TYPES = 256

_INTEGER = re.compile(r"^-?[0-9]+$")
_OBJECT_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_MAX_ERROR_TEXT_CHARS = 120
# No vendor catalog integer is longer; checked on the token before int() sees it.
MAX_INTEGER_DIGITS = 19


class RecordFramingError(DatasetError):
    """The source violated the bracketed record grammar."""


class RecordResourceLimitError(DatasetError):
    """The source exceeded a declared resource ceiling."""


class RecordDecodeError(DatasetError):
    """A semantic view could not be produced from the raw bytes."""


class RecordAccessError(DatasetError):
    """A typed accessor found a missing, repeated, or malformed field."""


def _bounded(text: str, limit: int = _MAX_ERROR_TEXT_CHARS) -> str:
    return text if len(text) <= limit else f"{text[:limit]}..."


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


@dataclass(frozen=True, slots=True)
class RecordLimits:
    max_bytes: int = 192 * 1024 * 1024
    max_physical_lines: int = 8_000_000
    max_line_bytes: int = 65_536
    max_records: int = 1_000_000
    max_fields_per_record: int = 65_536
    max_total_fields: int = 40_000_000
    max_key_bytes: int = 256
    max_distinct_keys: int = 131_072

    def __post_init__(self) -> None:
        for label in (
            "max_bytes",
            "max_physical_lines",
            "max_line_bytes",
            "max_records",
            "max_fields_per_record",
            "max_total_fields",
            "max_key_bytes",
            "max_distinct_keys",
        ):
            _positive(getattr(self, label), label)
        if self.max_fields_per_record > self.max_total_fields:
            raise ValueError(
                "max_fields_per_record must not exceed max_total_fields"
            )


DEFAULT_LIMITS = RecordLimits()


def semantic_text(data: bytes, *, label: str = "value") -> str:
    """Decode one raw field through the strict Windows-1252 semantic view."""

    try:
        return data.decode(SEMANTIC_ENCODING)
    except UnicodeDecodeError as exc:
        raise RecordDecodeError(
            f"{label} is not decodable as {SEMANTIC_ENCODING}"
        ) from exc


def parse_int(
    text: str,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if not _INTEGER.fullmatch(text):
        raise RecordAccessError(f"{label} is not an integer")
    digits = text[1:] if text[0] == "-" else text
    if len(digits) > MAX_INTEGER_DIGITS:
        raise RecordAccessError(f"{label} exceeds {MAX_INTEGER_DIGITS} digits")
    value = int(text)
    if minimum is not None and value < minimum:
        raise RecordAccessError(f"{label} is below {minimum}")
    if maximum is not None and value > maximum:
        raise RecordAccessError(f"{label} is above {maximum}")
    return value


def _semantic_key_bytes(key: str) -> bytes:
    if not isinstance(key, str) or not key:
        raise RecordAccessError("field key must be a non-empty string")
    try:
        encoded = key.encode(SEMANTIC_ENCODING)
    except UnicodeEncodeError as exc:
        raise RecordAccessError(
            f"field key is not representable in {SEMANTIC_ENCODING}"
        ) from exc
    if b"=" in encoded or b"\r" in encoded or b"\n" in encoded:
        raise RecordAccessError("field key contains a framing character")
    return encoded


@dataclass(frozen=True, slots=True)
class RawField:
    key: bytes
    value: bytes
    line: int

    @property
    def key_text(self) -> str:
        return semantic_text(self.key, label=f"field key on line {self.line}")

    @property
    def value_text(self) -> str:
        return semantic_text(self.value, label=f"field value on line {self.line}")


@dataclass(frozen=True, slots=True)
class RawRecord:
    index: int
    begin_line: int
    end_line: int
    fields: tuple[RawField, ...]
    comment_lines: int = 0
    blank_lines: int = 0

    def raw_values(self, key: str) -> tuple[bytes, ...]:
        wanted = _semantic_key_bytes(key)
        return tuple(field.value for field in self.fields if field.key == wanted)

    def raw_first(self, key: str) -> bytes | None:
        wanted = _semantic_key_bytes(key)
        for field in self.fields:
            if field.key == wanted:
                return field.value
        return None

    def has(self, key: str) -> bool:
        return self.raw_first(key) is not None

    def count(self, key: str) -> int:
        wanted = _semantic_key_bytes(key)
        return sum(1 for field in self.fields if field.key == wanted)

    def values(self, key: str) -> tuple[str, ...]:
        return tuple(
            semantic_text(value, label=f"{_bounded(key)} in record {self.index}")
            for value in self.raw_values(key)
        )

    def optional(self, key: str) -> str | None:
        """Refuse repeated keys when the caller requests a single value."""

        found = self.raw_values(key)
        if not found:
            return None
        if len(found) > 1:
            raise RecordAccessError(
                f"record {self.index} repeats field {_bounded(key)}"
            )
        return semantic_text(found[0], label=f"{_bounded(key)} in record {self.index}")

    def required(self, key: str) -> str:
        value = self.optional(key)
        if value is None:
            raise RecordAccessError(
                f"record {self.index} is missing field {_bounded(key)}"
            )
        return value

    def optional_int(
        self,
        key: str,
        *,
        minimum: int | None = None,
        maximum: int | None = None,
    ) -> int | None:
        text = self.optional(key)
        if text is None:
            return None
        return self._as_int(key, text, minimum=minimum, maximum=maximum)

    def _as_int(
        self,
        key: str,
        text: str,
        *,
        minimum: int | None,
        maximum: int | None,
    ) -> int:
        return parse_int(
            text,
            label=f"record {self.index} field {_bounded(key)}",
            minimum=minimum,
            maximum=maximum,
        )

    def keys(self) -> tuple[str, ...]:
        return tuple(field.key_text for field in self.fields)

    def pairs(self) -> tuple[tuple[str, str], ...]:
        return tuple((field.key_text, field.value_text) for field in self.fields)


@dataclass(frozen=True, slots=True)
class RecordDocument:
    records: tuple[RawRecord, ...]
    byte_count: int
    sha256: str
    newline: bytes
    physical_lines: int
    field_count: int
    comment_lines: int
    blank_lines: int
    in_record_comment_lines: int = 0
    in_record_blank_lines: int = 0

    @property
    def line_ending(self) -> str:
        return "crlf" if self.newline == b"\r\n" else "lf"

    def identity(self) -> dict[str, object]:
        """Sanitized structural identity. No paths, keys, or record content."""

        return {
            "sha256": self.sha256,
            "byte_count": self.byte_count,
            "records": len(self.records),
            "fields": self.field_count,
            "physical_lines": self.physical_lines,
            "comment_lines": self.comment_lines,
            "blank_lines": self.blank_lines,
            "in_record_comment_lines": self.in_record_comment_lines,
            "in_record_blank_lines": self.in_record_blank_lines,
            "line_ending": self.line_ending,
        }


def _iter_lines(data: bytes, newline: bytes) -> Iterator[tuple[int, bytes]]:
    position = 0
    number = 0
    size = len(data)
    step = len(newline)
    while position < size:
        end = data.find(newline, position)
        number += 1
        if end < 0:
            yield number, data[position:]
            return
        yield number, data[position:end]
        position = end + step


def _count_physical_lines(data: bytes) -> int:
    """Count bare CR and LF alongside CRLF so mixed endings cannot evade the ceiling."""

    if not data:
        return 0
    count = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    if not data.endswith((b"\r", b"\n")):
        count += 1
    return count


def parse_records(
    data: bytes,
    *,
    limits: RecordLimits = DEFAULT_LIMITS,
    comment_prefixes: tuple[bytes, ...] = DEFAULT_COMMENT_PREFIXES,
) -> RecordDocument:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("record source must be bytes")
    data = bytes(data)
    for prefix in comment_prefixes:
        if not isinstance(prefix, bytes) or not prefix:
            raise ValueError("comment prefixes must be non-empty bytes")
        if prefix.startswith((b"[", b"=")) or b"\r" in prefix or b"\n" in prefix:
            raise ValueError("comment prefix would collide with record framing")
    if len(data) > limits.max_bytes:
        raise RecordResourceLimitError(
            f"source exceeds max bytes ({len(data)} > {limits.max_bytes})"
        )
    if b"\x00" in data:
        raise RecordFramingError("source contains a NUL byte")

    newline = b"\r\n" if b"\r\n" in data else b"\n"
    physical_lines = _count_physical_lines(data)
    if physical_lines > limits.max_physical_lines:
        raise RecordResourceLimitError(
            "source exceeds max physical lines "
            f"({physical_lines} > {limits.max_physical_lines})"
        )

    records: list[RawRecord] = []
    current: list[RawField] | None = None
    begin_line = 0
    field_count = 0
    comment_lines = 0
    blank_lines = 0
    in_record_comment_lines = 0
    in_record_blank_lines = 0
    record_comment_lines = 0
    record_blank_lines = 0
    # Intern keys for this document only so loading successive catalogs cannot grow a global pool.
    key_pool: dict[bytes, bytes] = {}

    for number, line in _iter_lines(data, newline):
        if len(line) > limits.max_line_bytes:
            raise RecordResourceLimitError(
                f"line {number} exceeds max bytes "
                f"({len(line)} > {limits.max_line_bytes})"
            )
        if b"\r" in line or b"\n" in line:
            # A residual CR or LF would silently join two physical records.
            raise RecordFramingError(
                f"line {number} contains an embedded CR or LF that does not "
                "match the document line ending"
            )

        # Only leading ASCII space/tab is indentation; nothing after a delimiter or key is stripped.
        content = line.lstrip(b" \t")

        if current is None:
            if not content:
                blank_lines += 1
                continue
            if content == BEGIN_DELIMITER:
                if len(records) >= limits.max_records:
                    raise RecordResourceLimitError(
                        f"source exceeds max records ({limits.max_records})"
                    )
                current = []
                begin_line = number
                record_comment_lines = 0
                record_blank_lines = 0
                continue
            if content == END_DELIMITER:
                raise RecordFramingError(f"line {number}: [END] without [BEGIN]")
            if content.startswith(comment_prefixes):
                comment_lines += 1
                continue
            # Diagnostics may name the physical line number but must omit licensed catalog text.
            raise RecordFramingError(
                f"line {number}: content outside any record"
            )

        if not content:
            # Blank lines count toward record layout without ending the record.
            blank_lines += 1
            in_record_blank_lines += 1
            record_blank_lines += 1
            continue
        if content == BEGIN_DELIMITER:
            raise RecordFramingError(
                f"line {number}: nested [BEGIN] before the record opened on "
                f"line {begin_line} closed"
            )
        if content == END_DELIMITER:
            records.append(
                RawRecord(
                    index=len(records),
                    begin_line=begin_line,
                    end_line=number,
                    fields=tuple(current),
                    comment_lines=record_comment_lines,
                    blank_lines=record_blank_lines,
                )
            )
            current = None
            continue
        if content.startswith(comment_prefixes):
            # Recognize comments before splitting fields because a comment can contain an equals sign.
            comment_lines += 1
            in_record_comment_lines += 1
            record_comment_lines += 1
            continue

        if field_count >= limits.max_total_fields:
            raise RecordResourceLimitError(
                f"source exceeds max total fields ({limits.max_total_fields})"
            )
        if len(current) >= limits.max_fields_per_record:
            raise RecordResourceLimitError(
                f"record opened on line {begin_line} exceeds max fields "
                f"({limits.max_fields_per_record})"
            )

        key, separator, value = content.partition(b"=")
        if not separator:
            raise RecordFramingError(f"line {number}: malformed field (no '=')")
        if not key:
            raise RecordFramingError(f"line {number}: malformed field (empty key)")
        if len(key) > limits.max_key_bytes:
            raise RecordResourceLimitError(
                f"line {number}: field key exceeds max bytes "
                f"({len(key)} > {limits.max_key_bytes})"
            )
        if b"[" in key or b"]" in key:
            raise RecordFramingError(
                f"line {number}: field key contains a framing bracket"
            )
        pooled = key_pool.get(key)
        if pooled is None:
            if len(key_pool) >= limits.max_distinct_keys:
                raise RecordResourceLimitError(
                    f"source exceeds max distinct keys ({limits.max_distinct_keys})"
                )
            key_pool[key] = pooled = key
        current.append(RawField(key=pooled, value=value, line=number))
        field_count += 1

    if current is not None:
        raise RecordFramingError(
            f"end of source with the record opened on line {begin_line} unclosed"
        )

    return RecordDocument(
        records=tuple(records),
        byte_count=len(data),
        sha256=sha256(data).hexdigest(),
        newline=newline,
        physical_lines=physical_lines,
        field_count=field_count,
        comment_lines=comment_lines,
        blank_lines=blank_lines,
        in_record_comment_lines=in_record_comment_lines,
        in_record_blank_lines=in_record_blank_lines,
    )


def read_record_file(
    path: str | Path,
    *,
    expected_bytes: int,
    expected_sha256: str,
    limits: RecordLimits = DEFAULT_LIMITS,
    comment_prefixes: tuple[bytes, ...] = DEFAULT_COMMENT_PREFIXES,
) -> RecordDocument:
    target = Path(path)
    try:
        info = os.lstat(target)
    except OSError as exc:
        raise DatasetError(f"dataset source is unreadable: {exc.strerror}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise DatasetError("dataset source must be a regular non-symlink file")
    if expected_bytes > limits.max_bytes:
        raise RecordResourceLimitError(
            f"declared size exceeds max bytes ({expected_bytes} > {limits.max_bytes})"
        )
    try:
        data = read_verified(
            target,
            expected_bytes=expected_bytes,
            expected_sha256=expected_sha256,
            maximum=limits.max_bytes,
        )
    except BoundedReadError as exc:
        raise DatasetError(f"dataset source failed verification: {exc}") from exc
    except OSError as exc:
        # Report only the OS reason, never the path: the file may have changed since the lstat check.
        raise DatasetError(f"dataset source is unreadable: {exc.strerror}") from exc
    return parse_records(data, limits=limits, comment_prefixes=comment_prefixes)


def valid_object_type(value: str) -> bool:
    return _OBJECT_TYPE.fullmatch(value) is not None


def object_type_counts(
    document: RecordDocument,
    *,
    object_type_key: str = "ObjTp",
    limit: int = MAX_OBJECT_TYPES,
) -> Mapping[str, int]:
    _positive(limit, "limit")
    counts: dict[str, int] = {}
    untyped = 0
    for record in document.records:
        value = record.optional(object_type_key)
        if value is None:
            untyped += 1
            continue
        if not valid_object_type(value):
            raise RecordAccessError(
                f"record {record.index} declares a non-token object type"
            )
        if value not in counts and len(counts) >= limit:
            raise RecordResourceLimitError(
                f"source declares more than {limit} distinct object types"
            )
        counts[value] = counts.get(value, 0) + 1
    if untyped:
        counts[UNTYPED_OBJECT_TYPE] = untyped
    return dict(sorted(counts.items()))
