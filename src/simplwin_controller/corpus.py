"""Validate explicitly pinned sources and identify them in reports only by digest."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Mapping, Sequence

from smw_parser.bounded_io import (
    BoundedReadError,
    MAX_SOURCE_BYTES as SHARED_MAX_SOURCE_BYTES,
    read_bounded,
)
from smw_parser.lint_smw import lint
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.pin_names import PinNameResolver
from smw_parser.render_smw import Renderer
from smw_parser.semantic_ir import SemanticProgramIR


PROGRAM_CORPUS_SCHEMA = "simplwin.program-corpus/v1"
PROGRAM_CORPUS_REPORT_SCHEMA = "simplwin.program-corpus-report/v1"

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = SHARED_MAX_SOURCE_BYTES
MAX_RENDER_CHARS = 8 * 1024 * 1024
MAX_TRACE_CHARS = 2 * 1024 * 1024
TRACE_DEPTH = 2
TRACE_MAX_BRANCH = 8

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,191}$")
_RULE = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$")
_COUNT_KEYS = {"raw_blocks", "symbols", "signals", "devices", "ced_controls"}
_SEVERITIES = {"ERROR", "WARN", "INFO"}
_POLICY = {
    "max_source_bytes": MAX_SOURCE_BYTES,
    "render_mode": "outline-ascii",
    "render_max_chars": MAX_RENDER_CHARS,
    "trace_selection": "first-middle-last-handle",
    "trace_direction": "both",
    "trace_depth": TRACE_DEPTH,
    "trace_max_branch": TRACE_MAX_BRANCH,
    "trace_max_chars": MAX_TRACE_CHARS,
}


class ProgramCorpusError(ValueError):
    """The program-corpus contract is invalid."""


def _object(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(
        not isinstance(key, str) for key in value
    ):
        raise ProgramCorpusError(f"{label} must be an object with string keys")
    return value


def _array(value: object, label: str) -> Sequence[object]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ProgramCorpusError(f"{label} must be an array")
    return value


def _exact(value: Mapping[str, Any], keys: set[str], label: str) -> None:
    if set(value) != keys:
        raise ProgramCorpusError(
            f"{label} keys disagree; missing={sorted(keys - set(value))}, "
            f"extra={sorted(set(value) - keys)}"
        )


def _bounded_count(value: object, label: str, *, maximum: int = 100_000_000) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ProgramCorpusError(f"{label} must be an integer from 0 to {maximum}")
    return value


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ProgramCorpusError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _logical_program_path(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 512:
        raise ProgramCorpusError("entry path must be a bounded logical path")
    if "\\" in value or any(character in value for character in "\x00\r\n"):
        raise ProgramCorpusError("entry path must use safe POSIX separators")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ProgramCorpusError("entry path must be relative without traversal")
    if path.suffix.casefold() != ".smw":
        raise ProgramCorpusError("entry path must identify an .smw file")
    return path.as_posix()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


@dataclass(frozen=True)
class CorpusExpectation:
    counts: Mapping[str, int]
    lint_severity: Mapping[str, int]
    lint_rules: Mapping[str, int]
    semantic_ir_sha256: str
    render_sha256: str
    trace_sha256: str
    trace_probes: int

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CorpusExpectation":
        _exact(
            value,
            {
                "counts",
                "lint_severity",
                "lint_rules",
                "semantic_ir_sha256",
                "render_sha256",
                "trace_sha256",
                "trace_probes",
            },
            "entry expected result",
        )
        counts = _object(value.get("counts"), "entry counts")
        severity = _object(value.get("lint_severity"), "lint severity counts")
        rules = _object(value.get("lint_rules"), "lint rule counts")
        _exact(counts, _COUNT_KEYS, "entry counts")
        _exact(severity, _SEVERITIES, "lint severity counts")
        if any(not _RULE.fullmatch(key) for key in rules):
            raise ProgramCorpusError("lint rule names must be bounded identifiers")
        parsed_counts = {
            key: _bounded_count(item, f"count {key}") for key, item in counts.items()
        }
        parsed_severity = {
            key: _bounded_count(item, f"severity {key}")
            for key, item in severity.items()
        }
        parsed_rules = {
            key: _bounded_count(item, f"lint rule {key}") for key, item in rules.items()
        }
        if any(item == 0 for item in parsed_rules.values()):
            raise ProgramCorpusError("lint rule counts must be positive")
        probes = _bounded_count(value.get("trace_probes"), "trace_probes", maximum=3)
        expected_probes = min(3, parsed_counts["signals"])
        if probes != expected_probes:
            raise ProgramCorpusError(
                "trace_probes must equal min(3, the expected signal count)"
            )
        return cls(
            counts=parsed_counts,
            lint_severity=parsed_severity,
            lint_rules=parsed_rules,
            semantic_ir_sha256=_digest(
                value.get("semantic_ir_sha256"), "semantic_ir_sha256"
            ),
            render_sha256=_digest(value.get("render_sha256"), "render_sha256"),
            trace_sha256=_digest(value.get("trace_sha256"), "trace_sha256"),
            trace_probes=probes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "counts": dict(sorted(self.counts.items())),
            "lint_severity": dict(sorted(self.lint_severity.items())),
            "lint_rules": dict(sorted(self.lint_rules.items())),
            "semantic_ir_sha256": self.semantic_ir_sha256,
            "render_sha256": self.render_sha256,
            "trace_sha256": self.trace_sha256,
            "trace_probes": self.trace_probes,
        }


@dataclass(frozen=True)
class CorpusEntry:
    path: str
    sha256: str
    bytes: int
    expected: CorpusExpectation

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CorpusEntry":
        _exact(value, {"path", "sha256", "bytes", "expected"}, "corpus entry")
        byte_count = _bounded_count(value.get("bytes"), "entry bytes", maximum=MAX_SOURCE_BYTES)
        if byte_count == 0:
            raise ProgramCorpusError("entry bytes must be positive")
        return cls(
            path=_logical_program_path(value.get("path")),
            sha256=_digest(value.get("sha256"), "entry sha256"),
            bytes=byte_count,
            expected=CorpusExpectation.from_dict(
                _object(value.get("expected"), "entry expected result")
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "expected": self.expected.to_dict(),
        }


@dataclass(frozen=True)
class ProgramCorpusContract:
    corpus_id: str
    provenance: Mapping[str, str]
    entries: tuple[CorpusEntry, ...]

    def __post_init__(self) -> None:
        if not _IDENTIFIER.fullmatch(self.corpus_id):
            raise ProgramCorpusError("corpus_id must be a bounded lowercase identifier")
        _exact(
            self.provenance,
            {"classification", "usage", "review_boundary"},
            "provenance",
        )
        for key, value in self.provenance.items():
            if (
                not isinstance(value, str)
                or not value
                or len(value) > 256
                or any(character in value for character in "\x00\r\n")
            ):
                raise ProgramCorpusError(f"provenance {key} must be bounded text")
        if not self.entries or len(self.entries) > 10_000:
            raise ProgramCorpusError("entries must contain from 1 to 10000 sources")
        paths = [entry.path.casefold() for entry in self.entries]
        if len(paths) != len(set(paths)):
            raise ProgramCorpusError("entry paths must be case-insensitively unique")
        by_digest: dict[str, CorpusExpectation] = {}
        for entry in self.entries:
            previous = by_digest.setdefault(entry.sha256, entry.expected)
            if previous != entry.expected:
                raise ProgramCorpusError(
                    "entries sharing a digest must share one expected semantic contract"
                )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProgramCorpusContract":
        _exact(
            value,
            {"schema_version", "corpus_id", "provenance", "policy", "entries"},
            "program corpus",
        )
        if value.get("schema_version") != PROGRAM_CORPUS_SCHEMA:
            raise ProgramCorpusError(f"schema_version must be {PROGRAM_CORPUS_SCHEMA}")
        policy = _object(value.get("policy"), "policy")
        _exact(policy, set(_POLICY), "policy")
        if dict(policy) != _POLICY:
            raise ProgramCorpusError("policy must match the bounded v1 operation profile")
        raw_entries = _array(value.get("entries"), "entries")
        return cls(
            corpus_id=str(value.get("corpus_id", "")),
            provenance=dict(_object(value.get("provenance"), "provenance")),
            entries=tuple(
                CorpusEntry.from_dict(_object(item, f"entry {index}"))
                for index, item in enumerate(raw_entries)
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "ProgramCorpusContract":
        document = Path(path).expanduser().absolute()
        if document.is_symlink() or not document.is_file():
            raise ProgramCorpusError(
                "program corpus manifest must be a regular non-symlink file"
            )
        if document.stat().st_size > MAX_MANIFEST_BYTES:
            raise ProgramCorpusError("program corpus manifest exceeds 1 MiB")
        try:
            value = json.loads(
                document.read_text(encoding="utf-8-sig"),
                object_pairs_hook=_unique,
            )
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ProgramCorpusError("program corpus manifest is invalid JSON") from exc
        return cls.from_dict(_object(value, "program corpus"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PROGRAM_CORPUS_SCHEMA,
            "corpus_id": self.corpus_id,
            "provenance": dict(self.provenance),
            "policy": dict(_POLICY),
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @property
    def sha256(self) -> str:
        return sha256(_canonical_json(self.to_dict())).hexdigest()


@dataclass(frozen=True)
class CorpusObjectReport:
    digest: str
    source_count: int
    bytes: int | None
    counts: Mapping[str, int]
    lint_severity: Mapping[str, int]
    lint_rules: Mapping[str, int]
    semantic_ir_sha256: str | None
    render_sha256: str | None
    trace_sha256: str | None
    trace_probes: int
    gates: Mapping[str, bool]
    failure_codes: tuple[str, ...]

    @property
    def success(self) -> bool:
        return bool(self.gates) and all(self.gates.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "source_count": self.source_count,
            "bytes": self.bytes,
            "counts": dict(sorted(self.counts.items())),
            "lint_severity": dict(sorted(self.lint_severity.items())),
            "lint_rules": dict(sorted(self.lint_rules.items())),
            "semantic_ir_sha256": self.semantic_ir_sha256,
            "render_sha256": self.render_sha256,
            "trace_sha256": self.trace_sha256,
            "trace_probes": self.trace_probes,
            "gates": dict(sorted(self.gates.items())),
            "failure_codes": list(self.failure_codes),
            "success": self.success,
        }


@dataclass(frozen=True)
class ProgramCorpusReport:
    corpus_id: str
    corpus_sha256: str
    declared_sources: int
    objects: tuple[CorpusObjectReport, ...]

    @property
    def success(self) -> bool:
        return bool(self.objects) and all(item.success for item in self.objects)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PROGRAM_CORPUS_REPORT_SCHEMA,
            "corpus_id": self.corpus_id,
            "corpus_sha256": self.corpus_sha256,
            "declared_sources": self.declared_sources,
            "unique_objects": len(self.objects),
            "policy": dict(_POLICY),
            "objects": [item.to_dict() for item in self.objects],
            "success": self.success,
        }


def _source_path(root: Path, logical_path: str) -> Path:
    candidate = root
    for part in PurePosixPath(logical_path).parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ProgramCorpusError("corpus source traverses a symlink")
    if not candidate.is_file():
        raise ProgramCorpusError("corpus source is unavailable")
    resolved = candidate.resolve()
    if resolved != root and root not in resolved.parents:
        raise ProgramCorpusError("corpus source escapes source_root")
    return resolved


def _trace_handles(program: Program) -> tuple[int, ...]:
    handles = sorted(program.signals)
    if not handles:
        return ()
    indexes = (0, len(handles) // 2, len(handles) - 1)
    return tuple(dict.fromkeys(handles[index] for index in indexes))


def _render_digest(program: Program) -> tuple[str, bool]:
    def render() -> str:
        renderer = Renderer(
            program,
            ascii=True,
            pin_resolver=PinNameResolver(Path(program.path).parent),
            max_pins=24,
        )
        return "\n".join(renderer.header() + [""] + renderer.outline())

    first = render()
    second = render()
    bounded = len(first) <= MAX_RENDER_CHARS
    return sha256(first.encode("utf-8")).hexdigest(), bounded and first == second


def _trace_digest(program: Program) -> tuple[str, int, bool]:
    def trace() -> bytes:
        renderer = Renderer(
            program,
            pin_resolver=PinNameResolver(Path(program.path).parent),
            max_pins=24,
        )
        records = [
            {
                "handle": handle,
                "text": "\n".join(
                    renderer.trace(
                        handle,
                        direction="both",
                        depth=TRACE_DEPTH,
                        max_branch=TRACE_MAX_BRANCH,
                    )
                ),
            }
            for handle in _trace_handles(program)
        ]
        return _canonical_json(records)

    first = trace()
    second = trace()
    probes = len(_trace_handles(program))
    bounded = len(first.decode("utf-8")) <= MAX_TRACE_CHARS
    return sha256(first).hexdigest(), probes, bounded and first == second


def _validate_object(
    digest: str,
    entries: Sequence[CorpusEntry],
    source_root: Path,
) -> CorpusObjectReport:
    expected = entries[0].expected
    gates = {
        "source_bound": False,
        "strict_parse": False,
        "byte_roundtrip": False,
        "typed_counts": False,
        "canonical_ir": False,
        "deterministic_render": False,
        "lint_contract": False,
        "bounded_trace": False,
    }
    failures: set[str] = set()
    source: bytes | None = None
    source_path: Path | None = None
    for entry in entries:
        try:
            candidate = _source_path(source_root, entry.path)
            data = read_bounded(candidate, maximum=entry.bytes)
        except BoundedReadError:
            failures.add("source_size_mismatch")
            continue
        except (OSError, ProgramCorpusError):
            failures.add("source_unavailable")
            continue
        if len(data) != entry.bytes:
            failures.add("source_size_mismatch")
        if sha256(data).hexdigest() != digest:
            failures.add("source_digest_mismatch")
        if source is None:
            source, source_path = data, candidate
        elif source != data:
            failures.add("duplicate_digest_content_mismatch")
    gates["source_bound"] = not failures and source is not None and source_path is not None

    counts: dict[str, int] = {}
    severity: dict[str, int] = {}
    rules: dict[str, int] = {}
    semantic_ir_digest: str | None = None
    render_digest: str | None = None
    trace_digest: str | None = None
    trace_probes = 0
    if gates["source_bound"] and source is not None and source_path is not None:
        try:
            raw = RawDocument.parse(source_path)
            program = Program.from_raw(raw, str(source_path))
        except (OSError, UnicodeError, ValueError):
            failures.add("strict_parse_failed")
        else:
            gates["strict_parse"] = True
            gates["byte_roundtrip"] = raw.to_bytes() == source
            if not gates["byte_roundtrip"]:
                failures.add("byte_roundtrip_mismatch")

            counts = {
                "raw_blocks": len(raw.blocks),
                "symbols": len(program.symbols),
                "signals": len(program.signals),
                "devices": len(program.devices),
                "ced_controls": len(program.ced_controls),
            }
            gates["typed_counts"] = counts == dict(expected.counts)
            if not gates["typed_counts"]:
                failures.add("typed_count_mismatch")

            try:
                semantic_ir_digest = SemanticProgramIR.from_program(program).model_sha256
            except Exception:
                failures.add("semantic_ir_failed")
            else:
                gates["canonical_ir"] = (
                    semantic_ir_digest == expected.semantic_ir_sha256
                )
                if not gates["canonical_ir"]:
                    failures.add("semantic_ir_contract_mismatch")

            try:
                render_digest, deterministic = _render_digest(program)
            except Exception:
                failures.add("render_failed")
            else:
                gates["deterministic_render"] = (
                    deterministic and render_digest == expected.render_sha256
                )
                if not gates["deterministic_render"]:
                    failures.add("render_contract_mismatch")

            try:
                findings = lint(raw)
                severity_counter = Counter(item.severity for item in findings)
                rule_counter = Counter(item.rule for item in findings)
                severity = {key: severity_counter.get(key, 0) for key in sorted(_SEVERITIES)}
                rules = dict(sorted(rule_counter.items()))
            except Exception:
                failures.add("lint_failed")
            else:
                gates["lint_contract"] = (
                    severity == dict(expected.lint_severity)
                    and rules == dict(expected.lint_rules)
                )
                if not gates["lint_contract"]:
                    failures.add("lint_contract_mismatch")

            try:
                trace_digest, trace_probes, deterministic = _trace_digest(program)
            except Exception:
                failures.add("trace_failed")
            else:
                gates["bounded_trace"] = (
                    deterministic
                    and trace_digest == expected.trace_sha256
                    and trace_probes == expected.trace_probes
                )
                if not gates["bounded_trace"]:
                    failures.add("trace_contract_mismatch")

    return CorpusObjectReport(
        digest=digest,
        source_count=len(entries),
        bytes=len(source) if source is not None else None,
        counts=counts,
        lint_severity=severity,
        lint_rules=rules,
        semantic_ir_sha256=semantic_ir_digest,
        render_sha256=render_digest,
        trace_sha256=trace_digest,
        trace_probes=trace_probes,
        gates=gates,
        failure_codes=tuple(sorted(failures)),
    )


def validate_program_corpus(
    contract: ProgramCorpusContract,
    source_root: str | Path,
) -> ProgramCorpusReport:
    root = Path(source_root).expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise ProgramCorpusError("source_root must be a regular non-symlink directory")
    root = root.resolve()
    grouped: dict[str, list[CorpusEntry]] = {}
    for entry in contract.entries:
        grouped.setdefault(entry.sha256, []).append(entry)
    objects = tuple(
        _validate_object(digest, grouped[digest], root) for digest in sorted(grouped)
    )
    return ProgramCorpusReport(
        corpus_id=contract.corpus_id,
        corpus_sha256=contract.sha256,
        declared_sources=len(contract.entries),
        objects=objects,
    )


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProgramCorpusError(f"duplicate JSON key: {key}")
        result[key] = value
    return result
