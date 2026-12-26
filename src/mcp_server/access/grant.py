"""The scope one MCP credential carries; every dimension is required and nothing widens by default."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .errors import AccessContractError

GRANT_SCHEMA = "simplwin.mcp-access-grant/v1"

READ = "read"
EDIT_BUILD = "edit-build"
BENCH_LIVE = "bench-live"
FIELD_LIVE = "field-live"
OPERATIONS = (READ, EDIT_BUILD, BENCH_LIVE, FIELD_LIVE)

WRITING_OPERATIONS = frozenset({EDIT_BUILD, BENCH_LIVE, FIELD_LIVE})

ANY_CORPUS = "*"

_NAMESPACE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_CORPUS_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
_SUBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9.@_+-]{0,127}")
_AUDIENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,127}")

MAX_CORPUS_ENTRIES = 256
MAX_CORPUS_DEPTH = 32
MAX_TARGETS = 64
MAX_SLOTS_PER_TARGET = 10
MIN_SLOT = 1
MAX_SLOT = 10

_FIELDS = frozenset(
    {
        "schema_version",
        "subject",
        "audience",
        "operations",
        "corpus",
        "targets",
        "output_namespace",
    }
)

_TARGET_FIELDS = frozenset({"host", "slots"})


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AccessContractError(message)


def normalize_corpus_prefix(value: object) -> str:
    _require(isinstance(value, str), "corpus entry must be a string")
    text = str(value).strip()
    if text == ANY_CORPUS:
        return ANY_CORPUS
    text = text.strip("/")
    _require(bool(text), "corpus entry must not be empty")
    segments = text.split("/")
    _require(len(segments) <= MAX_CORPUS_DEPTH, "corpus entry is too deep")
    for segment in segments:
        _require(
            bool(_CORPUS_SEGMENT.fullmatch(segment)),
            f"corpus entry segment is not a normalized relative name: {value!r}",
        )
    return "/".join(segments)


@dataclass(frozen=True)
class TargetGrant:
    host: str
    slots: frozenset[int]
    home_logs: bool = False
    home_log_refresh: bool = False

    def __post_init__(self) -> None:
        _require(
            self.host == "*" or bool(_HOST.fullmatch(self.host)),
            f"target host is not a bounded host label: {self.host!r}",
        )
        _require(type(self.home_logs) is bool, "home_logs must be a boolean")
        _require(type(self.home_log_refresh) is bool, "home_log_refresh must be a boolean")
        _require(not self.home_log_refresh or self.home_logs, "home_log_refresh requires home_logs on the same host")
        _require(not self.home_logs or self.host != "*", "Home logs require an explicit host")
        _require(
            (self.home_logs or len(self.slots) > 0) and len(self.slots) <= MAX_SLOTS_PER_TARGET,
            f"target {self.host!r} must name between one slot and the bounded maximum",
        )
        _require(
            all(
                isinstance(slot, int)
                and not isinstance(slot, bool)
                and MIN_SLOT <= slot <= MAX_SLOT
                for slot in self.slots
            ),
            f"every slot of {self.host!r} must be an integer in "
            f"{MIN_SLOT}..{MAX_SLOT}",
        )

    def to_dict(self) -> dict[str, Any]:
        target = {"host": self.host, "slots": sorted(self.slots)}
        if self.home_logs:
            target["home_logs"] = True
        if self.home_log_refresh:
            target["home_log_refresh"] = True
        return target

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TargetGrant":
        _require(isinstance(value, Mapping), "target must be an object")
        missing = sorted(_TARGET_FIELDS - set(value))
        _require(not missing, f"target is missing required fields: {missing}")
        unexpected = sorted(set(value) - _TARGET_FIELDS - {"home_logs", "home_log_refresh"})
        _require(not unexpected, f"target carries unexpected fields: {unexpected}")
        slots = _int_sequence(value["slots"], "slots")
        _require(len(set(slots)) == len(slots), "target slots must be distinct")
        return cls(host=str(value["host"]).strip(), slots=frozenset(slots), home_logs=value.get("home_logs", False),
                   home_log_refresh=value.get("home_log_refresh", False))


@dataclass(frozen=True)
class AccessGrant:
    subject: str
    audience: str
    operations: frozenset[str]
    corpus: tuple[str, ...]
    targets: tuple[TargetGrant, ...]
    output_namespace: str

    def __post_init__(self) -> None:
        _require(
            bool(_SUBJECT.fullmatch(self.subject)),
            "subject must be a bounded identity label",
        )
        _require(
            bool(_AUDIENCE.fullmatch(self.audience)),
            "audience must be a bounded audience label",
        )
        _require(
            bool(self.operations) and self.operations <= frozenset(OPERATIONS),
            f"operations must be a non-empty subset of {OPERATIONS}",
        )
        _require(
            0 < len(self.corpus) <= MAX_CORPUS_ENTRIES,
            "corpus must name between one entry and the bounded maximum",
        )
        _require(
            len(set(self.corpus)) == len(self.corpus),
            "corpus entries must be distinct",
        )
        _require(
            ANY_CORPUS not in self.corpus or len(self.corpus) == 1,
            "an owner-wide corpus grant must stand alone",
        )
        _require(len(self.targets) <= MAX_TARGETS, "too many targets")
        hosts = [target.host for target in self.targets]
        _require(len(set(hosts)) == len(hosts), "targets must name distinct hosts")
        _require(
            bool(_NAMESPACE.fullmatch(self.output_namespace)),
            "output_namespace must be a bounded lowercase identifier",
        )
        if self.operations & {BENCH_LIVE, FIELD_LIVE}:
            _require(
                bool(self.targets), "a live grant must name at least one target"
            )
        if any(target.home_logs for target in self.targets):
            _require(FIELD_LIVE in self.operations, "Home logs require field-live")
        if any(target.host == "*" for target in self.targets):
            _require(FIELD_LIVE in self.operations and BENCH_LIVE not in self.operations,
                     "wildcard targets require field-live without deployment authority")

    @property
    def owner_wide_corpus(self) -> bool:
        return self.corpus == (ANY_CORPUS,)

    def permits_operation(self, operation: str) -> bool:
        return operation in self.operations

    def permits_corpus(self, relative_posix: str) -> bool:
        if self.owner_wide_corpus:
            return True
        candidate = str(relative_posix).strip("/")
        if not candidate:
            return False
        for prefix in self.corpus:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return True
        return False

    def slots_for(self, host: str) -> frozenset[int]:
        wanted = str(host).strip()
        for target in self.targets:
            if target.host == wanted or target.host == "*":
                return target.slots
        return frozenset()

    def permits_home_logs(self, host: str, *, refresh: bool = False) -> bool:
        return any(target.host == host and target.home_logs and (not refresh or target.home_log_refresh)
                   for target in self.targets)

    def permits_target(self, host: str) -> bool:
        return bool(self.slots_for(host))

    def permits_slot(self, host: str, slot: object) -> bool:
        if isinstance(slot, bool) or not isinstance(slot, int):
            return False
        return slot in self.slots_for(host)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": GRANT_SCHEMA,
            "subject": self.subject,
            "audience": self.audience,
            "operations": sorted(self.operations),
            "corpus": list(self.corpus),
            "targets": [target.to_dict() for target in self.targets],
            "output_namespace": self.output_namespace,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AccessGrant":
        _require(isinstance(value, Mapping), "grant must be an object")
        keys = set(value)
        missing = sorted(_FIELDS - keys)
        _require(not missing, f"grant is missing required fields: {missing}")
        unexpected = sorted(keys - _FIELDS)
        _require(not unexpected, f"grant carries unexpected fields: {unexpected}")
        _require(
            value["schema_version"] == GRANT_SCHEMA,
            f"grant schema must be {GRANT_SCHEMA}",
        )
        return cls(
            subject=str(value["subject"]),
            audience=str(value["audience"]),
            operations=frozenset(_string_tuple(value["operations"], "operations")),
            corpus=tuple(
                normalize_corpus_prefix(entry)
                for entry in _sequence(value["corpus"], "corpus")
            ),
            targets=tuple(
                TargetGrant.from_dict(entry)
                for entry in _sequence(value["targets"], "targets")
            ),
            output_namespace=str(value["output_namespace"]),
        )


def _sequence(value: object, label: str) -> list[Any]:
    _require(
        isinstance(value, (list, tuple)) and not isinstance(value, (str, bytes)),
        f"{label} must be a list",
    )
    return list(value)  # type: ignore[arg-type]


def _string_tuple(value: object, label: str) -> tuple[str, ...]:
    return tuple(str(entry) for entry in _sequence(value, label))


def _int_sequence(value: object, label: str) -> list[int]:
    out: list[int] = []
    for entry in _sequence(value, label):
        _require(
            isinstance(entry, int) and not isinstance(entry, bool),
            f"{label} must contain integers",
        )
        out.append(int(entry))
    return out


def build_grant(
    *,
    subject: str,
    audience: str,
    operations: Iterable[str],
    corpus: Iterable[str],
    targets: Iterable[Mapping[str, Any]] = (),
    output_namespace: str,
) -> AccessGrant:
    return AccessGrant(
        subject=str(subject).strip(),
        audience=str(audience).strip(),
        operations=frozenset(str(item).strip() for item in operations),
        corpus=tuple(normalize_corpus_prefix(item) for item in corpus),
        targets=tuple(TargetGrant.from_dict(item) for item in targets),
        output_namespace=str(output_namespace).strip(),
    )
