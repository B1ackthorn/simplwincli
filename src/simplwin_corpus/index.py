from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from smw_parser.bounded_io import BoundedReadError, MAX_SOURCE_BYTES, read_bounded
from smw_parser.parse_smw import Program, RawDocument

CORPUS_INDEX_SCHEMA = "simplwin.corpus-index/v1"

MODULE_SMC = 155

MAX_FILES_SCANNED = 20_000
MAX_INDEX_OBJECTS = 4_000
MAX_PATHS_PER_OBJECT = 32
MAX_OCCURRENCE_NAMES = 512


class CorpusIndexError(ValueError):
    """The corpus index contract, or a scan of it, is invalid."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _bounded_counter(counter: Counter, *, maximum: int) -> dict[str, int]:
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    return {key: value for key, value in items[:maximum]}


def _device_key(dvc: str | None, name: str) -> str:
    return f"{dvc or ''}|{name}"


@dataclass(frozen=True)
class CorpusObjectSummary:
    digest: str
    bytes: int
    paths: tuple[str, ...]
    paths_truncated: bool
    smc_counts: Mapping[str, int]
    module_occurrences: Mapping[str, int]
    device_occurrences: Mapping[str, int]
    parse_ok: bool
    failure: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "bytes": self.bytes,
            "paths": list(self.paths),
            "paths_truncated": self.paths_truncated,
            "smc_counts": dict(sorted(self.smc_counts.items())),
            "module_occurrences": dict(sorted(self.module_occurrences.items())),
            "device_occurrences": dict(sorted(self.device_occurrences.items())),
            "parse_ok": self.parse_ok,
            "failure": self.failure,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CorpusObjectSummary":
        return cls(
            digest=str(value["digest"]),
            bytes=int(value["bytes"]),
            paths=tuple(str(item) for item in value["paths"]),
            paths_truncated=bool(value["paths_truncated"]),
            smc_counts=dict(value["smc_counts"]),
            module_occurrences=dict(value["module_occurrences"]),
            device_occurrences=dict(value["device_occurrences"]),
            parse_ok=bool(value["parse_ok"]),
            failure=value.get("failure"),
        )

    def _identity_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "bytes": self.bytes,
            "smc_counts": dict(sorted(self.smc_counts.items())),
            "module_occurrences": dict(sorted(self.module_occurrences.items())),
            "device_occurrences": dict(sorted(self.device_occurrences.items())),
            "parse_ok": self.parse_ok,
            "failure": self.failure,
        }


@dataclass(frozen=True)
class CorpusIndex:
    index_id: str
    objects: tuple[CorpusObjectSummary, ...]

    @property
    def sha256(self) -> str:
        identity = {
            "schema_version": CORPUS_INDEX_SCHEMA,
            "index_id": self.index_id,
            "objects": [item._identity_dict() for item in self.objects],
        }
        return sha256(_canonical_json(identity)).hexdigest()

    def by_digest(self) -> dict[str, CorpusObjectSummary]:
        return {item.digest: item for item in self.objects}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CORPUS_INDEX_SCHEMA,
            "index_id": self.index_id,
            "object_count": len(self.objects),
            "objects": [item.to_dict() for item in sorted(self.objects, key=lambda o: o.digest)],
        }

    def report(self) -> dict[str, Any]:
        """A portable summary: counts and digests only, never a path."""

        parsed = sum(1 for item in self.objects if item.parse_ok)
        return {
            "schema_version": CORPUS_INDEX_SCHEMA,
            "index_id": self.index_id,
            "index_sha256": self.sha256,
            "object_count": len(self.objects),
            "parsed_object_count": parsed,
            "unparsed_object_count": len(self.objects) - parsed,
            "digests": sorted(item.digest for item in self.objects),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CorpusIndex":
        if value.get("schema_version") != CORPUS_INDEX_SCHEMA:
            raise CorpusIndexError(f"schema_version must be {CORPUS_INDEX_SCHEMA}")
        objects = value.get("objects")
        if not isinstance(objects, list):
            raise CorpusIndexError("objects must be an array")
        return cls(
            index_id=str(value.get("index_id", "")),
            objects=tuple(CorpusObjectSummary.from_dict(item) for item in objects),
        )

    @classmethod
    def load(cls, path: str | Path) -> "CorpusIndex":
        document = Path(path).expanduser().absolute()
        if document.is_symlink() or not document.is_file():
            raise CorpusIndexError("corpus index must be a regular non-symlink file")
        try:
            value = json.loads(document.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise CorpusIndexError("corpus index is invalid JSON") from exc
        if not isinstance(value, dict):
            raise CorpusIndexError("corpus index must be a JSON object")
        return cls.from_dict(value)

    def save(self, path: str | Path) -> Path:
        destination = Path(path).expanduser().absolute()
        if destination.is_symlink():
            raise CorpusIndexError("refusing to write a corpus index through a symlink")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return destination


def _scan_root(root: Path) -> list[Path]:
    if root.is_symlink() or not root.is_dir():
        raise CorpusIndexError(f"corpus root must be a regular non-symlink directory: {root}")
    found: list[Path] = []
    for candidate in root.rglob("*"):
        if candidate.suffix.casefold() != ".smw":
            continue
        if candidate.is_symlink() or not candidate.is_file():
            continue
        found.append(candidate)
    return found


def _relative_path(root: Path, source: Path) -> str:
    try:
        return source.resolve().relative_to(root).as_posix()
    except ValueError:
        return source.name


def _summarize(source: Path) -> CorpusObjectSummary | None:
    try:
        data = read_bounded(source, maximum=MAX_SOURCE_BYTES)
    except (BoundedReadError, OSError):
        return None
    digest = sha256(data).hexdigest()

    try:
        raw = RawDocument.parse(source)
        program = Program.from_raw(raw, str(source))
    except (OSError, UnicodeError, ValueError) as exc:
        return CorpusObjectSummary(
            digest=digest,
            bytes=len(data),
            paths=(),
            paths_truncated=False,
            smc_counts={},
            module_occurrences={},
            device_occurrences={},
            parse_ok=False,
            failure=f"strict_parse_failed: {type(exc).__name__}",
        )

    smc_counter: Counter[str] = Counter()
    module_counter: Counter[str] = Counter()
    for symbol in program.symbols.values():
        smc_counter[str(symbol.smc)] += 1
        if symbol.smc == MODULE_SMC and symbol.name:
            module_counter[symbol.name] += 1
    device_counter: Counter[str] = Counter(
        _device_key(device.dvc, device.name) for device in program.devices.values()
    )
    return CorpusObjectSummary(
        digest=digest,
        bytes=len(data),
        paths=(),
        paths_truncated=False,
        smc_counts=_bounded_counter(smc_counter, maximum=MAX_OCCURRENCE_NAMES),
        module_occurrences=_bounded_counter(module_counter, maximum=MAX_OCCURRENCE_NAMES),
        device_occurrences=_bounded_counter(device_counter, maximum=MAX_OCCURRENCE_NAMES),
        parse_ok=True,
        failure=None,
    )


def build_index(
    roots: Sequence[str | Path],
    *,
    index_id: str,
    merge: CorpusIndex | None = None,
) -> CorpusIndex:
    """Merge paths for identical content and refuse over-limit scans to avoid incomplete counts."""

    if not roots:
        raise CorpusIndexError("at least one corpus root is required")
    resolved_roots = []
    for root in roots:
        candidate = Path(root).expanduser().absolute()
        if candidate.is_symlink():
            raise CorpusIndexError(f"corpus root must not itself be a symlink: {candidate}")
        resolved_roots.append(candidate.resolve())

    known: dict[str, CorpusObjectSummary] = dict(merge.by_digest()) if merge else {}
    paths_by_digest: dict[str, set[str]] = {
        digest: set(summary.paths) for digest, summary in known.items()
    }

    scanned = 0
    for root in resolved_roots:
        for source in sorted(_scan_root(root)):
            scanned += 1
            if scanned > MAX_FILES_SCANNED:
                raise CorpusIndexError(
                    f"corpus root scan exceeds {MAX_FILES_SCANNED} files; "
                    "index a narrower root, or merge multiple indexes incrementally"
                )
            relative = _relative_path(root, source)
            summary = _summarize(source)
            if summary is None:
                continue

            if summary.digest in known:
                paths_by_digest[summary.digest].add(relative)
                continue

            if len(known) >= MAX_INDEX_OBJECTS:
                raise CorpusIndexError(
                    f"corpus index exceeds {MAX_INDEX_OBJECTS} distinct objects; "
                    "build separate indexes per root and merge them incrementally"
                )

            known[summary.digest] = summary
            paths_by_digest.setdefault(summary.digest, set()).add(relative)

    objects = []
    for digest, summary in known.items():
        all_paths = sorted(paths_by_digest.get(digest, set()))
        truncated = len(all_paths) > MAX_PATHS_PER_OBJECT
        objects.append(
            CorpusObjectSummary(
                digest=summary.digest,
                bytes=summary.bytes,
                paths=tuple(all_paths[:MAX_PATHS_PER_OBJECT]),
                paths_truncated=truncated,
                smc_counts=summary.smc_counts,
                module_occurrences=summary.module_occurrences,
                device_occurrences=summary.device_occurrences,
                parse_ok=summary.parse_ok,
                failure=summary.failure,
            )
        )

    return CorpusIndex(index_id=index_id, objects=tuple(sorted(objects, key=lambda o: o.digest)))
