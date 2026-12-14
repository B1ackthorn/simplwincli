"""Transaction declarations bind inputs by digest so callers can supply their paths at run time."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from simplwin_artifact.ide_publication import canonical_build_provider
from simplwin_fsio import windows_cannot_store

TRANSACTION_SCHEMA = "simplwin.processor-transaction/v1"

MAX_DOCUMENT_BYTES = 256 * 1024
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:%_-]{0,254}$")
_NOT_IN_A_FILE_NAME = re.compile(r'[^\x20-\x7e]|[<>:"/\\|?*]')
_BOUNDED_TEXT = re.compile(r"^[^\r\n\x00]{1,256}$")

LIMIT_CAPS = {
    "connect_timeout_ms": 60_000,
    "command_timeout_ms": 120_000,
    "load_timeout_ms": 600_000,
    "settle_polls": 12,
    "settle_interval_ms": 30_000,
    "transaction_timeout_ms": 1_800_000,
}
LIMIT_FLOORS = {
    "connect_timeout_ms": 1_000,
    "command_timeout_ms": 1_000,
    "load_timeout_ms": 10_000,
    "settle_polls": 1,
    "settle_interval_ms": 500,
    "transaction_timeout_ms": 60_000,
}


class TransactionError(RuntimeError):
    """A refusal whose reason code is part of the transaction result."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _object(value: Any, where: str, *, allowed: set[str], required: set[str]) -> dict:
    if not isinstance(value, dict):
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED", f"{where} must be a JSON object"
        )
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED",
            f"{where} carries unknown key(s) {unknown}; this schema is strict "
            "because a key nobody reads is a claim nobody checks",
        )
    missing = sorted(required - set(value))
    if missing:
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED", f"{where} is missing {missing}"
        )
    return value


def _digest(value: Any, where: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED", f"{where} must be a lowercase sha256 hex digest"
        )
    return value


def _text(value: Any, where: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED", f"{where} is not a valid bounded value"
        )
    return value


def _file_name(value: Any, where: str) -> str:
    """One path component that Linux, macOS and Windows all hold unchanged."""

    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or _NOT_IN_A_FILE_NAME.search(value)
        or value[0] in " ."
        or value[-1] in " ."
        or windows_cannot_store(value)
    ):
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED",
            f"{where} must be a file name of 1 to 128 printable ASCII characters, with none of "
            '< > : " / \\ | ? * and no space or dot at either end',
        )
    return value


def _integer(value: Any, where: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TransactionError("TXN-DOCUMENT-MALFORMED", f"{where} must be an integer")
    if not minimum <= value <= maximum:
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED",
            f"{where} must be from {minimum} through {maximum}, not {value}",
        )
    return value


def _flag(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise TransactionError("TXN-DOCUMENT-MALFORMED", f"{where} must be true/false")
    return value


@dataclass(frozen=True)
class TargetBinding:
    host: str
    port: int
    slot: int
    hostname: str
    ver_contains: str
    host_key_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "slot": self.slot,
            "hostname": self.hostname,
            "ver_contains": self.ver_contains,
            "host_key_sha256": self.host_key_sha256,
        }


@dataclass(frozen=True)
class AuthorizationBinding:
    grant: str
    target_policy_sha256: str
    mutating: bool
    rollback_required: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "grant": self.grant,
            "target_policy_sha256": self.target_policy_sha256,
            "mutating": self.mutating,
            "rollback_required": self.rollback_required,
        }


@dataclass(frozen=True)
class IncumbentBinding:
    compile_date: str | None
    require_friendly_registration: bool
    require_exclusive_console: bool

    @property
    def empty(self) -> bool:
        return self.compile_date is None

    def as_dict(self) -> dict[str, Any]:
        if self.empty:
            return {"state": "empty"}
        return {
            "compile_date": self.compile_date,
            "require_friendly_registration": self.require_friendly_registration,
            "require_exclusive_console": self.require_exclusive_console,
        }


@dataclass(frozen=True)
class CandidateBinding:
    package_name: str
    package_sha256: str
    package_bytes: int
    build_result_sha256: str
    build_provider: str
    source_sha256: str
    project_sha256: str | None
    lock_sha256: str | None
    compile_date: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "package": {
                "name": self.package_name,
                "sha256": self.package_sha256,
                "bytes": self.package_bytes,
            },
            "build_result_sha256": self.build_result_sha256,
            "build_provider": self.build_provider,
            "source_sha256": self.source_sha256,
            "project_sha256": self.project_sha256,
            "lock_sha256": self.lock_sha256,
            "compile_date": self.compile_date,
        }


@dataclass(frozen=True)
class ScenarioBinding:
    scenario_id: str
    revision: int
    scenario_sha256: str
    signals_sha256: str
    source_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "revision": self.revision,
            "scenario_sha256": self.scenario_sha256,
            "signals_sha256": self.signals_sha256,
            "source_sha256": self.source_sha256,
        }


@dataclass(frozen=True)
class Limits:
    connect_timeout_ms: int
    command_timeout_ms: int
    load_timeout_ms: int
    settle_polls: int
    settle_interval_ms: int
    transaction_timeout_ms: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "connect_timeout_ms": self.connect_timeout_ms,
            "command_timeout_ms": self.command_timeout_ms,
            "load_timeout_ms": self.load_timeout_ms,
            "settle_polls": self.settle_polls,
            "settle_interval_ms": self.settle_interval_ms,
            "transaction_timeout_ms": self.transaction_timeout_ms,
        }


@dataclass(frozen=True)
class Transaction:
    transaction_id: str
    revision: int
    description: str
    authorization: AuthorizationBinding
    target: TargetBinding
    incumbent: IncumbentBinding
    candidate: CandidateBinding
    scenario: ScenarioBinding
    limits: Limits
    sha256: str
    bytes: int
    path: str

    @property
    def name(self) -> str:
        return f"{self.transaction_id}@{self.revision}"

    def binding_report(self, *, redact: bool = False) -> dict[str, Any]:
        """Redaction hashes the incumbent's compile date so recipients can compare it without seeing it."""

        incumbent = self.incumbent.as_dict()
        if redact and self.incumbent.compile_date is not None:
            incumbent["compile_date"] = None
            incumbent["compile_date_sha256"] = hashlib.sha256(
                self.incumbent.compile_date.encode("utf-8")
            ).hexdigest()
        return {
            "schema_version": TRANSACTION_SCHEMA,
            "transaction_id": self.transaction_id,
            "revision": self.revision,
            "transaction_sha256": self.sha256,
            "authorization": self.authorization.as_dict(),
            "target": self.target.as_dict(),
            "incumbent": incumbent,
            "candidate": self.candidate.as_dict(),
            "scenario": self.scenario.as_dict(),
            "limits": self.limits.as_dict(),
        }


def _unique_object(pairs):
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise TransactionError(
                "TXN-DOCUMENT-MALFORMED", f"duplicate key {key!r} in the document"
            )
        seen[key] = value
    return seen


def load_transaction(path: str | Path) -> Transaction:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED",
            "a transaction document must be a regular non-symlink file",
        )
    raw = candidate.read_bytes()
    if not raw or len(raw) > MAX_DOCUMENT_BYTES:
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED",
            f"a transaction document must be from 1 to {MAX_DOCUMENT_BYTES} bytes",
        )
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransactionError(
            "TXN-DOCUMENT-MALFORMED", f"not valid UTF-8 JSON: {exc}"
        ) from exc
    return parse_transaction(
        value, sha256=hashlib.sha256(raw).hexdigest(), size=len(raw), path=str(candidate)
    )


def parse_transaction(
    value: Mapping[str, Any], *, sha256: str, size: int, path: str = ""
) -> Transaction:
    body = _object(
        value,
        "document",
        allowed={
            "schema_version",
            "transaction_id",
            "revision",
            "description",
            "authorization",
            "target",
            "incumbent",
            "candidate",
            "scenario",
            "limits",
        },
        required={
            "schema_version",
            "transaction_id",
            "revision",
            "authorization",
            "target",
            "incumbent",
            "candidate",
            "scenario",
            "limits",
        },
    )
    if body.get("schema_version") != TRANSACTION_SCHEMA:
        raise TransactionError(
            "TXN-SCHEMA-UNSUPPORTED",
            f"schema_version must be {TRANSACTION_SCHEMA}, not "
            f"{body.get('schema_version')!r}",
        )

    authorization = _object(
        body["authorization"],
        "authorization",
        allowed={"grant", "target_policy_sha256", "mutating", "rollback_required"},
        required={"grant", "target_policy_sha256", "mutating", "rollback_required"},
    )
    target = _object(
        body["target"],
        "target",
        allowed={"host", "port", "slot", "hostname", "ver_contains", "host_key_sha256"},
        required={"host", "port", "slot", "hostname", "ver_contains", "host_key_sha256"},
    )
    empty = body["incumbent"] == {"state": "empty"}
    incumbent = body["incumbent"] if empty else _object(
        body["incumbent"], "incumbent",
        allowed={"compile_date", "require_friendly_registration", "require_exclusive_console"},
        required={"compile_date"},
    )
    candidate = _object(
        body["candidate"],
        "candidate",
        allowed={
            "package",
            "build_result_sha256",
            "build_provider",
            "source_sha256",
            "project_sha256",
            "lock_sha256",
            "compile_date",
        },
        required={
            "package",
            "build_result_sha256",
            "build_provider",
            "source_sha256",
            "compile_date",
        },
    )
    package = _object(
        candidate["package"],
        "candidate.package",
        allowed={"name", "sha256", "bytes"},
        required={"name", "sha256", "bytes"},
    )
    scenario = _object(
        body["scenario"],
        "scenario",
        allowed={
            "scenario_id",
            "revision",
            "scenario_sha256",
            "signals_sha256",
            "source_sha256",
        },
        required={
            "scenario_id",
            "revision",
            "scenario_sha256",
            "signals_sha256",
            "source_sha256",
        },
    )
    limits = _object(
        body["limits"],
        "limits",
        allowed=set(LIMIT_CAPS),
        required=set(LIMIT_CAPS),
    )

    parsed = Transaction(
        transaction_id=_text(body["transaction_id"], "transaction_id", _IDENTIFIER),
        revision=_integer(body["revision"], "revision", minimum=1, maximum=100_000),
        description=(
            str(body["description"])[:4096] if body.get("description") is not None else ""
        ),
        authorization=AuthorizationBinding(
            grant=_text(authorization["grant"], "authorization.grant", _BOUNDED_TEXT),
            target_policy_sha256=_digest(
                authorization["target_policy_sha256"],
                "authorization.target_policy_sha256",
            ),
            mutating=_flag(authorization["mutating"], "authorization.mutating"),
            rollback_required=_flag(
                authorization["rollback_required"], "authorization.rollback_required"
            ),
        ),
        target=TargetBinding(
            host=_text(target["host"], "target.host", _HOST),
            port=_integer(target["port"], "target.port", minimum=1, maximum=65535),
            slot=_integer(target["slot"], "target.slot", minimum=1, maximum=10),
            hostname=_text(target["hostname"], "target.hostname", _BOUNDED_TEXT),
            ver_contains=_text(
                target["ver_contains"], "target.ver_contains", _BOUNDED_TEXT
            ),
            host_key_sha256=_digest(
                target["host_key_sha256"], "target.host_key_sha256"
            ),
        ),
        incumbent=IncumbentBinding(
            compile_date=None if empty else _text(
                incumbent["compile_date"], "incumbent.compile_date", _BOUNDED_TEXT
            ),
            require_friendly_registration=_flag(
                incumbent.get("require_friendly_registration", True),
                "incumbent.require_friendly_registration",
            ),
            require_exclusive_console=_flag(
                incumbent.get("require_exclusive_console", True),
                "incumbent.require_exclusive_console",
            ),
        ),
        candidate=CandidateBinding(
            package_name=_file_name(package["name"], "candidate.package.name"),
            package_sha256=_digest(package["sha256"], "candidate.package.sha256"),
            package_bytes=_integer(
                package["bytes"],
                "candidate.package.bytes",
                minimum=1,
                maximum=512 * 1024 * 1024,
            ),
            build_result_sha256=_digest(
                candidate["build_result_sha256"], "candidate.build_result_sha256"
            ),
            build_provider=canonical_build_provider(
                _text(candidate["build_provider"], "candidate.build_provider", _IDENTIFIER)
            ),
            source_sha256=_digest(
                candidate["source_sha256"], "candidate.source_sha256"
            ),
            project_sha256=_digest(
                candidate.get("project_sha256"),
                "candidate.project_sha256",
                optional=True,
            ),
            lock_sha256=_digest(
                candidate.get("lock_sha256"), "candidate.lock_sha256", optional=True
            ),
            compile_date=_text(
                candidate["compile_date"], "candidate.compile_date", _BOUNDED_TEXT
            ),
        ),
        scenario=ScenarioBinding(
            scenario_id=_text(
                scenario["scenario_id"], "scenario.scenario_id", _IDENTIFIER
            ),
            revision=_integer(
                scenario["revision"], "scenario.revision", minimum=1, maximum=100_000
            ),
            scenario_sha256=_digest(
                scenario["scenario_sha256"], "scenario.scenario_sha256"
            ),
            signals_sha256=_digest(
                scenario["signals_sha256"], "scenario.signals_sha256"
            ),
            source_sha256=_digest(scenario["source_sha256"], "scenario.source_sha256"),
        ),
        limits=Limits(
            **{
                key: _integer(
                    limits[key],
                    f"limits.{key}",
                    minimum=LIMIT_FLOORS[key],
                    maximum=LIMIT_CAPS[key],
                )
                for key in LIMIT_CAPS
            }
        ),
        sha256=sha256,
        bytes=size,
        path=path,
    )

    if parsed.scenario.source_sha256 != parsed.candidate.source_sha256:
        raise TransactionError(
            "TXN-SCENARIO-SOURCE-DISAGREES",
            "the scenario binds a different locked source than the candidate was "
            "built from, so a passing scenario would say nothing about the "
            "program this transaction loads",
        )
    if not parsed.authorization.mutating:
        raise TransactionError(
            "TXN-NOT-AUTHORIZED-TO-MUTATE",
            "this transaction loads a program into a slot, which is a mutation; "
            "authorization.mutating must say so",
        )
    if not parsed.authorization.rollback_required:
        raise TransactionError(
            "TXN-ROLLBACK-NOT-REQUIRED",
            "a processor transaction that does not require its incumbent back is "
            "not a transaction; authorization.rollback_required must be true",
        )
    return parsed
