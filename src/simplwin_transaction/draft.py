"""Write a processor transaction whose every digest is computed from the files it will be run with."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.document import load_scenario

from .document import TRANSACTION_SCHEMA, TransactionError
from .plan import TransactionInputs, _build_result_facts, pinned_host_keys, plan_transaction
from .slot import hostname_of

DEFAULT_LIMITS = {
    "connect_timeout_ms": 12_000,
    "command_timeout_ms": 20_000,
    "load_timeout_ms": 120_000,
    "settle_polls": 12,
    "settle_interval_ms": 1_000,
    "transaction_timeout_ms": 600_000,
}

IDENTITY_SCHEMA = "simplwin.target-identity/v1"

_ID_PART = re.compile(r"[^a-z0-9._/-]+")


def _digest(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _refuse(message: str) -> TransactionError:
    return TransactionError("TXN-DRAFT-INPUT", message)


def _inspect_record(path: str | Path) -> dict[str, Any]:
    from simplwin_assets import canonical_json

    try:
        record = json.loads(Path(path).read_bytes())
        if record.get("schema_version") != IDENTITY_SCHEMA:
            raise ValueError(f"not a {IDENTITY_SCHEMA} record")
        core = {key: record[key] for key in ("schema_version", "host_key", "probes")}
        if not all(isinstance(value, str) for value in (
            record["host_key"]["sha256"], record["responses"]["ver"], record["responses"]["hostname"]
        )):
            raise ValueError("its host key and replies must be text")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise _refuse(f"--identity {path} is not the output of `simplwin deploy inspect`: {exc}") from exc
    if record.get("identity_sha256") != hashlib.sha256(canonical_json(core)).hexdigest():
        raise _refuse(f"--identity {path} has been changed since `simplwin deploy inspect` printed it")
    return record


def target_identity(path: str | Path) -> dict[str, str]:
    """Read the host name, model line and host key out of a `deploy inspect` record."""

    record = _inspect_record(path)
    ver = record["responses"]["ver"]
    first = next((line.strip() for line in ver.splitlines() if line.strip()), "")
    # The text before the bracketed firmware version names the model and survives a firmware update.
    model = first.split("[", 1)[0].strip()
    return {
        "hostname": hostname_of(record["responses"]["hostname"]),
        "ver_contains": model,
        "host_key_sha256": record["host_key"]["sha256"],
    }


def draft_target_policy(
    *,
    identity: str | Path,
    host: str,
    port: int,
    slots: list[int],
    lock: str | Path,
    target_id: str | None = None,
    production: bool = False,
) -> dict[str, Any]:
    """Return a target policy for the processor a `deploy inspect` record describes."""

    from simpl_uploader.transaction import TARGET_POLICY_SCHEMA, TargetPolicy

    record = _inspect_record(identity)
    try:
        profile = json.loads(Path(lock).read_bytes())["target_profile"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _refuse(f"--lock {lock} is not a project lock that names its target profile: {exc}") from exc
    classification = "production" if production else "lab"
    name = hostname_of(record["responses"]["hostname"]) or host
    policy = {
        "schema_version": TARGET_POLICY_SCHEMA,
        "target_id": target_id or f"{classification}/{_ID_PART.sub('-', name.lower()).strip('-./')[:100] or 'processor'}",
        "target_profile": profile,
        "endpoint": {"host": host, "port": port},
        "identity_sha256": record["identity_sha256"],
        "classification": classification,
        "allowed_slots": list(slots),
        "transactional_deploy": True,
        "runtime_truth_table_required": production,
    }
    try:
        TargetPolicy.from_bytes(json.dumps(policy).encode("utf-8"))
    except ValueError as exc:
        raise _refuse(f"the target policy would not load: {exc}") from exc
    return policy


def _create(output: str | Path, raw: bytes) -> Path:
    destination = Path(output).expanduser().absolute()
    with destination.open("xb") as stream:
        stream.write(raw)
    return destination


def _refuse_existing(output: str | Path) -> None:
    destination = Path(output).expanduser().absolute()
    if destination.exists() or destination.is_symlink():
        raise TransactionError("TXN-DRAFT-OUTPUT-EXISTS", f"{destination} already exists; a draft never replaces a file")


def write_target_policy(policy: dict[str, Any], output: str | Path) -> dict[str, Any]:
    _refuse_existing(output)
    raw = (json.dumps(policy, indent=2) + "\n").encode("utf-8")
    destination = _create(output, raw)
    return {"output": str(destination), "target_policy_sha256": hashlib.sha256(raw).hexdigest(), "target_policy": policy}


def _host_key(known_hosts: str | Path, host: str, port: int, wanted: str | None) -> str:
    pinned = sorted({digest for _kind, digest in pinned_host_keys(known_hosts, host, port)})
    if wanted is not None:
        if wanted not in pinned:
            raise TransactionError(
                "TXN-HOST-KEY-DRIFT",
                f"the processor answered `deploy inspect` with a host key that {known_hosts} does not pin for {host}",
            )
        return wanted
    if len(pinned) != 1:
        raise _refuse(
            f"{known_hosts} pins {len(pinned)} keys for {host}; pass --identity with the "
            "`deploy inspect` record to say which one the processor presents"
        )
    return pinned[0]


def _default_id(package: Path, slot: int) -> str:
    stem = _ID_PART.sub("-", package.stem.lower()).strip("-./") or "program"
    return f"{stem[:100]}/slot-{slot}"


def draft_transaction(
    *,
    package: str | Path,
    build_result: str | Path,
    source: str | Path,
    scenario: str | Path,
    target_policy: str | Path,
    known_hosts: str | Path,
    grant: str,
    running: str | None,
    project: str | Path | None = None,
    lock: str | Path | None = None,
    identity: str | Path | None = None,
    hostname: str | None = None,
    ver_contains: str | None = None,
    transaction_id: str | None = None,
    revision: int = 1,
    description: str | None = None,
) -> dict[str, Any]:
    """Return the transaction document; the slot is empty when `running` is None."""

    from simplwin_scenario.draft import package_identity

    try:
        bound = load_scenario(scenario)
        compiled_on = package_identity(package).compiled_on
    except ScenarioError as exc:
        raise TransactionError(exc.code, exc.message) from exc
    known = target_identity(identity) if identity is not None else {}
    hostname = hostname or known.get("hostname")
    ver_contains = ver_contains or known.get("ver_contains")
    if not hostname or not ver_contains:
        raise _refuse(
            "the processor's host name and model are needed: pass --identity with the "
            "`deploy inspect` record, or --hostname and --ver-contains"
        )
    target = bound.target
    host_key = _host_key(known_hosts, target.host, target.port, known.get("host_key_sha256"))

    raw_build = Path(build_result).read_bytes()
    try:
        provider, built_source, _ = _build_result_facts(json.loads(raw_build), hashlib.sha256(raw_build).hexdigest())
    except (ValueError, AttributeError) as exc:
        raise _refuse(f"--build-result {build_result} is not a build result: {exc}") from exc
    source_sha256 = _digest(source)
    if built_source != source_sha256:
        raise TransactionError(
            "TXN-BUILD-SOURCE-DRIFT", f"{build_result} was built from a different source than {source}"
        )
    package_path = Path(package)
    incumbent: dict[str, Any] = (
        {"state": "empty"}
        if running is None
        else {"compile_date": running, "require_friendly_registration": True, "require_exclusive_console": True}
    )
    document: dict[str, Any] = {
        "schema_version": TRANSACTION_SCHEMA,
        "transaction_id": transaction_id or _default_id(package_path, target.slot),
        "revision": revision,
        "description": description
        if description is not None
        else (
            f"Load {package_path.name} into empty slot {target.slot} and check it with {bound.name}."
            if running is None
            else f"Try {package_path.name} in slot {target.slot}, check it with {bound.name}, then put back the "
            f"program compiled {running}."
        ),
        "authorization": {
            "grant": grant,
            "target_policy_sha256": _digest(target_policy),
            "mutating": True,
            "rollback_required": True,
        },
        "target": {
            "host": target.host,
            "port": target.port,
            "slot": target.slot,
            "hostname": hostname,
            "ver_contains": ver_contains,
            "host_key_sha256": host_key,
        },
        "incumbent": incumbent,
        "candidate": {
            "package": {
                "name": package_path.name,
                "sha256": _digest(package_path),
                "bytes": package_path.stat().st_size,
            },
            "build_result_sha256": hashlib.sha256(raw_build).hexdigest(),
            "build_provider": provider,
            "source_sha256": source_sha256,
            "project_sha256": None if project is None else _digest(project),
            "lock_sha256": None if lock is None else _digest(lock),
            "compile_date": compiled_on,
        },
        "scenario": {
            "scenario_id": bound.scenario_id,
            "revision": bound.revision,
            "scenario_sha256": bound.sha256,
            "signals_sha256": bound.signals_sha256,
            "source_sha256": bound.source_sha256,
        },
        "limits": dict(DEFAULT_LIMITS),
    }
    return document


def write_transaction(document: dict[str, Any], output: str | Path, inputs: TransactionInputs) -> dict[str, Any]:
    """Bind the document offline exactly as `transaction validate` would, then create `output`."""

    _refuse_existing(output)
    raw = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    with tempfile.TemporaryDirectory() as scratch:
        trial = Path(scratch) / "transaction.json"
        trial.write_bytes(raw)
        planned = plan_transaction(replace(inputs, transaction=str(trial), preserve_to=str(Path(scratch) / "kept")))
    destination = _create(output, raw)
    report = planned.report()
    report.pop("preserve_to", None)
    return {**report, "transaction_sha256": hashlib.sha256(raw).hexdigest(), "output": str(destination)}
