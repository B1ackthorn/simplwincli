from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simplwin_artifact.ide_publication import canonical_build_provider, canonical_package_schema
from simplwin_project.contracts import (
    ProjectContractError,
    ProjectLock,
    ProjectManifest,
    project_digest,
)
from simplwin_scenario.contract import ScenarioError, SignalContract, load_contract
from simplwin_scenario.document import Scenario, load_scenario
from simplwin_scenario.engine import ScenarioPlan, identity_command, plan_scenario

from .document import Transaction, TransactionError, load_transaction

MAX_BUILD_RESULT_BYTES = 8 * 1024 * 1024
TXN_TIMER_PROFILE_REFUSED = "TXN-TIMER-PROFILE-REFUSED"
MAX_KNOWN_HOSTS_BYTES = 2 * 1024 * 1024

# The compiler may emit the legacy artifact list without a schema tag.
LEGACY_RESULT_SCHEMA = "simpl-compiler.result/v1"

# Together with the scenario plan these verbs bound the console transcript.
def transaction_commands(slot: int) -> tuple[str, ...]:
    return (
        "ver",
        "hostname",
        "who",
        "taskstat",
        f"proginfo:{int(slot)}",
        "progregister",
        f"progload -P:{int(slot)}",
    )


@dataclass(frozen=True)
class TransactionInputs:
    """The files a run is pointed at; the document names none of them."""

    transaction: str
    package: str
    build_result: str
    source: str
    scenario: str
    target_policy: str
    known_hosts: str
    preserve_to: str
    project: str | None = None
    lock: str | None = None


@dataclass(frozen=True)
class InstalledProgram:
    source_name: str
    binary_name: str
    member_digests: dict[str, str]


def _installed_program(path: str, transaction: Transaction) -> InstalledProgram:
    from simplwin_artifact.diff import _parse_key_values, load_lpz

    try:
        snapshot = load_lpz(path)
        members = {entry.name: entry for entry in snapshot.entries}
        boot = members["boot.bt"]
        fields, _ = _parse_key_values(boot.data)
        binary = members[fields["LG_BOOT_DATA/BinFileName"]]
        source = fields["LG_BOOT_DATA/SMWFileName"]
        if (not source or "/" in binary.name or not binary.name.lower().endswith(".bin")
                or fields["LG_BOOT_DATA/CompileDateTime"] != transaction.candidate.compile_date
                or snapshot.sha256 != transaction.candidate.package_sha256):
            raise ValueError("the candidate identity disagrees with boot.bt")
    except (ValueError, KeyError, OSError) as exc:
        raise TransactionError("TXN-FIRST-LOAD-PACKAGE", "the LPZ must bind its running program and compile date") from exc
    return InstalledProgram(source, binary.name, {entry.name: entry.sha256 for entry in snapshot.entries})


@dataclass(frozen=True)
class TransactionPlan:
    transaction: Transaction
    scenario: Scenario
    contract: SignalContract
    scenario_plan: ScenarioPlan
    inputs: TransactionInputs
    package_sha256: str
    package_bytes: int
    member_digests: dict[str, str]
    build_result: dict[str, Any]
    target_policy: dict[str, Any]
    target_policy_sha256: str
    pinned_host_keys: tuple[tuple[str, str], ...]
    project_sha256: str | None
    lock_sha256: str | None
    project_binding: dict[str, Any] | None = None
    lock_binding: dict[str, Any] | None = None
    timer_profile: dict[str, Any] | None = None
    installed_program: InstalledProgram | None = None
    first_load_action: str | None = None

    @property
    def slot(self) -> int:
        return self.transaction.target.slot

    @property
    def permitted_commands(self) -> frozenset[str]:
        commands = set(transaction_commands(self.slot))
        if self.transaction.incumbent.empty:
            commands.update((f"stopprogram -P:{self.slot}", f"progregister -P:{self.slot} -U", f"progcomments:{self.slot}"))
        if self.first_load_action == "restore":
            commands.remove(f"progload -P:{self.slot}")
        else:
            commands.update(self.scenario_plan.commands)
            commands.add(identity_command(self.scenario))
        return frozenset(commands)

    def report(self, *, redact: bool = False) -> dict[str, Any]:
        return {
            **self.transaction.binding_report(redact=redact),
            "offline": True,
            **({"first_load_action": self.first_load_action} if self.first_load_action else {}),
            "package_sha256": self.package_sha256,
            "package_bytes": self.package_bytes,
            "build_provider": self.transaction.candidate.build_provider,
            "target_policy_sha256": self.target_policy_sha256,
            "target_policy_id": str(self.target_policy.get("target_id", "")),
            "target_policy_classification": str(
                self.target_policy.get("classification", "")
            ),
            "pinned_host_key_types": sorted(name for name, _ in self.pinned_host_keys),
            "declared_host_key_is_pinned": True,
            "scenario_plan": {
                "steps": len(self.scenario_plan.steps),
                "stimulated_signums": len(self.scenario_plan.stimulated),
                "subscribe_signums": len(self.scenario_plan.subscribe_signums),
                "prestate_signums": len(self.scenario_plan.prestate_signums),
                "commands": len(self.scenario_plan.commands),
            },
            "permitted_commands": sorted(self.permitted_commands),
            "project_identity": self.project_binding or {},
            "lock_identity": self.lock_binding or {},
            **({} if self.timer_profile is None else {"timer_profile": self.timer_profile}),
            **({} if redact else {"preserve_to": str(Path(self.inputs.preserve_to))}),
        }


# Locks publish a canonical JSON digest, while sha256sum covers the literal file bytes.
IDENTITY_FILE = "manifest-file"
IDENTITY_CANONICAL = "canonical-project"
IDENTITY_CANONICAL_LOCK = "canonical-lock"


@dataclass(frozen=True)
class DocumentIdentity:
    label: str
    path: str | None
    file_sha256: str | None
    canonical_sha256: str | None
    canonical_kind: str | None
    canonical_error: str | None

    def matches(self, declared: str) -> str | None:
        if self.file_sha256 is not None and declared == self.file_sha256:
            return IDENTITY_FILE
        if self.canonical_sha256 is not None and declared == self.canonical_sha256:
            return self.canonical_kind
        return None

    def report(self) -> dict[str, Any]:
        return {
            "file_sha256": self.file_sha256,
            "canonical_sha256": self.canonical_sha256,
            "canonical_kind": self.canonical_kind,
            "canonical_unavailable": self.canonical_error,
        }

    def describe(self) -> str:
        parts = []
        if self.file_sha256 is not None:
            parts.append(f"the file's own bytes are {self.file_sha256[:12]}…")
        if self.canonical_sha256 is not None:
            parts.append(
                f"its canonical {self.label} identity is "
                f"{self.canonical_sha256[:12]}…"
            )
        elif self.canonical_error is not None:
            parts.append(
                f"it has no canonical {self.label} identity ({self.canonical_error})"
            )
        return "; ".join(parts)


def document_identity(label: str, path: str | None) -> DocumentIdentity:
    """A malformed project or lock still has a file digest but cannot have a canonical identity."""

    if not path:
        return DocumentIdentity(label, None, None, None, None, None)
    raw = _read(path, where=label)
    file_sha256 = hashlib.sha256(raw).hexdigest()
    canonical: str | None = None
    kind: str | None = None
    error: str | None = None
    try:
        if label == "project":
            kind = IDENTITY_CANONICAL
            canonical = project_digest(ProjectManifest.load(path))
        else:
            kind = IDENTITY_CANONICAL_LOCK
            canonical = ProjectLock.load(path).sha256
    except (ProjectContractError, OSError, ValueError) as exc:
        canonical = None
        error = str(exc)
    return DocumentIdentity(label, str(path), file_sha256, canonical, kind, error)


def _bind_identity(declared: str | None, identity: DocumentIdentity) -> dict[str, Any]:
    if declared is None:
        return {"declared": None, "bound_as": None, **identity.report()}
    if identity.file_sha256 is None:
        raise TransactionError(
            "TXN-BINDING-MISSING",
            f"this transaction binds a {identity.label} digest, so the run must "
            f"be given that {identity.label} to check it against",
        )
    bound_as = identity.matches(declared)
    if bound_as is None:
        raise TransactionError(
            "TXN-BINDING-DRIFT",
            f"this transaction binds {identity.label} {declared[:12]}… and the "
            f"supplied {identity.label} matches neither of its two identities: "
            f"{identity.describe()}. A lock, a build document and an attestation "
            f"publish the canonical digest; `sha256sum` reports the file digest.",
        )
    return {"declared": declared, "bound_as": bound_as, **identity.report()}


def _read(path: str | Path, *, where: str, limit: int | None = None) -> bytes:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise TransactionError(
            "TXN-INPUT-MISSING", f"{where} must be a regular non-symlink file: {path}"
        )
    if limit is not None and candidate.stat().st_size > limit:
        raise TransactionError("TXN-INPUT-MISSING", f"{where} exceeds {limit} bytes")
    return candidate.read_bytes()


def pinned_host_keys(
    known_hosts: str | Path, host: str, port: int
) -> tuple[tuple[str, str], ...]:
    """Read explicit host-key pins offline and refuse entries the planner cannot match."""

    raw = _read(known_hosts, where="known_hosts", limit=MAX_KNOWN_HOSTS_BYTES)
    wanted = {host, f"[{host}]:{int(port)}"} if int(port) != 22 else {host, f"[{host}]:22"}
    found: list[tuple[str, str]] = []
    hashed = 0
    for line in raw.decode("utf-8", "replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 3:
            continue
        patterns, key_type, blob = parts[0], parts[1], parts[2]
        if patterns.startswith("@"):  # @cert-authority / @revoked
            continue
        names = set(patterns.split(","))
        if any(name.startswith("|1|") for name in names):
            hashed += 1
            continue
        if not (names & wanted):
            continue
        try:
            decoded = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        found.append((key_type, hashlib.sha256(decoded).hexdigest()))
    if not found:
        raise TransactionError(
            "TXN-HOST-KEY-UNPINNED",
            f"the known_hosts file pins no usable key for {host}:{port}"
            + (
                f" ({hashed} hashed entr(ies) were skipped: a hashed known_hosts "
                "cannot pin a declared identity)"
                if hashed
                else ""
            ),
        )
    return tuple(sorted(set(found)))


def _target_policy(path: str | Path, transaction: Transaction) -> tuple[dict[str, Any], str]:
    raw = _read(path, where="target policy", limit=1024 * 1024)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != transaction.authorization.target_policy_sha256:
        raise TransactionError(
            "TXN-POLICY-DRIFT",
            f"the supplied target policy is {digest[:12]}… but this transaction "
            f"binds {transaction.authorization.target_policy_sha256[:12]}…",
        )
    try:
        from simpl_uploader.transaction import TargetPolicy
    except ImportError as exc:  # pragma: no cover - packaging failure
        raise TransactionError(
            "TXN-POLICY-UNAVAILABLE", "the target-policy contract is unavailable"
        ) from exc
    try:
        policy = TargetPolicy.from_bytes(raw)
    except ValueError as exc:
        raise TransactionError("TXN-POLICY-MALFORMED", str(exc)) from exc
    if policy.host != transaction.target.host or int(policy.port) != transaction.target.port:
        raise TransactionError(
            "TXN-POLICY-TARGET-MISMATCH",
            f"the target policy authorizes {policy.host}:{policy.port}, and this "
            f"transaction is bound to {transaction.target.host}:{transaction.target.port}",
        )
    try:
        policy.require_route()
        if policy.route_depends_on_slot(transaction.target.slot):
            raise TransactionError("TXN-ROUTE-USES-SLOT", "the route to the target depends on the selected slot")
    except ValueError as exc:
        raise TransactionError("TXN-POLICY-ROUTE-MISMATCH", str(exc)) from exc
    if transaction.target.slot not in policy.allowed_slots:
        raise TransactionError(
            "TXN-POLICY-SLOT-FORBIDDEN",
            f"the target policy allows slots {list(policy.allowed_slots)} and this "
            f"transaction is bound to slot {transaction.target.slot}",
        )
    return (
        {
            "target_id": policy.target_id,
            "target_profile": policy.target_profile,
            "host": policy.host,
            "port": policy.port,
            "classification": policy.classification,
            "allowed_slots": list(policy.allowed_slots),
            "identity_sha256": policy.identity_sha256,
            "runtime_truth_table_required": policy.runtime_truth_table_required,
        },
        digest,
    )


def _build_result(path: str | Path, transaction: Transaction) -> dict[str, Any]:
    """Preserve the legacy refusal codes while checking all build formats against the same identities."""

    raw = _read(path, where="build result", limit=MAX_BUILD_RESULT_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != transaction.candidate.build_result_sha256:
        raise TransactionError(
            "TXN-BUILD-DRIFT",
            f"the supplied build result is {digest[:12]}… but this transaction "
            f"binds {transaction.candidate.build_result_sha256[:12]}…",
        )
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransactionError(
            "TXN-BUILD-MALFORMED", f"the build result is not valid UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise TransactionError("TXN-BUILD-MALFORMED", "the build result must be an object")
    provider, source_sha256, artifacts = _build_result_facts(value, digest)
    if value.get("success") is not True:
        raise TransactionError(
            "TXN-BUILD-UNSUCCESSFUL",
            "the build result does not report success; a failed build has no "
            "package to deploy",
        )
    if provider != transaction.candidate.build_provider:
        raise TransactionError(
            "TXN-BUILD-PROVIDER-DRIFT",
            f"the build result was produced by {provider!r} and this "
            f"transaction binds {transaction.candidate.build_provider!r}",
        )
    if source_sha256 != transaction.candidate.source_sha256:
        raise TransactionError(
            "TXN-BUILD-SOURCE-DRIFT",
            "the build result was produced from a different source than this "
            "transaction binds",
        )
    if not isinstance(artifacts, list) or not artifacts:
        raise TransactionError(
            "TXN-BUILD-MALFORMED", "the build result declares no artifacts"
        )
    matched = [
        item
        for item in artifacts
        if isinstance(item, dict)
        and item.get("name") == transaction.candidate.package_name
        and item.get("sha256") == transaction.candidate.package_sha256
        and item.get("bytes") == transaction.candidate.package_bytes
    ]
    if len(matched) != 1:
        raise TransactionError(
            "TXN-PACKAGE-NOT-IN-BUILD",
            f"the build result does not declare exactly one artifact named "
            f"{transaction.candidate.package_name!r} at the digest and size this "
            "transaction binds, so the package cannot be shown to be this "
            "build's own output",
        )
    return value


def _build_result_facts(
    value: dict[str, Any], digest: str
) -> tuple[str, str, Any]:
    """Normalize nested results with the same package checks as the probe service."""

    schema = canonical_package_schema(value.get("schema_version"))
    if schema is None or schema == LEGACY_RESULT_SCHEMA:
        return (
            canonical_build_provider(str(value.get("provider", ""))),
            str(value.get("source_sha256", "")),
            value.get("artifacts"),
        )
    try:
        from simplwin_scenario.deploy_binding import BUILD_RESULT_PROVIDERS, build_result_identity
    except ImportError as exc:  # pragma: no cover - packaging failure
        raise TransactionError(
            "TXN-BUILD-UNAVAILABLE",
            "the build-result contract for the released build schemas is unavailable",
        ) from exc
    if not isinstance(schema, str) or schema not in BUILD_RESULT_PROVIDERS:
        schemas = ", ".join((LEGACY_RESULT_SCHEMA, *BUILD_RESULT_PROVIDERS))
        raise TransactionError(
            "TXN-BUILD-SCHEMA-UNADMITTED",
            f"a transaction admits build results declaring {schemas}; this one declares {schema!r}",
        )
    try:
        identity = build_result_identity(value, digest)
    except ScenarioError as exc:
        raise TransactionError("TXN-BUILD-MALFORMED", exc.message) from exc
    return (
        str(identity["provider"]),
        str(identity["source_sha256"]),
        [
            {
                "name": identity["package_name"],
                "sha256": identity["package_sha256"],
                "bytes": identity["package_bytes"],
            }
        ],
    )


def plan_transaction(
    inputs: TransactionInputs, *, allow_empty: bool = True, first_load_action: str | None = None
) -> TransactionPlan:
    """Check the run's input bindings offline."""

    transaction = load_transaction(inputs.transaction)

    if transaction.incumbent.empty and not allow_empty:
        raise TransactionError("TXN-EMPTY-CLI-ONLY", "an empty incumbent requires the transaction or deploy CLI")
    if first_load_action is not None and (
        first_load_action not in ("commit", "restore") or not transaction.incumbent.empty
    ):
        raise TransactionError("TXN-EMPTY-REQUIRED", "first load and its restore require an explicit empty incumbent")

    policy, policy_digest = _target_policy(inputs.target_policy, transaction)
    keys = pinned_host_keys(
        inputs.known_hosts, transaction.target.host, transaction.target.port
    )
    if transaction.target.host_key_sha256 not in {digest for _type, digest in keys}:
        raise TransactionError(
            "TXN-HOST-KEY-DRIFT",
            f"the host key this transaction binds is not among the "
            f"{len(keys)} key(s) pinned for {transaction.target.host}; the run "
            "could never satisfy it, so it is refused now rather than on the wire",
        )

    build_result = _build_result(inputs.build_result, transaction)

    package_raw = _read(inputs.package, where="candidate package")
    package_sha256 = hashlib.sha256(package_raw).hexdigest()
    if package_sha256 != transaction.candidate.package_sha256:
        raise TransactionError(
            "TXN-PACKAGE-DRIFT",
            f"the candidate package is {package_sha256[:12]}… but this transaction "
            f"binds {transaction.candidate.package_sha256[:12]}…",
        )
    if len(package_raw) != transaction.candidate.package_bytes:
        raise TransactionError(
            "TXN-PACKAGE-DRIFT",
            f"the candidate package is {len(package_raw)} bytes and this "
            f"transaction binds {transaction.candidate.package_bytes}",
        )
    if Path(inputs.package).name != transaction.candidate.package_name:
        raise TransactionError(
            "TXN-PACKAGE-DRIFT",
            f"the candidate package is named {Path(inputs.package).name!r} and this "
            f"transaction binds {transaction.candidate.package_name!r}; the name "
            "is what the slot will hold, so it is part of the identity",
        )

    source_raw = _read(inputs.source, where="locked source")
    source_sha256 = hashlib.sha256(source_raw).hexdigest()
    if source_sha256 != transaction.candidate.source_sha256:
        raise TransactionError(
            "TXN-SOURCE-DRIFT",
            f"the supplied locked source is {source_sha256[:12]}… but this "
            f"transaction binds {transaction.candidate.source_sha256[:12]}…",
        )

    project_identity = document_identity("project", inputs.project)
    lock_identity = document_identity("lock", inputs.lock)
    project_binding = _bind_identity(
        transaction.candidate.project_sha256, project_identity
    )
    lock_binding = _bind_identity(transaction.candidate.lock_sha256, lock_identity)
    project_sha256 = (
        transaction.candidate.project_sha256 or project_identity.file_sha256
    )
    lock_sha256 = transaction.candidate.lock_sha256 or lock_identity.file_sha256
    timer_profile = _refuse_test_build(
        inputs,
        policy["classification"],
        # A digest-only lock file that does not parse declares no marker.
        lock=inputs.lock if lock_identity.canonical_sha256 is not None else None,
        source=source_raw,
    )

    if first_load_action != "restore" and policy["runtime_truth_table_required"]:
        raise TransactionError(
            "TXN-TRUTH-TABLE-REQUIRED",
            "this policy requires a locked digital truth table. First loads and trials run only a typed scenario. "
            "Use deploy build-and-run with --truth-table for a supported replacement.",
        )

    try:
        scenario = load_scenario(inputs.scenario)
        contract = load_contract(inputs.source)
    except ScenarioError as exc:
        raise TransactionError(exc.code, exc.message) from exc
    if scenario.sha256 != transaction.scenario.scenario_sha256:
        raise TransactionError(
            "TXN-SCENARIO-DRIFT",
            f"the supplied scenario is {scenario.sha256[:12]}… but this "
            f"transaction binds {transaction.scenario.scenario_sha256[:12]}…",
        )
    if (
        scenario.scenario_id != transaction.scenario.scenario_id
        or scenario.revision != transaction.scenario.revision
    ):
        raise TransactionError(
            "TXN-SCENARIO-DRIFT",
            f"the supplied scenario is {scenario.scenario_id}@{scenario.revision} "
            f"and this transaction binds {transaction.scenario.scenario_id}@"
            f"{transaction.scenario.revision}",
        )
    if scenario.signals_sha256 != transaction.scenario.signals_sha256:
        raise TransactionError(
            "TXN-SCENARIO-DRIFT",
            "the scenario's own signal-contract binding disagrees with this "
            "transaction's",
        )
    if (
        scenario.target.host != transaction.target.host
        or scenario.target.port != transaction.target.port
        or scenario.target.slot != transaction.target.slot
    ):
        raise TransactionError(
            "TXN-SCENARIO-TARGET-MISMATCH",
            f"the scenario is bound to {scenario.target.host}:{scenario.target.port} "
            f"slot {scenario.target.slot}, and this transaction to "
            f"{transaction.target.host}:{transaction.target.port} slot "
            f"{transaction.target.slot}",
        )

    try:
        scenario_plan = plan_scenario(
            scenario,
            contract,
            project_sha256=project_sha256,
            lock_sha256=lock_sha256,
        )
    except ScenarioError as exc:
        raise TransactionError(exc.code, exc.message) from exc

    preserve = Path(inputs.preserve_to)
    if transaction.incumbent.empty:
        if Path(inputs.package).suffix.lower() != ".lpz":
            raise TransactionError("TXN-FIRST-LOAD-PACKAGE", "first load requires a SIMPL Windows LPZ")
        if first_load_action == "restore":
            verify_first_load_receipt(preserve, transaction)
        elif preserve.is_symlink() or (preserve.exists() and (not preserve.is_dir() or any(preserve.iterdir()))):
            raise TransactionError("TXN-PRESERVE-DIR-OCCUPIED", "first load requires a new or empty preserve directory")
    elif preserve.is_symlink() or (preserve.exists() and (not preserve.is_dir() or any(preserve.iterdir()))):
        raise TransactionError(
            "TXN-PRESERVE-DIR-OCCUPIED",
            f"{preserve} already holds a preserved slot; running into it again "
            "would overwrite the rollback with whatever is in the slot now",
        )

    from simplwin_artifact.diff import _snapshot

    try:
        members = {entry.name: entry.sha256 for entry in _snapshot(package_raw).entries}
        if any("/" in name or name.casefold() == transaction.candidate.package_name.casefold() for name in members):
            raise ValueError("nested or colliding archive member")
    except ValueError as exc:
        raise TransactionError("TXN-PACKAGE-INVALID", "the package must be a flat LPZ archive") from exc
    return TransactionPlan(
        transaction=transaction,
        scenario=scenario,
        contract=contract,
        scenario_plan=scenario_plan,
        inputs=inputs,
        package_sha256=package_sha256,
        package_bytes=len(package_raw),
        member_digests=members,
        build_result=build_result,
        target_policy=policy,
        target_policy_sha256=policy_digest,
        pinned_host_keys=keys,
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
        project_binding=project_binding,
        lock_binding=lock_binding,
        timer_profile=timer_profile,
        first_load_action=first_load_action,
        installed_program=_installed_program(inputs.package, transaction) if transaction.incumbent.empty else None,
    )


FIRST_LOAD_RECEIPT = "FIRST-LOAD.json"


def first_load_receipt(transaction: Transaction) -> dict[str, Any]:
    return {
        "schema_version": "simplwin.first-load-receipt/v1",
        "state": "committed",
        "incumbent": {"state": "empty"},
        "transaction_sha256": transaction.sha256,
        "target_policy_sha256": transaction.authorization.target_policy_sha256,
        "host_key_sha256": transaction.target.host_key_sha256,
        "slot": transaction.target.slot,
        "package_sha256": transaction.candidate.package_sha256,
    }


def verify_first_load_receipt(directory: Path, transaction: Transaction) -> dict[str, Any]:
    path = directory / FIRST_LOAD_RECEIPT
    if directory.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
        raise TransactionError("TXN-FIRST-LOAD-RECEIPT", "a committed first-load receipt is required")
    try:
        record = json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise TransactionError("TXN-FIRST-LOAD-RECEIPT", "the first-load receipt is unreadable") from exc
    if not isinstance(record, dict):
        raise TransactionError("TXN-FIRST-LOAD-RECEIPT", "the receipt is malformed")
    metadata = record.pop("metadata_sha256", None)
    installed = record.pop("installed_sha256", None)
    if record != first_load_receipt(transaction) or not installed:
        raise TransactionError("TXN-FIRST-LOAD-RECEIPT", "the receipt belongs to a different deployment")
    return {"installed_sha256": installed, "metadata_sha256": metadata}


def _refuse_test_build(
    inputs: TransactionInputs, classification: str, *, lock: str | None, source: bytes
) -> dict[str, Any] | None:
    from simplwin_project import refuse_test_build_load

    try:
        return refuse_test_build_load(
            classification=classification,
            archive=inputs.package,
            lock=lock,
            source=source,
        )
    except ValueError as exc:
        raise TransactionError(TXN_TIMER_PROFILE_REFUSED, str(exc)) from exc
