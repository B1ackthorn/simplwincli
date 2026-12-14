from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
import math
from pathlib import Path
import re
from typing import Any, Mapping
import tempfile
import uuid

from simplwin_assets import canonical_json
from simplwin_project import ProjectLock, refuse_test_build_load
from simplwin_session.connection import SessionAuthenticationRefused
from simplwin_session.route import remote_route

from ._identity import capture_target_identity_on_client
from ._installed import BoundLPZ, installed_files
from ._ssh import UploadError, open_ssh
from ._truth_table import (
    DigitalTruthTableScenario,
    run_digital_truth_table_scenario,
    scenario_failure_report,
)
from ._verify import (
    _read_local_compiled_on,
    _run_progcomments,
    local_test_build,
    parse_compiled_on,
    running_test_build,
)
from .result import UploadResult


TARGET_POLICY_SCHEMA = "simplwin.target-policy/v1"
TRANSACTION_SCHEMA = "simplwin.deploy-transaction/v1"
RESTORE_SCHEMA = "simplwin.rollback-restore/v1"
HYBRID_PACKAGE_SCHEMA = "simplwin.hybrid-package/v1"
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,191}$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:%_-]{0,254}$")
_NODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PROVEN_PRE_MUTATION_FAILURES = frozenset(
    {
        "invalid_input",
        "host_key",
        "tcp_connect",
        "handshake",
        "auth",
        "auth_budget",
        "sftp_init",
        "sftp_open",
        "sftp_write",
        "sftp_verify",
        "pre_state",
    }
)


@dataclass(frozen=True)
class TargetPolicy:
    target_id: str
    target_profile: str
    host: str
    port: int
    identity_sha256: str
    classification: str
    allowed_slots: tuple[int, ...]
    runtime_truth_table_required: bool
    route: Mapping[str, Any] | None = None

    def require_route(self) -> dict[str, Any]:
        from simplwin_session.route import route_for

        live = route_for(self.host)
        if self.route is not None:
            wanted_kind = self.route["kind"]
            if live.kind != wanted_kind or (
                wanted_kind != "direct" and live.node != self.route.get("node")
            ):
                raise ValueError(
                    f"target policy requires route {dict(self.route)} for {self.host}; "
                    f"the live route is {live.describe()}"
                )
        description = live.describe()
        if self.route is not None and "program_slot" in self.route:
            description["program_slot"] = self.route["program_slot"]
        return description

    def route_depends_on_slot(self, slot: int) -> bool:
        from simplwin_session.route import route_for

        self.require_route()
        live = route_for(self.host)
        if live.kind == "direct":
            return False
        hosting_slot = self.route.get("program_slot") if self.route is not None else None
        destination = live.destination(self.host).casefold().rstrip(".")
        try:
            address = ipaddress.ip_address(destination)
            loopback = address.is_loopback or bool(getattr(address, "ipv4_mapped", None) and address.ipv4_mapped.is_loopback)
        except ValueError:
            loopback = destination == "localhost" or destination.endswith(".localhost") or destination.startswith("127.")
        if hosting_slot is None and loopback:
            raise ValueError(
                f"{remote_route().code('SLOT-REQUIRED')}: a loopback target through a site node must name "
                "the node's program_slot in its locked target policy"
            )
        return hosting_slot == slot

    @classmethod
    def load(cls, path: str | Path) -> "TargetPolicy":
        return cls.load_bound(path)[0]

    @classmethod
    def load_bound(cls, path: str | Path) -> tuple["TargetPolicy", str]:
        candidate = Path(path).expanduser().absolute()
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError("target policy must be a regular non-symlink JSON file")
        if candidate.stat().st_size > 1024 * 1024:
            raise ValueError("target policy exceeds 1 MiB")
        try:
            data = candidate.read_bytes()
            return cls.from_bytes(data), sha256(data).hexdigest()
        except OSError as exc:
            raise ValueError("target policy is unreadable") from exc

    @classmethod
    def from_bytes(cls, data: bytes) -> "TargetPolicy":
        try:
            value = json.loads(data, object_pairs_hook=_unique_object)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("target policy is not valid UTF-8 JSON") from exc
        if not isinstance(value, dict) or set(value) - {"route"} != {
            "schema_version",
            "target_id",
            "target_profile",
            "endpoint",
            "identity_sha256",
            "classification",
            "allowed_slots",
            "transactional_deploy",
            "runtime_truth_table_required",
        }:
            raise ValueError("target policy contract is malformed")
        route = value.get("route")
        if route is not None and not (
            route == {"kind": "direct"}
            or (
                isinstance(route, dict)
                and set(route) in ({"kind", "node"}, {"kind", "node", "program_slot"})
                and route.get("kind") == remote_route().kind
                and isinstance(route.get("node"), str)
                and _NODE.fullmatch(route["node"])
                and ("program_slot" not in route or (
                    type(route["program_slot"]) is int and 1 <= route["program_slot"] <= 10
                ))
            )
        ):
            raise ValueError("target policy route is malformed")
        endpoint = value.get("endpoint")
        if not isinstance(endpoint, dict) or set(endpoint) != {"host", "port"}:
            raise ValueError("target policy endpoint is malformed")
        slots = value.get("allowed_slots")
        if (
            value.get("schema_version") != TARGET_POLICY_SCHEMA
            or value.get("transactional_deploy") is not True
            or not isinstance(slots, list)
            or not slots
        ):
            raise ValueError("target policy does not authorize transactional deploy")
        policy = cls(
            str(value.get("target_id", "")),
            str(value.get("target_profile", "")),
            str(endpoint.get("host", "")),
            endpoint.get("port"),
            str(value.get("identity_sha256", "")),
            str(value.get("classification", "")),
            tuple(slots),
            value.get("runtime_truth_table_required"),
            dict(route) if route is not None else None,
        )
        policy.validate()
        return policy

    def validate(self) -> None:
        if not _IDENTIFIER.fullmatch(self.target_id):
            raise ValueError("target_id is not a normalized identifier")
        if not _IDENTIFIER.fullmatch(self.target_profile):
            raise ValueError("target_profile is not a normalized identifier")
        if not _HOST.fullmatch(self.host):
            raise ValueError("target host is invalid")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("target port must be from 1 through 65535")
        if not _DIGEST.fullmatch(self.identity_sha256):
            raise ValueError("target identity_sha256 is invalid")
        if self.classification not in {"lab", "production"}:
            raise ValueError("target classification must be lab or production")
        if not isinstance(self.runtime_truth_table_required, bool):
            raise ValueError("runtime_truth_table_required must be boolean")
        if (
            self.classification == "production"
            and not self.runtime_truth_table_required
        ):
            raise ValueError(
                "production target policy must require a runtime truth table"
            )
        if any(
            isinstance(slot, bool) or not isinstance(slot, int) or not 1 <= slot <= 10
            for slot in self.allowed_slots
        ) or len(self.allowed_slots) != len(set(self.allowed_slots)):
            raise ValueError(
                "allowed_slots must contain unique slots from 1 through 10"
            )


@dataclass(frozen=True)
class TransactionalDeployResult:
    report: Mapping[str, Any]

    @property
    def success(self) -> bool:
        return self.report.get("success") is True

    @property
    def state(self) -> str:
        return str(self.report.get("state", "unknown"))

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(self.report, sort_keys=True))


def _open_owned_session(stack: ExitStack, policy: TargetPolicy, user: str, password: str,
                        known_hosts: str | Path, connect_timeout: float):
    from simplwin_session.lease import SessionLeaseError, TargetKey, acquire_lease
    from .deploy_plan import _logins

    try:
        target = TargetKey(policy.host, policy.port)
        stack.enter_context(acquire_lease(target, purpose="transactional deployment"))
    except (OSError, ValueError, SessionLeaseError) as exc:
        raise UploadError("console_owner", "cannot acquire exclusive access to the processor") from exc
    budget = _logins(policy, user, {"session": 1})
    if budget["status"] != "passed":
        raise UploadError("auth_budget", budget["detail"])
    client = open_ssh(policy.host, user, password, known_hosts, connect_timeout, port=policy.port)
    stack.callback(_close_session, client)
    return client


def _close_session(client) -> None:
    try:
        client.close()
    except Exception:
        pass


def deploy_transactional(
    *,
    lpz_path: str | Path,
    build_result_path: str | Path,
    lock_path: str | Path,
    rollback_lpz_path: str | Path,
    target_policy_path: str | Path,
    actor_id: str,
    user: str,
    password: str,
    known_hosts: str | Path,
    slot: int,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 120.0,
    truth_table_path: str | Path | None = None,
    upload_fn: Any = None,
    truth_table_fn: Any = None,
    expected_host: str | None = None,
) -> TransactionalDeployResult:
    admitted = admit_deploy(
        lpz_path=lpz_path,
        build_result_path=build_result_path,
        lock_path=lock_path,
        rollback_lpz_path=rollback_lpz_path,
        target_policy_path=target_policy_path,
        actor_id=actor_id,
        slot=slot,
        connect_timeout_sec=connect_timeout_sec,
        op_timeout_sec=op_timeout_sec,
        truth_table_path=truth_table_path,
    )
    policy = admitted.policy
    if expected_host is not None and expected_host != policy.host:
        raise ValueError("the deployment target differs from the approved host")
    route_depends_on_slot = admitted.route_depends_on_slot
    connect_timeout_sec = admitted.connect_timeout_sec
    op_timeout_sec = admitted.op_timeout_sec
    rollback = admitted.rollback
    scenario = admitted.scenario
    base = admitted.base(actor_id=actor_id, slot=slot)

    with ExitStack() as stack:
        try:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            candidate = BoundLPZ.pin(root / "candidate", admitted.new_lpz, admitted.artifact["sha256"])
            prior = BoundLPZ.pin(root / "rollback", admitted.rollback_lpz, rollback["sha256"])
            if admitted.route != policy.require_route():
                raise UploadError("pre_state", "the target route changed after admission")
            client = _open_owned_session(stack, policy, user, password, known_hosts, connect_timeout_sec)
            observed = capture_target_identity_on_client(
                client, op_timeout_sec=min(op_timeout_sec, 30.0)
            )
            base["target"]["observed_identity_sha256"] = observed["identity_sha256"]
            base["target"]["host_key"] = observed["host_key"]
            if observed["identity_sha256"] != policy.identity_sha256:
                return _finish(
                    base,
                    state="aborted",
                    fail_stage="target_identity",
                    fail_reason="observed target identity disagrees with policy",
                )
            current_output = _run_progcomments(client, slot, min(op_timeout_sec, 30.0))
            current_compiled_on = parse_compiled_on(current_output)
            current_test_build = running_test_build(current_output)
            matches = (
                bool(current_compiled_on)
                and current_compiled_on == rollback["compiled_on"]
                and current_test_build == rollback["test_build"]
                and prior.matches(installed_files(client, slot, op_timeout_sec))
            )
            base["pre_state"] = {
                "compiled_on": current_compiled_on,
                "rollback_compiled_on": rollback["compiled_on"],
                "running_test_build": current_test_build,
                "rollback_test_build": rollback["test_build"],
                "rollback_matches_running": matches,
            }
            if not matches:
                return _finish(
                    base,
                    state="aborted",
                    fail_stage="pre_state",
                    fail_reason="running slot is not bound to the supplied rollback LPZ",
                )
            if route_depends_on_slot:
                from .route_guard import stage_verified_rollback

                base["rollback_staging"] = stage_verified_rollback(
                    client, prior.path, rollback, slot=slot, timeout=op_timeout_sec
                )
        except UploadError as exc:
            return _finish(
                base,
                state="aborted",
                fail_stage=exc.fail_stage,
                fail_reason=exc.fail_reason,
            )

        if upload_fn is None:
            from . import _upload_once as upload_fn
        deployed = _invoke_upload(
            upload_fn,
            candidate.path,
            policy,
            user,
            password,
            known_hosts,
            slot,
            connect_timeout_sec,
            op_timeout_sec,
            session=client, archive=candidate, current=prior,
            assume_mutated_on_exception=True,
        )
        base["deployment"] = deployed.to_dict()
        failure_stage = str(deployed.fail_stage or "deployment")
        failure_reason = str(deployed.fail_reason or "deployment postcondition failed")
        if deployed.success and scenario is not None:
            runtime_result = _execute_runtime_scenario(
                scenario, policy, client, slot, op_timeout_sec, truth_table_fn,
            )
            base["runtime_scenario"]["result"] = runtime_result
            if runtime_result["passed"] is True:
                base["rollback"] = {"attempted": False, "success": None}
                return _finish(base, state="committed")
            failure_stage = str(runtime_result["fail_stage"] or "runtime_scenario")
            failure_reason = str(
                runtime_result["fail_reason"] or "runtime truth table failed"
            )
        elif deployed.success:
            base["rollback"] = {"attempted": False, "success": None}
            return _finish(base, state="committed")

        mutation_started = (
            deployed.success
            or bool(deployed.program_path)
            or (deployed.fail_stage not in _PROVEN_PRE_MUTATION_FAILURES)
        )
        if not mutation_started:
            base["rollback"] = {"attempted": False, "success": None}
            return _finish(
                base,
                state="aborted",
                fail_stage=failure_stage,
                fail_reason=failure_reason,
            )

        if failure_stage in {"auth", "target_identity"}:
            base["rollback"] = {
                "attempted": False,
                "success": False,
                "reason": "authentication or identity check failed, restoration remains unverified",
            }
            return _finish(
                base,
                state="rollback_failed",
                fail_stage=failure_stage,
                fail_reason=failure_reason,
            )

        restored = _invoke_upload(
            upload_fn,
            prior.path,
            policy,
            user,
            password,
            known_hosts,
            slot,
            connect_timeout_sec,
            op_timeout_sec,
            session=client, archive=prior, current=candidate, recovering=True,
            assume_mutated_on_exception=False,
        )
        base["rollback"] = {
            "attempted": True,
            "success": restored.success,
            "result": restored.to_dict(),
        }
        return _finish(
            base,
            state="rolled_back" if restored.success else "rollback_failed",
            fail_stage=failure_stage,
            fail_reason=failure_reason,
        )


@dataclass(frozen=True)
class DeployAdmission:
    policy: TargetPolicy
    route_depends_on_slot: bool
    connect_timeout_sec: float
    op_timeout_sec: float
    lock: ProjectLock
    new_lpz: Path
    rollback_lpz: Path
    timer_profile: Any
    artifact: dict[str, Any]
    rollback: dict[str, Any]
    scenario: DigitalTruthTableScenario | None
    policy_digest: str
    policy_size: int
    ir_preservation: Any
    route_preservation: Any
    route: dict[str, Any]

    def logins(self) -> dict[str, int]:
        return {"session": 1}

    def base(self, *, actor_id: str, slot: int) -> dict[str, Any]:
        policy, lock, scenario = self.policy, self.lock, self.scenario
        base: dict[str, Any] = {
            "schema_version": TRANSACTION_SCHEMA,
            "transaction_id": uuid.uuid4().hex,
            "actor_id": actor_id,
            "target": {
                "target_id": policy.target_id,
                "target_profile": policy.target_profile,
                "classification": policy.classification,
                "host": policy.host,
                "port": policy.port,
                "slot": slot,
                "expected_identity_sha256": policy.identity_sha256,
                "policy_sha256": self.policy_digest,
                "policy_bytes": self.policy_size,
                "route": self.route,
            },
            "project": {
                "project_id": lock.project_id,
                "project_sha256": lock.project_sha256,
                "lock_sha256": lock.sha256,
                "build_result_sha256": self.artifact["build_result_sha256"],
            },
            "artifact": self.artifact,
            "rollback_artifact": self.rollback,
            "ir_preservation": self.ir_preservation,
            "runtime_scenario": {
                "required": policy.runtime_truth_table_required,
                "provided": scenario is not None,
                "scenario_id": scenario.scenario_id if scenario is not None else None,
                "scenario_sha256": scenario.sha256 if scenario is not None else None,
                "scenario_bytes": scenario.bytes if scenario is not None else None,
                "result": None,
            },
            "started_utc": _utc_now(),
        }
        if self.timer_profile is not None:
            base["project"]["timer_profile"] = self.timer_profile
        if self.route_preservation is not None:
            base["route_preservation"] = self.route_preservation
        return base


def admit_deploy(
    *,
    lpz_path: str | Path,
    build_result_path: str | Path,
    lock_path: str | Path,
    rollback_lpz_path: str | Path,
    target_policy_path: str | Path,
    actor_id: str,
    slot: int,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 120.0,
    truth_table_path: str | Path | None = None,
) -> DeployAdmission:
    if not isinstance(actor_id, str) or not _IDENTIFIER.fullmatch(actor_id):
        raise ValueError("actor_id is not a normalized identifier")
    policy, bound_policy_digest = TargetPolicy.load_bound(target_policy_path)
    if (
        isinstance(slot, bool)
        or not isinstance(slot, int)
        or slot not in policy.allowed_slots
    ):
        raise ValueError("selected slot is not authorized by the target policy")
    route_depends_on_slot = policy.route_depends_on_slot(slot)
    connect_timeout_sec = _bounded_timeout(
        connect_timeout_sec, "connect_timeout_sec", maximum=120.0
    )
    op_timeout_sec = _bounded_timeout(op_timeout_sec, "op_timeout_sec", maximum=900.0)
    lock = ProjectLock.load(lock_path)
    if lock.target_profile != policy.target_profile:
        raise ValueError("project lock and target policy profiles disagree")
    from . import _validate_lpz_archive

    new_lpz = _regular_file(lpz_path, ".lpz")
    rollback_lpz = _regular_file(rollback_lpz_path, ".lpz")
    timer_profile = refuse_test_build_load(
        classification=policy.classification, archive=new_lpz, lock=lock
    )
    refuse_test_build_load(classification=policy.classification, archive=rollback_lpz)
    try:
        _validate_lpz_archive(new_lpz)
        _validate_lpz_archive(rollback_lpz)
    except UploadError as exc:
        raise ValueError(exc.fail_reason) from exc
    artifact = _validate_locked_artifact(new_lpz, build_result_path, lock)
    rollback = _local_lpz_identity(rollback_lpz)
    scenario = (
        DigitalTruthTableScenario.load(truth_table_path)
        if truth_table_path is not None
        else None
    )
    if policy.runtime_truth_table_required and scenario is None:
        raise ValueError("target policy requires a locked runtime truth table")
    policy_digest, policy_size = _hash_file(
        Path(target_policy_path).expanduser().absolute()
    )
    if policy_digest != bound_policy_digest:
        raise ValueError("target policy changed during binding")
    locked_digests = {reference.sha256 for reference in lock.assets}
    if policy_digest not in locked_digests:
        raise ValueError("target policy is not an immutable asset in the project lock")
    if rollback["sha256"] not in locked_digests:
        raise ValueError("rollback LPZ is not an immutable asset in the project lock")
    if scenario is not None and scenario.sha256 not in locked_digests:
        raise ValueError(
            "runtime truth table is not an immutable asset in the project lock"
        )
    if not rollback["compiled_on"]:
        raise ValueError("rollback LPZ has no CompileDateTime identity")
    from simplwin_artifact.ir_preservation import require_ir_preservation

    ir_preservation = require_ir_preservation(new_lpz, rollback_lpz)
    route_preservation = None
    if route_depends_on_slot:
        from simplwin_artifact.route_preservation import require_route_preservation

        route_preservation = require_route_preservation(new_lpz, rollback_lpz)
    route = policy.require_route()
    return DeployAdmission(
        policy=policy,
        route_depends_on_slot=route_depends_on_slot,
        connect_timeout_sec=connect_timeout_sec,
        op_timeout_sec=op_timeout_sec,
        lock=lock,
        new_lpz=new_lpz,
        rollback_lpz=rollback_lpz,
        timer_profile=timer_profile,
        artifact=artifact,
        rollback=rollback,
        scenario=scenario,
        policy_digest=policy_digest,
        policy_size=policy_size,
        ir_preservation=ir_preservation,
        route_preservation=route_preservation,
        route=route,
    )


@dataclass(frozen=True)
class RollbackRestoreResult:
    document: dict[str, Any]

    @property
    def success(self) -> bool:
        return bool(self.document.get("success"))

    @property
    def state(self) -> str:
        return str(self.document.get("state", "aborted"))

    def to_dict(self) -> dict[str, Any]:
        return dict(self.document)


def restore_locked_rollback(
    *,
    lock_path: str | Path,
    rollback_lpz_path: str | Path,
    target_policy_path: str | Path,
    actor_id: str,
    user: str,
    password: str,
    known_hosts: str | Path,
    slot: int,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 120.0,
    upload_fn: Any = None,
    current_lpz_path: str | Path | None = None,
    expected_host: str | None = None,
) -> RollbackRestoreResult:
    if not isinstance(actor_id, str) or not _IDENTIFIER.fullmatch(actor_id):
        raise ValueError("actor_id is not a normalized identifier")
    policy, bound_policy_digest = TargetPolicy.load_bound(target_policy_path)
    if expected_host is not None and expected_host != policy.host:
        raise ValueError("the restore target differs from the approved host")
    if (
        isinstance(slot, bool)
        or not isinstance(slot, int)
        or slot not in policy.allowed_slots
    ):
        raise ValueError("selected slot is not authorized by the target policy")
    route_depends_on_slot = policy.route_depends_on_slot(slot)
    connect_timeout_sec = _bounded_timeout(
        connect_timeout_sec, "connect_timeout_sec", maximum=120.0
    )
    op_timeout_sec = _bounded_timeout(op_timeout_sec, "op_timeout_sec", maximum=900.0)
    lock = ProjectLock.load(lock_path)
    if lock.target_profile != policy.target_profile:
        raise ValueError("project lock and target policy profiles disagree")
    from . import _validate_lpz_archive

    rollback_lpz = _regular_file(rollback_lpz_path, ".lpz")
    refuse_test_build_load(classification=policy.classification, archive=rollback_lpz)
    try:
        _validate_lpz_archive(rollback_lpz)
    except UploadError as exc:
        raise ValueError(exc.fail_reason) from exc
    rollback = _local_lpz_identity(rollback_lpz)
    policy_digest, policy_size = _hash_file(
        Path(target_policy_path).expanduser().absolute()
    )
    if policy_digest != bound_policy_digest:
        raise ValueError("target policy changed during binding")
    locked_digests = {reference.sha256 for reference in lock.assets}
    if policy_digest not in locked_digests:
        raise ValueError("target policy is not an immutable asset in the project lock")
    if rollback["sha256"] not in locked_digests:
        raise ValueError("rollback LPZ is not an immutable asset in the project lock")
    if not rollback["compiled_on"]:
        raise ValueError("rollback LPZ has no CompileDateTime identity")
    route = policy.require_route()
    route_inventory = None
    if route_depends_on_slot:
        from simplwin_artifact.route_preservation import route_inventory as inventory

        route_inventory = inventory(rollback_lpz)

    base: dict[str, Any] = {
        "schema_version": RESTORE_SCHEMA,
        "restore_id": uuid.uuid4().hex,
        "actor_id": actor_id,
        "target": {
            "target_id": policy.target_id,
            "target_profile": policy.target_profile,
            "classification": policy.classification,
            "host": policy.host,
            "port": policy.port,
            "slot": slot,
            "expected_identity_sha256": policy.identity_sha256,
            "policy_sha256": policy_digest,
            "policy_bytes": policy_size,
            "route": route,
        },
        "project": {
            "project_id": lock.project_id,
            "project_sha256": lock.project_sha256,
            "lock_sha256": lock.sha256,
        },
        "rollback_artifact": rollback,
        "started_utc": _utc_now(),
    }
    if route_inventory is not None:
        base["route_dependency"] = route_inventory

    with ExitStack() as stack:
        try:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            prior = BoundLPZ.pin(root / "rollback", rollback_lpz, rollback["sha256"])
            current = prior
            if current_lpz_path is not None:
                path = _regular_file(current_lpz_path, ".lpz")
                current = BoundLPZ.pin(root / "current", path, _hash_file(path)[0])
            current_identity = _local_lpz_identity(current.path)
            client = _open_owned_session(stack, policy, user, password, known_hosts, connect_timeout_sec)
            observed = capture_target_identity_on_client(
                client, op_timeout_sec=min(op_timeout_sec, 30.0)
            )
            base["target"]["observed_identity_sha256"] = observed["identity_sha256"]
            base["target"]["host_key"] = observed["host_key"]
            if observed["identity_sha256"] != policy.identity_sha256:
                return _finish_restore(
                    base,
                    state="aborted",
                    fail_stage="target_identity",
                    fail_reason="observed target identity disagrees with policy",
                )
            current_output = _run_progcomments(client, slot, min(op_timeout_sec, 30.0))
            current_compiled_on = parse_compiled_on(current_output)
            current_test_build = running_test_build(current_output)
            base["pre_state"] = {
                "compiled_on": current_compiled_on,
                "running_test_build": current_test_build,
                "already_reports_rollback": current_compiled_on == rollback["compiled_on"]
                and current_test_build == rollback["test_build"],
            }
            if (not current_compiled_on or current_compiled_on != current_identity["compiled_on"]
                    or current_test_build != current_identity["test_build"]
                    or not current.matches(installed_files(client, slot, op_timeout_sec))):
                raise UploadError("pre_state", "the slot does not match the expected current LPZ")
            if route_depends_on_slot:
                from .route_guard import stage_verified_rollback

                base["rollback_staging"] = stage_verified_rollback(
                    client, prior.path, rollback, slot=slot, timeout=op_timeout_sec
                )
        except UploadError as exc:
            return _finish_restore(
                base,
                state="aborted",
                fail_stage=exc.fail_stage,
                fail_reason=exc.fail_reason,
            )

        if upload_fn is None:
            from . import _upload_once as upload_fn
        restored = _invoke_upload(
            upload_fn,
            prior.path,
            policy,
            user,
            password,
            known_hosts,
            slot,
            connect_timeout_sec,
            op_timeout_sec,
            session=client, archive=prior, current=current,
            assume_mutated_on_exception=False,
        )
        base["transfer"] = restored.to_dict()
        base["verification"] = {
            "compiled_on_local": restored.compiled_on_local,
            "compiled_on_remote": restored.compiled_on_remote,
            "matches_rollback": bool(
                restored.compiled_on_remote
                and restored.compiled_on_remote == rollback["compiled_on"]
            ),
        }
        if restored.success and base["verification"]["matches_rollback"]:
            return _finish_restore(base, state="restored")
        return _finish_restore(
            base,
            state="restore_failed",
            fail_stage=str(restored.fail_stage or "restore_verification"),
            fail_reason=str(
                restored.fail_reason
                or "the slot does not report the rollback artifact's compile identity"
            ),
        )


def _finish_restore(
    base: dict[str, Any],
    *,
    state: str,
    fail_stage: str | None = None,
    fail_reason: str | None = None,
) -> RollbackRestoreResult:
    value = dict(base)
    value.update(
        {
            "success": state == "restored",
            "state": state,
            "fail_stage": fail_stage,
            "fail_reason": fail_reason,
            "finished_utc": _utc_now(),
        }
    )
    value["attestation_sha256"] = sha256(canonical_json(value)).hexdigest()
    return RollbackRestoreResult(value)


def _execute_runtime_scenario(
    scenario: DigitalTruthTableScenario,
    policy: TargetPolicy,
    client,
    slot: int,
    op_timeout_sec: float,
    truth_table_fn: Any,
) -> dict[str, Any]:
    try:
        observed = capture_target_identity_on_client(
            client, op_timeout_sec=min(op_timeout_sec, 30.0)
        )
        if observed["identity_sha256"] != policy.identity_sha256:
            return scenario_failure_report(
                scenario,
                slot=slot,
                fail_stage="target_identity",
                fail_reason="runtime scenario target identity disagrees with policy",
            )
        runner = truth_table_fn or run_digital_truth_table_scenario
        value = runner(client, scenario, slot=slot)
        return _normalize_scenario_result(value, scenario, slot)
    except (UploadError, SessionAuthenticationRefused) as exc:
        stage = (
            "auth"
            if isinstance(exc, SessionAuthenticationRefused)
            else exc.fail_stage
            if isinstance(exc.fail_stage, str)
            and re.fullmatch(r"[a-z0-9._/-]{1,64}", exc.fail_stage)
            else "runtime_scenario"
        )
        return scenario_failure_report(
            scenario,
            slot=slot,
            fail_stage=stage,
            fail_reason="runtime scenario transport or console operation failed",
        )
    except Exception:
        return scenario_failure_report(
            scenario,
            slot=slot,
            fail_stage="runtime_scenario_contract",
            fail_reason="runtime scenario provider returned an invalid result",
        )


def _normalize_scenario_result(
    value: Any, scenario: DigitalTruthTableScenario, slot: int
) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != {
        "schema_version",
        "scenario_id",
        "scenario_sha256",
        "slot",
        "passed",
        "fail_stage",
        "fail_reason",
        "steps",
        "cleanup",
    }:
        raise ValueError("runtime scenario result contract is malformed")
    if (
        value.get("schema_version") != "simplwin.digital-truth-table-scenario-result/v1"
        or value.get("scenario_id") != scenario.scenario_id
        or value.get("scenario_sha256") != scenario.sha256
        or value.get("slot") != slot
        or not isinstance(value.get("passed"), bool)
    ):
        raise ValueError("runtime scenario result identity is invalid")
    steps = value.get("steps")
    if not isinstance(steps, list) or len(steps) > len(scenario.steps):
        raise ValueError("runtime scenario result steps are invalid")
    normalized_steps: list[dict[str, Any]] = []
    for index, item in enumerate(steps):
        expected = scenario.steps[index]
        if not isinstance(item, Mapping) or set(item) != {
            "name",
            "input_signum",
            "input_value",
            "restore_input_value",
            "observed_input_value",
            "output_signum",
            "expected_output_value",
            "observed_output_value",
            "matched",
            "latency_sec",
            "evidence_sha256",
        }:
            raise ValueError("runtime scenario step result contract is malformed")
        observed_input = item.get("observed_input_value")
        observed_output = item.get("observed_output_value")
        if observed_input is not None:
            observed_input = _result_digital(observed_input)
        if observed_output is not None:
            observed_output = _result_digital(observed_output)
        matched = item.get("matched")
        latency = item.get("latency_sec")
        evidence_sha256 = item.get("evidence_sha256")
        if (
            item.get("name") != expected.name
            or type(item.get("input_signum")) is not int
            or item.get("input_signum") != expected.input_signum
            or type(item.get("input_value")) is not int
            or item.get("input_value") != expected.input_value
            or type(item.get("restore_input_value")) is not int
            or item.get("restore_input_value") != expected.restore_input_value
            or type(item.get("output_signum")) is not int
            or item.get("output_signum") != expected.output_signum
            or type(item.get("expected_output_value")) is not int
            or item.get("expected_output_value") != expected.expected_output_value
            or not isinstance(matched, bool)
            or matched
            != (
                observed_input == expected.input_value
                and observed_output == expected.expected_output_value
            )
            or isinstance(latency, bool)
            or not isinstance(latency, (int, float))
            or not math.isfinite(float(latency))
            or not 0 <= float(latency) <= 300
            or not isinstance(evidence_sha256, str)
            or not _DIGEST.fullmatch(evidence_sha256)
        ):
            raise ValueError("runtime scenario step result facts are invalid")
        normalized_steps.append(
            {
                "name": expected.name,
                "input_signum": expected.input_signum,
                "input_value": expected.input_value,
                "restore_input_value": expected.restore_input_value,
                "observed_input_value": observed_input,
                "output_signum": expected.output_signum,
                "expected_output_value": expected.expected_output_value,
                "observed_output_value": observed_output,
                "matched": matched,
                "latency_sec": round(float(latency), 3),
                "evidence_sha256": evidence_sha256,
            }
        )
    restore_by_signum: dict[int, int] = {}
    for step in scenario.steps:
        restore_by_signum.setdefault(step.input_signum, step.restore_input_value)
    cleanup = value.get("cleanup")
    if not isinstance(cleanup, list) or len(cleanup) > len(restore_by_signum):
        raise ValueError("runtime scenario cleanup results are invalid")
    normalized_cleanup: list[dict[str, Any]] = []
    expected_cleanup = list(restore_by_signum.items())
    for index, item in enumerate(cleanup):
        signum, restore_value = expected_cleanup[index]
        if not isinstance(item, Mapping) or set(item) != {
            "input_signum",
            "restore_input_value",
            "observed_input_value",
            "matched",
            "latency_sec",
            "evidence_sha256",
        }:
            raise ValueError("runtime scenario cleanup result contract is malformed")
        observed = item.get("observed_input_value")
        if observed is not None:
            observed = _result_digital(observed)
        matched = item.get("matched")
        latency = item.get("latency_sec")
        evidence_sha256 = item.get("evidence_sha256")
        if (
            type(item.get("input_signum")) is not int
            or item.get("input_signum") != signum
            or type(item.get("restore_input_value")) is not int
            or item.get("restore_input_value") != restore_value
            or not isinstance(matched, bool)
            or matched != (observed == restore_value)
            or isinstance(latency, bool)
            or not isinstance(latency, (int, float))
            or not math.isfinite(float(latency))
            or not 0 <= float(latency) <= 300
            or not isinstance(evidence_sha256, str)
            or not _DIGEST.fullmatch(evidence_sha256)
        ):
            raise ValueError("runtime scenario cleanup result facts are invalid")
        normalized_cleanup.append(
            {
                "input_signum": signum,
                "restore_input_value": restore_value,
                "observed_input_value": observed,
                "matched": matched,
                "latency_sec": round(float(latency), 3),
                "evidence_sha256": evidence_sha256,
            }
        )
    passed = value["passed"]
    fail_stage = value.get("fail_stage")
    fail_reason = value.get("fail_reason")
    if passed:
        if (
            len(normalized_steps) != len(scenario.steps)
            or not all(item["matched"] for item in normalized_steps)
            or len(normalized_cleanup) != len(expected_cleanup)
            or not all(item["matched"] for item in normalized_cleanup)
            or fail_stage is not None
            or fail_reason is not None
        ):
            raise ValueError("passing runtime scenario result is inconsistent")
    elif (
        not isinstance(fail_stage, str)
        or not re.fullmatch(r"[a-z0-9._/-]{1,64}", fail_stage)
        or not isinstance(fail_reason, str)
        or not 1 <= len(fail_reason) <= 512
        or any(ord(character) < 0x20 for character in fail_reason)
    ):
        raise ValueError("failing runtime scenario result is inconsistent")
    return {
        "schema_version": value["schema_version"],
        "scenario_id": scenario.scenario_id,
        "scenario_sha256": scenario.sha256,
        "slot": slot,
        "passed": passed,
        "fail_stage": fail_stage,
        "fail_reason": fail_reason,
        "steps": normalized_steps,
        "cleanup": normalized_cleanup,
    }


def _result_digital(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value not in (0, 1):
        raise ValueError("runtime scenario observed value is invalid")
    return value


def _validate_locked_artifact(
    lpz_path: str | Path,
    build_result_path: str | Path,
    lock: ProjectLock,
) -> dict[str, Any]:
    lpz = _regular_file(lpz_path, ".lpz")
    build_path = _regular_file(build_result_path, ".json")
    if build_path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("build result exceeds 32 MiB")
    try:
        value = json.loads(build_path.read_bytes(), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("build result is not valid UTF-8 JSON") from exc
    if (
        not isinstance(value, dict)
        or value.get("schema_version") != "simpl-compiler.project-result/v1"
        or value.get("success") is not True
        or value.get("operation") != "program.compile.native"
    ):
        raise ValueError("build result is not a successful locked native SMW build")
    project = value.get("project")
    artifacts = value.get("artifacts")
    if not isinstance(project, dict) or not isinstance(artifacts, list):
        raise ValueError("build result project/artifact contract is malformed")
    if (
        project.get("project_id") != lock.project_id
        or project.get("project_sha256") != lock.project_sha256
        or project.get("lock_sha256") != lock.sha256
        or project.get("target_profile") != lock.target_profile
    ):
        raise ValueError("build result and project lock identities disagree")
    digest, size = _hash_file(lpz)
    candidates = [
        item
        for item in artifacts
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and str(item["name"]).casefold().endswith(".lpz")
    ]
    if len(candidates) != 1 or (
        candidates[0].get("sha256"),
        candidates[0].get("bytes"),
    ) != (digest, size):
        raise ValueError("LPZ bytes disagree with the locked build result")
    build_digest, _ = _hash_file(build_path)
    return {
        "name": lpz.name,
        "sha256": digest,
        "bytes": size,
        "build_result_sha256": build_digest,
        "provider": "cleanroom-native",
    }


def _invoke_upload(
    upload_fn: Any,
    lpz_path: str | Path,
    policy: TargetPolicy,
    user: str,
    password: str,
    known_hosts: str | Path,
    slot: int,
    connect_timeout_sec: float,
    op_timeout_sec: float,
    *,
    assume_mutated_on_exception: bool,
    session=None,
    archive: BoundLPZ | None = None,
    current: BoundLPZ | None = None,
    recovering: bool = False,
) -> UploadResult:
    refuse_test_build_load(classification=policy.classification, archive=lpz_path)
    if session is None or archive is None or current is None:
        raise ValueError("a deployment session and both bound archives are required")

    def check_current():
        inventory = installed_files(session, slot, op_timeout_sec)
        if not current.matches(inventory) and not (recovering and archive.matches(inventory, staged=current.digest)):
            raise UploadError("pre_state", "the slot changed before the upload")

    try:
        archive.verify_file()
        current.verify_file()
        check_current()
    except (OSError, UploadError) as exc:
        return UploadResult(success=False, fail_stage=getattr(exc, "fail_stage", "invalid_input"),
                            fail_reason="the installed files or bound LPZ no longer match")
    try:
        result = upload_fn(
            lpz_path,
            policy.host,
            user,
            password,
            known_hosts=known_hosts,
            port=policy.port,
            slot=slot,
            verify=True,
            session=session,
            expected_sha256=archive.digest,
            before_copy=check_current,
            connect_timeout_sec=connect_timeout_sec,
            op_timeout_sec=op_timeout_sec,
        )
    except (UploadError, SessionAuthenticationRefused) as exc:
        result = UploadResult(
            success=False,
            fail_stage=(
                "auth" if isinstance(exc, SessionAuthenticationRefused) else exc.fail_stage
            ),
            fail_reason=(
                "authentication refused"
                if isinstance(exc, SessionAuthenticationRefused)
                else exc.fail_reason
            ),
        )
        if assume_mutated_on_exception:
            result.program_path = "mutation-state-unknown"
        return result
    except Exception as exc:
        result = UploadResult(
            success=False,
            fail_stage="operation_exception",
            fail_reason=f"{type(exc).__name__} at the bounded upload boundary",
        )
        if assume_mutated_on_exception:
            result.program_path = "mutation-state-unknown"
        return result
    if not isinstance(result, UploadResult):
        invalid = UploadResult(
            success=False,
            fail_stage="operation_contract",
            fail_reason="upload provider returned an invalid result contract",
        )
        if assume_mutated_on_exception:
            invalid.program_path = "mutation-state-unknown"
        return invalid
    if result.success:
        try:
            verified = (result.local_sha256 == result.staged_sha256 == result.program_sha256 == archive.digest
                        and archive.matches(installed_files(session, slot, op_timeout_sec)))
        except UploadError:
            verified = False
        if not verified:
            result.success = False
            result.fail_stage = "verify"
            result.fail_reason = "the installed files do not match the admitted LPZ"
    return result


def _local_lpz_identity(path: str | Path) -> dict[str, Any]:
    candidate = _regular_file(path, ".lpz")
    digest, size = _hash_file(candidate)
    return {
        "name": candidate.name,
        "sha256": digest,
        "bytes": size,
        "compiled_on": _read_local_compiled_on(candidate),
        "test_build": local_test_build(candidate),
    }


def _regular_file(path: str | Path, suffix: str) -> Path:
    candidate = Path(path).expanduser().absolute()
    if (
        candidate.is_symlink()
        or not candidate.is_file()
        or candidate.suffix.casefold() != suffix
    ):
        raise ValueError(f"expected a regular non-symlink {suffix} file")
    return candidate


def _bounded_timeout(value: float, name: str, *, maximum: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not 0 < float(value) <= maximum
    ):
        raise ValueError(f"{name} must be greater than zero and at most {maximum:g}s")
    return float(value)


def _hash_file(path: Path) -> tuple[str, int]:
    digest = sha256()
    total = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(chunk)
            if total > 2 * 1024**3:
                raise ValueError("deployment input exceeds 2 GiB")
            digest.update(chunk)
    return digest.hexdigest(), total


def _finish(
    base: dict[str, Any],
    *,
    state: str,
    fail_stage: str | None = None,
    fail_reason: str | None = None,
) -> TransactionalDeployResult:
    value = dict(base)
    value.update(
        {
            "success": state == "committed",
            "state": state,
            "fail_stage": fail_stage,
            "fail_reason": fail_reason,
            "finished_utc": _utc_now(),
        }
    )
    value["attestation_sha256"] = sha256(canonical_json(value)).hexdigest()
    return TransactionalDeployResult(value)


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result
