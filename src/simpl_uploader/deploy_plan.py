from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._transport import UploadError
from .transaction import DeployAdmission, TargetPolicy, admit_deploy

DEPLOY_PLAN_SCHEMA = "simplwin.deploy-plan/v1"
#: Keep a login in reserve for operator recovery if the shared session is lost.
LOGIN_MARGIN = 1

ADMISSION_CHECKS = {
    "actor": "the actor id is a normalized identifier",
    "slot": "the target policy authorizes the slot",
    "target_profile": "the lock's target profile is the policy's",
    "test_build": "neither archive is a test build this policy refuses",
    "archives": "the candidate and the rollback are well-formed LPZ archives",
    "artifact_identity": "the candidate is the lock's own successful build, byte for byte",
    "truth_table": "the policy's runtime truth table requirement is met",
    "pinned_assets": "the target policy, the rollback and any truth table are immutable assets of the lock",
    "rollback_identity": "the rollback carries a CompileDateTime",
    "ir_preservation": "the candidate keeps the rollback's IR bindings",
}
AT_CONTACT = ("host_key", "target_identity")


def plan_deploy(
    *,
    lpz_path: str | Path,
    build_result_path: str | Path,
    lock_path: str | Path,
    rollback_lpz_path: str | Path,
    target_policy_path: str | Path,
    actor_id: str,
    slot: int,
    user: str,
    known_hosts: str | Path,
    truth_table_path: str | Path | None = None,
    running_compiled_on: str | None = None,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 120.0,
) -> dict[str, Any]:
    try:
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
    except UploadError as exc:
        return _document(None, [_check("admission", "failed", exc.fail_reason)], actor_id, slot)
    except (OSError, ValueError, RuntimeError) as exc:
        return _document(None, [_check("admission", "failed", str(exc))], actor_id, slot)
    checks = [_check(name, "passed", detail) for name, detail in ADMISSION_CHECKS.items()]
    if admitted.route_preservation is not None:
        checks.append(_check("route_preservation", "passed", "the candidate keeps the route the slot depends on"))
    checks.append(_check("route", "passed", "the configured route matches the policy"))
    checks.append(_running(admitted, running_compiled_on))
    checks.append(_known_hosts(known_hosts))
    checks.append(_console(admitted.policy))
    checks.append(_logins(admitted.policy, user, admitted.logins()))
    return _document(admitted, checks, actor_id, slot)


def _check(name: str, status: str, detail: str) -> dict[str, str]:
    return {"check": name, "status": status, "detail": detail}


def _running(admitted: DeployAdmission, stamp: str | None) -> dict[str, str]:
    compiled_on = admitted.rollback["compiled_on"]
    if stamp is not None and stamp.strip() != compiled_on:
        return _check("rollback_is_running", "failed",
                      f"the supplied time {stamp.strip()!r} differs from the rollback time {compiled_on!r}")
    return _check(
        "rollback_is_running", "at_contact",
        f"verify the slot's Compiled On ({compiled_on!r}), test-build marker and installed files against the rollback",
    )


def _known_hosts(path: str | Path) -> dict[str, str]:
    candidate = Path(path).expanduser()
    if candidate.is_symlink() or not candidate.is_file():
        return _check("known_hosts", "failed", "the pinned host-key file is not a regular file")
    return _check("known_hosts", "passed", "the pinned host-key file is a regular file")


def _console(policy: TargetPolicy) -> dict[str, str]:
    from simplwin_session.lease import SessionLeaseError, TargetKey, owner_of

    try:
        holder = owner_of(TargetKey(policy.host, policy.port))
    except (OSError, ValueError, TypeError, SessionLeaseError) as exc:
        return _check("console_owner", "failed", f"the console lease cannot be read: {exc}")
    if holder is None:
        return _check("console_owner", "passed", "no live session owns the console")
    return _check("console_owner", "failed", f"a live session (pid {holder.get('pid', '?')}) owns the console")


def _logins(policy: TargetPolicy, user: str, logins: dict[str, int]) -> dict[str, str]:
    from simplwin_session.auth_ledger import AccountKey, AuthLedger
    from simplwin_session.route import has_legacy_alias, route_for

    spend = sum(logins.values())
    need = spend + LOGIN_MARGIN
    parts = ", ".join(f"{name} {count}" for name, count in logins.items() if count)
    reason = f"this deployment needs {need}: at most {spend} ({parts}) and {LOGIN_MARGIN} spare"
    try:
        route = route_for(policy.host)
        hosts = [route.ssh_host(policy.host)]
        if hosts[0] != policy.host and has_legacy_alias(policy.host, route):
            hosts.append(policy.host)
        ledger = AuthLedger()
        statuses = [ledger.status(AccountKey(host, policy.port, user)) for host in hosts]
    except (OSError, ValueError, RuntimeError) as exc:
        return _check("login_budget", "failed", f"the login ledger cannot be read: {exc}")
    blocked = [status for status in statuses if not status["admissible"]]
    if blocked:
        return _check("login_budget", "failed", f"{blocked[0]['blocked_code']}: {blocked[0]['blocked_reason']}")
    cap = int(statuses[0]["cap_per_window"])
    left = min(cap - int(status["charged_in_window"]) for status in statuses)
    verdict = "failed" if left < need else "passed"
    return _check("login_budget", verdict, f"{left} of {cap} logins left in the window; {reason}")


def _document(admitted: DeployAdmission | None, checks: list[dict[str, str]], actor_id: str, slot: int) -> dict[str, Any]:
    value: dict[str, Any] = {
        "schema_version": DEPLOY_PLAN_SCHEMA,
        "actor_id": actor_id,
        "slot": slot,
        "target_contact_attempted": False,
        "success": all(item["status"] != "failed" for item in checks),
        "checks": checks,
        "at_contact": [*AT_CONTACT, *(item["check"] for item in checks if item["status"] == "at_contact")],
        "planned_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    if admitted is not None:
        base = admitted.base(actor_id=actor_id, slot=slot)
        for key in ("target", "project", "artifact", "rollback_artifact", "ir_preservation", "runtime_scenario", "route_preservation"):
            if key in base:
                value[key] = base[key]
    return value
