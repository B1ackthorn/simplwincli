from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
from typing import Any, Mapping
import uuid

from simplwin_assets import canonical_json
from simplwin_assets import AssetStore
from simplwin_assets.store import AssetStoreError
from simplwin_project import ProjectLock, refuse_test_build_load

from .transaction import (
    _IDENTIFIER,
    TargetPolicy,
    TransactionalDeployResult,
    deploy_transactional,
)


BUILD_DEPLOY_SCHEMA = "simplwin.build-deploy-transaction/v1"
BUILD_DEPLOY_PLAN_SCHEMA = "simplwin.build-deploy-plan/v1"

BUILD_PROVIDER = "cleanroom-native"
BUILD_OPERATION = "program.compile.native"

DEFAULT_COMPILED_ON = None

BUILD_DEPLOY_STATES = (
    "build_failed",
    "deploy_refused",
    "aborted",
    "committed",
    "rolled_back",
    "rollback_failed",
)


class FreshBuildError(ValueError):
    """The published build could not be proven to be this run's own build."""


@dataclass(frozen=True)
class BuildDeployResult:
    report: Mapping[str, Any]

    @property
    def success(self) -> bool:
        return self.report.get("success") is True

    @property
    def state(self) -> str:
        return str(self.report.get("state", "unknown"))

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(self.report, sort_keys=True))


def build_and_deploy_transactional(
    *,
    manifest_path: str | Path,
    lock_path: str | Path,
    store_path: str | Path,
    build_output_dir: str | Path,
    rollback_lpz_path: str | Path,
    target_policy_path: str | Path,
    actor_id: str,
    user: str,
    password: str,
    known_hosts: str | Path,
    slot: int,
    project_root: str | Path | None = None,
    work_root: str | Path | None = None,
    offline: bool = False,
    allow_integrity_errors: bool = False,
    compiled_on: str | None = DEFAULT_COMPILED_ON,
    event_sched_bit_mask: int | None = None,
    truth_table_path: str | Path | None = None,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 120.0,
    upload_fn: Any = None,
    truth_table_fn: Any = None,
    plan_only: bool = False,
    running_compiled_on: str | None = None,
    expected_host: str | None = None,
) -> BuildDeployResult:
    started = _utc_now()
    run_id = uuid.uuid4().hex
    schema = BUILD_DEPLOY_PLAN_SCHEMA if plan_only else BUILD_DEPLOY_SCHEMA
    # Check authorization before building or creating its output directory.
    _preflight(
        actor_id=actor_id,
        lock_path=lock_path,
        store_path=store_path,
        source_root=(
            project_root if project_root is not None else Path(manifest_path).expanduser().parent
        ),
        target_policy_path=target_policy_path,
        slot=slot,
    )

    from simpl_compiler.native import UnsupportedProgram, write_result
    from simpl_compiler.project_build import (
        LockedProjectBuildError,
        compile_locked_project,
    )

    try:
        built = compile_locked_project(
            manifest_path,
            lock_path,
            store_path,
            project_root=project_root,
            work_root=work_root,
            offline=offline,
            allow_integrity_errors=allow_integrity_errors,
            compiled_on=compiled_on,
            event_sched_bit_mask=event_sched_bit_mask,
        )
        destination = write_result(built, build_output_dir)
    except UnsupportedProgram as exc:
        return _finish(
            _base(run_id, actor_id, started, schema=schema),
            build=_failed_build(_unsupported_detail(exc)),
            deploy=None,
            state="build_failed",
            fail_stage="build",
            fail_reason="locked native build refused this program",
        )
    except (LockedProjectBuildError, OSError, ValueError, RuntimeError) as exc:
        return _finish(
            _base(run_id, actor_id, started, schema=schema),
            build=_failed_build(_error_detail(exc)),
            deploy=None,
            state="build_failed",
            fail_stage="build",
            fail_reason=str(exc),
        )

    try:
        published = _published_fresh_build(built, destination)
    except FreshBuildError as exc:
        return _finish(
            _base(run_id, actor_id, started, schema=schema),
            build=_failed_build(
                _error_detail(exc), output_dir=str(destination.absolute())
            ),
            deploy=None,
            state="build_failed",
            fail_stage="build_publication",
            fail_reason=str(exc),
        )

    build_section = {
        "performed": True,
        "success": True,
        "provider": BUILD_PROVIDER,
        "operation": BUILD_OPERATION,
        "output_dir": str(destination.absolute()),
        "artifact": {
            "name": published["lpz_name"],
            "sha256": published["lpz_sha256"],
            "bytes": published["lpz_bytes"],
        },
        "build_result_sha256": published["build_result_sha256"],
        "project": dict(published["project"]),
        "error": None,
    }

    if plan_only:
        from .deploy_plan import plan_deploy

        plan = plan_deploy(
            lpz_path=published["lpz_path"],
            build_result_path=published["build_result_path"],
            lock_path=lock_path,
            rollback_lpz_path=rollback_lpz_path,
            target_policy_path=target_policy_path,
            actor_id=actor_id,
            slot=slot,
            user=user,
            known_hosts=known_hosts,
            truth_table_path=truth_table_path,
            running_compiled_on=running_compiled_on,
            connect_timeout_sec=connect_timeout_sec,
            op_timeout_sec=op_timeout_sec,
        )
        return _finish_plan(_base(run_id, actor_id, started, schema=schema), build=build_section, plan=plan)

    try:
        deployed: TransactionalDeployResult = deploy_transactional(
            expected_host=expected_host,
            lpz_path=published["lpz_path"],
            build_result_path=published["build_result_path"],
            lock_path=lock_path,
            rollback_lpz_path=rollback_lpz_path,
            target_policy_path=target_policy_path,
            actor_id=actor_id,
            user=user,
            password=password,
            known_hosts=known_hosts,
            slot=slot,
            connect_timeout_sec=connect_timeout_sec,
            op_timeout_sec=op_timeout_sec,
            truth_table_path=truth_table_path,
            upload_fn=upload_fn,
            truth_table_fn=truth_table_fn,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        return _finish(
            _base(run_id, actor_id, started, schema=schema),
            build=build_section,
            deploy=None,
            state="deploy_refused",
            fail_stage="deploy_input",
            fail_reason=str(exc),
        )

    report = deployed.to_dict()
    return _finish(
        _base(run_id, actor_id, started),
        build=build_section,
        deploy=report,
        state=str(report.get("state", "aborted")),
        fail_stage=report.get("fail_stage"),
        fail_reason=report.get("fail_reason"),
    )


def _preflight(
    *,
    actor_id: str,
    lock_path: str | Path,
    store_path: str | Path,
    source_root: str | Path,
    target_policy_path: str | Path,
    slot: int,
) -> None:
    if not isinstance(actor_id, str) or not _IDENTIFIER.fullmatch(actor_id):
        raise ValueError("actor_id is not a normalized identifier")
    policy = TargetPolicy.load(target_policy_path)
    if (
        isinstance(slot, bool)
        or not isinstance(slot, int)
        or slot not in policy.allowed_slots
    ):
        raise ValueError("selected slot is not authorized by the target policy")
    policy.route_depends_on_slot(slot)
    lock = ProjectLock.load(lock_path)
    if lock.target_profile != policy.target_profile:
        raise ValueError("project lock and target policy profiles disagree")
    try:
        store = AssetStore(store_path)
    except AssetStoreError:
        store = None
    refuse_test_build_load(classification=policy.classification, lock=lock, store=store)
    for entrypoint in lock.source_digests:
        source = Path(source_root).expanduser().joinpath(*PurePosixPath(entrypoint).parts)
        if source.suffix.lower() == ".smw" and source.is_file():
            refuse_test_build_load(classification=policy.classification, source=source)


def _published_fresh_build(built: Any, destination: Path) -> dict[str, Any]:
    report = built.report
    if (
        not isinstance(report, Mapping)
        or report.get("success") is not True
        or report.get("operation") != BUILD_OPERATION
        or report.get("provider") != BUILD_PROVIDER
    ):
        raise FreshBuildError("locked build did not report a successful native SMW")
    names = sorted(
        name
        for name in built.artifacts
        if isinstance(name, str) and name.casefold().endswith(".lpz")
    )
    if len(names) != 1:
        raise FreshBuildError("locked native build did not produce exactly one LPZ")
    name = names[0]
    payload = built.artifacts[name]
    digest, size = sha256(payload).hexdigest(), len(payload)
    declared = [
        item
        for item in report.get("artifacts", [])
        if isinstance(item, Mapping) and item.get("name") == name
    ]
    if len(declared) != 1 or (
        declared[0].get("sha256"),
        declared[0].get("bytes"),
    ) != (digest, size):
        raise FreshBuildError("build result and built LPZ bytes disagree")

    lpz_path = destination / name
    build_result_path = destination / "compile-result.json"
    if (
        lpz_path.is_symlink()
        or not lpz_path.is_file()
        or build_result_path.is_symlink()
        or not build_result_path.is_file()
    ):
        raise FreshBuildError("published build is not two regular non-symlink files")
    on_disk = lpz_path.read_bytes()
    if sha256(on_disk).hexdigest() != digest or len(on_disk) != size:
        raise FreshBuildError("published LPZ is not the LPZ this build produced")
    raw_result = build_result_path.read_bytes()
    try:
        published_report = json.loads(raw_result)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise FreshBuildError("published build result is not valid UTF-8 JSON") from exc
    if canonical_json(published_report) != canonical_json(dict(report)):
        raise FreshBuildError(
            "published build result is not the result this build produced"
        )
    project = report.get("project")
    if not isinstance(project, Mapping):
        raise FreshBuildError("build result project identity is malformed")
    return {
        "lpz_path": lpz_path,
        "lpz_name": name,
        "lpz_sha256": digest,
        "lpz_bytes": size,
        "build_result_path": build_result_path,
        "build_result_sha256": sha256(raw_result).hexdigest(),
        "project": {
            key: project.get(key)
            for key in ("project_id", "project_sha256", "lock_sha256", "target_profile")
        },
    }


def _base(
    run_id: str,
    actor_id: str,
    started: str,
    *,
    schema: str = BUILD_DEPLOY_SCHEMA,
    provider: str = BUILD_PROVIDER,
) -> dict[str, Any]:
    return {
        "schema_version": schema,
        "run_id": run_id,
        "actor_id": actor_id,
        "provider": provider,
        "caller_supplied_artifact": False,
        "started_utc": started,
    }


def _failed_build(
    error: Mapping[str, Any], *, output_dir: str | None = None
) -> dict[str, Any]:
    return {
        "performed": True,
        "success": False,
        "provider": BUILD_PROVIDER,
        "operation": None,
        "output_dir": output_dir,
        "artifact": None,
        "build_result_sha256": None,
        "project": None,
        "error": dict(error),
    }


def _unsupported_detail(exc: Any) -> dict[str, Any]:
    report = getattr(exc, "report", None)
    detail = {"error": "UnsupportedProgram", "detail": str(exc)}
    if isinstance(report, Mapping):
        code = report.get("code")
        if isinstance(code, str):
            detail["code"] = code
    return detail


def _error_detail(exc: BaseException) -> dict[str, Any]:
    detail: dict[str, Any] = {"error": type(exc).__name__, "detail": str(exc)}
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code:
        detail["code"] = code
    return detail


def _finish(
    base: dict[str, Any],
    *,
    build: Mapping[str, Any],
    deploy: Mapping[str, Any] | None,
    state: str,
    fail_stage: Any,
    fail_reason: Any,
) -> BuildDeployResult:
    if state not in BUILD_DEPLOY_STATES:
        raise FreshBuildError(f"unknown build-and-deploy state: {state}")
    value = dict(base)
    value.update(
        {
            "build": dict(build),
            "deploy": dict(deploy) if deploy is not None else None,
            "target_contact_attempted": deploy is not None,
            "success": state == "committed" and (deploy or {}).get("success") is True,
            "state": state,
            "fail_stage": _bounded_text(fail_stage, 64),
            "fail_reason": _bounded_text(fail_reason, 2048),
            "finished_utc": _utc_now(),
        }
    )
    value["attestation_sha256"] = sha256(canonical_json(value)).hexdigest()
    return BuildDeployResult(value)


def _finish_plan(base: dict[str, Any], *, build: Mapping[str, Any], plan: Mapping[str, Any]) -> BuildDeployResult:
    failed = [item for item in plan["checks"] if item["status"] == "failed"]
    value = dict(base)
    value.update(
        {
            "build": dict(build),
            "deploy": None,
            "plan": dict(plan),
            "target_contact_attempted": False,
            "success": not failed,
            "state": "deploy_refused" if failed else "planned",
            "fail_stage": "plan" if failed else None,
            "fail_reason": _bounded_text("; ".join(f"{item['check']}: {item['detail']}" for item in failed), 2048) if failed else None,
            "finished_utc": _utc_now(),
        }
    )
    value["attestation_sha256"] = sha256(canonical_json(value)).hexdigest()
    return BuildDeployResult(value)


def _bounded_text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    return str(value)[:limit]


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
