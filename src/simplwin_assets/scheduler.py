"""External timers invoke the scheduler; registry records deduplicate runs and acknowledgements."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Mapping

from .models import canonical_json, require_identifier
from .store import AssetNotFoundError, AssetStore
from .sources import SourceError
from .updates import UpdateConfigError, UpdateCoordinator


SCHEDULE_SCHEMA = "simplwin.asset-update-schedule/v1"
RUN_SCHEMA = "simplwin.asset-update-run/v1"
NOTIFICATION_SCHEMA = "simplwin.asset-update-notification/v1"
RETENTION_SCHEMA = "simplwin.asset-retention-report/v1"


@dataclass(frozen=True)
class UpdateSchedule:
    schedule_id: str
    minimum_interval_seconds: int
    keep_recent_candidates: int
    minimum_candidate_age_days: int

    def __post_init__(self) -> None:
        require_identifier(self.schedule_id, "schedule_id")
        if (
            isinstance(self.minimum_interval_seconds, bool)
            or not isinstance(self.minimum_interval_seconds, int)
            or not 60 <= self.minimum_interval_seconds <= 31 * 24 * 60 * 60
        ):
            raise UpdateConfigError(
                "minimum_interval_seconds must be between 60 and 2678400"
            )
        if (
            isinstance(self.keep_recent_candidates, bool)
            or not isinstance(self.keep_recent_candidates, int)
            or not 1 <= self.keep_recent_candidates <= 100
        ):
            raise UpdateConfigError("keep_recent_candidates must be between 1 and 100")
        if (
            isinstance(self.minimum_candidate_age_days, bool)
            or not isinstance(self.minimum_candidate_age_days, int)
            or not 1 <= self.minimum_candidate_age_days <= 3650
        ):
            raise UpdateConfigError(
                "minimum_candidate_age_days must be between 1 and 3650"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEDULE_SCHEMA,
            "schedule_id": self.schedule_id,
            "minimum_interval_seconds": self.minimum_interval_seconds,
            "retention": {
                "keep_recent_candidates": self.keep_recent_candidates,
                "minimum_candidate_age_days": self.minimum_candidate_age_days,
                "automatic_deletion": False,
            },
            "automatic_acquisition": False,
            "automatic_promotion": False,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UpdateSchedule":
        expected = {
            "schema_version",
            "schedule_id",
            "minimum_interval_seconds",
            "retention",
            "automatic_acquisition",
            "automatic_promotion",
        }
        if set(value) != expected or value.get("schema_version") != SCHEDULE_SCHEMA:
            raise UpdateConfigError("update schedule keys/schema are invalid")
        if value.get("automatic_acquisition") is not False:
            raise UpdateConfigError("scheduled acquisition must remain operator-controlled")
        if value.get("automatic_promotion") is not False:
            raise UpdateConfigError("scheduled promotion is prohibited")
        retention = value.get("retention")
        if not isinstance(retention, Mapping) or set(retention) != {
            "keep_recent_candidates",
            "minimum_candidate_age_days",
            "automatic_deletion",
        }:
            raise UpdateConfigError("update schedule retention policy is invalid")
        if retention.get("automatic_deletion") is not False:
            raise UpdateConfigError(
                "automatic deletion is prohibited while offline project locks may exist"
            )
        return cls(
            schedule_id=require_identifier(value.get("schedule_id"), "schedule_id"),
            minimum_interval_seconds=value.get("minimum_interval_seconds"),
            keep_recent_candidates=retention.get("keep_recent_candidates"),
            minimum_candidate_age_days=retention.get("minimum_candidate_age_days"),
        )


class UpdateScheduler:
    def __init__(self, *, coordinator: UpdateCoordinator | None = None) -> None:
        self.coordinator = coordinator or UpdateCoordinator()

    def run(
        self,
        schedule: UpdateSchedule,
        source_config: Mapping[str, Any],
        store: AssetStore,
        *,
        force: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        observed_at = _utc(now)
        source_config_sha256 = sha256(canonical_json(dict(source_config))).hexdigest()
        latest = store.latest_update_run(schedule.schedule_id)
        due, next_due_utc = _due(
            latest,
            source_config_sha256,
            schedule.minimum_interval_seconds,
            observed_at,
            force=force,
        )
        if not due:
            return {
                "schema_version": "simplwin.asset-update-evaluation/v1",
                "schedule_id": schedule.schedule_id,
                "due": False,
                "checked_upstream": False,
                "latest_run_id": latest["run_id"] if latest else None,
                "next_due_utc": _format_utc(next_due_utc),
                "automatic_acquisition": False,
                "automatic_promotion": False,
            }

        try:
            plan = self.coordinator.discover(source_config)
        except (UpdateConfigError, SourceError, OSError) as exc:
            return self._record_failure(
                schedule,
                store,
                latest=latest,
                source_config_sha256=source_config_sha256,
                observed_at=observed_at,
                error=exc,
            )
        plan_document = plan.to_dict()
        plan_sha256 = plan.sha256
        previous_plan_sha256 = None if latest is None else latest["plan_sha256"]
        previous_config_sha256 = (
            None if latest is None else latest["source_config_sha256"]
        )
        plan_changed = previous_plan_sha256 != plan_sha256
        config_changed = previous_config_sha256 != source_config_sha256

        missing_assets: list[dict[str, str]] = []
        known_assets: list[dict[str, str]] = []
        for candidate in plan.candidates:
            identity = {"asset_id": candidate.asset_id, "version": candidate.version}
            try:
                store.get_asset(candidate.asset_id, candidate.version)
            except AssetNotFoundError:
                missing_assets.append(identity)
            else:
                known_assets.append(identity)

        snapshot_versions = plan.snapshot_versions()
        missing_snapshots: list[dict[str, str]] = []
        known_snapshots: list[dict[str, str]] = []
        for snapshot_id, version in sorted(snapshot_versions.items()):
            identity = {"snapshot_id": snapshot_id, "version": version}
            try:
                store.get_snapshot(snapshot_id, version)
            except AssetNotFoundError:
                missing_snapshots.append(identity)
            else:
                known_snapshots.append(identity)

        status = "updates-available" if missing_assets or missing_snapshots else "current"
        occurred_utc = _format_utc(observed_at)
        core = {
            "schema_version": RUN_SCHEMA,
            "schedule_id": schedule.schedule_id,
            "occurred_utc": occurred_utc,
            "source_config_sha256": source_config_sha256,
            "plan_sha256": plan_sha256,
            "previous_plan_sha256": previous_plan_sha256,
            "status": status,
            "plan_changed": plan_changed,
            "source_config_changed": config_changed,
            "inventory": {
                "missing_assets": missing_assets,
                "known_assets": known_assets,
                "missing_snapshots": missing_snapshots,
                "known_snapshots": known_snapshots,
            },
            "plan": plan_document,
            "error": None,
            "automatic_acquisition": False,
            "automatic_promotion": False,
        }
        run_id = sha256(canonical_json(core)).hexdigest()
        run_document = {**core, "run_id": run_id}

        notifications: list[dict[str, Any]] = []
        if plan_changed or config_changed:
            kind = "update-available" if status == "updates-available" else "update-observed"
            detail = {
                "plan_sha256": plan_sha256,
                "missing_asset_count": len(missing_assets),
                "missing_snapshot_count": len(missing_snapshots),
                "plan_changed": plan_changed,
                "source_config_changed": config_changed,
            }
            notification_core = {
                "schema_version": NOTIFICATION_SCHEMA,
                "run_id": run_id,
                "created_utc": occurred_utc,
                "kind": kind,
                "subject": schedule.schedule_id,
                "detail": detail,
            }
            notifications.append(
                {
                    **notification_core,
                    "notification_id": sha256(canonical_json(notification_core)).hexdigest(),
                }
            )

        store.record_update_run(run_document, notifications)
        return {
            **run_document,
            "notifications": notifications,
            "retention": retention_report(store, schedule, now=observed_at),
        }

    @staticmethod
    def _record_failure(
        schedule: UpdateSchedule,
        store: AssetStore,
        *,
        latest: Mapping[str, Any] | None,
        source_config_sha256: str,
        observed_at: datetime,
        error: Exception,
    ) -> dict[str, Any]:
        occurred_utc = _format_utc(observed_at)
        failure = {
            "schema_version": "simplwin.asset-update-failure/v1",
            "error_type": type(error).__name__,
            "message": _safe_error(error),
        }
        observation_sha256 = sha256(canonical_json(failure)).hexdigest()
        core = {
            "schema_version": RUN_SCHEMA,
            "schedule_id": schedule.schedule_id,
            "occurred_utc": occurred_utc,
            "source_config_sha256": source_config_sha256,
            "plan_sha256": observation_sha256,
            "previous_plan_sha256": None if latest is None else latest["plan_sha256"],
            "status": "failed",
            "plan_changed": False,
            "source_config_changed": (
                latest is None
                or latest.get("source_config_sha256") != source_config_sha256
            ),
            "inventory": {
                "missing_assets": [],
                "known_assets": [],
                "missing_snapshots": [],
                "known_snapshots": [],
            },
            "plan": None,
            "error": failure,
            "automatic_acquisition": False,
            "automatic_promotion": False,
        }
        run_id = sha256(canonical_json(core)).hexdigest()
        run_document = {**core, "run_id": run_id}
        notification_core = {
            "schema_version": NOTIFICATION_SCHEMA,
            "run_id": run_id,
            "created_utc": occurred_utc,
            "kind": "update-failed",
            "subject": schedule.schedule_id,
            "detail": {
                "error_type": failure["error_type"],
                "message": failure["message"],
            },
        }
        notification = {
            **notification_core,
            "notification_id": sha256(canonical_json(notification_core)).hexdigest(),
        }
        store.record_update_run(run_document, [notification])
        return {
            **run_document,
            "notifications": [notification],
            "retention": retention_report(store, schedule, now=observed_at),
        }


def retention_report(
    store: AssetStore,
    schedule: UpdateSchedule,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    observed_at = _utc(now)
    channels = {
        (item["snapshot_id"], item["version"]): item["channel"]
        for item in store.channels()
    }
    validations = {
        (item["snapshot_id"], item["version"]) for item in store.validations()
    }
    holds: dict[tuple[str, str], list[str]] = {}
    for item in store.snapshot_holds():
        holds.setdefault((item["snapshot_id"], item["version"]), []).append(
            item["hold_id"]
        )

    grouped: dict[str, list[tuple[datetime, Any]]] = {}
    for snapshot in store.list_snapshots():
        grouped.setdefault(snapshot.snapshot_id, []).append(
            (_parse_utc(snapshot.created_utc), snapshot)
        )

    items: list[dict[str, Any]] = []
    review_count = 0
    for snapshot_id, snapshots in sorted(grouped.items()):
        snapshots.sort(key=lambda item: (item[0], item[1].version), reverse=True)
        unprotected_candidate_rank = 0
        for created_at, snapshot in snapshots:
            key = (snapshot.snapshot_id, snapshot.version)
            protected: list[str] = []
            if key in channels:
                protected.append(f"channel:{channels[key]}")
            if key in validations:
                protected.append("validation")
            protected.extend(f"hold:{hold_id}" for hold_id in sorted(holds.get(key, [])))
            age_days = max(0, (observed_at - created_at).days)
            if snapshot.state != "candidate":
                disposition = "retained-noncandidate"
            elif protected:
                disposition = "retained-protected"
            elif unprotected_candidate_rank < schedule.keep_recent_candidates:
                disposition = "retained-recent"
                unprotected_candidate_rank += 1
            elif age_days < schedule.minimum_candidate_age_days:
                disposition = "retained-minimum-age"
                unprotected_candidate_rank += 1
            else:
                disposition = "superseded-review"
                review_count += 1
                unprotected_candidate_rank += 1
            items.append(
                {
                    "snapshot_id": snapshot_id,
                    "version": snapshot.version,
                    "state": snapshot.state,
                    "age_days": age_days,
                    "disposition": disposition,
                    "protected_by": protected,
                }
            )

    return {
        "schema_version": RETENTION_SCHEMA,
        "schedule_id": schedule.schedule_id,
        "generated_utc": _format_utc(observed_at),
        "policy": schedule.to_dict()["retention"],
        "items": items,
        "superseded_review_count": review_count,
        "automatic_deletion": False,
        "deletion_performed": False,
        "reason": (
            "immutable snapshots and blobs are retained until project-lock hold "
            "inventory and an explicit operator-authorized prune protocol are closed"
        ),
    }


def load_update_schedule(path: str | Path) -> UpdateSchedule:
    candidate = Path(path).expanduser().absolute()
    if (
        candidate.is_symlink()
        or not candidate.is_file()
        or candidate.stat().st_size > 1024 * 1024
    ):
        raise UpdateConfigError(
            "update schedule must be a bounded regular non-symlink file"
        )
    try:
        value = json.loads(candidate.read_bytes(), object_pairs_hook=_unique_json)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise UpdateConfigError(f"update schedule is invalid JSON: {exc}") from exc
    if not isinstance(value, Mapping):
        raise UpdateConfigError("update schedule must be an object")
    return UpdateSchedule.from_dict(value)


def _due(
    latest: Mapping[str, Any] | None,
    source_config_sha256: str,
    interval_seconds: int,
    now: datetime,
    *,
    force: bool,
) -> tuple[bool, datetime]:
    if force or latest is None or latest.get("source_config_sha256") != source_config_sha256:
        return True, now
    occurred = _parse_utc(latest.get("occurred_utc"))
    next_due = occurred + timedelta(seconds=interval_seconds)
    return now >= next_due, next_due


def _utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    if value.tzinfo is None or value.utcoffset() is None:
        raise UpdateConfigError("scheduler time must be timezone-aware")
    return value.astimezone(timezone.utc).replace(microsecond=0)


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: object) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise UpdateConfigError("stored scheduler time is invalid")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise UpdateConfigError("stored scheduler time is invalid") from exc
    return parsed.astimezone(timezone.utc)


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise UpdateConfigError(f"duplicate update-schedule key: {key}")
        result[key] = value
    return result


def _safe_error(error: Exception) -> str:
    message = str(error).replace("\r", " ").replace("\n", " ")
    message = re.sub(
        r"(?i)\b(password|token|secret|authorization)\s*[:=]\s*\S+",
        r"\1=[redacted]",
        message,
    )
    message = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@", r"\1[redacted]@", message)
    message = message.strip()
    return (message or "upstream update discovery failed")[:1000]
