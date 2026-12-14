from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import sqlite3
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from simplwin_assets import (
    AcquisitionCandidate,
    AssetRef,
    AssetSnapshot,
    AssetStore,
    AssetStoreError,
    UpdatePlan,
    UpdateSchedule,
    UpdateScheduler,
    retention_report,
)
from simplwin_assets.sources import SourceError


NOW = datetime(2026, 7, 17, 12, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[3]


def _schema(name: str):
    return json.loads(
        (ROOT / "src" / "simplwin_assets" / "schemas" / name).read_text(encoding="utf-8")
    )


class _Coordinator:
    def __init__(self) -> None:
        self.calls = 0

    def discover(self, config):
        self.calls += 1
        version = config.get("fixture_version", "1.0")
        return UpdatePlan(
            (
                AcquisitionCandidate(
                    source_id="fixture/source",
                    snapshot_id="crestron/sdk",
                    asset_id="crestron/sdk/library",
                    version=version,
                    kind="nuget-package",
                    logical_path=f"sdk/{version}/library.nupkg",
                    source_uri=f"https://example.invalid/{version}/library.nupkg",
                    license_class="organization-licensed",
                    distribution="full-mirror",
                    media_type="application/zip",
                    acquisition={"mode": "https"},
                    compatibility={},
                    metadata={},
                ),
            )
        )


def _schedule(**overrides) -> UpdateSchedule:
    values = {
        "schedule_id": "crestron/authoritative-assets",
        "minimum_interval_seconds": 3600,
        "keep_recent_candidates": 1,
        "minimum_candidate_age_days": 30,
    }
    values.update(overrides)
    return UpdateSchedule(**values)


def test_scheduler_persists_content_bound_run_and_notification(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    coordinator = _Coordinator()
    scheduler = UpdateScheduler(coordinator=coordinator)

    first = scheduler.run(_schedule(), {"fixture_version": "1.0"}, store, now=NOW)
    assert first["status"] == "updates-available"
    assert first["plan_changed"] is True
    assert len(first["notifications"]) == 1
    assert coordinator.calls == 1
    stored_run = store.latest_update_run("crestron/authoritative-assets")
    assert stored_run["run_id"] == first["run_id"]
    Draft202012Validator(_schema("update-run-v1.schema.json")).validate(stored_run)
    Draft202012Validator(_schema("update-notification-v1.schema.json")).validate(
        first["notifications"][0]
    )
    Draft202012Validator(_schema("retention-report-v1.schema.json")).validate(
        first["retention"]
    )

    pending = store.update_notifications(pending_only=True)
    assert [item["notification_id"] for item in pending] == [
        first["notifications"][0]["notification_id"]
    ]
    acknowledgement = store.acknowledge_update_notification(
        pending[0]["notification_id"], actor_id="operator/update-admin"
    )
    assert acknowledgement["actor_id"] == "operator/update-admin"
    assert store.update_notifications(pending_only=True) == ()
    actions = [event["action"] for event in store.audit_events()]
    assert "update.observe" in actions
    assert "update.notification.acknowledge" in actions
    assert [event["action"] for event in store.audit_events(action="update.observe")] == [
        "update.observe"
    ]
    Draft202012Validator(_schema("audit-event-v1.schema.json")).validate(
        store.audit_events()[0]
    )

    early = scheduler.run(
        _schedule(),
        {"fixture_version": "1.0"},
        store,
        now=datetime(2026, 7, 17, 12, 30, tzinfo=timezone.utc),
    )
    assert early["due"] is False
    assert early["checked_upstream"] is False
    assert coordinator.calls == 1

    changed = scheduler.run(
        _schedule(),
        {"fixture_version": "2.0"},
        store,
        now=datetime(2026, 7, 17, 12, 31, tzinfo=timezone.utc),
    )
    assert changed["source_config_changed"] is True
    assert changed["plan_sha256"] != first["plan_sha256"]
    assert coordinator.calls == 2


def test_store_rejects_tampered_update_run_identity(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    result = UpdateScheduler(coordinator=_Coordinator()).run(
        _schedule(), {"fixture_version": "1.0"}, store, now=NOW
    )
    tampered = dict(store.latest_update_run("crestron/authoritative-assets"))
    tampered["status"] = "current"
    with pytest.raises(AssetStoreError, match="content-bound"):
        store.record_update_run(tampered)
    assert result["status"] == "updates-available"


def test_scheduler_records_bounded_redacted_discovery_failure(tmp_path: Path) -> None:
    class FailingCoordinator:
        def discover(self, config):
            raise SourceError(
                "download failed password=do-not-store https://name:value@example.invalid/path"
            )

    store = AssetStore(tmp_path / "store", create=True)
    result = UpdateScheduler(coordinator=FailingCoordinator()).run(
        _schedule(), {"fixture_version": "1.0"}, store, now=NOW
    )
    assert result["status"] == "failed"
    assert result["plan"] is None
    assert "do-not-store" not in result["error"]["message"]
    assert "name:value" not in result["error"]["message"]
    assert result["notifications"][0]["kind"] == "update-failed"
    Draft202012Validator(_schema("update-run-v1.schema.json")).validate(
        store.latest_update_run("crestron/authoritative-assets")
    )


def test_retention_is_non_destructive_and_respects_channels_and_holds(
    tmp_path: Path,
) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    source = tmp_path / "asset.bin"
    source.write_bytes(b"immutable")
    descriptor = store.import_file(
        source,
        asset_id="fixture/asset",
        version="1",
        kind="catalog",
        logical_path="fixture/asset.bin",
        source_uri="https://example.invalid/asset.bin",
        license_class="public",
        distribution="full-mirror",
    )
    reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    dates = {
        "v1": "2025-01-01T00:00:00Z",
        "v2": "2025-02-01T00:00:00Z",
        "v3": "2025-03-01T00:00:00Z",
        "v4": "2025-04-01T00:00:00Z",
    }
    for version, created_utc in dates.items():
        store.create_snapshot(
            AssetSnapshot(
                "crestron/catalog",
                version,
                (reference,),
                created_utc=created_utc,
            )
        )
    store.mark_validated(
        "crestron/catalog",
        "v4",
        {"integrity": "passed", "provenance": "passed", "license": "passed"},
    )
    store.promote("crestron/catalog", "v4")
    store.hold_snapshot(
        "crestron/catalog",
        "v3",
        hold_id="project/example-lock",
        actor_id="operator/update-admin",
        reason="referenced by an offline project lock",
    )

    report = retention_report(store, _schedule(), now=NOW)
    dispositions = {item["version"]: item for item in report["items"]}
    assert dispositions["v4"]["disposition"] == "retained-protected"
    assert dispositions["v3"]["disposition"] == "retained-protected"
    assert dispositions["v2"]["disposition"] == "retained-recent"
    assert dispositions["v1"]["disposition"] == "superseded-review"
    assert report["automatic_deletion"] is False
    assert report["deletion_performed"] is False
    assert len(store.list_snapshots()) == 4

    released = store.release_snapshot_hold(
        "project/example-lock", actor_id="operator/update-admin"
    )
    assert released["version"] == "v3"
    assert store.snapshot_holds() == ()


def test_asset_store_schema_two_migrates_update_control_tables(tmp_path: Path) -> None:
    root = tmp_path / "store"
    AssetStore(root, create=True)
    with sqlite3.connect(root / "registry.sqlite3") as connection:
        connection.execute("DROP TABLE update_notification_acks")
        connection.execute("DROP TABLE update_notifications")
        connection.execute("DROP TABLE update_runs")
        connection.execute("DROP TABLE snapshot_holds")
        connection.execute("PRAGMA user_version=2")
    migrated = AssetStore(root)
    assert migrated.update_runs() == ()
    assert migrated.update_notifications() == ()
    assert migrated.snapshot_holds() == ()


def test_schedule_rejects_automatic_mutation() -> None:
    document = _schedule().to_dict()
    document["automatic_promotion"] = True
    with pytest.raises(ValueError, match="promotion"):
        UpdateSchedule.from_dict(document)
    document = _schedule().to_dict()
    document["retention"]["automatic_deletion"] = True
    with pytest.raises(ValueError, match="deletion"):
        UpdateSchedule.from_dict(document)


def test_notification_id_is_bound_to_immutable_content(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    result = UpdateScheduler(coordinator=_Coordinator()).run(
        _schedule(), {"fixture_version": "1.0"}, store, now=NOW
    )
    notification = dict(result["notifications"][0])
    original_id = notification["notification_id"]
    notification["notification_id"] = sha256(b"wrong").hexdigest()
    run = dict(store.latest_update_run("crestron/authoritative-assets"))
    with pytest.raises(AssetStoreError, match="notification identity"):
        store.record_update_run(run, [notification])
    assert original_id != notification["notification_id"]


def test_registry_verifier_covers_update_control_records(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "store", create=True)
    UpdateScheduler(coordinator=_Coordinator()).run(
        _schedule(), {"fixture_version": "1.0"}, store, now=NOW
    )
    assert store.verify(full=True)["success"] is True
    with sqlite3.connect(store.db_path) as connection:
        connection.execute(
            "UPDATE update_notifications SET notification_json=?",
            (b'{"tampered":true}\n',),
        )
    report = store.verify(full=True)
    assert report["success"] is False
    assert any("update notification" in error for error in report["errors"])
