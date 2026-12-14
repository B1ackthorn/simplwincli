from __future__ import annotations

import argparse
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Sequence

from simplwin_fsio import cli_help

from .mirror import MirrorClient, make_http_handler
from .models import AssetSnapshot
from .sources import CrestronMasterManifestSource, NuGetV3Source
from .store import AssetStore, AssetStoreError
from .sources import FileSecretResolver
from .updates import UpdateCoordinator, load_source_config, load_update_plan
from .scheduler import UpdateScheduler, load_update_schedule, retention_report
from .importers import import_module_tree

SNAPSHOT_ID = "the snapshot's ID"
SNAPSHOT_VERSION = "the snapshot's version"
GATES = "JSON of gate results: integrity, provenance and license, each passed or not-applicable"
TOKEN_ENV = "environment variable holding the mirror's access token"
HTTP_LOOPBACK = "allow plain HTTP to a loopback address"
UPDATE_CONFIG = "the update source configuration JSON"
UPDATE_SCHEDULE = "the update schedule JSON"


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="simplwin assets", description="Inspect and change the asset store: assets, snapshots, channels and updates."
    )
    root.add_argument("--store", type=Path, required=True, help=cli_help.STORE)
    commands = root.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="create an empty asset store")
    commands.add_parser("list", help="list the store's assets, snapshots and channels")
    verify = commands.add_parser("verify", help="check the store's records and that every stored file is present")
    verify.add_argument("--full", action="store_true", help="also re-hash every stored file, not only check it exists")
    audit = commands.add_parser("audit", help="list the store's recorded changes, newest first")
    audit.add_argument("--action", help="only events with this action name, such as asset.import")
    audit.add_argument("--limit", type=int, default=100, help="newest events to show, 1 to 1000")

    ingest = commands.add_parser("import", help="import one file as an asset")
    ingest.add_argument("source", type=Path, help="the file to import")
    ingest.add_argument("--asset-id", required=True, help="the asset's name: lowercase letters, digits and ._/-")
    ingest.add_argument("--version", required=True, help="the asset's version")
    ingest.add_argument("--kind", required=True, help="what the asset is, such as compiler-profile")
    ingest.add_argument("--logical-path", required=True, help="relative path the file takes when a snapshot is materialized")
    ingest.add_argument("--source-uri", required=True, help="where the file came from, recorded as its provenance")
    ingest.add_argument(
        "--license-class", required=True,
        help="public, organization-licensed, machine-restricted or metadata-only",
    )
    ingest.add_argument(
        "--distribution", required=True, help="who may receive it: full-mirror, server-only or metadata-only"
    )
    ingest.add_argument("--media-type", default="application/octet-stream", help="the file's MIME type")

    snapshot = commands.add_parser("snapshot-create", help="record a snapshot from a JSON file listing its assets")
    snapshot.add_argument("document", type=Path, help="snapshot JSON naming each asset by ID, version and SHA-256")
    promote = commands.add_parser("promote", help="point a channel at a validated snapshot")
    promote.add_argument("snapshot_id", help=SNAPSHOT_ID)
    promote.add_argument("version", help=SNAPSHOT_VERSION)
    promote.add_argument("--channel", default="recommended", help="the channel to point at the snapshot")
    validate = commands.add_parser("snapshot-validate", help="mark a snapshot validated with its gate results")
    validate.add_argument("snapshot_id", help=SNAPSHOT_ID)
    validate.add_argument("version", help=SNAPSHOT_VERSION)
    validate.add_argument("--gates", type=Path, required=True, help=GATES)
    materialize = commands.add_parser("materialize", help="write a snapshot's files into a folder")
    materialize.add_argument("snapshot_id", help=SNAPSHOT_ID)
    materialize.add_argument("version", help=SNAPSHOT_VERSION)
    materialize.add_argument("destination", type=Path, help="a new or empty folder to write the snapshot's files into")

    sync = commands.add_parser("sync", help="copy every asset from a mirror into this store")
    sync.add_argument("--url", required=True, help="the mirror's HTTPS base URL")
    sync.add_argument("--token-env", required=True, help=TOKEN_ENV)
    sync.add_argument("--allow-http-loopback", action="store_true", help=HTTP_LOOPBACK)

    serve = commands.add_parser("serve", help="serve this store, read-only, as a mirror for other machines")
    serve.add_argument("--bind", default="127.0.0.1", help="address to listen on; another than loopback needs --token-env and --behind-tls-proxy")
    serve.add_argument("--port", type=int, default=8765, help="TCP port to listen on")
    serve.add_argument("--token-env", help="environment variable holding the token clients must send")
    serve.add_argument("--behind-tls-proxy", action="store_true", help="confirm a TLS proxy fronts this server, to listen beyond loopback")

    discover = commands.add_parser("discover-crestron", help="list the products in Crestron's update manifest")
    discover.add_argument(
        "--manifest-url", default=CrestronMasterManifestSource.DEFAULT_URL, help="URL of Crestron's update manifest"
    )
    versions = commands.add_parser("discover-nuget", help="list the versions of a NuGet package")
    versions.add_argument("package_id", help="the NuGet package ID")
    update_discover = commands.add_parser(
        "update-discover", help="plan an update from every configured source; changes nothing"
    )
    update_discover.add_argument("--config", type=Path, required=True, help=UPDATE_CONFIG)
    update_candidate = commands.add_parser(
        "update-candidate", help="download an update and import it as snapshots not yet validated"
    )
    update_candidate.add_argument("--config", type=Path, required=True, help=UPDATE_CONFIG)
    update_candidate.add_argument("--plan", type=Path, help="an update plan from update-discover; without it, discover one now")
    update_candidate.add_argument("--staging", type=Path, required=True, help="folder for downloads before they are imported")
    update_candidate.add_argument("--secret-root", type=Path, help="folder of secret files the sources' logins name")
    update_run = commands.add_parser(
        "update-run",
        help="run one scheduled update check if it is due, recording any notifications",
    )
    update_run.add_argument("--config", type=Path, required=True, help=UPDATE_CONFIG)
    update_run.add_argument("--schedule", type=Path, required=True, help=UPDATE_SCHEDULE)
    update_run.add_argument("--force", action="store_true", help="run now even if the schedule's next run is not yet due")
    update_runs = commands.add_parser("update-runs", help="list recorded update runs")
    update_runs.add_argument("--schedule-id", help="only runs of this schedule")
    update_runs.add_argument("--limit", type=int, default=100, help="newest runs to show, 1 to 1000")
    update_notifications = commands.add_parser(
        "update-notifications", help="list update notifications"
    )
    update_notifications.add_argument("--pending", action="store_true", help="only notifications not yet acknowledged")
    update_notifications.add_argument("--limit", type=int, default=100, help="newest notifications to show, 1 to 1000")
    update_ack = commands.add_parser(
        "update-ack", help="acknowledge one update notification"
    )
    update_ack.add_argument("notification_id", help="the notification to acknowledge, from update-notifications")
    update_ack.add_argument("--actor-id", required=True, help=cli_help.ACTOR_ID)
    retention = commands.add_parser(
        "retention-report", help="report which snapshots a schedule keeps and which are superseded; deletes nothing"
    )
    retention.add_argument("--schedule", type=Path, required=True, help=UPDATE_SCHEDULE)
    hold = commands.add_parser(
        "snapshot-hold", help="keep a snapshot from being retired, for a project lock or policy"
    )
    hold.add_argument("snapshot_id", help=SNAPSHOT_ID)
    hold.add_argument("version", help=SNAPSHOT_VERSION)
    hold.add_argument("--hold-id", required=True, help="a name for this hold, used to release it")
    hold.add_argument("--actor-id", required=True, help=cli_help.ACTOR_ID)
    hold.add_argument("--reason", required=True, help="why the snapshot must be kept")
    release_hold = commands.add_parser(
        "snapshot-hold-release", help="release a snapshot hold"
    )
    release_hold.add_argument("hold_id", help="the --hold-id given to snapshot-hold")
    release_hold.add_argument("--actor-id", required=True, help=cli_help.ACTOR_ID)
    module_tree = commands.add_parser(
        "import-module-tree", help="import a folder of user or Crestron modules as a snapshot not yet validated"
    )
    module_tree.add_argument("root", type=Path, help="the folder of .umc, .cmc, .usp and .clz modules to import")
    module_tree.add_argument("--snapshot-id", required=True, help="ID of the candidate snapshot to create")
    module_tree.add_argument("--version", required=True, help="version of the snapshot and of each asset in it")
    module_tree.add_argument("--asset-prefix", required=True, help="prefix for the asset ID of each module file imported")
    module_tree.add_argument("--source-uri", required=True, help="where the folder came from, recorded as its provenance")
    module_tree.add_argument(
        "--distribution", default="full-mirror", help="who may receive it: full-mirror, server-only or metadata-only"
    )
    return root


READ_ONLY_COMMANDS = frozenset(
    {
        "list",
        "verify",
        "audit",
        "materialize",
        "serve",
        "discover-crestron",
        "discover-nuget",
        "update-discover",
        "update-runs",
        "update-notifications",
        "retention-report",
    }
)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _run(parser().parse_args(argv))
    except AssetStoreError as exc:
        return _refuse("asset-store-refusal", exc)


def _refuse(kind: str, exc: Exception) -> int:
    print(
        json.dumps(
            {
                "schema_version": "simplwin.asset-command-refusal/v1",
                "success": False,
                "refusal": kind,
                "error": type(exc).__name__,
                "detail": str(exc),
            },
            indent=2,
            sort_keys=True,
        ),
        file=sys.stderr,
    )
    return 2


def _run(args: argparse.Namespace) -> int:
    if args.command == "init":
        store = AssetStore(args.store, create=True)
        return _print({"schema_version": "simplwin.asset-store-init/v1", "root": str(store.root)})
    store = AssetStore(
        args.store,
        read_only=True if args.command in READ_ONLY_COMMANDS else None,
    )
    if args.command == "list":
        return _print(
            {
                "schema_version": "simplwin.asset-list/v1",
                "assets": [item.to_dict() for item in store.list_assets()],
                "snapshots": [item.to_dict() for item in store.list_snapshots()],
                "channels": list(store.channels()),
                "snapshot_holds": list(store.snapshot_holds()),
            }
        )
    if args.command == "verify":
        report = store.verify(full=args.full)
        _print(report)
        return 0 if report["success"] else 2
    if args.command == "audit":
        return _print(
            {
                "schema_version": "simplwin.asset-audit-list/v1",
                "events": list(store.audit_events(action=args.action, limit=args.limit)),
            }
        )
    if args.command == "import":
        descriptor = store.import_file(
            args.source,
            asset_id=args.asset_id,
            version=args.version,
            kind=args.kind,
            logical_path=args.logical_path,
            source_uri=args.source_uri,
            license_class=args.license_class,
            distribution=args.distribution,
            media_type=args.media_type,
        )
        return _print(descriptor.to_dict())
    if args.command == "snapshot-create":
        snapshot = AssetSnapshot.from_dict(_object(args.document))
        digest = store.create_snapshot(snapshot)
        return _print({"snapshot": snapshot.to_dict(), "sha256": digest})
    if args.command == "promote":
        store.promote(args.snapshot_id, args.version, channel=args.channel)
        return _print(store.resolve_channel(args.snapshot_id, args.channel).to_dict())
    if args.command == "snapshot-validate":
        gates = _object(args.gates)
        return _print(store.mark_validated(args.snapshot_id, args.version, gates))
    if args.command == "materialize":
        snapshot = store.get_snapshot(args.snapshot_id, args.version)
        written = store.materialize_snapshot(snapshot, args.destination)
        return _print(
            {
                "schema_version": "simplwin.asset-materialization/v1",
                "snapshot_id": snapshot.snapshot_id,
                "version": snapshot.version,
                "files": [path.relative_to(args.destination.absolute()).as_posix() for path in written],
            }
        )
    if args.command == "sync":
        client = MirrorClient.from_token_env(
            args.url,
            args.token_env,
            allow_http_loopback=args.allow_http_loopback,
        )
        return _print(client.sync_all(store).to_dict())
    if args.command == "serve":
        loopback = args.bind in {"127.0.0.1", "::1", "localhost"}
        if not loopback and not args.behind_tls_proxy:
            raise SystemExit("non-loopback serving requires --behind-tls-proxy")
        token = None
        if args.token_env:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.token_env):
                raise SystemExit("invalid --token-env")
            token = os.environ.get(args.token_env)
            if not token:
                raise SystemExit(f"token environment variable is unset: {args.token_env}")
        elif not loopback:
            raise SystemExit("non-loopback serving requires --token-env")
        server = ThreadingHTTPServer(
            (args.bind, args.port), make_http_handler(store, token=token)
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    if args.command == "discover-crestron":
        source = CrestronMasterManifestSource(args.manifest_url)
        products = source.discover()
        return _print(
            {
                "schema_version": "simplwin.upstream-discovery/v1",
                "provider": "crestron-master-manifest",
                "products": [
                    {
                        "product_id": item.product_id,
                        "name": item.name,
                        "version": item.version,
                        "date": item.date,
                        "download_path": item.download_path,
                        "size_hint_bytes": item.size_hint_bytes,
                        "dependencies": [dependency.__dict__ for dependency in item.dependencies],
                    }
                    for item in products
                ],
            }
        )
    if args.command == "discover-nuget":
        source = NuGetV3Source()
        return _print(
            {
                "schema_version": "simplwin.upstream-discovery/v1",
                "provider": "nuget-v3",
                "package_id": args.package_id,
                "versions": list(source.versions(args.package_id)),
            }
        )
    if args.command == "update-discover":
        plan = UpdateCoordinator().discover(load_source_config(args.config))
        return _print(plan.to_dict())
    if args.command == "update-candidate":
        coordinator = UpdateCoordinator()
        source_config = load_source_config(args.config)
        if args.plan is not None:
            plan = load_update_plan(args.plan)
            coordinator.assert_plan_policy(plan, source_config)
        else:
            plan = coordinator.discover(source_config)
        secrets = FileSecretResolver(args.secret_root) if args.secret_root else None
        snapshots = coordinator.apply(
            plan,
            store,
            args.staging,
            secrets=secrets,
        )
        return _print(
            {
                "schema_version": "simplwin.asset-update-result/v1",
                "snapshots": [item.to_dict() for item in snapshots],
                "promoted": False,
                "executed_downloaded_payloads": False,
                "plan_sha256": plan.sha256,
            }
        )
    if args.command == "update-run":
        result = UpdateScheduler().run(
            load_update_schedule(args.schedule),
            load_source_config(args.config),
            store,
            force=args.force,
        )
        return _print(result)
    if args.command == "update-runs":
        return _print(
            {
                "schema_version": "simplwin.asset-update-run-list/v1",
                "runs": list(
                    store.update_runs(schedule_id=args.schedule_id, limit=args.limit)
                ),
            }
        )
    if args.command == "update-notifications":
        return _print(
            {
                "schema_version": "simplwin.asset-update-notification-list/v1",
                "notifications": list(
                    store.update_notifications(
                        pending_only=args.pending,
                        limit=args.limit,
                    )
                ),
            }
        )
    if args.command == "update-ack":
        return _print(
            store.acknowledge_update_notification(
                args.notification_id,
                actor_id=args.actor_id,
            )
        )
    if args.command == "retention-report":
        return _print(retention_report(store, load_update_schedule(args.schedule)))
    if args.command == "snapshot-hold":
        return _print(
            store.hold_snapshot(
                args.snapshot_id,
                args.version,
                hold_id=args.hold_id,
                actor_id=args.actor_id,
                reason=args.reason,
            )
        )
    if args.command == "snapshot-hold-release":
        return _print(
            store.release_snapshot_hold(args.hold_id, actor_id=args.actor_id)
        )
    if args.command == "import-module-tree":
        snapshot = import_module_tree(
            store,
            args.root,
            snapshot_id=args.snapshot_id,
            version=args.version,
            asset_prefix=args.asset_prefix,
            source_uri=args.source_uri,
            distribution=args.distribution,
        )
        return _print(
            {
                "schema_version": "simplwin.module-tree-import/v1",
                "snapshot": snapshot.to_dict(),
                "promoted": False,
            }
        )
    raise AssertionError(args.command)


def _object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("JSON document must be an object")
    return value


def _print(value: Any) -> int:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
    return 0
