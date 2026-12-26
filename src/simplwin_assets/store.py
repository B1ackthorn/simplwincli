from __future__ import annotations

from contextlib import contextmanager
from copy import copy
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tempfile
from typing import Any, Iterable, Iterator, Mapping
from urllib.parse import quote

from simplwin_fsio import publish_new, retry_sharing

from .models import (
    AssetDescriptor,
    AssetSnapshot,
    CHANNEL_SCHEMA,
    MIRROR_SCHEMA,
    canonical_json,
    require_digest,
    require_identifier,
    require_token,
    require_version,
    utc_now,
)


class AssetStoreError(RuntimeError):
    pass


class AssetConflictError(AssetStoreError):
    pass


class AssetNotFoundError(AssetStoreError):
    pass


SCHEMA_VERSION = 3
BUSY_TIMEOUT_SECONDS = 30.0
MAX_ASSET_BYTES = 8 * 1024 * 1024 * 1024

READONLY_ENV_VAR = "SIMPLWIN_ASSET_STORE_READONLY"
_READONLY_TRUE_VALUES = {"1", "true", "yes", "on"}
_READONLY_FALSE_VALUES = {"", "0", "false", "no", "off"}

READ_ONLY_AUTHORITY_ARGUMENT = "caller-argument"
READ_ONLY_AUTHORITY_ENVIRONMENT = f"environment:{READONLY_ENV_VAR}"
READ_ONLY_AUTHORITY_MOUNT = "physically-read-only-mount"
READ_ONLY_AUTHORITY_WRITABLE = "writable"


def _read_only_env_default() -> bool | None:
    value = os.environ.get(READONLY_ENV_VAR)
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in _READONLY_TRUE_VALUES:
        return True
    if normalized in _READONLY_FALSE_VALUES:
        return False
    raise AssetStoreError(
        f"{READONLY_ENV_VAR} must be one of 1/true/yes/on or 0/false/no/off"
    )


def store_is_physically_writable(root: str | Path) -> bool:
    """SQLite needs write access to the directory for journal files as well as to the database."""

    store_root = Path(root).expanduser().absolute()
    database = store_root / "registry.sqlite3"
    return os.access(store_root, os.W_OK) and (
        os.access(database, os.W_OK) if database.exists() else True
    )


def store_write_authority(root: Path) -> str:
    environment = _read_only_env_default()
    if not store_is_physically_writable(root):
        return READ_ONLY_AUTHORITY_MOUNT
    if environment:
        return READ_ONLY_AUTHORITY_ENVIRONMENT
    return READ_ONLY_AUTHORITY_WRITABLE


class AssetStore:
    """SQLite holds registry metadata; SHA-256 names keep blobs identical across mirrors."""

    def __init__(
        self,
        root: str | Path,
        *,
        create: bool = False,
        read_only: bool | None = None,
    ) -> None:
        self._transaction_db: sqlite3.Connection | None = None
        self.root = Path(root).expanduser().absolute()
        self.db_path = self.root / "registry.sqlite3"
        self.blob_root = self.root / "blobs" / "sha256"
        self.tmp_root = self.root / "tmp"
        if read_only is not None and not isinstance(read_only, bool):
            raise AssetStoreError("read_only must be a boolean when supplied")
        if read_only is None and not create:
            self.read_only_authority = store_write_authority(self.root)
            self.read_only = self.read_only_authority != READ_ONLY_AUTHORITY_WRITABLE
        else:
            environment = _read_only_env_default()
            self.read_only = bool(environment) if read_only is None else read_only
            self.read_only_authority = READ_ONLY_AUTHORITY_WRITABLE
            if self.read_only:
                self.read_only_authority = READ_ONLY_AUTHORITY_ARGUMENT if read_only else READ_ONLY_AUTHORITY_ENVIRONMENT
                if not store_is_physically_writable(self.root):
                    self.read_only_authority = READ_ONLY_AUTHORITY_MOUNT
        if self.read_only and create:
            raise AssetStoreError("asset store cannot be created while opened read-only")
        if create and self.root.exists() and not store_is_physically_writable(self.root):
            raise AssetStoreError(
                f"asset store is a physically read-only mount ({self.root}): "
                "cannot initialize a store; supply a store this account may "
                "write rather than copying this one"
            )
        if create:
            self._initialize()
        if not self.db_path.is_file() or not self.blob_root.is_dir():
            raise AssetStoreError(f"asset store is not initialized: {self.root}")
        self._check_root()
        with self._connect() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION and self.read_only:
                raise AssetStoreError(
                    f"asset-store schema {version} needs migration to {SCHEMA_VERSION}; "
                    "open read-write once to migrate before mounting it read-only"
                )
            if version == 1:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS snapshot_validations (
                        snapshot_id TEXT NOT NULL,
                        snapshot_version TEXT NOT NULL,
                        validation_json BLOB NOT NULL,
                        validation_sha256 TEXT NOT NULL,
                        PRIMARY KEY (snapshot_id, snapshot_version),
                        FOREIGN KEY (snapshot_id, snapshot_version)
                            REFERENCES snapshots(snapshot_id, version) ON DELETE CASCADE
                    )
                    """
                )
                connection.execute("PRAGMA user_version=2")
                connection.commit()
                version = 2
            if version == 2:
                self._create_update_control_tables(connection)
                connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                connection.commit()
                version = SCHEMA_VERSION
            if version != SCHEMA_VERSION:
                raise AssetStoreError(
                    f"unsupported asset-store schema {version}; expected {SCHEMA_VERSION}"
                )

    def _check_root(self) -> None:
        if self.root.is_symlink() or self.blob_root.is_symlink() or self.db_path.is_symlink():
            raise AssetStoreError("asset-store roots/database must not be symlinks")

    def _initialize(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        if self.root.is_symlink():
            raise AssetStoreError("asset-store root must not be a symlink")
        self.blob_root.mkdir(parents=True, exist_ok=True)
        self.tmp_root.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS assets (
                    asset_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    distribution TEXT NOT NULL,
                    descriptor_json BLOB NOT NULL,
                    descriptor_sha256 TEXT NOT NULL,
                    PRIMARY KEY (asset_id, version)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS assets_content_identity
                    ON assets(asset_id, version, sha256);
                CREATE TABLE IF NOT EXISTS snapshots (
                    snapshot_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    snapshot_json BLOB NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    PRIMARY KEY (snapshot_id, version)
                );
                CREATE TABLE IF NOT EXISTS snapshot_assets (
                    snapshot_id TEXT NOT NULL,
                    snapshot_version TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    asset_version TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    PRIMARY KEY (snapshot_id, snapshot_version, asset_id, asset_version),
                    FOREIGN KEY (snapshot_id, snapshot_version)
                        REFERENCES snapshots(snapshot_id, version) ON DELETE CASCADE,
                    FOREIGN KEY (asset_id, asset_version)
                        REFERENCES assets(asset_id, version)
                );
                CREATE TABLE IF NOT EXISTS channels (
                    snapshot_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    snapshot_version TEXT NOT NULL,
                    updated_utc TEXT NOT NULL,
                    PRIMARY KEY (snapshot_id, channel),
                    FOREIGN KEY (snapshot_id, snapshot_version)
                        REFERENCES snapshots(snapshot_id, version)
                );
                CREATE TABLE IF NOT EXISTS snapshot_validations (
                    snapshot_id TEXT NOT NULL,
                    snapshot_version TEXT NOT NULL,
                    validation_json BLOB NOT NULL,
                    validation_sha256 TEXT NOT NULL,
                    PRIMARY KEY (snapshot_id, snapshot_version),
                    FOREIGN KEY (snapshot_id, snapshot_version)
                        REFERENCES snapshots(snapshot_id, version) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_utc TEXT NOT NULL,
                    action TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    detail_json BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS update_runs (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL UNIQUE,
                    schedule_id TEXT NOT NULL,
                    occurred_utc TEXT NOT NULL,
                    source_config_sha256 TEXT NOT NULL,
                    plan_sha256 TEXT NOT NULL,
                    run_json BLOB NOT NULL
                );
                CREATE INDEX IF NOT EXISTS update_runs_schedule_sequence
                    ON update_runs(schedule_id, sequence DESC);
                CREATE TABLE IF NOT EXISTS update_notifications (
                    notification_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    notification_json BLOB NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES update_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS update_notification_acks (
                    notification_id TEXT PRIMARY KEY,
                    acknowledged_utc TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    FOREIGN KEY (notification_id)
                        REFERENCES update_notifications(notification_id)
                );
                CREATE TABLE IF NOT EXISTS snapshot_holds (
                    hold_id TEXT PRIMARY KEY,
                    snapshot_id TEXT NOT NULL,
                    snapshot_version TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    FOREIGN KEY (snapshot_id, snapshot_version)
                        REFERENCES snapshots(snapshot_id, version)
                );
                """
            )
            connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    @staticmethod
    def _create_update_control_tables(connection: sqlite3.Connection) -> None:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS update_runs (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL UNIQUE,
                schedule_id TEXT NOT NULL,
                occurred_utc TEXT NOT NULL,
                source_config_sha256 TEXT NOT NULL,
                plan_sha256 TEXT NOT NULL,
                run_json BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS update_runs_schedule_sequence
                ON update_runs(schedule_id, sequence DESC);
            CREATE TABLE IF NOT EXISTS update_notifications (
                notification_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                notification_json BLOB NOT NULL,
                FOREIGN KEY (run_id) REFERENCES update_runs(run_id)
            );
            CREATE TABLE IF NOT EXISTS update_notification_acks (
                notification_id TEXT PRIMARY KEY,
                acknowledged_utc TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                FOREIGN KEY (notification_id)
                    REFERENCES update_notifications(notification_id)
            );
            CREATE TABLE IF NOT EXISTS snapshot_holds (
                hold_id TEXT PRIMARY KEY,
                snapshot_id TEXT NOT NULL,
                snapshot_version TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                FOREIGN KEY (snapshot_id, snapshot_version)
                    REFERENCES snapshots(snapshot_id, version)
            );
            """
        )

    @contextmanager
    def transaction(self) -> Iterator[AssetStore]:
        self._require_writable("import a library")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            writer = copy(self)
            writer._transaction_db = connection
            yield writer

    @contextmanager
    def reading(self) -> Iterator[AssetStore]:
        """A view of this store whose queries share one connection until the block ends."""

        if self._transaction_db is not None:
            yield self
            return
        with self._connect() as connection:
            reader = copy(self)
            reader._transaction_db = connection
            yield reader

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._transaction_db is not None:
            yield self._transaction_db
            return
        if self.read_only:
            # Even mode=ro can create a WAL shared-memory file; immutable readers need no writable sidecars.
            encoded_path = quote(self.db_path.as_posix(), safe="/:")
            uri = f"file:{encoded_path}?mode=ro&immutable=1"
            connection = sqlite3.connect(uri, uri=True, timeout=BUSY_TIMEOUT_SECONDS)
        else:
            try:
                connection = sqlite3.connect(self.db_path, timeout=BUSY_TIMEOUT_SECONDS)
            except sqlite3.OperationalError as exc:
                raise AssetStoreError(
                    f"asset-store database cannot be opened for writing "
                    f"({self.db_path}): {exc}; open the store read-only to "
                    "read it in place"
                ) from exc
        try:
            with connection:
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA foreign_keys=ON")
                if self.read_only:
                    connection.execute("PRAGMA query_only=ON")
                yield connection
            if not self.read_only:
                # Checkpoint writes for immutable readers, which ignore the WAL.
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError as exc:
            if (getattr(exc, "sqlite_errorcode", 0) & 0xff) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise AssetStoreError(
                    f"asset-store catalog is locked ({self.db_path}, wait limit {BUSY_TIMEOUT_SECONDS:g}s). "
                    "Retry after the other writer finishes."
                ) from exc
            raise
        finally:
            connection.close()

    def _require_writable(self, action: str) -> None:
        if not self.read_only:
            return
        if self.read_only_authority == READ_ONLY_AUTHORITY_MOUNT:
            raise AssetStoreError(
                f"asset store is a physically read-only mount ({self.root}): "
                f"cannot {action}; supply a store this account may write "
                "rather than copying this one"
            )
        if self.read_only_authority == READ_ONLY_AUTHORITY_ENVIRONMENT:
            raise AssetStoreError(
                f"asset store opened read-only by {READONLY_ENV_VAR}: cannot "
                f"{action}; unset it to run a mutating command"
            )
        raise AssetStoreError(f"asset store opened read-only: cannot {action}")

    def open_report(self) -> dict[str, str | bool]:
        return {
            "root": str(self.root),
            "read_only": self.read_only,
            "authority": self.read_only_authority,
        }

    def blob_path(self, digest: str) -> Path:
        digest = require_digest(digest)
        return self.blob_root / digest[:2] / digest[2:]

    def import_file(
        self,
        source: str | Path,
        *,
        asset_id: str,
        version: str,
        kind: str,
        logical_path: str,
        source_uri: str,
        license_class: str,
        distribution: str,
        media_type: str = "application/octet-stream",
        compatibility: Mapping[str, str] | None = None,
        metadata: Mapping[str, str] | None = None,
        max_bytes: int = MAX_ASSET_BYTES,
    ) -> AssetDescriptor:
        self._require_writable("import a file")
        candidate = Path(source).expanduser().absolute()
        before = candidate.lstat()
        if not stat.S_ISREG(before.st_mode) or candidate.is_symlink():
            raise AssetStoreError("asset source must be a regular non-symlink file")
        if before.st_size > max_bytes:
            raise AssetStoreError(f"asset exceeds limit of {max_bytes} bytes")

        digest, size, staged = self._stage(candidate, max_bytes=max_bytes)
        try:
            after = candidate.stat()
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise AssetStoreError("asset source changed while being read")
            descriptor = AssetDescriptor(
                asset_id=asset_id,
                version=version,
                kind=kind,
                logical_path=logical_path,
                sha256=digest,
                size=size,
                source_uri=source_uri,
                license_class=license_class,
                distribution=distribution,
                media_type=media_type,
                compatibility=dict(compatibility or {}),
                metadata=dict(metadata or {}),
            )
            self._publish_blob(staged, descriptor)
            self._verify_descriptor_blob(descriptor)
            return self._record_descriptor(descriptor, generated_timestamp=True)
        finally:
            staged.unlink(missing_ok=True)

    def _stage(self, source: Path, *, max_bytes: int) -> tuple[str, int, Path]:
        self.tmp_root.mkdir(parents=True, exist_ok=True)
        fd, raw_name = tempfile.mkstemp(prefix="ingest-", dir=self.tmp_root)
        staged = Path(raw_name)
        digest = sha256()
        size = 0
        try:
            with source.open("rb") as incoming, os.fdopen(fd, "wb") as outgoing:
                while True:
                    chunk = incoming.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise AssetStoreError(f"asset exceeds limit of {max_bytes} bytes")
                    digest.update(chunk)
                    outgoing.write(chunk)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            return digest.hexdigest(), size, staged
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            staged.unlink(missing_ok=True)
            raise

    def _publish_blob(self, staged: Path, descriptor: AssetDescriptor) -> None:
        destination = self.blob_path(descriptor.sha256)
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            publish_new(staged, destination)
        except FileExistsError:
            if destination.is_symlink() or not destination.is_file():
                raise AssetConflictError("blob destination is not a regular file")
            digest, size = _hash_file(destination)
            if digest != descriptor.sha256 or size != descriptor.size:
                raise AssetConflictError("existing content-addressed blob is corrupt")
            return
        try:
            destination.chmod(0o444)
        except OSError:
            pass

    def register_descriptor(self, descriptor: AssetDescriptor) -> None:
        self._require_writable("register a descriptor")
        self._verify_descriptor_blob(descriptor)
        self._record_descriptor(descriptor)

    def _verify_descriptor_blob(self, descriptor: AssetDescriptor) -> None:
        blob = self.blob_path(descriptor.sha256)
        if not blob.is_file() or blob.is_symlink():
            raise AssetStoreError("descriptor content is absent from the store")
        digest, size = _hash_file(blob)
        if digest != descriptor.sha256 or size != descriptor.size:
            raise AssetStoreError("descriptor content does not match its blob")

    def _record_descriptor(
        self, descriptor: AssetDescriptor, *, generated_timestamp: bool = False
    ) -> AssetDescriptor:
        with self._connect() as connection:
            if not connection.in_transaction:
                connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT descriptor_json FROM assets WHERE asset_id=? AND version=?",
                descriptor.key,
            ).fetchone()
            if existing is not None and generated_timestamp:
                # Only a timestamp generated by import_file may defer to the first writer.
                try:
                    descriptor = replace(descriptor, created_utc=json.loads(existing[0])["created_utc"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise AssetStoreError("registered descriptor has an invalid timestamp") from exc
            payload = canonical_json(descriptor.to_dict())
            if existing is not None:
                if bytes(existing[0]) != payload:
                    raise AssetConflictError(
                        f"immutable asset identity already exists: {descriptor.asset_id}@{descriptor.version}"
                    )
                return descriptor
            connection.execute(
                "INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    descriptor.asset_id,
                    descriptor.version,
                    descriptor.sha256,
                    descriptor.size,
                    descriptor.distribution,
                    payload,
                    sha256(payload).hexdigest(),
                ),
            )
            self._audit(
                connection,
                "asset.import",
                f"{descriptor.asset_id}@{descriptor.version}",
                {"sha256": descriptor.sha256, "size": descriptor.size},
            )
            return descriptor

    def import_staged_blobs(self, files: Iterable[tuple[Path, AssetDescriptor]]) -> None:
        """Publish private staging files on the store filesystem inside a single registry transaction."""
        if self._transaction_db is None:
            raise AssetStoreError("bulk blob publication requires a transaction")
        for path, descriptor in files:
            if path.is_symlink() or not path.is_file() or _hash_file(path) != (descriptor.sha256, descriptor.size):
                raise AssetStoreError(f"staged bytes disagree with descriptor for {descriptor.asset_id}")
            self._publish_blob(path, descriptor)
            self._record_descriptor(descriptor)

    def import_verified_file(
        self,
        source: str | Path,
        descriptor: AssetDescriptor,
        *,
        max_bytes: int = MAX_ASSET_BYTES,
    ) -> None:
        """Preserve the authoritative descriptor so mirroring cannot change its timestamp or provenance."""

        self._require_writable("import a verified file")
        candidate = Path(source).expanduser().absolute()
        before = candidate.lstat()
        if not stat.S_ISREG(before.st_mode) or candidate.is_symlink():
            raise AssetStoreError("asset source must be a regular non-symlink file")
        digest, size, staged = self._stage(candidate, max_bytes=max_bytes)
        try:
            after = candidate.stat()
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise AssetStoreError("asset source changed while being read")
            if digest != descriptor.sha256 or size != descriptor.size:
                raise AssetStoreError(
                    f"downloaded bytes disagree with descriptor for {descriptor.asset_id}"
                )
            self._publish_blob(staged, descriptor)
            self.register_descriptor(descriptor)
        finally:
            staged.unlink(missing_ok=True)

    def get_asset(self, asset_id: str, version: str) -> AssetDescriptor:
        require_identifier(asset_id, "asset_id")
        require_version(version)
        with self._connect() as connection:
            row = connection.execute(
                "SELECT descriptor_json FROM assets WHERE asset_id=? AND version=?",
                (asset_id, version),
            ).fetchone()
        if row is None:
            raise AssetNotFoundError(f"asset not found: {asset_id}@{version}")
        return AssetDescriptor.from_dict(json.loads(bytes(row[0])))

    def list_assets(self, *, prefix: str | None = None) -> tuple[AssetDescriptor, ...]:
        if prefix is not None:
            require_identifier(prefix, "asset prefix")
        with self._connect() as connection:
            if prefix is None:
                rows = connection.execute(
                    "SELECT descriptor_json FROM assets ORDER BY asset_id, version"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT descriptor_json FROM assets WHERE asset_id = ? "
                    "OR (asset_id >= ? AND asset_id < ?) ORDER BY asset_id, version",
                    (prefix, prefix + "/", prefix + "0"),
                ).fetchall()
        return tuple(AssetDescriptor.from_dict(json.loads(bytes(row[0]))) for row in rows)

    def asset_page(self, prefix: str, *, after: int, limit: int) -> tuple[list[tuple[int, AssetDescriptor]], str]:
        """`after` is a row identity, so a page resumes without an offset scan."""
        require_identifier(prefix, "asset prefix")
        if not 0 <= after < 2**63 or not 1 <= limit <= 64:
            raise AssetStoreError("invalid asset page bounds")
        with self._connect() as connection:
            if not connection.in_transaction:
                connection.execute("BEGIN")
            last = connection.execute(
                "SELECT rowid, descriptor_sha256 FROM assets ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            lower = (prefix + "/", "")
            if after:
                row = connection.execute("SELECT asset_id, version FROM assets WHERE rowid=?", (after,)).fetchone()
                if row is None or not row[0].startswith(prefix + "/"):
                    raise AssetStoreError("asset page cursor is outside the selected prefix")
                lower = tuple(row)
            rows = connection.execute(
                "SELECT rowid, descriptor_json FROM assets WHERE (asset_id, version) > (?, ?) "
                "AND asset_id < ? ORDER BY asset_id, version LIMIT ?", (*lower, prefix + "0", limit),
            ).fetchall()
        return [(row[0], AssetDescriptor.from_dict(json.loads(row[1]))) for row in rows], (
            f"{last[0]}/{last[1]}" if last else ""
        )

    def create_snapshot(self, snapshot: AssetSnapshot) -> str:
        self._require_writable("create a snapshot")
        with self._connect() as connection:
            for reference in snapshot.assets:
                row = connection.execute(
                    "SELECT sha256 FROM assets WHERE asset_id=? AND version=?",
                    (reference.asset_id, reference.version),
                ).fetchone()
                if row is None:
                    raise AssetNotFoundError(
                        f"snapshot asset not found: {reference.asset_id}@{reference.version}"
                    )
                if row[0] != reference.sha256:
                    raise AssetConflictError(
                        f"snapshot digest mismatch: {reference.asset_id}@{reference.version}"
                    )
            payload = canonical_json(snapshot.to_dict())
            digest = sha256(payload).hexdigest()
            if not connection.in_transaction:
                connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT snapshot_json FROM snapshots WHERE snapshot_id=? AND version=?",
                (snapshot.snapshot_id, snapshot.version),
            ).fetchone()
            if existing is not None:
                if bytes(existing[0]) != payload:
                    raise AssetConflictError(
                        f"immutable snapshot already exists: {snapshot.snapshot_id}@{snapshot.version}"
                    )
                return digest
            connection.execute(
                "INSERT INTO snapshots VALUES (?, ?, ?, ?)",
                (snapshot.snapshot_id, snapshot.version, payload, digest),
            )
            connection.executemany(
                "INSERT INTO snapshot_assets VALUES (?, ?, ?, ?, ?)",
                (
                    (
                        snapshot.snapshot_id,
                        snapshot.version,
                        reference.asset_id,
                        reference.version,
                        reference.sha256,
                    )
                    for reference in snapshot.assets
                ),
            )
            self._audit(
                connection,
                "snapshot.create",
                f"{snapshot.snapshot_id}@{snapshot.version}",
                {"sha256": digest, "assets": len(snapshot.assets)},
            )
            return digest

    def get_snapshot(self, snapshot_id: str, version: str) -> AssetSnapshot:
        require_identifier(snapshot_id, "snapshot_id")
        require_version(version)
        with self._connect() as connection:
            row = connection.execute(
                "SELECT snapshot_json FROM snapshots WHERE snapshot_id=? AND version=?",
                (snapshot_id, version),
            ).fetchone()
        if row is None:
            raise AssetNotFoundError(f"snapshot not found: {snapshot_id}@{version}")
        return AssetSnapshot.from_dict(json.loads(bytes(row[0])))

    def list_snapshots(self) -> tuple[AssetSnapshot, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT snapshot_json FROM snapshots ORDER BY snapshot_id, version"
            ).fetchall()
        return tuple(AssetSnapshot.from_dict(json.loads(bytes(row[0]))) for row in rows)

    def promote(self, snapshot_id: str, version: str, *, channel: str = "recommended") -> None:
        self._require_writable("promote a snapshot")
        require_identifier(snapshot_id, "snapshot_id")
        require_version(version)
        require_token(channel, "channel")
        snapshot = self.get_snapshot(snapshot_id, version)
        validation = self.validation_report(snapshot_id, version)
        if snapshot.state != "validated" and validation is None:
            raise AssetStoreError("only validated snapshots may be promoted")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO channels VALUES (?, ?, ?, ?)
                ON CONFLICT(snapshot_id, channel) DO UPDATE SET
                    snapshot_version=excluded.snapshot_version,
                    updated_utc=excluded.updated_utc
                """,
                (snapshot_id, channel, version, utc_now()),
            )
            self._audit(
                connection,
                "snapshot.promote",
                f"{snapshot_id}:{channel}",
                {"version": version},
            )

    def withdraw_channel(self, snapshot_id: str, *, channel: str = "recommended") -> None:
        """Remove a channel pointer; the snapshots it named stay in the store."""

        self._require_writable("withdraw a channel")
        require_identifier(snapshot_id, "snapshot_id")
        require_token(channel, "channel")
        with self._connect() as connection:
            removed = connection.execute(
                "DELETE FROM channels WHERE snapshot_id=? AND channel=?", (snapshot_id, channel)
            ).rowcount
            if removed:
                self._audit(connection, "snapshot.withdraw", f"{snapshot_id}:{channel}", {})

    def mark_validated(
        self,
        snapshot_id: str,
        version: str,
        gates: Mapping[str, str],
        *,
        required_gates: tuple[str, ...] = ("integrity", "provenance", "license"),
    ) -> dict[str, Any]:
        self._require_writable("mark a snapshot validated")
        if not gates or any(
            not isinstance(name, str)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name)
            or result not in {"passed", "not-applicable"}
            for name, result in gates.items()
        ):
            raise AssetStoreError("validation gates must be normalized passed/not-applicable results")
        missing = sorted(set(required_gates) - set(gates))
        if missing:
            raise AssetStoreError(f"validation is missing required gates: {missing}")
        with self._connect() as connection:
            if not connection.in_transaction:
                connection.execute("BEGIN IMMEDIATE")
            reader = copy(self)
            reader._transaction_db = connection
            snapshot = reader.get_snapshot(snapshot_id, version)
            verified = {}
            for ref in snapshot.assets:
                asset = reader.get_asset(ref.asset_id, ref.version)
                if asset.sha256 != ref.sha256 or asset.key != (ref.asset_id, ref.version):
                    raise AssetStoreError(f"snapshot digest mismatch: {ref.asset_id}@{ref.version}")
                if ref.sha256 not in verified:
                    blob = self.blob_path(ref.sha256)
                    if blob.is_symlink() or not blob.is_file():
                        raise AssetStoreError(f"missing/nonregular blob: {ref.sha256}")
                    verified[ref.sha256] = _hash_file(blob)
                if verified[ref.sha256] != (ref.sha256, asset.size):
                    raise AssetStoreError(f"corrupt blob: {ref.sha256}")
            document = {
                "schema_version": "simplwin.asset-validation/v1",
                "snapshot_id": snapshot.snapshot_id,
                "version": snapshot.version,
                "snapshot_sha256": sha256(canonical_json(snapshot.to_dict())).hexdigest(),
                "gates": dict(sorted(gates.items())),
                "validated_utc": utc_now(),
            }
            payload = canonical_json(document)
            digest = sha256(payload).hexdigest()
            existing = connection.execute(
                "SELECT validation_json FROM snapshot_validations "
                "WHERE snapshot_id=? AND snapshot_version=?",
                (snapshot_id, version),
            ).fetchone()
            if existing is not None:
                existing_doc = json.loads(bytes(existing[0]))
                # Repeating an unchanged validation claim preserves its original timestamp.
                if (
                    existing_doc.get("snapshot_sha256") != document["snapshot_sha256"]
                    or existing_doc.get("gates") != document["gates"]
                ):
                    raise AssetConflictError("snapshot validation is immutable")
                return existing_doc
            connection.execute(
                "INSERT INTO snapshot_validations VALUES (?, ?, ?, ?)",
                (snapshot_id, version, payload, digest),
            )
            self._audit(
                connection,
                "snapshot.validate",
                f"{snapshot_id}@{version}",
                {"sha256": digest, "gates": len(gates)},
            )
        return document

    def import_validation(self, document: Mapping[str, Any]) -> None:
        self._require_writable("import a validation document")
        required = {
            "schema_version",
            "snapshot_id",
            "version",
            "snapshot_sha256",
            "gates",
            "validated_utc",
        }
        if set(document) != required or document.get("schema_version") != "simplwin.asset-validation/v1":
            raise AssetStoreError("validation document is malformed")
        snapshot_id = require_identifier(document.get("snapshot_id"), "snapshot_id")
        version = require_version(document.get("version"))
        snapshot = self.get_snapshot(snapshot_id, version)
        if sha256(canonical_json(snapshot.to_dict())).hexdigest() != document.get("snapshot_sha256"):
            raise AssetStoreError("validation snapshot digest disagrees")
        gates = document.get("gates")
        if not isinstance(gates, Mapping) or any(
            result not in {"passed", "not-applicable"} for result in gates.values()
        ):
            raise AssetStoreError("validation gates are malformed")
        payload = canonical_json(dict(document))
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT validation_json FROM snapshot_validations "
                "WHERE snapshot_id=? AND snapshot_version=?",
                (snapshot_id, version),
            ).fetchone()
            if existing is not None:
                if bytes(existing[0]) != payload:
                    raise AssetConflictError("snapshot validation is immutable")
                return
            connection.execute(
                "INSERT INTO snapshot_validations VALUES (?, ?, ?, ?)",
                (snapshot_id, version, payload, sha256(payload).hexdigest()),
            )

    def validation_report(self, snapshot_id: str, version: str) -> dict[str, Any] | None:
        require_identifier(snapshot_id, "snapshot_id")
        require_version(version)
        with self._connect() as connection:
            row = connection.execute(
                "SELECT validation_json FROM snapshot_validations "
                "WHERE snapshot_id=? AND snapshot_version=?",
                (snapshot_id, version),
            ).fetchone()
        return None if row is None else json.loads(bytes(row[0]))

    def validations(self) -> tuple[dict[str, Any], ...]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT validation_json FROM snapshot_validations "
                "ORDER BY snapshot_id, snapshot_version"
            ).fetchall()
        return tuple(json.loads(bytes(row[0])) for row in rows)

    def resolve_channel(self, snapshot_id: str, channel: str = "recommended") -> AssetSnapshot:
        require_identifier(snapshot_id, "snapshot_id")
        require_token(channel, "channel")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT snapshot_version FROM channels WHERE snapshot_id=? AND channel=?",
                (snapshot_id, channel),
            ).fetchone()
        if row is None:
            raise AssetNotFoundError(f"channel not found: {snapshot_id}:{channel}")
        return self.get_snapshot(snapshot_id, str(row[0]))

    def channels(self) -> tuple[dict[str, str], ...]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT snapshot_id, channel, snapshot_version, updated_utc "
                "FROM channels ORDER BY snapshot_id, channel"
            ).fetchall()
        return tuple(
            {
                "schema_version": CHANNEL_SCHEMA,
                "snapshot_id": str(row[0]),
                "channel": str(row[1]),
                "version": str(row[2]),
                "updated_utc": str(row[3]),
            }
            for row in rows
        )

    def record_update_run(
        self,
        document: Mapping[str, Any],
        notifications: Iterable[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Commit the run and its notifications together so external timers can retry safely."""

        self._require_writable("record an update run")
        expected_run_keys = {
            "schema_version",
            "run_id",
            "schedule_id",
            "occurred_utc",
            "source_config_sha256",
            "plan_sha256",
            "previous_plan_sha256",
            "status",
            "plan_changed",
            "source_config_changed",
            "inventory",
            "plan",
            "error",
            "automatic_acquisition",
            "automatic_promotion",
        }
        if (
            set(document) != expected_run_keys
            or document.get("schema_version") != "simplwin.asset-update-run/v1"
        ):
            raise AssetStoreError("update run schema is invalid")
        run_id = require_digest(document.get("run_id"), "run_id")
        identity_document = dict(document)
        identity_document.pop("run_id", None)
        if sha256(canonical_json(identity_document)).hexdigest() != run_id:
            raise AssetStoreError("update run identity is not content-bound")
        schedule_id = require_identifier(document.get("schedule_id"), "schedule_id")
        occurred_utc = _bounded_utc(document.get("occurred_utc"), "occurred_utc")
        source_config_sha256 = require_digest(
            document.get("source_config_sha256"), "source_config_sha256"
        )
        plan_sha256 = require_digest(document.get("plan_sha256"), "plan_sha256")
        previous_plan_sha256 = document.get("previous_plan_sha256")
        if previous_plan_sha256 is not None:
            require_digest(previous_plan_sha256, "previous_plan_sha256")
        if document.get("status") not in {"updates-available", "current", "failed"}:
            raise AssetStoreError("update run status is invalid")
        if not isinstance(document.get("plan_changed"), bool) or not isinstance(
            document.get("source_config_changed"), bool
        ):
            raise AssetStoreError("update run change flags must be boolean")
        if document.get("automatic_acquisition") is not False or document.get(
            "automatic_promotion"
        ) is not False:
            raise AssetStoreError("update run automatic mutation flags must be false")
        inventory = document.get("inventory")
        if not isinstance(inventory, Mapping) or set(inventory) != {
            "missing_assets",
            "known_assets",
            "missing_snapshots",
            "known_snapshots",
        } or any(not isinstance(value, list) for value in inventory.values()):
            raise AssetStoreError("update run inventory is invalid")
        plan = document.get("plan")
        error = document.get("error")
        if document.get("status") == "failed":
            if plan is not None or not isinstance(error, Mapping):
                raise AssetStoreError("failed update run requires only failure evidence")
            observation = error
        else:
            if not isinstance(plan, Mapping) or error is not None:
                raise AssetStoreError("successful update run requires only a plan")
            observation = plan
        if sha256(canonical_json(observation)).hexdigest() != plan_sha256:
            raise AssetStoreError("update observation digest disagrees")
        run_payload = canonical_json(dict(document))
        if len(run_payload) > 8 * 1024 * 1024:
            raise AssetStoreError("update run exceeds the metadata limit")

        normalized_notifications: list[tuple[str, bytes]] = []
        seen: set[str] = set()
        for raw in notifications:
            if set(raw) != {
                "schema_version",
                "notification_id",
                "run_id",
                "created_utc",
                "kind",
                "subject",
                "detail",
            } or raw.get("schema_version") != "simplwin.asset-update-notification/v1":
                raise AssetStoreError("update notification schema is invalid")
            notification_id = require_digest(
                raw.get("notification_id"), "notification_id"
            )
            if notification_id in seen:
                raise AssetStoreError("duplicate update notification identity")
            seen.add(notification_id)
            notification_identity = dict(raw)
            notification_identity.pop("notification_id", None)
            if sha256(canonical_json(notification_identity)).hexdigest() != notification_id:
                raise AssetStoreError("update notification identity is not content-bound")
            if raw.get("run_id") != run_id:
                raise AssetStoreError("update notification run identity disagrees")
            require_token(raw.get("kind"), "notification kind")
            require_identifier(raw.get("subject"), "notification subject")
            if not isinstance(raw.get("detail"), Mapping):
                raise AssetStoreError("update notification detail must be an object")
            _bounded_utc(raw.get("created_utc"), "created_utc")
            payload = canonical_json(dict(raw))
            if len(payload) > 256 * 1024:
                raise AssetStoreError("update notification exceeds the metadata limit")
            normalized_notifications.append((notification_id, payload))

        with self._connect() as connection:
            existing = connection.execute(
                "SELECT run_json FROM update_runs WHERE run_id=?", (run_id,)
            ).fetchone()
            if existing is not None:
                if bytes(existing[0]) != run_payload:
                    raise AssetConflictError("immutable update run identity already exists")
                return json.loads(bytes(existing[0]))
            connection.execute(
                "INSERT INTO update_runs(run_id, schedule_id, occurred_utc, "
                "source_config_sha256, plan_sha256, run_json) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    schedule_id,
                    occurred_utc,
                    source_config_sha256,
                    plan_sha256,
                    run_payload,
                ),
            )
            connection.executemany(
                "INSERT INTO update_notifications(notification_id, run_id, notification_json) "
                "VALUES (?, ?, ?)",
                ((notification_id, run_id, payload) for notification_id, payload in normalized_notifications),
            )
            self._audit(
                connection,
                "update.observe",
                schedule_id,
                {
                    "run_id": run_id,
                    "plan_sha256": plan_sha256,
                    "notifications": len(normalized_notifications),
                },
            )
        return dict(document)

    def latest_update_run(self, schedule_id: str) -> dict[str, Any] | None:
        schedule_id = require_identifier(schedule_id, "schedule_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT run_json FROM update_runs WHERE schedule_id=? "
                "ORDER BY sequence DESC LIMIT 1",
                (schedule_id,),
            ).fetchone()
        return None if row is None else json.loads(bytes(row[0]))

    def update_runs(
        self, *, schedule_id: str | None = None, limit: int = 100
    ) -> tuple[dict[str, Any], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise AssetStoreError("update run limit must be between 1 and 1000")
        parameters: tuple[object, ...]
        if schedule_id is None:
            query = "SELECT run_json FROM update_runs ORDER BY sequence DESC LIMIT ?"
            parameters = (limit,)
        else:
            schedule_id = require_identifier(schedule_id, "schedule_id")
            query = (
                "SELECT run_json FROM update_runs WHERE schedule_id=? "
                "ORDER BY sequence DESC LIMIT ?"
            )
            parameters = (schedule_id, limit)
        with self._connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return tuple(json.loads(bytes(row[0])) for row in rows)

    def update_notifications(
        self, *, pending_only: bool = False, limit: int = 100
    ) -> tuple[dict[str, Any], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise AssetStoreError("notification limit must be between 1 and 1000")
        predicate = "WHERE a.notification_id IS NULL" if pending_only else ""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT n.notification_json, a.acknowledged_utc, a.actor_id "
                "FROM update_notifications n LEFT JOIN update_notification_acks a "
                "ON a.notification_id=n.notification_id "
                f"{predicate} ORDER BY n.rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            document = json.loads(bytes(row[0]))
            document["acknowledgement"] = (
                None
                if row[1] is None
                else {"acknowledged_utc": str(row[1]), "actor_id": str(row[2])}
            )
            result.append(document)
        return tuple(result)

    def acknowledge_update_notification(
        self, notification_id: str, *, actor_id: str
    ) -> dict[str, str]:
        self._require_writable("acknowledge an update notification")
        notification_id = require_digest(notification_id, "notification_id")
        actor_id = require_identifier(actor_id, "actor_id")
        acknowledged_utc = utc_now()
        with self._connect() as connection:
            present = connection.execute(
                "SELECT 1 FROM update_notifications WHERE notification_id=?",
                (notification_id,),
            ).fetchone()
            if present is None:
                raise AssetNotFoundError("update notification not found")
            existing = connection.execute(
                "SELECT acknowledged_utc, actor_id FROM update_notification_acks "
                "WHERE notification_id=?",
                (notification_id,),
            ).fetchone()
            if existing is not None:
                if str(existing[1]) != actor_id:
                    raise AssetConflictError(
                        "notification acknowledgement is already bound to another actor"
                    )
                return {
                    "notification_id": notification_id,
                    "acknowledged_utc": str(existing[0]),
                    "actor_id": actor_id,
                }
            connection.execute(
                "INSERT INTO update_notification_acks VALUES (?, ?, ?)",
                (notification_id, acknowledged_utc, actor_id),
            )
            self._audit(
                connection,
                "update.notification.acknowledge",
                notification_id,
                {"actor_id": actor_id},
            )
        return {
            "notification_id": notification_id,
            "acknowledged_utc": acknowledged_utc,
            "actor_id": actor_id,
        }

    def hold_snapshot(
        self,
        snapshot_id: str,
        version: str,
        *,
        hold_id: str,
        actor_id: str,
        reason: str,
    ) -> dict[str, str]:
        self._require_writable("hold a snapshot")
        snapshot_id = require_identifier(snapshot_id, "snapshot_id")
        version = require_version(version)
        hold_id = require_identifier(hold_id, "hold_id")
        actor_id = require_identifier(actor_id, "actor_id")
        if (
            not isinstance(reason, str)
            or not reason
            or len(reason.encode("utf-8")) > 2048
            or any(character in reason for character in "\x00\r\n")
        ):
            raise AssetStoreError("snapshot hold reason must be a bounded single line")
        self.get_snapshot(snapshot_id, version)
        document = {
            "schema_version": "simplwin.asset-snapshot-hold/v1",
            "hold_id": hold_id,
            "snapshot_id": snapshot_id,
            "version": version,
            "created_utc": utc_now(),
            "actor_id": actor_id,
            "reason": reason,
        }
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT snapshot_id, snapshot_version, created_utc, actor_id, reason "
                "FROM snapshot_holds WHERE hold_id=?",
                (hold_id,),
            ).fetchone()
            if existing is not None:
                substantive = (snapshot_id, version, actor_id, reason)
                if (str(existing[0]), str(existing[1]), str(existing[3]), str(existing[4])) != substantive:
                    raise AssetConflictError("snapshot hold identity already exists")
                document["created_utc"] = str(existing[2])
                return document
            connection.execute(
                "INSERT INTO snapshot_holds VALUES (?, ?, ?, ?, ?, ?)",
                (hold_id, snapshot_id, version, document["created_utc"], actor_id, reason),
            )
            self._audit(
                connection,
                "snapshot.hold",
                f"{snapshot_id}@{version}",
                {"hold_id": hold_id, "actor_id": actor_id},
            )
        return document

    def release_snapshot_hold(self, hold_id: str, *, actor_id: str) -> dict[str, str]:
        self._require_writable("release a snapshot hold")
        hold_id = require_identifier(hold_id, "hold_id")
        actor_id = require_identifier(actor_id, "actor_id")
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT snapshot_id, snapshot_version FROM snapshot_holds WHERE hold_id=?",
                (hold_id,),
            ).fetchone()
            if existing is None:
                raise AssetNotFoundError("snapshot hold not found")
            connection.execute("DELETE FROM snapshot_holds WHERE hold_id=?", (hold_id,))
            self._audit(
                connection,
                "snapshot.hold.release",
                hold_id,
                {"actor_id": actor_id},
            )
        return {
            "hold_id": hold_id,
            "snapshot_id": str(existing[0]),
            "version": str(existing[1]),
            "released_by": actor_id,
        }

    def snapshot_holds(self) -> tuple[dict[str, str], ...]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT hold_id, snapshot_id, snapshot_version, created_utc, actor_id, reason "
                "FROM snapshot_holds ORDER BY snapshot_id, snapshot_version, hold_id"
            ).fetchall()
        return tuple(
            {
                "schema_version": "simplwin.asset-snapshot-hold/v1",
                "hold_id": str(row[0]),
                "snapshot_id": str(row[1]),
                "version": str(row[2]),
                "created_utc": str(row[3]),
                "actor_id": str(row[4]),
                "reason": str(row[5]),
            }
            for row in rows
        )

    def audit_events(
        self, *, action: str | None = None, limit: int = 100
    ) -> tuple[dict[str, Any], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise AssetStoreError("audit limit must be between 1 and 1000")
        if action is not None and (
            not isinstance(action, str)
            or not re.fullmatch(r"[a-z][a-z0-9.]{0,127}", action)
        ):
            raise AssetStoreError("audit action filter is invalid")
        if action is None:
            query = (
                "SELECT sequence, occurred_utc, action, subject, detail_json "
                "FROM audit ORDER BY sequence DESC LIMIT ?"
            )
            parameters: tuple[object, ...] = (limit,)
        else:
            query = (
                "SELECT sequence, occurred_utc, action, subject, detail_json "
                "FROM audit WHERE action=? ORDER BY sequence DESC LIMIT ?"
            )
            parameters = (action, limit)
        with self._connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return tuple(
            {
                "schema_version": "simplwin.asset-audit-event/v1",
                "sequence": int(row[0]),
                "occurred_utc": str(row[1]),
                "action": str(row[2]),
                "subject": str(row[3]),
                "detail": json.loads(bytes(row[4])),
            }
            for row in rows
        )

    def mirror_manifest(self, *, include_server_only: bool = False) -> dict[str, Any]:
        assets = [
            descriptor
            for descriptor in self.list_assets()
            if descriptor.distribution == "full-mirror"
            or (include_server_only and descriptor.distribution == "server-only")
        ]
        allowed = {(asset.asset_id, asset.version) for asset in assets}
        snapshots: list[dict[str, Any]] = []
        for snapshot in self.list_snapshots():
            if all((ref.asset_id, ref.version) in allowed for ref in snapshot.assets):
                snapshots.append(snapshot.to_dict())
        return {
            "schema_version": MIRROR_SCHEMA,
            "generated_utc": utc_now(),
            "assets": [asset.to_dict() for asset in assets],
            "snapshots": snapshots,
            "validations": [
                validation
                for validation in self.validations()
                if any(
                    snapshot["snapshot_id"] == validation["snapshot_id"]
                    and snapshot["version"] == validation["version"]
                    for snapshot in snapshots
                )
            ],
            "channels": [
                channel
                for channel in self.channels()
                if any(
                    snapshot["snapshot_id"] == channel["snapshot_id"]
                    and snapshot["version"] == channel["version"]
                    for snapshot in snapshots
                )
            ],
        }

    def materialize_snapshot(
        self,
        snapshot: AssetSnapshot,
        destination: str | Path,
        *,
        overwrite: bool = False,
    ) -> tuple[Path, ...]:
        target = Path(destination).expanduser().absolute()
        if target.is_symlink():
            raise AssetStoreError("materialization root must not be a symlink")
        if target.exists() and any(target.iterdir()) and not overwrite:
            raise AssetStoreError("materialization destination is not empty")
        target.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        for reference in snapshot.assets:
            descriptor = self.get_asset(reference.asset_id, reference.version)
            if descriptor.sha256 != reference.sha256:
                raise AssetConflictError("snapshot descriptor digest drift")
            source = self.blob_path(reference.sha256)
            digest, size = _hash_file(source)
            if digest != descriptor.sha256 or size != descriptor.size:
                raise AssetStoreError(f"registry blob failed verification: {descriptor.asset_id}")
            output = target.joinpath(*descriptor.logical_path.split("/"))
            if not output.resolve(strict=False).is_relative_to(target.resolve()):
                raise AssetStoreError("materialization path escaped destination")
            output.parent.mkdir(parents=True, exist_ok=True)
            if output.exists() and not overwrite:
                raise AssetConflictError(f"materialization path exists: {descriptor.logical_path}")
            fd, raw_tmp = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
            tmp = Path(raw_tmp)
            try:
                with source.open("rb") as incoming, os.fdopen(fd, "wb") as outgoing:
                    shutil.copyfileobj(incoming, outgoing, length=1024 * 1024)
                    outgoing.flush()
                    os.fsync(outgoing.fileno())
                os.replace(tmp, output)
            finally:
                tmp.unlink(missing_ok=True)
            written.append(output)
        return tuple(written)

    def verify(self, *, full: bool = False) -> dict[str, Any]:
        assets = self.list_assets()
        checked_blobs = 0
        errors: list[str] = []
        for descriptor in assets:
            blob = self.blob_path(descriptor.sha256)
            if not blob.is_file() or blob.is_symlink():
                errors.append(f"missing/nonregular blob: {descriptor.sha256}")
                continue
            if full:
                digest, size = _hash_file(blob)
                checked_blobs += 1
                if digest != descriptor.sha256 or size != descriptor.size:
                    errors.append(f"corrupt blob: {descriptor.sha256}")
        for snapshot in self.list_snapshots():
            for reference in snapshot.assets:
                try:
                    descriptor = self.get_asset(reference.asset_id, reference.version)
                except AssetNotFoundError as exc:
                    errors.append(str(exc))
                    continue
                if descriptor.sha256 != reference.sha256:
                    errors.append(
                        f"snapshot digest mismatch: {reference.asset_id}@{reference.version}"
                    )
        update_counts = self._verify_update_control(errors)
        return {
            "schema_version": "simplwin.asset-verification/v1",
            "success": not errors,
            "assets": len(assets),
            "snapshots": len(self.list_snapshots()),
            "checked_blobs": checked_blobs,
            **update_counts,
            "errors": errors,
        }

    def _verify_update_control(self, errors: list[str]) -> dict[str, int]:
        with self._connect() as connection:
            run_rows = connection.execute(
                "SELECT run_id, schedule_id, occurred_utc, source_config_sha256, "
                "plan_sha256, run_json FROM update_runs"
            ).fetchall()
            notification_rows = connection.execute(
                "SELECT notification_id, run_id, notification_json "
                "FROM update_notifications"
            ).fetchall()
            dangling_acks = connection.execute(
                "SELECT a.notification_id FROM update_notification_acks a "
                "LEFT JOIN update_notifications n "
                "ON n.notification_id=a.notification_id "
                "WHERE n.notification_id IS NULL"
            ).fetchall()
            hold_rows = connection.execute(
                "SELECT h.hold_id, s.snapshot_id FROM snapshot_holds h "
                "LEFT JOIN snapshots s ON s.snapshot_id=h.snapshot_id "
                "AND s.version=h.snapshot_version"
            ).fetchall()
            audit_rows = connection.execute(
                "SELECT sequence, detail_json FROM audit ORDER BY sequence"
            ).fetchall()
            foreign_key_errors = connection.execute("PRAGMA foreign_key_check").fetchall()

        known_runs = {str(row[0]) for row in run_rows}
        for row in run_rows:
            run_id = str(row[0])
            try:
                payload = bytes(row[5])
                document = json.loads(payload)
                identity = dict(document)
                identity.pop("run_id", None)
                if canonical_json(document) != payload:
                    errors.append(f"noncanonical update run: {run_id}")
                if sha256(canonical_json(identity)).hexdigest() != run_id:
                    errors.append(f"update run identity mismatch: {run_id}")
                columns = (
                    str(row[1]),
                    str(row[2]),
                    str(row[3]),
                    str(row[4]),
                )
                values = (
                    document.get("schedule_id"),
                    document.get("occurred_utc"),
                    document.get("source_config_sha256"),
                    document.get("plan_sha256"),
                )
                if columns != values:
                    errors.append(f"update run column mismatch: {run_id}")
            except (TypeError, ValueError, json.JSONDecodeError):
                errors.append(f"malformed update run: {run_id}")

        for row in notification_rows:
            notification_id = str(row[0])
            run_id = str(row[1])
            try:
                payload = bytes(row[2])
                document = json.loads(payload)
                identity = dict(document)
                identity.pop("notification_id", None)
                if canonical_json(document) != payload:
                    errors.append(f"noncanonical update notification: {notification_id}")
                if sha256(canonical_json(identity)).hexdigest() != notification_id:
                    errors.append(
                        f"update notification identity mismatch: {notification_id}"
                    )
                if document.get("run_id") != run_id or run_id not in known_runs:
                    errors.append(f"update notification run mismatch: {notification_id}")
            except (TypeError, ValueError, json.JSONDecodeError):
                errors.append(f"malformed update notification: {notification_id}")
        errors.extend(f"dangling notification acknowledgement: {row[0]}" for row in dangling_acks)
        errors.extend(
            f"dangling snapshot hold: {row[0]}" for row in hold_rows if row[1] is None
        )
        for row in audit_rows:
            try:
                payload = bytes(row[1])
                document = json.loads(payload)
                if not isinstance(document, Mapping) or canonical_json(document) != payload:
                    errors.append(f"noncanonical audit detail: {row[0]}")
            except (TypeError, ValueError, json.JSONDecodeError):
                errors.append(f"malformed audit detail: {row[0]}")
        errors.extend(
            f"foreign-key violation: table={row[0]} row={row[1]} parent={row[2]}"
            for row in foreign_key_errors
        )
        return {
            "update_runs": len(run_rows),
            "update_notifications": len(notification_rows),
            "snapshot_holds": len(hold_rows),
            "audit_events": len(audit_rows),
        }

    @staticmethod
    def _audit(
        connection: sqlite3.Connection,
        action: str,
        subject: str,
        detail: Mapping[str, Any],
    ) -> None:
        connection.execute(
            "INSERT INTO audit(occurred_utc, action, subject, detail_json) VALUES (?, ?, ?, ?)",
            (utc_now(), action, subject, canonical_json(dict(detail))),
        )


def _hash_file(path: Path) -> tuple[str, int]:
    digest = sha256()
    size = 0
    with retry_sharing(lambda: path.open("rb")) as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _bounded_utc(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 64
        or not value.endswith("Z")
        or any(character in value for character in "\x00\r\n")
    ):
        raise AssetStoreError(f"{label} must be a bounded RFC3339 UTC timestamp")
    return value
