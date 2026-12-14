from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from simplwin_fsio import FileLock, LockTimeout, create_exclusive, lock_held, pid_alive, publish_new

LEASE_ENV_VAR = "SIMPLWIN_SESSION_LEASE_DIR"

# An unreadable holder may be mid-publication on a filesystem without atomic links.
_UNPARSEABLE_RETRIES = 5
_UNPARSEABLE_DELAY_S = 0.01

# Reclaiming a dead holder races other reclaimers; each loses at most one turn.
_ACQUIRE_ATTEMPTS = 8


class SessionLeaseError(RuntimeError):
    """Any refusal originating in the ownership layer."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def default_lease_dir() -> Path:
    override = os.environ.get(LEASE_ENV_VAR)
    if override:
        return Path(override)
    return Path(tempfile.gettempdir()) / "simplwin-session-leases"


@dataclass(frozen=True)
class TargetKey:
    """Slots on the same processor share one Text Console and therefore one lease key."""

    host: str = field(compare=False)
    port: int
    _identity: str = field(init=False, repr=False)
    _legacy_alias: bool = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        from .route import has_legacy_alias, route_for

        selected = route_for(self.host)
        object.__setattr__(self, "_identity", selected.ssh_host(self.host))
        object.__setattr__(self, "_legacy_alias", has_legacy_alias(self.host, selected))

    def slug(self) -> str:
        return "".join(
            c if (c.isalnum() or c in "._-") else "_" for c in f"{self._identity}_{self.port}"
        )

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.host}:{self.port}"


class TwoOwnerRefusal(SessionLeaseError):
    def __init__(self, target: TargetKey, holder: dict[str, Any], *, scope: str = "process"):
        self.target = target
        self.holder = dict(holder)
        self.scope = scope
        super().__init__(
            f"session already held for {target} ({scope} scope) by "
            f"pid={holder.get('pid')!r} purpose={holder.get('purpose')!r} "
            f"since {holder.get('acquired_wall')!r}"
        )


def lease_path(target: TargetKey, lease_dir: str | Path | None = None) -> Path:
    directory = Path(lease_dir) if lease_dir is not None else default_lease_dir()
    return directory / f"{target.slug()}.lease.json"


def read_holder(path: Path) -> dict[str, Any] | None:
    """An unreadable holder has unknown ownership and cannot be reclaimed as absent."""

    for attempt in range(_UNPARSEABLE_RETRIES):
        try:
            raw = path.read_text()
        except FileNotFoundError:
            return None
        except OSError as exc:
            # Windows refuses an open while the holder replaces its record.
            if os.name == "nt" and isinstance(exc, PermissionError) and attempt + 1 < _UNPARSEABLE_RETRIES:
                time.sleep(_UNPARSEABLE_DELAY_S)
                continue
            raise SessionLeaseError(f"cannot read lease {path}: {exc}") from exc
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            if attempt + 1 < _UNPARSEABLE_RETRIES:
                time.sleep(_UNPARSEABLE_DELAY_S)
                continue
            raise SessionLeaseError(
                f"lease {path} exists but its holder record is unreadable; "
                "treating the target as owned by an unknown holder"
            ) from None
        if not isinstance(record, dict):
            raise SessionLeaseError(f"lease {path} holder record is not an object")
        return record
    raise AssertionError("unreachable")  # pragma: no cover


def peek_holder(
    target: TargetKey, lease_dir: str | Path | None = None
) -> dict[str, Any] | None:
    try:
        return read_holder(lease_path(target, lease_dir))
    except SessionLeaseError:
        return {"unreadable": True}


def lease_entries(target: TargetKey) -> tuple[TargetKey, ...]:
    if target._identity == target.host or not target._legacy_alias:
        return (target,)
    legacy = TargetKey(target.host, target.port)
    object.__setattr__(legacy, "_identity", target.host)
    return (target, legacy)


def owner_of(target: TargetKey, lease_dir: str | Path | None = None) -> dict[str, Any] | None:
    for entry in lease_entries(target):
        path = lease_path(entry, lease_dir)
        if _lock_held(path):
            return read_holder(path) or {}
        holder = read_holder(path)
        if holder is not None and holder.get("lock_version") != 1 and pid_alive(int(holder.get("pid", -1))):
            return holder
    return None


def _lock_held(path: Path) -> bool:
    return lock_held(_lock_file(path))


def _lock_file(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


@dataclass
class Lease:
    target: TargetKey
    path: Path
    token: str
    purpose: str = ""
    _released: bool = field(default=False, repr=False)
    _compatibility: Lease | None = field(default=None, repr=False)
    _lock: FileLock | None = field(default=None, repr=False)

    @property
    def released(self) -> bool:
        return self._released

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        if self._compatibility is not None:
            self._compatibility.release()
        try:
            current = read_holder(self.path)
        except SessionLeaseError:
            current = None
        try:
            if current is not None and current.get("token") == self.token:
                try:
                    self.path.unlink()
                except FileNotFoundError:
                    pass
        finally:
            if self._lock is not None:
                self._lock.release()
                self._lock = None

    def __enter__(self) -> "Lease":
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


def _link_into_place(record: dict[str, Any], path: Path) -> bool:
    directory = path.parent
    tmp = directory / f".{path.name}.{record['token']}.tmp"
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True))
    try:
        publish_new(tmp, path)
        return True
    except FileExistsError:
        return False
    except OSError:
        try:
            create_exclusive(path, json.dumps(record, indent=2, sort_keys=True).encode(), durable=False)
        except FileExistsError:
            return False
        return True
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def acquire_lease(
    target: TargetKey, *, lease_dir: str | Path | None = None, purpose: str = ""
) -> Lease:
    lease = _acquire_one(target, lease_dir=lease_dir, purpose=purpose)
    if target._identity != target.host and target._legacy_alias:
        legacy = TargetKey(target.host, target.port)
        object.__setattr__(legacy, "_identity", target.host)
        try:
            lease._compatibility = _acquire_one(legacy, lease_dir=lease_dir, purpose=purpose)
        except BaseException:
            lease.release()
            raise
    return lease


def _acquire_one(
    target: TargetKey, *, lease_dir: str | Path | None = None, purpose: str = ""
) -> Lease:
    path = lease_path(target, lease_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = FileLock(_lock_file(path), timeout=0)
    try:
        lock.acquire()
    except LockTimeout:
        raise TwoOwnerRefusal(target, read_holder(path) or {}, scope="host") from None
    try:
        lease = _acquire_record(target, lease_dir=lease_dir, purpose=purpose)
    except BaseException:
        lock.release()
        raise
    lease._lock = lock
    return lease


def _acquire_record(
    target: TargetKey, *, lease_dir: str | Path | None = None, purpose: str = ""
) -> Lease:
    path = lease_path(target, lease_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(_ACQUIRE_ATTEMPTS):
        token = uuid.uuid4().hex
        record = {
            "token": token,
            "pid": os.getpid(),
            "lock_version": 1,
            "host": target.host,
            "port": target.port,
            "purpose": purpose,
            "acquired_wall": now_iso(),
        }
        if _link_into_place(record, path):
            return Lease(target=target, path=path, token=token, purpose=purpose)
        holder = read_holder(path)
        if holder is None:
            continue
        if holder.get("lock_version") != 1 and pid_alive(int(holder.get("pid", -1))):
            raise TwoOwnerRefusal(target, holder, scope="host")
        # Reclaim only the dead holder's observed record because another process can acquire during the check.
        try:
            if read_holder(path) == holder:
                path.unlink()
        except (FileNotFoundError, SessionLeaseError):
            pass
    raise SessionLeaseError(
        f"could not acquire the session lease for {target} after "
        f"{_ACQUIRE_ATTEMPTS} attempts; ownership is contended"
    )


def force_release(target: TargetKey, lease_dir: str | Path | None = None) -> bool:
    path = lease_path(target, lease_dir)
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
