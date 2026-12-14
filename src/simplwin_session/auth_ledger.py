from __future__ import annotations

import hashlib
import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from simplwin_fsio import FileLock, lock_path_for, sync_file, write_atomic

from .connection import SessionAuthenticationRefused, SessionReconnectBlocked
from .lease import pid_alive

LEDGER_ENV_VAR = "SIMPLWIN_AUTH_LEDGER_DIR"
SCHEMA = "simplwin.auth-ledger/v1"

MAX_ATTEMPTS_PER_WINDOW = 9
WINDOW_SECONDS = 30 * 60
FAILURE_COOLDOWN_SECONDS = 30 * 60
REFUSAL_HOLD_SECONDS = 3 * 60 * 60
MAX_HOST_FAILURES = 2
_RETAIN_SECONDS = REFUSAL_HOLD_SECONDS + WINDOW_SECONDS

OUTCOMES = frozenset({"pending", "authenticated", "refused", "failed", "transport"})


def default_ledger_dir() -> Path:
    override = os.environ.get(LEDGER_ENV_VAR)
    if override:
        return Path(override)
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(state) / "simplwin" / "auth-ledger"


def _read_locked(fd: int) -> bytes:
    raw = b""
    while chunk := os.read(fd, 65536):
        raw += chunk
    return raw


def _read_file(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def _rewrite_locked(fd: int, payload: bytes) -> None:
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, payload)
    sync_file(fd)


def _iso(wall: float) -> str:
    return datetime.fromtimestamp(wall, timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class AccountKey:
    host: str
    port: int
    username: str

    def slug(self) -> str:
        digest = hashlib.sha256(f"{self.host}\0{self.port}\0{self.username}".encode()).hexdigest()
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in self.host)
        return f"{safe}_{self.port}_{digest[:16]}"

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.username}@{self.host}:{self.port}"


class AuthLedger:
    def __init__(self, directory: str | Path | None = None, *, clock=time.time) -> None:
        self.directory = Path(directory) if directory is not None else default_ledger_dir()
        self._clock = clock
        self._orphaned: list[dict[str, Any]] = []

    def path(self, key: AccountKey) -> Path:
        return self.directory / f"{key.slug()}.json"

    @contextmanager
    def _locked(self, key: AccountKey) -> Iterator[dict[str, Any]]:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.path(key)
        lock_path = lock_path_for(path)
        in_place = lock_path == path
        with FileLock(lock_path, follow_symlinks=True) as lock:
            raw = _read_locked(lock.fd) if in_place else _read_file(path)
            if raw.strip():
                try:
                    state = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise SessionReconnectBlocked(
                        "SESSION-AUTH-LEDGER-UNREADABLE",
                        f"auth ledger {path} is unreadable; refusing to authenticate",
                    ) from exc
            else:
                state = {}
            state.setdefault("schema_version", SCHEMA)
            state.update(host=key.host, port=key.port, username=key.username)
            state.setdefault("attempts", [])
            state.setdefault("refusal_hold_until", None)
            yield state
            now = self._clock()
            state["attempts"] = [
                a for a in state["attempts"]
                if a["outcome"] == "pending" or now - a["wall"] < _RETAIN_SECONDS
            ]
            payload = json.dumps(state, indent=2, sort_keys=True).encode()
            if in_place:
                _rewrite_locked(lock.fd, payload)
            else:
                write_atomic(path, payload)

    def _settle_orphans(self, state: dict[str, Any]) -> None:
        for attempt in state["attempts"]:
            if attempt["outcome"] == "pending" and not pid_alive(int(attempt.get("pid", -1))):
                attempt["outcome"] = "failed"
                attempt["note"] = "process ended before the outcome was recorded"
                self._orphaned.append(attempt)

    def _verdict(self, state: dict[str, Any]) -> tuple[str, str, float] | None:
        now = self._clock()
        hold = state.get("refusal_hold_until")
        if hold is not None and now < hold:
            return ("SESSION-AUTH-REFUSAL-HOLD",
                    f"authentication was refused at {_iso(hold - REFUSAL_HOLD_SECONDS)}; "
                    f"no login is attempted before {_iso(hold)} unless an operator clears the hold",
                    hold - now)
        charged = [a for a in state["attempts"] if a["outcome"] != "transport"]
        last_failure = max(
            (a["wall"] for a in charged if a["outcome"] == "failed"), default=None
        )
        if last_failure is not None and now - last_failure < FAILURE_COOLDOWN_SECONDS:
            remaining = FAILURE_COOLDOWN_SECONDS - (now - last_failure)
            return ("SESSION-AUTH-COOLDOWN",
                    f"a login failed or is unresolved at {_iso(last_failure)}; "
                    f"next attempt allowed in {remaining:.0f} s", remaining)
        recent = sorted(a["wall"] for a in charged if now - a["wall"] < WINDOW_SECONDS)
        if len(recent) >= MAX_ATTEMPTS_PER_WINDOW:
            remaining = WINDOW_SECONDS - (now - recent[0])
            return ("SESSION-AUTH-WINDOW-CAP",
                    f"{len(recent)} logins in the last {WINDOW_SECONDS // 60} min "
                    f"(cap {MAX_ATTEMPTS_PER_WINDOW}); next attempt allowed in {remaining:.0f} s",
                    remaining)
        return None

    def _host_key(self, key: AccountKey) -> AccountKey:
        return AccountKey(key.host, key.port, "*host*")

    def _host_failures(self, key: AccountKey) -> list[float]:
        now = self._clock()
        with self._locked(self._host_key(key)) as host:
            return sorted(
                a["wall"] for a in host["attempts"]
                if a["outcome"] in {"failed", "refused"} and now - a["wall"] < FAILURE_COOLDOWN_SECONDS
            )

    def admit(self, key: AccountKey, *, operation: str = "") -> "AuthTicket":
        """Charge one attempt, or refuse without touching the network."""

        failures = self._host_failures(key)
        if len(failures) >= MAX_HOST_FAILURES:
            remaining = FAILURE_COOLDOWN_SECONDS - (self._clock() - failures[0])
            raise SessionReconnectBlocked(
                "SESSION-AUTH-HOST-FAILURES",
                f"{key.host}:{key.port}: {len(failures)} failed logins by any account in the last "
                f"{FAILURE_COOLDOWN_SECONDS // 60} min (cap {MAX_HOST_FAILURES}); the processor "
                f"blocks the source IP after a few; next attempt allowed in {remaining:.0f} s",
                retry_after_seconds=remaining,
            )
        with self._locked(key) as state:
            self._settle_orphans(state)
            verdict = self._verdict(state)
            if verdict is not None:
                code, message, remaining = verdict
                if code == "SESSION-AUTH-REFUSAL-HOLD":
                    raise SessionAuthenticationRefused(f"{key}: {message}")
                raise SessionReconnectBlocked(code, f"{key}: {message}", retry_after_seconds=remaining)
            orphaned, self._orphaned = self._orphaned, []
            attempt_id = os.urandom(8).hex()
            state["attempts"].append({
                "id": attempt_id, "wall": self._clock(), "pid": os.getpid(),
                "operation": operation[:120], "outcome": "pending",
            })
        if orphaned:
            with self._locked(self._host_key(key)) as host:
                host["attempts"].extend(dict(a, operation=f"login by {key.username}") for a in orphaned)
        return AuthTicket(self, key, attempt_id)

    def settle(self, key: AccountKey, attempt_id: str, outcome: str) -> None:
        if outcome not in OUTCOMES - {"pending"}:
            raise ValueError(f"unknown auth outcome {outcome!r}")
        with self._locked(key) as state:
            for attempt in state["attempts"]:
                if attempt["id"] == attempt_id:
                    attempt["outcome"] = outcome
                    attempt["settled_wall"] = self._clock()
            if outcome == "refused":
                state["refusal_hold_until"] = self._clock() + REFUSAL_HOLD_SECONDS
        if outcome in {"failed", "refused"}:
            with self._locked(self._host_key(key)) as host:
                host["attempts"].append({
                    "id": attempt_id, "wall": self._clock(), "pid": os.getpid(),
                    "operation": f"login by {key.username}", "outcome": outcome,
                })

    def status(self, key: AccountKey) -> dict[str, Any]:
        report = self._account_status(key)
        failures = self._host_failures(key)
        report["host_failures_in_cooldown"] = len(failures)
        report["host_failure_cap"] = MAX_HOST_FAILURES
        if report["admissible"] and len(failures) >= MAX_HOST_FAILURES:
            report.update(admissible=False, blocked_code="SESSION-AUTH-HOST-FAILURES",
                          blocked_reason="too many failed logins against this host by any account")
        return report

    def _account_status(self, key: AccountKey) -> dict[str, Any]:
        with self._locked(key) as state:
            self._settle_orphans(state)
            verdict = self._verdict(state)
            now = self._clock()
            charged = [a for a in state["attempts"] if a["outcome"] != "transport"]
            return {
                "schema_version": SCHEMA,
                "account": {"host": key.host, "port": key.port, "username": key.username},
                "ledger_path": str(self.path(key)),
                "admissible": verdict is None,
                "blocked_code": verdict[0] if verdict else None,
                "blocked_reason": verdict[1] if verdict else None,
                "retry_after_seconds": round(verdict[2]) if verdict else 0,
                "charged_in_window": sum(1 for a in charged if now - a["wall"] < WINDOW_SECONDS),
                "cap_per_window": MAX_ATTEMPTS_PER_WINDOW,
                "window_seconds": WINDOW_SECONDS,
                "refusals_retained": sum(1 for a in charged if a["outcome"].startswith("refused")),
                "host_failures_in_cooldown": None,
                "attempts": [
                    {**{k: v for k, v in a.items() if k not in {"wall", "settled_wall"}},
                     "at": _iso(a["wall"])}
                    for a in state["attempts"]
                ],
            }

    def clear_refusal(self, key: AccountKey) -> bool:
        with self._locked(key) as state:
            held = state.get("refusal_hold_until") is not None
            state["refusal_hold_until"] = None
            for attempt in state["attempts"]:
                if attempt["outcome"] == "refused":
                    attempt["outcome"] = "refused-cleared"
            return held


@dataclass
class AuthTicket:
    ledger: AuthLedger
    key: AccountKey
    attempt_id: str
    settled: bool = False

    def settle(self, outcome: str) -> None:
        if not self.settled:
            self.settled = True
            self.ledger.settle(self.key, self.attempt_id, outcome)


def classify_connect_failure(client: Any, exc: BaseException) -> str:
    """`refused`, `transport` (authentication never began) or `failed`."""

    try:
        import paramiko
    except ImportError:  # pragma: no cover - environment-dependent
        paramiko = None
    if paramiko is not None and isinstance(exc, paramiko.AuthenticationException):
        return "refused"
    if isinstance(exc, SessionAuthenticationRefused):
        return "refused"
    transport = client.get_transport() if client is not None else None
    if transport is None or getattr(transport, "auth_handler", None) is None:
        return "transport"
    return "failed"


@contextmanager
def charged_login(
    host: str, port: int, username: str, *, client: Any = None, operation: str = "",
    ledger: AuthLedger | None = None,
) -> Iterator[AuthTicket]:
    ticket = (ledger or AuthLedger()).admit(AccountKey(host, port, username), operation=operation)
    try:
        yield ticket
    except BaseException as exc:
        ticket.settle(classify_connect_failure(client, exc))
        raise
    ticket.settle("authenticated")
