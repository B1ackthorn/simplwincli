from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from simplwin_session import actor as session_actor
from simplwin_session.connection import (
    MAX_CONNECTION_ATTEMPTS,
    SessionAuthenticationRefused,
    SessionReconnectBlocked,
)
from simplwin_session.probe import read_banner

from .contract import ScenarioError, SignalContract, SignalEntry, load_vendor_sig_contract, parse_value
from .deploy_binding import COMPILE_IDENTITY_FIELD, load_deploy_binding
from .engine import (
    is_signal_event,
    parse_identity,
    parse_wire,
    read_command,
    subscribe_command,
    unsubscribe_command,
)

WATCH_SCHEMA = "simplwin.signal-watch/v1"
WATCH_REPLAY_SCHEMA = "simplwin.signal-watch-replay/v1"
MAX_WATCH_SIGNALS = 1000
MAX_WATCH_SECONDS = 8 * 60 * 60
DEFAULT_PROBE_INTERVAL = 15.0
DEFAULT_RECOVERY_WINDOW = 15 * 60.0
SUBSCRIPTION_LIFETIME_NOTE = (
    "a long debug subscription can be closed by the processor; "
    "the watch treats that as a transport drop and recovers within the login cap"
)
_GENESIS = "0" * 64


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass(frozen=True)
class WatchBinding:
    verified: bool
    host: str
    port: int
    slot: int
    route: Mapping[str, Any]
    expected_compiled_on: str | None
    documents: Mapping[str, Any]

    def report(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "host": self.host,
            "port": self.port,
            "slot": self.slot,
            "route": dict(self.route),
            "expected_compiled_on": self.expected_compiled_on,
            "documents": dict(self.documents),
        }


def _sha(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def bind_verified(
    *, source: str | Path, vendor_sig: str | Path, deploy_record: str | Path,
    lock: str | Path, target_policy: str | Path, build_result: str | Path,
) -> tuple[SignalContract, WatchBinding]:
    from .probe import _require_bound_numbering

    contract = load_vendor_sig_contract(vendor_sig, source)
    binding = load_deploy_binding(
        deploy_record, lock_path=lock, target_policy_path=target_policy,
        build_result_path=build_result, source_sha256=contract.source_sha256,
    )
    _require_bound_numbering(contract, binding)
    from simpl_uploader.transaction import TargetPolicy

    route = TargetPolicy.load(target_policy).require_route()
    return contract, WatchBinding(
        verified=True, host=binding.host, port=binding.port, slot=binding.slot,
        route=route, expected_compiled_on=binding.compiled_on,
        documents={
            "deploy_record_sha256": binding.record_sha256,
            "transaction_id": binding.transaction_id,
            "policy_sha256": binding.policy_sha256,
            "lock_sha256": binding.lock_sha256,
            "build_result_sha256": binding.build_result_sha256,
            "package_sha256": binding.package_sha256,
            "sig_sha256": contract.raw_input_sha256,
            "source_sha256": contract.source_sha256,
        },
    )


def bind_unverified(
    *, source: str | Path, vendor_sig: str | Path, host: str, slot: int,
    target_policy: str | Path, port: int | None = None,
) -> tuple[SignalContract, WatchBinding]:
    from simpl_uploader.transaction import TargetPolicy

    contract = load_vendor_sig_contract(vendor_sig, source)
    try:
        policy = TargetPolicy.load(target_policy)
        route = policy.require_route()
    except ValueError as exc:
        raise ScenarioError("SCN-WATCH-POLICY", str(exc)) from exc
    if policy.host != host or (port is not None and port != policy.port):
        raise ScenarioError(
            "SCN-WATCH-POLICY",
            f"the target policy authorizes {policy.host}:{policy.port}, not {host}:{port or policy.port}",
        )
    if slot not in policy.allowed_slots:
        raise ScenarioError(
            "SCN-WATCH-POLICY", f"the target policy allows slots {list(policy.allowed_slots)}, not {slot}"
        )
    return contract, WatchBinding(
        verified=False, host=host, port=policy.port, slot=slot, route=route,
        expected_compiled_on=None,
        documents={
            "policy_sha256": _sha(target_policy),
            "sig_sha256": contract.raw_input_sha256,
            "source_sha256": contract.source_sha256,
            "unverified_reason": (
                "no deploy record binds this .sig to the running program; names are "
                "resolved from the operator-supplied table and the compile identity "
                "observed at open is held for the run"
            ),
        },
    )


def resolve_watch_signals(contract: SignalContract, names: Sequence[str]) -> list[SignalEntry]:
    if not names:
        raise ScenarioError("SCN-WATCH-EMPTY", "name at least one signal to watch")
    if len(names) > MAX_WATCH_SIGNALS:
        raise ScenarioError("SCN-WATCH-LIMIT", f"a watch takes at most {MAX_WATCH_SIGNALS} signals")
    entries: dict[int, SignalEntry] = {}
    for name in names:
        entry = contract.resolve_by_name(name, where=f"watch {name!r}", for_stimulus=False)
        entries.setdefault(entry.signum, entry)
    return list(entries.values())


class WatchRecord:
    """Append-only, hash-chained JSONL, flushed per line so a killed watch still replays."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        from simplwin_fsio.privacy import create_private

        fd = create_private(self.path)
        self._handle = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        self._prev = _GENESIS
        self.lines = 0

    def append(self, record: Mapping[str, Any]) -> None:
        body = dict(record)
        body["prev"] = self._prev
        line = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self._handle.write(line + "\n")
        self._handle.flush()
        self._prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        self.lines += 1

    @property
    def head(self) -> str:
        return self._prev

    def close(self) -> None:
        self._handle.close()


class _Dropped(Exception):
    """The transport ended while the watch was speaking to the console."""


class _Stop(Exception):
    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass
class _State:
    samples: int = 0
    events: int = 0
    reconnects: int = 0
    disconnects: int = 0
    probes: int = 0
    unparsed: int = 0
    subscribed: bool = False
    last: dict[str, Any] = field(default_factory=dict)
    compiled_on: str | None = None


def run_watch(
    contract: SignalContract,
    binding: WatchBinding,
    entries: Sequence[SignalEntry],
    *,
    duration_s: float,
    record_path: str | Path,
    username: str,
    transport_factory: Callable[[], Any],
    redactor: session_actor.Redactor | None = None,
    lease_dir: str | Path | None = None,
    timeout: float = 12.0,
    transcript_path: str | Path | None = None,
    probe_interval: float = DEFAULT_PROBE_INTERVAL,
    recovery_window: float = DEFAULT_RECOVERY_WINDOW,
    banner_reader: Callable[..., Mapping[str, Any]] = read_banner,
    stop: threading.Event | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    if not 0 < duration_s <= MAX_WATCH_SECONDS:
        raise ScenarioError("SCN-WATCH-LIMIT", f"duration must be within (0, {MAX_WATCH_SECONDS}] seconds")
    by_signum = {entry.signum: entry for entry in entries}
    target = session_actor.TargetKey(binding.host, binding.port)
    transcript = session_actor.new_transcript(
        target, operation="signal-watch", purpose="named live watch",
        redactor=redactor or session_actor.Redactor(),
    )
    from simplwin_fsio.evidence import check_outputs
    check_outputs(transcript_path, plain=(record_path,))
    record = WatchRecord(record_path)
    state = _State()
    origin = clock()

    def t_ms() -> int:
        return int(round((clock() - origin) * 1000))

    record.append({
        "kind": "header",
        "schema_version": WATCH_SCHEMA,
        "started_utc": _utc(),
        "target": {"host": binding.host, "port": binding.port, "slot": binding.slot},
        "binding": binding.report(),
        "contract": {
            "derivation": contract.derivation,
            "signals_sha256": contract.sha256,
            "raw_input_sha256": contract.raw_input_sha256,
            "source_sha256": contract.source_sha256,
        },
        "signals": [{"name": e.name, "signum": e.signum, "type": e.signal_type} for e in entries],
        "limits": {
            "duration_s": duration_s,
            "auth_cap_per_session": MAX_CONNECTION_ATTEMPTS,
            "probe_interval_s": probe_interval,
            "recovery_window_s": recovery_window,
        },
        "note": SUBSCRIPTION_LIFETIME_NOTE,
        "username": username,
    })

    actor: session_actor.SessionActor | None = None
    status, reason = "completed", ""

    def command(text: str, *, event_shaped: bool = False, leading_prompt: bool = False) -> str:
        result = actor.run_command(
            text, timeout=timeout, event_shaped_reply=event_shaped, leading_prompt=leading_prompt
        )
        if result.status == "disconnected" or actor.disconnected:
            raise _Dropped()
        if not result.ok:
            raise _Stop("aborted", f"{text!r} did not complete: {result.status}")
        return result.response

    def sample(entry: SignalEntry, raw: str, source: str, generation: int) -> None:
        try:
            value = parse_value(entry.signal_type, raw, where=entry.name)
        except ScenarioError:
            value = None
            state.unparsed += 1
        state.samples += 1
        state.last[entry.name] = value
        record.append({
            "kind": "sample", "t_ms": t_ms(), "gen": generation, "source": source,
            "name": entry.name, "signum": entry.signum, "raw": raw, "value": value,
        })

    def establish(generation: int) -> None:
        fields = parse_identity(command(f"progcomments:{binding.slot}"))
        compiled_on = fields.get(COMPILE_IDENTITY_FIELD)
        record.append({"kind": "identity", "t_ms": t_ms(), "gen": generation, "compiled_on": compiled_on})
        expected = binding.expected_compiled_on or state.compiled_on
        if not compiled_on:
            raise _Stop("identity_mismatch", f"slot {binding.slot} reports no {COMPILE_IDENTITY_FIELD}")
        if expected is not None and compiled_on != expected:
            raise _Stop(
                "identity_mismatch",
                f"slot {binding.slot} reports {COMPILE_IDENTITY_FIELD} {compiled_on!r}, expected {expected!r}",
            )
        state.compiled_on = compiled_on
        state.subscribed = True
        # Processor debug subscriptions can outlive a console connection, so reset them on every generation.
        command(unsubscribe_command(binding.slot))
        sleep(0.5)
        actor.drain_events()
        for entry in entries:
            response = command(read_command(binding.slot, entry), event_shaped=True)
            for line in response.splitlines():
                parsed = parse_wire(line)
                if parsed and parsed[0] == entry.signum and parsed[1] == binding.slot:
                    sample(entry, parsed[2], "sync", generation)
                    break
        for index, entry in enumerate(entries):
            command(subscribe_command(binding.slot, entry.signum), leading_prompt=index > 0)
        record.append({"kind": "subscribed", "t_ms": t_ms(), "gen": generation, "count": len(entries)})

    def recover(deadline: float) -> None:
        while True:
            reconnect_once(deadline)
            try:
                establish(actor.generation)
                return
            except _Dropped:
                continue

    def reconnect_once(deadline: float) -> None:
        state.disconnects += 1
        record.append({"kind": "disconnect", "t_ms": t_ms(), "gen": actor.generation})
        while True:
            window_end = min(deadline, clock() + recovery_window)
            while True:
                if stop is not None and stop.is_set():
                    raise _Stop("interrupted", "stopped while recovering")
                report = banner_reader(binding.host, binding.port, timeout=min(10.0, timeout))
                state.probes += 1
                record.append({
                    "kind": "probe", "t_ms": t_ms(), "banner": bool(report.get("ssh_banner_received")),
                    "reason": report.get("reason"), "authentication_attempts": 0,
                })
                if report.get("ssh_banner_received"):
                    break
                if clock() + probe_interval >= window_end:
                    raise _Stop("unreachable", "the route did not come back within the recovery window")
                sleep(probe_interval)
            state.subscribed = False
            try:
                actor.reconnect(reason="transport-dropped")
            except SessionAuthenticationRefused as exc:
                raise _Stop("auth_refused", str(exc)) from exc
            except SessionReconnectBlocked as exc:
                record.append({
                    "kind": "reconnect_blocked", "t_ms": t_ms(), "code": exc.code,
                    "retry_after_s": round(exc.retry_after_seconds),
                    "auth_attempts": actor.transport_attempt_count,
                })
                if exc.code in {"SESSION-ATTEMPT-LIMIT", "SESSION-AUTH-WINDOW-CAP"} or (
                    clock() + exc.retry_after_seconds >= deadline
                ):
                    raise _Stop("auth_cap", str(exc)) from exc
                sleep(exc.retry_after_seconds)
                continue
            except session_actor.SessionActorError as exc:
                record.append({
                    "kind": "reconnect_failed", "t_ms": t_ms(), "detail": str(exc)[:200],
                    "auth_attempts": actor.transport_attempt_count,
                })
                continue
            state.reconnects += 1
            record.append({
                "kind": "reconnect", "t_ms": t_ms(), "gen": actor.generation,
                "auth_attempts": actor.transport_attempt_count,
            })
            return

    try:
        actor = session_actor.open_session(
            target, transport_factory, operation="signal-watch", purpose="named live watch",
            lease_dir=lease_dir, transcript=transcript, event_predicate=is_signal_event,
        )
        record.append({"kind": "open", "t_ms": t_ms(), "gen": actor.generation,
                       "auth_attempts": actor.transport_attempt_count})
        deadline = origin + duration_s
        try:
            establish(actor.generation)
        except _Dropped:
            recover(deadline)
        while clock() < deadline:
            if stop is not None and stop.is_set():
                raise _Stop("interrupted", "stopped by the caller")
            if actor.disconnected:
                recover(deadline)
                continue
            event = actor.next_event(timeout=min(1.0, max(0.05, deadline - clock())))
            if event is None:
                continue
            if event.channel == "disconnect":
                continue
            parsed = parse_wire(event.text)
            if parsed is None:
                continue
            signum, slot, raw = parsed
            entry = by_signum.get(signum)
            if entry is None or slot != binding.slot:
                continue
            state.events += 1
            sample(entry, raw, "event", event.generation)
    except _Stop as stopped:
        status, reason = stopped.status, stopped.reason
    except (SessionAuthenticationRefused,) as exc:
        status, reason = "auth_refused", str(exc)
    except SessionReconnectBlocked as exc:
        status, reason = "auth_cap", str(exc)
    except session_actor.SessionActorError as exc:
        status, reason = "aborted", str(exc)
    finally:
        attempts = (
            actor.transport_attempt_count if actor is not None
            else int(getattr(transport_factory, "attempt_count", 0))
        )
        if actor is not None:
            if state.subscribed and not actor.disconnected and actor.desynchronized is None:
                try:
                    actor.run_command(unsubscribe_command(binding.slot), timeout=timeout, leading_prompt=True)
                except session_actor.SessionActorError:
                    pass
            actor.close(reason=f"watch-{status}")
        transcript_sha = transcript.content_sha256()
        if transcript_path:
            try:
                transcript.write(transcript_path)
            except (OSError, ValueError):
                status, reason = "failed", "the watch transcript could not be saved"
        record.append({
            "kind": "footer",
            "finished_utc": _utc(),
            "t_ms": t_ms(),
            "status": status,
            "reason": reason,
            "samples": state.samples,
            "events": state.events,
            "disconnects": state.disconnects,
            "reconnects": state.reconnects,
            "probes": state.probes,
            "unparsed": state.unparsed,
            "auth_attempts": attempts,
            "auth_cap_per_session": MAX_CONNECTION_ATTEMPTS,
            "compiled_on": state.compiled_on,
            "final": dict(sorted(state.last.items())),
            "transcript_sha256": transcript_sha,
        })
        record.close()
    return {
        "schema_version": WATCH_SCHEMA,
        "record_path": str(record.path),
        "record_head_sha256": record.head,
        "status": status,
        "reason": reason,
        "verified_binding": binding.verified,
        "signals": len(entries),
        "samples": state.samples,
        "events": state.events,
        "disconnects": state.disconnects,
        "reconnects": state.reconnects,
        "auth_attempts": attempts,
        "auth_cap_per_session": MAX_CONNECTION_ATTEMPTS,
        "compiled_on": state.compiled_on,
        "transcript_sha256": transcript_sha,
        "passed": status == "completed",
    }


def replay_watch(
    record_path: str | Path, *, vendor_sig: str | Path | None = None, source: str | Path | None = None
) -> dict[str, Any]:
    """Re-walk a watch record offline and recompute everything its footer claims."""

    path = Path(record_path)
    failures: list[str] = []
    prev = _GENESIS
    lines = path.read_text(encoding="utf-8").splitlines()
    records: list[dict[str, Any]] = []
    for number, line in enumerate(lines, 1):
        try:
            body = json.loads(line)
        except json.JSONDecodeError:
            failures.append(f"line {number} is not JSON")
            break
        if body.get("prev") != prev:
            failures.append(f"line {number} breaks the hash chain")
            break
        prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        records.append(body)
    header = records[0] if records else {}
    footer = records[-1] if records and records[-1].get("kind") == "footer" else None
    if header.get("kind") != "header" or header.get("schema_version") != WATCH_SCHEMA:
        failures.append("the record does not start with a signal-watch header")
    if footer is None:
        failures.append("the record has no footer; the watch did not finish")
    signals = {s["name"]: s for s in header.get("signals", [])}
    samples = [r for r in records if r.get("kind") == "sample"]
    final: dict[str, Any] = {}
    for item in samples:
        declared = signals.get(item.get("name"))
        if declared is None or declared["signum"] != item.get("signum"):
            failures.append(f"sample for {item.get('name')!r} is not a declared signal")
            continue
        try:
            value = parse_value(declared["type"], item["raw"], where=item["name"])
        except ScenarioError:
            value = None
        if value != item.get("value"):
            failures.append(f"sample for {item['name']!r} does not parse to its recorded value")
        final[item["name"]] = value
    recomputed = {
        "samples": len(samples),
        "events": sum(1 for r in samples if r.get("source") == "event"),
        "reconnects": sum(1 for r in records if r.get("kind") == "reconnect"),
        "disconnects": sum(1 for r in records if r.get("kind") == "disconnect"),
        "probes": sum(1 for r in records if r.get("kind") == "probe"),
        "final": dict(sorted(final.items())),
    }
    if footer is not None:
        for key, value in recomputed.items():
            if footer.get(key) != value:
                failures.append(f"footer {key} disagrees with the recorded samples")
        reconnect_attempts = [r.get("auth_attempts", 0) for r in records if r.get("kind") in {"open", "reconnect"}]
        if reconnect_attempts and max(reconnect_attempts) > footer.get("auth_cap_per_session", 0):
            failures.append("the record shows more logins than the per-session cap")
    sig_checked = False
    if vendor_sig is not None:
        if source is None:
            failures.append("re-deriving names from a .sig also needs the source it was emitted for")
        else:
            contract = load_vendor_sig_contract(vendor_sig, source)
            sig_checked = True
            if contract.raw_input_sha256 != header.get("contract", {}).get("raw_input_sha256"):
                failures.append("the .sig supplied is not the table the watch resolved names from")
            for name, declared in signals.items():
                try:
                    entry = contract.resolve_by_name(name, where=name, for_stimulus=False)
                except ScenarioError as exc:
                    failures.append(f"{name!r}: {exc.code}")
                    continue
                if entry.signum != declared["signum"] or entry.signal_type != declared["type"]:
                    failures.append(f"{name!r} resolves differently in the .sig supplied")
    return {
        "schema_version": WATCH_REPLAY_SCHEMA,
        "record": str(path),
        "lines": len(records),
        "head_sha256": prev,
        "status": footer.get("status") if footer else None,
        "verified_binding": header.get("binding", {}).get("verified"),
        "signals": len(signals),
        **{k: v for k, v in recomputed.items() if k != "final"},
        "final_values": len(recomputed["final"]),
        "auth_attempts": footer.get("auth_attempts") if footer else None,
        "auth_cap_per_session": footer.get("auth_cap_per_session") if footer else None,
        "sig_checked": sig_checked,
        "failures": failures,
        "passed": not failures,
    }
