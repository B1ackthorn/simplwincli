"""Persistent field troubleshooting sessions for programs loaded by any tool."""

from __future__ import annotations

import atexit
import hashlib
import os
from pathlib import Path
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from simplwin_fsio.evidence import check_outputs, write_evidence
from simplwin_session import actor as session_actor
from simplwin_session.host_scope import HostScope
from simplwin_session.route import Route, bind_route, parse_routes, route_for
from simplwin_session.transports import validated_ssh_factory

from .contract import ScenarioError, SignalContract, load_vendor_sig_contract
from .engine import is_signal_event, parse_identity, plan_scenario, run_scenario
from .probe import FieldBinding, build_field_probe, probe_report
from .result import write_result

MAX_SESSIONS = 8
IDLE_SECONDS = 900
LIFETIME_SECONDS = 3600
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}\Z")
_NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


@dataclass(frozen=True)
class FieldConfig:
    enabled: bool
    known_hosts: Path
    proxy: str = ""
    allow_direct: bool = False
    nodes: tuple[str, ...] = ()
    hosts: str = ""

    @classmethod
    def from_environment(cls) -> "FieldConfig":
        return cls(
            enabled=os.environ.get("SIMPLWIN_FIELD_ENABLED") == "1",
            known_hosts=Path(
                os.environ.get(
                    "SIMPLWIN_FIELD_KNOWN_HOSTS", "/run/simplwin-field/known_hosts"
                )
            ),
            proxy=os.environ.get("SIMPLWIN_FIELD_PROXY", ""),
            allow_direct=os.environ.get("SIMPLWIN_FIELD_ALLOW_DIRECT") == "1",
            nodes=tuple(
                x.strip()
                for x in os.environ.get("SIMPLWIN_FIELD_NODES", "").split(",")
                if x.strip()
            ),
            hosts=os.environ.get("SIMPLWIN_FIELD_HOSTS", ""),
        )

    def direct_scope(self) -> HostScope:
        if not self.hosts.strip():
            return HostScope.connected()
        try:
            return HostScope.parse(self.hosts)
        except ValueError:
            raise ScenarioError(
                "FIELD-HOST-SCOPE-INVALID",
                "the operator's field host list is malformed, so no direct host is allowed",
            ) from None

    def route(self, host: str, node: str | None) -> Route:
        """The operator's route and direct host limits apply to every login."""

        if not self.enabled:
            raise ScenarioError(
                "FIELD-NOT-CONFIGURED",
                "field troubleshooting is not enabled on this server",
            )
        if not isinstance(host, str) or not _HOST.fullmatch(host):
            raise ScenarioError(
                "FIELD-TARGET-INVALID", "host must be a processor address or hostname"
            )
        if node is not None:
            if not _NODE.fullmatch(node) or not (
                "*" in self.nodes or node in self.nodes
            ):
                raise ScenarioError(
                    "FIELD-NODE-NOT-ALLOWED",
                    "the selected site node is not enabled for field access",
                )
            if not self.proxy:
                raise ScenarioError(
                    "FIELD-ROUTE-UNAVAILABLE",
                    "this server has no site node operator proxy",
                )
            return parse_routes(f"field=socks5://{node}@{self.proxy}/{host}")["field"]
        configured = route_for(host)
        if configured.kind != "direct":
            if not ("*" in self.nodes or configured.node in self.nodes):
                raise ScenarioError(
                    "FIELD-NODE-NOT-ALLOWED",
                    "the configured site node is not enabled for field access",
                )
            return configured
        if not self.allow_direct:
            raise ScenarioError(
                "FIELD-ROUTE-REQUIRED",
                "supply the site node; this remote server cannot use the client's local LAN",
            )
        if not self.direct_scope().permits(host):
            raise ScenarioError(
                "FIELD-HOST-NOT-ALLOWED",
                "this host is outside the field host scope the operator set for this server; "
                "nothing was contacted. server_connection_info lists the scope, "
                "and only the operator can change it, when starting the server",
            )
        return configured

    def report(self) -> dict[str, Any]:
        direct_hosts = None
        if self.allow_direct:
            try:
                direct_hosts = self.direct_scope().report()
            except ScenarioError:
                direct_hosts = {"source": "invalid", "networks": [], "hostnames": []}
        return {
            "enabled": self.enabled,
            "direct_lan": self.allow_direct,
            "direct_hosts": direct_hosts,
            "node_proxy": bool(self.proxy),
            "nodes": list(self.nodes),
            "requires_deployment_record": False,
            "idle_timeout_s": IDLE_SECONDS,
            "max_session_s": LIFETIME_SECONDS,
        }


@dataclass
class FieldSession:
    owner: str
    host: str
    port: int
    slot: int
    route: Route
    contract: SignalContract
    binding: FieldBinding
    actor: Any
    transcript: Any
    output: Path
    opened: float
    touched: float
    lock: Any = field(default_factory=threading.RLock)
    calls: int = 0


class FieldSessions:
    def __init__(self, *, clock=time.monotonic) -> None:
        self._clock = clock
        self._sessions: dict[str, FieldSession] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._reaper: threading.Thread | None = None
        atexit.register(self.shutdown)

    def _start_reaper(self) -> None:
        if self._reaper is None:
            self._reaper = threading.Thread(
                target=self._reap_loop, name="simplwin-field-idle", daemon=True
            )
            self._reaper.start()

    def _reap_loop(self) -> None:
        while not self._stop.wait(10):
            self.expire()

    def expire(self) -> None:
        with self._lock:
            sessions = list(self._sessions.items())
        for key, session in sessions:
            if not session.lock.acquire(blocking=False):
                continue
            try:
                now = self._clock()
                if (
                    now - session.touched >= IDLE_SECONDS
                    or now - session.opened >= LIFETIME_SECONDS
                ):
                    self._close(key, session, "field-session-expired")
            finally:
                session.lock.release()

    def _close(self, key: str, session: FieldSession, reason: str) -> None:
        with self._lock:
            if self._sessions.get(key) is not session:
                return
            del self._sessions[key]
        try:
            session.actor.close(reason=reason)
        finally:
            session.transcript.write(session.output / "transcript.json")

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            sessions = list(self._sessions.items())
        for key, session in sessions:
            with session.lock:
                self._close(key, session, "field-server-stopped")

    def open(
        self,
        *,
        owner: str,
        host: str,
        slot: int,
        source: Path,
        vendor_sig: Path,
        output: Path,
        config: FieldConfig,
        node: str | None = None,
        port: int = 22,
        username: str = "crestron",
        password: str,
        accept_host_key: str | None = None,
        lease_dir: Path | None = None,
        transport_factory=None,
    ) -> dict[str, Any]:
        if (
            type(slot) is not int
            or not 1 <= slot <= 10
            or type(port) is not int
            or not 1 <= port <= 65535
        ):
            raise ScenarioError(
                "FIELD-TARGET-INVALID",
                "select a program slot from 1 to 10 and a valid SSH port",
            )
        if not password or len(password) > 4096:
            raise ScenarioError(
                "FIELD-CREDENTIAL-UNAVAILABLE",
                "the server's processor credential is unavailable",
            )
        if accept_host_key is not None and not re.fullmatch(
            r"SHA256:[A-Za-z0-9+/]{43}", accept_host_key
        ):
            raise ScenarioError(
                "FIELD-HOST-KEY-INVALID",
                "accept_host_key must be the displayed SHA256 fingerprint",
            )
        route = config.route(host, node)
        contract = load_vendor_sig_contract(vendor_sig, source)
        if output.exists() or output.is_symlink():
            raise ScenarioError("FIELD-OUTPUT-EXISTS", "select a new output directory")
        self.expire()
        with self._lock:
            if len(self._sessions) >= MAX_SESSIONS:
                raise ScenarioError(
                    "FIELD-SESSION-LIMIT",
                    "close an existing field session before opening another",
                )
            key = secrets.token_hex(16)
            output.mkdir(mode=0o700)
            with bind_route(host, route):
                factory = transport_factory or validated_ssh_factory(
                    host,
                    port,
                    username=username,
                    password=password,
                    identity_file=None,
                    known_hosts=config.known_hosts,
                    timeout=8.0,
                    route=route,
                    field_enrollment=True,
                    field_host_key=accept_host_key,
                )
                redactor = session_actor.Redactor()
                redactor.add("processor-login", password)
                target = session_actor.TargetKey(host, port)
                transcript = session_actor.new_transcript(
                    target,
                    operation="field-debug",
                    purpose="on-site troubleshooting",
                    redactor=redactor,
                )
                try:
                    actor = session_actor.open_session(
                        target,
                        factory,
                        operation="field-debug",
                        purpose="on-site troubleshooting",
                        lease_dir=lease_dir,
                        transcript=transcript,
                        event_predicate=is_signal_event,
                    )
                except BaseException:
                    transcript.write(output / "transcript.json")
                    raise
            try:
                response = actor.run_command(f"progcomments:{slot}", timeout=8.0)
                fields = parse_identity(response.response)
                if not response.ok or not fields.get("Compiled On"):
                    raise ScenarioError(
                        "FIELD-PROGRAM-IDENTITY-UNAVAILABLE",
                        "the selected slot did not report its compiled program identity",
                    )
                identity = tuple(
                    (name, fields[name])
                    for name in ("Compiled On", "Program File", "System Name")
                    if fields.get(name)
                )
                binding = FieldBinding(
                    host, port, slot, contract.source_sha256, identity
                )
                now = self._clock()
                session = FieldSession(
                    owner,
                    host,
                    port,
                    slot,
                    route,
                    contract,
                    binding,
                    actor,
                    transcript,
                    output,
                    now,
                    now,
                )
                transcript.write(output / "opening.json")
                self._sessions[key] = session
                self._start_reaper()
            except BaseException:
                actor.close(reason="field-open-failed")
                transcript.write(output / "transcript.json")
                raise
        return {
            "schema_version": "simplwin.field-session/v1",
            "success": True,
            "session_id": key,
            "target": {"host": host, "port": port, "slot": slot},
            "route": route.describe(),
            "program": dict(identity),
            "source_binding": binding.report(),
            "signals": {"sha256": contract.sha256, "count": len(contract.entries)},
            "output_name": output.name,
            "idle_timeout_s": IDLE_SECONDS,
            "max_session_s": LIFETIME_SECONDS,
            "next": "Use field_probe for named reads or typed stimulus, then field_close. The SIG must belong to this running program.",
        }

    def _get(self, key: str, owner: str, host: str, slot: int) -> FieldSession:
        with self._lock:
            session = self._sessions.get(key)
        if session is None or session.owner != owner:
            raise ScenarioError(
                "FIELD-SESSION-UNAVAILABLE", "open a field session from this MCP client"
            )
        if session.host != host or session.slot != slot:
            raise ScenarioError(
                "FIELD-TARGET-MISMATCH",
                "host and slot must match the opened field session",
            )
        if session.actor.closed:
            raise ScenarioError("FIELD-SESSION-CLOSED", "the field session has closed")
        return session

    def probe(
        self,
        key: str,
        *,
        owner: str,
        host: str,
        slot: int,
        read: list[str],
        stimulus: list[dict[str, Any]],
        acknowledge_unverified_source: bool = False,
        settle_ms: int = 250,
    ) -> dict[str, Any]:
        self.expire()
        session = self._get(key, owner, host, slot)
        with session.lock:
            self._get(key, owner, host, slot)
            if stimulus and acknowledge_unverified_source is not True:
                raise ScenarioError(
                    "FIELD-SOURCE-ACKNOWLEDGEMENT-REQUIRED",
                    "confirm that the supplied SIG belongs to the running program before stimulating it",
                )
            probe = build_field_probe(
                session.contract,
                session.binding,
                read=read,
                stimulus=stimulus,
                settle_ms=settle_ms,
            )
            plan_scenario(probe.scenario, session.contract, target=session.actor.target)
            session.touched = self._clock()
            number = session.calls + 1
            result_path = session.output / f"probe-{number:04}.json"
            transcript_path = session.output / f"probe-{number:04}.transcript.jsonl"
            check_outputs(result_path, transcript_path)
            try:
                result = run_scenario(
                    session.actor, probe.scenario, session.contract, command_timeout=8.0
                )
                session.calls = number
                transcript_bytes = session.transcript.canonical_bytes()
                write_evidence(transcript_path, transcript_bytes)
                result["session"]["transcript_sha256"] = hashlib.sha256(
                    transcript_bytes
                ).hexdigest()
                result["session"]["transcript_path"] = transcript_path.name
                write_result(result, result_path)
                report = probe_report(probe, result)
                report.update(
                    session_id=key,
                    result_file=f"{session.output.name}/{result_path.name}",
                )
                report["success"] = result.get("verdict") == "passed"
                return report
            finally:
                session.touched = self._clock()

    def close(self, key: str, *, owner: str, host: str, slot: int) -> dict[str, Any]:
        session = self._get(key, owner, host, slot)
        with session.lock:
            self._close(key, session, "field-client-closed")
        return {
            "schema_version": "simplwin.field-session/v1",
            "success": True,
            "session_id": key,
            "state": "closed",
        }
