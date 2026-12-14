"""Execute a typed scenario through one owned session with independent read-back and restoration."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from simplwin_project import running_build, running_timer_profile
from simplwin_session import actor as session_actor

from .contract import (
    ScenarioError,
    SignalContract,
    SignalEntry,
    encode_value,
    normalize_value,
    parse_value,
)
from .document import Scenario, Step, event_driven_signums

ENGINE_STIMULUS_SITE = "simplwin_scenario/engine.py"

#: Numeric signal events may include a firmware tick prefix and surrounding control bytes.
_WIRE_RE = re.compile(
    r"^[\x00-\x08\x0b-\x1f]*"
    r"(?:(?P<ticks>\d+):)?"
    r"(?P<signum>[0-9A-Fa-f]{4,16}):(?P<slot>\d+)=(?P<value>.*?)"
    r"[\x00-\x08\x0b-\x1f]*$"
)

DEFAULT_COMMAND_TIMEOUT = 12.0
EVENT_POLL_SECONDS = 0.05


def is_signal_event(line: str) -> bool:
    """The event grammar the actor uses to route a line to the event stream."""

    return _WIRE_RE.match(line.strip()) is not None


@dataclass(frozen=True)
class Observation:
    elapsed_ms: int
    signum: int
    slot: int
    raw: str


@dataclass(frozen=True)
class ResolvedStep:
    step: Step
    entry: SignalEntry | None
    value: Any
    sequence: tuple[tuple[SignalEntry, Any], ...] = ()


@dataclass(frozen=True)
class ScenarioPlan:
    """Everything the run will do, decided without touching the network."""

    scenario: Scenario
    contract: SignalContract
    steps: tuple[ResolvedStep, ...]
    snapshot: tuple[SignalEntry, ...]
    stimulated: tuple[SignalEntry, ...]
    subscribe_signums: tuple[int, ...]
    prestate_signums: tuple[int, ...]
    commands: tuple[str, ...]

    def report(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario.scenario_id,
            "revision": self.scenario.revision,
            "scenario_sha256": self.scenario.sha256,
            "signals_sha256": self.contract.sha256,
            "source_sha256": self.contract.source_sha256,
            "target": self.scenario.target.as_dict(),
            "limits": self.scenario.limits.as_dict(),
            "steps": [
                {
                    "index": resolved.step.index,
                    "name": resolved.step.name,
                    "kind": resolved.step.kind,
                    "signal": resolved.entry.name if resolved.entry else None,
                    "signum": resolved.entry.signum if resolved.entry else None,
                    "type": resolved.entry.signal_type if resolved.entry else None,
                }
                for resolved in self.steps
            ],
            "snapshot_signums": [entry.signum for entry in self.snapshot],
            "stimulated_signums": [entry.signum for entry in self.stimulated],
            "subscribe_signums": list(self.subscribe_signums),
            "prestate_signums": list(self.prestate_signums),
            "commands": list(self.commands),
            "offline": True,
        }


def plan_scenario(
    scenario: Scenario,
    contract: SignalContract,
    *,
    project_sha256: str | None = None,
    lock_sha256: str | None = None,
    target: session_actor.TargetKey | None = None,
) -> ScenarioPlan:
    """Complete every offline refusal before opening the target session."""

    if contract.sha256 != scenario.signals_sha256:
        raise ScenarioError(
            "SCN-CONTRACT-DRIFT",
            f"scenario {scenario.name} binds signal contract "
            f"{scenario.signals_sha256[:12]}… but the locked source now yields "
            f"{contract.sha256[:12]}…; the signal table moved under the scenario",
        )
    if contract.source_sha256 != scenario.source_sha256:
        raise ScenarioError(
            "SCN-SOURCE-DRIFT",
            f"scenario {scenario.name} binds source {scenario.source_sha256[:12]}… "
            f"but the supplied source is {contract.source_sha256[:12]}…",
        )
    for label, declared, supplied in (
        ("project", scenario.project_sha256, project_sha256),
        ("lock", scenario.lock_sha256, lock_sha256),
    ):
        if declared is None:
            continue
        if supplied is None:
            raise ScenarioError(
                "SCN-BINDING-MISSING",
                f"scenario {scenario.name} binds a {label} digest, so the run must "
                f"be given that {label} to check it against",
            )
        if declared != supplied:
            raise ScenarioError(
                "SCN-BINDING-DRIFT",
                f"scenario {scenario.name} binds {label} {declared[:12]}… but the "
                f"supplied {label} is {supplied[:12]}…",
            )
    if target is not None and (
        target.host != scenario.target.host or int(target.port) != scenario.target.port
    ):
        raise ScenarioError(
            "SCN-TARGET-MISMATCH",
            f"scenario {scenario.name} is bound to "
            f"{scenario.target.host}:{scenario.target.port} and cannot be run "
            f"against {target}",
        )

    slot = scenario.target.slot
    snapshot: list[SignalEntry] = [
        contract.resolve(ref, where=f"snapshot[{position}]", for_stimulus=False)
        for position, ref in enumerate(scenario.snapshot)
    ]

    resolved_steps: list[ResolvedStep] = []
    stimulated: list[SignalEntry] = []
    commands: list[str] = []
    for step in scenario.steps:
        where = f"step {step.index} {step.name!r}"
        if step.kind in ("snapshot", "sleep"):
            resolved_steps.append(ResolvedStep(step=step, entry=None, value=None))
            continue
        if step.kind == "assert_sequence":
            pairs: list[tuple[SignalEntry, Any]] = []
            for position, item in enumerate(step.observations):
                entry = contract.resolve(
                    item["signal"],
                    where=f"{where}.observations[{position}]",
                    for_stimulus=False,
                )
                pairs.append(
                    (
                        entry,
                        normalize_value(
                            entry.signal_type,
                            item["value"],
                            where=f"{where}.observations[{position}]",
                        ),
                    )
                )
            resolved_steps.append(
                ResolvedStep(step=step, entry=None, value=None, sequence=tuple(pairs))
            )
            continue
        assert step.signal is not None
        entry = contract.resolve(
            step.signal, where=where, for_stimulus=(step.kind == "stimulus")
        )
        value = normalize_value(entry.signal_type, step.value, where=where)
        resolved_steps.append(ResolvedStep(step=step, entry=entry, value=value))
        if step.kind == "stimulus":
            if all(existing.signum != entry.signum for existing in stimulated):
                stimulated.append(entry)
            commands.append(write_command(slot, entry, value))
        elif step.kind == "assert_exact":
            commands.append(read_command(slot, entry))

    # Transient serial signals require event confirmation when sync reads empty.
    subscribe = tuple(
        dict.fromkeys(
            [
                *event_driven_signums(scenario),
                *(entry.signum for entry in stimulated if entry.signal_type == "serial"),
            ]
        )
    )
    prestate: list[int] = []
    for entry in list(stimulated) + snapshot:
        if entry.signum not in prestate:
            prestate.append(entry.signum)
    for signum in prestate:
        commands.append(read_command(slot, _entry_for(contract, signum)))
    for signum in subscribe:
        commands.append(subscribe_command(slot, signum))
    if subscribe:
        commands.append(unsubscribe_command(slot))

    return ScenarioPlan(
        scenario=scenario,
        contract=contract,
        steps=tuple(resolved_steps),
        snapshot=tuple(snapshot),
        stimulated=tuple(stimulated),
        subscribe_signums=subscribe,
        prestate_signums=tuple(prestate),
        commands=tuple(dict.fromkeys(commands)),
    )


def _entry_for(contract: SignalContract, signum: int) -> SignalEntry:
    for entry in contract.entries:
        if entry.signum == signum:
            return entry
    raise ScenarioError(  # pragma: no cover - plan only ever asks for its own
        "SCN-SIGNAL-MISSING", f"no contract entry for signum {signum}"
    )


def read_command(slot: int, entry: SignalEntry) -> str:
    return f"dbgsignal:{int(slot)} 0x{int(entry.signum):X} sync"


def write_command(slot: int, entry: SignalEntry, value: Any) -> str:
    return (
        f"setsignal:{int(slot)} 0x{int(entry.signum):X} "
        f"{encode_value(entry.signal_type, value)}"
    )


def subscribe_command(slot: int, signum: int) -> str:
    return f"dbgsignal:{int(slot)} 0x{int(signum):X} on"


def unsubscribe_command(slot: int) -> str:
    return f"dbgsignal:{int(slot)} reset"


def identity_command(scenario: Scenario) -> str:
    slot = int(scenario.target.slot)
    if scenario.identity_command == "proginfo":
        return f"proginfo:{slot}"
    return f"progcomments:{slot}"


def parse_identity(text: str) -> dict[str, str]:
    """`key: value` lines, first writer wins, exactly as native_deploy reads."""

    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key and value:
            fields.setdefault(key, value)
    return fields


def parse_wire(line: str) -> tuple[int, int, str] | None:
    match = _WIRE_RE.match(line.strip())
    if match is None:
        return None
    return (
        int(match.group("signum"), 16),
        int(match.group("slot")),
        match.group("value"),
    )


class _Aborted(Exception):
    """Abort the step loop while allowing restoration to run."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        #: Keep partial reads so a later failure cannot erase an earlier observation.
        self.partial: dict[str, Any] = {}


@dataclass
class _StepRecord:
    index: int
    name: str
    kind: str
    started_ms: int
    ended_ms: int = 0
    passed: bool = False
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "kind": self.kind,
            "started_ms": self.started_ms,
            "ended_ms": self.ended_ms,
            "passed": self.passed,
            **self.detail,
        }


class ScenarioRun:
    def __init__(
        self,
        actor: session_actor.SessionActor,
        plan: ScenarioPlan,
        *,
        cancel: threading.Event | None = None,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.actor = actor
        self.plan = plan
        self.scenario = plan.scenario
        self.contract = plan.contract
        self.slot = plan.scenario.target.slot
        self.cancel = cancel
        self.command_timeout = command_timeout
        self._clock = clock
        self._origin = actor.clock_origin
        self.commands_read = 0
        self.commands_written = 0
        self.observations: list[Observation] = []
        self.dropped_observations = 0
        self.prestate: dict[int, Any] = {}
        #: A reply can be evidence even when it establishes no value safe to restore.
        self.unestablished_prestate: dict[int, dict[str, str]] = {}
        self.stimulated_order: list[int] = []
        self.steps: list[_StepRecord] = []
        self.subscribed = False
        #: Prompt framing follows accepted subscriptions and can survive a reconnect.
        self.leading_prompt = False
        #: Event assertions start at the group's first stimulus, so responses to earlier inputs still count.
        self.watermark_ms = 0
        #: Sleeps and snapshots leave the stimulus group open until an assertion consumes it.
        self.stimulus_group_open = False

    def now_ms(self) -> int:
        return int(round((self._clock() - self._origin) * 1000))

    def _command(
        self, command: str, *, event_shaped: bool, leading_prompt: bool | None = None
    ) -> str:
        try:
            result = self.actor.run_command(
                command,
                timeout=self.command_timeout,
                cancel=self.cancel,
                event_shaped_reply=event_shaped,
                leading_prompt=(
                    self.leading_prompt if leading_prompt is None else leading_prompt
                ),
            )
        except session_actor.SessionActorError as exc:
            raise _Aborted("SCN-SESSION-UNUSABLE", str(exc)) from exc
        if not result.ok:
            raise _Aborted(
                "SCN-COMMAND-" + result.status.upper(),
                f"{command!r} did not complete: status={result.status}",
            )
        return result.response

    def read_signal(self, entry: SignalEntry, *, where: str) -> Any:
        self.commands_read += 1
        response = self._command(read_command(self.slot, entry), event_shaped=True)
        for line in response.splitlines():
            parsed = parse_wire(line)
            if parsed is None:
                continue
            signum, slot, raw = parsed
            if signum != entry.signum:
                continue
            if slot != self.slot:
                raise _Aborted(
                    "SCN-READBACK-MISADDRESSED",
                    f"{where}: read of signum {entry.signum} answered for slot "
                    f"{slot}, not {self.slot}",
                )
            try:
                return parse_value(entry.signal_type, raw, where=where)
            except ScenarioError as exc:
                raise _Aborted(exc.code, exc.message) from exc
        raise _Aborted(
            "SCN-READBACK-MISADDRESSED",
            f"{where}: no readback for signum {entry.signum} in the reply to "
            f"{read_command(self.slot, entry)!r}",
        )

    def write_signal(self, entry: SignalEntry, value: Any) -> None:
        self.commands_written += 1
        # A setsignal reply ends at its first prompt; the events it triggers have no terminating prompt.
        self._command(
            write_command(self.slot, entry, value),
            event_shaped=False,
            leading_prompt=False,
        )

    def _ingest(self, event: session_actor.SessionEvent) -> None:
        parsed = parse_wire(event.text)
        if parsed is None:
            return
        signum, slot, raw = parsed
        if slot != self.slot:
            return
        if len(self.observations) >= self.scenario.limits.max_observations:
            self.dropped_observations += 1
            return
        self.observations.append(
            Observation(elapsed_ms=event.elapsed_ms, signum=signum, slot=slot, raw=raw)
        )

    def pump(self, until_ms: int, *, stop: Callable[[], bool] | None = None) -> None:
        """Actor timestamps record arrival time even when the ledger drains the queue later."""

        while True:
            if stop is not None and stop():
                return
            if self.cancel is not None and self.cancel.is_set():
                return
            remaining = (until_ms - self.now_ms()) / 1000.0
            if remaining <= 0:
                return
            event = self.actor.next_event(timeout=min(remaining, EVENT_POLL_SECONDS))
            if event is not None:
                self._ingest(event)

    def drain_pending(self) -> int:
        taken = 0
        while True:
            event = self.actor.next_event(timeout=0)
            if event is None:
                return taken
            self._ingest(event)
            taken += 1

    def observations_for(
        self, signum: int, *, since_ms: int, until_ms: int | None = None
    ) -> list[Observation]:
        return [
            item
            for item in self.observations
            if item.signum == signum
            and item.elapsed_ms >= since_ms
            and (until_ms is None or item.elapsed_ms <= until_ms)
        ]


def run_scenario(
    actor: session_actor.SessionActor,
    scenario: Scenario,
    contract: SignalContract,
    *,
    project_sha256: str | None = None,
    lock_sha256: str | None = None,
    cancel: threading.Event | None = None,
    command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
    clock: Callable[[], float] = time.monotonic,
    expected_test_build: bool | None = None,
) -> dict[str, Any]:
    """Compare the slot's reported System Name with the bound test-build expectation before driving signals."""

    from .result import build_result

    plan = plan_scenario(
        scenario,
        contract,
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
        target=actor.target,
    )
    run = ScenarioRun(
        actor,
        plan,
        cancel=cancel,
        command_timeout=command_timeout,
        clock=clock,
    )

    started_ms = run.now_ms()
    aggregate_deadline_ms = started_ms + scenario.limits.aggregate_timeout_ms
    identity: dict[str, Any] = {}
    refusal: tuple[str, str] | None = None
    abort: tuple[str, str] | None = None
    snapshots: list[dict[str, Any]] = []

    try:
        identity = _check_identity(run)
        if not identity["matched"]:
            refusal = (
                "SCN-PROGRAM-IDENTITY-MISMATCH",
                "the program running in slot "
                f"{scenario.target.slot} is not the one this scenario binds "
                f"({identity['mismatched_field_count']} of "
                f"{identity['field_count']} declared identity fields disagree); "
                "nothing was written",
            )
        elif (
            expected_test_build is not None
            and identity["test_build"] is not None
            and identity["test_build"] != expected_test_build
        ):
            refusal = (
                "SCN-BUILD-KIND-MISMATCH",
                f"slot {scenario.target.slot} reports a "
                f"{'timer-profile test' if identity['test_build'] else 'production'} "
                "build and this run binds a "
                f"{'timer-profile test' if expected_test_build else 'production'} "
                "build; nothing was written",
            )
        else:
            _capture_prestate(run)
    except _Aborted as stop:
        refusal = (stop.code, stop.message)

    try:
        if refusal is None:
            _subscribe(run)
            snapshots = _run_steps(run, aggregate_deadline_ms)
    except _Aborted as stop:
        abort = (stop.code, stop.message)
    finally:
        try:
            restoration = _restore(run, refused=refusal is not None)
        finally:
            _unsubscribe(run)
    if restoration.get("reason_code"):
        abort = (restoration["reason_code"], restoration["reason"])
    identity_post = _check_post_identity(run, identity)

    ended_ms = run.now_ms()
    return build_result(
        run=run,
        identity=identity,
        identity_post=identity_post,
        refusal=refusal,
        abort=abort,
        restoration=restoration,
        snapshots=snapshots,
        started_ms=started_ms,
        ended_ms=ended_ms,
    )


def _check_identity(run: ScenarioRun) -> dict[str, Any]:
    """Record digests of observed fields so identity checks can be replayed without exposing their values."""

    import hashlib

    command = identity_command(run.scenario)
    run.commands_read += 1
    response = run._command(command, event_shaped=False)
    observed = parse_identity(response)
    fields: list[dict[str, Any]] = []
    for name, expected in run.scenario.identity_fields:
        actual = observed.get(name)
        fields.append(
            {
                "field": name,
                "present": actual is not None,
                "observed_sha256": (
                    hashlib.sha256(actual.encode("utf-8")).hexdigest()
                    if actual is not None
                    else None
                ),
                "matched": actual == expected,
            }
        )
    return {
        "command": command,
        "field_count": len(fields),
        "mismatched_field_count": sum(1 for item in fields if not item["matched"]),
        "fields": fields,
        "matched": all(item["matched"] for item in fields),
        # A proginfo report without System Name cannot identify a test build.
        "test_build": running_build(response),
        "timer_profile": running_timer_profile(response),
    }


def _check_post_identity(run: ScenarioRun, identity: Mapping[str, Any]) -> dict[str, Any]:
    if not identity.get("matched"):
        return {
            "checked": False,
            "reason": "the pre-connection identity check did not match; nothing was "
            "read or written, so there is no later state to confirm",
        }
    try:
        return {"checked": True, **_check_identity(run)}
    except _Aborted as stop:
        return {"checked": False, "reason": stop.message, "error_code": stop.code}


UNESTABLISHED_PRESTATE_CODE = "SCN-READBACK-EMPTY-SERIAL"
UNESTABLISHED_PRESTATE_REASON = (
    "the synchronous prestate read of this serial signal answered empty, which "
    "on this console is indistinguishable from a signal that holds no readable "
    "current value, so there is no value to put back"
)


def _establishes_prestate(entry: SignalEntry, value: Any) -> bool:
    """An empty serial reply cannot distinguish a held empty string from a transient value."""

    return not (entry.signal_type == "serial" and value == "")


def _capture_prestate(run: ScenarioRun) -> None:
    """Refuse the whole run before a stimulus when any required prestate cannot be restored."""

    for signum in run.plan.prestate_signums:
        entry = _entry_for(run.contract, signum)
        value = run.read_signal(entry, where=f"prestate[{entry.name}]")
        run.prestate[signum] = value
        if not _establishes_prestate(entry, value):
            run.unestablished_prestate[signum] = {
                "reason_code": UNESTABLISHED_PRESTATE_CODE,
                "reason": UNESTABLISHED_PRESTATE_REASON,
            }
    driven = [
        entry.signum
        for entry in run.plan.stimulated
        if entry.signum in run.unestablished_prestate
    ]
    if driven:
        names = ", ".join(
            f"{_entry_for(run.contract, signum).name} (signum {signum})"
            for signum in driven
        )
        raise _Aborted(
            "SCN-PRESTATE-UNESTABLISHED",
            f"this run would drive {names}, whose prestate its own read did not "
            "establish, so nothing it wrote there could be restored: "
            f"{UNESTABLISHED_PRESTATE_REASON}. Nothing was written",
        )


def _subscribe(run: ScenarioRun) -> None:
    if not run.plan.subscribe_signums:
        return
    for signum in run.plan.subscribe_signums:
        run.commands_read += 1
        run._command(subscribe_command(run.slot, signum), event_shaped=False)
        # After subscription the console prefixes dbgsignal replies with a prompt (see SessionActor.run_command).
        run.leading_prompt = True
    run.subscribed = True
    # Subscription startup events precede the scenario's observation window.
    run.drain_pending()


def _unsubscribe(run: ScenarioRun) -> None:
    if not run.subscribed:
        return
    try:
        run.commands_read += 1
        # Unsubscribe itself still receives the subscribed reply framing.
        run._command(unsubscribe_command(run.slot), event_shaped=False)
    except _Aborted:
        # Teardown must not mask a verdict; the session is closing anyway.
        pass
    run.leading_prompt = False
    run.subscribed = False


def _run_steps(run: ScenarioRun, aggregate_deadline_ms: int) -> list[dict[str, Any]]:
    snapshots: list[dict[str, Any]] = []
    for resolved in run.plan.steps:
        if run.cancel is not None and run.cancel.is_set():
            raise _Aborted("SCN-CANCELLED", "the run was cancelled")
        if run.now_ms() >= aggregate_deadline_ms:
            raise _Aborted(
                "SCN-AGGREGATE-TIMEOUT",
                "the scenario exceeded the aggregate budget it declared "
                f"({run.scenario.limits.aggregate_timeout_ms} ms)",
            )
        record = _StepRecord(
            index=resolved.step.index,
            name=resolved.step.name,
            kind=resolved.step.kind,
            started_ms=run.now_ms(),
        )
        run.steps.append(record)
        if resolved.step.kind == "stimulus":
            if not run.stimulus_group_open:
                run.watermark_ms = record.started_ms
                run.stimulus_group_open = True
        elif resolved.step.kind.startswith("assert_"):
            run.stimulus_group_open = False
        handler = _HANDLERS[resolved.step.kind]
        try:
            outcome = handler(run, resolved, record.started_ms, aggregate_deadline_ms)
        except _Aborted as stop:
            record.ended_ms = run.now_ms()
            record.detail = {
                "error_code": stop.code,
                "error": stop.message,
                **stop.partial,
            }
            raise
        if resolved.step.kind == "snapshot":
            snapshots.append({"step": resolved.step.name, "values": outcome["values"]})
        record.passed = bool(outcome.pop("passed"))
        record.detail = outcome
        record.ended_ms = run.now_ms()
        if not record.passed:
            raise _Aborted(
                "SCN-ASSERTION-FAILED",
                f"step {resolved.step.name!r} ({resolved.step.kind}) did not hold",
            )
    return snapshots


def _step_snapshot(
    run: ScenarioRun, resolved: ResolvedStep, _started_ms: int, _deadline_ms: int
) -> dict[str, Any]:
    values: list[dict[str, Any]] = []
    for entry in run.plan.snapshot:
        try:
            value = run.read_signal(entry, where=f"step {resolved.step.name!r} snapshot")
        except _Aborted as stop:
            stop.partial = {"values": values, "unread_signum": entry.signum}
            raise
        values.append({"signum": entry.signum, "value": value})
    return {"passed": True, "values": values}


def _step_sleep(
    run: ScenarioRun, resolved: ResolvedStep, started_ms: int, deadline_ms: int
) -> dict[str, Any]:
    run.pump(min(started_ms + resolved.step.duration_ms, deadline_ms))
    return {"passed": True, "requested_ms": resolved.step.duration_ms}


def _step_stimulus(
    run: ScenarioRun, resolved: ResolvedStep, started_ms: int, deadline_ms: int
) -> dict[str, Any]:
    entry = resolved.entry
    assert entry is not None
    if entry.signum not in run.stimulated_order:
        run.stimulated_order.append(entry.signum)
    run.write_signal(entry, resolved.value)
    # setsignal has no confirming output, so verify with a separate read.
    reread = run.read_signal(entry, where=f"step {resolved.step.name!r} re-read")
    outcome: dict[str, Any] = {
        "passed": reread == resolved.value,
        "signum": entry.signum,
        "requested": resolved.value,
        "reread": reread,
        "reread_command": read_command(run.slot, entry),
        "confirmed_by": "reread",
    }
    if outcome["passed"] or entry.signal_type != "serial":
        return outcome
    return _confirm_serial_by_event(run, resolved, entry, outcome, started_ms, deadline_ms)


def _confirm_serial_by_event(
    run: ScenarioRun,
    resolved: ResolvedStep,
    entry: SignalEntry,
    outcome: dict[str, Any],
    started_ms: int,
    deadline_ms: int,
) -> dict[str, Any]:
    until_ms = min(started_ms + run.scenario.limits.max_step_timeout_ms, deadline_ms)

    def satisfied() -> bool:
        return any(
            _matches(entry, item.raw, resolved.value)
            for item in run.observations_for(
                entry.signum, since_ms=started_ms, until_ms=until_ms
            )
        )

    run.pump(until_ms, stop=satisfied)
    window = run.observations_for(entry.signum, since_ms=started_ms, until_ms=until_ms)
    confirmed = satisfied()
    outcome["passed"] = confirmed
    outcome["confirmed_by"] = "event" if confirmed else "unconfirmed"
    outcome["window_start_ms"] = started_ms
    outcome["window_end_ms"] = until_ms
    outcome["observations"] = _render(entry, window)
    return outcome


def _step_assert_exact(
    run: ScenarioRun, resolved: ResolvedStep, _started_ms: int, _deadline_ms: int
) -> dict[str, Any]:
    entry = resolved.entry
    assert entry is not None
    observed = run.read_signal(entry, where=f"step {resolved.step.name!r}")
    return {
        "passed": observed == resolved.value,
        "signum": entry.signum,
        "expected": resolved.value,
        "observed": observed,
    }


def _step_assert_eventual(
    run: ScenarioRun, resolved: ResolvedStep, started_ms: int, deadline_ms: int
) -> dict[str, Any]:
    entry = resolved.entry
    assert entry is not None
    since_ms = run.watermark_ms
    until_ms = min(started_ms + resolved.step.deadline_ms, deadline_ms)

    def satisfied() -> bool:
        return any(
            _matches(entry, item.raw, resolved.value)
            for item in run.observations_for(
                entry.signum, since_ms=since_ms, until_ms=until_ms
            )
        )

    run.pump(until_ms, stop=satisfied)
    window = run.observations_for(entry.signum, since_ms=since_ms, until_ms=until_ms)
    return {
        "passed": satisfied(),
        "signum": entry.signum,
        "expected": resolved.value,
        "deadline_ms": resolved.step.deadline_ms,
        "window_start_ms": since_ms,
        "window_end_ms": until_ms,
        "observations": _render(entry, window),
    }


def _step_assert_never(
    run: ScenarioRun, resolved: ResolvedStep, started_ms: int, deadline_ms: int
) -> dict[str, Any]:
    entry = resolved.entry
    assert entry is not None
    # Negative assertions start now because they concern the entire upcoming interval.
    until_ms = min(started_ms + resolved.step.window_ms, deadline_ms)
    run.pump(until_ms)
    window = run.observations_for(entry.signum, since_ms=started_ms, until_ms=until_ms)
    forbidden_seen = any(_matches(entry, item.raw, resolved.value) for item in window)
    # A quiet event stream can hide a signal already at the forbidden value.
    final = run.read_signal(entry, where=f"step {resolved.step.name!r} final read")
    return {
        "passed": (not forbidden_seen) and final != resolved.value,
        "signum": entry.signum,
        "forbidden": resolved.value,
        "window_ms": resolved.step.window_ms,
        "window_start_ms": started_ms,
        "window_end_ms": until_ms,
        "observations": _render(entry, window),
        "final_read": final,
    }


def _step_assert_sequence(
    run: ScenarioRun, resolved: ResolvedStep, started_ms: int, deadline_ms: int
) -> dict[str, Any]:
    since_ms = run.watermark_ms
    until_ms = min(started_ms + resolved.step.deadline_ms, deadline_ms)
    signums = {entry.signum for entry, _ in resolved.sequence}

    def window() -> list[Observation]:
        return sorted(
            (
                item
                for item in run.observations
                if item.signum in signums
                and since_ms <= item.elapsed_ms <= until_ms
            ),
            key=lambda item: item.elapsed_ms,
        )

    def cursor() -> int:
        return _sequence_cursor(
            [(item.signum, _safe_parse(_entry_for(run.contract, item.signum), item.raw))
             for item in window()],
            [(entry.signum, value) for entry, value in resolved.sequence],
        )

    run.pump(until_ms, stop=lambda: cursor() >= len(resolved.sequence))
    reached = cursor()
    rendered = [
        {
            "elapsed_ms": item.elapsed_ms,
            "signum": item.signum,
            "value": _safe_parse(_entry_for(run.contract, item.signum), item.raw),
        }
        for item in window()
    ]
    return {
        "passed": reached >= len(resolved.sequence),
        "expected": [
            {"signum": entry.signum, "value": value}
            for entry, value in resolved.sequence
        ],
        "matched_prefix": reached,
        "deadline_ms": resolved.step.deadline_ms,
        "window_start_ms": since_ms,
        "window_end_ms": until_ms,
        "observations": rendered,
    }


def _sequence_cursor(
    observed: Sequence[tuple[int, Any]], expected: Sequence[tuple[int, Any]]
) -> int:
    """Advance only on the next expected observation so live and replay use the same subsequence rule."""

    position = 0
    for item in observed:
        if position >= len(expected):
            break
        if item == expected[position]:
            position += 1
    return position


_HANDLERS: Mapping[
    str, Callable[[ScenarioRun, ResolvedStep, int, int], dict[str, Any]]
] = {
    "snapshot": _step_snapshot,
    "sleep": _step_sleep,
    "stimulus": _step_stimulus,
    "assert_exact": _step_assert_exact,
    "assert_eventual": _step_assert_eventual,
    "assert_never": _step_assert_never,
    "assert_sequence": _step_assert_sequence,
}


def _matches(entry: SignalEntry, raw: str, expected: Any) -> bool:
    parsed = _safe_parse(entry, raw)
    return parsed is not None and parsed == expected


def _safe_parse(entry: SignalEntry, raw: str) -> Any:
    try:
        return parse_value(entry.signal_type, raw, where="observation")
    except ScenarioError:
        return None


def _render(entry: SignalEntry, window: Sequence[Observation]) -> list[dict[str, Any]]:
    return [
        {
            "elapsed_ms": item.elapsed_ms,
            "signum": item.signum,
            "value": _safe_parse(entry, item.raw),
        }
        for item in window
    ]


def _restore(run: ScenarioRun, *, refused: bool) -> dict[str, Any]:
    """Restore observed prestate on every exit, reconnecting first if the session became unusable."""

    order = list(reversed(run.stimulated_order))
    if not order:
        return {
            "state": "not_required",
            "reason": "refused before any write" if refused else "no signal was written",
            "reconnected": False,
            "restored": [],
            "unrestored": [],
            "verification": {
                "checked": 0,
                "equal": 0,
                "differing": [],
                "not_established": [
                    {"signum": signum, **detail}
                    for signum, detail in sorted(run.unestablished_prestate.items())
                ],
            },
        }

    reconnected = False
    if run.actor.desynchronized or run.actor.disconnected:
        try:
            run.actor.reconnect(reason="scenario-restoration")
            reconnected = True
        except session_actor.SessionActorError as exc:
            return {
                "state": "not_attempted",
                "reason": f"the session could not be recovered to restore: {exc}",
                "reason_code": getattr(exc, "code", "SESSION-UNUSABLE").replace(
                    "SESSION-", "SCN-", 1
                ),
                "reconnected": False,
                "restored": [],
                "unrestored": [
                    {
                        "signum": signum,
                        "target": (
                            None
                            if signum in run.unestablished_prestate
                            else run.prestate.get(signum)
                        ),
                    }
                    for signum in order
                ],
                "verification": {
                    "checked": 0,
                    "equal": 0,
                    "differing": [],
                    "not_established": [
                        {"signum": signum, **detail}
                        for signum, detail in sorted(
                            run.unestablished_prestate.items()
                        )
                    ],
                },
            }

    restored: list[dict[str, Any]] = []
    unrestored: list[dict[str, Any]] = []
    for signum in order:
        entry = _entry_for(run.contract, signum)
        target = run.prestate.get(signum)
        if signum in run.unestablished_prestate:
            unrestored.append(
                {
                    "signum": signum,
                    "target": None,
                    "restorable": False,
                    **run.unestablished_prestate[signum],
                    "reason": "SCN-PRESTATE-UNESTABLISHED",
                }
            )
            continue
        try:
            run.write_signal(entry, target)
            reread = run.read_signal(entry, where=f"restore[{entry.name}]")
        except _Aborted as stop:
            unrestored.append(
                {"signum": signum, "target": target, "reason": stop.code}
            )
            continue
        record = {
            "signum": signum,
            "target": target,
            "reread": reread,
            "confirmed": reread == target,
        }
        if record["confirmed"]:
            restored.append(record)
        else:
            unrestored.append({**record, "reason": "SCN-RESTORE-NOT-CONFIRMED"})

    # Reread all captured signals together because a later restore can disturb an earlier one.
    checked = 0
    equal = 0
    differing: list[dict[str, Any]] = []
    not_established = [
        {"signum": signum, **detail}
        for signum, detail in sorted(run.unestablished_prestate.items())
    ]
    for signum, expected in run.prestate.items():
        if signum in run.unestablished_prestate:
            continue
        entry = _entry_for(run.contract, signum)
        try:
            observed = run.read_signal(entry, where=f"restore-verify[{entry.name}]")
        except _Aborted as stop:
            differing.append({"signum": signum, "reason": stop.code})
            checked += 1
            continue
        checked += 1
        if observed == expected:
            equal += 1
        else:
            differing.append(
                {"signum": signum, "expected": expected, "observed": observed}
            )

    complete = not unrestored and not differing
    return {
        "state": "complete" if complete else "incomplete",
        "reason": None if complete else "at least one signal did not return to its prestate",
        "reconnected": reconnected,
        "restored": restored,
        "unrestored": unrestored,
        "verification": {
            "checked": checked,
            "equal": equal,
            "differing": differing,
            "not_established": not_established,
        },
    }
