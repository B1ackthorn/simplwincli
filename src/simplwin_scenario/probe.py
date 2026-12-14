"""Compile name-resolved signal probes into typed scenarios bound to the running deployment."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from simplwin_artifact.ide_publication import IDE_PACKAGE_V1_SCHEMA

from .contract import (
    SIGNAL_TYPES,
    ScenarioError,
    SignalContract,
    SignalEntry,
    normalize_value,
)
from .deploy_binding import (
    COMPILE_IDENTITY_FIELD,
    IDENTITY_COMMAND,
    DeployBinding,
)
from .document import (
    CAP_AGGREGATE_TIMEOUT_MS,
    CAP_IDENTITY_FIELDS,
    CAP_OBSERVATIONS,
    CAP_SLEEP_MS,
    CAP_SNAPSHOT_SIGNALS,
    CAP_STEP_TIMEOUT_MS,
    Limits,
    Scenario,
    Step,
    TargetBinding,
    identity_field_pairs,
)

PROBE_SCHEMA = "simplwin.signal-probe/v1"
PROBE_REPORT_SCHEMA = "simplwin.signal-probe-report/v1"

MAX_PROBE_READS = 24
MAX_PROBE_STIMULI = 8

DEFAULT_SETTLE_MS = 250
MAX_SETTLE_MS = 5_000
DEFAULT_STEP_TIMEOUT_MS = 5_000
DEFAULT_BUDGET_MS = 60_000
DEFAULT_MAX_OBSERVATIONS = 512

READ_BEFORE_STEP = "read_before"
READ_STEP = "read"
SETTLE_STEP = "settle"
READ_AFTER_STEP = "read_after"


@dataclass(frozen=True)
class ProbeSignal:
    entry: SignalEntry
    stimulus: bool
    value: int | str | None = None

    def as_row(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "name": self.entry.name,
            "signum": self.entry.signum,
            "type": self.entry.signal_type,
            "direction": self.entry.direction,
            "role": "stimulus" if self.stimulus else "read",
        }
        if self.stimulus:
            row["value"] = self.value
        return row


@dataclass(frozen=True)
class FieldBinding:
    """An observed slot identity, with explicitly unverified source provenance."""

    host: str
    port: int
    slot: int
    source_sha256: str
    identity_fields: tuple[tuple[str, str], ...]
    identity_command: str = IDENTITY_COMMAND
    binding_key: str = "field"

    def report(self) -> dict[str, Any]:
        return {
            "basis": "observed-program-identity-and-operator-supplied-sig",
            "source_matches_running_program": None,
            "source_provenance": "unverified",
            "deployment_record_required": False,
            "target": {"host": self.host, "port": self.port, "slot": self.slot},
            "identity_fields": [{"field": name, "value": value} for name, value in self.identity_fields],
        }


@dataclass(frozen=True)
class SignalProbe:
    contract: SignalContract
    deploy: DeployBinding | FieldBinding
    reads: tuple[ProbeSignal, ...]
    stimuli: tuple[ProbeSignal, ...]
    settle_ms: int
    request: Mapping[str, Any]
    scenario: Scenario

    @property
    def sha256(self) -> str:
        return self.scenario.sha256

    def request_report(self) -> dict[str, Any]:
        return {
            "schema_version": PROBE_SCHEMA,
            "sha256": self.sha256,
            "target": self.scenario.target.as_dict(),
            "settle_ms": self.settle_ms,
            "limits": self.scenario.limits.as_dict(),
            "identity_command": self.scenario.identity_command,
            "identity_fields": [
                {"field": field, "value": value}
                for field, value in self.scenario.identity_fields
            ],
            self.deploy.binding_key if isinstance(self.deploy, FieldBinding) else "deploy": self.deploy.report(),
            "signals": [signal.as_row() for signal in (*self.reads, *self.stimuli)],
        }


def _canonical(document: Mapping[str, Any]) -> bytes:
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _bounded(value: Any, *, low: int, high: int, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScenarioError("SCN-PROBE-MALFORMED", f"{where} must be an integer")
    if not low <= value <= high:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED", f"{where} must be within {low}..{high}; got {value}"
        )
    return value


def _names(value: Any, *, where: str, maximum: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Sequence):
        # Probe identity includes read order, so accepting unordered names would make its digest unstable.
        raise ScenarioError(
            "SCN-PROBE-MALFORMED",
            f"{where} must be an ordered list of signal names; an unordered "
            "collection would make read order, and with it this probe's own "
            "digest, a function of iteration order",
        )
    ordered: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ScenarioError(
                "SCN-PROBE-MALFORMED", f"{where} must be a list of signal names"
            )
        if item not in ordered:
            ordered.append(item)
    if len(ordered) > maximum:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED",
            f"{where} names {len(ordered)} signals; a probe may name at most {maximum}",
        )
    return tuple(ordered)


def _stimulus_requests(value: Any) -> tuple[tuple[str, Any, str | None], ...]:
    """The contract types each value; an optional caller type is only a cross-check."""

    if value is None:
        return ()
    if (
        isinstance(value, (str, bytes, Mapping))
        or not isinstance(value, Sequence)
    ):
        raise ScenarioError(
            "SCN-PROBE-MALFORMED",
            "stimulus must be an ordered list of {name, value} objects; write "
            "order is what restoration reverses, so it is never a caller's "
            "iteration order",
        )
    requests: list[tuple[str, Any, str | None]] = []
    seen: set[str] = set()
    for position, item in enumerate(value):
        where = f"stimulus[{position}]"
        if (
            not isinstance(item, Mapping)
            or not {"name", "value"} <= set(item)
            or not set(item) <= {"name", "value", "type"}
        ):
            raise ScenarioError(
                "SCN-PROBE-MALFORMED",
                f"{where} must declare 'name' and 'value', and may declare 'type'",
            )
        name = item["name"]
        if not isinstance(name, str):
            raise ScenarioError("SCN-PROBE-MALFORMED", f"{where}.name must be a string")
        declared_type = item.get("type")
        if declared_type is not None and declared_type not in SIGNAL_TYPES:
            raise ScenarioError(
                "SCN-PROBE-MALFORMED",
                f"{where}.type must be one of {list(SIGNAL_TYPES)} when it is declared",
            )
        if name in seen:
            raise ScenarioError(
                "SCN-PROBE-MALFORMED",
                f"{where} drives {name!r}, which an earlier stimulus already drives; "
                "one probe writes each signal once so its restoration target is the "
                "state the probe found, not a value the probe itself wrote",
            )
        seen.add(name)
        requests.append((name, item["value"], declared_type))
    if len(requests) > MAX_PROBE_STIMULI:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED",
            f"a probe may drive at most {MAX_PROBE_STIMULI} signals; got {len(requests)}",
        )
    return tuple(requests)


#: The vendor compiler numbers the expanded program, so a source walk cannot supply its runtime signums.
IDE_NUMBERED_SCHEMAS = frozenset({IDE_PACKAGE_V1_SCHEMA})


def _require_bound_numbering(
    contract: SignalContract, binding: DeployBinding
) -> None:
    if binding.build_result_schema not in IDE_NUMBERED_SCHEMAS:
        return
    if contract.derivation == "vendor-sig":
        if binding.signal_table_sha256 is None:
            raise ScenarioError(
                "SCN-PROBE-NUMBERING-UNBOUND",
                "this deployment's package was published by the ide "
                "provider before its publication attested the signal table its "
                "own run emitted, so the .sig supplied here is bound to nothing "
                "in the four documents and this numbering is the caller's word. "
                "Republish and redeploy through the current publication, which "
                "retains and attests the table, then probe that deployment",
            )
        if contract.raw_input_sha256 != binding.signal_table_sha256:
            raise ScenarioError(
                "SCN-PROBE-NUMBERING-UNBOUND",
                "the .sig supplied here is not the signal table this "
                "deployment's package attests as its own emitted output "
                f"(supplied {str(contract.raw_input_sha256)[:12]}... against "
                f"attested {binding.signal_table_sha256[:12]}...). A table from "
                "another compile of the same source addresses different "
                "signals; supply the exact sidecar retained beside the "
                "deployed package",
            )
        return
    raise ScenarioError(
        "SCN-PROBE-NUMBERING-UNBOUND",
        "this deployment's package was published by the ide provider, "
        "whose toolchain numbers the expanded program, while this contract's "
        "signums come from walking the entrypoint alone. Measured on this "
        "project's one real full program, no shared name holds the same signum "
        "in both, so every read would answer for an unrelated signal and every "
        "stimulus would drive one. Probe this deployment with the .sig its own "
        "publication retained and attested; offline name resolution is "
        "unaffected: use resolve_signals",
    )


def build_probe(contract: SignalContract, *, deploy_binding: DeployBinding | None = None, **kwargs: Any) -> SignalProbe:
    if not isinstance(deploy_binding, DeployBinding):
        raise ScenarioError("SCN-PROBE-DEPLOY-UNBOUND", "a deployment probe requires a committed build/deploy binding")
    return _build_probe(contract, deploy_binding=deploy_binding, **kwargs)


def build_field_probe(contract: SignalContract, binding: FieldBinding, **kwargs: Any) -> SignalProbe:
    if not isinstance(binding, FieldBinding) or not binding.identity_fields:
        raise ScenarioError("FIELD-IDENTITY-REQUIRED", "field probing requires an observed program identity")
    return _build_probe(contract, deploy_binding=binding, **kwargs)


def _build_probe(
    contract: SignalContract,
    *,
    deploy_binding: DeployBinding | FieldBinding | None = None,
    host: str | None = None,
    port: int | None = None,
    slot: int | None = None,
    read: Any = (),
    stimulus: Any = (),
    identity_fields: Any = (),
    settle_ms: int = DEFAULT_SETTLE_MS,
    step_timeout_ms: int = DEFAULT_STEP_TIMEOUT_MS,
    budget_ms: int = DEFAULT_BUDGET_MS,
    max_observations: int = DEFAULT_MAX_OBSERVATIONS,
    identity_command: str = IDENTITY_COMMAND,
    project_sha256: str | None = None,
    lock_sha256: str | None = None,
) -> SignalProbe:
    """Resolve all names, permissions and target bindings before opening a session."""

    if not isinstance(deploy_binding, (DeployBinding, FieldBinding)):
        raise ScenarioError(
            "SCN-PROBE-DEPLOY-UNBOUND",
            "a live probe must be bound to a committed build/deploy record whose "
            "own build document says this signal contract's source built the "
            "package it deployed; without it, nothing connects these signums to "
            "the package running on that slot. Offline name resolution needs no "
            "such record: use resolve_signals for that",
        )
    if deploy_binding.source_sha256 != contract.source_sha256:
        raise ScenarioError(
            "SCN-DEPLOY-SOURCE-UNBOUND",
            "the deployment binding was derived for a different source digest "
            "than this signal contract's",
        )
    if isinstance(deploy_binding, DeployBinding):
        _require_bound_numbering(contract, deploy_binding)
    read_names = _names(read, where="read", maximum=MAX_PROBE_READS)
    stimulus_requests = _stimulus_requests(stimulus)
    if not read_names and not stimulus_requests:
        raise ScenarioError(
            "SCN-PROBE-EMPTY",
            "a probe must name at least one signal to read or one signal to drive",
        )

    reads = tuple(
        ProbeSignal(
            entry=contract.resolve_by_name(
                name, where=f"read[{position}]", for_stimulus=False
            ),
            stimulus=False,
        )
        for position, name in enumerate(read_names)
    )
    if len(reads) > CAP_SNAPSHOT_SIGNALS:  # pragma: no cover - MAX_PROBE_READS is lower
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED", f"a probe may read at most {CAP_SNAPSHOT_SIGNALS} signals"
        )
    by_signum: dict[int, str] = {}
    for signal in reads:
        first = by_signum.setdefault(signal.entry.signum, signal.entry.name)
        if first != signal.entry.name:
            # Two names at one signum would count the same observation twice.
            raise ScenarioError(
                "SCN-PROBE-MALFORMED",
                f"read names {first!r} and {signal.entry.name!r} are both signum "
                f"{signal.entry.signum} in this contract; name one of them",
            )

    stimuli: list[ProbeSignal] = []
    for position, (name, raw_value, declared_type) in enumerate(stimulus_requests):
        where = f"stimulus[{position}]"
        entry = contract.resolve_by_name(
            name, where=where, for_stimulus=True, expect_type=declared_type
        )
        stimuli.append(
            ProbeSignal(
                entry=entry,
                stimulus=True,
                value=normalize_value(entry.signal_type, raw_value, where=where),
            )
        )

    settle = _bounded(
        settle_ms,
        low=0,
        high=min(MAX_SETTLE_MS, CAP_SLEEP_MS),
        where="settle_ms",
    )
    step_timeout = _bounded(
        step_timeout_ms, low=1, high=CAP_STEP_TIMEOUT_MS, where="step_timeout_ms"
    )
    budget = _bounded(
        budget_ms, low=max(1, settle), high=CAP_AGGREGATE_TIMEOUT_MS, where="budget_ms"
    )
    observations = _bounded(
        max_observations, low=1, high=CAP_OBSERVATIONS, where="max_observations"
    )
    # Callers may add identity fields but cannot override the compile identity verified at deployment.
    declared_identity = identity_field_pairs(identity_fields, where="identity_fields")
    bound_identity: list[tuple[str, str]] = list(deploy_binding.identity_fields)
    bound_by_field = dict(bound_identity)
    for field, value in declared_identity:
        if field in bound_by_field:
            if value != bound_by_field[field]:
                raise ScenarioError(
                    "SCN-DEPLOY-IDENTITY-CONFLICT",
                    f"identity_fields pins {field!r} to a value the deploy record "
                    f"does not name; {COMPILE_IDENTITY_FIELD!r} is the compile "
                    "identity that deployment observed on this slot, so a caller "
                    "cannot substitute one",
                )
            continue
        bound_identity.append((field, value))
        bound_by_field[field] = value
    if len(bound_identity) > CAP_IDENTITY_FIELDS:
        raise ScenarioError(
            "SCN-LIMIT-EXCEEDED", f"a probe may bind at most {CAP_IDENTITY_FIELDS} fields"
        )
    if identity_command != deploy_binding.identity_command:
        raise ScenarioError(
            "SCN-PROBE-MALFORMED",
            "a probe reads the running program identity from "
            f"{deploy_binding.identity_command!r}, because that is the report the "
            "deploy transaction read the compile identity it bound from; got "
            f"{identity_command!r}",
        )
    bound_identity_pairs = tuple(bound_identity)

    steps = _probe_steps(reads, tuple(stimuli), settle)
    limits = Limits(
        max_steps=max(1, len(steps)),
        max_snapshot_signals=len(reads),
        max_sleep_ms=settle,
        max_step_timeout_ms=step_timeout,
        aggregate_timeout_ms=budget,
        max_observations=observations,
    )
    target = _bound_target(deploy_binding, host=host, port=port, slot=slot)

    request: dict[str, Any] = {
        "schema_version": PROBE_SCHEMA,
        "binding": {
            "source_sha256": contract.source_sha256,
            "signals_sha256": contract.sha256,
            "derivation": contract.derivation,
            "project_sha256": project_sha256,
            "lock_sha256": lock_sha256,
            "target": target.as_dict(),
            "program": {
                "identity_command": identity_command,
                "fields": [
                    {"field": field, "value": value}
                    for field, value in bound_identity_pairs
                ],
            },
            deploy_binding.binding_key if isinstance(deploy_binding, FieldBinding) else "deploy": deploy_binding.report(),
        },
        "limits": limits.as_dict(),
        "read": [signal.as_row() for signal in reads],
        "stimulus": [signal.as_row() for signal in stimuli],
        "settle_ms": settle,
    }
    raw = _canonical(request)

    scenario = Scenario(
        scenario_id="probe/" + hashlib.sha256(raw).hexdigest()[:16],
        revision=1,
        description=(
            f"name-resolved live probe of {len(reads)} signal(s)"
            + (f" with {len(stimuli)} typed stimulus step(s)" if stimuli else "")
        ),
        sha256=hashlib.sha256(raw).hexdigest(),
        byte_length=len(raw),
        source_sha256=contract.source_sha256,
        signals_sha256=contract.sha256,
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
        target=target,
        identity_command=identity_command,
        identity_fields=bound_identity_pairs,
        limits=limits,
        snapshot=tuple(
            {
                "name": signal.entry.name,
                "signum": signal.entry.signum,
                "type": signal.entry.signal_type,
            }
            for signal in reads
        ),
        steps=steps,
        path=None,
        raw=request,
    )
    return SignalProbe(
        contract=contract,
        deploy=deploy_binding,
        reads=reads,
        stimuli=tuple(stimuli),
        settle_ms=settle,
        request=request,
        scenario=scenario,
    )


def _bound_target(
    binding: DeployBinding, *, host: Any, port: Any, slot: Any
) -> TargetBinding:
    """The target is the deployment's; a caller may only agree with it."""

    for label, named, bound in (
        ("host", host, binding.host),
        ("port", port, binding.port),
        ("slot", slot, binding.slot),
    ):
        if named is None or named == bound:
            continue
        raise ScenarioError(
            "SCN-DEPLOY-TARGET-MISMATCH",
            f"this probe names {label} {named!r}, but the deploy record it is "
            f"bound to deployed to {label} {bound!r}; a probe reads the slot the "
            "package it names is running on, or it is refused",
        )
    return TargetBinding(
        host=_host(binding.host),
        port=_bounded(binding.port, low=1, high=65535, where="port"),
        slot=_bounded(binding.slot, low=1, high=10, where="slot"),
    )


def _host(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 255
        or any(ch.isspace() for ch in value)
    ):
        raise ScenarioError("SCN-PROBE-MALFORMED", "host must be a bare host string")
    return value


def _probe_steps(
    reads: Sequence[ProbeSignal], stimuli: Sequence[ProbeSignal], settle_ms: int
) -> tuple[Step, ...]:
    """Take snapshots on either side of stimulation so a change claim has two independent readings."""

    steps: list[Step] = []
    index = 0
    if reads:
        steps.append(
            Step(
                index=index,
                kind="snapshot",
                name=READ_BEFORE_STEP if stimuli else READ_STEP,
            )
        )
        index += 1
    for position, signal in enumerate(stimuli):
        steps.append(
            Step(
                index=index,
                kind="stimulus",
                name=f"stim_{position}",
                signal={
                    "name": signal.entry.name,
                    "signum": signal.entry.signum,
                    "type": signal.entry.signal_type,
                },
                value=signal.value,
            )
        )
        index += 1
    if stimuli and settle_ms:
        steps.append(
            Step(index=index, kind="sleep", name=SETTLE_STEP, duration_ms=settle_ms)
        )
        index += 1
    if reads and stimuli:
        steps.append(Step(index=index, kind="snapshot", name=READ_AFTER_STEP))
        index += 1
    return tuple(steps)


def _snapshot_values(result: Mapping[str, Any]) -> dict[str, dict[int, Any]]:
    values: dict[str, dict[int, Any]] = {}
    for record in result.get("steps") or []:
        if record.get("kind") != "snapshot":
            continue
        rows = record.get("values")
        if not isinstance(rows, list):
            continue
        values[str(record.get("name"))] = {
            int(row["signum"]): row["value"]
            for row in rows
            if isinstance(row, Mapping) and "signum" in row and "value" in row
        }
    return values


def _prestate_values(result: Mapping[str, Any]) -> dict[int, Any]:
    rows = result.get("prestate")
    if not isinstance(rows, list):
        return {}
    return {
        int(row["signum"]): row["value"]
        for row in rows
        if isinstance(row, Mapping) and "signum" in row and "value" in row
    }


PRESTATE_STEP = "prestate"

EMPTY_SERIAL_CODE = "SCN-READBACK-EMPTY-SERIAL"
EMPTY_SERIAL_REASON = (
    "the synchronous read of this serial signal answered empty, which on this "
    "console is indistinguishable from a signal that holds no readable current "
    "value; a serial value is only established here by a non-empty read or by a "
    "confirming event"
)


def _ambiguous_empty_serial(entry: SignalEntry, value: Any) -> bool:
    return entry.signal_type == "serial" and value == ""


def _stimulus_records(result: Mapping[str, Any]) -> dict[int, Mapping[str, Any]]:
    records: dict[int, Mapping[str, Any]] = {}
    for record in result.get("steps") or []:
        if record.get("kind") != "stimulus":
            continue
        signum = record.get("signum")
        if isinstance(signum, int):
            records[signum] = record
    return records


def probe_report(probe: SignalProbe, result: Mapping[str, Any]) -> dict[str, Any]:
    """Report each signal using only the observations actually established for it."""

    from .result import result_sha256

    snapshots = _snapshot_values(result)
    prestate = _prestate_values(result)
    stimulus_records = _stimulus_records(result)
    reason_code = result.get("reason_code")
    reason = result.get("reason")

    before = snapshots.get(READ_BEFORE_STEP, snapshots.get(READ_STEP, {}))
    after = snapshots.get(READ_AFTER_STEP, {})
    before_step = READ_BEFORE_STEP if probe.stimuli else READ_STEP
    driven = {signal.entry.signum for signal in probe.stimuli}

    signals: list[dict[str, Any]] = []
    for signal in probe.reads:
        entry = signal.entry
        row: dict[str, Any] = {
            "name": entry.name,
            "signum": entry.signum,
            "type": entry.signal_type,
            "direction": entry.direction,
            "settable": entry.settable,
            "stimulated": entry.signum in driven,
        }
        if entry.signum in after:
            read_at, value = READ_AFTER_STEP, after[entry.signum]
        elif entry.signum in before:
            read_at, value = before_step, before[entry.signum]
        elif entry.signum in prestate:
            read_at, value = PRESTATE_STEP, prestate[entry.signum]
        else:
            read_at, value = None, None

        if read_at is None:
            row["available"] = False
            row["value"] = None
            row["reason_code"] = "SCN-SIGNAL-NOT-READ"
            row["reason"] = f"this run did not read signum {entry.signum} ({entry.name})"
        elif _ambiguous_empty_serial(entry, value):
            row["available"] = False
            row["value"] = None
            row["read_at"] = read_at
            row["empty_sync_read"] = True
            row["reason_code"] = EMPTY_SERIAL_CODE
            row["reason"] = EMPTY_SERIAL_REASON
        else:
            row["available"] = True
            row["value"] = value
            row["read_at"] = read_at

        if probe.stimuli:
            both = entry.signum in before and entry.signum in after
            if both and not (
                _ambiguous_empty_serial(entry, before[entry.signum])
                or _ambiguous_empty_serial(entry, after[entry.signum])
            ):
                row["value_before"] = before[entry.signum]
                row["changed"] = before[entry.signum] != after[entry.signum]
            else:
                row["change_observed"] = False
                row["change_reason_code"] = (
                    EMPTY_SERIAL_CODE if both else "SCN-SIGNAL-NOT-READ"
                )
                row["change_reason"] = (
                    "one of the two reads of this serial signal answered empty, "
                    "so no before/after comparison is established"
                    if both
                    else (
                        "this run holds only one of the two reads this signal's "
                        f"before/after comparison needs (read_before: "
                        f"{entry.signum in before}, read_after: "
                        f"{entry.signum in after})"
                    )
                )
        signals.append(row)

    stimulus: list[dict[str, Any]] = []
    for signal in probe.stimuli:
        entry = signal.entry
        record = stimulus_records.get(entry.signum)
        row = {
            "name": entry.name,
            "signum": entry.signum,
            "type": entry.signal_type,
            "requested": signal.value,
            "applied": record is not None,
            "confirmed": bool(record.get("passed")) if record else False,
            "also_read": entry.signum in {read.entry.signum for read in probe.reads},
        }
        if record is not None:
            for key in ("reread", "confirmed_by", "error_code", "error"):
                if key in record:
                    row[key] = record[key]
        else:
            row["reason_code"] = "SCN-SIGNAL-NOT-DRIVEN"
            row["reason"] = (
                f"this run ended before signum {entry.signum} ({entry.name}) was "
                "driven"
            )
        stimulus.append(row)

    return {
        "schema_version": PROBE_REPORT_SCHEMA,
        "probe": {
            "sha256": probe.sha256,
            "scenario_id": probe.scenario.scenario_id,
            "read_count": len(probe.reads),
            "stimulus_count": len(probe.stimuli),
            "settle_ms": probe.settle_ms,
            "limits": probe.scenario.limits.as_dict(),
        },
        "binding": {
            "source_sha256": probe.contract.source_sha256,
            "signals_sha256": probe.contract.sha256,
            "derivation": probe.contract.derivation,
            "raw_input_sha256": probe.contract.raw_input_sha256,
            "project_sha256": probe.scenario.project_sha256,
            "lock_sha256": probe.scenario.lock_sha256,
            "target": probe.scenario.target.as_dict(),
            "program": result.get("binding", {}).get("program", {"matched": None}),
            probe.deploy.binding_key if isinstance(probe.deploy, FieldBinding) else "deploy": probe.deploy.report(),
        },
        "post_identity": result.get("post_identity", {"checked": False}),
        "session": result.get("session", {}),
        "timing": result.get("timing", {}),
        "counts": result.get("counts", {}),
        "signals": signals,
        "stimulus": stimulus,
        "restoration": result.get("restoration", {}),
        "verdict": result.get("verdict"),
        "reason_code": reason_code,
        "reason": reason,
        "result_sha256": result_sha256(result),
        "opened": True,
    }


def resolve_report(
    contract: SignalContract, names: Any, *, for_stimulus: bool = False
) -> dict[str, Any]:
    requested = _names(names, where="names", maximum=CAP_SNAPSHOT_SIGNALS)
    if not requested:
        raise ScenarioError("SCN-PROBE-EMPTY", "name at least one signal to resolve")
    rows: list[dict[str, Any]] = []
    for position, name in enumerate(requested):
        try:
            entry = contract.resolve_by_name(
                name, where=f"names[{position}]", for_stimulus=for_stimulus
            )
        except ScenarioError as refusal:
            rows.append(
                {
                    "name": name,
                    "resolved": False,
                    "error_code": refusal.code,
                    "reason": refusal.message,
                }
            )
            continue
        rows.append({"name": name, "resolved": True, **entry.as_row(), "settable": entry.settable})
    return {
        "schema_version": PROBE_SCHEMA,
        "source_sha256": contract.source_sha256,
        "signals_sha256": contract.sha256,
        "derivation": contract.derivation,
        "raw_input_sha256": contract.raw_input_sha256,
        "reserved_signal_count": contract.reserved_signal_count,
        "for_stimulus": bool(for_stimulus),
        "requested": len(requested),
        "resolved_count": sum(1 for row in rows if row["resolved"]),
        "signals": rows,
        "offline": True,
    }
