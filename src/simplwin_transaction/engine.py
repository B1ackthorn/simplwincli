"""Hold one connection through deployment, scenario execution and verified restoration."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Mapping

from simplwin_artifact.ir_preservation import IrPreservationError, require_ir_preservation
from simplwin_fsio import write_atomic
from simplwin_scenario.engine import is_signal_event, run_scenario
from simplwin_session import actor as session_actor
from simplwin_session.connection import ConnectionFactory, bounded_factory

from .attestation import build_attestation, digest_text, signals_left_untouched
from .document import TransactionError
from .plan import FIRST_LOAD_RECEIPT, TransactionPlan, first_load_receipt, verify_first_load_receipt
from .slot import (
    ARCHIVE_SUFFIXES,
    SlotError,
    SlotSession,
    clear_slot_directory,
    hostname_of,
    initialization_events,
    initialization_state,
    prepare_preserve,
    loaded,
    mutated,
    preserve,
    preserve_digest,
    program_info_fields,
    program_info_identity,
    registered_slots,
    registration_line,
    restore_saved_file,
    slot_dir,
    slot_has_no_process,
    slot_inventory,
    slot_is_healthy,
    strip_debug_stream_lines,
)

# CP4N proginfo has a stable identity block above the timing table, apart from free-running counters.
MIN_PROGINFO_IDENTITY_LINES = 20

# A CP4N can report the load verdict after the prompt. Allow the load's full timeout by default.
LOAD_SETTLE_SECONDS: float | None = None


class _Stop(Exception):
    """Abort the mutating phases; restoration still runs."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _Refusal(_Stop):
    """Abort before anything was staged. There is nothing to undo."""


def _identity_snapshot(console: SlotSession) -> dict[str, Any]:
    """Compare digests so the public snapshot need not expose serial numbers or program metadata."""

    version, version_noise = strip_debug_stream_lines(console.version().output)
    raw_registration = console.registration().output
    registration, registration_noise = strip_debug_stream_lines(raw_registration)
    info, info_noise = strip_debug_stream_lines(console.program_info().output)
    identity_text, excluded = program_info_identity(info)
    return {
        "ver_sha256": digest_text(version),
        "progregister_sha256": digest_text(registration),
        "proginfo_identity_sha256": digest_text(identity_text),
        "proginfo_identity_lines": len(identity_text.splitlines()),
        "proginfo_excluded": sorted(set(excluded)),
        # A change in debug framing could otherwise hide identity lines from the comparison.
        "debug_stream_lines_dropped": version_noise + registration_noise + info_noise,
        "_ver": version,
        "_registration": raw_registration,
        "_fields": program_info_fields(info),
    }


def _public(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in snapshot.items() if not key.startswith("_")}


def run_transaction(
    plan: TransactionPlan,
    *,
    transport_factory: Callable[[], Any],
    lease_dir: str | Path | None = None,
    transcript: Any | None = None,
    result_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
    cancel: threading.Event | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    load_settle_seconds: float | None = LOAD_SETTLE_SECONDS,
) -> dict[str, Any]:
    """Return an attestation even when a device operation or restoration fails."""

    document = plan.transaction
    empty = document.incumbent.empty
    first_load_action = plan.first_load_action
    restoring = first_load_action == "restore"
    limits = document.limits
    command_timeout = limits.command_timeout_ms / 1000.0
    if load_settle_seconds is None:
        load_settle_seconds = limits.load_timeout_ms / 1000.0
    target = session_actor.TargetKey(document.target.host, document.target.port)
    preserve_dir = Path(plan.inputs.preserve_to)

    gates: dict[str, Any] = {}
    phases: list[dict[str, Any]] = []
    reason_code: str | None = None
    error: str | None = None
    refused = False
    scenario_result: dict[str, Any] | None = None
    receipt: Mapping[str, Any] | None = None
    staging_started = False
    load_attempted = False
    deployment_state: str | None = None
    connections = None

    def mark_staging() -> None:
        nonlocal staging_started
        if empty and console.slot in registered_slots(console.registration().output):
            raise _Refusal("TXN-SLOT-NOT-EMPTY", "the slot became registered before staging")
        budget()
        staging_started = True

    started = clock()

    def elapsed_ms() -> int:
        return int(round((clock() - started) * 1000))

    def phase(name: str, ok: bool, **detail: Any) -> None:
        phases.append({"phase": name, "ok": bool(ok), "at_ms": elapsed_ms(), **detail})

    def budget() -> None:
        if elapsed_ms() >= limits.transaction_timeout_ms:
            raise _Stop(
                "TXN-TRANSACTION-TIMEOUT",
                f"the transaction exceeded the budget it declared "
                f"({limits.transaction_timeout_ms} ms)",
            )
        if cancel is not None and cancel.is_set():
            raise _Stop("TXN-CANCELLED", "the transaction was cancelled")

    if empty:
        transport_factory = ConnectionFactory(transport_factory, max_attempts=1)
    else:
        transport_factory = bounded_factory(transport_factory)
    try:
        actor = session_actor.open_session(
            target,
            transport_factory,
            operation=f"transaction-{document.transaction_id}",
            purpose="processor transaction",
            lease_dir=lease_dir,
            transcript=transcript,
            event_predicate=is_signal_event,
        )
    except (
        session_actor.SessionAuthenticationRefused,
        session_actor.SessionConnectionFailed,
        session_actor.SessionReconnectBlocked,
    ) as exc:
        failure = _connection_failure_attestation(
            plan, transport_factory, exc, lease_dir, transcript, transcript_path,
            elapsed_ms=elapsed_ms(),
        )
        if first_load_action is not None:
            return {**_first_load_result(plan, "refused", failure["gates"]),
                    **{key: failure[key] for key in ("reason_code", "error", "session", "phases")}}
        return failure
    console = SlotSession(
        actor=actor,
        slot=document.target.slot,
        command_timeout=command_timeout,
        classification=plan.target_policy["classification"],
    )
    before: dict[str, Any] = {}
    try:
        try:
            before = _identity_snapshot(console)
            hostname_reading = console.hostname()
            connections, _who = console.shell_connections()
            splus_rows, _tasks = console.named_process_count(console.splus_manager_name())
            gates["preflight"] = {
                "commands": len(console.commands),
                "shell_connections": connections,
                "incumbent_splus_manager_rows": splus_rows,
                "hostname_sha256": digest_text(hostname_reading.output),
                **_public(before),
                "passed": True,
            }
            phase("preflight", True)

            gates["bind"] = _bind_target(console, plan, before, hostname_reading.output, connections, _tasks.output)
            phase("bind", gates["bind"]["passed"])
            if not gates["bind"]["passed"]:
                raise _Refusal(
                    "TXN-TARGET-BINDING-FAILED",
                    "the target did not answer as this transaction binds it; "
                    "nothing was staged and nothing was written",
                )

            budget()
            sftp = console.open_files()
            if restoring:
                restored = _remove_first_load(console, plan, sftp, gates["bind"]["slot_registered"], sleeper)
                gates["restore"] = restored
                phase("restore", restored["passed"])
                deployment_state = "restored" if restored["passed"] else "restore_failed"
            else:
                if empty:
                    if sftp.listdir_attr(slot_dir(console.slot)):
                        raise _Refusal("TXN-SLOT-NOT-EMPTY", "the unregistered slot contains files or directories")
                    prepare_preserve(preserve_dir)
                    receipt = {"slot": console.slot, "files": [], "rollback_archive": None, "unmanifested": []}
                    write_atomic(preserve_dir / "MANIFEST.json", json.dumps(receipt).encode(), expect_new=True)
                    gates["preserve"] = {"passed": True, "files": 0, "slot_unregistered": True}
                else:
                    receipt, gates["preserve"] = _preserve_incumbent(console, sftp, plan, preserve_dir)
                    if not gates["preserve"]["passed"]:
                        phase("preserve", False)
                        raise _Refusal(gates["preserve"]["reason_code"], gates["preserve"]["error"])
                phase("preserve", True)

                budget()
                original = {item["name"]: item["sha256"] for item in receipt["files"]}
                staged = console.stage_archive(
                    sftp, plan.inputs.package, before_write=mark_staging, expected_inventory=original,
                    expected_sha256=plan.package_sha256,
                )
                verification = console.staged_digest(sftp, original, document.candidate.package_name, plan.package_sha256)
                gates["staged_digest"] = verification
                if not verification["passed"] or verification["extra_archive_count"]:
                    raise _Stop("TXN-STAGED-DIGEST", "the staged slot does not hold the bound archive")
                budget()
                load_attempted = True
                load = console.progload(
                    timeout=limits.load_timeout_ms / 1000.0,
                    settle=load_settle_seconds,
                )
                load_ok = loaded(load.output)
                if empty:
                    candidate_matches = _settled_candidate(console, plan, sleeper)
                    date_changed = candidate_matches
                else:
                    after_fields = _settled_program_fields(
                        console,
                        expect=document.candidate.compile_date,
                        polls=limits.settle_polls,
                        interval=limits.settle_interval_ms / 1000.0,
                        sleeper=sleeper,
                    )
                    candidate_date = after_fields.get("Compile Date/Time")
                    with closing(console.open_files()) as files:
                        installed = slot_inventory(files, slot_dir(console.slot))
                    candidate_matches = (candidate_date == document.candidate.compile_date
                                         and _matches_members(plan, installed))
                    date_changed = candidate_date != document.incumbent.compile_date
                gates["deploy"] = {
                    "staged": staged,
                    "progload": "loaded"
                    if load_ok
                    else "in-flight"
                    if mutated(load.output)
                    else "refused",
                    "slot_mutated": bool(load_ok or mutated(load.output)),
                    "initialization": initialization_state(load.output, document.target.slot),
                    "initialization_events": initialization_events(
                        load.output, document.target.slot
                    ),
                    "load_output_sha256": load.sha256,
                    "load_duration_ms": load.duration_ms,
                    "absorbed_console_lines": load.absorbed_console_lines,
                    "absorbed_signal_lines": load.absorbed_signal_lines,
                    "compile_date_is_the_candidate": candidate_matches,
                    "compile_date_changed": date_changed,
                    "passed": load_ok and candidate_matches and date_changed,
                }
                phase("deploy", gates["deploy"]["passed"])
                if not gates["deploy"]["passed"]:
                    raise _Stop(
                        "TXN-CANDIDATE-NOT-LOADED",
                        "the candidate did not become the running program in the slot",
                    )

                budget()
                scenario_result = run_scenario(
                    actor,
                    plan.scenario,
                    plan.contract,
                    project_sha256=plan.project_sha256,
                    lock_sha256=plan.lock_sha256,
                    cancel=cancel,
                    command_timeout=command_timeout,
                )
                gates["scenario"] = _grade_scenario(scenario_result, plan)
                phase("scenario", gates["scenario"]["passed"])
                if not gates["scenario"]["passed"]:
                    raise _Stop(
                        "TXN-AUTH-REFUSED"
                        if scenario_result.get("reason_code") == "SCN-AUTH-REFUSED"
                        else "TXN-SCENARIO-FAILED",
                        _scenario_shortfall(gates["scenario"]),
                    )
                if first_load_action == "commit":
                    budget()
                    with closing(console.open_files()) as files:
                        if not _candidate_installed(console, plan, files):
                            raise _Stop("TXN-FIRST-LOAD-IDENTITY", "the slot no longer holds the verified candidate")
                        inventory = slot_inventory(files, slot_dir(console.slot))
                        if not _matches_members(plan, inventory):
                            raise _Stop("TXN-FIRST-LOAD-IDENTITY", "the slot changed while checking the program")
                    record = {**first_load_receipt(document), "installed_sha256": _inventory_digest(inventory),
                              "metadata_sha256": _inventory_digest(inventory.get("hashFile.hash"))}
                    write_atomic(preserve_dir / FIRST_LOAD_RECEIPT, json.dumps(record).encode(), expect_new=True)
                    deployment_state = "committed"
        except _Stop as stop:
            reason_code, error = stop.code, stop.message
            refused = isinstance(stop, _Refusal)
        except (SlotError, TransactionError) as exc:
            reason_code, error = exc.code, exc.message
        except session_actor.SessionActorError as exc:
            reason_code, error = (
                "TXN-AUTH-REFUSED"
                if isinstance(exc, session_actor.SessionAuthenticationRefused)
                else "TXN-SESSION-UNUSABLE",
                str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - an unknown failure must still restore
            reason_code, error = "TXN-UNEXPECTED-ERROR", f"{type(exc).__name__}: {exc}"
        finally:
            # Even a partial staging write needs rollback; a read-only refusal leaves the incumbent running.
            if empty and staging_started and deployment_state != "committed":
                gates["restore"] = _restore_empty(console, plan, loaded_program=load_attempted, sleeper=sleeper)
                phase("restore", gates["restore"]["passed"])
            elif staging_started and receipt is not None and receipt.get("rollback_archive"):
                gates["restore"] = _restore_incumbent(
                    console,
                    plan,
                    preserve_dir,
                    receipt,
                    load_attempted=load_attempted,
                    sleeper=sleeper,
                    load_settle_seconds=load_settle_seconds,
                )
                phase("restore", gates["restore"]["passed"])
            elif deployment_state is None:
                gates["restore"] = {
                    "attempted": False,
                    "reason": "nothing was staged, so the slot was never mutated "
                    "and there is nothing to undo"
                    if not staging_started
                    else "no loadable rollback archive was built, so the load was "
                    "never attempted and there is nothing to undo",
                    "incumbent_verified": None,
                    "passed": True,
                }

        if deployment_state is None:
            try:
                after = _identity_snapshot(console)
                empty_verified = False
                if before and not before["_fields"].get("Compile Date/Time") and not after["_fields"].get("Compile Date/Time"):
                    if console.slot not in registered_slots(after["_registration"]):
                        with closing(console.open_files()) as files:
                            empty_verified = not files.listdir_attr(slot_dir(console.slot))
                comparison = _compare_identity(before, after, empty_verified=empty_verified)
                connections_after, _ = console.shell_connections()
                splus_after, _ = console.named_process_count(console.splus_manager_name())
                gates["poststate"] = {
                    **_public(after),
                    "shell_connections": connections_after,
                    "shell_connections_before": connections,
                    "splus_manager_rows": splus_after,
                    **comparison,
                    # A restarted CP4N program can open connections, so exclusivity is checked only before staging.
                    "console_exclusivity_is_a_precondition_not_a_postcondition": True,
                    "passed": bool(comparison["identity_equal"]),
                }
            except (OSError, SlotError, session_actor.SessionActorError) as exc:
                gates["poststate"] = {
                    "passed": False,
                    "identity_equal": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            phase("poststate", gates["poststate"]["passed"])

            if receipt is not None:
                try:
                    verification = console.digest_slot_files(
                        console.open_files(), receipt["files"], exactly=True
                    )
                except (SlotError, session_actor.SessionActorError, OSError) as exc:
                    verification = {"passed": False, "error": f"{type(exc).__name__}: {exc}"}
                if empty:
                    verification["passed"] = verification["passed"] and verification.get("slot_entry_count") == 0
                verification["instrument"] = (
                    "sftp-only; no console verb, no line protocol, same owned connection"
                )
                gates["independent_verification"] = verification
            else:
                gates["independent_verification"] = {
                    "passed": True,
                    "reason": "nothing was staged, so there is nothing to verify against",
                }
            phase("independent_verification", gates["independent_verification"]["passed"])
    finally:
        # Closing first includes the final transport close in the attestation.
        actor.close(reason=f"transaction-{document.transaction_id}-complete")
        session = {
            "target": str(target),
            "slot": document.target.slot,
            "session_id": actor.session_id,
            "generation": actor.generation,
            "transport_opens": actor.transport_open_count,
            "transport_attempts": actor.transport_attempt_count,
            "transport_failures": actor.transport_failure_count,
            "transport_closes": actor.transport_close_count,
            "sftp_channels": actor.sftp_channel_count,
            "console_commands": len(console.commands),
        }

    session["transcript_sha256"] = (
        transcript.content_sha256() if transcript is not None else None
    )
    if transcript is not None and transcript_path:
        try:
            session["transcript_path"] = str(transcript.write(transcript_path))
        except (OSError, ValueError) as exc:
            session.setdefault("evidence_errors", {})["transcript"] = type(exc).__name__
    session["owner_released"] = session_actor.active_owner(target) is None
    session["lease_released"] = not session_actor.lease_path(target, lease_dir).is_file()
    gates["cleanup"] = {
        "owner_released": session["owner_released"],
        "lease_released": session["lease_released"],
        "passed": bool(session["owner_released"] and session["lease_released"]),
    }

    sent = sorted(set(console.commands))
    permitted = plan.permitted_commands
    unpermitted = [command for command in sent if command not in permitted]
    gates["commands"] = {
        "distinct_commands_sent": sent,
        "commands_sent": len(console.commands),
        "permitted_command_count": len(permitted),
        "commands_outside_the_permitted_set": unpermitted,
        "passed": not unpermitted,
    }

    if scenario_result is not None:
        from simplwin_scenario.result import result_sha256, write_result

        scenario_result["session"]["transcript_sha256"] = session["transcript_sha256"]
        gates["scenario"]["result_sha256"] = result_sha256(scenario_result)
        if result_path:
            try:
                gates["scenario"]["result_path"] = str(write_result(scenario_result, result_path))
            except (OSError, ValueError) as exc:
                session.setdefault("evidence_errors", {})["result"] = type(exc).__name__
    if session.get("evidence_errors"):
        gates["cleanup"].update(passed=False, evidence_errors=session["evidence_errors"])

    if first_load_action is not None:
        if deployment_state is None:
            deployment_state = "refused"
            if staging_started:
                verified = all(gates.get(key, {}).get("passed") for key in
                               ("restore", "poststate", "independent_verification"))
                deployment_state = "rolled_back" if verified else "rollback_failed"
        return {
            **_first_load_result(plan, deployment_state, gates),
            **({"success": False, "evidence_errors": session["evidence_errors"]} if session.get("evidence_errors") else {}),
            "session": session, "phases": phases, "reason_code": reason_code, "error": error,
        }

    return build_attestation(
        binding=plan.report(redact=True),
        inputs=_attestation_inputs(plan),
        session=session,
        gates=gates,
        phases=phases,
        reason_code=reason_code,
        refused_before_mutation=refused,
        error=error,
    )


def _bind_target(console: SlotSession, plan: TransactionPlan, before: Mapping[str, Any],
                 hostname: str, connections: int, tasks: str) -> dict[str, Any]:
    document = plan.transaction
    live_key = console.actor.remote_host_key()
    key_digest = (
        hashlib.sha256(live_key[1]).hexdigest() if live_key is not None else None
    )
    reported_hostname = hostname_of(hostname)
    incumbent_date = before["_fields"].get("Compile Date/Time")
    checks = {
        "host_key_matches_pinned_identity": key_digest
        == document.target.host_key_sha256,
        "host_key_type": live_key[0] if live_key is not None else None,
        "hostname_matches": reported_hostname == document.target.hostname,
        "ver_carries_expected_identity": document.target.ver_contains
        in before["_ver"],
        "console_is_exclusive": connections == 1,
        "target_policy_sha256": plan.target_policy_sha256,
        "target_policy_id": plan.target_policy.get("target_id"),
        "grant": document.authorization.grant,
    }
    required = [
        checks["host_key_matches_pinned_identity"],
        checks["hostname_matches"],
        checks["ver_carries_expected_identity"],
    ]
    checks["policy_identity_matches"] = (
        console.actor.target_identity_sha256(console.command_timeout) == plan.target_policy["identity_sha256"]
    )
    required.append(checks["policy_identity_matches"])
    if document.incumbent.empty:
        listed = registered_slots(before["_registration"])
        checks["slot_registered"] = console.slot in listed
        if plan.first_load_action != "restore":
            required.append(not checks["slot_registered"])
        if not checks["slot_registered"]:
            checks["no_slot_process"] = slot_has_no_process(tasks, console.slot)
            required.extend((checks["no_slot_process"], not incumbent_date))
    else:
        checks["incumbent_compile_date_matches"] = incumbent_date == document.incumbent.compile_date
        checks["incumbent_registration_healthy"] = slot_is_healthy(
            before["_fields"], registration_line(before["_registration"], console.slot)
        )
        required.append(checks["incumbent_compile_date_matches"])
        if document.incumbent.require_friendly_registration:
            required.append(checks["incumbent_registration_healthy"])
    if document.incumbent.require_exclusive_console:
        required.append(checks["console_is_exclusive"])
    return {**checks, "passed": all(required)}


def _preserve_incumbent(console: SlotSession, sftp, plan: TransactionPlan, directory: Path):
    try:
        receipt = preserve(sftp, console.slot, directory)
    except SlotError as exc:
        raise _Refusal(exc.code, exc.message) from exc
    report = {
        "files": len(receipt["files"]),
        "rollback_archive_built": bool(receipt["rollback_archive"]),
        "unmanifested_files": len(receipt["unmanifested"]),
        "preserved_sha256": preserve_digest(receipt),
        "passed": bool(receipt["rollback_archive"]),
    }
    if not report["passed"]:
        return receipt, {**report, "reason_code": "TXN-NO-ROLLBACK", "error": "no loadable rollback archive was preserved"}
    try:
        report["ir_preservation"] = require_ir_preservation(plan.inputs.package, directory / receipt["rollback_archive"])
    except IrPreservationError as exc:
        report.update(passed=False, reason_code=exc.code, error=exc.message,
                      ir_preservation=exc.report or {"passed": False, "reason_code": exc.code})
    return receipt, report


def _first_load_result(plan: TransactionPlan, state: str, gates: dict) -> dict[str, Any]:
    return {
        "schema_version": "simplwin.first-load/v1",
        "state": state,
        "success": state in ("committed", "restored"),
        "transaction_sha256": plan.transaction.sha256,
        "slot": plan.slot,
        "gates": gates,
    }


def _inventory_digest(inventory) -> str:
    return hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()


def _matches_members(plan: TransactionPlan, inventory: Mapping[str, Any], *, partial: bool = False) -> bool:
    installed = plan.installed_program
    expected = dict(installed.member_digests if installed else plan.member_digests)
    archive = plan.transaction.candidate.package_name
    if archive in inventory:
        expected[archive] = plan.package_sha256
    if isinstance(inventory.get("hashFile.hash"), dict):
        expected["hashFile.hash"] = inventory["hashFile.hash"]
    if partial:
        return (installed is not None and installed.binary_name in inventory
                and all(expected.get(key) == value for key, value in inventory.items()))
    return inventory == expected


def _candidate_installed(console: SlotSession, plan: TransactionPlan, files) -> bool:
    assert plan.installed_program is not None
    comments = console.program_comments()
    return (comments.get("Program File") == plan.installed_program.source_name
            and comments.get("Compiled On") == plan.transaction.candidate.compile_date
            and console.slot in registered_slots(console.registration().output)
            and _matches_members(plan, slot_inventory(files, slot_dir(console.slot))))


def _settled_candidate(console: SlotSession, plan: TransactionPlan, sleeper) -> bool:
    limits = plan.transaction.limits
    for attempt in range(limits.settle_polls + 1):
        if attempt:
            sleeper(limits.settle_interval_ms / 1000.0)
        with closing(console.open_files()) as files:
            if _candidate_installed(console, plan, files):
                return True
    return False


def _remove_first_load(console: SlotSession, plan: TransactionPlan, files, registered: bool, sleeper) -> dict:
    directory = Path(plan.inputs.preserve_to)
    record = verify_first_load_receipt(directory, plan.transaction)
    inventory = slot_inventory(files, slot_dir(console.slot))
    if registered:
        if (_inventory_digest(inventory) != record["installed_sha256"]
                or not _candidate_installed(console, plan, files)):
            raise _Refusal("TXN-FIRST-LOAD-IDENTITY", "the registered program differs from this deployment")
    elif inventory:
        if (not _matches_members(plan, inventory, partial=True)
                or ("hashFile.hash" in inventory
                    and _inventory_digest(inventory["hashFile.hash"]) != record["metadata_sha256"])):
            raise _Refusal("TXN-FIRST-LOAD-IDENTITY", "the unregistered slot contains unidentified entries")
    if inventory:
        report = _restore_empty(console, plan, loaded_program=True, stop_registered=registered,
                                expected=inventory, sleeper=sleeper)
    else:
        report = {"attempted": False, "passed": True, "already_empty": True, "unregistered": True,
                  "slot_entry_count": 0, "no_slot_process": True}
    if report["passed"]:
        try:
            (directory / FIRST_LOAD_RECEIPT).unlink()
        except OSError as exc:
            report.update(passed=False, error=f"could not retire the first-load receipt: {exc}")
    return report


def _await_stopped(console: SlotSession, plan: TransactionPlan, sleeper) -> dict[str, Any]:
    # CP4N can acknowledge stop before process exit and interleave progress with a subsequent listing.
    limits = plan.transaction.limits
    for attempt in range(limits.settle_polls + 1):
        if attempt:
            sleeper(limits.settle_interval_ms / 1000.0)
        try:
            unregistered = console.slot not in registered_slots(console.registration().output)
        except SlotError as exc:
            if exc.code != "TXN-REGISTRATION-UNKNOWN":
                raise
            unregistered = False
        no_process = slot_has_no_process(console.taskstat().output, console.slot)
        if unregistered and no_process:
            break
    return {"unregistered": unregistered, "no_slot_process": no_process}


def _restore_empty(console: SlotSession, plan: TransactionPlan, *, loaded_program: bool, sleeper,
                   stop_registered: bool = True, expected: Mapping[str, Any] | None = None) -> dict[str, Any]:
    report = {"attempted": True, "passed": False, "incumbent_verified": False}
    try:
        remote = slot_dir(console.slot)
        with closing(console.open_files()) as files:
            inventory = slot_inventory(files, remote)
        archive = plan.transaction.candidate.package_name
        if expected is not None and inventory != expected:
            return {**report, "error": "the slot changed before stopping"}
        if not loaded_program and inventory and inventory != {archive: plan.package_sha256}:
            return {**report, "error": "the staged slot contains unidentified files"}
        if loaded_program and stop_registered:
            if _matches_members(plan, inventory):
                console.stop_program()
                console.unregister()
            elif inventory != {archive: plan.package_sha256}:
                return {**report, "error": "the slot no longer holds the deployed program"}
        stopped = _await_stopped(console, plan, sleeper)
        report.update(stopped)
        if not stopped["unregistered"] or not stopped["no_slot_process"]:
            return {**report, "error": "the slot did not finish stopping and unregistering"}
        with closing(console.open_files()) as files:
            if loaded_program:
                assert plan.installed_program is not None
                clear_slot_directory(files, remote, expected=inventory, remove_last=plan.installed_program.binary_name)
            elif inventory:
                clear_slot_directory(files, remote, expected=inventory)
            entries = len(files.listdir_attr(remote))
        report.update(_await_stopped(console, plan, sleeper), slot_entry_count=entries)
        passed = report["unregistered"] and entries == 0 and report["no_slot_process"]
        report.update(passed=passed, incumbent_verified=passed)
    except (SlotError, session_actor.SessionActorError, OSError) as exc:
        report["error"] = str(exc)
    return report


def _attestation_inputs(plan: TransactionPlan) -> dict[str, Any]:
    document = plan.transaction
    return {
        "package_sha256": plan.package_sha256,
        "build_result_sha256": document.candidate.build_result_sha256,
        "source_sha256": document.candidate.source_sha256,
        "target_policy_sha256": plan.target_policy_sha256,
        "project_sha256": plan.project_sha256,
        "lock_sha256": plan.lock_sha256,
        "scenario_sha256": document.scenario.scenario_sha256,
        "signals_sha256": document.scenario.signals_sha256,
    }


def _connection_failure_attestation(
    plan: TransactionPlan,
    factory: ConnectionFactory,
    exc: session_actor.SessionActorError,
    lease_dir: str | Path | None,
    transcript: Any,
    transcript_path: str | Path | None,
    *,
    elapsed_ms: int,
) -> dict[str, Any]:
    target = session_actor.TargetKey(
        plan.transaction.target.host, plan.transaction.target.port
    )
    session = {
        "target": str(target),
        "slot": plan.transaction.target.slot,
        "generation": 0,
        "transport_opens": 0,
        "transport_closes": 0,
        "transport_attempts": factory.attempt_count,
        "transport_failures": factory.failure_count,
        "sftp_channels": 0,
        "console_commands": 0,
        "owner_released": session_actor.active_owner(target) is None,
        "lease_released": not session_actor.lease_path(target, lease_dir).is_file(),
        "transcript_sha256": (
            transcript.content_sha256() if transcript is not None else None
        ),
    }
    if transcript is not None and transcript_path:
        try:
            session["transcript_path"] = str(transcript.write(transcript_path))
        except (OSError, ValueError) as exc:
            session.setdefault("evidence_errors", {})["transcript"] = type(exc).__name__
    return build_attestation(
        binding=plan.report(redact=True),
        inputs=_attestation_inputs(plan),
        session=session,
        gates={
            "preflight": {"passed": False, "reason": "connection was not established"},
            "restore": {
                "attempted": False,
                "incumbent_verified": None,
                "passed": True,
                "reason": "connection failed before any program mutation",
            },
            "poststate": {"passed": False, "identity_equal": None},
            "commands": {"passed": True, "commands_sent": 0},
            "cleanup": {"passed": session["owner_released"] and session["lease_released"]},
        },
        phases=[{"phase": "connect", "ok": False, "at_ms": elapsed_ms}],
        reason_code=getattr(exc, "code", "SESSION-UNUSABLE").replace("SESSION-", "TXN-", 1),
        refused_before_mutation=True,
        error=str(exc),
    )


def _settled_program_fields(
    console: SlotSession,
    *,
    expect: str,
    polls: int,
    interval: float,
    sleeper: Callable[[float], None],
) -> dict[str, str]:
    """Immediately after a load, proginfo can still identify the previous program."""

    fields, _ = console.program_fields()
    for _attempt in range(max(0, polls)):
        if fields.get("Compile Date/Time") == expect:
            break
        sleeper(interval)
        fields, _ = console.program_fields()
    return fields


def _grade_scenario(result: Mapping[str, Any], plan: TransactionPlan) -> dict[str, Any]:
    steps = result.get("steps", [])
    restoration = result.get("restoration", {})
    verification = restoration.get("verification", {})
    program = result.get("binding", {}).get("program", {})
    counts = result.get("counts", {})
    return {
        "verdict": result.get("verdict"),
        "reason_code": result.get("reason_code"),
        "scenario_id": plan.scenario.scenario_id,
        "scenario_revision": plan.scenario.revision,
        "program_identity_matched": program.get("matched"),
        "identity_field_count": program.get("field_count"),
        "mismatched_identity_fields": program.get("mismatched_field_count"),
        "steps_declared": len(plan.scenario.steps),
        "steps_executed": counts.get("steps_executed"),
        "steps_passed": sum(1 for step in steps if step.get("passed")),
        "first_failed_step": next(
            (
                {"index": step.get("index"), "kind": step.get("kind"), "name": step.get("name")}
                for step in steps
                if not step.get("passed")
            ),
            None,
        ),
        "assertions": sum(
            1 for step in steps if str(step.get("kind", "")).startswith("assert_")
        ),
        "commands_written": counts.get("commands_written"),
        "commands_read": counts.get("commands_read"),
        "observations": counts.get("observations"),
        "dropped_observations": counts.get("dropped_observations"),
        "prestate_signal_count": len(result.get("prestate", [])),
        "restoration_state": restoration.get("state"),
        "restoration_reconnected": restoration.get("reconnected"),
        "restored_signal_count": len(restoration.get("restored", [])),
        "unrestored_signal_count": len(restoration.get("unrestored", [])),
        "restoration_verified_checked": verification.get("checked"),
        "restoration_verified_equal": verification.get("equal"),
        "session_generation": result.get("session", {}).get("generation"),
        "passed": bool(
            result.get("verdict") == "passed"
            and program.get("matched") is True
            and program.get("mismatched_field_count") == 0
            and counts.get("steps_executed") == len(plan.scenario.steps)
            and steps
            and all(step.get("passed") for step in steps)
            and (
                (restoration.get("state") == "complete" and verification.get("checked"))
                or signals_left_untouched(
                    restoration.get("state"), counts.get("commands_written"), len(restoration.get("restored", []))
                )
            )
            and not restoration.get("unrestored")
            and verification.get("equal") == verification.get("checked")
            and not verification.get("differing")
            and counts.get("dropped_observations") == 0
            and restoration.get("reconnected") is False
        ),
    }


def _scenario_shortfall(gate: Mapping[str, Any]) -> str:
    if gate["verdict"] != "passed":
        failed = gate.get("first_failed_step")
        where = f": step {failed['index']}, {failed['kind']} {failed['name']!r}, did not pass" if failed else ""
        return f"the scenario verdict was {gate['verdict']!r}{where}"
    if gate["program_identity_matched"] is not True or gate["mismatched_identity_fields"]:
        why = "the running program is not the one it binds"
    elif gate["steps_executed"] != gate["steps_declared"] or gate["steps_passed"] != gate["steps_declared"]:
        why = f"{gate['steps_passed']} of its {gate['steps_declared']} steps passed"
    elif gate["dropped_observations"]:
        why = f"{gate['dropped_observations']} observations were dropped"
    elif gate["restoration_reconnected"]:
        why = "its signals were put back over a second connection"
    else:
        why = f"the signals it wrote were not all verified back (restoration {gate['restoration_state']!r})"
    return f"the scenario passed, but {why}"


def _restore_incumbent(
    console: SlotSession,
    plan: TransactionPlan,
    preserve_dir: Path,
    receipt: Mapping[str, Any],
    *,
    load_attempted: bool,
    sleeper: Callable[[float], None],
    load_settle_seconds: float,
) -> dict[str, Any]:
    document = plan.transaction
    limits = document.limits
    archive = preserve_dir / str(receipt["rollback_archive"])
    digest = receipt["rollback_sha256"]
    report: dict[str, Any] = {"attempted": True, "rollback_archive_sha256": digest, "incumbent_verified": False}
    try:
        sftp = console.open_files()
        remote = slot_dir(console.slot)
        actual = slot_inventory(sftp, remote)
        before = {item["name"]: item["sha256"] for item in receipt["files"]}
        name = document.candidate.package_name
        unstaged = {k: v for k, v in before.items() if not k.lower().endswith(ARCHIVE_SUFFIXES)}
        if not load_attempted or actual == {**unstaged, name: plan.package_sha256}:
            if actual != before:
                if actual != unstaged and actual != {**unstaged, name: plan.package_sha256}:
                    raise SlotError("TXN-ROLLBACK-DRIFT", "the slot changed during staging")
                if name in actual:
                    sftp.remove(f"{remote}/{name}")
                for prior in before.keys() - unstaged.keys():
                    restore_saved_file(sftp, remote, preserve_dir / prior, before[prior])
            verified = slot_inventory(sftp, remote) == before
            return {**report, "passed": verified, "incumbent_verified": verified, "staging_only": True}
        if not _matches_members(plan, actual):
            raise SlotError("TXN-ROLLBACK-DRIFT", "the slot no longer matches the trial program")
        report["staged"] = console.stage_archive(sftp, archive, expected_sha256=digest, expected_inventory=actual)
        staged = console.staged_digest(sftp, actual, archive.name, digest)
        report["staged_digest"] = staged
        if not staged["passed"] or staged["extra_archive_count"]:
            raise SlotError("TXN-STAGED-DIGEST", "the staged rollback archive differs from the preserved archive")
        load = console.progload(
            timeout=limits.load_timeout_ms / 1000.0, settle=load_settle_seconds
        )
        report["progload_reported"] = loaded(load.output)
        fields = _settled_program_fields(
            console,
            expect=document.incumbent.compile_date,
            polls=limits.settle_polls,
            interval=limits.settle_interval_ms / 1000.0,
            sleeper=sleeper,
        )
        registration, _ = console.registration_for_slot()
        report["compile_date_matches_incumbent"] = (
            fields.get("Compile Date/Time") == document.incumbent.compile_date
        )
        report["registration_healthy"] = slot_is_healthy(fields, registration)
        if (report["progload_reported"] and report["compile_date_matches_incumbent"]
                and report["registration_healthy"]):
            with closing(console.open_files()) as restored:
                report["reconciled"] = console.reconcile_slot(restored, preserve_dir, receipt)
            report["incumbent_verified"] = True
    except Exception as exc:
        report["error"] = getattr(exc, "code", type(exc).__name__)
        report["incumbent_verified"] = False
    report["passed"] = bool(report.get("incumbent_verified"))
    return report


def _compare_identity(
    before: Mapping[str, Any], after: Mapping[str, Any], *, empty_verified: bool = False
) -> dict[str, Any]:
    """Require enough stable proginfo lines to detect a moved instrumentation heading."""

    lines = int(after.get("proginfo_identity_lines") or 0)
    fields = {
        "ver_equal": before.get("ver_sha256") == after.get("ver_sha256"),
        "progregister_equal": before.get("progregister_sha256")
        == after.get("progregister_sha256"),
        "proginfo_identity_equal": before.get("proginfo_identity_sha256")
        == after.get("proginfo_identity_sha256"),
        "proginfo_identity_lines": lines,
        "proginfo_identity_lines_required": 0 if empty_verified else MIN_PROGINFO_IDENTITY_LINES,
    }
    differing: list[str] = []
    if not fields["proginfo_identity_equal"]:
        differing = sorted(
            key
            for key in set(before.get("_fields", {})) | set(after.get("_fields", {}))
            if before.get("_fields", {}).get(key) != after.get("_fields", {}).get(key)
        )
    return {
        **fields,
        "differing_proginfo_keys": differing,
        "identity_equal": bool(
            fields["ver_equal"]
            and fields["progregister_equal"]
            and fields["proginfo_identity_equal"]
            and (empty_verified or lines >= MIN_PROGINFO_IDENTITY_LINES)
        ),
    }
