from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

from simplwin_fsio.evidence import check_outputs
from simplwin_session import actor as session_actor
from simplwin_session import credentials as session_credentials
from simplwin_session import transports as session_transports

from .contract import ScenarioError, SignalContract, load_contract, load_vendor_sig_contract
from .deploy_binding import load_deploy_binding
from . import document as document_caps
from .document import Scenario, load_scenario
from . import draft as draft_module
from .engine import DEFAULT_COMMAND_TIMEOUT, is_signal_event, plan_scenario, run_scenario
from . import probe as probe_module
from .probe import (
    DEFAULT_BUDGET_MS,
    DEFAULT_MAX_OBSERVATIONS,
    DEFAULT_SETTLE_MS,
    DEFAULT_STEP_TIMEOUT_MS,
    build_probe,
    probe_report,
    resolve_report,
)
from .result import replay_result, write_result
from . import watch as watch_module

#: Resolve credential references only when opening the session.
SECRET_REFERENCE = re.compile(r"^env-dev:([A-Za-z_][A-Za-z0-9_]*)$")

DEFAULT_PORT = 22
DEFAULT_USERNAME = "crestron"

MAX_PROBE_READS = probe_module.MAX_PROBE_READS
MAX_PROBE_STIMULI = probe_module.MAX_PROBE_STIMULI
MAX_SETTLE_MS = probe_module.MAX_SETTLE_MS
CAP_STEP_TIMEOUT_MS = document_caps.CAP_STEP_TIMEOUT_MS
CAP_AGGREGATE_TIMEOUT_MS = document_caps.CAP_AGGREGATE_TIMEOUT_MS
CAP_OBSERVATIONS = document_caps.CAP_OBSERVATIONS
MAX_SCENARIO_REVISION = document_caps.MAX_REVISION

MAX_SECRET_BYTES = session_credentials.MAX_SECRET_BYTES
CREDENTIAL_FILE_KEYS = session_credentials.CREDENTIAL_FILE_KEYS


def password_from_secret_ref(reference: str | None) -> str | None:
    """Resolve `env-dev:NAME` or refuse; `None` means no password is wanted."""

    if reference is None:
        return None
    match = SECRET_REFERENCE.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise ScenarioError(
            "SCN-CREDENTIAL-REF",
            "only env-dev:NAME credential references are supported; a scenario "
            "run never accepts a password value",
        )
    value = os.environ.get(match.group(1))
    if not value or len(value) > MAX_SECRET_BYTES or any(ch in value for ch in "\r\n\x00"):
        raise ScenarioError(
            "SCN-CREDENTIAL-REF", "credential reference is unavailable or malformed"
        )
    return value


def read_credential_file(path: str | Path) -> tuple[str | None, str]:
    """Refusals can name the owner-only file but must never include its values."""

    try:
        return session_credentials.read_credential_file(path)
    except session_credentials.CredentialFileError as exc:
        raise ScenarioError("SCN-CREDENTIAL-FILE", str(exc)) from None


def digest_of(path: str | Path | None) -> str | None:
    if path is None:
        return None
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _load_contract(
    source: str | Path, vendor_sig: str | Path | None
) -> SignalContract:
    if vendor_sig is not None:
        return load_vendor_sig_contract(vendor_sig, source)
    return load_contract(source)


def contract_report(
    source: str | Path, *, vendor_sig: str | Path | None = None
) -> dict[str, Any]:
    return _load_contract(source, vendor_sig).report()


def validate_scenario(
    scenario_path: str | Path,
    source: str | Path,
    *,
    vendor_sig: str | Path | None = None,
    project: str | Path | None = None,
    lock: str | Path | None = None,
) -> dict[str, Any]:
    scenario = load_scenario(scenario_path)
    contract = _load_contract(source, vendor_sig)
    plan = plan_scenario(
        scenario,
        contract,
        project_sha256=digest_of(project),
        lock_sha256=digest_of(lock),
    )
    return plan.report()


def draft_scenario(
    source: str | Path,
    *,
    package: str | Path,
    output: str | Path,
    requests: list[tuple[str, str]],
    slot: int,
    target_policy: str | Path | None = None,
    host: str | None = None,
    port: int = DEFAULT_PORT,
    vendor_sig: str | Path | None = None,
    project: str | Path | None = None,
    lock: str | Path | None = None,
    scenario_id: str | None = None,
    revision: int = 1,
    description: str | None = None,
    deadline_ms: int = DEFAULT_STEP_TIMEOUT_MS,
    window_ms: int = draft_module.DEFAULT_WINDOW_MS,
    max_observations: int = draft_module.DEFAULT_MAX_OBSERVATIONS,
) -> dict[str, Any]:
    """Write a starter scenario that validates as written, and report it as `validate` would."""

    if (target_policy is None) == (host is None):
        raise ScenarioError("SCN-DRAFT-TARGET", "name the processor with exactly one of --target-policy or --host")
    if target_policy is not None:
        from simpl_uploader.transaction import TargetPolicy

        try:
            policy = TargetPolicy.load(target_policy)
        except ValueError as exc:
            raise ScenarioError("SCN-DRAFT-TARGET", f"target policy: {exc}") from exc
        if slot not in policy.allowed_slots:
            raise ScenarioError(
                "SCN-DRAFT-TARGET",
                f"the target policy allows slots {list(policy.allowed_slots)}, not slot {slot}",
            )
        host, port = policy.host, int(policy.port)
    destination = Path(output).expanduser().absolute()
    if destination.exists() or destination.is_symlink():
        raise ScenarioError("SCN-DRAFT-OUTPUT-EXISTS", f"{destination} already exists; a draft never replaces a file")
    contract = _load_contract(source, vendor_sig)
    raw = draft_module.draft_scenario(
        contract,
        package=package,
        requests=requests,
        host=str(host),
        port=port,
        slot=slot,
        project=project,
        lock=lock,
        scenario_id=scenario_id,
        revision=revision,
        description=description,
        deadline_ms=deadline_ms,
        window_ms=window_ms,
        max_observations=max_observations,
    )
    with destination.open("xb") as stream:
        stream.write(raw)
    report = validate_scenario(destination, source, vendor_sig=vendor_sig, project=project, lock=lock)
    return {**report, "output": str(destination)}


def rebind_scenario(
    scenario_path: str | Path,
    source: str | Path,
    *,
    output: str | Path,
    vendor_sig: str | Path | None = None,
    from_source: str | Path | None = None,
    from_vendor_sig: str | Path | None = None,
    revision: int | None = None,
) -> dict[str, Any]:
    from .rebind import plan_rebind

    rebound = plan_rebind(
        scenario_path,
        source,
        vendor_sig=vendor_sig,
        from_source=from_source,
        from_vendor_sig=from_vendor_sig,
        revision=revision,
    )
    written = rebound.write(output)
    return {**rebound.report(), "output": str(written)}


def replay_scenario(
    result_path: str | Path,
    scenario_path: str | Path,
    *,
    source: str | Path | None = None,
    vendor_sig: str | Path | None = None,
    transcript: str | Path | None = None,
) -> dict[str, Any]:
    return replay_result(
        result_path,
        scenario_path,
        source_path=source,
        vendor_sig_path=vendor_sig,
        transcript_path=transcript,
    ).report()


def _session_factory(
    host: str,
    port: int,
    *,
    username: str,
    credential_ref: str | None,
    identity_file: str | None,
    known_hosts: str | Path | None,
    timeout: float,
    credential_file: str | Path | None = None,
) -> tuple[Any, Any, str]:
    if sum(item is not None for item in (credential_ref, credential_file, identity_file)) != 1:
        raise ScenarioError(
            "SCN-CREDENTIAL-REF",
            "choose exactly one of a credential reference, a credential file or an identity file",
        )
    if credential_file is not None:
        file_username, password = read_credential_file(credential_file)
        username = file_username or username
    else:
        password = password_from_secret_ref(credential_ref)
    redactor = session_actor.Redactor()
    # Register before opening so the first transport bytes are also redacted.
    redactor.add(credential_ref or "credential", password)
    factory = session_transports.validated_ssh_factory(
        host,
        port,
        username=username,
        password=password,
        known_hosts=known_hosts,
        identity_file=identity_file,
        timeout=timeout,
    )
    return factory, redactor, username


def _own_and_run(
    scenario: Scenario,
    contract: SignalContract,
    *,
    purpose: str,
    project_sha256: str | None,
    lock_sha256: str | None,
    port: int,
    username: str,
    credential_ref: str | None,
    identity_file: str | None,
    known_hosts: str | Path | None,
    lease_dir: str | Path | None,
    timeout: float,
    transcript_path: str | Path | None,
    expected_test_build: bool | None = None,
    credential_file: str | Path | None = None,
) -> dict[str, Any]:
    """Own one target for the entire planned run, including restoration and transcript closure."""

    factory, redactor, username = _session_factory(
        scenario.target.host,
        port,
        username=username,
        credential_ref=credential_ref,
        identity_file=identity_file,
        known_hosts=known_hosts,
        timeout=timeout,
        credential_file=credential_file,
    )
    operation = f"scenario-{scenario.scenario_id}"
    target = session_actor.TargetKey(scenario.target.host, port)
    transcript = session_actor.new_transcript(
        target, operation=operation, purpose=purpose, redactor=redactor
    )

    actor = session_actor.open_session(
        target,
        factory,
        operation=operation,
        purpose=purpose,
        lease_dir=lease_dir,
        transcript=transcript,
        event_predicate=is_signal_event,
    )
    try:
        result = run_scenario(
            actor,
            scenario,
            contract,
            project_sha256=project_sha256,
            lock_sha256=lock_sha256,
            command_timeout=timeout,
            expected_test_build=expected_test_build,
        )
    finally:
        actor.close(reason="scenario-complete")

    # Closing appends the final transcript entry, so take the digest afterwards.
    result["session"]["transcript_sha256"] = transcript.content_sha256()
    if transcript_path:
        try:
            result["session"]["transcript_path"] = str(transcript.write(transcript_path))
        except (ValueError, OSError) as exc:
            result.setdefault("evidence_errors", {})["transcript"] = type(exc).__name__
    return result


def execute_scenario(
    scenario_path: str | Path,
    source: str | Path,
    *,
    vendor_sig: str | Path | None = None,
    project: str | Path | None = None,
    lock: str | Path | None = None,
    port: int = DEFAULT_PORT,
    username: str = DEFAULT_USERNAME,
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    identity_file: str | None = None,
    known_hosts: str | Path | None = None,
    lease_dir: str | Path | None = None,
    timeout: float = DEFAULT_COMMAND_TIMEOUT,
    result_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
    plan_only: bool = False,
) -> dict[str, Any]:
    scenario = load_scenario(scenario_path)
    contract = _load_contract(source, vendor_sig)
    project_sha256 = digest_of(project)
    lock_sha256 = digest_of(lock)
    expected_test_build = _bound_test_build(source, lock)

    plan_scenario(
        scenario, contract, project_sha256=project_sha256, lock_sha256=lock_sha256
    )
    if plan_only:
        return {"planned": True, "opened": False}

    check_outputs(result_path, transcript_path)
    result = _own_and_run(
        scenario,
        contract,
        purpose="typed scenario run",
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
        port=port,
        username=username,
        credential_ref=credential_ref,
        credential_file=credential_file,
        identity_file=identity_file,
        known_hosts=known_hosts,
        lease_dir=lease_dir,
        timeout=timeout,
        transcript_path=transcript_path,
        expected_test_build=expected_test_build,
    )
    _report_running_build(result)
    if result_path:
        try:
            write_result(result, result_path)
        except (OSError, ValueError) as exc:
            result.setdefault("evidence_errors", {})["result"] = type(exc).__name__
    return result


def _lock_timer_profile(lock: str | Path | None) -> dict[str, Any] | None:
    if lock is None:
        return None
    from simplwin_project import ProjectLock, lock_timer_profile

    try:
        loaded = ProjectLock.load(lock)
    except (OSError, ValueError):
        # A digest-only binding file that is not a project lock declares nothing.
        return None
    return lock_timer_profile(loaded)


def _bound_test_build(source: str | Path, lock: str | Path | None) -> bool:
    """Derive the expected test-build identity independently of the slot's report."""

    from simplwin_project import source_timer_profile

    try:
        from_source = source_timer_profile(Path(source).read_bytes())
    except (OSError, ValueError):
        # A source the contract was not derived from as one .smw makes no claim.
        from_source = None
    return from_source is not None or _lock_timer_profile(lock) is not None


def _report_running_build(result: dict[str, Any]) -> None:
    program = (result.get("binding") or {}).get("program") or {}
    marker = program.get("timer_profile")
    if marker is not None:
        result["timer_profile"] = {**marker, "reported_by": program.get("command")}


def resolve_signals(
    source: str | Path,
    names: Any,
    *,
    vendor_sig: str | Path | None = None,
    for_stimulus: bool = False,
) -> dict[str, Any]:
    return resolve_report(
        _load_contract(source, vendor_sig), names, for_stimulus=for_stimulus
    )


def probe_signals(
    source: str | Path,
    *,
    deploy_record: str | Path,
    lock: str | Path,
    target_policy: str | Path,
    build_result: str | Path,
    host: str | None = None,
    read: Any = (),
    stimulus: Any = (),
    identity_fields: Any = (),
    slot: int | None = None,
    settle_ms: int = DEFAULT_SETTLE_MS,
    step_timeout_ms: int = DEFAULT_STEP_TIMEOUT_MS,
    budget_ms: int = DEFAULT_BUDGET_MS,
    max_observations: int = DEFAULT_MAX_OBSERVATIONS,
    identity_command: str = "progcomments",
    vendor_sig: str | Path | None = None,
    project: str | Path | None = None,
    port: int | None = None,
    username: str = DEFAULT_USERNAME,
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    identity_file: str | None = None,
    known_hosts: str | Path | None = None,
    lease_dir: str | Path | None = None,
    timeout: float = DEFAULT_COMMAND_TIMEOUT,
    result_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
    plan_only: bool = False,
) -> dict[str, Any]:
    """Bind the signal table to the deployed program before reading or driving names on its slot."""

    contract = _load_contract(source, vendor_sig)
    binding = load_deploy_binding(
        deploy_record,
        lock_path=lock,
        target_policy_path=target_policy,
        build_result_path=build_result,
        source_sha256=contract.source_sha256,
    )
    project_sha256 = digest_of(project)
    lock_sha256 = digest_of(lock)
    probe = build_probe(
        contract,
        deploy_binding=binding,
        host=host,
        port=port,
        slot=slot,
        read=read,
        stimulus=stimulus,
        identity_fields=identity_fields,
        settle_ms=settle_ms,
        step_timeout_ms=step_timeout_ms,
        budget_ms=budget_ms,
        max_observations=max_observations,
        identity_command=identity_command,
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
    )

    plan = plan_scenario(
        probe.scenario,
        contract,
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
    )
    if plan_only:
        return {
            "planned": True,
            "opened": False,
            "probe": probe.request_report(),
            "plan": plan.report(),
        }

    check_outputs(result_path, transcript_path)
    result = _own_and_run(
        probe.scenario,
        contract,
        purpose="name-resolved live signal probe",
        project_sha256=project_sha256,
        lock_sha256=lock_sha256,
        port=probe.scenario.target.port,
        username=username,
        credential_ref=credential_ref,
        credential_file=credential_file,
        identity_file=identity_file,
        known_hosts=known_hosts,
        lease_dir=lease_dir,
        timeout=timeout,
        transcript_path=transcript_path,
        expected_test_build=_bound_test_build(source, lock),
    )
    _report_running_build(result)
    if result_path:
        try:
            write_result(result, result_path)
        except (OSError, ValueError) as exc:
            result.setdefault("evidence_errors", {})["result"] = type(exc).__name__
    report = probe_report(probe, result)
    if "timer_profile" in result:
        report["timer_profile"] = result["timer_profile"]
    if result.get("evidence_errors"):
        report["evidence_errors"] = result["evidence_errors"]
    if result_path and "result" not in result.get("evidence_errors", {}):
        report["result_path"] = str(result_path)
    return report


def watch_signals(
    source: str | Path,
    *,
    vendor_sig: str | Path,
    names: Any,
    duration_s: float,
    record: str | Path,
    target_policy: str | Path,
    deploy_record: str | Path | None = None,
    lock: str | Path | None = None,
    build_result: str | Path | None = None,
    unverified_host: str | None = None,
    unverified_slot: int | None = None,
    host: str | None = None,
    slot: int | None = None,
    port: int | None = None,
    username: str = DEFAULT_USERNAME,
    credential_ref: str | None = None,
    credential_file: str | Path | None = None,
    identity_file: str | None = None,
    known_hosts: str | Path | None = None,
    lease_dir: str | Path | None = None,
    timeout: float = DEFAULT_COMMAND_TIMEOUT,
    transcript_path: str | Path | None = None,
    probe_interval: float = watch_module.DEFAULT_PROBE_INTERVAL,
    recovery_window: float = watch_module.DEFAULT_RECOVERY_WINDOW,
    plan_only: bool = False,
) -> dict[str, Any]:
    """Stream named signals using a verified deployment binding or an explicitly unverified field target."""

    verified = deploy_record is not None
    if verified == (unverified_host is not None):
        raise ScenarioError(
            "SCN-WATCH-BINDING",
            "bind a watch with a deploy record (verified) or with an explicit "
            "unverified host and slot, not both and not neither",
        )
    if verified:
        if lock is None or build_result is None:
            raise ScenarioError(
                "SCN-WATCH-BINDING", "a verified watch needs the deploy record's lock and build result"
            )
        contract, binding = watch_module.bind_verified(
            source=source, vendor_sig=vendor_sig, deploy_record=deploy_record,
            lock=lock, target_policy=target_policy, build_result=build_result,
        )
    else:
        if unverified_slot is None:
            raise ScenarioError("SCN-WATCH-BINDING", "an unverified watch names its slot")
        contract, binding = watch_module.bind_unverified(
            source=source, vendor_sig=vendor_sig, host=unverified_host,
            slot=unverified_slot, target_policy=target_policy, port=port,
        )
    if host is not None and host != binding.host:
        raise ScenarioError(
            "SCN-WATCH-BINDING", f"the binding names {binding.host}, not {host}"
        )
    if slot is not None and slot != binding.slot:
        raise ScenarioError(
            "SCN-WATCH-BINDING", f"the binding names slot {binding.slot}, not {slot}"
        )
    entries = watch_module.resolve_watch_signals(contract, list(names))
    if plan_only:
        return {
            "planned": True,
            "opened": False,
            "binding": binding.report(),
            "signals": [entry.as_row() for entry in entries],
            "commands_per_generation": 2 + 2 * len(entries),
        }
    check_outputs(transcript_path, plain=(record,))
    factory, redactor, username = _session_factory(
        binding.host,
        binding.port,
        username=username,
        credential_ref=credential_ref,
        identity_file=identity_file,
        known_hosts=known_hosts,
        timeout=timeout,
        credential_file=credential_file,
    )
    return watch_module.run_watch(
        contract, binding, entries, duration_s=duration_s, record_path=record,
        username=username, transport_factory=factory, redactor=redactor,
        lease_dir=lease_dir, timeout=timeout, transcript_path=transcript_path,
        probe_interval=probe_interval, recovery_window=recovery_window,
    )


def replay_watch(
    record: str | Path, *, vendor_sig: str | Path | None = None, source: str | Path | None = None
) -> dict[str, Any]:
    return watch_module.replay_watch(record, vendor_sig=vendor_sig, source=source)
