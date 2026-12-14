from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any

from simplwin_fsio.evidence import check_outputs
from simplwin_session import actor as session_actor
from simplwin_session import transports as session_transports

from .attestation import replay_attestation, write_attestation
from .document import TransactionError
from .engine import run_transaction
from .plan import TransactionInputs, plan_transaction

SECRET_REFERENCE = re.compile(r"^env-dev:([A-Za-z_][A-Za-z0-9_]*)$")

DEFAULT_USERNAME = "crestron"

MAX_SECRET_BYTES = 4096


def password_from_secret_ref(reference: str | None) -> str | None:
    """Resolve `env-dev:NAME` or refuse; `None` means no password is wanted."""

    if reference is None:
        return None
    match = SECRET_REFERENCE.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise TransactionError(
            "TXN-CREDENTIAL-REF",
            "only env-dev:NAME credential references are supported; a transaction "
            "never accepts a password value",
        )
    value = os.environ.get(match.group(1))
    if not value or len(value) > MAX_SECRET_BYTES or any(ch in value for ch in "\r\n\x00"):
        raise TransactionError(
            "TXN-CREDENTIAL-REF", "credential reference is unavailable or malformed"
        )
    return value


def validate_transaction(
    inputs: TransactionInputs, *, redact: bool = False, allow_empty: bool = True
) -> dict[str, Any]:
    """Bind every identity a run would bind, and contact nothing."""

    return plan_transaction(inputs, allow_empty=allow_empty).report(redact=redact)


def replay_transaction(
    attestation: str | Path,
    *,
    scenario: str | Path | None = None,
    source: str | Path | None = None,
    result: str | Path | None = None,
) -> dict[str, Any]:
    return replay_attestation(
        attestation, scenario_path=scenario, source_path=source, result_path=result
    ).report()


def execute_transaction(
    inputs: TransactionInputs,
    *,
    username: str = DEFAULT_USERNAME,
    credential_ref: str | None = None,
    identity_file: str | None = None,
    credential_file: str | Path | None = None,
    allow_empty: bool = True,
    authorize_live: bool = False,
    expected_host: str | None = None,
    first_load_action: str | None = None,
    known_hosts: str | None = None,
    lease_dir: str | Path | None = None,
    attestation_path: str | Path | None = None,
    result_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
    plan_only: bool = False,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    plan = plan_transaction(inputs, allow_empty=allow_empty, first_load_action=first_load_action)
    check_outputs(attestation_path, result_path, transcript_path, reserved_directory=getattr(inputs, "preserve_to", None))
    if plan_only:
        return {"planned": True, "opened": False, **plan.report()}

    if authorize_live is not True:
        raise TransactionError("TXN-AUTHORIZE-LIVE", "a live transaction requires --authorize-live")
    if expected_host is not None and plan.transaction.target.host != expected_host:
        raise TransactionError("TXN-HOST-MISMATCH", "the transaction target differs from the approved host")
    if sum(value is not None for value in (credential_ref, credential_file, identity_file)) != 1:
        raise TransactionError(
            "TXN-CREDENTIAL-REF",
            "choose exactly one credential reference, credential file or identity file",
        )
    if credential_file is not None:
        from simplwin_session.credentials import read_credential_file
        file_user, password = read_credential_file(credential_file)
        username = file_user or username
    else:
        password = password_from_secret_ref(credential_ref)

    document = plan.transaction
    target = session_actor.TargetKey(document.target.host, document.target.port)
    redactor = session_actor.Redactor()
    # Register the secret before the first transport event can reach the transcript.
    redactor.add(credential_ref or "credential", password)
    transcript = session_actor.new_transcript(
        target,
        operation=f"transaction-{document.transaction_id}",
        purpose="processor transaction",
        redactor=redactor,
    )
    factory = session_transports.validated_ssh_factory(
        document.target.host,
        document.target.port,
        username=username,
        password=password,
        known_hosts=known_hosts if known_hosts is not None else inputs.known_hosts,
        identity_file=identity_file,
        timeout=document.limits.connect_timeout_ms / 1000.0,
    )

    attestation = run_transaction(
        plan,
        transport_factory=factory,
        lease_dir=lease_dir,
        transcript=transcript,
        result_path=result_path,
        transcript_path=transcript_path,
        cancel=cancel,
    )
    if attestation_path:
        try:
            attestation["attestation_path"] = str(write_attestation(attestation, attestation_path))
        except (OSError, ValueError) as exc:
            attestation.setdefault("evidence_errors", {})["attestation"] = type(exc).__name__
    return attestation
