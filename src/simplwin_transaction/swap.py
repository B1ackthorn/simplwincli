"""Offline planning for processor replacement."""

from __future__ import annotations

from hashlib import sha256
from importlib.resources import files
import json
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from simplwin_artifact.ide_publication import canonical_build_provider
from smw_parser.bounded_io import read_bounded
from smw_parser.parse_smw import Program, RawDocument

from .document import MAX_DOCUMENT_BYTES


PLAN_SCHEMA = "simplwin.processor-swap-plan/v1"
MAX_PACKET_BYTES = MAX_DOCUMENT_BYTES
MAX_CANONICAL_BYTES = 8 * 1024
MAX_TRANSPORT_BYTES = 20 * 1024
REFUSAL_CODES = frozenset({
    "SWAP-PACKET-INVALID", "SWAP-PACKET-TOO-LARGE", "SWAP-SOURCE-UNAVAILABLE",
    "SWAP-SOURCE-MISMATCH", "SWAP-PRESTATE-INCONSISTENT", "SWAP-IDENTITY-CONFLICT",
    "SWAP-UNSUPPORTED-ACTION", "SWAP-RESULT-TOO-LARGE",
})
_MISSING_CAPABILITIES = (
    "processor-retarget-provider",
    "logical-port-binding-delta",
    "empty-target-deployment",
    "persistent-two-processor-ownership",
    "migration-bound-health-admission",
    "cross-device-recovery",
    "fresh-client-operation-status",
    "timed-mcp-only-replacement-proof",
    "matched-vendor-gui-baseline",
)


class SwapPlanError(ValueError):
    """A bounded refusal code with no packet-controlled error text."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _bounded_result(value: dict[str, Any]) -> dict[str, Any]:
    if len(_canonical(value)) > MAX_CANONICAL_BYTES:
        raise SwapPlanError("SWAP-RESULT-TOO-LARGE")
    return value


def packet_schema() -> dict[str, Any]:
    return json.loads(files("simplwin_transaction").joinpath("schemas/processor-swap-v1.schema.json").read_text(encoding="utf-8"))


def schema_report() -> dict[str, Any]:
    return _bounded_result({
        "schema_version": "simplwin.processor-swap-schema/v1",
        "packet_schema": packet_schema(),
        "limits": {
            "packet_bytes": MAX_PACKET_BYTES,
            "canonical_response_bytes": MAX_CANONICAL_BYTES,
            "transport_response_bytes": MAX_TRANSPORT_BYTES,
        },
        "semantics": "Declarations only. Source bytes are checked; current device state, isolation and execution authority are not established.",
        "actions": ["schema", "plan"],
    })


def _packet(value: Any) -> tuple[dict[str, Any], str]:
    try:
        raw = _canonical(value)
        if len(raw) > MAX_PACKET_BYTES:
            raise SwapPlanError("SWAP-PACKET-TOO-LARGE")
        document = json.loads(raw)
        candidate = document.get("candidate") if isinstance(document, dict) else None
        if isinstance(candidate, dict) and "provider" in candidate:
            candidate["provider"] = canonical_build_provider(candidate["provider"])
        Draft202012Validator(packet_schema(), format_checker=FormatChecker()).validate(document)
        return document, sha256(raw).hexdigest()
    except SwapPlanError:
        raise
    except (ValidationError, ValueError, TypeError, RecursionError, OverflowError):
        raise SwapPlanError("SWAP-PACKET-INVALID") from None


def _source_digest(source: str | Path) -> str:
    try:
        if not isinstance(source, (str, Path)):
            raise ValueError
        path = Path(source)
        if path.suffix.casefold() != ".smw" or path.is_symlink() or not path.is_file():
            raise ValueError
        raw = read_bounded(path)
        document = RawDocument.parse_bytes(raw, label="<authorized-source>")
        Program.from_raw(document, path="")
        if not document.blocks:
            raise ValueError
        return sha256(raw).hexdigest()
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        raise SwapPlanError("SWAP-SOURCE-UNAVAILABLE") from None


def _prestate(processor: Mapping[str, Any]) -> dict[str, Any]:
    slots = processor["slots"]
    slot_ids = [item["slot"] for item in slots]
    if (
        len(set(slot_ids)) != len(slot_ids)
        or set(slot_ids) != set(range(1, processor["slot_count"] + 1))
        or processor["selected_slot"] not in slot_ids
    ):
        raise SwapPlanError("SWAP-PRESTATE-INCONSISTENT")
    for item in slots:
        if (item["state"] == "empty" and item["program_sha256"] is not None) or (
            item["state"] in {"running", "stopped"} and item["program_sha256"] is None
        ):
            raise SwapPlanError("SWAP-PRESTATE-INCONSISTENT")
    return next(item for item in slots if item["slot"] == processor["selected_slot"])


def _processor_summary(processor: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "model": processor["model"],
        "identity_sha256": processor["identity_sha256"],
        "host_key_sha256": processor["host_key_sha256"],
        "prestate_sha256": sha256(_canonical(processor)).hexdigest(),
        "network": processor["network"],
        "selected_slot": processor["selected_slot"],
        "slot_count": processor["slot_count"],
        "all_slots_declared": processor["all_slots_declared"],
        "slot_states": [{"slot": item["slot"], "state": item["state"]} for item in processor["slots"]],
    }


def plan_processor_swap(source: str | Path, packet: Any) -> dict[str, Any]:
    document, packet_sha256 = _packet(packet)
    source_sha256 = _source_digest(source)
    binding = document["source_binding"]
    if source_sha256 != binding["source_sha256"] or source_sha256 != binding["running_source_sha256"]:
        raise SwapPlanError("SWAP-SOURCE-MISMATCH")
    original = document["source_processor"]
    replacement = document["target_processor"]
    if any(original[key] == replacement[key] for key in ("identity_sha256", "host_key_sha256")):
        raise SwapPlanError("SWAP-IDENTITY-CONFLICT")
    target_address = replacement["network"]["address"]
    if target_address is not None and target_address in {
        document["service_address"], original["network"]["address"]
    }:
        raise SwapPlanError("SWAP-IDENTITY-CONFLICT")
    original_slot = _prestate(original)
    replacement_slot = _prestate(replacement)
    if original_slot["program_sha256"] != binding["running_package_sha256"]:
        raise SwapPlanError("SWAP-PRESTATE-INCONSISTENT")

    gaps = ["device-identities-not-independently-observed", "running-source-binding-declared-only", "positive-replacement-isolation-not-observed", "execution-authority-not-established"]
    if original["network"]["address"] != document["service_address"]:
        gaps.append("original-service-address-not-established")
    for role, processor in (("source", original), ("target", replacement)):
        if not processor["all_slots_declared"] or any(item["state"] == "unknown" or item["files_sha256"] is None for item in processor["slots"]):
            gaps.append(f"{role}-all-slot-prestate-incomplete")
        network = processor["network"]
        if network["mode"] == "unknown" or network["address"] is None or network["prefix_length"] is None or network["dns_servers"] is None:
            gaps.append(f"{role}-network-dns-prestate-incomplete")
    target_empty = all(item["state"] == "empty" for item in replacement["slots"])
    if not target_empty:
        gaps.append("first-profile-requires-an-empty-replacement")
    if original_slot["state"] != "running":
        gaps.append("original-running-prestate-not-declared")
    physical = document["physical"]
    if physical["inventory_sha256"] is None:
        gaps.append("physical-bindings-not-inventoried")
    if not physical["source_power_network_available"] or not physical["replacement_isolation_access_available"]:
        gaps.append("physical-recovery-prerequisites-incomplete")
    if any(document["health"][key] is None for key in ("scenario_sha256", "expected_ip_peers_sha256")):
        gaps.append("migration-health-expectations-incomplete")

    return _bounded_result({
        "schema_version": PLAN_SCHEMA,
        "offline": True,
        "status": "planned-requirements-only",
        "packet_sha256": packet_sha256,
        "source_sha256": source_sha256,
        "packet_consistent": True,
        "declared": {
            "source_processor": _processor_summary(original),
            "target_processor": _processor_summary(replacement),
            "running_package_sha256": binding["running_package_sha256"],
            "asset_locks": document["asset_locks"],
            "candidate": document["candidate"],
            "limits": document["limits"],
        },
        "independently_observed": {
            "selected_source_bytes": True,
            "installed_program": False,
            "processor_identities": False,
            "network_ownership": False,
            "replacement_isolation": False,
        },
        "readiness": {"prepare": False, "execute": False, "recover": False},
        "execution_authorized": False,
        "missing_capabilities": list(_MISSING_CAPABILITIES),
        "unresolved_evidence": gaps,
        "planned_transitions": [
            {"phase": "preserve-prestates", "requires": "Both identities, all slots, files, network and DNS independently observed and retained."},
            {"phase": "prepare-candidate", "requires": "Supported retarget with complete logical port delta and existing locked publication gates; no module upgrades."},
            {"phase": "isolate-replacement", "requires": "Positive isolation before any production-controlling candidate startup."},
            {"phase": "transfer-exclusive-control", "requires": "Original positively isolated before replacement acquires service identity or issues control traffic."},
            {"phase": "verify-runtime-and-handoff", "requires": "Migration-bound startup, IP peers, command/feedback checks and owner physical/visual verification."},
        ],
        "recovery": {
            "status": "blocked-isolation-unobserved",
            "declared_isolation": document["isolation"],
            "positive_isolation_proved": False,
            "restoration_admissible": False,
            "blocked_transitions": ["restore-original-network", "resume-original-control"],
            "requirements": [
                "Independently establish replacement isolation before original reactivation; a declaration, management IP or failed ping is insufficient.",
                "Preserve original files; restore its prior network, DNS and all-slot run states without rebuilding or reloading it.",
                "Verify restored service and report remaining manual cable work separately.",
            ],
            "target_selected_slot_prestate": replacement_slot["state"],
            "target_prestate_restore": "explicit-empty-state-required" if target_empty else "unsupported-prestate",
            "target_rollback_lpz": None,
            "physical_prerequisites": physical,
        },
        "expected_outage_ms": None,
        "timing_evidence": "unmeasured; declared deadlines are budgets, not estimates or GUI parity",
        "next_safe_action": "review-source-and-prerequisite-gaps-offline",
        "end_to_end_processor_replacement_accepted": False,
    })
