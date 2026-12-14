from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .diff import _parse_key_values, load_lpz
from .ir_completeness import MAX_IRD_COMMANDS, _check_boot, parse_ird_records

REPORT_SCHEMA = "simplwin.ir-preservation/v1"
MAX_BOOT_BYTES = 1024 * 1024


class IrPreservationError(ValueError):
    def __init__(
        self, code: str, message: str, *, report: dict[str, Any] | None = None
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.report = report


def ir_inventory(path: str | Path) -> dict[str, Any]:
    snapshot = load_lpz(path)
    boots = [entry for entry in snapshot.entries if entry.name.casefold() == "boot.bt"]
    members = [entry for entry in snapshot.entries if entry.name.casefold().endswith(".ird")]
    if len(boots) != 1 or not 1 <= len(boots[0].data) <= MAX_BOOT_BYTES:
        raise ValueError("IR inventory requires one bounded root boot.bt")
    values, _ = _parse_key_values(boots[0].data)
    for key in values:
        if key.rsplit("/", 1)[-1].casefold() in {"numirdata", "irresourcename"} and key not in {
            "LG_BOOT_DATA/NumIRData", "LG_BOOT_DATA/IRResourceName"
        }:
            raise ValueError("IR boot fields use an unclassified section or spelling")
    declared = values.get("LG_BOOT_DATA/NumIRData", "0")
    if not re.fullmatch(r"0|[1-9][0-9]{0,4}", declared) or int(declared) > MAX_IRD_COMMANDS:
        raise ValueError("IR boot count is malformed or exceeds the command limit")
    count = int(declared)
    resource = values.get("LG_BOOT_DATA/IRResourceName", "")
    if count == 0:
        if resource or members:
            raise ValueError("IR resource is present but boot.bt declares no IR commands")
        size, digest = 0, None
    else:
        if len(members) != 1 or "/" in members[0].name:
            raise ValueError("IR boot count requires exactly one flat IRD resource")
        member = members[0]
        commands = parse_ird_records(member.data)
        if len(commands) != count:
            raise ValueError("IR boot count differs from the packaged IRD command count")
        _check_boot(boots[0].data, member.name, count)
        size, digest = len(member.data), member.sha256
    return {
        "package_sha256": snapshot.sha256,
        "boot_sha256": boots[0].sha256,
        "num_ir_data": count,
        "ird_bytes": size,
        "ird_sha256": digest,
    }


def compare_ir_preservation(
    candidate: str | Path, incumbent: str | Path
) -> dict[str, Any]:
    inventories = {}
    for label, path in (("candidate", candidate), ("incumbent", incumbent)):
        try:
            inventories[label] = ir_inventory(path)
        except (OSError, ValueError) as exc:
            raise IrPreservationError(
                "IR-PRESERVATION-INVALID", f"{label} IR inventory is invalid: {exc}"
            ) from exc
    before, after = inventories["incumbent"], inventories["candidate"]
    checks = {
        "command_count_preserved": after["num_ir_data"] >= before["num_ir_data"],
        "resource_bytes_preserved": after["ird_bytes"] >= before["ird_bytes"],
    }
    return {
        "schema_version": REPORT_SCHEMA,
        "passed": all(checks.values()),
        **inventories,
        "checks": checks,
        "claims": {"command_content_preserved": False, "routing_verified": False},
    }


def require_ir_preservation(
    candidate: str | Path, incumbent: str | Path
) -> dict[str, Any]:
    report = compare_ir_preservation(candidate, incumbent)
    if not report["passed"]:
        before, after = report["incumbent"], report["candidate"]
        raise IrPreservationError(
            "IR-PRESERVATION-REGRESSION",
            f"candidate IR inventory regressed: commands {before['num_ir_data']} -> {after['num_ir_data']}, "
            f"IRD bytes {before['ird_bytes']} -> {after['ird_bytes']}; "
            "restore the required IR inputs and rebuild before deployment",
            report=report,
        )
    return report
