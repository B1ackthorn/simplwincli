from hashlib import sha256
from typing import Any, Mapping

from simplwin_assets import canonical_json

from .build_generation import ATTRIBUTION_SCHEMA, BuildGenerationError, attribute_build_changes


MAX_RESPONSE_BYTES = 8192


def compare_build_packages(
    baseline_lpz, control_lpz, edited_lpz, *, baseline_source_unchanged=False,
    section="summary", offset=0, limit=10, expected_report_sha256=None,
) -> dict[str, Any]:
    report = attribute_build_changes(
        baseline_lpz=baseline_lpz, control_lpz=control_lpz, edited_lpz=edited_lpz,
        control_source_unchanged=baseline_source_unchanged,
    )
    return attribution_view(
        report, section=section, offset=offset, limit=limit,
        expected_report_sha256=expected_report_sha256,
    )


def attribution_view(
    report: Mapping[str, Any], *, section: str = "summary", offset: int = 0,
    limit: int = 10, expected_report_sha256: str | None = None,
) -> dict[str, Any]:
    if (
        report.get("schema_version") != ATTRIBUTION_SCHEMA
        or section not in ("summary", "manifest", "boot_scalars")
        or type(offset) is not int or not 0 <= offset <= 512
        or type(limit) is not int or not 1 <= limit <= 20
        or (section == "summary" and offset != 0)
    ):
        raise BuildGenerationError("build-attribution-view-invalid")
    digest = sha256(canonical_json(report)).hexdigest()
    if expected_report_sha256 is not None and expected_report_sha256 != digest:
        raise BuildGenerationError("build-attribution-report-drift")
    result = {
        "schema_version": "simplwin.build-attribution-view/v1",
        "report_sha256": digest,
        "inputs_sha256": report["inputs_sha256"],
        "status": report["status"],
        "section": section,
        "counts": report["counts"],
        "deltas_truncated": report["deltas_truncated"],
        "claims": report["claims"],
    }
    if section == "summary":
        result.update(
            inputs=report["inputs"], boot_scalars=report["boot_scalars"],
            manifest_counts={key: len(value) for key, value in report["manifest"].items()},
            matched_missing_stages=report["known_missing_stages"]["matched_ids"],
            retained_rows={key: len(value) for key, value in report["deltas"].items()},
        )
    else:
        rows = report["deltas"][section]
        if offset > len(rows):
            raise BuildGenerationError("build-attribution-offset-invalid")
        result.update(offset=offset, next_offset=None, total_retained=len(rows), items=[])
        for row in rows[offset:offset + limit]:
            result["items"].append(row)
            result["next_offset"] = offset + len(result["items"])
            if len(canonical_json(result)) > MAX_RESPONSE_BYTES:
                result["items"].pop()
                break
        consumed = offset + len(result["items"])
        if consumed == offset and consumed < len(rows):
            raise BuildGenerationError("build-attribution-row-exceeds-bound")
        result["next_offset"] = consumed if consumed < len(rows) else None
    if len(canonical_json(result)) > MAX_RESPONSE_BYTES:
        raise BuildGenerationError("build-attribution-response-exceeds-bound")
    return result
