"""Bound authoring reports while retaining content-bound access to every detail."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Any

MAX_RESPONSE_BYTES = 8 * 1024
MAX_PAGE_LENGTH = 4096
SUMMARY_SCHEMA = "simplwin.mcp-device-tree-summary/v1"
ROOM_SUMMARY_SCHEMA = "simplwin.mcp-room-template-summary/v1"


def validate_query(section: str, offset: int, length: int, expected_sha256: str | None) -> None:
    if (
        not isinstance(section, str) or not re.fullmatch(r"[a-z_]{1,64}", section)
        or type(offset) is not int or offset < 0
        or type(length) is not int or not 1 <= length <= MAX_PAGE_LENGTH
        or (section == "summary" and offset != 0)
        or (expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
        ))
        or (offset > 0 and expected_sha256 is None)
    ):
        raise ValueError("invalid report page; continuation requires expected_report_sha256")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _wire_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=True, indent=2).encode("ascii"))


def _preview(value: Any, count: int, depth: int = 4) -> Any:
    if isinstance(value, str):
        return value if len(value) <= 160 else value[:157] + "..."
    if isinstance(value, (list, tuple)):
        return {"count": len(value)} if depth == 0 else {
            "count": len(value), "items": [_preview(item, count, depth - 1) for item in value[:count]],
            "omitted": max(0, len(value) - count),
        }
    if isinstance(value, dict):
        if depth == 0:
            return {"fields": len(value)}
        result = {key: _preview(item, count, depth - 1) for key, item in list(value.items())[:count]}
        if len(value) > count:
            result["omitted_fields"] = len(value) - count
        return result
    return value


@dataclass(frozen=True)
class PreparedReport:
    family: str
    digest: str
    encoded: str
    sections: dict[str, str]
    summary: str

    @property
    def size_bytes(self) -> int:
        return len(self.encoded) + len(self.summary) + sum(map(len, self.sections.values()))

    def response(
        self, *, section: str = "summary", offset: int = 0,
        length: int = MAX_PAGE_LENGTH, expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        validate_query(section, offset, length, expected_sha256)
        if expected_sha256 is not None and expected_sha256 != self.digest:
            raise ValueError("report changed or expired; restart from the summary")
        if section == "summary":
            return json.loads(self.summary)
        if section != "report" and section not in self.sections:
            raise ValueError("unknown report section")
        content = self.encoded if section == "report" else self.sections[section]
        if offset > len(content):
            raise ValueError("report offset exceeds section length")
        end = min(offset + length, len(content))
        while True:
            page = {
                "schema_version": f"simplwin.mcp-{self.family}-page/v1",
                "report_sha256": self.digest, "section": section, "size": len(content),
                "offset": offset, "length": end - offset,
                "next_offset": end if end < len(content) else None,
                "content_json": content[offset:end],
            }
            if _wire_size(page) <= MAX_RESPONSE_BYTES:
                return page
            end -= max(1, (end - offset) // 8)


def prepare_report(report: dict[str, Any], *, family: str = "device-tree") -> PreparedReport:
    if family not in {"device-tree", "room-template"}:
        raise ValueError("unknown report family")
    proof = {key: value for key, value in report.items() if key not in {"mode", "publication"}}
    sections = {key: _json(value) for key, value in proof.items()}
    encoded = _json(proof)
    digest = sha256(encoded.encode("ascii")).hexdigest()
    if _wire_size(report) <= MAX_RESPONSE_BYTES:
        return PreparedReport(family, digest, encoded, sections, _json(report))
    summary = {
        key: report[key] for key in (
            "success", "mode", "transaction_id", "edit_plan_sha256", "source",
            "validation", "publication", "build_analysis", "remaining_gates",
        ) if key in report
    }
    summary.update(
        schema_version=f"simplwin.mcp-{family}-summary/v1", report_schema_version=report["schema_version"],
        details={
            "tool": "plan_device_tree_edit" if family == "device-tree" else "plan_room_template",
            "arguments": {
                "report_section": "report", "report_offset": 0, "report_length": MAX_PAGE_LENGTH,
                "expected_report_sha256": digest,
            },
            "size": len(encoded),
            "sections": sorted(proof),
        },
    )
    operations = [{
        key: item[key] for key in ("operation_id", "op", "devices", "slot_devices", "roots") if key in item
    } for item in report.get("operations", [])]
    for count in (10, 3, 1):
        summary.update(
            operations=_preview(operations, count), warnings=_preview(report.get("warnings", []), count),
            lint=_preview(report.get("lint", {}), count),
        )
        if family == "room-template":
            summary["instances"] = _preview(report.get("instances", []), count)
        if _wire_size(summary) <= MAX_RESPONSE_BYTES:
            return PreparedReport(family, digest, encoded, sections, _json(summary))
    raise ValueError("report summary exceeds its response limit")
