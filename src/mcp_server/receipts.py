"""Terminal call receipts: a bounded response now, the complete report on request."""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from pathlib import Path
from threading import RLock
from typing import Any, Mapping

from simplwin_fsio import write_atomic

from .report_pages import PreparedReport, _json, _preview, _wire_size

RECEIPT_SCHEMA = "simplwin.mcp-call-receipt/v1"
SUMMARY_SCHEMA = "simplwin.mcp-call-summary/v1"
EXPLANATION_SCHEMA = "simplwin.mcp-call-explanation/v1"
STORE_DIR = ".simplwin-receipts"
MAX_RECEIPT_BYTES = 4 * 1024 * 1024
MAX_RECEIPTS = 256
MAX_RECENT_CALLS = 512
CALL_UNKNOWN = "CALL-UNKNOWN"

_CALL_ID = re.compile(r"[0-9a-f]{32}")
_SECTION = re.compile(r"[a-z_]{1,64}")
_STAGES = (
    ("VL-MACRO-", "macro-preflight"),
    ("VL-GRAPHICS-", "graphics-preflight"),
    ("VL-IR-", "ir-inputs"),
    ("VA-", "artifact-acceptance"),
)
_PHASES = (
    ("output", "publication"),
    ("macro_preflight", "macro-preflight"),
    ("staging", "staging"),
    ("source", "source"),
)


def valid_call_id(value: Any) -> bool:
    return isinstance(value, str) and _CALL_ID.fullmatch(value) is not None


def failure_stage(report: Mapping[str, Any]) -> str | None:
    if report.get("success") is True:
        return None
    stage = report.get("stage")
    if isinstance(stage, str) and stage:
        return stage
    code = report.get("reason_code")
    if isinstance(code, str):
        for prefix, name in _STAGES:
            if code.startswith(prefix):
                return name
    for key, name in _PHASES:
        if key in report:
            return name
    return "inputs"


def terminal_outcome(report: Mapping[str, Any], *, call_id: str | None, next_action: str) -> dict[str, Any]:
    succeeded = report.get("success") is True
    code = report.get("reason_code")
    native = report.get("compiler")
    return {
        "status": "succeeded" if succeeded else "failed",
        "reason_code": code if isinstance(code, str) and not succeeded else None,
        "stage": failure_stage(report),
        "compiler": {"ran": True, "route": native.get("route")} if isinstance(native, Mapping) else {"ran": False},
        "call_id": call_id,
        "next": next_action,
    }


def _store(root: Path, *, create: bool) -> Path | None:
    store = root / STORE_DIR
    if store.is_symlink():
        raise ValueError("receipt store is a symlink")
    if create:
        store.mkdir(mode=0o700, exist_ok=True)
    return store if store.is_dir() else None


def _prune(store: Path) -> None:
    entries = []
    for path in store.iterdir():
        if path.suffix == ".json" and valid_call_id(path.stem) and not path.is_symlink():
            entries.append((path.stat().st_mtime_ns, path))
    for _, path in sorted(entries)[:-MAX_RECEIPTS]:
        path.unlink(missing_ok=True)


def persist(
    root: Path, *, call_id: str, tool: str, report: Mapping[str, Any], terminal: Mapping[str, Any],
) -> dict[str, Any]:
    if not valid_call_id(call_id):
        raise ValueError("receipt requires a diagnostic call ID")
    encoded_report = _json(dict(report))
    truncated = len(encoded_report) > MAX_RECEIPT_BYTES
    if truncated:
        encoded_report = _json({key: _preview(value, 1, 2) for key, value in report.items()})
    document = {
        "schema_version": RECEIPT_SCHEMA,
        "call_id": call_id,
        "tool": tool,
        "finished_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "terminal": dict(terminal),
        "report_truncated": truncated,
        "report": json.loads(encoded_report),
    }
    store = _store(root, create=True)
    write_atomic(store / f"{call_id}.json", _json(document).encode("ascii"), durable=False)
    _prune(store)
    return reference(call_id, encoded_report)


def reference(call_id: str, encoded_report: str) -> dict[str, Any]:
    report = json.loads(encoded_report)
    return {
        "call_id": call_id,
        "report_sha256": sha256(encoded_report.encode("ascii")).hexdigest(),
        "report_bytes": len(encoded_report),
        "sections": sorted(key for key in report if _SECTION.fullmatch(key)),
        "read_with": {"tool": "explain_call", "arguments": {"call_id": call_id, "section": "report"}},
    }


def load(root: Path, call_id: str) -> PreparedReport | None:
    if not valid_call_id(call_id):
        raise ValueError("call_id must be a 32-character diagnostic call ID")
    store = _store(root, create=False)
    if store is None:
        return None
    path = store / f"{call_id}.json"
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * MAX_RECEIPT_BYTES:
        return None
    document = json.loads(path.read_text(encoding="ascii"))
    if document.get("schema_version") != RECEIPT_SCHEMA or document.get("call_id") != call_id:
        return None
    report = document["report"]
    encoded = _json(report)
    link = reference(call_id, encoded)
    summary = {
        "schema_version": EXPLANATION_SCHEMA,
        "call_id": call_id,
        "tool": document.get("tool"),
        "finished_utc": document.get("finished_utc"),
        "terminal": document.get("terminal"),
        "retained": "report",
        "report": {
            "sha256": link["report_sha256"], "bytes": link["report_bytes"],
            "truncated": document.get("report_truncated") is True, "sections": link["sections"],
        },
        "read": "Call explain_call again with section set to one listed name or 'report'. "
                "Pass expected_report_sha256 when continuing from next_offset.",
    }
    sections = {key: _json(report[key]) for key in link["sections"]}
    return PreparedReport("call-receipt", link["report_sha256"], encoded, sections, _json(summary))


ENVELOPE_BYTES = 2048


def bounded(report: Mapping[str, Any], *, terminal: Mapping[str, Any], link: Mapping[str, Any] | None,
            limit: int, fits: bool, keep: tuple[str, ...] = ()) -> dict[str, Any]:
    """`keep` names sections returned whole however large the rest of the report is."""

    extra = {"terminal": dict(terminal), **({"receipt": dict(link)} if link else {})}
    if fits:
        return {**report, **extra}
    limit += ENVELOPE_BYTES
    scalars = {
        key: value for key, value in report.items()
        if key in keep or value is None or isinstance(value, (bool, int, float))
        or (isinstance(value, str) and len(value) <= 600)
    }
    header = {
        **scalars, **extra, "summarized": True,
        "summary_schema_version": SUMMARY_SCHEMA,
        "summary_note": "Nested sections are previews. The complete report is retained; "
                        "read it with explain_call using receipt.call_id.",
    }
    nested = {key: value for key, value in report.items() if key not in scalars}
    for count, depth in ((8, 3), (4, 3), (2, 2), (1, 2), (1, 1)):
        candidate = {**{key: _preview(value, count, depth) for key, value in nested.items()}, **header}
        if _wire_size(candidate) <= limit:
            return candidate
    return {**header, "omitted_sections": sorted(nested)}


#: An edit or bundle answer keeps these sections whole: where the files are, what was made, what stays open.
EDIT_KEEP = ("bundle", "publication", "remaining_gates", "nonclaims", "created_signals", "lifecycle")
_EDIT_NEVER_SHRUNK = ("bundle", "publication", "remaining_gates")
_EDIT_NESTED = ("execution_result",)
_EDIT_SCALARS_ONLY = ("build_analysis",)


def _scalar(value: Any, longest: int = 600) -> bool:
    return value is None or isinstance(value, (bool, int, float)) or (
        isinstance(value, str) and len(value) <= longest
    )


def _edit_sections(report: Mapping[str, Any], prefix: str, omitted: list[str]) -> dict[str, Any]:
    kept: dict[str, Any] = {}
    for key, value in report.items():
        if key.endswith("_sha256") or key == "transaction_id":
            continue
        if _scalar(value) or key in EDIT_KEEP:
            kept[key] = value
        elif key in _EDIT_NESTED and isinstance(value, Mapping):
            kept[key] = _edit_sections(value, f"{prefix}{key}.", omitted)
        elif key in _EDIT_SCALARS_ONLY and isinstance(value, Mapping):
            kept[key] = {
                name: item for name, item in value.items()
                if _scalar(item, 160) and not name.endswith("_sha256")
            }
        else:
            omitted.append(prefix + key)
    return kept


def _shrink(value: Any, count: int) -> Any:
    if isinstance(value, list):
        if len(value) <= count:
            return value
        return {"count": len(value), "items": value[:count], "omitted": len(value) - count}
    if isinstance(value, Mapping):
        return {key: _shrink(item, count) for key, item in value.items()}
    return value


def _shrunk(sections: Mapping[str, Any], count: int) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in sections.items():
        if key in _EDIT_NESTED and isinstance(value, Mapping):
            result[key] = _shrunk(value, count)
        elif key in EDIT_KEEP and key not in _EDIT_NEVER_SHRUNK:
            result[key] = _shrink(value, count)
        else:
            result[key] = value
    return result


def build_status(report: Mapping[str, Any]) -> str | None:
    for holder in (report, report.get("execution_result")):
        analysis = holder.get("build_analysis") if isinstance(holder, Mapping) else None
        if isinstance(analysis, Mapping) and isinstance(analysis.get("status"), str):
            return analysis["status"]
    return None


def edit_summary(
    report: Mapping[str, Any], *, terminal: Mapping[str, Any], link: Mapping[str, Any] | None,
    limit: int, size: Any,
) -> dict[str, Any]:
    """The status first, then the files, what was created and what stays unchecked; the rest by receipt."""

    omitted: list[str] = []
    sections = _edit_sections(report, "", omitted)
    tail = {
        **({"receipt": dict(link)} if link else {}),
        "summarized": True,
        "summary_schema_version": SUMMARY_SCHEMA,
        "omitted_sections": omitted,
        "summary_note": "Digests and analysis sections are omitted and long lists shortened. The complete "
                        "report is retained; read it with explain_call using receipt.call_id.",
    }
    candidate: dict[str, Any] = {}
    for count in (None, 16, 8, 4, 2, 1, 0):
        body = sections if count is None else _shrunk(sections, count)
        candidate = {"terminal": dict(terminal), **body, **tail}
        if size(candidate) <= limit:
            return candidate
    return candidate


class RecentCalls:
    def __init__(self, maximum: int = MAX_RECENT_CALLS) -> None:
        self.maximum = maximum
        self._calls: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = RLock()

    def record(self, call_id: Any, event: Mapping[str, Any]) -> None:
        if not valid_call_id(call_id):
            return
        with self._lock:
            self._calls[call_id] = dict(event)
            self._calls.move_to_end(call_id)
            while len(self._calls) > self.maximum:
                self._calls.popitem(last=False)

    def get(self, call_id: str, *, session_id: str | None) -> dict[str, Any] | None:
        with self._lock:
            event = self._calls.get(call_id)
        if event is None or event.get("session_id") != session_id:
            return None
        return dict(event)


RECENT_CALLS = RecentCalls()


def explanation(call_id: str, event: Mapping[str, Any]) -> dict[str, Any]:
    """A finished call's logged outcome when no report was retained for it."""

    result = event.get("result") if isinstance(event.get("result"), Mapping) else {}
    return {
        "schema_version": EXPLANATION_SCHEMA,
        "call_id": call_id,
        "tool": event.get("tool"),
        "finished_utc": event.get("finished_utc"),
        "terminal": {
            "status": event.get("status"),
            "reason_code": event.get("reason_code") or result.get("reason_code"),
            "stage": event.get("stage") or result.get("stage"),
            "error_type": event.get("error_type"),
            "cause_type": event.get("cause_type"),
            **({"input_errors": event["input_errors"]} if "input_errors" in event else {}),
            "duration_ms": event.get("duration_ms"),
        },
        "retained": "log-summary",
        "read": "No complete report was retained for this call; this is its logged outcome.",
    }
