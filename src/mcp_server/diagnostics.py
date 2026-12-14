"""Bounded request diagnostics shared by HTTP and local MCP transports."""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import time
import uuid
from datetime import datetime, timezone
from itertools import islice
from typing import Any, Mapping

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware

from mcp_server.access.context import REQUEST_METADATA, request_metadata as correlation
from mcp_server.receipts import RECENT_CALLS
from simplwin_controller.site_profile import load_site_profile

_SITE = load_site_profile()
_SECRET_PATTERNS = [r"swm_[A-Za-z0-9_-]+\.", r"Bearer\s", r"Basic\s"]
if _SITE.operator_token_prefix:
    _SECRET_PATTERNS.append(re.escape(_SITE.operator_token_prefix))
_SECRET = re.compile("|".join(_SECRET_PATTERNS), re.I)
_CODE = re.compile(
    rf"\b(?:MCPA|SCN|FIELD|SESSION|{_SITE.remote_route.label.upper()}|SWAP|VL|VA|CALL|ROUTE|VENDOR-TOOLCHAIN)-[A-Z0-9-]+\b"
)
_TOOL_CODE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+){1,7}(?=$|[:\s\[])")
_LABEL = re.compile(r"[ -~]{1,160}")
_FIELD = re.compile(r"[a-z][a-z0-9_]{0,39}")
_OUTPUT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
_HANDLE = re.compile(r"prg_[0-9a-f]{32}")

BUILD_REVIEW_FIELDS = {
    "prepare_ir_inputs": (
        {"program_smw", "output_name"},
        {"authorize_write", "ir_stock_archive", "ir_stock_search_roots", "ir_user_search_roots", "ir_project_search_roots"},
    ),
    "prepare_managed_inputs": (
        {"project_manifest", "project_lock", "output_name"},
        {"authorize_write", "interface_search_roots", "include_project_inputs"},
    ),
    "attribute_build_packages": (
        {"baseline_lpz", "control_lpz", "edited_lpz"},
        {"baseline_source_unchanged", "section", "offset", "limit", "expected_report_sha256"},
    ),
}

#: Diagnostics accept only typed fields that cannot carry free-form request content.
REQUEST_NOTES: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "simplwin_mcp_request_notes", default=None
)
_NOTE_KEYS = ("reason_code", "stage", "cause_type", "receipt", "toolchain")


def note(**fields: Any) -> None:
    notes = REQUEST_NOTES.get()
    if notes is None:
        return
    for key, value in fields.items():
        if key in _NOTE_KEYS and label(value) is not None:
            notes[key] = str(value)


class Refusal(ToolError, ValueError):
    """The same bounded, handler-authored facts reach the client and its request record."""

    def __init__(
        self, code: str, cause: BaseException | None = None, *, stage: str = "inputs",
        input_errors: Mapping[str, str] | None = None,
    ) -> None:
        facts = {"reason_code": code.split(":", 1)[0], "stage": stage}
        if cause is not None:
            facts["cause_type"] = type(cause).__name__
        self.summary: dict[str, Any] = {key: value for key, value in facts.items() if label(value) is not None}
        details = {
            field: reason for field, reason in islice((input_errors or {}).items(), 8)
            if _FIELD.fullmatch(field) and label(reason) is not None
        }
        if details:
            code += ": " + ", ".join(f"{field}: {reason}" for field, reason in details.items())
            self.summary["input_errors"] = details
        # FastMCP may wrap the exception between the handler and request middleware.
        notes = REQUEST_NOTES.get()
        if notes is not None:
            notes.update(self.summary)
        call_id = correlation().get("call_id")
        super().__init__(f"{code} [call_id {call_id}]" if call_id else code)


def label(value: Any) -> str | None:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    text = str(value)
    if _SECRET.search(text) or not _LABEL.fullmatch(text):
        return None
    return text


def argument_summary(arguments: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in ("capability_id", "action", "section", "host", "node", "slot", "port"):
        value = arguments.get(key)
        if label(value) is not None:
            result[key] = value
    for key in ("read", "signals", "names", "stimulus", "operations"):
        value = arguments.get(key)
        if isinstance(value, (list, tuple)):
            result[key + "_count"] = len(value)
            if key in ("read", "signals", "names"):
                result[key + "_names"] = [
                    text for item in value[:32] if (text := label(item)) is not None
                ]
            elif key == "stimulus":
                result["stimulus_names"] = [
                    text
                    for item in value[:8]
                    if isinstance(item, Mapping)
                    and (text := label(item.get("name"))) is not None
                ]
    for key in ("plan_only", "unverified", "acknowledge_unverified_source"):
        if type(arguments.get(key)) is bool:
            result[key] = arguments[key]
    if isinstance(arguments.get("session_id"), str):
        result["field_session_id"] = hashlib.sha256(
            arguments["session_id"].encode()
        ).hexdigest()[:32]
    output = arguments.get("output_name")
    if isinstance(output, str) and _OUTPUT.fullmatch(output):
        result["output_name"] = output
    for key in ("program_smw", "program"):
        if isinstance(arguments.get(key), str):
            result["program_ref"] = program_reference(arguments[key])
            break
    return result


def program_reference(value: str) -> dict[str, str]:
    if _HANDLE.fullmatch(value):
        return {"handle": value}
    reference = {"path_sha256": hashlib.sha256(value.encode()).hexdigest()[:16]}
    name = label(value.replace("\\", "/").rsplit("/", 1)[-1])
    if name is not None:
        reference["name"] = name
    return reference


def result_summary(result: Any) -> dict[str, Any]:
    data = getattr(result, "structured_content", None)
    if data is None and isinstance(result, Mapping):
        data = result
    if not isinstance(data, Mapping):
        return {}
    summary: dict[str, Any] = {}
    for key in (
        "schema_version",
        "success",
        "opened",
        "planned",
        "verdict",
        "state",
        "reason_code",
        "stage",
    ):
        value = data.get(key)
        if type(value) is bool or label(value) is not None:
            summary[key] = value
    if isinstance(data.get("session_id"), str):
        summary["field_session_id"] = hashlib.sha256(
            data["session_id"].encode()
        ).hexdigest()[:32]
    terminal = data.get("terminal")
    if isinstance(terminal, Mapping):
        for key in ("reason_code", "stage"):
            if key not in summary and label(terminal.get(key)) is not None:
                summary[key] = terminal[key]
        if label(terminal.get("call_id")) is not None:
            summary["receipt"] = terminal["call_id"]
    for key in ("target", "route"):
        if isinstance(data.get(key), Mapping):
            summary[key] = {
                k: v
                for k, v in data[key].items()
                if k in ("host", "port", "slot", "kind", "node", "destination")
                and label(v) is not None
            }
    return summary


def failure_summary(failure: BaseException) -> dict[str, Any]:
    result: dict[str, Any] = {"status": "failed", "error_type": type(failure).__name__}
    if isinstance(failure, Refusal):
        return {**result, **failure.summary}
    for value in (
        getattr(failure, "code", None),
        getattr(failure, "reason", None),
        str(failure),
    ):
        if isinstance(value, str) and (match := _CODE.search(value)):
            result["reason_code"] = match.group()
            break
    else:
        if type(failure).__name__ == "ToolError" and (match := _TOOL_CODE.match(str(failure))):
            result["reason_code"] = match.group()
    if result.get("reason_code", "").startswith("MCPA-"):
        result["status"] = "refused"
    if (
        isinstance(failure, (KeyboardInterrupt, SystemExit))
        or type(failure).__name__ == "CancelledError"
    ):
        result["status"] = "cancelled"
    cause = failure.__cause__
    if cause is not None:
        result["cause_type"] = type(cause).__name__
    kind = result.get("cause_type", result["error_type"])
    if kind in ("BadHostKeyException", "HostKeyRequired"):
        result["stage"] = "host_key"
    elif kind in ("AuthenticationException", "SessionAuthenticationRefused"):
        result["stage"] = "authentication"
    return result


def request_metadata(context: Any) -> dict[str, Any]:
    headers = get_http_headers(include={"host", "user-agent"})
    result: dict[str, Any] = {
        "call_id": uuid.uuid4().hex,
        "started_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
    }
    for key, header in (
        ("http_request_id", "x-request-id"),
        ("client_address", "x-forwarded-for"),
        ("user_agent", "user-agent"),
        ("client_label", "x-simplwin-client"),
    ):
        if (value := label(headers.get(header))) is not None:
            result[key] = value
    ctx = getattr(context, "fastmcp_context", None)
    if ctx is not None:
        for name in ("session_id", "request_id"):
            try:
                value = getattr(ctx, name)
            except (RuntimeError, AttributeError):
                continue
            if name == "session_id":
                result["session_id"] = hashlib.sha256(str(value).encode()).hexdigest()[
                    :32
                ]
            elif label(value) is not None:
                result[name] = str(value)
        try:
            params = ctx.session.client_params
        except (RuntimeError, AttributeError):
            params = None
        info = getattr(params, "clientInfo", None)
    else:
        info = None
    if info is None and getattr(context, "method", None) == "initialize":
        info = getattr(getattr(context, "message", None), "clientInfo", None)
    for name in ("name", "version"):
        if (value := label(getattr(info, name, None))) is not None:
            result["client_" + name] = value
    return result


class DiagnosticsMiddleware(Middleware):
    def __init__(self, *, source_sha: str | None, path: str | None = None) -> None:
        self.source_sha = source_sha
        self.logger = logging.Logger("simplwin.mcp.diagnostics")
        if path:
            descriptor = os.open(
                path,
                os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.close(descriptor)
            handler = RotatingFileHandler(
                path, maxBytes=20 * 1024 * 1024, backupCount=4, encoding="utf-8"
            )
        else:
            handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        self.logger.addHandler(handler)

    def emit(self, event: str, **fields: Any) -> None:
        record = {
            "schema_version": "simplwin.mcp-diagnostics/v1",
            "event": event,
            "source_sha": self.source_sha,
            **correlation(),
            **fields,
        }
        if event == "request_finished" and record.get("tool") is not None:
            RECENT_CALLS.record(
                record.get("call_id"),
                {**record, "finished_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")},
            )
        self.logger.info(json.dumps(record, sort_keys=True, allow_nan=False))

    async def on_request(self, context, call_next):
        metadata = request_metadata(context)
        token = REQUEST_METADATA.set(metadata)
        notes: dict[str, Any] = {}
        notes_token = REQUEST_NOTES.set(notes)
        start = time.monotonic()
        message = context.message
        fields: dict[str, Any] = {"method": label(context.method)}
        name = getattr(message, "name", None)
        if name is not None:
            fields["tool"] = label(name)
        arguments = getattr(message, "arguments", None)
        if isinstance(arguments, dict):
            if name in BUILD_REVIEW_FIELDS:
                required, optional = BUILD_REVIEW_FIELDS[name]
                fields["arguments"] = {"fields": sorted((required | optional).intersection(arguments))}
            else:
                fields["arguments"] = argument_summary(arguments)
        self.emit("request_started", **fields)
        try:
            result = await call_next(context)
            summary = result_summary(result)
            status = "completed"
            if summary.get("success") is False or summary.get("verdict") in (
                "failed",
                "aborted",
            ):
                status = "failed"
            self.emit(
                "request_finished",
                **fields,
                duration_ms=round((time.monotonic() - start) * 1000, 1),
                status=status,
                result=summary,
                **notes,
            )
            return result
        except BaseException as exc:
            self.emit(
                "request_finished",
                **fields,
                duration_ms=round((time.monotonic() - start) * 1000, 1),
                **{**failure_summary(exc), **notes},
            )
            raise
        finally:
            REQUEST_NOTES.reset(notes_token)
            REQUEST_METADATA.reset(token)
